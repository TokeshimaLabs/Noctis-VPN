const MAX_QR_IMAGE_BYTES = 10 * 1024 * 1024
const MAX_QR_DIMENSION = 1600
const MAX_DECODE_SIDE = 8192
const MAX_DECODE_PIXELS = 32_000_000

/** Reads pixel dimensions directly from PNG/GIF/JPEG/WebP headers before rasterizing to block pixel-flood OOM. */
function readImageHeaderDimensions(buf: Uint8Array): { width: number; height: number } | null {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength)
  // PNG: 8-byte signature + IHDR width/height at offsets 16..24
  if (
    buf.length >= 24 &&
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47
  ) {
    return { width: view.getUint32(16, false), height: view.getUint32(20, false) }
  }
  // GIF: "GIF87a" / "GIF89a" + little-endian u16 width/height at offsets 6..10
  if (buf.length >= 10 && buf[0] === 0x47 && buf[1] === 0x49 && buf[2] === 0x46) {
    return { width: view.getUint16(6, true), height: view.getUint16(8, true) }
  }
  // WebP: RIFF....WEBP + VP8 / VP8L / VP8X
  if (
    buf.length >= 30 &&
    buf[0] === 0x52 &&
    buf[1] === 0x49 &&
    buf[2] === 0x46 &&
    buf[3] === 0x46 &&
    buf[8] === 0x57 &&
    buf[9] === 0x45 &&
    buf[10] === 0x42 &&
    buf[11] === 0x50
  ) {
    const chunk = String.fromCharCode(buf[12], buf[13], buf[14], buf[15])
    if (chunk === 'VP8X') {
      const w = 1 + (buf[24] | (buf[25] << 8) | (buf[26] << 16))
      const h = 1 + (buf[27] | (buf[28] << 8) | (buf[29] << 16))
      return { width: w, height: h }
    }
    if (chunk === 'VP8L' && buf.length >= 25) {
      const b0 = buf[21]
      const b1 = buf[22]
      const b2 = buf[23]
      const b3 = buf[24]
      const w = 1 + (b0 | ((b1 & 0x3f) << 8))
      const h = 1 + (((b1 & 0xc0) >> 6) | (b2 << 2) | ((b3 & 0x0f) << 10))
      return { width: w, height: h }
    }
    if (chunk === 'VP8 ' && buf.length >= 30) {
      return { width: view.getUint16(26, true) & 0x3fff, height: view.getUint16(28, true) & 0x3fff }
    }
  }
  // JPEG: scan SOF0..SOF3 / SOF5..SOF7 / SOF9..SOF11 / SOF13..SOF15 markers
  if (buf.length >= 4 && buf[0] === 0xff && buf[1] === 0xd8) {
    let offset = 2
    while (offset + 9 < buf.length) {
      if (buf[offset] !== 0xff) break
      const marker = buf[offset + 1]
      if (marker === 0xd9 || marker === 0xda) break
      if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) {
        offset += 2
        continue
      }
      const segLen = view.getUint16(offset + 2, false)
      if (segLen < 2) break
      const isSof =
        (marker >= 0xc0 && marker <= 0xc3) ||
        (marker >= 0xc5 && marker <= 0xc7) ||
        (marker >= 0xc9 && marker <= 0xcb) ||
        (marker >= 0xcd && marker <= 0xcf)
      if (isSof && offset + 9 <= buf.length) {
        return { height: view.getUint16(offset + 5, false), width: view.getUint16(offset + 7, false) }
      }
      offset += 2 + segLen
    }
  }
  return null
}

/** Renders a crisp high-contrast PNG data URL for a server URI or subscription link. */
export async function generateQrDataUrl(text: string): Promise<string> {
  const QRCode = await import('qrcode')
  return QRCode.toDataURL(text, {
    width: 240,
    margin: 2,
    errorCorrectionLevel: 'M',
    color: {
      dark: '#0B0D10',
      light: '#FFFFFF',
    },
  })
}

/** Decodes a QR code from an image File/Blob (file picker or pasted clipboard screenshot). */
export async function decodeQrFromImageBlob(blob: Blob): Promise<string> {
  if (blob.size > MAX_QR_IMAGE_BYTES) {
    throw new Error('Изображение превышает лимит 10 МБ.')
  }

  // Inspect header dimensions BEFORE invoking `createImageBitmap` so a small PNG/WebP/JPEG pixel
  // bomb (e.g. 32768x32768) cannot OOM the WebView2 renderer process. If JPEG EXIF/ICC metadata
  // pushes the SOF marker past 64 KB, scan the full blob (already bounded to 10 MB) and fail
  // closed when dimensions cannot be determined from a known raster header.
  const headerSlice = new Uint8Array(await blob.slice(0, 65536).arrayBuffer())
  let dims = readImageHeaderDimensions(headerSlice)
  if (
    !dims &&
    blob.size > 65536 &&
    headerSlice.length >= 2 &&
    headerSlice[0] === 0xff &&
    headerSlice[1] === 0xd8
  ) {
    dims = readImageHeaderDimensions(new Uint8Array(await blob.arrayBuffer()))
  }
  if (!dims || dims.width <= 0 || dims.height <= 0) {
    throw new Error(
      'Неподдерживаемый или повреждённый формат изображения (поддерживаются PNG, JPEG, WebP и GIF).',
    )
  }
  if (
    dims.width > MAX_DECODE_SIDE ||
    dims.height > MAX_DECODE_SIDE ||
    dims.width * dims.height > MAX_DECODE_PIXELS
  ) {
    throw new Error('Изображение имеет слишком большое разрешение для декодирования QR-кода.')
  }

  let source: ImageBitmap | HTMLImageElement
  let srcWidth: number
  let srcHeight: number
  let closeBitmap: (() => void) | null = null

  // Prefer `createImageBitmap(blob)` (no `blob:` URL needed, stays compliant with strict CSP
  // `img-src 'self' data:`), with a `data:` URL fallback if `createImageBitmap` is unavailable.
  if (typeof createImageBitmap === 'function') {
    try {
      const bitmap = await createImageBitmap(blob)
      source = bitmap
      srcWidth = bitmap.width
      srcHeight = bitmap.height
      closeBitmap = () => bitmap.close()
    } catch {
      throw new Error('Не удалось прочитать изображение.')
    }
  } else {
    const dataUrl = await new Promise<string>((resolve, reject) => {
      const reader = new FileReader()
      reader.onload = () => resolve(String(reader.result ?? ''))
      reader.onerror = () => reject(new Error('Не удалось прочитать изображение.'))
      reader.readAsDataURL(blob)
    })
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image()
      el.onload = () => resolve(el)
      el.onerror = () => reject(new Error('Не удалось прочитать изображение.'))
      el.src = dataUrl
    })
    source = img
    srcWidth = img.naturalWidth
    srcHeight = img.naturalHeight
  }

  try {
    const scale = Math.min(1, MAX_QR_DIMENSION / Math.max(srcWidth, srcHeight, 1))
    const width = Math.max(1, Math.round(srcWidth * scale))
    const height = Math.max(1, Math.round(srcHeight * scale))

    const canvas = document.createElement('canvas')
    canvas.width = width
    canvas.height = height
    const ctx = canvas.getContext('2d', { willReadFrequently: true })
    if (!ctx) {
      throw new Error('Canvas 2D недоступен для декодирования QR-кода.')
    }
    // Paint opaque white before drawing so transparent-background PNG QR codes don't turn black in jsQR.
    ctx.fillStyle = '#FFFFFF'
    ctx.fillRect(0, 0, width, height)
    ctx.drawImage(source, 0, 0, width, height)
    const imageData = ctx.getImageData(0, 0, width, height)
    const { default: jsQR } = await import('jsqr')
    const decoded = jsQR(imageData.data, width, height, { inversionAttempts: 'attemptBoth' })
    const value = decoded?.data?.trim()
    if (!value) {
      throw new Error('QR-код не найден на изображении.')
    }
    return value
  } finally {
    closeBitmap?.()
  }
}
