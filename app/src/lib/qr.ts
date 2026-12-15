const MAX_QR_IMAGE_BYTES = 10 * 1024 * 1024
const MAX_QR_DIMENSION = 1600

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
  const url = URL.createObjectURL(blob)
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image()
      el.onload = () => resolve(el)
      el.onerror = () => reject(new Error('Не удалось прочитать изображение.'))
      el.src = url
    })

    const scale = Math.min(1, MAX_QR_DIMENSION / Math.max(img.naturalWidth, img.naturalHeight, 1))
    const width = Math.max(1, Math.round(img.naturalWidth * scale))
    const height = Math.max(1, Math.round(img.naturalHeight * scale))

    const canvas = document.createElement('canvas')
    canvas.width = width
    canvas.height = height
    const ctx = canvas.getContext('2d', { willReadFrequently: true })
    if (!ctx) {
      throw new Error('Canvas 2D недоступен для декодирования QR-кода.')
    }
    ctx.drawImage(img, 0, 0, width, height)
    const imageData = ctx.getImageData(0, 0, width, height)
    const { default: jsQR } = await import('jsqr')
    const decoded = jsQR(imageData.data, width, height, { inversionAttempts: 'attemptBoth' })
    const value = decoded?.data?.trim()
    if (!value) {
      throw new Error('QR-код не найден на изображении.')
    }
    return value
  } finally {
    URL.revokeObjectURL(url)
  }
}
