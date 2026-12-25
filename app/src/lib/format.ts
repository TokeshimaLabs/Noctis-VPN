export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let val = bytes
  let idx = 0
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx += 1
  }
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`
}

export function formatSpeed(bps: number): string {
  if (!Number.isFinite(bps) || bps <= 0) return '0 KB/s'
  if (bps < 1024) return `${bps.toFixed(0)} B/s`
  const kbps = bps / 1024
  if (kbps < 1024) return `${kbps >= 100 ? kbps.toFixed(0) : kbps.toFixed(1)} KB/s`
  const mbps = kbps / 1024
  return `${mbps.toFixed(1)} MB/s`
}

export function formatDuration(startedAtSec: number | null, nowSec: number): string {
  if (!startedAtSec || nowSec < startedAtSec) return '00:00:00'
  const total = Math.floor(nowSec - startedAtSec)
  const h = Math.floor(total / 3600)
  const m = Math.floor((total % 3600) / 60)
  const s = total % 60
  return [h, m, s].map((v) => String(v).padStart(2, '0')).join(':')
}

const LOG_TIME_FORMATTER = new Intl.DateTimeFormat('ru-RU', {
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hour12: false,
})

export function formatLogTime(tsSec: number): string {
  return LOG_TIME_FORMATTER.format(tsSec * 1000)
}

export function formatExpireDate(tsSec: number | null): string | null {
  if (!tsSec || !Number.isFinite(tsSec)) return null
  const d = new Date(tsSec * 1000)
  return Number.isNaN(d.getTime()) ? null : d.toLocaleDateString('ru-RU')
}
