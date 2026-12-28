import type { ServerView } from '@/lib/types'

export function formatVer(v: string): string {
  return v.startsWith('0.') ? `v${v} Beta` : `v${v}`
}

export function splitUniqueTokens(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(/[\n,;]+/)
        .map((s) => s.trim())
        .filter(Boolean),
    ),
  )
}

export function validatePort(
  raw: string,
  otherPort: number,
): { ok: true; value: number } | { ok: false; error: string } {
  const trimmed = raw.trim()
  if (!/^\d+$/.test(trimmed)) {
    return { ok: false, error: 'Порт должен быть целым числом 1–65535.' }
  }
  const parsed = Number(trimmed)
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
    return { ok: false, error: 'Порт должен быть в диапазоне 1–65535.' }
  }
  if (parsed === otherPort) {
    return { ok: false, error: 'SOCKS5 и HTTP порты не могут совпадать.' }
  }
  return { ok: true, value: parsed }
}

export function validateMtu(
  raw: string,
): { ok: true; value: number } | { ok: false; error: string } {
  const trimmed = raw.trim()
  if (!/^\d+$/.test(trimmed)) {
    return { ok: false, error: 'MTU должен быть числом 576–65535.' }
  }
  const parsed = Number(trimmed)
  if (!Number.isInteger(parsed) || parsed < 576 || parsed > 65535) {
    return { ok: false, error: 'MTU должен быть в диапазоне 576–65535.' }
  }
  return { ok: true, value: parsed }
}

export function validateTunName(
  raw: string,
): { ok: true; value: string } | { ok: false; error: string } {
  const trimmed = raw.trim()
  if (!/^[A-Za-z0-9_-]{1,32}$/.test(trimmed)) {
    return { ok: false, error: 'Имя адаптера: 1–32 символа (латиница, цифры, - или _).' }
  }
  return { ok: true, value: trimmed }
}

const ALLOWED_DNS_SCHEMES = new Set(['https:', 'h2c:', 'tcp:', 'udp:'])

export function validateDnsValue(
  raw: string,
): { ok: true; value: string } | { ok: false; error: string } {
  const trimmed = raw.trim()
  if (!trimmed || /\s/.test(trimmed)) {
    return { ok: false, error: 'Укажите IP, хост или https://-адрес DoH без пробелов.' }
  }
  const hasScheme = trimmed.includes('://')
  // Support bare IPv6 DNS addresses (e.g. `2606:4700:4700::1111` or `[2606:4700:4700::1111]`).
  const isBracketedIpv6 =
    !hasScheme && trimmed.startsWith('[') && trimmed.endsWith(']') && trimmed.includes(':')
  const isBareIpv6 =
    !hasScheme &&
    !trimmed.startsWith('[') &&
    trimmed.indexOf(':') !== trimmed.lastIndexOf(':') &&
    /^[0-9a-fA-F:.]+$/.test(trimmed)
  if (
    !hasScheme &&
    !isBracketedIpv6 &&
    !isBareIpv6 &&
    (/[:/\\@?#]/.test(trimmed) ||
      trimmed.toLowerCase() === 'localhost' ||
      trimmed.toLowerCase() === 'fakedns')
  ) {
    return {
      ok: false,
      error: 'Укажите IP, домен или полный URL со схемой (например, udp://77.88.8.8:5353 или https://1.1.1.1/dns-query).',
    }
  }
  const candidate = hasScheme ? trimmed : isBareIpv6 ? `https://[${trimmed}]` : `https://${trimmed}`
  let parsed: URL
  try {
    parsed = new URL(candidate)
  } catch {
    return { ok: false, error: 'Некорректный адрес DNS (проверьте хост и порт).' }
  }
  if (hasScheme && !ALLOWED_DNS_SCHEMES.has(parsed.protocol.toLowerCase())) {
    return {
      ok: false,
      error: 'Допустимы IP, домен или https:// / h2c:// / tcp:// / udp:// (без +local).',
    }
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase()
  if (!host || host === 'localhost' || host === 'fakedns') {
    return { ok: false, error: 'Укажите IP-адрес или внешний домен DNS-сервера.' }
  }
  return { ok: true, value: trimmed }
}

export function validateLanAuth(
  userRaw: string,
  passRaw: string,
  hasExistingPass = false,
): { ok: true; user: string; pass: string } | { ok: false; error: string } {
  const user = userRaw.trim()
  const hasUser = user.length > 0
  const hasPass = passRaw.length > 0
  if (hasUser && !hasPass && !hasExistingPass) {
    return {
      ok: false,
      error: 'Заполните и логин, и пароль LAN, либо оставьте оба поля пустыми.',
    }
  }
  if (!hasUser && hasPass) {
    return {
      ok: false,
      error: 'Заполните и логин, и пароль LAN, либо оставьте оба поля пустыми.',
    }
  }
  if (new TextEncoder().encode(user).length > 255 || new TextEncoder().encode(passRaw).length > 255) {
    return {
      ok: false,
      error: 'Логин и пароль LAN не должны превышать 255 байт.',
    }
  }
  if (passRaw.startsWith('dpapi:')) {
    return {
      ok: false,
      error: 'Пароль LAN не может начинаться со служебного префикса «dpapi:».',
    }
  }
  return { ok: true, user, pass: hasUser ? passRaw : '' }
}

export function pickFastestServer(servers: ServerView[]): ServerView | null {
  let best: ServerView | null = null
  for (const srv of servers) {
    if (srv.pingMs === null || srv.pingMs < 0) continue
    if (!best || (best.pingMs !== null && srv.pingMs < best.pingMs)) {
      best = srv
    }
  }
  return best
}

export const COMPAT_SUBSCRIPTION_UA = 'v2rayNG/1.9.10'

const LOG_DOMAIN_PATTERNS: RegExp[] = [
  /\b(?:tcp|udp):([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+):\d+\b/,
  /\bsniffed domain:\s*([a-zA-Z0-9.-]+)/i,
  /\b(?:for\s+)?domain\s+([a-zA-Z0-9.-]+)/i,
  /\b(?:got answer:|cache HIT)\s+([a-zA-Z0-9.-]+?)\.?(?:\s|->|$)/i,
]

function isRoutableDomain(candidate: string): boolean {
  const host = candidate.replace(/\.+$/, '').toLowerCase()
  if (host.length < 4 || host.length > 253 || !host.includes('.')) return false
  if (
    host === 'localhost' ||
    host.endsWith('.local') ||
    host.endsWith('.localhost') ||
    host.endsWith('.internal') ||
    host.endsWith('.lan') ||
    host.endsWith('.arpa')
  ) {
    return false
  }
  const labels = host.split('.')
  const tld = labels[labels.length - 1]
  // Require alphabetic TLD so IPv4 literals and version strings (e.g. 26.11.9) are excluded.
  if (!/^[a-z]{2,24}$/.test(tld)) return false
  return labels.every((l) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l))
}

export function extractDomainFromLog(message: string): string | null {
  for (const rx of LOG_DOMAIN_PATTERNS) {
    const m = rx.exec(message)
    if (m?.[1]) {
      const cleaned = m[1].replace(/\.+$/, '').toLowerCase()
      if (isRoutableDomain(cleaned)) return cleaned
    }
  }
  return null
}

export function filterAndSortServers(
  servers: ServerView[],
  subscriptionFilter: string,
  query: string,
  sortByPing: boolean,
): ServerView[] {
  const q = query.trim().toLowerCase()
  const filtered = servers.filter((s) => {
    if (subscriptionFilter === 'manual' && s.subscriptionId !== null) return false
    if (
      subscriptionFilter !== 'all' &&
      subscriptionFilter !== 'manual' &&
      s.subscriptionId !== subscriptionFilter
    ) {
      return false
    }
    if (!q) return true
    return (
      s.name.toLowerCase().includes(q) ||
      s.address.toLowerCase().includes(q) ||
      s.protocol.toLowerCase().includes(q) ||
      s.security.toLowerCase().includes(q) ||
      s.transport.toLowerCase().includes(q)
    )
  })
  if (!sortByPing) return filtered
  return [...filtered].sort((a, b) => {
    const rank = (p: number | null) => (p === null ? 2 : p < 0 ? 1 : 0)
    const ra = rank(a.pingMs)
    const rb = rank(b.pingMs)
    if (ra !== rb) return ra - rb
    if (ra === 0 && a.pingMs !== null && b.pingMs !== null) {
      return a.pingMs - b.pingMs
    }
    return 0
  })
}
