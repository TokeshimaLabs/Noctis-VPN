import { describe, expect, it } from 'vitest'
import { formatBytes, formatDuration, formatExpireDate, formatSpeed } from '@/lib/format'
import {
  MAX_LIVE_LOGS,
  SPARKLINE_POINTS,
  clearLogsStore,
  getLogsSnapshot,
  getTrafficSnapshot,
  pushLogEntry,
  pushTrafficSample,
  resetTrafficStore,
  seedLogsStore,
  seedTrafficStore,
} from '@/lib/liveStore'
import type { ServerView } from '@/lib/types'
import {
  extractDomainFromLog,
  filterAndSortServers,
  formatVer,
  pickFastestServer,
  splitUniqueTokens,
  validateDnsValue,
  validateLanAuth,
  validateMtu,
  validatePort,
  validateTunName,
} from '@/lib/validators'

const makeServer = (overrides: Partial<ServerView>): ServerView => ({
  id: 's1',
  name: 'DE Node',
  protocol: 'VLESS',
  security: 'REALITY',
  transport: 'TCP',
  address: '1.2.3.4',
  port: 443,
  pingMs: null,
  subscriptionId: null,
  allowInsecure: false,
  ...overrides,
})

describe('format helpers', () => {
  it('formats bytes and speeds cleanly across units', () => {
    expect(formatBytes(0)).toBe('0 B')
    expect(formatBytes(-5)).toBe('0 B')
    expect(formatBytes(1536)).toBe('1.5 KB')
    expect(formatBytes(1024 * 1024 * 250)).toBe('250 MB')
    expect(formatSpeed(0)).toBe('0 KB/s')
    expect(formatSpeed(512)).toBe('512 B/s')
    expect(formatSpeed(2048)).toBe('2.0 KB/s')
    expect(formatSpeed(2 * 1024 * 1024)).toBe('2.0 MB/s')
  })

  it('formats session duration and Beta version tags', () => {
    expect(formatDuration(100, 3761)).toBe('01:01:01')
    expect(formatDuration(null, 500)).toBe('00:00:00')
    expect(formatDuration(600, 500)).toBe('00:00:00')
    expect(formatVer('0.4.1')).toBe('v0.4.1 Beta')
    expect(formatVer('1.0.0')).toBe('v1.0.0')
    expect(formatExpireDate(null)).toBeNull()
    expect(formatExpireDate(1e16)).toBeNull()
    expect(formatExpireDate(1800000000)).toBeTruthy()
  })
})

describe('settings validators', () => {
  it('validates SOCKS/HTTP ports and rejects duplicates or out-of-range values', () => {
    expect(validatePort('10808', 10809)).toEqual({ ok: true, value: 10808 })
    expect(validatePort(' 65535 ', 10809)).toEqual({ ok: true, value: 65535 })
    expect(validatePort('10809', 10809).ok).toBe(false)
    expect(validatePort('70000', 10809).ok).toBe(false)
    expect(validatePort('0', 10809).ok).toBe(false)
    expect(validatePort('-1', 10809).ok).toBe(false)
    expect(validatePort('1080a', 10809).ok).toBe(false)
  })

  it('validates TUN MTU and adapter name', () => {
    expect(validateMtu('576')).toEqual({ ok: true, value: 576 })
    expect(validateMtu('1500')).toEqual({ ok: true, value: 1500 })
    expect(validateMtu('575').ok).toBe(false)
    expect(validateMtu('65536').ok).toBe(false)

    expect(validateTunName('noctis_0-tun')).toEqual({ ok: true, value: 'noctis_0-tun' })
    expect(validateTunName('').ok).toBe(false)
    expect(validateTunName('bad name!').ok).toBe(false)
    expect(validateTunName('a'.repeat(33)).ok).toBe(false)
  })

  it('validates DNS servers across IP, DoH, TCP, UDP, and rejects unsupported schemes or spaces', () => {
    expect(validateDnsValue('https://1.1.1.1/dns-query')).toEqual({
      ok: true,
      value: 'https://1.1.1.1/dns-query',
    })
    expect(validateDnsValue('tcp://1.1.1.1:53')).toEqual({ ok: true, value: 'tcp://1.1.1.1:53' })
    expect(validateDnsValue('tls://dns.google').ok).toBe(false)
    expect(validateDnsValue('quic://dns.adguard-dns.com').ok).toBe(false)
    expect(validateDnsValue('77.88.8.8')).toEqual({ ok: true, value: '77.88.8.8' })
    expect(validateDnsValue('[2606:4700:4700::1111]')).toEqual({
      ok: true,
      value: '[2606:4700:4700::1111]',
    })
    expect(validateDnsValue('2606:4700:4700::1111')).toEqual({
      ok: true,
      value: '2606:4700:4700::1111',
    })
    expect(validateDnsValue('::ffff:1.1.1.1')).toEqual({
      ok: true,
      value: '::ffff:1.1.1.1',
    })
    expect(validateDnsValue('udp://77.88.8.8:5353')).toEqual({
      ok: true,
      value: 'udp://77.88.8.8:5353',
    })
    expect(validateDnsValue('http://1.1.1.1/dns-query').ok).toBe(false)
    expect(validateDnsValue('https+local://1.1.1.1/dns-query').ok).toBe(false)
    expect(validateDnsValue('77.88.8.8:5353').ok).toBe(false)
    expect(validateDnsValue('1.1.1.1/dns-query').ok).toBe(false)
    expect(validateDnsValue('user@1.1.1.1').ok).toBe(false)
    expect(validateDnsValue('1.1.1.1\\foo').ok).toBe(false)
    expect(validateDnsValue('localhost').ok).toBe(false)
    expect(validateDnsValue('fakedns').ok).toBe(false)
    expect(validateDnsValue('https://').ok).toBe(false)
    expect(validateDnsValue('1.1.1.1:99999').ok).toBe(false)
    expect(validateDnsValue('dns.google:abc').ok).toBe(false)
    expect(validateDnsValue('1.1.1.1 8.8.8.8').ok).toBe(false)
    expect(validateDnsValue('   ').ok).toBe(false)
  })

  it('requires LAN auth user and password to be paired', () => {
    expect(validateLanAuth('', '')).toEqual({ ok: true, user: '', pass: '' })
    expect(validateLanAuth(' user ', 'pass')).toEqual({ ok: true, user: 'user', pass: 'pass' })
    expect(validateLanAuth('user', '').ok).toBe(false)
    expect(validateLanAuth('', 'pass').ok).toBe(false)
    expect(validateLanAuth('   ', 'pass').ok).toBe(false)
    expect(validateLanAuth('user', 'dpapi:v1:abc').ok).toBe(false)
  })
})

describe('server filtering, sorting, and token splitting', () => {
  it('splits unique rule tokens across newlines, commas, and semicolons', () => {
    expect(splitUniqueTokens('a.com, b.com;\na.com,  c.com ')).toEqual(['a.com', 'b.com', 'c.com'])
    expect(splitUniqueTokens(' , ; \n ')).toEqual([])
  })

  it('picks fastest reachable server ignoring timeouts and untested nodes', () => {
    const list = [
      makeServer({ id: 'untested', pingMs: null }),
      makeServer({ id: 'slow', pingMs: 240 }),
      makeServer({ id: 'dead', pingMs: -1 }),
      makeServer({ id: 'fast', pingMs: 38 }),
    ]
    expect(pickFastestServer(list)?.id).toBe('fast')
    expect(pickFastestServer([makeServer({ id: 'zero', pingMs: 0 }), list[3]])?.id).toBe('zero')
    expect(pickFastestServer([list[0], list[2]])).toBeNull()
  })

  it('filters by subscription/manual/search query and sorts live before timeout before untested', () => {
    const list = [
      makeServer({ id: 'untested', name: 'Untested JP', protocol: 'Trojan', pingMs: null }),
      makeServer({ id: 'slow', name: 'Slow NL', address: 'nl.example.com', pingMs: 240, subscriptionId: 'sub1' }),
      makeServer({ id: 'dead', name: 'Dead US', pingMs: -1, subscriptionId: 'sub1' }),
      makeServer({ id: 'fast', name: 'Fast DE', transport: 'XHTTP', pingMs: 38, subscriptionId: 'sub1' }),
    ]

    expect(filterAndSortServers(list, 'all', '', true).map((s) => s.id)).toEqual([
      'fast',
      'slow',
      'dead',
      'untested',
    ])
    expect(filterAndSortServers(list, 'manual', '', false).map((s) => s.id)).toEqual(['untested'])
    expect(filterAndSortServers(list, 'sub1', 'nl.example', false).map((s) => s.id)).toEqual([
      'slow',
    ])
    expect(filterAndSortServers(list, 'all', 'xhttp', false).map((s) => s.id)).toEqual(['fast'])
  })

  it('extracts routable domains from Xray logs while ignoring IPs, versions, and localhost', () => {
    expect(
      extractDomainFromLog('from 127.0.0.1:50123 accepted tcp:www.youtube.com:443 [socks-in -> proxy]'),
    ).toBe('www.youtube.com')
    expect(
      extractDomainFromLog('app/dns: domain api.openai.com will use DNS in order: [DOH//1.1.1.1]'),
    ).toBe('api.openai.com')
    expect(
      extractDomainFromLog('app/dns: FakeDNS got answer: queuev4.vk.ru -> [[198.18.0.5]]'),
    ).toBe('queuev4.vk.ru')
    expect(extractDomainFromLog('app/dispatcher: sniffed domain: discord.gg')).toBe('discord.gg')
    expect(extractDomainFromLog('accepted tcp:127.0.0.1:443 [direct]')).toBeNull()
    expect(extractDomainFromLog('Noctis v0.4.1 · Xray v26.11.9 started')).toBeNull()
    expect(extractDomainFromLog('dial udp:localhost:53 failed')).toBeNull()
  })
})

describe('liveStore (traffic & logs external store)', () => {
  it('preserves rolling traffic history across subscribers and resets cleanly', () => {
    seedTrafficStore({ upBps: 0, downBps: 0, totalUp: 0, totalDown: 0 })
    pushTrafficSample({ upBps: 100, downBps: 900, totalUp: 100, totalDown: 900 })
    pushTrafficSample({ upBps: 500, downBps: 1500, totalUp: 600, totalDown: 2400 })

    const snap = getTrafficSnapshot()
    expect(snap.traffic.totalDown).toBe(2400)
    expect(snap.speedHistory).toHaveLength(SPARKLINE_POINTS)
    expect(snap.speedHistory.slice(-2)).toEqual([1000, 2000])

    resetTrafficStore()
    expect(getTrafficSnapshot().traffic.totalDown).toBe(0)
    expect(getTrafficSnapshot().speedHistory.every((v) => v === 0)).toBe(true)
  })

  it('caps live logs ring buffer at MAX_LIVE_LOGS entries', () => {
    clearLogsStore()
    seedLogsStore(
      Array.from({ length: MAX_LIVE_LOGS + 25 }, (_, i) => ({
        id: i + 1,
        ts: 1700000000 + i,
        level: 'INFO',
        message: `msg-${i + 1}`,
      })),
    )
    expect(getLogsSnapshot()).toHaveLength(MAX_LIVE_LOGS)
    expect(getLogsSnapshot()[0]?.id).toBe(26)

    pushLogEntry({ id: 9999, ts: 1700009999, level: 'DEBUG', message: 'latest' })
    expect(getLogsSnapshot()).toHaveLength(MAX_LIVE_LOGS)
    expect(getLogsSnapshot()[MAX_LIVE_LOGS - 1]?.id).toBe(9999)
    clearLogsStore()
    expect(getLogsSnapshot()).toHaveLength(0)
  })
})
