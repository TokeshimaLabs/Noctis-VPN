import type { AppInfo, NoctisSettings } from '@/lib/types'

export const DEFAULT_SETTINGS: NoctisSettings = {
  schemaVersion: 1,
  theme: 'dark',
  proxyMode: 'system',
  socksPort: 10808,
  httpPort: 10809,
  allowLan: false,
  muxEnabled: false,
  tlsFragment: false,
  tunMtu: 1500,
  tunName: 'noctis0',
  tunWfpBlockLeak: true,
  tunAutoElevate: false,
  killSwitch: false,
  autostart: false,
  minimizeToTray: true,
  autoCheckUpdates: true,
  debugMode: false,
  geoSource: 'v2fly',
  activeServerId: null,
  activePresetId: 'bypass-ru',
  dns: {
    remoteDns: 'https://1.1.1.1/dns-query',
    directDns: '77.88.8.8',
    fakeIp: true,
  },
  servers: [],
  presets: [
    {
      id: 'bypass-ru',
      name: 'Обход локальных и RU',
      description: 'Локальная сеть и .ru напрямую, остальное через VPN.',
      builtin: true,
      domainStrategy: 'IPIfNonMatch',
      defaultOutbound: 'proxy',
      rules: [
        {
          id: 'r-ads',
          name: 'Блокировка рекламы',
          action: 'block',
          enabled: true,
          domains: ['geosite:category-ads-all'],
          ips: [],
          processes: [],
        },
        {
          id: 'r-lan',
          name: 'Локальная сеть',
          action: 'direct',
          enabled: true,
          domains: ['geosite:private'],
          ips: ['geoip:private'],
          processes: [],
        },
        {
          id: 'r-ru',
          name: 'Прямые RU-домены',
          action: 'direct',
          enabled: true,
          domains: ['geosite:category-ru'],
          ips: ['geoip:ru'],
          processes: [],
        },
      ],
    },
    {
      id: 'global',
      name: 'Весь трафик (Global)',
      description: 'Все подключения идут через выбранный сервер.',
      builtin: true,
      domainStrategy: 'AsIs',
      defaultOutbound: 'proxy',
      rules: [
        {
          id: 'g-lan',
          name: 'Локальные адреса LAN',
          action: 'direct',
          enabled: true,
          domains: [],
          ips: ['geoip:private'],
          processes: [],
        },
      ],
    },
  ],
}

function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window
}

export async function loadSettings(): Promise<NoctisSettings> {
  if (!isTauriRuntime()) return DEFAULT_SETTINGS
  const { invoke } = await import('@tauri-apps/api/core')
  return invoke<NoctisSettings>('get_settings')
}

export async function saveSettings(settings: NoctisSettings): Promise<void> {
  if (!isTauriRuntime()) return
  const { invoke } = await import('@tauri-apps/api/core')
  await invoke('save_settings', { settings })
}

export async function loadAppInfo(): Promise<AppInfo> {
  if (!isTauriRuntime()) {
    return {
      version: '0.1.1',
      xrayVersion: 'v26.11.9',
      isPortable: false,
      dataDir: '%APPDATA%\\Noctis',
      startupWarning: null,
      readOnlyNewerSchema: false,
    }
  }
  const { invoke } = await import('@tauri-apps/api/core')
  return invoke<AppInfo>('get_app_info')
}
