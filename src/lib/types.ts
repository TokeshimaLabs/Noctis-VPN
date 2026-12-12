export type ProxyMode = 'system' | 'tun' | 'manual'
export type ThemeMode = 'dark' | 'light' | 'system'
export type RuleAction = 'proxy' | 'direct' | 'block'
export type DomainStrategy = 'IPIfNonMatch' | 'AsIs' | 'IPOnDemand'
export type GeoSource = 'v2fly' | 'ru-blocked'

export interface ServerProfile {
  id: string
  name: string
  protocol: string
  security: string
  address: string
  port: number
  meta: string
  pingMs: number | null
}

export interface RoutingRule {
  id: string
  name: string
  action: RuleAction
  enabled: boolean
  domains: string[]
  ips: string[]
  processes: string[]
}

export interface RoutingPreset {
  id: string
  name: string
  description: string
  builtin: boolean
  domainStrategy: DomainStrategy
  defaultOutbound: 'proxy' | 'direct'
  rules: RoutingRule[]
}

export interface DnsSettings {
  remoteDns: string
  directDns: string
  fakeIp: boolean
}

export interface NoctisSettings {
  schemaVersion: number
  theme: ThemeMode
  proxyMode: ProxyMode
  socksPort: number
  httpPort: number
  allowLan: boolean
  muxEnabled: boolean
  tlsFragment: boolean
  tunMtu: number
  tunName: string
  tunWfpBlockLeak: boolean
  tunAutoElevate: boolean
  killSwitch: boolean
  autostart: boolean
  minimizeToTray: boolean
  autoCheckUpdates: boolean
  debugMode: boolean
  geoSource: GeoSource
  activeServerId: string | null
  activePresetId: string
  dns: DnsSettings
  servers: ServerProfile[]
  presets: RoutingPreset[]
}

export interface AppInfo {
  version: string
  xrayVersion: string
  isPortable: boolean
  dataDir: string
  startupWarning: string | null
  readOnlyNewerSchema: boolean
}
