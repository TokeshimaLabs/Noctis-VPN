export type ProxyMode = 'system' | 'tun' | 'manual'
export type ThemeMode = 'dark' | 'light' | 'system'
export type RuleAction = 'proxy' | 'direct' | 'block'
export type DomainStrategy = 'IPIfNonMatch' | 'AsIs' | 'IPOnDemand'
export type GeoSource = 'v2fly' | 'ru-blocked'

export interface ServerView {
  id: string
  name: string
  protocol: string
  security: string
  transport: string
  address: string
  port: number
  /** Real Delay in ms; -1 means probe failed/timed out, null means not tested. */
  pingMs: number | null
  subscriptionId: string | null
  allowInsecure: boolean
}

export interface SubscriptionView {
  id: string
  name: string
  host: string
  viaTunnel: boolean
  userAgent: string
  upload: number | null
  download: number | null
  total: number | null
  expire: number | null
  updateIntervalHours: number | null
  updatedAt: number | null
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

export interface Preferences {
  theme: ThemeMode
  proxyMode: ProxyMode
  socksPort: number
  httpPort: number
  allowLan: boolean
  lanUser: string
  lanPass: string
  muxEnabled: boolean
  tlsFragment: boolean
  tunMtu: number
  tunName: string
  tunWfpBlockLeak: boolean
  tunAutoElevate: boolean
  killSwitch: boolean
  autostart: boolean
  autoConnectOnStart: boolean
  autoReconnectNetwork: boolean
  autoFailover: boolean
  autoUpdateSubscriptions: boolean
  autoUpdateGeo: boolean
  minimizeToTray: boolean
  autoCheckUpdates: boolean
  debugMode: boolean
  geoSource: GeoSource
  activePresetId: string
  dns: DnsSettings
  presets: RoutingPreset[]
}

export interface AppInfo {
  version: string
  xrayVersion: string
  xrayPinnedVersion: string
  xrayIsCustom: boolean
  xrayNeedsElevation: boolean
  isPortable: boolean
  isProtectedInstall: boolean
  roamingConfigExists: boolean
  isElevated: boolean
  dataDir: string
  startupWarning: string | null
  uacSafetyWarning: string | null
  readOnly: boolean
  sessionProxyModeOverride?: boolean
  lanPassConfigured?: boolean
}

export interface ConnectionStatus {
  connected: boolean
  serverId: string | null
  serverName: string | null
  proxyMode: string
  startedAt: number | null
  killSwitchActive: boolean
  degraded?: boolean
  needsElevatedTaskRemoval?: boolean
  error: string | null
}

export interface TrafficStats {
  upBps: number
  downBps: number
  totalUp: number
  totalDown: number
}

export interface LogEntry {
  id: number
  ts: number
  level: string
  message: string
}

export interface GeoTagIssue {
  ruleId: string
  ruleName: string
  tag: string
}

export interface ProcessCandidate {
  kind: 'app' | 'service'
  displayName: string
  exeName: string
  fullPath: string
  matchName: string
  matchFolder: string | null
  pid: number | null
  unsupportedSvchost: boolean
}

export interface PresetGeoReport {
  presetId: string
  presetName: string
  issues: GeoTagIssue[]
}

export interface GeoUpdateResponse {
  source: string
  geositeCount: number
  geoipCount: number
  presetReports: PresetGeoReport[]
}

export interface XrayUpdateResponse {
  updated: boolean
  version: string
  pinnedVersion: string
  isCustom: boolean
  message: string
  connection: ConnectionStatus | null
}

export interface BootstrapState {
  info: AppInfo
  prefs: Preferences
  servers: ServerView[]
  subscriptions: SubscriptionView[]
  activeServerId: string | null
  connection: ConnectionStatus
  traffic: TrafficStats
  logs: LogEntry[]
  skippedServers?: number
}

export interface ImportResponse {
  servers: ServerView[]
  subscriptions: SubscriptionView[]
  activeServerId: string | null
  importedCount: number
  subscriptionsCount: number
  warning: string | null
  errors: string[]
}

export interface DeleteServerResponse {
  servers: ServerView[]
  activeServerId: string | null
  connection: ConnectionStatus
}

export interface SubscriptionMutationResponse {
  subscriptions: SubscriptionView[]
  servers: ServerView[]
  activeServerId: string | null
  importedCount: number
  warning: string | null
  errors: string[]
  connection: ConnectionStatus | null
}

export interface DiagnosticsFileEntry {
  name: string
  description: string
  sizeBytes: number
}

export interface DiagnosticsPreview {
  files: DiagnosticsFileEntry[]
  totalSizeBytes: number
  debugEnabled: boolean
  warning: string
  suggestedPath: string
}

export interface DiagnosticsExportResult {
  path: string
  sizeBytes: number
  fileCount: number
}

export interface BackupExportResult {
  path: string
  sizeBytes: number
}

export interface ExportedServerUri {
  uri: string
  warning: string | null
}

export interface UpdateProgress {
  downloaded: number
  total: number | null
}

export interface SubscriptionsUpdatedPayload {
  subscriptions: SubscriptionView[]
  servers: ServerView[]
  activeServerId: string | null
}

export interface XrayCheckResponse {
  currentVersion: string
  latestVersion: string
  updateAvailable: boolean
  isCustom: boolean
  pinnedVersion: string
  canInstall: boolean
  needsElevation: boolean
  message: string
}

export interface UpdateCheckResult {
  currentVersion: string
  latestVersion: string | null
  updateAvailable: boolean
  isPortable: boolean
  canAutoInstall: boolean
  releaseUrl: string
  downloadUrl: string | null
  releaseNotes: string | null
  message: string | null
}
