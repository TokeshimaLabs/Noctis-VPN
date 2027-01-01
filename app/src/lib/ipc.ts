import type {
  BackupExportResult,
  BootstrapState,
  ConnectionStatus,
  DeleteServerResponse,
  DiagnosticsExportResult,
  DiagnosticsPreview,
  ExportedServerUri,
  GeoTagIssue,
  GeoUpdateResponse,
  ImportResponse,
  LogEntry,
  Preferences,
  ProcessCandidate,
  ServerView,
  SubscriptionMutationResponse,
  SubscriptionsUpdatedPayload,
  SubscriptionView,
  TrafficStats,
  UpdateCheckResult,
  UpdateProgress,
  XrayCheckResponse,
  XrayUpdateResponse,
} from '@/lib/types'

export const DEFAULT_PREFS: Preferences = {
  theme: 'dark',
  proxyMode: 'system',
  socksPort: 10808,
  httpPort: 10809,
  allowLan: false,
  lanUser: '',
  lanPass: '',
  muxEnabled: false,
  tlsFragment: false,
  tunMtu: 1500,
  tunName: 'noctis0',
  tunWfpBlockLeak: true,
  tunAutoElevate: false,
  killSwitch: false,
  autostart: false,
  autoConnectOnStart: false,
  autoReconnectNetwork: true,
  autoFailover: false,
  autoUpdateSubscriptions: true,
  autoUpdateGeo: true,
  minimizeToTray: true,
  autoCheckUpdates: true,
  debugMode: false,
  geoSource: 'v2fly',
  activePresetId: 'bypass-ru',
  dns: {
    remoteDns: '1.1.1.1',
    directDns: '77.88.8.8',
    fakeIp: true,
  },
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

export const EMPTY_CONNECTION: ConnectionStatus = {
  connected: false,
  serverId: null,
  serverName: null,
  proxyMode: 'system',
  startedAt: null,
  killSwitchActive: false,
  error: null,
}

export const EMPTY_TRAFFIC: TrafficStats = {
  upBps: 0,
  downBps: 0,
  totalUp: 0,
  totalDown: 0,
}

function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window
}

type TauriInvoke = <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>
let cachedInvoke: TauriInvoke | null = null
if (isTauriRuntime()) {
  void import('@tauri-apps/api/core')
    .then((m) => {
      cachedInvoke = m.invoke
    })
    .catch(() => {})
}

async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (cachedInvoke) {
    return cachedInvoke<T>(cmd, args)
  }
  const { invoke } = await import('@tauri-apps/api/core')
  cachedInvoke = invoke
  return invoke<T>(cmd, args)
}

export async function getBootstrapState(): Promise<BootstrapState> {
  if (!isTauriRuntime()) {
    return {
      info: {
        version: __APP_VERSION__,
        xrayVersion: __XRAY_PINNED__,
        xrayPinnedVersion: __XRAY_PINNED__,
        xrayIsCustom: false,
        xrayNeedsElevation: false,
        isPortable: false,
        isProtectedInstall: false,
        roamingConfigExists: false,
        isElevated: false,
        dataDir: '%APPDATA%\\Noctis',
        startupWarning: null,
        uacSafetyWarning: null,
        readOnly: false,
        sessionProxyModeOverride: false,
        lanPassConfigured: false,
      },
      prefs: DEFAULT_PREFS,
      servers: [],
      subscriptions: [],
      activeServerId: null,
      connection: EMPTY_CONNECTION,
      traffic: EMPTY_TRAFFIC,
      logs: [],
    }
  }
  return call<BootstrapState>('get_bootstrap_state')
}

export async function savePreferences(
  prefs: Preferences,
  commitProxyMode = false,
): Promise<ConnectionStatus> {
  if (!isTauriRuntime()) return EMPTY_CONNECTION
  return call<ConnectionStatus>('save_preferences', { prefs, commitProxyMode })
}

export async function selectServer(id: string): Promise<ConnectionStatus> {
  if (!isTauriRuntime()) return EMPTY_CONNECTION
  return call<ConnectionStatus>('select_server', { id })
}

export async function exportServerUri(id: string): Promise<ExportedServerUri> {
  if (!isTauriRuntime()) {
    throw new Error('Экспорт профиля доступен только в десктопном приложении Noctis.')
  }
  return call<ExportedServerUri>('export_server_uri', { id })
}

export async function resetNetworkState(): Promise<ConnectionStatus> {
  if (!isTauriRuntime()) return EMPTY_CONNECTION
  return call<ConnectionStatus>('reset_network_state')
}

export async function importConfigs(raw: string): Promise<ImportResponse> {
  if (!isTauriRuntime()) {
    throw new Error('Импорт доступен только в десктопном приложении Noctis.')
  }
  return call<ImportResponse>('import_configs', { raw })
}

export async function deleteServer(id: string): Promise<DeleteServerResponse> {
  if (!isTauriRuntime()) {
    return { servers: [], activeServerId: null, connection: EMPTY_CONNECTION }
  }
  return call<DeleteServerResponse>('delete_server', { id })
}

export async function addSubscription(
  name: string,
  url: string,
  viaTunnel: boolean,
  userAgent?: string,
): Promise<SubscriptionMutationResponse> {
  if (!isTauriRuntime()) {
    throw new Error('Подписки доступны только в десктопном приложении Noctis.')
  }
  return call<SubscriptionMutationResponse>('add_subscription', {
    name,
    url,
    viaTunnel,
    userAgent: userAgent?.trim() ? userAgent.trim() : null,
  })
}

export async function refreshSubscription(id: string): Promise<SubscriptionMutationResponse> {
  if (!isTauriRuntime()) {
    throw new Error('Подписки доступны только в десктопном приложении Noctis.')
  }
  return call<SubscriptionMutationResponse>('refresh_subscription', { id })
}

export async function setSubscriptionViaTunnel(
  id: string,
  viaTunnel: boolean,
): Promise<SubscriptionView[]> {
  if (!isTauriRuntime()) return []
  return call<SubscriptionView[]>('set_subscription_via_tunnel', { id, viaTunnel })
}

export async function setSubscriptionUserAgent(
  id: string,
  userAgent: string,
): Promise<SubscriptionView[]> {
  if (!isTauriRuntime()) return []
  return call<SubscriptionView[]>('set_subscription_user_agent', { id, userAgent })
}

export async function deleteSubscription(id: string): Promise<SubscriptionMutationResponse> {
  if (!isTauriRuntime()) {
    return {
      subscriptions: [],
      servers: [],
      activeServerId: null,
      importedCount: 0,
      warning: null,
      errors: [],
      connection: null,
    }
  }
  return call<SubscriptionMutationResponse>('delete_subscription', { id })
}

export async function connectCore(): Promise<ConnectionStatus> {
  if (!isTauriRuntime()) {
    throw new Error('Запуск Xray доступен только в десктопном приложении Noctis.')
  }
  return call<ConnectionStatus>('connect')
}

export async function disconnectCore(): Promise<ConnectionStatus> {
  if (!isTauriRuntime()) return EMPTY_CONNECTION
  return call<ConnectionStatus>('disconnect')
}

export async function testAllDelays(): Promise<ServerView[]> {
  if (!isTauriRuntime()) return []
  return call<ServerView[]>('test_all_delays')
}

export async function validatePresetGeo(presetId: string): Promise<GeoTagIssue[]> {
  if (!isTauriRuntime()) return []
  return call<GeoTagIssue[]>('validate_preset_geo', { presetId })
}

export async function relaunchAsAdmin(activateTun: boolean): Promise<boolean> {
  if (!isTauriRuntime()) return false
  return call<boolean>('relaunch_as_admin', { activateTun })
}

export async function removeElevatedAutostartTask(): Promise<boolean> {
  if (!isTauriRuntime()) return true
  return call<boolean>('remove_elevated_autostart_task')
}

export async function listProcesses(): Promise<ProcessCandidate[]> {
  if (!isTauriRuntime()) return []
  return call<ProcessCandidate[]>('list_processes')
}

export async function updateGeoFiles(): Promise<GeoUpdateResponse> {
  if (!isTauriRuntime()) {
    throw new Error('Обновление geo-баз доступно только в десктопном приложении Noctis.')
  }
  return call<GeoUpdateResponse>('update_geo_files')
}

export async function checkXrayCoreUpdate(): Promise<XrayCheckResponse> {
  if (!isTauriRuntime()) {
    return {
      currentVersion: __XRAY_PINNED__,
      latestVersion: __XRAY_PINNED__,
      updateAvailable: false,
      isCustom: false,
      pinnedVersion: __XRAY_PINNED__,
      canInstall: true,
      needsElevation: false,
      message: `Установлена актуальная версия Xray-core (${__XRAY_PINNED__}).`,
    }
  }
  return call<XrayCheckResponse>('check_xray_core_update')
}

export async function updateXrayCore(): Promise<XrayUpdateResponse> {
  if (!isTauriRuntime()) {
    const nextMockVersion = `${__XRAY_PINNED__}-preview`
    return {
      updated: true,
      version: nextMockVersion,
      pinnedVersion: __XRAY_PINNED__,
      isCustom: true,
      message: `Превью: ядро Xray-core обновлено до ${nextMockVersion}.`,
      connection: null,
    }
  }
  return call<XrayUpdateResponse>('update_xray_core')
}

export async function resetXrayCore(): Promise<XrayUpdateResponse> {
  if (!isTauriRuntime()) {
    return {
      updated: true,
      version: __XRAY_PINNED__,
      pinnedVersion: __XRAY_PINNED__,
      isCustom: false,
      message: `Возвращено встроенное ядро Xray-core ${__XRAY_PINNED__}.`,
      connection: null,
    }
  }
  return call<XrayUpdateResponse>('reset_xray_core')
}

export async function clearCoreLogs(): Promise<void> {
  if (!isTauriRuntime()) return
  await call<void>('clear_logs')
}

export async function previewDiagnosticsArchive(): Promise<DiagnosticsPreview> {
  if (!isTauriRuntime()) {
    return {
      files: [
        {
          name: 'system-info.json',
          description: 'Параметры ОС, CPU/ОЗУ, версия Noctis и Xray-core',
          sizeBytes: 512,
        },
        {
          name: 'settings-redacted.json',
          description: 'Настройки, DNS и пресеты маршрутизации (секреты скрыты)',
          sizeBytes: 2048,
        },
        {
          name: 'noctis.log',
          description: 'Журнал работы Noctis и Xray-core (секреты, локальные IP и MAC скрыты)',
          sizeBytes: 1024,
        },
      ],
      totalSizeBytes: 3584,
      debugEnabled: false,
      warning:
        'Секреты (UUID, пароли, pbk, sid, SNI, адреса серверов, URL подписок, локальные IP, MAC и путь профиля Windows) маскируются автоматически. Внимание: при включённом режиме Debug файл noctis.log может содержать посещённые домены и разрешённые IP серверов, а в именах профилей подписок иногда встречаются логин или остаток трафика — проверьте архив перед отправкой.',
      suggestedPath: 'Desktop\\noctis-diagnostics-preview.zip',
    }
  }
  return call<DiagnosticsPreview>('preview_diagnostics_archive')
}

export async function exportDiagnosticsArchive(): Promise<DiagnosticsExportResult> {
  if (!isTauriRuntime()) {
    throw new Error('Экспорт архива диагностики доступен только в десктопном приложении Noctis.')
  }
  return call<DiagnosticsExportResult>('export_diagnostics_archive')
}

export async function revealDiagnosticsArchive(path: string): Promise<void> {
  if (!isTauriRuntime()) return
  await call<void>('reveal_diagnostics_archive', { path })
}

export async function exportEncryptedBackup(password: string): Promise<BackupExportResult> {
  if (!isTauriRuntime()) {
    throw new Error('Резервное копирование доступно только в десктопном приложении Noctis.')
  }
  return call<BackupExportResult>('export_encrypted_backup', { password })
}

export async function importEncryptedBackup(raw: string, password: string): Promise<BootstrapState> {
  if (!isTauriRuntime()) {
    throw new Error('Восстановление резервной копии доступно только в десктопном приложении Noctis.')
  }
  return call<BootstrapState>('import_encrypted_backup', { raw, password })
}

export async function copySecretToClipboard(text: string): Promise<void> {
  if (!isTauriRuntime()) {
    await navigator.clipboard.writeText(text)
    return
  }
  await call<void>('copy_secret_to_clipboard', { text })
}

export async function checkForUpdates(): Promise<UpdateCheckResult> {
  if (!isTauriRuntime()) {
    return {
      currentVersion: __APP_VERSION__,
      latestVersion: __APP_VERSION__,
      updateAvailable: false,
      isPortable: false,
      canAutoInstall: false,
      releaseUrl: 'https://github.com/TokeshimaLabs/Noctis-VPN/releases',
      downloadUrl: null,
      releaseNotes: null,
      message: 'Установлена актуальная версия Noctis.',
    }
  }
  return call<UpdateCheckResult>('check_for_updates')
}

export async function installAppUpdate(): Promise<void> {
  if (!isTauriRuntime()) return
  await call<void>('install_app_update')
}

export async function installAllUsers(): Promise<boolean> {
  if (!isTauriRuntime()) {
    throw new Error(
      'Установка для всех пользователей доступна только в десктопном приложении Noctis.',
    )
  }
  return call<boolean>('install_all_users')
}

export async function openReleasePage(url: string): Promise<void> {
  if (!isTauriRuntime()) return
  await call<void>('open_release_page', { url })
}

export async function subscribeCoreEvents(handlers: {
  onConnection: (status: ConnectionStatus) => void
  onTraffic: (stats: TrafficStats) => void
  onLog: (entry: LogEntry) => void
  onUpdateProgress: (progress: UpdateProgress) => void
  onSubscriptionsUpdated: (payload: SubscriptionsUpdatedPayload) => void
  onGeoUpdated?: () => void
  onStartupWarning?: (warning: string) => void
}): Promise<() => void> {
  if (!isTauriRuntime()) return () => {}
  const { listen } = await import('@tauri-apps/api/event')
  const unlisteners: (() => void)[] = []
  try {
    unlisteners.push(
      await listen<ConnectionStatus>('connection-state', (e) => handlers.onConnection(e.payload)),
    )
    unlisteners.push(
      await listen<TrafficStats>('xray-traffic', (e) => handlers.onTraffic(e.payload)),
    )
    unlisteners.push(await listen<LogEntry>('xray-log', (e) => handlers.onLog(e.payload)))
    unlisteners.push(
      await listen<UpdateProgress>('update-progress', (e) => handlers.onUpdateProgress(e.payload)),
    )
    unlisteners.push(
      await listen<SubscriptionsUpdatedPayload>('subscriptions-updated', (e) =>
        handlers.onSubscriptionsUpdated(e.payload),
      ),
    )
    if (handlers.onGeoUpdated) {
      const onGeoUpdated = handlers.onGeoUpdated
      unlisteners.push(await listen('geo-updated', () => onGeoUpdated()))
    }
    if (handlers.onStartupWarning) {
      const onStartupWarning = handlers.onStartupWarning
      unlisteners.push(
        await listen<string>('startup-warning', (e) => onStartupWarning(e.payload)),
      )
    }
  } catch (err) {
    for (const fn of unlisteners) fn()
    throw err
  }
  return () => {
    for (const fn of unlisteners) fn()
  }
}
