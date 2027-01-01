import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  ClipboardPaste,
  GitFork,
  Monitor,
  Moon,
  Server,
  Settings,
  Sun,
  Terminal,
} from 'lucide-react'
import {
  AppDialogs,
  type BackupTab,
  type ConfirmDialogState,
  type ProcKindFilter,
  type SubUaPreset,
} from '@/components/AppDialogs'
import { NoctisLogo } from '@/components/NoctisLogo'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { ConnectView } from '@/components/views/ConnectView'
import { LogsView } from '@/components/views/LogsView'
import { RoutingView } from '@/components/views/RoutingView'
import { ServersView } from '@/components/views/ServersView'
import { SettingsView } from '@/components/views/SettingsView'
import {
  DEFAULT_PREFS,
  EMPTY_CONNECTION,
  addSubscription,
  checkForUpdates,
  checkXrayCoreUpdate,
  clearCoreLogs,
  connectCore,
  copySecretToClipboard,
  deleteServer,
  deleteSubscription,
  disconnectCore,
  exportDiagnosticsArchive,
  exportEncryptedBackup,
  exportServerUri,
  getBootstrapState,
  importConfigs,
  importEncryptedBackup,
  installAllUsers,
  installAppUpdate,
  listProcesses,
  openReleasePage,
  previewDiagnosticsArchive,
  refreshSubscription,
  relaunchAsAdmin,
  removeElevatedAutostartTask,
  resetNetworkState,
  resetXrayCore,
  revealDiagnosticsArchive,
  savePreferences,
  selectServer,
  setSubscriptionUserAgent,
  setSubscriptionViaTunnel,
  subscribeCoreEvents,
  testAllDelays,
  updateGeoFiles,
  updateXrayCore,
  validatePresetGeo,
} from '@/lib/ipc'
import {
  clearLogsStore,
  pushLogEntry,
  pushTrafficSample,
  resetTrafficStore,
  seedLogsStore,
  seedTrafficStore,
  setUpdateProgressStore,
} from '@/lib/liveStore'
import { decodeQrFromImageBlob, generateQrDataUrl } from '@/lib/qr'
import type {
  AppInfo,
  BackupExportResult,
  ConnectionStatus,
  DiagnosticsExportResult,
  DiagnosticsPreview,
  DomainStrategy,
  GeoTagIssue,
  Preferences,
  ProcessCandidate,
  ProxyMode,
  RuleAction,
  ServerView,
  SubscriptionView,
  ThemeMode,
  UpdateCheckResult,
} from '@/lib/types'
import { cn } from '@/lib/utils'
import {
  COMPAT_SUBSCRIPTION_UA,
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

type TabId = 'connect' | 'servers' | 'routing' | 'settings' | 'logs'

const NAV_ITEMS: { id: TabId; label: string; icon: typeof Activity }[] = [
  { id: 'connect', label: 'Подключение', icon: Activity },
  { id: 'servers', label: 'Серверы', icon: Server },
  { id: 'routing', label: 'Маршруты и DNS', icon: GitFork },
  { id: 'settings', label: 'Настройки', icon: Settings },
  { id: 'logs', label: 'Логи', icon: Terminal },
]

function extractErr(err: unknown): string {
  if (typeof err === 'string') return err
  if (err instanceof Error) return err.message
  return String(err)
}

function modeLabel(mode: string): string {
  if (mode === 'tun') return 'TUN'
  if (mode === 'manual') return 'Manual'
  return 'System Proxy'
}

const READ_ONLY_ERR = 'Сохранение отключено: файл настроек открыт в режиме только для чтения.'
const QR_TOO_LONG_ERR =
  'Ссылка слишком длинная для QR-кода — скопируйте её кнопкой ниже и передайте текстом.'

export default function App() {
  const [tab, setTab] = useState<TabId>('connect')
  const [prefs, setPrefs] = useState<Preferences>(DEFAULT_PREFS)
  const [servers, setServers] = useState<ServerView[]>([])
  const [subscriptions, setSubscriptions] = useState<SubscriptionView[]>([])
  const [activeServerId, setActiveServerId] = useState<string | null>(null)
  const [connection, setConnection] = useState<ConnectionStatus>(EMPTY_CONNECTION)
  const connGenRef = useRef(0)

  const [appInfo, setAppInfo] = useState<AppInfo>({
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
  })
  const [ready, setReady] = useState(false)
  const readyRef = useRef(false)
  const qrTooLongRef = useRef(false)
  const [bannerError, setBannerError] = useState<string | null>(null)
  const [startupWarningDismissed, setStartupWarningDismissed] = useState(false)
  const [savedPrefsSeq, setSavedPrefsSeq] = useState(0)
  const [statusMessage, setStatusMessage] = useState<string>(
    'Добавьте профиль сервера и нажмите «Подключить».',
  )
  const [connecting, setConnecting] = useState(false)
  const connectingRef = useRef(false)
  connectingRef.current = connecting
  const [testingDelays, setTestingDelays] = useState(false)
  const [updatingGeo, setUpdatingGeo] = useState(false)
  const [xrayOp, setXrayOp] = useState<'check' | 'update' | 'reset' | null>(null)
  const [xrayUpdateNotice, setXrayUpdateNotice] = useState<string | null>(null)
  const [xrayUpdateAvailable, setXrayUpdateAvailable] = useState(false)
  const [xrayLatestVersion, setXrayLatestVersion] = useState<string | null>(null)
  const [xrayCanInstall, setXrayCanInstall] = useState(true)
  const [xrayNeedsElevation, setXrayNeedsElevation] = useState(false)
  const [resettingNetwork, setResettingNetwork] = useState(false)
  const [refreshingSubId, setRefreshingSubId] = useState<string | null>(null)
  const [copiedServerId, setCopiedServerId] = useState<string | null>(null)
  const [deletingServerId, setDeletingServerId] = useState<string | null>(null)
  const [deletingSubId, setDeletingSubId] = useState<string | null>(null)
  const [logActionNotice, setLogActionNotice] = useState<string | null>(null)
  const [confirmDialog, setConfirmDialog] = useState<ConfirmDialogState | null>(null)
  const [serverFilter, setServerFilter] = useState<string>('all')
  const [serverSearch, setServerSearch] = useState<string>('')
  const [sortByPing, setSortByPing] = useState<boolean>(false)
  const [geoIssues, setGeoIssues] = useState<GeoTagIssue[]>([])

  const dirtyVersionRef = useRef(0)
  const savedVersionRef = useRef(0)
  const saveSeqRef = useRef(0)
  const saveTimerRef = useRef<number | null>(null)
  const inFlightSaveRef = useRef<Promise<void> | null>(null)
  const latestPrefsRef = useRef(prefs)
  const latestConnectionRef = useRef(connection)
  const latestReadOnlyRef = useRef(appInfo.readOnly)
  const confirmedActiveServerIdRef = useRef(activeServerId)
  const latestServerFilterRef = useRef(serverFilter)
  const latestServerSearchRef = useRef(serverSearch)
  const latestSortByPingRef = useRef(sortByPing)
  const selectSeqRef = useRef(0)
  const subMutSeqRef = useRef(0)
  const lastAppliedSubMutSeqRef = useRef(0)
  const commitProxyModeNextRef = useRef(false)
  const lastSaveErrorRef = useRef<string | null>(null)
  const lastConnErrorRef = useRef<string | null>(null)
  const lastGeoPrefsRef = useRef<{
    activePresetId: string
    presets: Preferences['presets']
    geoSource: string
  } | null>(null)
  const qrSeqRef = useRef(0)
  const diagSeqRef = useRef(0)
  const copyTimerRef = useRef<number | null>(null)
  const qrCopyTimerRef = useRef<number | null>(null)
  const logNoticeTimerRef = useRef<number | null>(null)

  // String drafts for validated inputs (commit onBlur/Enter, revert on Escape)
  const [socksDraft, setSocksDraft] = useState(String(DEFAULT_PREFS.socksPort))
  const [httpDraft, setHttpDraft] = useState(String(DEFAULT_PREFS.httpPort))
  const [mtuDraft, setMtuDraft] = useState(String(DEFAULT_PREFS.tunMtu))
  const [tunNameDraft, setTunNameDraft] = useState(DEFAULT_PREFS.tunName)
  const [remoteDnsDraft, setRemoteDnsDraft] = useState(DEFAULT_PREFS.dns.remoteDns)
  const [directDnsDraft, setDirectDnsDraft] = useState(DEFAULT_PREFS.dns.directDns)
  const [lanUserDraft, setLanUserDraft] = useState(DEFAULT_PREFS.lanUser)
  const [lanPassDraft, setLanPassDraft] = useState(DEFAULT_PREFS.lanPass)
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({})

  // Dialog states
  const [importOpen, setImportOpen] = useState(false)
  const [importText, setImportText] = useState('')
  const [importFeedback, setImportFeedback] = useState<string | null>(null)
  const [importing, setImporting] = useState(false)

  const [subOpen, setSubOpen] = useState(false)
  const [subName, setSubName] = useState('')
  const [subUrl, setSubUrl] = useState('')
  const [subViaTunnel, setSubViaTunnel] = useState(false)
  const [subUaPreset, setSubUaPreset] = useState<SubUaPreset>('default')
  const [subCustomUa, setSubCustomUa] = useState('')
  const [subSubmitting, setSubSubmitting] = useState(false)
  const [subFeedback, setSubFeedback] = useState<string | null>(null)

  const [backupOpen, setBackupOpen] = useState(false)
  const [backupTab, setBackupTab] = useState<BackupTab>('export')
  const [backupPassword, setBackupPassword] = useState('')
  const [backupPasswordConfirm, setBackupPasswordConfirm] = useState('')
  const [backupImportFileName, setBackupImportFileName] = useState<string | null>(null)
  const [backupImportRaw, setBackupImportRaw] = useState('')
  const [backupBusy, setBackupBusy] = useState(false)
  const [backupExportResult, setBackupExportResult] = useState<BackupExportResult | null>(null)
  const [backupFeedback, setBackupFeedback] = useState<string | null>(null)

  const [uacOpen, setUacOpen] = useState(false)
  const [uacActivateTun, setUacActivateTun] = useState(true)
  const [uacPending, setUacPending] = useState(false)
  const [taskDeleteOpen, setTaskDeleteOpen] = useState(false)
  const [taskDeletePending, setTaskDeletePending] = useState(false)

  const [diagOpen, setDiagOpen] = useState(false)
  const [diagLoading, setDiagLoading] = useState(false)
  const [diagPreview, setDiagPreview] = useState<DiagnosticsPreview | null>(null)
  const [diagExporting, setDiagExporting] = useState(false)
  const [diagResult, setDiagResult] = useState<DiagnosticsExportResult | null>(null)
  const [diagError, setDiagError] = useState<string | null>(null)

  const [checkingUpdate, setCheckingUpdate] = useState(false)
  const [installingUpdate, setInstallingUpdate] = useState(false)
  const [installAllUsersOpen, setInstallAllUsersOpen] = useState(false)
  const [installingAllUsers, setInstallingAllUsers] = useState(false)
  const [updateResult, setUpdateResult] = useState<UpdateCheckResult | null>(null)
  const [updateOpen, setUpdateOpen] = useState(false)
  const autoCheckedUpdatesRef = useRef(false)

  const [qrModalOpen, setQrModalOpen] = useState(false)
  const [qrServerName, setQrServerName] = useState('')
  const [qrUri, setQrUri] = useState('')
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null)
  const [qrWarning, setQrWarning] = useState<string | null>(null)
  const [qrCopied, setQrCopied] = useState(false)
  const [qrError, setQrError] = useState<string | null>(null)

  const [ruleModalOpen, setRuleModalOpen] = useState(false)
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null)
  const [draftRuleName, setDraftRuleName] = useState('')
  const [draftRuleAction, setDraftRuleAction] = useState<RuleAction>('proxy')
  const [draftDomains, setDraftDomains] = useState('')
  const [draftIps, setDraftIps] = useState('')
  const [draftProcesses, setDraftProcesses] = useState<string[]>([])
  const [draftProcInput, setDraftProcInput] = useState('')
  const [procCandidates, setProcCandidates] = useState<ProcessCandidate[]>([])
  const [procLoading, setProcLoading] = useState(false)
  const [procError, setProcError] = useState<string | null>(null)
  const [procSearch, setProcSearch] = useState('')
  const [procKindFilter, setProcKindFilter] = useState<ProcKindFilter>('all')

  useEffect(() => {
    let unlisten: (() => void) | null = null
    let cancelled = false

    // Subscribe to backend events BEFORE fetching bootstrap state and buffer any events that
    // arrive before `getBootstrapState()` resolves so auto-connect status/logs are never overwritten.
    let bootstrapped = false
    let bufferedConn: ConnectionStatus | null = null
    let bufferedSubs: {
      subscriptions: SubscriptionView[]
      servers: ServerView[]
      activeServerId: string | null
    } | null = null
    const bufferedLogs: Parameters<typeof pushLogEntry>[0][] = []
    let bufferedStartupWarning: string | null = null

    const applyConnectionEvent = (status: ConnectionStatus) => {
      connGenRef.current += 1
      latestConnectionRef.current = status
      setConnection(status)
      if (!status.connected) {
        resetTrafficStore()
      }
      if (status.error) {
        lastConnErrorRef.current = status.error
        setBannerError(status.error)
        setStatusMessage(status.error)
      } else if (status.connected) {
        if (lastConnErrorRef.current !== null) {
          const prevConnErr = lastConnErrorRef.current
          lastConnErrorRef.current = null
          setBannerError((cur) => (cur === prevConnErr ? null : cur))
        }
        setStatusMessage(
          `Подключено: ${status.serverName ?? ''} (${modeLabel(status.proxyMode)}).`,
        )
      } else {
        setStatusMessage('Отключено.')
      }
    }

    const applySubsEvent = (payload: {
      subscriptions: SubscriptionView[]
      servers: ServerView[]
      activeServerId: string | null
    }) => {
      selectSeqRef.current += 1
      const s = ++subMutSeqRef.current
      lastAppliedSubMutSeqRef.current = s
      confirmedActiveServerIdRef.current = payload.activeServerId
      setSubscriptions(payload.subscriptions)
      setServers(payload.servers)
      setActiveServerId(payload.activeServerId)
    }

    void (async () => {
      try {
        const fn = await subscribeCoreEvents({
          onConnection: (status) => {
            if (!bootstrapped) {
              bufferedConn = status
              return
            }
            applyConnectionEvent(status)
          },
          onTraffic: (sample) => {
            pushTrafficSample(sample)
          },
          onLog: (entry) => {
            if (!bootstrapped) {
              bufferedLogs.push(entry)
              return
            }
            pushLogEntry(entry)
          },
          onUpdateProgress: (progress) => {
            setUpdateProgressStore(progress)
          },
          onSubscriptionsUpdated: (payload) => {
            if (!bootstrapped) {
              bufferedSubs = payload
              return
            }
            applySubsEvent(payload)
          },
          onGeoUpdated: () => {
            if (bootstrapped) {
              setSavedPrefsSeq((s) => s + 1)
            }
          },
          onStartupWarning: (warn) => {
            if (cancelled || !warn) return
            if (!bootstrapped) {
              bufferedStartupWarning = warn
              return
            }
            setAppInfo((prev) => ({ ...prev, startupWarning: warn }))
            setStartupWarningDismissed(false)
          },
        })
        if (cancelled) {
          fn()
          return
        }
        unlisten = fn
      } catch (err: unknown) {
        if (!cancelled) {
          setBannerError(`Ошибка подписки на события ядра: ${extractErr(err)}`)
        }
      }

      try {
        const boot = await getBootstrapState()
        if (cancelled) return
        // Buffered `startup-warning` events carry the full combined warning string from Rust,
        // so when both exist the event is strictly newer than the bootstrap snapshot.
        const mergedWarning = bufferedStartupWarning ?? boot.info.startupWarning
        setAppInfo(
          mergedWarning !== boot.info.startupWarning
            ? { ...boot.info, startupWarning: mergedWarning }
            : boot.info,
        )
        setXrayNeedsElevation(boot.info.xrayNeedsElevation)
        if (mergedWarning) {
          setStartupWarningDismissed(false)
        }
        bufferedStartupWarning = null
        latestReadOnlyRef.current = boot.info.readOnly
        latestPrefsRef.current = boot.prefs
        setPrefs(boot.prefs)
        setServers(boot.servers)
        setSubscriptions(boot.subscriptions)
        confirmedActiveServerIdRef.current = boot.activeServerId
        setActiveServerId(boot.activeServerId)
        latestConnectionRef.current = boot.connection
        setConnection(boot.connection)
        seedTrafficStore(boot.traffic)
        seedLogsStore(boot.logs)
        const maxBootLogId = boot.logs.reduce((m, l) => (l.id > m ? l.id : m), -1)
        setSocksDraft(String(boot.prefs.socksPort))
        setHttpDraft(String(boot.prefs.httpPort))
        setMtuDraft(String(boot.prefs.tunMtu))
        setTunNameDraft(boot.prefs.tunName)
        setRemoteDnsDraft(boot.prefs.dns.remoteDns)
        setDirectDnsDraft(boot.prefs.dns.directDns)
        setLanUserDraft(boot.prefs.lanUser)
        setLanPassDraft(boot.prefs.lanPass)
        if (boot.connection.error) {
          lastConnErrorRef.current = boot.connection.error
          setBannerError(boot.connection.error)
          setStatusMessage(boot.connection.error)
        } else if (boot.servers.length > 0) {
          setStatusMessage(
            boot.connection.connected
              ? `Подключено (${modeLabel(boot.connection.proxyMode)}).`
              : 'Готов к подключению.',
          )
        }
        bootstrapped = true
        if (bufferedSubs) {
          applySubsEvent(bufferedSubs)
          bufferedSubs = null
        }
        if (bufferedConn) {
          applyConnectionEvent(bufferedConn)
          bufferedConn = null
        }
        for (const entry of bufferedLogs) {
          if (entry.id > maxBootLogId) {
            pushLogEntry(entry)
          }
        }
        bufferedLogs.length = 0
        readyRef.current = true
        lastGeoPrefsRef.current = {
          activePresetId: boot.prefs.activePresetId,
          presets: boot.prefs.presets,
          geoSource: boot.prefs.geoSource,
        }
        setReady(true)
        setSavedPrefsSeq((s) => s + 1)
      } catch (err: unknown) {
        unlisten?.()
        unlisten = null
        bufferedLogs.length = 0
        if (!cancelled) {
          setBannerError(`Не удалось загрузить состояние приложения: ${extractErr(err)}`)
        }
      }
    })()

    return () => {
      cancelled = true
      unlisten?.()
    }
  }, [])

  useEffect(() => {
    latestPrefsRef.current = prefs
  }, [prefs])

  useEffect(() => {
    connGenRef.current += 1
    latestConnectionRef.current = connection
  }, [connection])

  useEffect(() => {
    latestReadOnlyRef.current = appInfo.readOnly
  }, [appInfo.readOnly])

  useEffect(() => {
    latestServerFilterRef.current = serverFilter
    latestServerSearchRef.current = serverSearch
    latestSortByPingRef.current = sortByPing
  }, [serverFilter, serverSearch, sortByPing])

  // Debounced preferences persistence serialized through the single `flushDirtyPrefs` loop
  useEffect(() => {
    if (!ready || dirtyVersionRef.current <= savedVersionRef.current || appInfo.readOnly) return
    if (saveTimerRef.current !== null) {
      window.clearTimeout(saveTimerRef.current)
    }
    const timer = window.setTimeout(() => {
      saveTimerRef.current = null
      void flushDirtyPrefs().catch(showSaveError)
    }, 300)
    saveTimerRef.current = timer
    return () => {
      window.clearTimeout(timer)
      if (saveTimerRef.current === timer) {
        saveTimerRef.current = null
      }
    }
  }, [ready, prefs, appInfo.readOnly])

  useEffect(() => {
    const flushOnExit = () => {
      if (
        readyRef.current &&
        dirtyVersionRef.current > savedVersionRef.current &&
        !latestReadOnlyRef.current
      ) {
        savedVersionRef.current = dirtyVersionRef.current
        void savePreferences(latestPrefsRef.current).catch(() => {})
      }
    }
    window.addEventListener('beforeunload', flushOnExit)
    return () => window.removeEventListener('beforeunload', flushOnExit)
  }, [])

  // Theme application: wait until bootstrap loads real `prefs.theme` so `main.tsx`'s
  // cached light theme is never flashed back to dark or overwritten on bootstrap failure.
  useEffect(() => {
    if (!ready) return
    const root = document.documentElement
    const applyTheme = (mode: ThemeMode) => {
      const preferLight =
        mode === 'light' ||
        (mode === 'system' && window.matchMedia('(prefers-color-scheme: light)').matches)
      root.classList.toggle('light', preferLight)
      document
        .querySelector('meta[name="theme-color"]')
        ?.setAttribute('content', preferLight ? '#e7eaee' : '#060709')
    }
    applyTheme(prefs.theme)
    try {
      window.localStorage.setItem('noctis-theme', prefs.theme)
    } catch {
      // Ignore restricted storage environments.
    }
    if (prefs.theme !== 'system') return
    const mq = window.matchMedia('(prefers-color-scheme: light)')
    const onChange = () => applyTheme('system')
    mq.addEventListener('change', onChange)
    return () => mq.removeEventListener('change', onChange)
  }, [ready, prefs.theme])

  // Silent one-shot update check on startup when autoCheckUpdates is enabled.
  // Mark the one-shot ref INSIDE the timer so React 19 StrictMode cleanup never cancels it forever.
  useEffect(() => {
    if (!ready || !prefs.autoCheckUpdates || autoCheckedUpdatesRef.current) return
    const timer = window.setTimeout(() => {
      if (autoCheckedUpdatesRef.current) return
      autoCheckedUpdatesRef.current = true
      void checkForUpdates()
        .then((res) => {
          setUpdateResult(res)
          if (res.updateAvailable && res.latestVersion && !latestConnectionRef.current.connected) {
            setStatusMessage(
              `Доступно обновление Noctis ${formatVer(res.latestVersion)} (откройте «Настройки»).`,
            )
          }
        })
        .catch(() => {
          // Silent background check: ignore transient network errors on startup.
        })
    }, 4000)
    return () => window.clearTimeout(timer)
  }, [ready, prefs.autoCheckUpdates])

  // Global Ctrl+V shortcut (uses physical `KeyV` so it works on Russian and all keyboard layouts)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (latestReadOnlyRef.current) return
      if (!(e.ctrlKey || e.metaKey) || e.altKey || e.shiftKey || e.code !== 'KeyV') return
      if (
        importOpen ||
        subOpen ||
        ruleModalOpen ||
        uacOpen ||
        taskDeleteOpen ||
        diagOpen ||
        updateOpen ||
        installAllUsersOpen ||
        qrModalOpen ||
        backupOpen ||
        confirmDialog !== null
      )
        return
      const el = document.activeElement
      if (
        el &&
        (el.tagName === 'INPUT' ||
          el.tagName === 'TEXTAREA' ||
          (el as HTMLElement).isContentEditable)
      ) {
        return
      }
      if (!navigator.clipboard?.readText) return
      void navigator.clipboard
        .readText()
        .then((clip) => {
          const text = clip.trim()
          if (!text) return
          setImportText(text)
          setImportFeedback(null)
          setImportOpen(true)
        })
        .catch(() => {
          // Clipboard may hold non-text data or deny permission; ignore silently.
        })
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [
    importOpen,
    subOpen,
    ruleModalOpen,
    uacOpen,
    taskDeleteOpen,
    diagOpen,
    updateOpen,
    installAllUsersOpen,
    qrModalOpen,
    backupOpen,
    confirmDialog,
  ])

  const activePreset = useMemo(
    () =>
      prefs.presets.find((p) => p.id === prefs.activePresetId) ??
      prefs.presets[0] ??
      DEFAULT_PREFS.presets[0],
    [prefs.presets, prefs.activePresetId],
  )

  // Validate preset geo tags after prefs are persisted (no 350ms timer racing the 300ms save debounce).
  useEffect(() => {
    const presetId = latestPrefsRef.current.activePresetId
    if (!ready || !presetId || savedPrefsSeq === 0) return
    let cancelled = false
    void (async () => {
      if (inFlightSaveRef.current) {
        await inFlightSaveRef.current
      }
      if (cancelled) return
      const currentId = latestPrefsRef.current.activePresetId
      if (!currentId) return
      try {
        const issues = await validatePresetGeo(currentId)
        if (!cancelled) setGeoIssues(issues)
      } catch {
        if (!cancelled) setGeoIssues([])
      }
    })()
    return () => {
      cancelled = true
    }
  }, [ready, savedPrefsSeq])

  const invalidGeoTagSet = useMemo(
    () => new Set(geoIssues.map((i) => `${i.ruleId}::${i.tag}`)),
    [geoIssues],
  )

  const activeServer = useMemo(
    () => servers.find((s) => s.id === activeServerId) ?? servers[0] ?? null,
    [servers, activeServerId],
  )

  const filteredServers = useMemo(
    () => filterAndSortServers(servers, serverFilter, serverSearch, sortByPing),
    [servers, serverFilter, serverSearch, sortByPing],
  )

  const filteredProcCandidates = useMemo(() => {
    const q = procSearch.trim().toLowerCase()
    return procCandidates.filter((c) => {
      if (procKindFilter !== 'all' && c.kind !== procKindFilter) return false
      if (!q) return true
      return (
        c.displayName.toLowerCase().includes(q) ||
        c.exeName.toLowerCase().includes(q) ||
        c.fullPath.toLowerCase().includes(q)
      )
    })
  }, [procCandidates, procKindFilter, procSearch])

  function updatePrefs(updater: (prev: Preferences) => Preferences) {
    if (!readyRef.current) return
    if (latestReadOnlyRef.current) {
      setBannerError(READ_ONLY_ERR)
      return
    }
    const next = updater(latestPrefsRef.current)
    latestPrefsRef.current = next
    dirtyVersionRef.current += 1
    setPrefs(next)
  }

  function clearFieldError(...keys: string[]) {
    setFieldErrors((prev) => {
      const next = { ...prev }
      for (const k of keys) delete next[k]
      return next
    })
  }

  function commitPort(field: 'socksPort' | 'httpPort', raw: string) {
    if (latestReadOnlyRef.current) {
      setSocksDraft(String(prefs.socksPort))
      setHttpDraft(String(prefs.httpPort))
      setBannerError(READ_ONLY_ERR)
      return
    }
    const otherField = field === 'socksPort' ? 'httpPort' : 'socksPort'
    const otherDraft = otherField === 'socksPort' ? socksDraft : httpDraft
    const parsedSelf = validatePort(raw, -1)
    if (!parsedSelf.ok) {
      setFieldErrors((prev) => ({ ...prev, [field]: parsedSelf.error }))
      return
    }
    const parsedOtherDraft = validatePort(otherDraft, -1)
    // Allow swapping ports cleanly when the sibling draft already holds a distinct valid port.
    const otherVal = parsedOtherDraft.ok ? parsedOtherDraft.value : prefs[otherField]
    const res = validatePort(raw, otherVal)
    if (!res.ok) {
      setFieldErrors((prev) => ({ ...prev, [field]: res.error }))
      return
    }
    clearFieldError(field)
    const nextPrefsUpdate: Partial<Preferences> = {}
    if (prefs[field] !== res.value) {
      nextPrefsUpdate[field] = res.value
    }
    if (parsedOtherDraft.ok && parsedOtherDraft.value !== res.value) {
      clearFieldError(otherField)
      if (prefs[otherField] !== parsedOtherDraft.value) {
        nextPrefsUpdate[otherField] = parsedOtherDraft.value
      }
    }
    if (Object.keys(nextPrefsUpdate).length > 0) {
      updatePrefs((prev) => ({ ...prev, ...nextPrefsUpdate }))
    }
  }

  function commitMtu(raw: string) {
    if (latestReadOnlyRef.current) {
      setMtuDraft(String(prefs.tunMtu))
      setBannerError(READ_ONLY_ERR)
      return
    }
    const res = validateMtu(raw)
    if (!res.ok) {
      setFieldErrors((prev) => ({ ...prev, tunMtu: res.error }))
      return
    }
    clearFieldError('tunMtu')
    if (prefs.tunMtu !== res.value) {
      updatePrefs((prev) => ({ ...prev, tunMtu: res.value }))
    }
  }

  function commitTunName(raw: string) {
    if (latestReadOnlyRef.current) {
      setTunNameDraft(prefs.tunName)
      setBannerError(READ_ONLY_ERR)
      return
    }
    const res = validateTunName(raw)
    if (!res.ok) {
      setFieldErrors((prev) => ({ ...prev, tunName: res.error }))
      return
    }
    clearFieldError('tunName')
    if (prefs.tunName !== res.value) {
      updatePrefs((prev) => ({ ...prev, tunName: res.value }))
    }
  }

  function commitDns(field: 'remoteDns' | 'directDns', raw: string) {
    if (latestReadOnlyRef.current) {
      setRemoteDnsDraft(prefs.dns.remoteDns)
      setDirectDnsDraft(prefs.dns.directDns)
      setBannerError(READ_ONLY_ERR)
      return
    }
    const res = validateDnsValue(raw)
    if (!res.ok) {
      setFieldErrors((prev) => ({ ...prev, [field]: res.error }))
      return
    }
    clearFieldError(field)
    if (prefs.dns[field] !== res.value) {
      updatePrefs((prev) => ({ ...prev, dns: { ...prev.dns, [field]: res.value } }))
    }
  }

  function commitLanAuth(userRaw: string, passRaw: string) {
    if (latestReadOnlyRef.current) {
      setLanUserDraft(prefs.lanUser)
      setLanPassDraft('')
      setBannerError(READ_ONLY_ERR)
      return
    }
    const hasExistingPass = Boolean(appInfo?.lanPassConfigured)
    const res = validateLanAuth(userRaw, passRaw, hasExistingPass)
    if (!res.ok) {
      setFieldErrors((prev) => ({ ...prev, lanAuth: res.error }))
      return
    }
    clearFieldError('lanAuth')
    const clearingAuth = res.user === ''
    const changingPass = res.pass !== ''
    if (prefs.lanUser !== res.user || changingPass || (clearingAuth && hasExistingPass)) {
      updatePrefs((prev) => ({ ...prev, lanUser: res.user, lanPass: res.pass }))
      setAppInfo((prev) =>
        prev
          ? { ...prev, lanPassConfigured: clearingAuth ? false : hasExistingPass || changingPass }
          : prev,
      )
      setLanPassDraft('')
    }
  }

  function cycleTheme() {
    const order: ThemeMode[] = ['dark', 'light', 'system']
    const next = order[(order.indexOf(prefs.theme) + 1) % order.length]
    if (latestReadOnlyRef.current) {
      setPrefs((prev) => ({ ...prev, theme: next }))
      return
    }
    updatePrefs((prev) => ({ ...prev, theme: next }))
  }

  function showSaveError(err: unknown) {
    const msg = extractErr(err)
    lastSaveErrorRef.current = msg
    setBannerError(msg)
  }

  function setProxyMode(mode: ProxyMode) {
    if (mode === 'tun' && !appInfo.isElevated) {
      setUacActivateTun(true)
      setUacOpen(true)
      return
    }
    if (appInfo.sessionProxyModeOverride) {
      commitProxyModeNextRef.current = true
      setAppInfo((prev) => ({ ...prev, sessionProxyModeOverride: false }))
      if (mode === latestPrefsRef.current.proxyMode) {
        updatePrefs((prev) => ({ ...prev, proxyMode: mode }))
        setStatusMessage(`Режим ${modeLabel(mode)} сохранён постоянно.`)
        return
      }
    }
    updatePrefs((prev) => ({ ...prev, proxyMode: mode }))
  }

  async function flushDirtyPrefs() {
    if (!readyRef.current || latestReadOnlyRef.current) return
    // Loop so concurrent callers wait until EVERY pending debounced or in-flight save completes.
    while (
      saveTimerRef.current !== null ||
      inFlightSaveRef.current ||
      dirtyVersionRef.current > savedVersionRef.current
    ) {
      if (saveTimerRef.current !== null) {
        window.clearTimeout(saveTimerRef.current)
        saveTimerRef.current = null
      }
      if (inFlightSaveRef.current) {
        await inFlightSaveRef.current
        continue
      }
      const targetVersion = dirtyVersionRef.current
      if (targetVersion <= savedVersionRef.current) break
      const snapshot = latestPrefsRef.current
      const commitMode = commitProxyModeNextRef.current
      commitProxyModeNextRef.current = false
      const seq = ++saveSeqRef.current
      const run = (async () => {
        try {
          const nextConn = await savePreferences(snapshot, commitMode)
          if (targetVersion > savedVersionRef.current) {
            savedVersionRef.current = targetVersion
          }
          // Clear transient plaintext LAN password from WebView memory once Rust has persisted it.
          if (snapshot.lanPass !== '' && latestPrefsRef.current.lanPass === snapshot.lanPass) {
            const scrubbed = { ...latestPrefsRef.current, lanPass: '' }
            latestPrefsRef.current = scrubbed
            setPrefs(scrubbed)
          }
          if (seq === saveSeqRef.current) {
            if (nextConn.error) {
              lastSaveErrorRef.current = nextConn.error
              setBannerError(nextConn.error)
            } else if (lastSaveErrorRef.current !== null) {
              const prevSaveErr = lastSaveErrorRef.current
              lastSaveErrorRef.current = null
              setBannerError((cur) => (cur === prevSaveErr ? null : cur))
            }
            latestConnectionRef.current = nextConn
            setConnection(nextConn)
            const prevGeo = lastGeoPrefsRef.current
            if (
              !prevGeo ||
              prevGeo.activePresetId !== snapshot.activePresetId ||
              prevGeo.presets !== snapshot.presets ||
              prevGeo.geoSource !== snapshot.geoSource
            ) {
              lastGeoPrefsRef.current = {
                activePresetId: snapshot.activePresetId,
                presets: snapshot.presets,
                geoSource: snapshot.geoSource,
              }
              setSavedPrefsSeq((s) => s + 1)
            }
            if (nextConn.needsElevatedTaskRemoval) {
              setTaskDeleteOpen(true)
            }
          }
        } catch (err) {
          if (commitMode) {
            commitProxyModeNextRef.current = true
            setAppInfo((prev) => ({ ...prev, sessionProxyModeOverride: true }))
          }
          throw err
        }
      })()
      const tracked = run.catch(() => {})
      inFlightSaveRef.current = tracked
      try {
        await run
      } finally {
        if (inFlightSaveRef.current === tracked) {
          inFlightSaveRef.current = null
        }
      }
    }
  }

  async function handleConfirmUac() {
    if (uacPending) return
    setUacPending(true)
    try {
      await flushDirtyPrefs()
      const approved = await relaunchAsAdmin(uacActivateTun)
      if (!approved) {
        setUacOpen(false)
        setStatusMessage('Окно UAC отменено — приложение продолжает работу без повышения прав.')
      }
    } catch (err) {
      setUacOpen(false)
      setBannerError(extractErr(err))
    } finally {
      setUacPending(false)
    }
  }

  async function handleConfirmRemoveTask() {
    if (taskDeletePending) return
    setTaskDeletePending(true)
    try {
      const removed = await removeElevatedAutostartTask()
      setTaskDeleteOpen(false)
      if (removed) {
        setBannerError(null)
        setStatusMessage('Задача Планировщика «NoctisVPN» удалена.')
      } else {
        setBannerError(
          'Задача Планировщика «NoctisVPN» не удалена (UAC отменён) — автозапуск от администратора остаётся активным.',
        )
      }
    } catch (err) {
      setTaskDeleteOpen(false)
      setBannerError(extractErr(err))
    } finally {
      setTaskDeletePending(false)
    }
  }

  async function handleOpenDiagnostics() {
    const req = ++diagSeqRef.current
    setDiagOpen(true)
    setDiagPreview(null)
    setDiagLoading(true)
    setDiagResult(null)
    setDiagError(null)
    try {
      const preview = await previewDiagnosticsArchive()
      if (req !== diagSeqRef.current) return
      setDiagPreview(preview)
    } catch (err) {
      if (req !== diagSeqRef.current) return
      setDiagError(extractErr(err))
    } finally {
      if (req === diagSeqRef.current) {
        setDiagLoading(false)
      }
    }
  }

  async function handleExportDiagnostics() {
    if (diagExporting) return
    const req = diagSeqRef.current
    setDiagExporting(true)
    setDiagError(null)
    try {
      const res = await exportDiagnosticsArchive()
      if (req !== diagSeqRef.current) return
      setDiagResult(res)
      setStatusMessage(`Архив диагностики сохранён: ${res.path}`)
    } catch (err) {
      if (req !== diagSeqRef.current) return
      setDiagError(extractErr(err))
    } finally {
      setDiagExporting(false)
    }
  }

  async function handleRevealDiagnostics(path: string) {
    try {
      await revealDiagnosticsArchive(path)
    } catch (err) {
      setDiagError(extractErr(err))
    }
  }

  async function handleCheckUpdates() {
    if (checkingUpdate) return
    setCheckingUpdate(true)
    setBannerError(null)
    try {
      const res = await checkForUpdates()
      setUpdateResult(res)
      setUpdateOpen(true)
    } catch (err) {
      setBannerError(extractErr(err))
    } finally {
      setCheckingUpdate(false)
    }
  }

  async function handleInstallUpdate() {
    if (installingUpdate || installingAllUsers) return
    setInstallingUpdate(true)
    setUpdateProgressStore(null)
    setBannerError(null)
    try {
      await flushDirtyPrefs()
      await installAppUpdate()
    } catch (err) {
      setUpdateOpen(false)
      setBannerError(extractErr(err))
    } finally {
      setInstallingUpdate(false)
      setUpdateProgressStore(null)
    }
  }

  async function handleInstallAllUsers() {
    if (installingAllUsers || installingUpdate) return
    setInstallingAllUsers(true)
    setUpdateProgressStore(null)
    setBannerError(null)
    try {
      await flushDirtyPrefs()
      const started = await installAllUsers()
      if (!started) {
        setInstallAllUsersOpen(false)
        setStatusMessage('Установка для всех пользователей отменена (запрос UAC отклонён).')
      }
    } catch (err) {
      setInstallAllUsersOpen(false)
      setBannerError(extractErr(err))
    } finally {
      setInstallingAllUsers(false)
      setUpdateProgressStore(null)
    }
  }

  async function handleResetNetwork() {
    const coreMutating = xrayOp === 'update' || xrayOp === 'reset'
    if (resettingNetwork || connecting || coreMutating) return
    setResettingNetwork(true)
    setBannerError(null)
    try {
      const next = await resetNetworkState()
      latestConnectionRef.current = next
      setConnection(next)
      resetTrafficStore()
      setStatusMessage('Сеть сброшена: прокси Windows восстановлен и DNS-кэш очищен.')
    } catch (err) {
      setBannerError(extractErr(err))
    } finally {
      setResettingNetwork(false)
    }
  }

  async function handleOpenReleasePage(url: string) {
    try {
      await openReleasePage(url)
    } catch (err) {
      setBannerError(extractErr(err))
    }
  }

  async function handleToggleConnection() {
    const isConnected = latestConnectionRef.current.connected
    const coreMutating = xrayOp === 'update' || xrayOp === 'reset'
    // Never block connect/disconnect on a background read-only Xray version check.
    if (connecting || resettingNetwork || coreMutating) return
    if (
      !isConnected &&
      latestPrefsRef.current.proxyMode === 'tun' &&
      !appInfo.isElevated
    ) {
      setUacActivateTun(true)
      setUacOpen(true)
      return
    }
    connectingRef.current = true
    setConnecting(true)
    setBannerError(null)
    try {
      // Disconnect immediately without flushing/restarting Xray so a failing save can never trap
      // the user connected or trigger a pointless restart right before stopping.
      if (isConnected) {
        setStatusMessage('Отключение…')
        const next = await disconnectCore()
        connGenRef.current += 1
        latestConnectionRef.current = next
        setConnection(next)
        resetTrafficStore()
        setStatusMessage('Отключено.')
        return
      }
      await flushDirtyPrefs()
      const curMode = latestPrefsRef.current.proxyMode
      setStatusMessage(
        curMode === 'tun'
          ? 'Запуск Xray-core и поднятие интерфейса Wintun…'
          : 'Запуск Xray-core…',
      )
      const next = await connectCore()
      connGenRef.current += 1
      latestConnectionRef.current = next
      setConnection(next)
      if (next.connected) {
        setStatusMessage(`Подключено: ${next.serverName ?? ''} (${modeLabel(next.proxyMode)}).`)
      } else if (next.error) {
        lastConnErrorRef.current = next.error
        setStatusMessage(next.error)
      } else {
        setStatusMessage('Отключено.')
      }
    } catch (err) {
      const msg = extractErr(err)
      lastConnErrorRef.current = msg
      setBannerError(msg)
      setStatusMessage(msg)
    } finally {
      setConnecting(false)
    }
  }

  async function handleReleaseKillSwitch() {
    // Never block Kill Switch release behind a read-only GitHub version check (which WFP blocks!).
    if (connecting || xrayOp === 'update' || xrayOp === 'reset' || resettingNetwork) return
    setConnecting(true)
    try {
      // Never gate Kill Switch release behind `flushDirtyPrefs()` — disk/validation errors must
      // not trap the user offline behind WFP filters.
      const next = await disconnectCore()
      latestConnectionRef.current = next
      setConnection(next)
      resetTrafficStore()
      setBannerError(null)
      setStatusMessage('Блокировка Kill Switch снята.')
    } catch (err) {
      setBannerError(extractErr(err))
    } finally {
      setConnecting(false)
    }
  }

  async function handleSelectServer(id: string): Promise<boolean> {
    const req = ++selectSeqRef.current
    setActiveServerId(id)
    try {
      await flushDirtyPrefs()
      if (req !== selectSeqRef.current) return false
      const next = await selectServer(id)
      if (req !== selectSeqRef.current) return false
      confirmedActiveServerIdRef.current = id
      connGenRef.current += 1
      latestConnectionRef.current = next
      setConnection(next)
      if (next.error) {
        lastConnErrorRef.current = next.error
        setBannerError(next.error)
        setStatusMessage(next.error)
        return false
      }
      if (lastConnErrorRef.current !== null) {
        const prevConnErr = lastConnErrorRef.current
        lastConnErrorRef.current = null
        setBannerError((cur) => (cur === prevConnErr ? null : cur))
      }
      return true
    } catch (err) {
      if (req !== selectSeqRef.current) return false
      setActiveServerId(confirmedActiveServerIdRef.current)
      const msg = extractErr(err)
      lastConnErrorRef.current = msg
      setBannerError(msg)
      return false
    }
  }

  async function handleDeleteServer(id: string) {
    if (deletingServerId !== null || deletingSubId !== null || refreshingSubId !== null) return
    setDeletingServerId(id)
    selectSeqRef.current += 1
    try {
      const res = await deleteServer(id)
      setServers(res.servers)
      confirmedActiveServerIdRef.current = res.activeServerId
      setActiveServerId(res.activeServerId)
      latestConnectionRef.current = res.connection
      setConnection(res.connection)
    } catch (err) {
      setBannerError(extractErr(err))
    } finally {
      setDeletingServerId(null)
    }
  }

  async function handleImportSubmit() {
    if (!importText.trim() || importing) return
    setImporting(true)
    setImportFeedback(null)
    try {
      const res = await importConfigs(importText)
      selectSeqRef.current += 1
      const s = ++subMutSeqRef.current
      lastAppliedSubMutSeqRef.current = s
      setServers(res.servers)
      setSubscriptions(res.subscriptions)
      confirmedActiveServerIdRef.current = res.activeServerId
      setActiveServerId(res.activeServerId)
      setServerFilter('all')
      setServerSearch('')
      if (res.warning) {
        setBannerError(res.warning)
      }
      const summary =
        res.subscriptionsCount > 0
          ? `Импортировано профилей: ${res.importedCount} (подписок: ${res.subscriptionsCount}).`
          : `Импортировано профилей: ${res.importedCount}.`
      if (res.errors.length > 0) {
        if (res.importedCount > 0 || res.subscriptionsCount > 0) {
          setImportText('')
        }
        setImportFeedback(`${summary} Пропущено с ошибками:\n${res.errors.join('\n')}`)
      } else {
        setImportText('')
        setImportOpen(false)
        setStatusMessage(summary)
      }
    } catch (err) {
      setImportFeedback(extractErr(err))
    } finally {
      setImporting(false)
    }
  }

  async function handleAddSubscription() {
    if (!subUrl.trim() || subSubmitting) return
    setSubSubmitting(true)
    setSubFeedback(null)
    try {
      const resolvedUa =
        subUaPreset === 'compat'
          ? COMPAT_SUBSCRIPTION_UA
          : subUaPreset === 'custom'
            ? subCustomUa.trim()
            : ''
      const res = await addSubscription(subName, subUrl, subViaTunnel, resolvedUa)
      selectSeqRef.current += 1
      const s = ++subMutSeqRef.current
      lastAppliedSubMutSeqRef.current = s
      setSubscriptions(res.subscriptions)
      setServers(res.servers)
      confirmedActiveServerIdRef.current = res.activeServerId
      setActiveServerId(res.activeServerId)
      if (res.connection) {
        latestConnectionRef.current = res.connection
        setConnection(res.connection)
      }
      setServerFilter('all')
      setServerSearch('')
      if (res.warning) {
        setBannerError(res.warning)
      }
      if (res.errors.length > 0) {
        setSubName('')
        setSubUrl('')
        setSubViaTunnel(false)
        setSubUaPreset('default')
        setSubCustomUa('')
        setSubFeedback(
          `Подписка добавлена (${res.importedCount} серверов). Ошибки строк:\n${res.errors.join('\n')}`,
        )
      } else {
        setSubName('')
        setSubUrl('')
        setSubViaTunnel(false)
        setSubUaPreset('default')
        setSubCustomUa('')
        setSubOpen(false)
        setStatusMessage(`Подписка добавлена (${res.importedCount} серверов).`)
      }
    } catch (err) {
      setSubFeedback(extractErr(err))
    } finally {
      setSubSubmitting(false)
    }
  }

  async function handleRefreshSubscription(id: string) {
    if (refreshingSubId || deletingSubId || deletingServerId) return
    setRefreshingSubId(id)
    setBannerError(null)
    try {
      const res = await refreshSubscription(id)
      selectSeqRef.current += 1
      const s = ++subMutSeqRef.current
      lastAppliedSubMutSeqRef.current = s
      setSubscriptions(res.subscriptions)
      setServers(res.servers)
      confirmedActiveServerIdRef.current = res.activeServerId
      setActiveServerId(res.activeServerId)
      if (res.connection) {
        latestConnectionRef.current = res.connection
        setConnection(res.connection)
      }
      const errSummary =
        res.errors.length > 0
          ? `Некоторые строки подписки пропущены (${res.errors.length}): ${res.errors.slice(0, 3).join('; ')}`
          : null
      if (res.warning || errSummary) {
        setBannerError([res.warning, errSummary].filter(Boolean).join(' '))
      }
      setStatusMessage(`Подписка обновлена (${res.importedCount} серверов).`)
    } catch (err) {
      setBannerError(extractErr(err))
    } finally {
      setRefreshingSubId(null)
    }
  }

  async function handleToggleSubViaTunnel(id: string, viaTunnel: boolean) {
    const seq = ++subMutSeqRef.current
    try {
      const updated = await setSubscriptionViaTunnel(id, viaTunnel)
      if (seq > lastAppliedSubMutSeqRef.current) {
        lastAppliedSubMutSeqRef.current = seq
        setSubscriptions(updated)
      }
    } catch (err) {
      setBannerError(extractErr(err))
    }
  }

  async function handleChangeSubUserAgent(id: string, userAgent: string) {
    const seq = ++subMutSeqRef.current
    try {
      const updated = await setSubscriptionUserAgent(id, userAgent)
      if (seq > lastAppliedSubMutSeqRef.current) {
        lastAppliedSubMutSeqRef.current = seq
        setSubscriptions(updated)
      }
    } catch (err) {
      setBannerError(extractErr(err))
    }
  }

  function handleOpenBackupDialog() {
    setBackupTab('export')
    setBackupPassword('')
    setBackupPasswordConfirm('')
    setBackupImportFileName(null)
    setBackupImportRaw('')
    setBackupExportResult(null)
    setBackupFeedback(null)
    setBackupOpen(true)
  }

  async function handleExportBackup() {
    if (backupBusy) return
    setBackupBusy(true)
    setBackupFeedback(null)
    setBackupExportResult(null)
    try {
      await flushDirtyPrefs()
      const res = await exportEncryptedBackup(backupPassword)
      setBackupExportResult(res)
      setBackupPassword('')
      setBackupPasswordConfirm('')
      setStatusMessage(`Резервная копия сохранена: ${res.path}`)
    } catch (err) {
      setBackupFeedback(extractErr(err))
    } finally {
      setBackupBusy(false)
    }
  }

  async function handleRevealBackup(path: string) {
    try {
      await revealDiagnosticsArchive(path)
    } catch (err) {
      setBackupFeedback(extractErr(err))
    }
  }

  async function handleImportBackup() {
    if (backupBusy || !backupImportRaw || !backupPassword) return
    setBackupBusy(true)
    setBackupFeedback(null)
    const prevSavedVersion = savedVersionRef.current
    try {
      // Cancel pending debounce and drain any in-flight save BEFORE importing so stale prefs can
      // never overwrite the restored backup on disk.
      if (saveTimerRef.current !== null) {
        window.clearTimeout(saveTimerRef.current)
        saveTimerRef.current = null
      }
      saveSeqRef.current += 1
      savedVersionRef.current = dirtyVersionRef.current
      if (inFlightSaveRef.current) {
        await inFlightSaveRef.current
      }
      const boot = await importEncryptedBackup(backupImportRaw, backupPassword)
      saveSeqRef.current += 1
      selectSeqRef.current += 1
      const s = ++subMutSeqRef.current
      lastAppliedSubMutSeqRef.current = s
      lastGeoPrefsRef.current = {
        activePresetId: boot.prefs.activePresetId,
        presets: boot.prefs.presets,
        geoSource: boot.prefs.geoSource,
      }
      savedVersionRef.current = dirtyVersionRef.current
      setFieldErrors({})
      setAppInfo(boot.info)
      latestReadOnlyRef.current = boot.info.readOnly
      latestPrefsRef.current = boot.prefs
      setPrefs(boot.prefs)
      setServers(boot.servers)
      setSubscriptions(boot.subscriptions)
      confirmedActiveServerIdRef.current = boot.activeServerId
      setActiveServerId(boot.activeServerId)
      latestConnectionRef.current = boot.connection
      setConnection(boot.connection)
      if (boot.connection.needsElevatedTaskRemoval) {
        setTaskDeleteOpen(true)
      }
      setSavedPrefsSeq((s) => s + 1)
      seedTrafficStore(boot.traffic)
      seedLogsStore(boot.logs)
      setSocksDraft(String(boot.prefs.socksPort))
      setHttpDraft(String(boot.prefs.httpPort))
      setMtuDraft(String(boot.prefs.tunMtu))
      setTunNameDraft(boot.prefs.tunName)
      setRemoteDnsDraft(boot.prefs.dns.remoteDns)
      setDirectDnsDraft(boot.prefs.dns.directDns)
      setLanUserDraft(boot.prefs.lanUser)
      setLanPassDraft(boot.prefs.lanPass)
      setBackupPassword('')
      setBackupImportFileName(null)
      setBackupImportRaw('')
      setBackupOpen(false)
      setServerFilter('all')
      setServerSearch('')
      setBannerError(null)
      setStatusMessage(
        boot.skippedServers && boot.skippedServers > 0
          ? `Резервная копия восстановлена (серверов: ${boot.servers.length}, пропущено с неподдерживаемым шифрованием или без TLS: ${boot.skippedServers}, подписок: ${boot.subscriptions.length}).`
          : `Резервная копия восстановлена (серверов: ${boot.servers.length}, подписок: ${boot.subscriptions.length}).`,
      )
    } catch (err) {
      // Restore dirty state if decryption/import failed so unsaved edits before opening modal persist.
      if (prevSavedVersion < dirtyVersionRef.current) {
        savedVersionRef.current = Math.min(savedVersionRef.current, prevSavedVersion)
        void flushDirtyPrefs().catch(showSaveError)
      }
      setBackupFeedback(extractErr(err))
    } finally {
      setBackupBusy(false)
    }
  }

  const handleAddDomainFromLog = useCallback((domain: string, action: 'proxy' | 'direct') => {
    if (latestReadOnlyRef.current) {
      setBannerError(READ_ONLY_ERR)
      return
    }
    const token = `domain:${domain}`
    const ruleName = action === 'proxy' ? 'Из логов (Proxy)' : 'Из логов (Direct)'
    const cur = latestPrefsRef.current
    const curPreset = cur.presets.find((p) => p.id === cur.activePresetId) ?? cur.presets[0]
    if (!curPreset) return
    const existingRule = curPreset.rules.find((r) => r.name === ruleName && r.action === action)
    const showLogNotice = (text: string) => {
      setStatusMessage(text)
      setLogActionNotice(text)
      if (logNoticeTimerRef.current !== null) {
        window.clearTimeout(logNoticeTimerRef.current)
      }
      logNoticeTimerRef.current = window.setTimeout(() => {
        setLogActionNotice(null)
      }, 3000)
    }
    if (existingRule && existingRule.enabled && existingRule.domains.includes(token)) {
      showLogNotice(
        `Домен ${domain} уже есть в «${curPreset.name}» (${action === 'proxy' ? 'Proxy' : 'Direct'}).`,
      )
      return
    }
    const nextPrefs: Preferences = {
      ...cur,
      presets: cur.presets.map((p) => {
        if (p.id !== curPreset.id) return p
        const idx = p.rules.findIndex((r) => r.name === ruleName && r.action === action)
        if (idx >= 0) {
          const existing = p.rules[idx]
          const domains = existing.domains.includes(token)
            ? existing.domains
            : [...existing.domains, token]
          const nextRules = p.rules.map((r, i) =>
            i === idx ? { ...r, enabled: true, domains } : r,
          )
          return { ...p, rules: nextRules }
        }
        return {
          ...p,
          rules: [
            {
              id: `rule-log-${action}-${Date.now()}`,
              name: ruleName,
              action,
              enabled: true,
              domains: [token],
              ips: [],
              processes: [],
            },
            ...p.rules,
          ],
        }
      }),
    }
    latestPrefsRef.current = nextPrefs
    dirtyVersionRef.current += 1
    setPrefs(nextPrefs)
    showLogNotice(
      `Домен ${domain} добавлен в «${curPreset.name}» (${action === 'proxy' ? 'Proxy' : 'Direct'}).`,
    )
  }, [])

  function requestDeleteSubscription(id: string) {
    if (refreshingSubId || deletingSubId || deletingServerId) return
    const sub = subscriptions.find((s) => s.id === id)
    setConfirmDialog({
      title: 'Удалить подписку?',
      description: `Подписка «${sub?.name ?? ''}» и все её серверы будут удалены. Если подключён сервер из этой подписки, VPN остановится.`,
      confirmLabel: 'Удалить подписку',
      onConfirm: () => void handleDeleteSubscription(id),
    })
  }

  async function handleDeleteSubscription(id: string) {
    if (refreshingSubId || deletingSubId || deletingServerId) return
    setDeletingSubId(id)
    selectSeqRef.current += 1
    const s = ++subMutSeqRef.current
    lastAppliedSubMutSeqRef.current = s
    try {
      const res = await deleteSubscription(id)
      setSubscriptions(res.subscriptions)
      setServers(res.servers)
      confirmedActiveServerIdRef.current = res.activeServerId
      setActiveServerId(res.activeServerId)
      if (res.connection) {
        latestConnectionRef.current = res.connection
        setConnection(res.connection)
      }
      if (serverFilter === id) setServerFilter('all')
    } catch (err) {
      setBannerError(extractErr(err))
    } finally {
      setDeletingSubId(null)
    }
  }

  async function handleImportQrFile(blob: Blob) {
    setImportFeedback(null)
    try {
      const decoded = await decodeQrFromImageBlob(blob)
      setImportText((prev) => (prev.trim() ? `${prev.trim()}\n${decoded}` : decoded))
    } catch (err) {
      setImportFeedback(extractErr(err))
    }
  }

  async function handleCopyServerUri(srv: ServerView) {
    try {
      const exported = await exportServerUri(srv.id)
      await copySecretToClipboard(exported.uri)
      if (exported.warning) {
        setBannerError(exported.warning)
      }
      setStatusMessage(`Ссылка профиля «${srv.name}» скопирована в буфер обмена.`)
      setCopiedServerId(srv.id)
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current)
      copyTimerRef.current = window.setTimeout(() => setCopiedServerId(null), 2000)
    } catch (err) {
      setBannerError(extractErr(err))
    }
  }

  async function handleShowServerQr(srv: ServerView) {
    const req = ++qrSeqRef.current
    qrTooLongRef.current = false
    setQrServerName(srv.name)
    setQrUri('')
    setQrDataUrl(null)
    setQrWarning(null)
    setQrCopied(false)
    setQrError(null)
    setQrModalOpen(true)
    try {
      const exported = await exportServerUri(srv.id)
      if (req !== qrSeqRef.current) return
      setQrUri(exported.uri)
      setQrWarning(exported.warning)
      try {
        const dataUrl = await generateQrDataUrl(exported.uri)
        if (req !== qrSeqRef.current) return
        setQrDataUrl(dataUrl)
      } catch {
        if (req !== qrSeqRef.current) return
        qrTooLongRef.current = true
        setQrError(QR_TOO_LONG_ERR)
      }
    } catch (err) {
      if (req !== qrSeqRef.current) return
      setQrModalOpen(false)
      setBannerError(extractErr(err))
    }
  }

  async function handleCopyQrUri() {
    if (!qrUri) return
    try {
      await copySecretToClipboard(qrUri)
      setQrError(qrTooLongRef.current ? QR_TOO_LONG_ERR : null)
      setQrCopied(true)
      setStatusMessage(`Ссылка профиля «${qrServerName}» скопирована в буфер обмена.`)
      if (qrCopyTimerRef.current !== null) window.clearTimeout(qrCopyTimerRef.current)
      qrCopyTimerRef.current = window.setTimeout(() => setQrCopied(false), 2000)
    } catch (err) {
      setQrError(extractErr(err))
    }
  }

  async function handleSelectFastest() {
    if (testingDelays || filteredServers.length === 0) return
    let candidate = pickFastestServer(filteredServers)
    if (!candidate) {
      setTestingDelays(true)
      setBannerError(null)
      try {
        const updated = await testAllDelays()
        setServers(updated)
        const nextFiltered = filterAndSortServers(
          updated,
          latestServerFilterRef.current,
          latestServerSearchRef.current,
          latestSortByPingRef.current,
        )
        candidate = pickFastestServer(nextFiltered)
      } catch (err) {
        setBannerError(extractErr(err))
        return
      } finally {
        setTestingDelays(false)
      }
    }
    if (!candidate) {
      setBannerError('Ни один сервер не ответил на замер Real Delay.')
      return
    }
    const ok = await handleSelectServer(candidate.id)
    if (ok) {
      setStatusMessage(`Выбран самый быстрый сервер: ${candidate.name} (${candidate.pingMs} ms).`)
    }
  }

  async function handleTestDelays() {
    if (testingDelays || servers.length === 0) return
    setTestingDelays(true)
    setBannerError(null)
    try {
      const updated = await testAllDelays()
      setServers(updated)
    } catch (err) {
      setBannerError(extractErr(err))
    } finally {
      setTestingDelays(false)
    }
  }

  async function handleUpdateGeo() {
    if (updatingGeo) return
    setUpdatingGeo(true)
    setBannerError(null)
    try {
      await flushDirtyPrefs()
      const report = await updateGeoFiles()
      const latestPreset =
        latestPrefsRef.current.presets.find((p) => p.id === latestPrefsRef.current.activePresetId) ??
        latestPrefsRef.current.presets[0]
      if (latestPreset) {
        const activeIssues = await validatePresetGeo(latestPreset.id).catch(() => null)
        if (activeIssues !== null) {
          setGeoIssues(activeIssues)
        }
      }
      if (report.presetReports.length > 0) {
        const details = report.presetReports
          .map((r) => `«${r.presetName}» (${r.issues.map((i) => i.tag).join(', ')})`)
          .join('; ')
        setBannerError(
          `Geo-базы обновлены (${report.source}), но найдены неизвестные теги в пресетах: ${details}.`,
        )
      } else {
        setStatusMessage(
          `Geo-базы обновлены (${report.source}: geosite ${report.geositeCount}, geoip ${report.geoipCount}).`,
        )
      }
    } catch (err) {
      setBannerError(extractErr(err))
    } finally {
      setUpdatingGeo(false)
    }
  }

  async function handleCheckXrayCore() {
    if (xrayOp !== null || connecting || resettingNetwork) return
    const startConnGen = connGenRef.current
    setXrayOp('check')
    setXrayUpdateNotice(null)
    try {
      const res = await checkXrayCoreUpdate()
      setAppInfo((prev) => ({
        ...prev,
        xrayVersion: res.currentVersion,
        xrayPinnedVersion: res.pinnedVersion,
        xrayIsCustom: res.isCustom,
      }))
      setXrayUpdateAvailable(res.updateAvailable)
      setXrayLatestVersion(res.updateAvailable ? res.latestVersion : null)
      setXrayCanInstall(res.canInstall)
      setXrayNeedsElevation(res.needsElevation)
      setXrayUpdateNotice(res.message)
      setStatusMessage(res.message)
    } catch (err) {
      // Ignore transient network errors when VPN state changed (toggle, server switch,
      // auto-reconnect) or a new connection attempt is currently in progress.
      if (connGenRef.current === startConnGen && !connectingRef.current) {
        setBannerError(extractErr(err))
      }
    } finally {
      setXrayOp(null)
    }
  }

  async function handleUpdateXrayCore() {
    if (xrayOp !== null || connecting || resettingNetwork || latestReadOnlyRef.current) return
    setXrayOp('update')
    setXrayUpdateNotice(null)
    setBannerError(null)
    try {
      await flushDirtyPrefs()
      const res = await updateXrayCore()
      setAppInfo((prev) => ({
        ...prev,
        xrayVersion: res.version,
        xrayPinnedVersion: res.pinnedVersion,
        xrayIsCustom: res.isCustom,
      }))
      setXrayUpdateAvailable(false)
      setXrayLatestVersion(null)
      if (res.connection) {
        latestConnectionRef.current = res.connection
        setConnection(res.connection)
      }
      setXrayUpdateNotice(res.message)
      setStatusMessage(res.message)
    } catch (err) {
      setBannerError(extractErr(err))
    } finally {
      setXrayOp(null)
    }
  }

  async function handleResetXrayCore() {
    if (xrayOp !== null || connecting || resettingNetwork || latestReadOnlyRef.current) return
    setXrayOp('reset')
    setXrayUpdateNotice(null)
    setBannerError(null)
    try {
      await flushDirtyPrefs()
      const res = await resetXrayCore()
      setAppInfo((prev) => ({
        ...prev,
        xrayVersion: res.version,
        xrayPinnedVersion: res.pinnedVersion,
        xrayIsCustom: res.isCustom,
      }))
      setXrayUpdateAvailable(false)
      setXrayLatestVersion(null)
      setXrayCanInstall(true)
      setXrayNeedsElevation(false)
      if (res.connection) {
        latestConnectionRef.current = res.connection
        setConnection(res.connection)
        if (res.connection.error) {
          lastConnErrorRef.current = res.connection.error
          setBannerError(res.connection.error)
        }
      }
      setXrayUpdateNotice(res.message)
      setStatusMessage(res.message)
    } catch (err) {
      setBannerError(extractErr(err))
    } finally {
      setXrayOp(null)
    }
  }

  async function refreshProcessList() {
    if (procLoading) return
    setProcLoading(true)
    setProcError(null)
    try {
      const items = await listProcesses()
      setProcCandidates(items)
    } catch (err) {
      setProcError(extractErr(err))
    } finally {
      setProcLoading(false)
    }
  }

  function openRuleModal() {
    setEditingRuleId(null)
    setDraftRuleName('')
    setDraftRuleAction('proxy')
    setDraftDomains('')
    setDraftIps('')
    setDraftProcesses([])
    setDraftProcInput('')
    setProcSearch('')
    setProcKindFilter('all')
    setRuleModalOpen(true)
    void refreshProcessList()
  }

  function openEditRuleModal(ruleId: string) {
    const rule = activePreset.rules.find((r) => r.id === ruleId)
    if (!rule) return
    setEditingRuleId(rule.id)
    setDraftRuleName(rule.name)
    setDraftRuleAction(rule.action)
    setDraftDomains(rule.domains.join(', '))
    setDraftIps(rule.ips.join(', '))
    setDraftProcesses([...rule.processes])
    setDraftProcInput('')
    setProcSearch('')
    setProcKindFilter('all')
    setRuleModalOpen(true)
    void refreshProcessList()
  }

  function renameActivePreset(name: string) {
    const trimmed = name.trim()
    if (!activePreset || activePreset.builtin || !trimmed) return
    updatePrefs((prev) => ({
      ...prev,
      presets: prev.presets.map((p) => (p.id === activePreset.id ? { ...p, name: trimmed } : p)),
    }))
  }

  function toggleProcessToken(token: string) {
    setDraftProcesses((prev) =>
      prev.includes(token) ? prev.filter((x) => x !== token) : [...prev, token],
    )
  }

  function addPreset() {
    const id = `custom-${crypto.randomUUID()}`
    updatePrefs((prev) => ({
      ...prev,
      activePresetId: id,
      presets: [
        ...prev.presets,
        {
          id,
          name: `Пресет #${prev.presets.length + 1}`,
          description: 'Пользовательские правила маршрутизации.',
          builtin: false,
          domainStrategy: 'IPIfNonMatch',
          defaultOutbound: 'proxy',
          rules: [],
        },
      ],
    }))
  }

  function requestDeleteActivePreset() {
    if (!activePreset || activePreset.builtin) return
    const targetId = activePreset.id
    const targetName = activePreset.name
    setConfirmDialog({
      title: 'Удалить пресет маршрутизации?',
      description: `Пресет «${targetName}» и все его правила будут удалены без возможности отмены.`,
      confirmLabel: 'Удалить пресет',
      onConfirm: () => {
        updatePrefs((prev) => {
          const presets = prev.presets.filter((p) => p.id !== targetId)
          return { ...prev, presets, activePresetId: presets[0]?.id ?? 'bypass-ru' }
        })
      },
    })
  }

  function saveDraftRule() {
    const domains = splitUniqueTokens(draftDomains)
    const ips = splitUniqueTokens(draftIps)
    const pendingProc = draftProcInput.trim()
    const processes =
      pendingProc && !draftProcesses.includes(pendingProc)
        ? [...draftProcesses, pendingProc]
        : draftProcesses
    if (domains.length === 0 && ips.length === 0 && processes.length === 0) return

    const resolvedName = draftRuleName.trim() || domains[0] || ips[0] || processes[0]
    if (editingRuleId) {
      updatePrefs((prev) => ({
        ...prev,
        presets: prev.presets.map((p) =>
          p.id === activePreset.id
            ? {
                ...p,
                rules: p.rules.map((r) =>
                  r.id === editingRuleId
                    ? {
                        ...r,
                        name: resolvedName,
                        action: draftRuleAction,
                        domains,
                        ips,
                        processes,
                      }
                    : r,
                ),
              }
            : p,
        ),
      }))
    } else {
      const newRule = {
        id: `rule-${crypto.randomUUID()}`,
        name: resolvedName,
        action: draftRuleAction,
        enabled: true,
        domains,
        ips,
        processes,
      }
      updatePrefs((prev) => ({
        ...prev,
        presets: prev.presets.map((p) =>
          p.id === activePreset.id ? { ...p, rules: [...p.rules, newRule] } : p,
        ),
      }))
    }
    setEditingRuleId(null)
    setDraftRuleName('')
    setDraftDomains('')
    setDraftIps('')
    setDraftProcesses([])
    setDraftProcInput('')
    setRuleModalOpen(false)
  }

  function moveRule(ruleId: string, dir: -1 | 1) {
    updatePrefs((prev) => ({
      ...prev,
      presets: prev.presets.map((p) => {
        if (p.id !== activePreset.id) return p
        const idx = p.rules.findIndex((r) => r.id === ruleId)
        const nextIdx = idx + dir
        if (idx < 0 || nextIdx < 0 || nextIdx >= p.rules.length) return p
        const rules = [...p.rules]
        ;[rules[idx], rules[nextIdx]] = [rules[nextIdx], rules[idx]]
        return { ...p, rules }
      }),
    }))
  }

  function toggleRule(ruleId: string, enabled: boolean) {
    updatePrefs((prev) => ({
      ...prev,
      presets: prev.presets.map((p) =>
        p.id === activePreset.id
          ? { ...p, rules: p.rules.map((r) => (r.id === ruleId ? { ...r, enabled } : r)) }
          : p,
      ),
    }))
  }

  function deleteRule(ruleId: string) {
    updatePrefs((prev) => ({
      ...prev,
      presets: prev.presets.map((p) =>
        p.id === activePreset.id
          ? { ...p, rules: p.rules.filter((r) => r.id !== ruleId) }
          : p,
      ),
    }))
  }

  // Keep ServerRow memo effective by passing stable ref-backed callbacks into ServersView.
  const serverRowActionsRef = useRef({
    select: handleSelectServer,
    copy: handleCopyServerUri,
    showQr: handleShowServerQr,
    del: handleDeleteServer,
  })
  serverRowActionsRef.current = {
    select: handleSelectServer,
    copy: handleCopyServerUri,
    showQr: handleShowServerQr,
    del: handleDeleteServer,
  }
  const onSelectServerStable = useCallback((id: string) => {
    void serverRowActionsRef.current.select(id)
  }, [])
  const onCopyServerUriStable = useCallback((srv: ServerView) => {
    void serverRowActionsRef.current.copy(srv)
  }, [])
  const onShowServerQrStable = useCallback((srv: ServerView) => {
    void serverRowActionsRef.current.showQr(srv)
  }, [])
  const onDeleteServerStable = useCallback((id: string) => {
    void serverRowActionsRef.current.del(id)
  }, [])

  const ThemeIcon = prefs.theme === 'dark' ? Moon : prefs.theme === 'light' ? Sun : Monitor
  const isBeta = appInfo.version.startsWith('0.')
  const displayVersion = formatVer(appInfo.version)

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-background text-foreground">
      {/* Sidebar — aligned 56px (h-14) top bar matching main header */}
      <aside className="flex w-60 shrink-0 flex-col border-r border-border bg-sidebar">
        <div className="flex h-14 items-center justify-between border-b border-border px-4">
          <div className="flex items-center gap-2.5 min-w-0">
            <NoctisLogo className="size-8" />
            <div className="min-w-0">
              <div className="flex items-center gap-1.5">
                <h1 className="truncate text-sm font-semibold leading-tight tracking-tight">
                  Noctis
                </h1>
                {isBeta ? (
                  <span className="rounded border border-turq-border bg-turq-soft px-1 py-px font-mono-num text-[10px] font-semibold uppercase tracking-wider text-turq-text">
                    Beta
                  </span>
                ) : null}
              </div>
              <div className="truncate font-mono-num text-xs text-muted-foreground">
                Xray {appInfo.xrayVersion}
              </div>
            </div>
          </div>
          <Button
            variant="outline"
            size="icon"
            onClick={cycleTheme}
            title={`Тема: ${prefs.theme}`}
            aria-label="Переключить тему"
          >
            <ThemeIcon />
          </Button>
        </div>

        <nav className="flex flex-1 flex-col gap-1 p-2.5" aria-label="Разделы">
          {NAV_ITEMS.map(({ id, label, icon: Icon }) => {
            const active = tab === id
            return (
              <button
                key={id}
                type="button"
                aria-current={active ? 'page' : undefined}
                onClick={() => setTab(id)}
                className={cn(
                  'btn-tactile flex h-9 items-center gap-2.5 rounded-lg px-3 text-left text-sm font-medium cursor-pointer',
                  active
                    ? 'bg-turq-soft text-turq-text'
                    : 'text-muted-foreground hover:bg-elevated hover:text-foreground',
                )}
              >
                <Icon className="size-4 shrink-0" />
                <span className="truncate">{label}</span>
                {id === 'servers' ? (
                  <span className="ml-auto rounded-md bg-elevated px-1.5 py-0.5 font-mono-num text-xs text-muted-foreground">
                    {servers.length}
                  </span>
                ) : null}
              </button>
            )
          })}
        </nav>

        <div className="flex flex-col gap-2.5 border-t border-border p-3">
          <Button
            variant="outline"
            className="w-full"
            onClick={() => {
              setImportFeedback(null)
              setImportOpen(true)
            }}
          >
            <ClipboardPaste />
            Вставить конфиг
          </Button>
          <div className="flex items-center justify-between gap-2 px-1 text-xs text-muted-foreground">
            <span className="min-w-0 truncate">
              {prefs.proxyMode === 'tun' ? `TUN (${prefs.tunName})` : 'SOCKS / HTTP'}
            </span>
            <span className="shrink-0 whitespace-nowrap font-mono-num">
              {prefs.socksPort} / {prefs.httpPort}
            </span>
          </div>
        </div>
      </aside>

      {/* Main workspace */}
      <main className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 shrink-0 items-center justify-between gap-3 border-b border-border bg-background px-5">
          <div className="flex min-w-0 flex-1 items-center gap-2">
            <span
              className={cn(
                'size-2.5 shrink-0 rounded-full transition-colors',
                connection.connected
                  ? connection.degraded
                    ? 'bg-warn'
                    : 'bg-primary'
                  : connection.killSwitchActive
                    ? 'bg-destructive'
                    : 'bg-muted-foreground',
              )}
            />
            <span className="min-w-0 truncate text-sm font-medium" aria-live="polite">
              {connection.connected
                ? `Подключено · ${connection.serverName ?? ''}`
                : connection.killSwitchActive
                  ? 'Kill Switch активен'
                  : 'Отключено'}
            </span>
            {connection.connected && connection.degraded ? (
              <Badge variant="warn" className="hidden sm:inline-flex">
                Нет ответа
              </Badge>
            ) : null}
            <Badge variant="muted" className="hidden lg:inline-flex">
              {displayVersion}
              {appInfo.isPortable ? ' · Portable' : ''}
            </Badge>
            {appInfo.isElevated ? (
              <Badge variant="default" className="hidden lg:inline-flex">
                Admin
              </Badge>
            ) : null}
            {connection.killSwitchActive ? (
              <Badge variant="destructive" className="hidden sm:inline-flex">
                Kill Switch
              </Badge>
            ) : null}
          </div>

          <div
            className="inline-flex shrink-0 rounded-lg border border-border bg-card p-0.5 text-xs"
            role="group"
            aria-label="Режим перехвата трафика"
          >
            {(
              [
                ['system', 'System Proxy'],
                ['tun', 'TUN'],
                ['manual', 'Manual'],
              ] as const
            ).map(([mode, label]) => {
              const active = prefs.proxyMode === mode
              return (
                <button
                  key={mode}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setProxyMode(mode)}
                  title={
                    active && appInfo.sessionProxyModeOverride
                      ? 'Временно для этой сессии (в настройках сохранён TUN). Нажмите ещё раз, чтобы сохранить System Proxy постоянно.'
                      : undefined
                  }
                  className={cn(
                    'h-7 whitespace-nowrap rounded-md px-2.5 font-medium transition-colors cursor-pointer',
                    active
                      ? 'bg-primary text-primary-foreground'
                      : 'text-muted-foreground hover:text-foreground',
                  )}
                >
                  {active && appInfo.sessionProxyModeOverride ? `${label} (сессия)` : label}
                </button>
              )
            })}
          </div>
        </header>

        {appInfo.readOnly || (appInfo.startupWarning && !startupWarningDismissed) || bannerError ? (
          <div
            role="alert"
            className="flex items-start justify-between gap-2.5 border-b border-[var(--danger-border)] bg-[var(--danger-soft)] px-5 py-2.5 text-xs text-destructive"
          >
            <div className="flex items-start gap-2">
              <AlertTriangle className="mt-0.5 size-4 shrink-0" />
              <span>
                {bannerError ??
                  (!startupWarningDismissed ? appInfo.startupWarning : null) ??
                  'Файл настроек открыт в режиме только для чтения — изменения не сохраняются на диск.'}
              </span>
            </div>
            {bannerError || (appInfo.startupWarning && !startupWarningDismissed) ? (
              <button
                type="button"
                onClick={() => {
                  if (bannerError) {
                    setBannerError(null)
                  } else {
                    setStartupWarningDismissed(true)
                  }
                }}
                className="shrink-0 font-medium underline cursor-pointer"
              >
                Скрыть
              </button>
            ) : null}
          </div>
        ) : null}

        {tab === 'connect' ? (
          <ConnectView
            connection={connection}
            connecting={connecting}
            busyLabel={
              xrayOp === 'update'
                ? 'Обновление…'
                : xrayOp === 'reset'
                  ? 'Сброс ядра…'
                  : resettingNetwork
                    ? 'Сброс сети…'
                    : null
            }
            statusMessage={statusMessage}
            activeServer={activeServer}
            activePreset={activePreset}
            onToggleConnection={() => void handleToggleConnection()}
            onReleaseKillSwitch={() => void handleReleaseKillSwitch()}
            onGoServers={() => setTab('servers')}
            onGoRouting={() => setTab('routing')}
            onOpenImport={() => {
              setImportFeedback(null)
              setImportOpen(true)
            }}
          />
        ) : null}

        {tab === 'servers' ? (
          <ServersView
            servers={servers}
            filteredServers={filteredServers}
            subscriptions={subscriptions}
            activeServerId={activeServer?.id ?? null}
            serverFilter={serverFilter}
            serverSearch={serverSearch}
            sortByPing={sortByPing}
            testingDelays={testingDelays}
            refreshingSubId={refreshingSubId}
            copiedServerId={copiedServerId}
            deletingServerId={deletingServerId}
            deletingSubId={deletingSubId}
            onSetServerFilter={setServerFilter}
            onSetServerSearch={setServerSearch}
            onToggleSortByPing={() => setSortByPing((v) => !v)}
            onSelectFastest={() => void handleSelectFastest()}
            onTestDelays={() => void handleTestDelays()}
            onOpenSubModal={() => {
              setSubFeedback(null)
              setSubOpen(true)
            }}
            onOpenImportModal={() => {
              setImportFeedback(null)
              setImportOpen(true)
            }}
            onToggleSubViaTunnel={(id, v) => void handleToggleSubViaTunnel(id, v)}
            onChangeSubUserAgent={(id, ua) => void handleChangeSubUserAgent(id, ua)}
            onRefreshSubscription={(id) => void handleRefreshSubscription(id)}
            onDeleteSubscription={requestDeleteSubscription}
            onSelectServer={onSelectServerStable}
            onCopyServerUri={onCopyServerUriStable}
            onShowServerQr={onShowServerQrStable}
            onDeleteServer={onDeleteServerStable}
          />
        ) : null}

        {tab === 'routing' ? (
          <RoutingView
            prefs={prefs}
            activePreset={activePreset}
            geoIssues={geoIssues}
            invalidGeoTagSet={invalidGeoTagSet}
            remoteDnsDraft={remoteDnsDraft}
            directDnsDraft={directDnsDraft}
            fieldErrors={fieldErrors}
            onAddPreset={addPreset}
            onSelectPreset={(id) => updatePrefs((prev) => ({ ...prev, activePresetId: id }))}
            onRenameActivePreset={renameActivePreset}
            onDeleteActivePreset={requestDeleteActivePreset}
            onOpenRuleModal={openRuleModal}
            onEditRule={openEditRuleModal}
            onChangeDomainStrategy={(val: DomainStrategy) =>
              updatePrefs((prev) => ({
                ...prev,
                presets: prev.presets.map((p) =>
                  p.id === activePreset.id ? { ...p, domainStrategy: val } : p,
                ),
              }))
            }
            onChangeDefaultOutbound={(val: 'proxy' | 'direct') =>
              updatePrefs((prev) => ({
                ...prev,
                presets: prev.presets.map((p) =>
                  p.id === activePreset.id ? { ...p, defaultOutbound: val } : p,
                ),
              }))
            }
            onToggleRule={toggleRule}
            onMoveRule={moveRule}
            onDeleteRule={deleteRule}
            onRemoteDnsDraftChange={setRemoteDnsDraft}
            onDirectDnsDraftChange={setDirectDnsDraft}
            onCommitDns={commitDns}
            onRevertDns={(field) => {
              if (field === 'remoteDns') setRemoteDnsDraft(prefs.dns.remoteDns)
              else setDirectDnsDraft(prefs.dns.directDns)
              clearFieldError(field)
            }}
            onToggleFakeIp={(v) =>
              updatePrefs((prev) => ({ ...prev, dns: { ...prev.dns, fakeIp: v } }))
            }
          />
        ) : null}

        {tab === 'settings' ? (
          <SettingsView
            appInfo={appInfo}
            prefs={prefs}
            displayVersion={displayVersion}
            formatVer={formatVer}
            socksDraft={socksDraft}
            httpDraft={httpDraft}
            mtuDraft={mtuDraft}
            tunNameDraft={tunNameDraft}
            lanUserDraft={lanUserDraft}
            lanPassDraft={lanPassDraft}
            fieldErrors={fieldErrors}
            updatingGeo={updatingGeo}
            xrayOp={xrayOp}
            coreBusy={connecting || xrayOp === 'update' || xrayOp === 'reset' || resettingNetwork}
            xrayUpdateNotice={xrayUpdateNotice}
            xrayUpdateAvailable={xrayUpdateAvailable}
            xrayLatestVersion={xrayLatestVersion}
            xrayCanInstall={xrayCanInstall}
            xrayNeedsElevation={xrayNeedsElevation}
            checkingUpdate={checkingUpdate}
            installingUpdate={installingUpdate}
            installingAllUsers={installingAllUsers}
            resettingNetwork={resettingNetwork}
            updateResult={updateResult}
            onUpdatePrefs={updatePrefs}
            onUpdateGeo={() => void handleUpdateGeo()}
            onCheckXrayCore={() => void handleCheckXrayCore()}
            onUpdateXrayCore={() => void handleUpdateXrayCore()}
            onResetXrayCore={() => void handleResetXrayCore()}
            onResetNetwork={() => void handleResetNetwork()}
            onSocksDraftChange={setSocksDraft}
            onHttpDraftChange={setHttpDraft}
            onCommitPort={commitPort}
            onRevertPort={(field) => {
              if (field === 'socksPort') setSocksDraft(String(prefs.socksPort))
              else setHttpDraft(String(prefs.httpPort))
              clearFieldError(field)
            }}
            onLanUserDraftChange={setLanUserDraft}
            onLanPassDraftChange={setLanPassDraft}
            onCommitLanAuth={commitLanAuth}
            onRevertLanAuth={() => {
              setLanUserDraft(prefs.lanUser)
              setLanPassDraft('')
              clearFieldError('lanAuth')
            }}
            onTunNameDraftChange={setTunNameDraft}
            onCommitTunName={commitTunName}
            onRevertTunName={() => {
              setTunNameDraft(prefs.tunName)
              clearFieldError('tunName')
            }}
            onMtuDraftChange={setMtuDraft}
            onCommitMtu={commitMtu}
            onRevertMtu={() => {
              setMtuDraft(String(prefs.tunMtu))
              clearFieldError('tunMtu')
            }}
            onRequestAdmin={() => {
              setUacActivateTun(false)
              setUacOpen(true)
            }}
            onCheckUpdates={() => void handleCheckUpdates()}
            onOpenInstallAllUsers={() => setInstallAllUsersOpen(true)}
            onOpenBackup={handleOpenBackupDialog}
          />
        ) : null}

        {tab === 'logs' ? (
          <LogsView
            debugMode={prefs.debugMode}
            actionNotice={logActionNotice}
            onToggleDebugMode={(v) => updatePrefs((prev) => ({ ...prev, debugMode: v }))}
            onClearLogs={() => {
              void clearCoreLogs()
                .then(() => clearLogsStore())
                .catch((err: unknown) => setBannerError(extractErr(err)))
            }}
            onOpenDiagnostics={() => void handleOpenDiagnostics()}
            onAddDomainRule={handleAddDomainFromLog}
          />
        ) : null}
      </main>

      <AppDialogs
        appInfo={appInfo}
        proxyMode={prefs.proxyMode}
        formatVer={formatVer}
        uacOpen={uacOpen}
        uacPending={uacPending}
        onUacOpenChange={setUacOpen}
        onConfirmUac={() => void handleConfirmUac()}
        taskDeleteOpen={taskDeleteOpen}
        taskDeletePending={taskDeletePending}
        onTaskDeleteOpenChange={setTaskDeleteOpen}
        onConfirmRemoveTask={() => void handleConfirmRemoveTask()}
        diagOpen={diagOpen}
        diagLoading={diagLoading}
        diagPreview={diagPreview}
        diagExporting={diagExporting}
        diagResult={diagResult}
        diagError={diagError}
        onDiagOpenChange={(open) => {
          setDiagOpen(open)
          if (!open) {
            diagSeqRef.current += 1
          }
        }}
        onExportDiagnostics={() => void handleExportDiagnostics()}
        onRevealDiagnostics={(p) => void handleRevealDiagnostics(p)}
        updateOpen={updateOpen}
        updateResult={updateResult}
        installingUpdate={installingUpdate}
        onUpdateOpenChange={setUpdateOpen}
        onOpenReleasePage={(url) => void handleOpenReleasePage(url)}
        onInstallUpdate={() => void handleInstallUpdate()}
        installAllUsersOpen={installAllUsersOpen}
        installingAllUsers={installingAllUsers}
        onInstallAllUsersOpenChange={setInstallAllUsersOpen}
        onConfirmInstallAllUsers={() => void handleInstallAllUsers()}
        importOpen={importOpen}
        importText={importText}
        importFeedback={importFeedback}
        importing={importing}
        onImportOpenChange={(open) => {
          setImportOpen(open)
          if (!open) {
            setImportText('')
            setImportFeedback(null)
          }
        }}
        onImportTextChange={setImportText}
        onImportQrFile={(blob) => void handleImportQrFile(blob)}
        onImportSubmit={() => void handleImportSubmit()}
        qrModalOpen={qrModalOpen}
        qrServerName={qrServerName}
        qrUri={qrUri}
        qrDataUrl={qrDataUrl}
        qrWarning={qrWarning}
        qrCopied={qrCopied}
        qrError={qrError}
        onQrModalOpenChange={(open) => {
          setQrModalOpen(open)
          if (!open) {
            qrSeqRef.current += 1
            setQrUri('')
            setQrDataUrl(null)
            setQrWarning(null)
            setQrCopied(false)
            setQrError(null)
          }
        }}
        onCopyQrUri={() => void handleCopyQrUri()}
        subOpen={subOpen}
        subName={subName}
        subUrl={subUrl}
        subViaTunnel={subViaTunnel}
        subUaPreset={subUaPreset}
        subCustomUa={subCustomUa}
        subSubmitting={subSubmitting}
        subFeedback={subFeedback}
        onSubOpenChange={(open) => {
          setSubOpen(open)
          if (!open) {
            setSubName('')
            setSubUrl('')
            setSubViaTunnel(false)
            setSubUaPreset('default')
            setSubCustomUa('')
            setSubFeedback(null)
          }
        }}
        onSubNameChange={setSubName}
        onSubUrlChange={setSubUrl}
        onSubViaTunnelChange={setSubViaTunnel}
        onSubUaPresetChange={setSubUaPreset}
        onSubCustomUaChange={setSubCustomUa}
        onAddSubscription={() => void handleAddSubscription()}
        backupOpen={backupOpen}
        backupTab={backupTab}
        backupPassword={backupPassword}
        backupPasswordConfirm={backupPasswordConfirm}
        backupImportFileName={backupImportFileName}
        backupImportRaw={backupImportRaw}
        backupBusy={backupBusy}
        backupExportResult={backupExportResult}
        backupFeedback={backupFeedback}
        onBackupOpenChange={(open) => {
          setBackupOpen(open)
          if (!open) {
            setBackupPassword('')
            setBackupPasswordConfirm('')
            setBackupImportRaw('')
            setBackupImportFileName(null)
            setBackupFeedback(null)
            setBackupExportResult(null)
          }
        }}
        onBackupTabChange={(t) => {
          setBackupTab(t)
          setBackupPassword('')
          setBackupPasswordConfirm('')
          setBackupFeedback(null)
          setBackupExportResult(null)
        }}
        onBackupPasswordChange={setBackupPassword}
        onBackupPasswordConfirmChange={setBackupPasswordConfirm}
        onBackupSelectFile={(name, content) => {
          setBackupImportFileName(name)
          setBackupImportRaw(content)
          setBackupFeedback(null)
        }}
        onBackupFileError={(msg) => {
          setBackupImportFileName(null)
          setBackupImportRaw('')
          setBackupFeedback(msg)
        }}
        onBackupExport={() => void handleExportBackup()}
        onBackupImport={() => void handleImportBackup()}
        onRevealBackup={(p) => void handleRevealBackup(p)}
        ruleModalOpen={ruleModalOpen}
        editingRuleId={editingRuleId}
        draftRuleName={draftRuleName}
        draftRuleAction={draftRuleAction}
        draftDomains={draftDomains}
        draftIps={draftIps}
        draftProcesses={draftProcesses}
        draftProcInput={draftProcInput}
        filteredProcCandidates={filteredProcCandidates}
        procLoading={procLoading}
        procError={procError}
        procSearch={procSearch}
        procKindFilter={procKindFilter}
        onRuleModalOpenChange={(open) => {
          setRuleModalOpen(open)
          if (!open) setProcError(null)
        }}
        onDraftRuleNameChange={setDraftRuleName}
        onDraftRuleActionChange={setDraftRuleAction}
        onDraftDomainsChange={setDraftDomains}
        onDraftIpsChange={setDraftIps}
        onDraftProcInputChange={setDraftProcInput}
        onProcSearchChange={setProcSearch}
        onProcKindFilterChange={setProcKindFilter}
        onRefreshProcessList={() => void refreshProcessList()}
        onAddDraftProcess={(token) => {
          setDraftProcesses((prev) => (prev.includes(token) ? prev : [...prev, token]))
          setDraftProcInput('')
        }}
        onRemoveDraftProcess={(item) =>
          setDraftProcesses((prev) => prev.filter((x) => x !== item))
        }
        onToggleProcessToken={toggleProcessToken}
        onSaveDraftRule={saveDraftRule}
        confirmDialog={confirmDialog}
        onConfirmDialogClose={() => setConfirmDialog(null)}
      />
    </div>
  )
}
