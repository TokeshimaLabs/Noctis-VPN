import { useEffect, useMemo, useRef, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  Archive,
  ArrowDown,
  ArrowUp,
  Check,
  ClipboardPaste,
  Download,
  ExternalLink,
  Folder,
  FolderOpen,
  GitFork,
  Link2,
  Loader2,
  Monitor,
  Moon,
  Plus,
  Power,
  RefreshCw,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Terminal,
  Trash2,
} from 'lucide-react'
import { NoctisLogo } from '@/components/NoctisLogo'
import { ProcessChipList } from '@/components/ProcessChipList'
import { ProtocolBadges } from '@/components/ProtocolBadges'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input, Textarea } from '@/components/ui/input'
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import {
  formatBytes,
  formatDuration,
  formatExpireDate,
  formatLogTime,
  formatSpeed,
} from '@/lib/format'
import {
  DEFAULT_PREFS,
  EMPTY_CONNECTION,
  EMPTY_TRAFFIC,
  addSubscription,
  checkForUpdates,
  clearCoreLogs,
  connectCore,
  deleteServer,
  deleteSubscription,
  disconnectCore,
  exportDiagnosticsArchive,
  getBootstrapState,
  importConfigs,
  installAppUpdate,
  listProcesses,
  openReleasePage,
  previewDiagnosticsArchive,
  refreshSubscription,
  relaunchAsAdmin,
  removeElevatedAutostartTask,
  revealDiagnosticsArchive,
  savePreferences,
  selectServer,
  setSubscriptionViaTunnel,
  subscribeCoreEvents,
  testAllDelays,
  updateGeoFiles,
  validatePresetGeo,
} from '@/lib/ipc'
import type {
  AppInfo,
  ConnectionStatus,
  DiagnosticsExportResult,
  DiagnosticsPreview,
  DomainStrategy,
  GeoSource,
  GeoTagIssue,
  LogEntry,
  Preferences,
  ProcessCandidate,
  ProxyMode,
  RuleAction,
  ServerView,
  SubscriptionView,
  ThemeMode,
  TrafficStats,
  UpdateCheckResult,
} from '@/lib/types'
import { cn } from '@/lib/utils'

type TabId = 'connect' | 'servers' | 'routing' | 'settings' | 'logs'
type LogLevelFilter = 'ALL' | 'INFO' | 'WARN' | 'ERROR' | 'DEBUG'
type ProcKindFilter = 'all' | 'app' | 'service'

const NAV_ITEMS: { id: TabId; label: string; icon: typeof Activity }[] = [
  { id: 'connect', label: 'Подключение', icon: Activity },
  { id: 'servers', label: 'Серверы', icon: Server },
  { id: 'routing', label: 'Маршруты и DNS', icon: GitFork },
  { id: 'settings', label: 'Настройки', icon: Settings },
  { id: 'logs', label: 'Логи', icon: Terminal },
]

const SPARKLINE_POINTS = 28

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

export default function App() {
  const [tab, setTab] = useState<TabId>('connect')
  const [prefs, setPrefs] = useState<Preferences>(DEFAULT_PREFS)
  const [servers, setServers] = useState<ServerView[]>([])
  const [subscriptions, setSubscriptions] = useState<SubscriptionView[]>([])
  const [activeServerId, setActiveServerId] = useState<string | null>(null)
  const [connection, setConnection] = useState<ConnectionStatus>(EMPTY_CONNECTION)
  const [traffic, setTraffic] = useState<TrafficStats>(EMPTY_TRAFFIC)
  const [speedHistory, setSpeedHistory] = useState<number[]>(() =>
    Array.from({ length: SPARKLINE_POINTS }, () => 0),
  )
  const [logs, setLogs] = useState<LogEntry[]>([])
  const [logFilter, setLogFilter] = useState<LogLevelFilter>('ALL')
  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000))

  const [appInfo, setAppInfo] = useState<AppInfo>({
    version: '0.2.1',
    xrayVersion: 'v26.11.9',
    isPortable: false,
    isElevated: false,
    dataDir: '%APPDATA%\\Noctis',
    startupWarning: null,
    readOnly: false,
  })
  const [ready, setReady] = useState(false)
  const [bannerError, setBannerError] = useState<string | null>(null)
  const [statusMessage, setStatusMessage] = useState<string>(
    'Добавьте профиль сервера и нажмите «Подключить».',
  )
  const [connecting, setConnecting] = useState(false)
  const [testingDelays, setTestingDelays] = useState(false)
  const [updatingGeo, setUpdatingGeo] = useState(false)
  const [refreshingSubId, setRefreshingSubId] = useState<string | null>(null)
  const [serverFilter, setServerFilter] = useState<string>('all')
  const [geoIssues, setGeoIssues] = useState<GeoTagIssue[]>([])

  const dirtyRef = useRef(false)
  const latestPrefsRef = useRef(prefs)
  const logsEndRef = useRef<HTMLDivElement | null>(null)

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
  const [subSubmitting, setSubSubmitting] = useState(false)
  const [subFeedback, setSubFeedback] = useState<string | null>(null)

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
  const [updateResult, setUpdateResult] = useState<UpdateCheckResult | null>(null)
  const [updateOpen, setUpdateOpen] = useState(false)
  const autoCheckedUpdatesRef = useRef(false)

  const [ruleModalOpen, setRuleModalOpen] = useState(false)
  const [draftRuleName, setDraftRuleName] = useState('')
  const [draftRuleAction, setDraftRuleAction] = useState<RuleAction>('proxy')
  const [draftDomains, setDraftDomains] = useState('')
  const [draftIps, setDraftIps] = useState('')
  const [draftProcesses, setDraftProcesses] = useState<string[]>([])
  const [draftProcInput, setDraftProcInput] = useState('')
  const [procCandidates, setProcCandidates] = useState<ProcessCandidate[]>([])
  const [procLoading, setProcLoading] = useState(false)
  const [procSearch, setProcSearch] = useState('')
  const [procKindFilter, setProcKindFilter] = useState<ProcKindFilter>('all')

  useEffect(() => {
    let unlisten: (() => void) | null = null
    let cancelled = false

    void getBootstrapState().then((boot) => {
      if (cancelled) return
      setAppInfo(boot.info)
      setPrefs(boot.prefs)
      setServers(boot.servers)
      setSubscriptions(boot.subscriptions)
      setActiveServerId(boot.activeServerId)
      setConnection(boot.connection)
      setTraffic(boot.traffic)
      setLogs(boot.logs)
      setSocksDraft(String(boot.prefs.socksPort))
      setHttpDraft(String(boot.prefs.httpPort))
      setMtuDraft(String(boot.prefs.tunMtu))
      setTunNameDraft(boot.prefs.tunName)
      setRemoteDnsDraft(boot.prefs.dns.remoteDns)
      setDirectDnsDraft(boot.prefs.dns.directDns)
      setLanUserDraft(boot.prefs.lanUser)
      setLanPassDraft(boot.prefs.lanPass)
      if (boot.servers.length > 0) {
        setStatusMessage(
          boot.connection.connected
            ? `Подключено (${modeLabel(boot.connection.proxyMode)}).`
            : 'Готов к подключению.',
        )
      }
      setReady(true)
    })

    void subscribeCoreEvents({
      onConnection: (status) => {
        setConnection(status)
        if (status.error) {
          setBannerError(status.error)
          setStatusMessage(status.error)
        } else if (status.connected) {
          setBannerError(null)
          setStatusMessage(
            `Подключено: ${status.serverName ?? ''} (${modeLabel(status.proxyMode)}).`,
          )
        } else {
          setStatusMessage('Отключено.')
        }
      },
      onTraffic: (sample) => {
        setTraffic(sample)
        setSpeedHistory((prev) => [...prev.slice(1), sample.downBps + sample.upBps])
      },
      onLog: (entry) => {
        setLogs((prev) => {
          const next = [...prev, entry]
          return next.length > 500 ? next.slice(next.length - 500) : next
        })
      },
    }).then((fn) => {
      if (cancelled) {
        fn()
      } else {
        unlisten = fn
      }
    })

    return () => {
      cancelled = true
      unlisten?.()
    }
  }, [])

  // Keep ref synced for flush-on-unload without touching refs during render
  useEffect(() => {
    latestPrefsRef.current = prefs
  }, [prefs])

  // Debounced preferences persistence + immediate flush on window unload
  useEffect(() => {
    if (!ready || !dirtyRef.current) return
    const timer = window.setTimeout(() => {
      dirtyRef.current = false
      void savePreferences(prefs)
        .then((nextConn) => {
          setBannerError(nextConn.error ?? null)
          setConnection(nextConn)
          if (nextConn.needsElevatedTaskRemoval) {
            setTaskDeleteOpen(true)
          }
        })
        .catch((err: unknown) => {
          setBannerError(extractErr(err))
        })
    }, 300)
    return () => window.clearTimeout(timer)
  }, [ready, prefs])

  useEffect(() => {
    const flushOnExit = () => {
      if (dirtyRef.current) {
        dirtyRef.current = false
        void savePreferences(latestPrefsRef.current)
      }
    }
    window.addEventListener('beforeunload', flushOnExit)
    return () => window.removeEventListener('beforeunload', flushOnExit)
  }, [])

  // Session duration ticker when connected
  useEffect(() => {
    if (!connection.connected) return
    const id = window.setInterval(() => {
      setNowSec(Math.floor(Date.now() / 1000))
    }, 1000)
    return () => window.clearInterval(id)
  }, [connection.connected])

  // Theme application
  useEffect(() => {
    const root = document.documentElement
    const applyTheme = (mode: ThemeMode) => {
      const preferLight =
        mode === 'light' ||
        (mode === 'system' && window.matchMedia('(prefers-color-scheme: light)').matches)
      root.classList.toggle('light', preferLight)
      document
        .querySelector('meta[name="theme-color"]')
        ?.setAttribute('content', preferLight ? '#f5f7f9' : '#060709')
    }
    applyTheme(prefs.theme)
    if (prefs.theme !== 'system') return
    const mq = window.matchMedia('(prefers-color-scheme: light)')
    const onChange = () => applyTheme('system')
    mq.addEventListener('change', onChange)
    return () => mq.removeEventListener('change', onChange)
  }, [prefs.theme])

  // Silent one-shot update check on startup when autoCheckUpdates is enabled
  useEffect(() => {
    if (!ready || !prefs.autoCheckUpdates || autoCheckedUpdatesRef.current) return
    autoCheckedUpdatesRef.current = true
    const timer = window.setTimeout(() => {
      void checkForUpdates()
        .then((res) => {
          setUpdateResult(res)
          if (res.updateAvailable && res.latestVersion) {
            setStatusMessage(
              `Доступно обновление Noctis v${res.latestVersion} (откройте «Настройки»).`,
            )
          }
        })
        .catch(() => {
          // Silent background check: ignore transient network errors on startup.
        })
    }, 4000)
    return () => window.clearTimeout(timer)
  }, [ready, prefs.autoCheckUpdates])

  // Global Ctrl+V shortcut to open quick import with clipboard content
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (!(e.ctrlKey || e.metaKey) || e.key.toLowerCase() !== 'v') return
      if (importOpen || subOpen || ruleModalOpen || uacOpen || taskDeleteOpen || diagOpen || updateOpen) return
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
      void navigator.clipboard.readText().then((clip) => {
        const text = clip.trim()
        if (!text) return
        setImportText(text)
        setImportFeedback(null)
        setImportOpen(true)
      })
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [importOpen, subOpen, ruleModalOpen, uacOpen, taskDeleteOpen, diagOpen, updateOpen])

  // Auto-scroll logs when viewing Logs tab
  useEffect(() => {
    if (tab === 'logs') {
      logsEndRef.current?.scrollIntoView({ behavior: 'auto' })
    }
  }, [tab, logs.length])

  const activePreset = useMemo(
    () => prefs.presets.find((p) => p.id === prefs.activePresetId) ?? prefs.presets[0],
    [prefs.presets, prefs.activePresetId],
  )

  // Validate geosite:/geoip: tags in the active preset against actual .dat files
  useEffect(() => {
    if (!ready || !activePreset) return
    let cancelled = false
    const timer = window.setTimeout(() => {
      void validatePresetGeo(activePreset.id)
        .then((issues) => {
          if (!cancelled) setGeoIssues(issues)
        })
        .catch(() => {
          if (!cancelled) setGeoIssues([])
        })
    }, 350)
    return () => {
      cancelled = true
      window.clearTimeout(timer)
    }
  }, [ready, activePreset])

  const invalidGeoTagSet = useMemo(
    () => new Set(geoIssues.map((i) => `${i.ruleId}::${i.tag}`)),
    [geoIssues],
  )

  const activeServer = useMemo(
    () => servers.find((s) => s.id === activeServerId) ?? servers[0] ?? null,
    [servers, activeServerId],
  )

  const filteredServers = useMemo(() => {
    if (serverFilter === 'all') return servers
    if (serverFilter === 'manual') return servers.filter((s) => s.subscriptionId === null)
    return servers.filter((s) => s.subscriptionId === serverFilter)
  }, [servers, serverFilter])

  const filteredLogs = useMemo(() => {
    if (logFilter === 'ALL') return logs
    return logs.filter((l) => l.level === logFilter)
  }, [logs, logFilter])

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
    dirtyRef.current = true
    setPrefs(updater)
  }

  function commitPort(field: 'socksPort' | 'httpPort', raw: string) {
    const trimmed = raw.trim()
    const parsed = Number(trimmed)
    const valid = /^\d+$/.test(trimmed) && parsed >= 1 && parsed <= 65535
    if (!valid) {
      setFieldErrors((prev) => ({ ...prev, [field]: 'Порт должен быть от 1 до 65535.' }))
      return
    }
    const other = field === 'socksPort' ? prefs.httpPort : prefs.socksPort
    if (parsed === other) {
      setFieldErrors((prev) => ({ ...prev, [field]: 'SOCKS5 и HTTP порты не могут совпадать.' }))
      return
    }
    setFieldErrors((prev) => {
      const next = { ...prev }
      delete next.socksPort
      delete next.httpPort
      return next
    })
    if (prefs[field] !== parsed) {
      updatePrefs((prev) => ({ ...prev, [field]: parsed }))
    }
  }

  function commitMtu(raw: string) {
    const trimmed = raw.trim()
    const parsed = Number(trimmed)
    const valid = /^\d+$/.test(trimmed) && parsed >= 576 && parsed <= 65535
    if (!valid) {
      setFieldErrors((prev) => ({ ...prev, tunMtu: 'MTU должен быть от 576 до 65535.' }))
      return
    }
    setFieldErrors((prev) => {
      const next = { ...prev }
      delete next.tunMtu
      return next
    })
    if (prefs.tunMtu !== parsed) {
      updatePrefs((prev) => ({ ...prev, tunMtu: parsed }))
    }
  }

  function commitTunName(raw: string) {
    const trimmed = raw.trim()
    if (!/^[a-zA-Z0-9_-]{1,32}$/.test(trimmed)) {
      setFieldErrors((prev) => ({
        ...prev,
        tunName: 'Только латиница, цифры, "-" и "_" (1–32 символа).',
      }))
      return
    }
    setFieldErrors((prev) => {
      const next = { ...prev }
      delete next.tunName
      return next
    })
    if (prefs.tunName !== trimmed) {
      updatePrefs((prev) => ({ ...prev, tunName: trimmed }))
    }
  }

  function commitDns(field: 'remoteDns' | 'directDns', raw: string) {
    const trimmed = raw.trim()
    if (!trimmed || /\s/.test(trimmed)) {
      setFieldErrors((prev) => ({
        ...prev,
        [field]: 'Укажите IP, хост или https://-адрес DoH без пробелов.',
      }))
      return
    }
    setFieldErrors((prev) => {
      const next = { ...prev }
      delete next[field]
      return next
    })
    if (prefs.dns[field] !== trimmed) {
      updatePrefs((prev) => ({ ...prev, dns: { ...prev.dns, [field]: trimmed } }))
    }
  }

  function commitLanAuth(userRaw: string, passRaw: string) {
    const user = userRaw.trim()
    const hasUser = user.length > 0
    const hasPass = passRaw.length > 0
    if (hasUser !== hasPass) {
      setFieldErrors((prev) => ({
        ...prev,
        lanAuth: 'Заполните и логин, и пароль LAN, либо оставьте оба поля пустыми.',
      }))
      return
    }
    setFieldErrors((prev) => {
      const next = { ...prev }
      delete next.lanAuth
      return next
    })
    if (prefs.lanUser !== user || prefs.lanPass !== passRaw) {
      updatePrefs((prev) => ({ ...prev, lanUser: user, lanPass: passRaw }))
    }
  }

  function cycleTheme() {
    const order: ThemeMode[] = ['dark', 'light', 'system']
    const next = order[(order.indexOf(prefs.theme) + 1) % order.length]
    updatePrefs((prev) => ({ ...prev, theme: next }))
  }

  function setProxyMode(mode: ProxyMode) {
    if (mode === 'tun' && !appInfo.isElevated) {
      setUacActivateTun(true)
      setUacOpen(true)
      return
    }
    updatePrefs((prev) => ({ ...prev, proxyMode: mode }))
  }

  async function handleConfirmUac() {
    if (uacPending) return
    setUacPending(true)
    try {
      if (dirtyRef.current) {
        dirtyRef.current = false
        await savePreferences(prefs)
      }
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
    setDiagOpen(true)
    setDiagLoading(true)
    setDiagResult(null)
    setDiagError(null)
    try {
      const preview = await previewDiagnosticsArchive()
      setDiagPreview(preview)
    } catch (err) {
      setDiagError(extractErr(err))
    } finally {
      setDiagLoading(false)
    }
  }

  async function handleExportDiagnostics() {
    if (diagExporting) return
    setDiagExporting(true)
    setDiagError(null)
    try {
      const res = await exportDiagnosticsArchive()
      setDiagResult(res)
      setStatusMessage(`Архив диагностики сохранён: ${res.path}`)
    } catch (err) {
      setDiagError(extractErr(err))
    } finally {
      setDiagExporting(false)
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
    if (installingUpdate) return
    setInstallingUpdate(true)
    setBannerError(null)
    try {
      await installAppUpdate()
    } catch (err) {
      setUpdateOpen(false)
      setBannerError(extractErr(err))
    } finally {
      setInstallingUpdate(false)
    }
  }

  async function handleToggleConnection() {
    if (connecting) return
    if (!connection.connected && prefs.proxyMode === 'tun' && !appInfo.isElevated) {
      setUacActivateTun(true)
      setUacOpen(true)
      return
    }
    setConnecting(true)
    setBannerError(null)
    try {
      if (dirtyRef.current) {
        dirtyRef.current = false
        await savePreferences(prefs)
      }
      if (connection.connected) {
        const next = await disconnectCore()
        setConnection(next)
        setStatusMessage('Отключено.')
      } else {
        setStatusMessage(
          prefs.proxyMode === 'tun'
            ? 'Запуск Xray-core и поднятие интерфейса Wintun...'
            : 'Запуск Xray-core...',
        )
        const next = await connectCore()
        setConnection(next)
        setNowSec(Math.floor(Date.now() / 1000))
        setStatusMessage(`Подключено: ${next.serverName ?? ''} (${modeLabel(next.proxyMode)}).`)
      }
    } catch (err) {
      const msg = extractErr(err)
      setBannerError(msg)
      setStatusMessage(msg)
    } finally {
      setConnecting(false)
    }
  }

  async function handleReleaseKillSwitch() {
    try {
      const next = await disconnectCore()
      setConnection(next)
      setBannerError(null)
      setStatusMessage('Блокировка Kill Switch снята.')
    } catch (err) {
      setBannerError(extractErr(err))
    }
  }

  async function handleSelectServer(id: string) {
    setActiveServerId(id)
    try {
      const next = await selectServer(id)
      setConnection(next)
      setBannerError(null)
    } catch (err) {
      setBannerError(extractErr(err))
    }
  }

  async function handleDeleteServer(id: string) {
    try {
      const res = await deleteServer(id)
      setServers(res.servers)
      setActiveServerId(res.activeServerId)
      setConnection(res.connection)
      setBannerError(null)
    } catch (err) {
      setBannerError(extractErr(err))
    }
  }

  async function handleImportSubmit() {
    if (!importText.trim() || importing) return
    setImporting(true)
    setImportFeedback(null)
    try {
      const res = await importConfigs(importText)
      setServers(res.servers)
      setActiveServerId(res.activeServerId)
      setBannerError(null)
      if (res.errors.length > 0) {
        setImportFeedback(
          `Добавлено профилей: ${res.importedCount}. Пропущено с ошибками:\n${res.errors.join('\n')}`,
        )
      } else {
        setImportText('')
        setImportOpen(false)
        setStatusMessage(`Импортировано профилей: ${res.importedCount}.`)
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
      const res = await addSubscription(subName, subUrl, subViaTunnel)
      setSubscriptions(res.subscriptions)
      setServers(res.servers)
      setActiveServerId(res.activeServerId)
      setBannerError(res.warning)
      if (res.errors.length > 0) {
        setSubFeedback(
          `Подписка добавлена (${res.importedCount} серверов). Ошибки строк:\n${res.errors.join('\n')}`,
        )
      } else {
        setSubName('')
        setSubUrl('')
        setSubViaTunnel(false)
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
    if (refreshingSubId) return
    setRefreshingSubId(id)
    setBannerError(null)
    try {
      const res = await refreshSubscription(id)
      setSubscriptions(res.subscriptions)
      setServers(res.servers)
      setActiveServerId(res.activeServerId)
      if (res.warning) setBannerError(res.warning)
      setStatusMessage(`Подписка обновлена (${res.importedCount} серверов).`)
    } catch (err) {
      setBannerError(extractErr(err))
    } finally {
      setRefreshingSubId(null)
    }
  }

  async function handleToggleSubViaTunnel(id: string, viaTunnel: boolean) {
    try {
      const updated = await setSubscriptionViaTunnel(id, viaTunnel)
      setSubscriptions(updated)
    } catch (err) {
      setBannerError(extractErr(err))
    }
  }

  async function handleDeleteSubscription(id: string) {
    try {
      const res = await deleteSubscription(id)
      setSubscriptions(res.subscriptions)
      setServers(res.servers)
      setActiveServerId(res.activeServerId)
      if (res.connection) setConnection(res.connection)
      if (serverFilter === id) setServerFilter('all')
    } catch (err) {
      setBannerError(extractErr(err))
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
      if (dirtyRef.current) {
        dirtyRef.current = false
        await savePreferences(prefs)
      }
      const report = await updateGeoFiles()
      if (activePreset) {
        const activeIssues = await validatePresetGeo(activePreset.id)
        setGeoIssues(activeIssues)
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

  async function refreshProcessList() {
    if (procLoading) return
    setProcLoading(true)
    try {
      const items = await listProcesses()
      setProcCandidates(items)
    } catch (err) {
      setBannerError(extractErr(err))
    } finally {
      setProcLoading(false)
    }
  }

  function openRuleModal() {
    setProcSearch('')
    setProcKindFilter('all')
    setRuleModalOpen(true)
    void refreshProcessList()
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

  function deleteActivePreset() {
    if (!activePreset || activePreset.builtin) return
    updatePrefs((prev) => {
      const presets = prev.presets.filter((p) => p.id !== activePreset.id)
      return { ...prev, presets, activePresetId: presets[0]?.id ?? 'bypass-ru' }
    })
  }

  function saveDraftRule() {
    const splitUnique = (raw: string) =>
      Array.from(
        new Set(
          raw
            .split(/[\n,;]+/)
            .map((s) => s.trim())
            .filter(Boolean),
        ),
      )
    const domains = splitUnique(draftDomains)
    const ips = splitUnique(draftIps)
    if (domains.length === 0 && ips.length === 0 && draftProcesses.length === 0) return

    const newRule = {
      id: `rule-${crypto.randomUUID()}`,
      name: draftRuleName.trim() || domains[0] || ips[0] || draftProcesses[0],
      action: draftRuleAction,
      enabled: true,
      domains,
      ips,
      processes: draftProcesses,
    }
    updatePrefs((prev) => ({
      ...prev,
      presets: prev.presets.map((p) =>
        p.id === activePreset.id ? { ...p, rules: [...p.rules, newRule] } : p,
      ),
    }))
    setDraftRuleName('')
    setDraftDomains('')
    setDraftIps('')
    setDraftProcesses([])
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

  const sparklinePoints = useMemo(() => {
    const max = Math.max(...speedHistory, 1024)
    return speedHistory
      .map((val, idx) => {
        const x = (idx / (SPARKLINE_POINTS - 1)) * 100
        const y = 26 - (val / max) * 22
        return `${x.toFixed(1)},${y.toFixed(1)}`
      })
      .join(' ')
  }, [speedHistory])

  const ThemeIcon =
    prefs.theme === 'dark' ? Moon : prefs.theme === 'light' ? Sun : Monitor
  const formatVer = (v: string) => (v.startsWith('0.') ? `v${v} Beta` : `v${v}`)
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
                <span className="truncate text-sm font-semibold leading-tight tracking-tight">
                  Noctis
                </span>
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
          <div className="flex items-center justify-between px-1 text-xs text-muted-foreground">
            <span>{prefs.proxyMode === 'tun' ? `TUN (${prefs.tunName})` : 'SOCKS / HTTP'}</span>
            <span className="font-mono-num">
              {prefs.socksPort} / {prefs.httpPort}
            </span>
          </div>
        </div>
      </aside>

      {/* Main workspace */}
      <main className="flex min-w-0 flex-1 flex-col">
        {/* Top bar — exact h-14 height aligned with sidebar header */}
        <header className="flex h-14 shrink-0 items-center justify-between gap-3 border-b border-border bg-background px-5">
          <div className="flex min-w-0 flex-1 items-center gap-2">
            <span
              className={cn(
                'size-2.5 shrink-0 rounded-full transition-colors',
                connection.connected
                  ? 'bg-primary'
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
            <Badge variant="muted" className="hidden sm:inline-flex">
              {displayVersion}
              {appInfo.isPortable ? ' · Portable' : ''}
            </Badge>
            {appInfo.isElevated ? (
              <Badge variant="default" className="hidden md:inline-flex">
                Admin
              </Badge>
            ) : null}
            {connection.killSwitchActive ? (
              <Badge variant="destructive" className="hidden md:inline-flex">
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
                  onClick={() => setProxyMode(mode)}
                  className={cn(
                    'h-7 whitespace-nowrap rounded-md px-2.5 font-medium transition-colors cursor-pointer',
                    active
                      ? 'bg-primary text-primary-foreground'
                      : 'text-muted-foreground hover:text-foreground',
                  )}
                >
                  {label}
                </button>
              )
            })}
          </div>
        </header>

        {/* Startup / Runtime error banner */}
        {appInfo.startupWarning || bannerError ? (
          <div
            role="alert"
            className="flex items-start justify-between gap-2.5 border-b border-[rgba(248,113,113,0.32)] bg-[var(--danger-soft)] px-5 py-2.5 text-xs text-destructive"
          >
            <div className="flex items-start gap-2">
              <AlertTriangle className="mt-0.5 size-4 shrink-0" />
              <span>{bannerError ?? appInfo.startupWarning}</span>
            </div>
            {bannerError ? (
              <button
                type="button"
                onClick={() => setBannerError(null)}
                className="shrink-0 font-medium underline cursor-pointer"
              >
                Скрыть
              </button>
            ) : null}
          </div>
        ) : null}

        {/* View 1: Connect */}
        {tab === 'connect' ? (
          <section className="flex flex-1 flex-col justify-between gap-6 overflow-y-auto p-6">
            <div className="flex flex-1 flex-col items-center justify-center gap-5">
              <div
                className={cn(
                  'relative flex size-44 items-center justify-center',
                  connection.connected && 'core-connected',
                  connecting && 'core-connecting',
                )}
              >
                <svg
                  className="pointer-events-none absolute inset-0 size-full -rotate-90"
                  viewBox="0 0 176 176"
                  aria-hidden="true"
                >
                  <circle
                    cx="88"
                    cy="88"
                    r="75"
                    fill="none"
                    stroke="var(--border-subtle)"
                    strokeWidth="2.5"
                  />
                  <circle
                    cx="88"
                    cy="88"
                    r="75"
                    fill="none"
                    stroke="var(--turq)"
                    strokeWidth="3"
                    strokeLinecap="round"
                    className="core-ring-progress"
                  />
                </svg>
                <button
                  type="button"
                  disabled={connecting}
                  onClick={() => void handleToggleConnection()}
                  className={cn(
                    'btn-tactile flex size-32 flex-col items-center justify-center gap-1.5 rounded-full border bg-card cursor-pointer disabled:opacity-70',
                    connection.connected
                      ? 'border-turq-border bg-turq-soft'
                      : 'border-border-strong hover:border-turq-border',
                  )}
                >
                  {connecting ? (
                    <Loader2 className="size-8 animate-spin text-turq-text" />
                  ) : (
                    <Power
                      className={cn(
                        'size-8',
                        connection.connected ? 'text-turq-text' : 'text-foreground',
                      )}
                    />
                  )}
                  <span
                    className={cn(
                      'text-xs font-medium',
                      connection.connected ? 'text-turq-text' : 'text-muted-foreground',
                    )}
                  >
                    {connecting
                      ? 'Запуск...'
                      : connection.connected
                        ? 'Отключить'
                        : 'Подключить'}
                  </span>
                </button>
              </div>

              <div className="flex flex-col items-center gap-2 text-center">
                <div className="font-mono-num text-2xl font-semibold tracking-tight">
                  {connection.connected
                    ? formatDuration(connection.startedAt, nowSec)
                    : '00:00:00'}
                </div>
                <div className="max-w-md text-xs text-muted-foreground">{statusMessage}</div>
                {!connection.connected && connection.killSwitchActive ? (
                  <Button
                    variant="destructive"
                    size="sm"
                    onClick={() => void handleReleaseKillSwitch()}
                  >
                    <ShieldAlert />
                    Снять Kill Switch
                  </Button>
                ) : null}
              </div>

              <div className="flex w-full max-w-md items-center justify-between gap-3 rounded-xl border border-border bg-card p-3.5">
                <div className="flex min-w-0 flex-col gap-1">
                  {activeServer ? (
                    <>
                      <div className="flex items-center gap-2">
                        <span className="truncate text-sm font-medium">{activeServer.name}</span>
                        <ProtocolBadges
                          protocol={activeServer.protocol}
                          security={activeServer.security}
                        />
                      </div>
                      <span className="truncate font-mono-num text-xs text-muted-foreground">
                        {activeServer.address}:{activeServer.port}
                        {activeServer.pingMs !== null
                          ? activeServer.pingMs < 0
                            ? ' · таймаут'
                            : ` · ${activeServer.pingMs} ms`
                          : ''}
                      </span>
                    </>
                  ) : (
                    <>
                      <span className="text-sm font-medium">Профиль не выбран</span>
                      <span className="text-xs text-muted-foreground">
                        Вставьте ссылку vless://, vmess://, trojan://, ss:// или JSON (Ctrl+V)
                      </span>
                    </>
                  )}
                </div>
                <Button variant="subtle" size="sm" onClick={() => setTab('servers')}>
                  Серверы
                </Button>
              </div>
            </div>

            <div className="grid grid-cols-3 gap-3">
              <div className="flex flex-col justify-between gap-2 rounded-xl border border-border bg-card p-3.5">
                <div className="flex items-center justify-between text-xs text-muted-foreground">
                  <span>Трафик</span>
                  <span className="font-mono-num text-turq-text">
                    {formatSpeed(traffic.downBps + traffic.upBps)}
                  </span>
                </div>
                <svg
                  viewBox="0 0 100 28"
                  preserveAspectRatio="none"
                  className="h-7 w-full"
                  aria-hidden="true"
                >
                  <polyline
                    fill="none"
                    stroke="var(--turq)"
                    strokeWidth="1.5"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    points={sparklinePoints}
                  />
                </svg>
                <div className="flex items-center justify-between font-mono-num text-xs text-muted-foreground">
                  <span>↓ {formatBytes(traffic.totalDown)}</span>
                  <span>↑ {formatBytes(traffic.totalUp)}</span>
                </div>
              </div>

              <div className="flex flex-col justify-between gap-2 rounded-xl border border-border bg-card p-3.5">
                <span className="text-xs text-muted-foreground">Маршрутизация</span>
                <span className="truncate text-sm font-medium">{activePreset.name}</span>
                <div className="flex items-center justify-between text-xs">
                  <span className="text-muted-foreground">
                    Правил: {activePreset.rules.filter((r) => r.enabled).length}
                  </span>
                  <button
                    type="button"
                    onClick={() => setTab('routing')}
                    className="font-medium text-turq-text hover:underline cursor-pointer"
                  >
                    Настроить
                  </button>
                </div>
              </div>

              <div className="flex flex-col justify-between gap-2 rounded-xl border border-border bg-card p-3.5">
                <span className="text-xs text-muted-foreground">Быстрый импорт</span>
                <span className="text-xs text-muted-foreground">
                  URI, подписка или сырой Xray JSON
                </span>
                <Button
                  size="sm"
                  className="w-full"
                  onClick={() => {
                    setImportFeedback(null)
                    setImportOpen(true)
                  }}
                >
                  Вставить конфиг
                </Button>
              </div>
            </div>
          </section>
        ) : null}

        {/* View 2: Servers & Subscriptions */}
        {tab === 'servers' ? (
          <section className="flex flex-1 flex-col gap-4 overflow-y-auto p-6">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-col gap-0.5">
                <h2 className="text-base font-semibold">Серверы и подписки</h2>
                <p className="text-xs text-muted-foreground">
                  Профили VLESS, VMess, Trojan, Shadowsocks, подписки и замер Real Delay.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <Button
                  variant="outline"
                  size="sm"
                  disabled={testingDelays || servers.length === 0}
                  onClick={() => void handleTestDelays()}
                >
                  <RefreshCw className={cn(testingDelays && 'animate-spin')} />
                  {testingDelays ? 'Замер...' : 'Проверить пинг'}
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    setSubFeedback(null)
                    setSubOpen(true)
                  }}
                >
                  <Link2 />
                  Подписка
                </Button>
                <Button
                  size="sm"
                  onClick={() => {
                    setImportFeedback(null)
                    setImportOpen(true)
                  }}
                >
                  <Plus />
                  Вставить конфиг
                </Button>
              </div>
            </div>

            {subscriptions.length > 0 ? (
              <div className="flex flex-col gap-2.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  {(
                    [
                      ['all', `Все (${servers.length})`],
                      [
                        'manual',
                        `Вручную (${servers.filter((s) => s.subscriptionId === null).length})`,
                      ],
                      ...subscriptions.map(
                        (sub) =>
                          [
                            sub.id,
                            `${sub.name} (${servers.filter((s) => s.subscriptionId === sub.id).length})`,
                          ] as const,
                      ),
                    ] as const
                  ).map(([id, label]) => (
                    <button
                      key={id}
                      type="button"
                      onClick={() => setServerFilter(id)}
                      className={cn(
                        'h-7 rounded-lg border px-2.5 text-xs font-medium cursor-pointer transition-colors',
                        serverFilter === id
                          ? 'border-turq-border bg-turq-soft text-turq-text'
                          : 'border-border bg-card text-muted-foreground hover:text-foreground',
                      )}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                  {subscriptions.map((sub) => {
                    const used = (sub.upload ?? 0) + (sub.download ?? 0)
                    const expireStr = formatExpireDate(sub.expire)
                    return (
                      <div
                        key={sub.id}
                        className="flex items-center justify-between gap-3 rounded-xl border border-border bg-card px-3.5 py-2.5"
                      >
                        <div className="flex min-w-0 flex-col gap-0.5">
                          <div className="flex items-center gap-2">
                            <span className="truncate text-sm font-medium">{sub.name}</span>
                            <span className="truncate font-mono-num text-xs text-muted-foreground">
                              {sub.host}
                            </span>
                          </div>
                          <div className="flex flex-wrap items-center gap-2 font-mono-num text-xs text-muted-foreground">
                            {sub.total ? (
                              <span>
                                {formatBytes(used)} / {formatBytes(sub.total)}
                              </span>
                            ) : null}
                            {expireStr ? <span>до {expireStr}</span> : null}
                            {sub.updateIntervalHours ? (
                              <span>каждые {sub.updateIntervalHours}ч</span>
                            ) : null}
                          </div>
                        </div>
                        <div className="flex shrink-0 items-center gap-2">
                          <label className="flex items-center gap-1.5 text-xs text-muted-foreground">
                            <span>Через туннель</span>
                            <Switch
                              checked={sub.viaTunnel}
                              onCheckedChange={(v) => void handleToggleSubViaTunnel(sub.id, v)}
                            />
                          </label>
                          <Button
                            variant="ghost"
                            size="icon"
                            disabled={refreshingSubId !== null}
                            aria-label={`Обновить подписку ${sub.name}`}
                            onClick={() => void handleRefreshSubscription(sub.id)}
                          >
                            <RefreshCw
                              className={cn(refreshingSubId === sub.id && 'animate-spin')}
                            />
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon"
                            aria-label={`Удалить подписку ${sub.name}`}
                            onClick={() => void handleDeleteSubscription(sub.id)}
                            className="text-muted-foreground hover:text-destructive"
                          >
                            <Trash2 />
                          </Button>
                        </div>
                      </div>
                    )
                  })}
                </div>
              </div>
            ) : null}

            <div className="overflow-hidden rounded-xl border border-border bg-card">
              <table className="w-full table-fixed border-collapse text-left">
                <thead>
                  <tr className="border-b border-border text-xs text-muted-foreground">
                    <th className="w-[32%] px-4 py-2.5 font-medium">Профиль</th>
                    <th className="w-[26%] px-3 py-2.5 font-medium">Протокол</th>
                    <th className="w-[22%] px-3 py-2.5 font-medium">Адрес</th>
                    <th className="w-[12%] px-3 py-2.5 text-right font-medium">Real Delay</th>
                    <th className="w-[8%] px-4 py-2.5 text-right font-medium">Удал.</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border text-sm">
                  {filteredServers.length === 0 ? (
                    <tr>
                      <td
                        colSpan={5}
                        className="px-4 py-10 text-center text-xs text-muted-foreground"
                      >
                        Список серверов пуст. Нажмите «Вставить конфиг» (или Ctrl+V), чтобы
                        импортировать vless://, vmess://, trojan://, ss:// или Xray JSON.
                      </td>
                    </tr>
                  ) : (
                    filteredServers.map((srv) => {
                      const active = srv.id === activeServer?.id
                      const pingClass =
                        srv.pingMs === null
                          ? 'text-muted-foreground'
                          : srv.pingMs < 0
                            ? 'text-destructive'
                            : srv.pingMs < 200
                              ? 'text-turq-text'
                              : 'text-warn'
                      return (
                        <tr
                          key={srv.id}
                          onClick={() => void handleSelectServer(srv.id)}
                          className={cn(
                            'cursor-pointer transition-colors',
                            active ? 'bg-turq-soft' : 'hover:bg-elevated',
                          )}
                        >
                          <td className="truncate px-4 py-3 font-medium">{srv.name}</td>
                          <td className="px-3 py-3">
                            <div className="flex flex-wrap items-center gap-1">
                              <ProtocolBadges protocol={srv.protocol} security={srv.security} />
                              {srv.transport !== 'TCP' && srv.transport !== srv.security ? (
                                <Badge variant="muted">{srv.transport}</Badge>
                              ) : null}
                            </div>
                          </td>
                          <td className="truncate px-3 py-3 font-mono-num text-xs text-muted-foreground">
                            {srv.address}:{srv.port}
                          </td>
                          <td className={cn('px-3 py-3 text-right font-mono-num text-xs', pingClass)}>
                            {srv.pingMs === null
                              ? '—'
                              : srv.pingMs < 0
                                ? 'Таймаут'
                                : `${srv.pingMs} ms`}
                          </td>
                          <td className="px-4 py-3 text-right">
                            <Button
                              variant="ghost"
                              size="icon"
                              aria-label={`Удалить профиль ${srv.name}`}
                              onClick={(e) => {
                                e.stopPropagation()
                                void handleDeleteServer(srv.id)
                              }}
                              className="text-muted-foreground hover:text-destructive"
                            >
                              <Trash2 />
                            </Button>
                          </td>
                        </tr>
                      )
                    })
                  )}
                </tbody>
              </table>
            </div>
          </section>
        ) : null}

        {/* View 3: Routing & DNS */}
        {tab === 'routing' ? (
          <section className="flex flex-1 flex-col gap-5 overflow-y-auto p-6">
            <div className="flex items-center justify-between gap-3">
              <div className="flex flex-col gap-0.5">
                <h2 className="text-base font-semibold">Маршрутизация и DNS</h2>
                <p className="text-xs text-muted-foreground">
                  Кастомные пресеты по доменам, IP/CIDR и процессам ПК. Правила по процессам
                  полноценно работают в режиме TUN.
                </p>
              </div>
              <Button size="sm" onClick={addPreset}>
                <Plus />
                Новый пресет
              </Button>
            </div>

            <div className="grid grid-cols-12 items-start gap-4">
              {/* Presets column */}
              <div className="col-span-4 flex flex-col gap-2">
                {prefs.presets.map((preset) => {
                  const active = preset.id === activePreset.id
                  return (
                    <button
                      key={preset.id}
                      type="button"
                      onClick={() =>
                        updatePrefs((prev) => ({ ...prev, activePresetId: preset.id }))
                      }
                      className={cn(
                        'btn-tactile flex flex-col gap-1 rounded-xl border p-3 text-left cursor-pointer',
                        active
                          ? 'border-turq-border bg-turq-soft'
                          : 'border-border bg-card hover:border-border-strong',
                      )}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate text-sm font-medium">{preset.name}</span>
                        <span className="rounded bg-elevated px-1.5 py-0.5 font-mono-num text-xs text-muted-foreground">
                          {preset.rules.filter((r) => r.enabled).length}
                        </span>
                      </div>
                      <span className="line-clamp-2 text-xs text-muted-foreground">
                        {preset.description}
                      </span>
                    </button>
                  )
                })}
              </div>

              {/* Active preset rules */}
              <div className="col-span-8 flex flex-col gap-4 rounded-xl border border-border bg-card p-4">
                <div className="flex items-start justify-between gap-3 border-b border-border pb-3">
                  <div className="flex min-w-0 flex-col gap-0.5">
                    <div className="flex items-center gap-2">
                      <h3 className="truncate text-sm font-semibold">{activePreset.name}</h3>
                      <Badge variant="default">Активен</Badge>
                    </div>
                    <p className="text-xs text-muted-foreground">{activePreset.description}</p>
                  </div>
                  <div className="flex items-center gap-2">
                    {!activePreset.builtin ? (
                      <Button variant="destructive" size="sm" onClick={deleteActivePreset}>
                        Удалить
                      </Button>
                    ) : null}
                    <Button size="sm" onClick={openRuleModal}>
                      <Plus />
                      Правило
                    </Button>
                  </div>
                </div>

                {geoIssues.length > 0 ? (
                  <div
                    role="alert"
                    className="flex items-start gap-2 rounded-lg border border-[rgba(248,113,113,0.34)] bg-[var(--danger-soft)] p-2.5 text-xs text-destructive"
                  >
                    <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                    <span>
                      Неизвестные теги в текущей geo-базе:{' '}
                      <span className="font-mono-num">
                        {geoIssues.map((i) => i.tag).join(', ')}
                      </span>
                      . Удалите их или обновите geo-базу в Настройках.
                    </span>
                  </div>
                ) : null}

                <div className="grid grid-cols-2 gap-3">
                  <div className="flex flex-col gap-1.5">
                    <span className="text-xs text-muted-foreground">DomainStrategy</span>
                    <Select
                      value={activePreset.domainStrategy}
                      onValueChange={(val) =>
                        updatePrefs((prev) => ({
                          ...prev,
                          presets: prev.presets.map((p) =>
                            p.id === activePreset.id
                              ? { ...p, domainStrategy: val as DomainStrategy }
                              : p,
                          ),
                        }))
                      }
                    >
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectGroup>
                          <SelectItem value="IPIfNonMatch">IPIfNonMatch</SelectItem>
                          <SelectItem value="AsIs">AsIs</SelectItem>
                          <SelectItem value="IPOnDemand">IPOnDemand</SelectItem>
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  </div>

                  <div className="flex flex-col gap-1.5">
                    <span className="text-xs text-muted-foreground">
                      Маршрут по умолчанию
                    </span>
                    <Select
                      value={activePreset.defaultOutbound}
                      onValueChange={(val) =>
                        updatePrefs((prev) => ({
                          ...prev,
                          presets: prev.presets.map((p) =>
                            p.id === activePreset.id
                              ? { ...p, defaultOutbound: val as 'proxy' | 'direct' }
                              : p,
                          ),
                        }))
                      }
                    >
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectGroup>
                          <SelectItem value="proxy">Proxy (через VPN)</SelectItem>
                          <SelectItem value="direct">Direct (напрямую)</SelectItem>
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                <div className="flex flex-col gap-2">
                  {activePreset.rules.length === 0 ? (
                    <div className="rounded-xl border border-dashed border-border-strong p-5 text-center text-xs text-muted-foreground">
                      Нет правил. Нажмите «+ Правило», чтобы добавить домены, IP или процессы.
                    </div>
                  ) : (
                    activePreset.rules.map((rule, idx) => (
                      <div
                        key={rule.id}
                        className={cn(
                          'flex flex-col gap-2 rounded-xl border border-border bg-elevated p-3',
                          !rule.enabled && 'opacity-55',
                        )}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex min-w-0 items-center gap-2.5">
                            <Switch
                              checked={rule.enabled}
                              onCheckedChange={(v) => toggleRule(rule.id, v)}
                            />
                            <span className="truncate text-sm font-medium">{rule.name}</span>
                            <Badge
                              variant={
                                rule.action === 'proxy'
                                  ? 'default'
                                  : rule.action === 'block'
                                    ? 'destructive'
                                    : 'muted'
                              }
                            >
                              {rule.action === 'proxy'
                                ? 'Proxy'
                                : rule.action === 'block'
                                  ? 'Block'
                                  : 'Direct'}
                            </Badge>
                          </div>
                          <div className="flex items-center gap-1">
                            <Button
                              variant="ghost"
                              size="icon"
                              disabled={idx === 0}
                              onClick={() => moveRule(rule.id, -1)}
                              aria-label="Выше"
                            >
                              <ArrowUp />
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon"
                              disabled={idx === activePreset.rules.length - 1}
                              onClick={() => moveRule(rule.id, 1)}
                              aria-label="Ниже"
                            >
                              <ArrowDown />
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon"
                              onClick={() => deleteRule(rule.id)}
                              aria-label="Удалить правило"
                              className="text-muted-foreground hover:text-destructive"
                            >
                              <Trash2 />
                            </Button>
                          </div>
                        </div>

                        <div className="flex flex-wrap gap-1.5">
                          {rule.domains.map((d) => (
                            <Badge
                              key={`d-${d}`}
                              variant={
                                invalidGeoTagSet.has(`${rule.id}::${d}`) ? 'destructive' : 'muted'
                              }
                            >
                              dom: {d}
                            </Badge>
                          ))}
                          {rule.ips.map((ip) => (
                            <Badge
                              key={`ip-${ip}`}
                              variant={
                                invalidGeoTagSet.has(`${rule.id}::${ip}`) ? 'destructive' : 'muted'
                              }
                            >
                              ip: {ip}
                            </Badge>
                          ))}
                          {rule.processes.map((proc) => (
                            <Badge key={`p-${proc}`} variant="default">
                              exe: {proc}
                            </Badge>
                          ))}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>

            {/* DNS Card */}
            <div className="grid grid-cols-3 items-start gap-4 rounded-xl border border-border bg-card p-4">
              <div className="flex flex-col gap-1.5">
                <label
                  htmlFor="remote-dns"
                  className="text-xs font-medium text-muted-foreground"
                >
                  Remote DNS (всегда через Proxy)
                </label>
                <Input
                  id="remote-dns"
                  aria-invalid={Boolean(fieldErrors.remoteDns)}
                  className="font-mono-num"
                  value={remoteDnsDraft}
                  onChange={(e) => setRemoteDnsDraft(e.target.value)}
                  onBlur={() => commitDns('remoteDns', remoteDnsDraft)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') commitDns('remoteDns', remoteDnsDraft)
                    if (e.key === 'Escape') {
                      setRemoteDnsDraft(prefs.dns.remoteDns)
                      setFieldErrors((prev) => {
                        const next = { ...prev }
                        delete next.remoteDns
                        return next
                      })
                    }
                  }}
                />
                {fieldErrors.remoteDns ? (
                  <span className="text-xs text-destructive">{fieldErrors.remoteDns}</span>
                ) : null}
              </div>

              <div className="flex flex-col gap-1.5">
                <label
                  htmlFor="direct-dns"
                  className="text-xs font-medium text-muted-foreground"
                >
                  Direct DNS (для прямых доменов)
                </label>
                <Input
                  id="direct-dns"
                  aria-invalid={Boolean(fieldErrors.directDns)}
                  className="font-mono-num"
                  value={directDnsDraft}
                  onChange={(e) => setDirectDnsDraft(e.target.value)}
                  onBlur={() => commitDns('directDns', directDnsDraft)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') commitDns('directDns', directDnsDraft)
                    if (e.key === 'Escape') {
                      setDirectDnsDraft(prefs.dns.directDns)
                      setFieldErrors((prev) => {
                        const next = { ...prev }
                        delete next.directDns
                        return next
                      })
                    }
                  }}
                />
                {fieldErrors.directDns ? (
                  <span className="text-xs text-destructive">{fieldErrors.directDns}</span>
                ) : null}
              </div>

              <div className="flex h-9 items-center justify-between gap-3 pt-5">
                <div className="flex flex-col">
                  <span className="text-xs font-medium">FakeIP (TUN)</span>
                  <span className="text-xs text-muted-foreground">Сброс DNS-кэша при выходе</span>
                </div>
                <Switch
                  checked={prefs.dns.fakeIp}
                  onCheckedChange={(v) =>
                    updatePrefs((prev) => ({
                      ...prev,
                      dns: { ...prev.dns, fakeIp: v },
                    }))
                  }
                />
              </div>
            </div>
          </section>
        ) : null}

        {/* View 4: Settings */}
        {tab === 'settings' ? (
          <section className="flex flex-1 flex-col gap-5 overflow-y-auto p-6">
            <div className="flex flex-col gap-0.5">
              <h2 className="text-base font-semibold">Настройки ядра, системы и обновлений</h2>
              <p className="text-xs text-muted-foreground">
                Хранилище: <span className="font-mono-num">{appInfo.dataDir}</span>
              </p>
            </div>

            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              {/* Core & Ports */}
              <div className="flex min-w-0 flex-col gap-4 rounded-xl border border-border bg-card p-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="min-w-0 truncate text-sm font-medium">
                    Ядро и локальные порты
                  </span>
                  <Badge variant="default">Xray-core {appInfo.xrayVersion}</Badge>
                </div>

                <div className="flex flex-col gap-1.5">
                  <span className="text-xs text-muted-foreground">Источник geo-баз</span>
                  <div className="flex min-w-0 items-center gap-2">
                    <Select
                      value={prefs.geoSource}
                      onValueChange={(v) =>
                        updatePrefs((prev) => ({ ...prev, geoSource: v as GeoSource }))
                      }
                    >
                      <SelectTrigger className="min-w-0 flex-1">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectGroup>
                          <SelectItem value="v2fly">v2fly / Loyalsoldier (стандартная)</SelectItem>
                          <SelectItem value="ru-blocked">
                            Расширенная (geosite:ru-blocked)
                          </SelectItem>
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                    <Button
                      variant="outline"
                      size="sm"
                      className="shrink-0 whitespace-nowrap"
                      disabled={updatingGeo}
                      onClick={() => void handleUpdateGeo()}
                    >
                      <RefreshCw className={cn(updatingGeo && 'animate-spin')} />
                      {updatingGeo ? 'Загрузка…' : 'Обновить'}
                    </Button>
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div className="flex flex-col gap-1.5">
                    <label htmlFor="socks-port" className="text-xs text-muted-foreground">
                      SOCKS5 порт
                    </label>
                    <Input
                      id="socks-port"
                      inputMode="numeric"
                      aria-invalid={Boolean(fieldErrors.socksPort)}
                      className="font-mono-num"
                      value={socksDraft}
                      onChange={(e) => setSocksDraft(e.target.value)}
                      onBlur={() => commitPort('socksPort', socksDraft)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') commitPort('socksPort', socksDraft)
                        if (e.key === 'Escape') {
                          setSocksDraft(String(prefs.socksPort))
                          setFieldErrors((prev) => {
                            const next = { ...prev }
                            delete next.socksPort
                            return next
                          })
                        }
                      }}
                    />
                    {fieldErrors.socksPort ? (
                      <span className="text-xs text-destructive">{fieldErrors.socksPort}</span>
                    ) : null}
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <label htmlFor="http-port" className="text-xs text-muted-foreground">
                      HTTP порт
                    </label>
                    <Input
                      id="http-port"
                      inputMode="numeric"
                      aria-invalid={Boolean(fieldErrors.httpPort)}
                      className="font-mono-num"
                      value={httpDraft}
                      onChange={(e) => setHttpDraft(e.target.value)}
                      onBlur={() => commitPort('httpPort', httpDraft)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') commitPort('httpPort', httpDraft)
                        if (e.key === 'Escape') {
                          setHttpDraft(String(prefs.httpPort))
                          setFieldErrors((prev) => {
                            const next = { ...prev }
                            delete next.httpPort
                            return next
                          })
                        }
                      }}
                    />
                    {fieldErrors.httpPort ? (
                      <span className="text-xs text-destructive">{fieldErrors.httpPort}</span>
                    ) : null}
                  </div>
                </div>

                <SettingRow
                  title="Разрешить подключения из LAN"
                  desc="Открывает прокси в локальной сети (учтите Брандмауэр Windows)"
                  checked={prefs.allowLan}
                  onChange={(v) => updatePrefs((prev) => ({ ...prev, allowLan: v }))}
                />
                {prefs.allowLan ? (
                  <div className="flex flex-col gap-2 rounded-lg border border-border bg-elevated p-3">
                    <div className="grid grid-cols-2 gap-2.5">
                      <div className="flex flex-col gap-1">
                        <label htmlFor="lan-user" className="text-xs text-muted-foreground">
                          Логин LAN (опционально)
                        </label>
                        <Input
                          id="lan-user"
                          aria-invalid={Boolean(fieldErrors.lanAuth)}
                          value={lanUserDraft}
                          onChange={(e) => setLanUserDraft(e.target.value)}
                          onBlur={() => commitLanAuth(lanUserDraft, lanPassDraft)}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter') commitLanAuth(lanUserDraft, lanPassDraft)
                            if (e.key === 'Escape') {
                              setLanUserDraft(prefs.lanUser)
                              setLanPassDraft(prefs.lanPass)
                              setFieldErrors((prev) => {
                                const next = { ...prev }
                                delete next.lanAuth
                                return next
                              })
                            }
                          }}
                        />
                      </div>
                      <div className="flex flex-col gap-1">
                        <label htmlFor="lan-pass" className="text-xs text-muted-foreground">
                          Пароль LAN (опционально)
                        </label>
                        <Input
                          id="lan-pass"
                          type="password"
                          aria-invalid={Boolean(fieldErrors.lanAuth)}
                          value={lanPassDraft}
                          onChange={(e) => setLanPassDraft(e.target.value)}
                          onBlur={() => commitLanAuth(lanUserDraft, lanPassDraft)}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter') commitLanAuth(lanUserDraft, lanPassDraft)
                            if (e.key === 'Escape') {
                              setLanUserDraft(prefs.lanUser)
                              setLanPassDraft(prefs.lanPass)
                              setFieldErrors((prev) => {
                                const next = { ...prev }
                                delete next.lanAuth
                                return next
                              })
                            }
                          }}
                        />
                      </div>
                    </div>
                    {fieldErrors.lanAuth ? (
                      <span className="text-xs text-destructive">{fieldErrors.lanAuth}</span>
                    ) : !prefs.lanUser ? (
                      <span className="text-xs text-warn">
                        Без логина и пароля прокси доступен любому устройству в вашей LAN.
                      </span>
                    ) : null}
                  </div>
                ) : null}

                <SettingRow
                  title="Mux (мультиплексирование)"
                  desc="Отключается автоматически для XTLS Vision"
                  checked={prefs.muxEnabled}
                  onChange={(v) => updatePrefs((prev) => ({ ...prev, muxEnabled: v }))}
                />
                <SettingRow
                  title="TLS Fragment"
                  desc="Выключено по умолчанию — применяется к соединению до сервера"
                  checked={prefs.tlsFragment}
                  onChange={(v) => updatePrefs((prev) => ({ ...prev, tlsFragment: v }))}
                />
              </div>

              {/* TUN, System & Updates */}
              <div className="flex min-w-0 flex-col gap-4 rounded-xl border border-border bg-card p-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="min-w-0 truncate text-sm font-medium">
                    TUN, система и обновления
                  </span>
                  {appInfo.isElevated ? (
                    <Badge variant="default">
                      <ShieldCheck className="mr-1 size-3 shrink-0" />
                      Права админа активны
                    </Badge>
                  ) : (
                    <Button
                      variant="outline"
                      size="sm"
                      className="shrink-0 whitespace-nowrap"
                      onClick={() => {
                        setUacActivateTun(false)
                        setUacOpen(true)
                      }}
                    >
                      Запустить от админа
                    </Button>
                  )}
                </div>

                <div className="grid grid-cols-2 items-end gap-3">
                  <div className="flex min-w-0 flex-col gap-1.5">
                    <label
                      htmlFor="tun-name"
                      className="truncate whitespace-nowrap text-xs text-muted-foreground"
                    >
                      Интерфейс Wintun
                    </label>
                    <Input
                      id="tun-name"
                      aria-invalid={Boolean(fieldErrors.tunName)}
                      className="font-mono-num"
                      value={tunNameDraft}
                      onChange={(e) => setTunNameDraft(e.target.value)}
                      onBlur={() => commitTunName(tunNameDraft)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') commitTunName(tunNameDraft)
                        if (e.key === 'Escape') {
                          setTunNameDraft(prefs.tunName)
                          setFieldErrors((prev) => {
                            const next = { ...prev }
                            delete next.tunName
                            return next
                          })
                        }
                      }}
                    />
                    {fieldErrors.tunName ? (
                      <span className="text-xs text-destructive">{fieldErrors.tunName}</span>
                    ) : null}
                  </div>
                  <div className="flex min-w-0 flex-col gap-1.5">
                    <label
                      htmlFor="tun-mtu"
                      className="truncate whitespace-nowrap text-xs text-muted-foreground"
                    >
                      MTU (дефолт: 1500)
                    </label>
                    <Input
                      id="tun-mtu"
                      inputMode="numeric"
                      aria-invalid={Boolean(fieldErrors.tunMtu)}
                      className="font-mono-num"
                      value={mtuDraft}
                      onChange={(e) => setMtuDraft(e.target.value)}
                      onBlur={() => commitMtu(mtuDraft)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') commitMtu(mtuDraft)
                        if (e.key === 'Escape') {
                          setMtuDraft(String(prefs.tunMtu))
                          setFieldErrors((prev) => {
                            const next = { ...prev }
                            delete next.tunMtu
                            return next
                          })
                        }
                      }}
                    />
                    {fieldErrors.tunMtu ? (
                      <span className="text-xs text-destructive">{fieldErrors.tunMtu}</span>
                    ) : null}
                  </div>
                </div>

                <SettingRow
                  title="Защита от утечек WFP (dns, misconfigtun)"
                  desc="Может мешать NAT VM, captive portal и другим VPN"
                  checked={prefs.tunWfpBlockLeak}
                  onChange={(v) => updatePrefs((prev) => ({ ...prev, tunWfpBlockLeak: v }))}
                />
                <SettingRow
                  title="Автоповышение прав при старте в TUN"
                  desc="Запрашивает UAC при запуске, если выбран режим TUN"
                  checked={prefs.tunAutoElevate}
                  onChange={(v) => updatePrefs((prev) => ({ ...prev, tunAutoElevate: v }))}
                />
                <SettingRow
                  title="Kill Switch (только в TUN)"
                  desc="Динамическая WFP-сессия: блокирует трафик при обрыве xray.exe"
                  checked={prefs.killSwitch}
                  disabled={prefs.proxyMode !== 'tun'}
                  onChange={(v) => updatePrefs((prev) => ({ ...prev, killSwitch: v }))}
                />
                <SettingRow
                  title="Запускать вместе с Windows"
                  desc={
                    prefs.proxyMode === 'tun' || prefs.tunAutoElevate
                      ? 'Задача Планировщика (Program Files) или HKCU\\Run с запросом UAC'
                      : 'Обычный запуск через HKCU\\Run без окна UAC'
                  }
                  checked={prefs.autostart}
                  onChange={(v) => updatePrefs((prev) => ({ ...prev, autostart: v }))}
                />
                <SettingRow
                  title="Сворачивать в трей при закрытии"
                  desc="Откат прокси происходит только при выходе из приложения"
                  checked={prefs.minimizeToTray}
                  onChange={(v) => updatePrefs((prev) => ({ ...prev, minimizeToTray: v }))}
                />
                <SettingRow
                  title="Автоматически проверять обновления"
                  desc={
                    updateResult?.updateAvailable && updateResult.latestVersion
                      ? `Текущая: ${displayVersion} · Доступна ${formatVer(updateResult.latestVersion)}`
                      : `Текущая версия: ${displayVersion} (${appInfo.isPortable ? 'Portable' : 'Installer'})`
                  }
                  checked={prefs.autoCheckUpdates}
                  onChange={(v) => updatePrefs((prev) => ({ ...prev, autoCheckUpdates: v }))}
                />
                <div className="flex items-center justify-between gap-2 pt-1">
                  {updateResult?.updateAvailable && updateResult.latestVersion ? (
                    <Badge variant="default">Доступна v{updateResult.latestVersion}</Badge>
                  ) : (
                    <span className="text-xs text-muted-foreground">
                      {updateResult?.message ?? ''}
                    </span>
                  )}
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={checkingUpdate}
                    onClick={() => void handleCheckUpdates()}
                  >
                    <RefreshCw className={cn(checkingUpdate && 'animate-spin')} />
                    {checkingUpdate ? 'Проверка…' : 'Проверить обновления'}
                  </Button>
                </div>
              </div>
            </div>
          </section>
        ) : null}

        {/* View 5: Logs & Debug */}
        {tab === 'logs' ? (
          <section className="flex flex-1 flex-col gap-4 overflow-hidden p-6">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-col gap-0.5">
                <h2 className="text-base font-semibold">Логи и диагностика</h2>
                <p className="text-xs text-muted-foreground">
                  Переключение режима Debug перезапустит ядро Xray с уровнем логирования debug.
                </p>
              </div>
              <div className="flex items-center gap-3">
                <div className="flex items-center gap-2 text-xs">
                  <span className="text-muted-foreground">Режим Debug</span>
                  <Switch
                    checked={prefs.debugMode}
                    onCheckedChange={(v) => updatePrefs((prev) => ({ ...prev, debugMode: v }))}
                  />
                </div>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    void clearCoreLogs()
                    setLogs([])
                  }}
                >
                  Очистить
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => void handleOpenDiagnostics()}
                >
                  <Archive />
                  Собрать архив (.zip)
                </Button>
              </div>
            </div>

            <div className="flex items-center gap-1.5">
              {(['ALL', 'INFO', 'WARN', 'ERROR', 'DEBUG'] as const).map((lvl) => (
                <button
                  key={lvl}
                  type="button"
                  onClick={() => setLogFilter(lvl)}
                  className={cn(
                    'h-7 rounded-lg border px-2.5 font-mono-num text-xs font-medium cursor-pointer transition-colors',
                    logFilter === lvl
                      ? 'border-turq-border bg-turq-soft text-turq-text'
                      : 'border-border bg-card text-muted-foreground hover:text-foreground',
                  )}
                >
                  {lvl === 'ALL' ? `Все (${logs.length})` : lvl}
                </button>
              ))}
            </div>

            <div className="flex-1 overflow-y-auto rounded-xl border border-border bg-sidebar p-4 font-mono-num text-xs leading-relaxed">
              {filteredLogs.length === 0 ? (
                <div className="text-muted-foreground">Нет записей лога для выбранного фильтра.</div>
              ) : (
                filteredLogs.map((entry) => {
                  const lvlColor =
                    entry.level === 'ERROR'
                      ? 'text-destructive'
                      : entry.level === 'WARN'
                        ? 'text-warn'
                        : entry.level === 'DEBUG'
                          ? 'text-turq-text'
                          : 'text-muted-foreground'
                  return (
                    <div key={entry.id} className="flex gap-2 break-all">
                      <span className="shrink-0 text-muted-foreground">
                        {formatLogTime(entry.ts)}
                      </span>
                      <span className={cn('w-16 shrink-0 whitespace-nowrap font-semibold', lvlColor)}>
                        [{entry.level}]
                      </span>
                      <span className="text-foreground">{entry.message}</span>
                    </div>
                  )
                })
              )}
              <div ref={logsEndRef} />
            </div>
          </section>
        ) : null}
      </main>

      {/* UAC Elevation Confirmation Dialog */}
      <Dialog open={uacOpen} onOpenChange={setUacOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Требуются права администратора</DialogTitle>
            <DialogDescription>
              Для создания сетевого адаптера Wintun, системных маршрутов и WFP-фильтров защиты от
              утечек Noctis перезапустится с запросом UAC. Если отменить окно UAC, приложение
              продолжит работу в режиме System Proxy. Если подтвердить UAC учётной записью другого
              администратора, будут использованы его профили %APPDATA% и HKCU — для обычных
              учётных записей рекомендуется Portable-версия.
            </DialogDescription>
          </DialogHeader>
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => setUacOpen(false)}>
              Остаться в System Proxy
            </Button>
            <Button disabled={uacPending} onClick={() => void handleConfirmUac()}>
              {uacPending ? 'Ожидание UAC...' : 'Перезапустить от администратора'}
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {/* Elevated Scheduled Task Removal Confirmation Dialog */}
      <Dialog open={taskDeleteOpen} onOpenChange={setTaskDeleteOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Нужно удалить задачу автозапуска администратора</DialogTitle>
            <DialogDescription>
              В Планировщике Windows осталась задача «NoctisVPN» с повышенными правами. Чтобы
              удалить её из обычной сессии, Windows запросит подтверждение UAC.
            </DialogDescription>
          </DialogHeader>
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => setTaskDeleteOpen(false)}>
              Оставить
            </Button>
            <Button disabled={taskDeletePending} onClick={() => void handleConfirmRemoveTask()}>
              {taskDeletePending ? 'Ожидание UAC…' : 'Удалить задачу (UAC)'}
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {/* Diagnostics Archive Preview & Export Dialog */}
      <Dialog open={diagOpen} onOpenChange={setDiagOpen}>
        <DialogContent className="max-w-xl">
          <DialogHeader>
            <DialogTitle>Архив диагностики (.zip)</DialogTitle>
            <DialogDescription>
              Проверьте состав файлов перед сохранением. Все ключи, адреса серверов, SNI, URL
              подписок, локальные IP и MAC-адреса маскируются автоматически.
            </DialogDescription>
          </DialogHeader>

          {diagLoading ? (
            <div className="flex items-center gap-2 py-6 text-xs text-muted-foreground">
              <Loader2 className="size-4 animate-spin" />
              Подготовка предпросмотра архива…
            </div>
          ) : diagPreview ? (
            <div className="flex flex-col gap-3">
              {!diagPreview.debugEnabled ? (
                <div className="flex items-start gap-2 rounded-lg border border-border-strong bg-elevated p-2.5 text-xs text-muted-foreground">
                  <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn" />
                  <span>
                    Режим Debug сейчас выключен. Если вы воспроизводите ошибку подключения, сначала
                    включите Debug и повторите подключение, чтобы в архив попал подробный вывод
                    Xray.
                  </span>
                </div>
              ) : null}

              <div className="flex flex-col divide-y divide-border rounded-xl border border-border bg-background">
                {diagPreview.files.map((file) => (
                  <div
                    key={file.name}
                    className="flex items-start justify-between gap-3 px-3.5 py-2.5 text-xs"
                  >
                    <div className="flex min-w-0 flex-col gap-0.5">
                      <span className="font-mono-num font-medium text-foreground">{file.name}</span>
                      <span className="text-muted-foreground">{file.description}</span>
                    </div>
                    <span className="shrink-0 font-mono-num text-muted-foreground">
                      {formatBytes(file.sizeBytes)}
                    </span>
                  </div>
                ))}
              </div>

              <div className="flex items-start gap-2 rounded-lg border border-[rgba(251,191,36,0.3)] bg-elevated p-2.5 text-xs text-muted-foreground">
                <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn" />
                <span>{diagPreview.warning}</span>
              </div>

              <div className="truncate font-mono-num text-xs text-muted-foreground">
                Путь: {diagResult?.path ?? diagPreview.suggestedPath}
              </div>

              {diagResult ? (
                <div className="flex items-center justify-between gap-2 rounded-lg border border-turq-border bg-turq-soft px-3 py-2 text-xs text-turq-text">
                  <span>
                    Сохранено ({diagResult.fileCount} файлов, {formatBytes(diagResult.sizeBytes)})
                  </span>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => void revealDiagnosticsArchive(diagResult.path)}
                  >
                    <FolderOpen />
                    Показать в Проводнике
                  </Button>
                </div>
              ) : null}
            </div>
          ) : null}

          {diagError ? (
            <div
              role="alert"
              className="rounded-lg border border-[rgba(248,113,113,0.32)] bg-[var(--danger-soft)] p-2.5 text-xs text-destructive"
            >
              {diagError}
            </div>
          ) : null}

          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => setDiagOpen(false)}>
              Закрыть
            </Button>
            <Button
              disabled={diagLoading || diagExporting || !diagPreview}
              onClick={() => void handleExportDiagnostics()}
            >
              <Archive />
              {diagExporting ? 'Сохранение…' : 'Сохранить .zip'}
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {/* App Updates Dialog */}
      <Dialog open={updateOpen} onOpenChange={setUpdateOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {updateResult?.updateAvailable
                ? `Доступна версия ${formatVer(updateResult.latestVersion ?? '')}`
                : 'Проверка обновлений'}
            </DialogTitle>
            <DialogDescription>
              Текущая версия: {formatVer(updateResult?.currentVersion ?? appInfo.version)} (
              {appInfo.isPortable ? 'Portable' : 'Installer'}).
            </DialogDescription>
          </DialogHeader>

          {updateResult?.updateAvailable ? (
            <div className="flex flex-col gap-3">
              {updateResult.releaseNotes ? (
                <div className="max-h-48 overflow-y-auto whitespace-pre-wrap rounded-xl border border-border bg-background p-3 text-xs text-muted-foreground">
                  {updateResult.releaseNotes}
                </div>
              ) : null}
              <p className="text-xs text-muted-foreground">
                {updateResult.canAutoInstall
                  ? 'Обновление подписано Ed25519. Перед запуском установщика Noctis автоматически отключит туннель и вернёт прокси.'
                  : updateResult.isPortable
                    ? 'В Portable-режиме скачайте свежий .zip из GitHub Releases и замените файлы, сохранив папку data\\.'
                    : 'Скачайте свежий установщик со страницы GitHub Releases.'}
              </p>
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">
              {updateResult?.message ?? 'Установлена актуальная версия Noctis.'}
            </p>
          )}

          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => setUpdateOpen(false)}>
              Закрыть
            </Button>
            {updateResult ? (
              <Button
                variant={updateResult.canAutoInstall ? 'outline' : 'default'}
                onClick={() =>
                  void openReleasePage(updateResult.downloadUrl ?? updateResult.releaseUrl)
                }
              >
                <ExternalLink />
                {updateResult.downloadUrl && updateResult.updateAvailable
                  ? updateResult.isPortable
                    ? 'Скачать Portable (.zip)'
                    : 'Скачать с GitHub'
                  : 'Открыть GitHub Releases'}
              </Button>
            ) : null}
            {updateResult?.updateAvailable && updateResult.canAutoInstall ? (
              <Button disabled={installingUpdate} onClick={() => void handleInstallUpdate()}>
                <Download />
                {installingUpdate ? 'Установка…' : 'Установить обновление'}
              </Button>
            ) : null}
          </div>
        </DialogContent>
      </Dialog>

      {/* Import Config Dialog */}
      <Dialog open={importOpen} onOpenChange={setImportOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Вставить конфиг</DialogTitle>
            <DialogDescription>
              Поддерживаются ссылки vless://, vmess://, trojan://, ss:// (по одной на строку или
              base64) и сырой Xray JSON.
              {appInfo.isElevated
                ? ' При запуске от администратора перетаскивание файлов из Проводника блокируется Windows (UIPI) — используйте Ctrl+V.'
                : ''}
            </DialogDescription>
          </DialogHeader>
          <Textarea
            rows={6}
            className="font-mono-num"
            placeholder="vless://uuid@host:443?security=reality&sni=example.com&pbk=...#Server"
            value={importText}
            onChange={(e) => setImportText(e.target.value)}
          />
          {importFeedback ? (
            <div
              role="alert"
              className="whitespace-pre-wrap rounded-lg border border-[rgba(248,113,113,0.32)] bg-[var(--danger-soft)] p-2.5 text-xs text-destructive"
            >
              {importFeedback}
            </div>
          ) : null}
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => setImportOpen(false)}>
              Отмена
            </Button>
            <Button
              disabled={importing || !importText.trim()}
              onClick={() => void handleImportSubmit()}
            >
              {importing ? 'Разбор...' : 'Импортировать'}
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {/* Add Subscription Dialog */}
      <Dialog open={subOpen} onOpenChange={setSubOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Добавить подписку</DialogTitle>
            <DialogDescription>
              Загружает список серверов по HTTPS/HTTP и читает заголовки трафика и срока действия.
            </DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-3">
            <div className="flex flex-col gap-1.5">
              <label htmlFor="sub-name" className="text-xs text-muted-foreground">
                Название (опционально)
              </label>
              <Input
                id="sub-name"
                placeholder="Например: Мой провайдер"
                value={subName}
                onChange={(e) => setSubName(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <label htmlFor="sub-url" className="text-xs text-muted-foreground">
                URL подписки
              </label>
              <Input
                id="sub-url"
                className="font-mono-num"
                placeholder="https://example.com/sub/..."
                value={subUrl}
                onChange={(e) => setSubUrl(e.target.value)}
              />
            </div>
            <SettingRow
              title="Обновлять через туннель"
              desc="Использовать активный SOCKS5 прокси Noctis при загрузке"
              checked={subViaTunnel}
              onChange={setSubViaTunnel}
            />
            {subFeedback ? (
              <div
                role="alert"
                className="whitespace-pre-wrap rounded-lg border border-[rgba(248,113,113,0.32)] bg-[var(--danger-soft)] p-2.5 text-xs text-destructive"
              >
                {subFeedback}
              </div>
            ) : null}
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => setSubOpen(false)}>
              Отмена
            </Button>
            <Button
              disabled={subSubmitting || !subUrl.trim()}
              onClick={() => void handleAddSubscription()}
            >
              {subSubmitting ? 'Загрузка...' : 'Добавить'}
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {/* Add Routing Rule Dialog (with live process & dedicated Windows service picker) */}
      <Dialog open={ruleModalOpen} onOpenChange={setRuleModalOpen}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>Новое правило маршрутизации</DialogTitle>
            <DialogDescription>
              Комбинируйте домены, IP/CIDR и процессы ПК (по имени без .exe или по папке с / на
              конце для автообновляемых приложений).
            </DialogDescription>
          </DialogHeader>

          {prefs.proxyMode !== 'tun' ? (
            <div className="flex items-start gap-2 rounded-lg border border-border-strong bg-elevated p-2.5 text-xs text-muted-foreground">
              <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn" />
              <span>
                В режиме System Proxy правила по процессам работают только для программ, которые
                используют системный прокси Windows. Игры, голос Discord и UDP требуют режима TUN.
              </span>
            </div>
          ) : null}

          <div className="grid grid-cols-12 gap-3">
            <div className="col-span-7 flex flex-col gap-1.5">
              <label htmlFor="rule-name" className="text-xs text-muted-foreground">
                Название правила
              </label>
              <Input
                id="rule-name"
                placeholder="Например: Игры и Discord напрямую"
                value={draftRuleName}
                onChange={(e) => setDraftRuleName(e.target.value)}
              />
            </div>
            <div className="col-span-5 flex flex-col gap-1.5">
              <span className="text-xs text-muted-foreground">Действие</span>
              <Select
                value={draftRuleAction}
                onValueChange={(v) => setDraftRuleAction(v as RuleAction)}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    <SelectItem value="proxy">Proxy (через VPN)</SelectItem>
                    <SelectItem value="direct">Direct (напрямую)</SelectItem>
                    <SelectItem value="block">Block (блокировать)</SelectItem>
                  </SelectGroup>
                </SelectContent>
              </Select>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="flex flex-col gap-1.5">
              <label htmlFor="rule-domains" className="text-xs text-muted-foreground">
                Домены / Geosite
              </label>
              <Textarea
                id="rule-domains"
                rows={2}
                className="font-mono-num"
                placeholder="discord.com, geosite:openai"
                value={draftDomains}
                onChange={(e) => setDraftDomains(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <label htmlFor="rule-ips" className="text-xs text-muted-foreground">
                IP / CIDR / GeoIP
              </label>
              <Textarea
                id="rule-ips"
                rows={2}
                className="font-mono-num"
                placeholder="geoip:private, 192.168.0.0/16"
                value={draftIps}
                onChange={(e) => setDraftIps(e.target.value)}
              />
            </div>
          </div>

          <div className="flex flex-col gap-2.5 rounded-xl border border-border bg-background p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-medium">
                Запущенные процессы и службы с выделенным .exe
              </span>
              <div className="flex items-center gap-1.5">
                <div className="inline-flex rounded-lg border border-border bg-card p-0.5 text-xs">
                  {(
                    [
                      ['all', 'Все'],
                      ['app', 'Приложения'],
                      ['service', 'Службы ПК'],
                    ] as const
                  ).map(([k, lbl]) => (
                    <button
                      key={k}
                      type="button"
                      onClick={() => setProcKindFilter(k)}
                      className={cn(
                        'h-6 rounded-md px-2 font-medium cursor-pointer transition-colors',
                        procKindFilter === k
                          ? 'bg-primary text-primary-foreground'
                          : 'text-muted-foreground hover:text-foreground',
                      )}
                    >
                      {lbl}
                    </button>
                  ))}
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="icon"
                  disabled={procLoading}
                  aria-label="Обновить список процессов"
                  onClick={() => void refreshProcessList()}
                >
                  <RefreshCw className={cn(procLoading && 'animate-spin')} />
                </Button>
              </div>
            </div>

            <div className="grid grid-cols-12 gap-2">
              <div className="col-span-6">
                <Input
                  placeholder="Поиск процесса или службы..."
                  value={procSearch}
                  onChange={(e) => setProcSearch(e.target.value)}
                />
              </div>
              <div className="col-span-6 flex gap-1.5">
                <Input
                  className="font-mono-num"
                  placeholder="Вручную: Discord или C:/.../Discord/"
                  value={draftProcInput}
                  onChange={(e) => setDraftProcInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && draftProcInput.trim()) {
                      e.preventDefault()
                      const next = draftProcInput.trim()
                      if (!draftProcesses.includes(next)) {
                        setDraftProcesses((prev) => [...prev, next])
                      }
                      setDraftProcInput('')
                    }
                  }}
                />
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => {
                    const next = draftProcInput.trim()
                    if (!next || draftProcesses.includes(next)) return
                    setDraftProcesses((prev) => [...prev, next])
                    setDraftProcInput('')
                  }}
                >
                  <Plus />
                </Button>
              </div>
            </div>

            <ProcessChipList
              items={draftProcesses}
              onRemove={(item) =>
                setDraftProcesses((prev) => prev.filter((x) => x !== item))
              }
            />

            <div className="grid max-h-44 grid-cols-2 gap-1.5 overflow-y-auto pr-1">
              {filteredProcCandidates.length === 0 ? (
                <div className="col-span-2 py-4 text-center text-xs text-muted-foreground">
                  {procLoading ? 'Сканирование процессов и служб...' : 'Ничего не найдено.'}
                </div>
              ) : (
                filteredProcCandidates.map((cand) => {
                  const nameSelected = draftProcesses.includes(cand.matchName)
                  const folderSelected = cand.matchFolder
                    ? draftProcesses.includes(cand.matchFolder)
                    : false
                  const selected = nameSelected || folderSelected
                  return (
                    <div
                      key={`${cand.kind}-${cand.displayName}-${cand.exeName}`}
                      className={cn(
                        'flex items-center justify-between gap-2 rounded-lg border px-2.5 py-2 text-xs',
                        cand.unsupportedSvchost
                          ? 'border-border bg-card opacity-50'
                          : selected
                            ? 'border-turq-border bg-turq-soft'
                            : 'border-border bg-card hover:border-border-strong',
                      )}
                    >
                      <button
                        type="button"
                        disabled={cand.unsupportedSvchost}
                        onClick={() => toggleProcessToken(cand.matchName)}
                        className="flex min-w-0 flex-1 flex-col text-left cursor-pointer disabled:cursor-not-allowed"
                      >
                        <span className="truncate font-medium">{cand.displayName}</span>
                        <span className="truncate font-mono-num text-[11px] text-muted-foreground">
                          {cand.unsupportedSvchost
                            ? 'svchost.exe · общая служба (не поддерживается)'
                            : cand.fullPath || cand.exeName}
                        </span>
                      </button>
                      {!cand.unsupportedSvchost ? (
                        <div className="flex shrink-0 items-center gap-1">
                          {cand.matchFolder ? (
                            <button
                              type="button"
                              title={`Сопоставлять всю папку: ${cand.matchFolder}`}
                              onClick={() => toggleProcessToken(cand.matchFolder!)}
                              className={cn(
                                'flex h-6 items-center gap-1 rounded-md border px-1.5 font-mono-num text-[11px] cursor-pointer',
                                folderSelected
                                  ? 'border-turq-border bg-primary text-primary-foreground'
                                  : 'border-border bg-elevated text-muted-foreground hover:text-foreground',
                              )}
                            >
                              <Folder className="size-3" />
                              Папка
                            </button>
                          ) : null}
                          <button
                            type="button"
                            aria-label={`Выбрать ${cand.matchName}`}
                            onClick={() => toggleProcessToken(cand.matchName)}
                            className={cn(
                              'flex size-6 items-center justify-center rounded-md border cursor-pointer',
                              nameSelected
                                ? 'border-turq-border bg-primary text-primary-foreground'
                                : 'border-border bg-elevated text-muted-foreground',
                            )}
                          >
                            {nameSelected ? <Check className="size-3.5" /> : null}
                          </button>
                        </div>
                      ) : null}
                    </div>
                  )
                })
              )}
            </div>
          </div>

          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => setRuleModalOpen(false)}>
              Отмена
            </Button>
            <Button onClick={saveDraftRule}>Сохранить правило</Button>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  )
}

interface SettingRowProps {
  title: string
  desc: string
  checked: boolean
  disabled?: boolean
  onChange: (value: boolean) => void
}

function SettingRow({ title, desc, checked, disabled, onChange }: SettingRowProps) {
  return (
    <div className="flex items-center justify-between gap-3">
      <div className="flex min-w-0 flex-col">
        <span className="text-sm">{title}</span>
        <span className="text-xs text-muted-foreground">{desc}</span>
      </div>
      <Switch checked={checked} disabled={disabled} onCheckedChange={onChange} />
    </div>
  )
}
