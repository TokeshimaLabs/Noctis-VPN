import { useEffect, useMemo, useRef, useState } from 'react'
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
import { AppDialogs, type ProcKindFilter } from '@/components/AppDialogs'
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

  const [appInfo, setAppInfo] = useState<AppInfo>({
    version: '0.3.4',
    xrayVersion: 'v26.11.9',
    isPortable: false,
    isElevated: false,
    dataDir: '%APPDATA%\\Noctis',
    startupWarning: null,
    uacSafetyWarning: null,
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
  const saveSeqRef = useRef(0)
  const latestPrefsRef = useRef(prefs)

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

    void getBootstrapState()
      .then((boot) => {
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
      .catch((err: unknown) => {
        if (!cancelled) {
          setBannerError(`Не удалось загрузить состояние приложения: ${extractErr(err)}`)
        }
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
    })
      .then((fn) => {
        if (cancelled) {
          fn()
        } else {
          unlisten = fn
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setBannerError(`Ошибка подписки на события ядра: ${extractErr(err)}`)
        }
      })

    return () => {
      cancelled = true
      unlisten?.()
    }
  }, [])

  useEffect(() => {
    latestPrefsRef.current = prefs
  }, [prefs])

  // Debounced preferences persistence with monotonic sequence guard against out-of-order responses
  useEffect(() => {
    if (!ready || !dirtyRef.current) return
    const timer = window.setTimeout(() => {
      dirtyRef.current = false
      const seq = ++saveSeqRef.current
      void savePreferences(prefs)
        .then((nextConn) => {
          if (seq !== saveSeqRef.current) return
          setBannerError(nextConn.error ?? null)
          setConnection(nextConn)
          if (nextConn.needsElevatedTaskRemoval) {
            setTaskDeleteOpen(true)
          }
        })
        .catch((err: unknown) => {
          if (seq !== saveSeqRef.current) return
          setBannerError(extractErr(err))
        })
    }, 300)
    return () => window.clearTimeout(timer)
  }, [ready, prefs])

  useEffect(() => {
    const flushOnExit = () => {
      if (dirtyRef.current) {
        dirtyRef.current = false
        void savePreferences(latestPrefsRef.current).catch(() => {})
      }
    }
    window.addEventListener('beforeunload', flushOnExit)
    return () => window.removeEventListener('beforeunload', flushOnExit)
  }, [])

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
      if (
        importOpen ||
        subOpen ||
        ruleModalOpen ||
        uacOpen ||
        taskDeleteOpen ||
        diagOpen ||
        updateOpen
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
  }, [importOpen, subOpen, ruleModalOpen, uacOpen, taskDeleteOpen, diagOpen, updateOpen])

  const activePreset = useMemo(
    () => prefs.presets.find((p) => p.id === prefs.activePresetId) ?? prefs.presets[0],
    [prefs.presets, prefs.activePresetId],
  )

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

  function clearFieldError(...keys: string[]) {
    setFieldErrors((prev) => {
      const next = { ...prev }
      for (const k of keys) delete next[k]
      return next
    })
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
    clearFieldError('socksPort', 'httpPort')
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
    clearFieldError('tunMtu')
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
    clearFieldError('tunName')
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
    clearFieldError(field)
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
    clearFieldError('lanAuth')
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

  async function flushDirtyPrefs() {
    if (!dirtyRef.current) return
    dirtyRef.current = false
    saveSeqRef.current += 1
    await savePreferences(prefs)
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

  async function handleOpenReleasePage(url: string) {
    try {
      await openReleasePage(url)
    } catch (err) {
      setBannerError(extractErr(err))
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
      await flushDirtyPrefs()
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
      setSubscriptions(res.subscriptions)
      setActiveServerId(res.activeServerId)
      setBannerError(res.warning)
      const summary =
        res.subscriptionsCount > 0
          ? `Импортировано профилей: ${res.importedCount} (подписок: ${res.subscriptionsCount}).`
          : `Импортировано профилей: ${res.importedCount}.`
      if (res.errors.length > 0) {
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
      if (res.connection) setConnection(res.connection)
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
      await flushDirtyPrefs()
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

  const ThemeIcon = prefs.theme === 'dark' ? Moon : prefs.theme === 'light' ? Sun : Monitor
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

        {tab === 'connect' ? (
          <ConnectView
            connection={connection}
            connecting={connecting}
            statusMessage={statusMessage}
            activeServer={activeServer}
            activePreset={activePreset}
            traffic={traffic}
            speedHistory={speedHistory}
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
            testingDelays={testingDelays}
            refreshingSubId={refreshingSubId}
            onSetServerFilter={setServerFilter}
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
            onRefreshSubscription={(id) => void handleRefreshSubscription(id)}
            onDeleteSubscription={(id) => void handleDeleteSubscription(id)}
            onSelectServer={(id) => void handleSelectServer(id)}
            onDeleteServer={(id) => void handleDeleteServer(id)}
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
            onDeleteActivePreset={deleteActivePreset}
            onOpenRuleModal={openRuleModal}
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
            checkingUpdate={checkingUpdate}
            updateResult={updateResult}
            onUpdatePrefs={updatePrefs}
            onUpdateGeo={() => void handleUpdateGeo()}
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
              setLanPassDraft(prefs.lanPass)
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
          />
        ) : null}

        {tab === 'logs' ? (
          <LogsView
            logs={logs}
            debugMode={prefs.debugMode}
            onToggleDebugMode={(v) => updatePrefs((prev) => ({ ...prev, debugMode: v }))}
            onClearLogs={() => {
              void clearCoreLogs().catch((err: unknown) => setBannerError(extractErr(err)))
              setLogs([])
            }}
            onOpenDiagnostics={() => void handleOpenDiagnostics()}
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
        onDiagOpenChange={setDiagOpen}
        onExportDiagnostics={() => void handleExportDiagnostics()}
        onRevealDiagnostics={(p) => void handleRevealDiagnostics(p)}
        updateOpen={updateOpen}
        updateResult={updateResult}
        installingUpdate={installingUpdate}
        onUpdateOpenChange={setUpdateOpen}
        onOpenReleasePage={(url) => void handleOpenReleasePage(url)}
        onInstallUpdate={() => void handleInstallUpdate()}
        importOpen={importOpen}
        importText={importText}
        importFeedback={importFeedback}
        importing={importing}
        onImportOpenChange={setImportOpen}
        onImportTextChange={setImportText}
        onImportSubmit={() => void handleImportSubmit()}
        subOpen={subOpen}
        subName={subName}
        subUrl={subUrl}
        subViaTunnel={subViaTunnel}
        subSubmitting={subSubmitting}
        subFeedback={subFeedback}
        onSubOpenChange={setSubOpen}
        onSubNameChange={setSubName}
        onSubUrlChange={setSubUrl}
        onSubViaTunnelChange={setSubViaTunnel}
        onAddSubscription={() => void handleAddSubscription()}
        ruleModalOpen={ruleModalOpen}
        draftRuleName={draftRuleName}
        draftRuleAction={draftRuleAction}
        draftDomains={draftDomains}
        draftIps={draftIps}
        draftProcesses={draftProcesses}
        draftProcInput={draftProcInput}
        filteredProcCandidates={filteredProcCandidates}
        procLoading={procLoading}
        procSearch={procSearch}
        procKindFilter={procKindFilter}
        onRuleModalOpenChange={setRuleModalOpen}
        onDraftRuleNameChange={setDraftRuleName}
        onDraftRuleActionChange={setDraftRuleAction}
        onDraftDomainsChange={setDraftDomains}
        onDraftIpsChange={setDraftIps}
        onDraftProcInputChange={setDraftProcInput}
        onProcSearchChange={setProcSearch}
        onProcKindFilterChange={setProcKindFilter}
        onRefreshProcessList={() => void refreshProcessList()}
        onAddDraftProcess={(token) => {
          if (!draftProcesses.includes(token)) {
            setDraftProcesses((prev) => [...prev, token])
          }
          setDraftProcInput('')
        }}
        onRemoveDraftProcess={(item) =>
          setDraftProcesses((prev) => prev.filter((x) => x !== item))
        }
        onToggleProcessToken={toggleProcessToken}
        onSaveDraftRule={saveDraftRule}
      />
    </div>
  )
}
