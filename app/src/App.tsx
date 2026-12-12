import { useEffect, useMemo, useRef, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  Archive,
  ArrowDown,
  ArrowUp,
  ClipboardPaste,
  GitFork,
  Monitor,
  Moon,
  Plus,
  Power,
  RefreshCw,
  Server,
  Settings,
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
import { DEFAULT_SETTINGS, loadAppInfo, loadSettings, saveSettings } from '@/lib/ipc'
import type {
  AppInfo,
  DomainStrategy,
  GeoSource,
  NoctisSettings,
  ProxyMode,
  RuleAction,
  ThemeMode,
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

export default function App() {
  const [tab, setTab] = useState<TabId>('connect')
  const [settings, setSettings] = useState<NoctisSettings>(DEFAULT_SETTINGS)
  const [appInfo, setAppInfo] = useState<AppInfo>({
    version: '0.1.1',
    xrayVersion: 'v26.11.9',
    isPortable: false,
    dataDir: '%APPDATA%\\Noctis',
    startupWarning: null,
    readOnly: false,
  })
  const [ready, setReady] = useState(false)
  const [saveError, setSaveError] = useState<string | null>(null)
  const dirtyRef = useRef(false)

  // String drafts for numeric/validated fields so users can clear & type freely
  const [socksDraft, setSocksDraft] = useState(String(DEFAULT_SETTINGS.socksPort))
  const [httpDraft, setHttpDraft] = useState(String(DEFAULT_SETTINGS.httpPort))
  const [mtuDraft, setMtuDraft] = useState(String(DEFAULT_SETTINGS.tunMtu))
  const [tunNameDraft, setTunNameDraft] = useState(DEFAULT_SETTINGS.tunName)
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({})

  const [statusMessage, setStatusMessage] = useState<string>(
    'Каркас Noctis готов. Ядро Xray и парсер подключатся на Этапе 2.',
  )
  const [importOpen, setImportOpen] = useState(false)
  const [importText, setImportText] = useState('')
  const [ruleModalOpen, setRuleModalOpen] = useState(false)
  const [draftRuleName, setDraftRuleName] = useState('')
  const [draftRuleAction, setDraftRuleAction] = useState<RuleAction>('proxy')
  const [draftDomains, setDraftDomains] = useState('')
  const [draftIps, setDraftIps] = useState('')
  const [draftProcesses, setDraftProcesses] = useState<string[]>([])
  const [draftProcInput, setDraftProcInput] = useState('')

  useEffect(() => {
    void Promise.all([loadSettings(), loadAppInfo()]).then(([loaded, info]) => {
      setSettings(loaded)
      setAppInfo(info)
      setSocksDraft(String(loaded.socksPort))
      setHttpDraft(String(loaded.httpPort))
      setMtuDraft(String(loaded.tunMtu))
      setTunNameDraft(loaded.tunName)
      setReady(true)
    })
  }, [])

  // Debounced persistence outside state updaters (StrictMode-safe)
  useEffect(() => {
    if (!ready || !dirtyRef.current) return
    const timer = window.setTimeout(() => {
      dirtyRef.current = false
      void saveSettings(settings)
        .then(() => setSaveError(null))
        .catch((err: unknown) => {
          setSaveError(typeof err === 'string' ? err : String(err))
        })
    }, 300)
    return () => window.clearTimeout(timer)
  }, [ready, settings])

  useEffect(() => {
    const root = document.documentElement
    const applyTheme = (mode: ThemeMode) => {
      const preferLight =
        mode === 'light' ||
        (mode === 'system' && window.matchMedia('(prefers-color-scheme: light)').matches)
      root.classList.toggle('light', preferLight)
    }
    applyTheme(settings.theme)
    if (settings.theme !== 'system') return
    const mq = window.matchMedia('(prefers-color-scheme: light)')
    const onChange = () => applyTheme('system')
    mq.addEventListener('change', onChange)
    return () => mq.removeEventListener('change', onChange)
  }, [settings.theme])

  function updateSettings(updater: (prev: NoctisSettings) => NoctisSettings) {
    dirtyRef.current = true
    setSettings(updater)
  }

  function commitPort(field: 'socksPort' | 'httpPort', raw: string) {
    const trimmed = raw.trim()
    const parsed = Number(trimmed)
    const valid = /^\d+$/.test(trimmed) && parsed >= 1 && parsed <= 65535
    if (!valid) {
      setFieldErrors((prev) => ({ ...prev, [field]: 'Порт должен быть от 1 до 65535.' }))
      return
    }
    const other = field === 'socksPort' ? settings.httpPort : settings.socksPort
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
    if (settings[field] !== parsed) {
      updateSettings((prev) => ({ ...prev, [field]: parsed }))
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
    if (settings.tunMtu !== parsed) {
      updateSettings((prev) => ({ ...prev, tunMtu: parsed }))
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
    if (settings.tunName !== trimmed) {
      updateSettings((prev) => ({ ...prev, tunName: trimmed }))
    }
  }

  const activePreset = useMemo(
    () =>
      settings.presets.find((p) => p.id === settings.activePresetId) ?? settings.presets[0],
    [settings.presets, settings.activePresetId],
  )

  const activeServer = useMemo(
    () =>
      settings.servers.find((s) => s.id === settings.activeServerId) ??
      settings.servers[0] ??
      null,
    [settings.servers, settings.activeServerId],
  )

  function cycleTheme() {
    const order: ThemeMode[] = ['dark', 'light', 'system']
    const next = order[(order.indexOf(settings.theme) + 1) % order.length]
    updateSettings((prev) => ({ ...prev, theme: next }))
  }

  function setProxyMode(mode: ProxyMode) {
    updateSettings((prev) => ({ ...prev, proxyMode: mode }))
    if (mode === 'tun') {
      setStatusMessage('Режим TUN будет подключён на Этапе 3 (потребуются права администратора).')
    }
  }

  function deleteProfile(id: string) {
    updateSettings((prev) => {
      const servers = prev.servers.filter((s) => s.id !== id)
      const activeServerId =
        prev.activeServerId === id ? (servers[0]?.id ?? null) : prev.activeServerId
      return { ...prev, servers, activeServerId }
    })
  }

  function addPreset() {
    const id = `custom-${crypto.randomUUID()}`
    updateSettings((prev) => ({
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
    updateSettings((prev) => {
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
    updateSettings((prev) => ({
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
    updateSettings((prev) => ({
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
    updateSettings((prev) => ({
      ...prev,
      presets: prev.presets.map((p) =>
        p.id === activePreset.id
          ? { ...p, rules: p.rules.map((r) => (r.id === ruleId ? { ...r, enabled } : r)) }
          : p,
      ),
    }))
  }

  function deleteRule(ruleId: string) {
    updateSettings((prev) => ({
      ...prev,
      presets: prev.presets.map((p) =>
        p.id === activePreset.id
          ? { ...p, rules: p.rules.filter((r) => r.id !== ruleId) }
          : p,
      ),
    }))
  }

  const ThemeIcon =
    settings.theme === 'dark' ? Moon : settings.theme === 'light' ? Sun : Monitor

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-background text-foreground">
      {/* Sidebar — aligned 56px (h-14) top bar matching main header */}
      <aside className="flex w-60 shrink-0 flex-col border-r border-border bg-sidebar">
        <div className="flex h-14 items-center justify-between border-b border-border px-4">
          <div className="flex items-center gap-2.5 min-w-0">
            <NoctisLogo className="size-8" />
            <div className="min-w-0">
              <div className="truncate text-sm font-semibold leading-tight tracking-tight">
                Noctis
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
            title={`Тема: ${settings.theme}`}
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
                    {settings.servers.length}
                  </span>
                ) : null}
              </button>
            )
          })}
        </nav>

        <div className="flex flex-col gap-2.5 border-t border-border p-3">
          <Button variant="outline" className="w-full" onClick={() => setImportOpen(true)}>
            <ClipboardPaste />
            Вставить конфиг
          </Button>
          <div className="flex items-center justify-between px-1 text-xs text-muted-foreground">
            <span>SOCKS / HTTP</span>
            <span className="font-mono-num">
              {settings.socksPort} / {settings.httpPort}
            </span>
          </div>
        </div>
      </aside>

      {/* Main workspace */}
      <main className="flex min-w-0 flex-1 flex-col">
        {/* Top bar — exact h-14 height aligned with sidebar header */}
        <header className="flex h-14 shrink-0 items-center justify-between gap-3 border-b border-border bg-background px-5">
          <div className="flex items-center gap-2.5 min-w-0">
            <span className="size-2.5 shrink-0 rounded-full bg-muted-foreground" />
            <span className="truncate text-sm font-medium">Отключено</span>
            <Badge variant="muted" className="hidden sm:inline-flex">
              v{appInfo.version}
              {appInfo.isPortable ? ' · Portable' : ''}
            </Badge>
          </div>

          <div
            className="inline-flex rounded-lg border border-border bg-card p-0.5 text-xs"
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
              const active = settings.proxyMode === mode
              return (
                <button
                  key={mode}
                  type="button"
                  onClick={() => setProxyMode(mode)}
                  className={cn(
                    'h-7 rounded-md px-2.5 font-medium transition-colors cursor-pointer',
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

        {/* Startup / Save error banner */}
        {appInfo.startupWarning || saveError ? (
          <div
            role="alert"
            className="flex items-start gap-2.5 border-b border-[rgba(248,113,113,0.32)] bg-[var(--danger-soft)] px-5 py-2.5 text-xs text-destructive"
          >
            <AlertTriangle className="mt-0.5 size-4 shrink-0" />
            <span>{saveError ?? appInfo.startupWarning}</span>
          </div>
        ) : null}

        {/* View 1: Connect */}
        {tab === 'connect' ? (
          <section className="flex flex-1 flex-col justify-between gap-6 overflow-y-auto p-6">
            <div className="flex flex-1 flex-col items-center justify-center gap-5">
              <div className="relative flex size-44 items-center justify-center">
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
                  onClick={() =>
                    setStatusMessage(
                      activeServer
                        ? 'Запуск Xray-core подключается на Этапе 2.'
                        : 'Сначала добавьте профиль сервера через «Вставить конфиг».',
                    )
                  }
                  className="btn-tactile flex size-32 flex-col items-center justify-center gap-1.5 rounded-full border border-border-strong bg-card cursor-pointer hover:border-turq-border"
                >
                  <Power className="size-8 text-foreground" />
                  <span className="text-xs font-medium text-muted-foreground">Подключить</span>
                </button>
              </div>

              <div className="flex flex-col items-center gap-1 text-center">
                <div className="font-mono-num text-2xl font-semibold tracking-tight">
                  00:00:00
                </div>
                <div className="text-xs text-muted-foreground">{statusMessage}</div>
              </div>

              <div className="flex w-full max-w-md items-center justify-between gap-3 rounded-xl border border-border bg-card p-3.5">
                <div className="flex min-w-0 flex-col gap-1">
                  {activeServer ? (
                    <>
                      <div className="flex items-center gap-2">
                        <span className="truncate text-sm font-medium">
                          {activeServer.name}
                        </span>
                        <ProtocolBadges
                          protocol={activeServer.protocol}
                          security={activeServer.security}
                        />
                      </div>
                      <span className="truncate font-mono-num text-xs text-muted-foreground">
                        {activeServer.address}:{activeServer.port}
                      </span>
                    </>
                  ) : (
                    <>
                      <span className="text-sm font-medium">Профиль не выбран</span>
                      <span className="text-xs text-muted-foreground">
                        Вставьте ссылку vless://, vmess://, trojan://, ss:// или JSON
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
                  <span className="font-mono-num text-turq-text">0 KB/s</span>
                </div>
                <div className="flex items-center justify-between font-mono-num text-xs text-muted-foreground">
                  <span>↓ 0.0 MB</span>
                  <span>↑ 0.0 MB</span>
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
                <Button size="sm" className="w-full" onClick={() => setImportOpen(true)}>
                  Вставить конфиг
                </Button>
              </div>
            </div>
          </section>
        ) : null}

        {/* View 2: Servers */}
        {tab === 'servers' ? (
          <section className="flex flex-1 flex-col gap-4 overflow-y-auto p-6">
            <div className="flex items-center justify-between gap-3">
              <div className="flex flex-col gap-0.5">
                <h2 className="text-base font-semibold">Серверы и подписки</h2>
                <p className="text-xs text-muted-foreground">
                  Управление профилями VLESS, VMess, Trojan, Shadowsocks и подписками.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <Button variant="outline" size="sm" disabled>
                  Проверить пинг
                </Button>
                <Button size="sm" onClick={() => setImportOpen(true)}>
                  <Plus />
                  Вставить конфиг
                </Button>
              </div>
            </div>

            <div className="overflow-hidden rounded-xl border border-border bg-card">
              <table className="w-full table-fixed border-collapse text-left">
                <thead>
                  <tr className="border-b border-border text-xs text-muted-foreground">
                    <th className="w-[34%] px-4 py-2.5 font-medium">Профиль</th>
                    <th className="w-[24%] px-3 py-2.5 font-medium">Протокол</th>
                    <th className="w-[24%] px-3 py-2.5 font-medium">Адрес</th>
                    <th className="w-[10%] px-3 py-2.5 text-right font-medium">Пинг</th>
                    <th className="w-[8%] px-4 py-2.5 text-right font-medium">Удал.</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border text-sm">
                  {settings.servers.length === 0 ? (
                    <tr>
                      <td
                        colSpan={5}
                        className="px-4 py-10 text-center text-xs text-muted-foreground"
                      >
                        Список серверов пуст. Нажмите «Вставить конфиг», чтобы добавить профиль
                        (полный парсер URI/JSON подключается на Этапе 2).
                      </td>
                    </tr>
                  ) : (
                    settings.servers.map((srv) => {
                      const active = srv.id === activeServer?.id
                      return (
                        <tr
                          key={srv.id}
                          onClick={() =>
                            updateSettings((prev) => ({ ...prev, activeServerId: srv.id }))
                          }
                          className={cn(
                            'cursor-pointer transition-colors',
                            active ? 'bg-turq-soft' : 'hover:bg-elevated',
                          )}
                        >
                          <td className="truncate px-4 py-3 font-medium">{srv.name}</td>
                          <td className="px-3 py-3">
                            <ProtocolBadges protocol={srv.protocol} security={srv.security} />
                          </td>
                          <td className="truncate px-3 py-3 font-mono-num text-xs text-muted-foreground">
                            {srv.address}:{srv.port}
                          </td>
                          <td className="px-3 py-3 text-right font-mono-num text-xs text-turq-text">
                            {srv.pingMs !== null ? `${srv.pingMs} ms` : '—'}
                          </td>
                          <td className="px-4 py-3 text-right">
                            <Button
                              variant="ghost"
                              size="icon"
                              aria-label={`Удалить профиль ${srv.name}`}
                              onClick={(e) => {
                                e.stopPropagation()
                                deleteProfile(srv.id)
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
                {settings.presets.map((preset) => {
                  const active = preset.id === activePreset.id
                  return (
                    <button
                      key={preset.id}
                      type="button"
                      onClick={() =>
                        updateSettings((prev) => ({ ...prev, activePresetId: preset.id }))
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
                    <Button size="sm" onClick={() => setRuleModalOpen(true)}>
                      <Plus />
                      Правило
                    </Button>
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div className="flex flex-col gap-1.5">
                    <span className="text-xs text-muted-foreground">DomainStrategy</span>
                    <Select
                      value={activePreset.domainStrategy}
                      onValueChange={(val) =>
                        updateSettings((prev) => ({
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
                        updateSettings((prev) => ({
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
                            <Badge key={`d-${d}`} variant="muted">
                              dom: {d}
                            </Badge>
                          ))}
                          {rule.ips.map((ip) => (
                            <Badge key={`ip-${ip}`} variant="muted">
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
            <div className="grid grid-cols-3 items-end gap-4 rounded-xl border border-border bg-card p-4">
              <div className="flex flex-col gap-1.5">
                <label
                  htmlFor="remote-dns"
                  className="text-xs font-medium text-muted-foreground"
                >
                  Remote DNS (всегда через Proxy)
                </label>
                <Input
                  id="remote-dns"
                  className="font-mono-num"
                  value={settings.dns.remoteDns}
                  onChange={(e) =>
                    updateSettings((prev) => ({
                      ...prev,
                      dns: { ...prev.dns, remoteDns: e.target.value },
                    }))
                  }
                />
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
                  className="font-mono-num"
                  value={settings.dns.directDns}
                  onChange={(e) =>
                    updateSettings((prev) => ({
                      ...prev,
                      dns: { ...prev.dns, directDns: e.target.value },
                    }))
                  }
                />
              </div>

              <div className="flex h-9 items-center justify-between gap-3">
                <div className="flex flex-col">
                  <span className="text-xs font-medium">FakeIP (TUN)</span>
                  <span className="text-xs text-muted-foreground">Сброс DNS-кэша при выходе</span>
                </div>
                <Switch
                  checked={settings.dns.fakeIp}
                  onCheckedChange={(v) =>
                    updateSettings((prev) => ({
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

            <div className="grid grid-cols-2 gap-4">
              {/* Core & Ports */}
              <div className="flex flex-col gap-4 rounded-xl border border-border bg-card p-4">
                <div className="flex items-center justify-between">
                  <span className="text-sm font-medium">Ядро и локальные порты</span>
                  <Badge variant="default">Xray-core {appInfo.xrayVersion}</Badge>
                </div>

                <div className="flex flex-col gap-1.5">
                  <span className="text-xs text-muted-foreground">Источник geo-баз</span>
                  <div className="flex items-center gap-2">
                    <Select
                      value={settings.geoSource}
                      onValueChange={(v) =>
                        updateSettings((prev) => ({ ...prev, geoSource: v as GeoSource }))
                      }
                    >
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectGroup>
                          <SelectItem value="v2fly">v2fly (стандартная)</SelectItem>
                          <SelectItem value="ru-blocked">
                            Расширенная (geosite:ru-blocked)
                          </SelectItem>
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                    <Button variant="outline" size="sm" disabled>
                      <RefreshCw />
                      Обновить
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
                          setSocksDraft(String(settings.socksPort))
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
                          setHttpDraft(String(settings.httpPort))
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
                  checked={settings.allowLan}
                  onChange={(v) => updateSettings((prev) => ({ ...prev, allowLan: v }))}
                />
                <SettingRow
                  title="Mux (мультиплексирование)"
                  desc="Отключается автоматически для XTLS Vision"
                  checked={settings.muxEnabled}
                  onChange={(v) => updateSettings((prev) => ({ ...prev, muxEnabled: v }))}
                />
                <SettingRow
                  title="TLS Fragment"
                  desc="Выключено по умолчанию — применяется к соединению до сервера"
                  checked={settings.tlsFragment}
                  onChange={(v) => updateSettings((prev) => ({ ...prev, tlsFragment: v }))}
                />
              </div>

              {/* TUN, System & Updates */}
              <div className="flex flex-col gap-4 rounded-xl border border-border bg-card p-4">
                <span className="text-sm font-medium">TUN, система и обновления</span>

                <div className="grid grid-cols-2 gap-3">
                  <div className="flex flex-col gap-1.5">
                    <label htmlFor="tun-name" className="text-xs text-muted-foreground">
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
                          setTunNameDraft(settings.tunName)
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
                  <div className="flex flex-col gap-1.5">
                    <label htmlFor="tun-mtu" className="text-xs text-muted-foreground">
                      MTU (дефолт Xray: 1500)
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
                          setMtuDraft(String(settings.tunMtu))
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
                  checked={settings.tunWfpBlockLeak}
                  onChange={(v) =>
                    updateSettings((prev) => ({ ...prev, tunWfpBlockLeak: v }))
                  }
                />
                <SettingRow
                  title="Автоповышение прав при старте в TUN"
                  desc="Запрашивает UAC при запуске, если выбран режим TUN"
                  checked={settings.tunAutoElevate}
                  onChange={(v) =>
                    updateSettings((prev) => ({ ...prev, tunAutoElevate: v }))
                  }
                />
                <SettingRow
                  title="Kill Switch (только в TUN)"
                  desc="Динамическая WFP-сессия: блокирует трафик при обрыве xray.exe"
                  checked={settings.killSwitch}
                  disabled={settings.proxyMode !== 'tun'}
                  onChange={(v) => updateSettings((prev) => ({ ...prev, killSwitch: v }))}
                />
                <SettingRow
                  title="Сворачивать в трей при закрытии"
                  desc="Откат прокси происходит только при выходе из приложения"
                  checked={settings.minimizeToTray}
                  onChange={(v) => updateSettings((prev) => ({ ...prev, minimizeToTray: v }))}
                />
                <SettingRow
                  title="Автоматически проверять обновления"
                  desc={`Текущая версия: v${appInfo.version}`}
                  checked={settings.autoCheckUpdates}
                  onChange={(v) =>
                    updateSettings((prev) => ({ ...prev, autoCheckUpdates: v }))
                  }
                />
                <div className="flex justify-end pt-1">
                  <Button variant="outline" size="sm" disabled>
                    <RefreshCw />
                    Проверить обновления
                  </Button>
                </div>
              </div>
            </div>
          </section>
        ) : null}

        {/* View 5: Logs & Debug */}
        {tab === 'logs' ? (
          <section className="flex flex-1 flex-col gap-4 overflow-y-auto p-6">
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
                    checked={settings.debugMode}
                    onCheckedChange={(v) => updateSettings((prev) => ({ ...prev, debugMode: v }))}
                  />
                </div>
                <Button variant="outline" size="sm" disabled>
                  <Archive />
                  Собрать архив (.zip)
                </Button>
              </div>
            </div>

            <div className="flex-1 overflow-y-auto rounded-xl border border-border bg-sidebar p-4 font-mono-num text-xs text-muted-foreground">
              <div>
                [INFO] Noctis v{appInfo.version} (Этап 1) · Xray {appInfo.xrayVersion}
              </div>
              <div>[INFO] Папка данных: {appInfo.dataDir}</div>
              <div>[INFO] Поток логов ядра подключится на Этапе 2.</div>
            </div>
          </section>
        ) : null}
      </main>

      {/* Import Config Dialog */}
      <Dialog open={importOpen} onOpenChange={setImportOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Вставить конфиг или подписку</DialogTitle>
            <DialogDescription>
              Полный парсер vless://, vmess://, trojan://, ss://, подписок и JSON подключается на
              Этапе 2.
            </DialogDescription>
          </DialogHeader>
          <Textarea
            rows={5}
            className="font-mono-num"
            placeholder="vless://uuid@host:443?security=reality&sni=example.com#Server"
            value={importText}
            onChange={(e) => setImportText(e.target.value)}
          />
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => setImportOpen(false)}>
              Отмена
            </Button>
            <Button
              onClick={() => {
                setImportText('')
                setImportOpen(false)
                setStatusMessage('Импорт URI/JSON заработает после подключения парсера на Этапе 2.')
              }}
            >
              Готово
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {/* Add Routing Rule Dialog (with collapsible 2->5 row scrollable process chips) */}
      <Dialog open={ruleModalOpen} onOpenChange={setRuleModalOpen}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>Новое правило маршрутизации</DialogTitle>
            <DialogDescription>
              Комбинируйте домены, IP/CIDR и имена/папки процессов (.exe). Сравнение процессов в
              Xray регистрозависимо.
            </DialogDescription>
          </DialogHeader>

          <div className="grid grid-cols-12 gap-3">
            <div className="col-span-7 flex flex-col gap-1.5">
              <label htmlFor="rule-name" className="text-xs text-muted-foreground">
                Название правила
              </label>
              <Input
                id="rule-name"
                placeholder="Например: Discord и рабочие домены"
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
                rows={3}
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
                rows={3}
                className="font-mono-num"
                placeholder="geoip:private, 192.168.0.0/16"
                value={draftIps}
                onChange={(e) => setDraftIps(e.target.value)}
              />
            </div>
          </div>

          <div className="flex flex-col gap-2.5 rounded-xl border border-border bg-background p-3.5">
            <span className="text-xs font-medium">
              Процессы (.exe или папка с / на конце)
            </span>
            <div className="flex gap-2">
              <Input
                className="font-mono-num"
                placeholder="discord или C:/Users/.../Discord/"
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
            <ProcessChipList
              items={draftProcesses}
              onRemove={(item) =>
                setDraftProcesses((prev) => prev.filter((x) => x !== item))
              }
            />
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
