import { useMemo } from 'react'
import {
  ArrowUpDown,
  Check,
  Copy,
  Link2,
  Plus,
  QrCode,
  RefreshCw,
  Search,
  Trash2,
  Zap,
} from 'lucide-react'
import { ProtocolBadges } from '@/components/ProtocolBadges'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import { formatBytes, formatExpireDate } from '@/lib/format'
import type { ServerView, SubscriptionView } from '@/lib/types'
import { cn } from '@/lib/utils'
import { COMPAT_SUBSCRIPTION_UA } from '@/lib/validators'

interface ServersViewProps {
  servers: ServerView[]
  filteredServers: ServerView[]
  subscriptions: SubscriptionView[]
  activeServerId: string | null
  serverFilter: string
  serverSearch: string
  sortByPing: boolean
  testingDelays: boolean
  refreshingSubId: string | null
  copiedServerId: string | null
  deletingServerId: string | null
  deletingSubId: string | null
  onSetServerFilter: (filter: string) => void
  onSetServerSearch: (query: string) => void
  onToggleSortByPing: () => void
  onSelectFastest: () => void
  onTestDelays: () => void
  onOpenSubModal: () => void
  onOpenImportModal: () => void
  onToggleSubViaTunnel: (id: string, viaTunnel: boolean) => void
  onChangeSubUserAgent: (id: string, userAgent: string) => void
  onRefreshSubscription: (id: string) => void
  onDeleteSubscription: (id: string) => void
  onSelectServer: (id: string) => void
  onCopyServerUri: (srv: ServerView) => void
  onShowServerQr: (srv: ServerView) => void
  onDeleteServer: (id: string) => void
}

export function ServersView({
  servers,
  filteredServers,
  subscriptions,
  activeServerId,
  serverFilter,
  serverSearch,
  sortByPing,
  testingDelays,
  refreshingSubId,
  copiedServerId,
  deletingServerId,
  deletingSubId,
  onSetServerFilter,
  onSetServerSearch,
  onToggleSortByPing,
  onSelectFastest,
  onTestDelays,
  onOpenSubModal,
  onOpenImportModal,
  onToggleSubViaTunnel,
  onChangeSubUserAgent,
  onRefreshSubscription,
  onDeleteSubscription,
  onSelectServer,
  onCopyServerUri,
  onShowServerQr,
  onDeleteServer,
}: ServersViewProps) {
  const subCounts = useMemo(() => {
    const counts = new Map<string, number>()
    let manual = 0
    for (const s of servers) {
      if (s.subscriptionId === null) {
        manual += 1
      } else {
        counts.set(s.subscriptionId, (counts.get(s.subscriptionId) ?? 0) + 1)
      }
    }
    return { manual, counts }
  }, [servers])

  return (
    <section className="flex flex-1 flex-col gap-4 overflow-y-auto p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-col gap-0.5">
          <h2 className="text-base font-semibold">Серверы и подписки</h2>
          <p className="text-xs text-muted-foreground">
            Профили VLESS, VMess, Trojan, Shadowsocks, подписки и замер Real Delay.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            disabled={testingDelays || filteredServers.length === 0}
            onClick={onSelectFastest}
            title="Выбрать сервер с минимальным Real Delay"
          >
            <Zap />
            Лучший
          </Button>
          <Button
            variant="outline"
            size="sm"
            disabled={testingDelays || servers.length === 0}
            onClick={onTestDelays}
          >
            <RefreshCw className={cn(testingDelays && 'animate-spin')} />
            {testingDelays ? 'Замер…' : 'Проверить пинг'}
          </Button>
          <Button variant="outline" size="sm" onClick={onOpenSubModal}>
            <Link2 />
            Подписка
          </Button>
          <Button size="sm" onClick={onOpenImportModal}>
            <Plus />
            Вставить конфиг
          </Button>
        </div>
      </div>

      {servers.length > 0 ? (
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-48 flex-1">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input
              className="pl-8"
              aria-label="Поиск серверов"
              placeholder="Поиск по имени, адресу или протоколу…"
              value={serverSearch}
              onChange={(e) => onSetServerSearch(e.target.value)}
            />
          </div>
          <Button
            variant={sortByPing ? 'subtle' : 'outline'}
            size="sm"
            aria-pressed={sortByPing}
            onClick={onToggleSortByPing}
            className={cn(sortByPing && 'border-turq-border text-turq-text')}
          >
            <ArrowUpDown />
            {sortByPing ? 'Сначала быстрые' : 'По порядку'}
          </Button>
        </div>
      ) : null}

      {subscriptions.length > 0 ? (
        <div className="flex flex-col gap-2.5">
          <div className="flex flex-wrap items-center gap-1.5">
            {(
              [
                ['all', `Все (${servers.length})`],
                ['manual', `Вручную (${subCounts.manual})`],
                ...subscriptions.map(
                  (sub) => [sub.id, `${sub.name} (${subCounts.counts.get(sub.id) ?? 0})`] as const,
                ),
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                aria-pressed={serverFilter === id}
                onClick={() => onSetServerFilter(id)}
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

          <div className="grid grid-cols-1 gap-2 lg:grid-cols-2">
            {subscriptions.map((sub) => {
              const used = (sub.upload ?? 0) + (sub.download ?? 0)
              const expireStr = formatExpireDate(sub.expire)
              return (
                <div
                  key={sub.id}
                  className="flex flex-wrap items-center justify-between gap-2.5 rounded-xl border border-border bg-card px-3.5 py-2.5"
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
                      <Select
                        value={
                          !sub.userAgent
                            ? '__default__'
                            : sub.userAgent === COMPAT_SUBSCRIPTION_UA
                              ? '__compat__'
                              : sub.userAgent
                        }
                        onValueChange={(v) => {
                          if (v === '__default__') onChangeSubUserAgent(sub.id, '')
                          else if (v === '__compat__')
                            onChangeSubUserAgent(sub.id, COMPAT_SUBSCRIPTION_UA)
                        }}
                      >
                        <SelectTrigger
                          aria-label={`User-Agent для ${sub.name}`}
                          className="h-6 w-auto max-w-44 gap-1 px-2 text-[11px]"
                        >
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectGroup>
                            <SelectItem value="__default__">UA: Noctis</SelectItem>
                            <SelectItem value="__compat__">UA: Совместимый</SelectItem>
                            {sub.userAgent && sub.userAgent !== COMPAT_SUBSCRIPTION_UA ? (
                              <SelectItem value={sub.userAgent}>UA: {sub.userAgent}</SelectItem>
                            ) : null}
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
                      <label htmlFor={`sub-tunnel-${sub.id}`} className="cursor-pointer">
                        Через туннель
                      </label>
                      <Switch
                        id={`sub-tunnel-${sub.id}`}
                        checked={sub.viaTunnel}
                        onCheckedChange={(v) => onToggleSubViaTunnel(sub.id, v)}
                      />
                    </div>
                    <Button
                      variant="ghost"
                      size="icon"
                      disabled={
                        refreshingSubId !== null ||
                        deletingSubId !== null ||
                        deletingServerId !== null
                      }
                      aria-label={`Обновить подписку ${sub.name}`}
                      onClick={() => onRefreshSubscription(sub.id)}
                    >
                      <RefreshCw className={cn(refreshingSubId === sub.id && 'animate-spin')} />
                    </Button>
                    <Button
                      variant="ghost"
                      size="icon"
                      disabled={
                        refreshingSubId !== null ||
                        deletingSubId !== null ||
                        deletingServerId !== null
                      }
                      aria-label={`Удалить подписку ${sub.name}`}
                      onClick={() => onDeleteSubscription(sub.id)}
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

      <div className="overflow-x-auto rounded-xl border border-border bg-card">
        <table className="w-full table-fixed border-collapse text-left">
          <thead>
            <tr className="border-b border-border text-xs text-muted-foreground">
              <th className="w-[34%] whitespace-nowrap px-4 py-2.5 font-medium lg:w-[27%]">
                Профиль
              </th>
              <th className="whitespace-nowrap px-3 py-2.5 font-medium lg:w-[22%]">Протокол</th>
              <th className="hidden whitespace-nowrap px-3 py-2.5 font-medium lg:table-cell lg:w-[21%]">
                Адрес
              </th>
              <th className="w-24 whitespace-nowrap px-3 py-2.5 text-right font-medium">
                Real Delay
              </th>
              <th className="w-28 whitespace-nowrap px-3 py-2.5 text-right font-medium">
                Действия
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border text-sm">
            {filteredServers.map((srv) => {
                const active = srv.id === activeServerId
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
                    tabIndex={0}
                    aria-current={active ? 'true' : undefined}
                    onClick={() => onSelectServer(srv.id)}
                    onKeyDown={(e) => {
                      if (e.target !== e.currentTarget) return
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault()
                        onSelectServer(srv.id)
                      }
                    }}
                    className={cn(
                      'cursor-pointer transition-colors focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring',
                      active ? 'bg-turq-soft' : 'hover:bg-elevated',
                    )}
                  >
                    <td className="truncate px-4 py-3 font-medium">{srv.name}</td>
                    <td className="overflow-hidden px-3 py-3">
                      <div className="flex flex-wrap items-center gap-1">
                        <ProtocolBadges protocol={srv.protocol} security={srv.security} />
                        {srv.transport !== 'TCP' && srv.transport !== srv.security ? (
                          <Badge variant="muted">{srv.transport}</Badge>
                        ) : null}
                        {srv.allowInsecure ? (
                          <Badge
                            variant="destructive"
                            title="Проверка TLS-сертификата отключена (allowInsecure)"
                          >
                            Insecure
                          </Badge>
                        ) : null}
                      </div>
                    </td>
                    <td className="hidden truncate px-3 py-3 font-mono-num text-xs text-muted-foreground lg:table-cell">
                      {srv.address}:{srv.port}
                    </td>
                    <td
                      className={cn(
                        'whitespace-nowrap px-3 py-3 text-right font-mono-num text-xs',
                        pingClass,
                      )}
                    >
                      {srv.pingMs === null
                        ? '—'
                        : srv.pingMs < 0
                          ? 'Таймаут'
                          : `${srv.pingMs} ms`}
                    </td>
                    <td className="px-3 py-3 text-right">
                      <div className="inline-flex items-center justify-end gap-0.5">
                        <Button
                          variant="ghost"
                          size="icon"
                          className={cn('size-7', copiedServerId === srv.id && 'text-turq-text')}
                          title={
                            copiedServerId === srv.id ? 'Скопировано' : 'Скопировать ссылку профиля'
                          }
                          aria-label={`Скопировать ссылку ${srv.name}`}
                          onClick={(e) => {
                            e.stopPropagation()
                            onCopyServerUri(srv)
                          }}
                        >
                          {copiedServerId === srv.id ? <Check /> : <Copy />}
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          className="size-7"
                          title="Показать QR-код профиля"
                          aria-label={`QR-код ${srv.name}`}
                          onClick={(e) => {
                            e.stopPropagation()
                            onShowServerQr(srv)
                          }}
                        >
                          <QrCode />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          disabled={
                            deletingServerId !== null ||
                            deletingSubId !== null ||
                            refreshingSubId !== null
                          }
                          aria-label={`Удалить профиль ${srv.name}`}
                          onClick={(e) => {
                            e.stopPropagation()
                            onDeleteServer(srv.id)
                          }}
                          className="size-7 text-muted-foreground hover:text-destructive"
                        >
                          <Trash2 />
                        </Button>
                      </div>
                    </td>
                  </tr>
                )
              })}
          </tbody>
        </table>
        {filteredServers.length === 0 ? (
          <div className="px-4 py-10 text-center text-xs text-muted-foreground">
            {servers.length === 0
              ? 'Список серверов пуст. Нажмите «Вставить конфиг» (или Ctrl+V), чтобы импортировать vless://, vmess://, trojan://, ss://, URL подписки, QR-код или Xray JSON.'
              : 'По текущему фильтру или запросу серверы не найдены.'}
          </div>
        ) : null}
      </div>
    </section>
  )
}
