import { Link2, Plus, RefreshCw, Trash2 } from 'lucide-react'
import { ProtocolBadges } from '@/components/ProtocolBadges'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Switch } from '@/components/ui/switch'
import { formatBytes, formatExpireDate } from '@/lib/format'
import type { ServerView, SubscriptionView } from '@/lib/types'
import { cn } from '@/lib/utils'

interface ServersViewProps {
  servers: ServerView[]
  filteredServers: ServerView[]
  subscriptions: SubscriptionView[]
  activeServerId: string | null
  serverFilter: string
  testingDelays: boolean
  refreshingSubId: string | null
  onSetServerFilter: (filter: string) => void
  onTestDelays: () => void
  onOpenSubModal: () => void
  onOpenImportModal: () => void
  onToggleSubViaTunnel: (id: string, viaTunnel: boolean) => void
  onRefreshSubscription: (id: string) => void
  onDeleteSubscription: (id: string) => void
  onSelectServer: (id: string) => void
  onDeleteServer: (id: string) => void
}

export function ServersView({
  servers,
  filteredServers,
  subscriptions,
  activeServerId,
  serverFilter,
  testingDelays,
  refreshingSubId,
  onSetServerFilter,
  onTestDelays,
  onOpenSubModal,
  onOpenImportModal,
  onToggleSubViaTunnel,
  onRefreshSubscription,
  onDeleteSubscription,
  onSelectServer,
  onDeleteServer,
}: ServersViewProps) {
  return (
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
            onClick={onTestDelays}
          >
            <RefreshCw className={cn(testingDelays && 'animate-spin')} />
            {testingDelays ? 'Замер...' : 'Проверить пинг'}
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
                        onCheckedChange={(v) => onToggleSubViaTunnel(sub.id, v)}
                      />
                    </label>
                    <Button
                      variant="ghost"
                      size="icon"
                      disabled={refreshingSubId !== null}
                      aria-label={`Обновить подписку ${sub.name}`}
                      onClick={() => onRefreshSubscription(sub.id)}
                    >
                      <RefreshCw className={cn(refreshingSubId === sub.id && 'animate-spin')} />
                    </Button>
                    <Button
                      variant="ghost"
                      size="icon"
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
                <td colSpan={5} className="px-4 py-10 text-center text-xs text-muted-foreground">
                  Список серверов пуст. Нажмите «Вставить конфиг» (или Ctrl+V), чтобы импортировать
                  vless://, vmess://, trojan://, ss:// или Xray JSON.
                </td>
              </tr>
            ) : (
              filteredServers.map((srv) => {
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
                    onClick={() => onSelectServer(srv.id)}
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
                          onDeleteServer(srv.id)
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
  )
}
