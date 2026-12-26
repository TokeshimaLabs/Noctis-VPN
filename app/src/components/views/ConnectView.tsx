import { useEffect, useMemo, useState } from 'react'
import { Loader2, Power, ShieldAlert } from 'lucide-react'
import { ProtocolBadges } from '@/components/ProtocolBadges'
import { Button } from '@/components/ui/button'
import { formatBytes, formatDuration, formatSpeed } from '@/lib/format'
import { EMPTY_TRAFFIC } from '@/lib/ipc'
import { SPARKLINE_POINTS, useTrafficStore } from '@/lib/liveStore'
import type { ConnectionStatus, RoutingPreset, ServerView } from '@/lib/types'
import { cn } from '@/lib/utils'

const EMPTY_SPARKLINE = Array.from({ length: SPARKLINE_POINTS }, () => 0)

interface ConnectViewProps {
  connection: ConnectionStatus
  connecting: boolean
  busyLabel?: string | null
  statusMessage: string
  activeServer: ServerView | null
  activePreset: RoutingPreset
  onToggleConnection: () => void
  onReleaseKillSwitch: () => void
  onGoServers: () => void
  onGoRouting: () => void
  onOpenImport: () => void
}

export function ConnectView({
  connection,
  connecting,
  busyLabel,
  statusMessage,
  activeServer,
  activePreset,
  onToggleConnection,
  onReleaseKillSwitch,
  onGoServers,
  onGoRouting,
  onOpenImport,
}: ConnectViewProps) {
  // Keep 1-second session clock local and subscribe directly to the external traffic store
  // so traffic ticks preserve history across tab switches without re-rendering parent App.
  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000))
  const live = useTrafficStore()

  useEffect(() => {
    if (!connection.connected) return
    const syncId = window.setTimeout(() => {
      setNowSec(Math.floor(Date.now() / 1000))
    }, 0)
    const id = window.setInterval(() => {
      setNowSec(Math.floor(Date.now() / 1000))
    }, 1000)
    return () => {
      window.clearTimeout(syncId)
      window.clearInterval(id)
    }
  }, [connection.connected])

  const traffic = connection.connected ? live.traffic : EMPTY_TRAFFIC
  const visibleHistory = connection.connected ? live.speedHistory : EMPTY_SPARKLINE

  const sparklinePoints = useMemo(() => {
    const max = Math.max(...visibleHistory, 1024)
    const denom = Math.max(visibleHistory.length - 1, 1)
    return visibleHistory
      .map((val, idx) => {
        const x = (idx / denom) * 100
        const y = 26 - (val / max) * 22
        return `${x.toFixed(1)},${y.toFixed(1)}`
      })
      .join(' ')
  }, [visibleHistory])

  return (
    <section className="flex flex-1 flex-col justify-between gap-4 overflow-y-auto p-5 lg:gap-6 lg:p-6">
      <div className="flex flex-1 flex-col items-center justify-center gap-4 lg:gap-5">
        <div
          className={cn(
            'relative flex size-44 items-center justify-center',
            connection.connected && 'core-connected',
            connecting && !connection.connected && 'core-connecting',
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
            disabled={connecting || Boolean(busyLabel)}
            onClick={onToggleConnection}
            className={cn(
              'btn-tactile flex size-32 flex-col items-center justify-center gap-1.5 rounded-full border bg-card cursor-pointer disabled:opacity-70',
              connection.connected
                ? 'border-turq-border bg-turq-soft'
                : 'border-border-strong hover:border-turq-border',
            )}
          >
            {connecting || busyLabel ? (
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
                ? connection.connected
                  ? 'Отключение…'
                  : 'Запуск…'
                : busyLabel
                  ? busyLabel
                  : connection.connected
                    ? 'Отключить'
                    : 'Подключить'}
            </span>
          </button>
        </div>

        <div className="flex flex-col items-center gap-2 text-center">
          <div className="font-mono-num text-2xl font-semibold tracking-tight">
            {connection.connected ? formatDuration(connection.startedAt, nowSec) : '00:00:00'}
          </div>
          <div className="max-w-md text-xs text-muted-foreground" aria-live="polite">
            {statusMessage}
          </div>
          {!connection.connected && connection.killSwitchActive ? (
            <Button
              variant="destructive"
              size="sm"
              disabled={connecting || Boolean(busyLabel)}
              onClick={onReleaseKillSwitch}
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
                  Вставьте ссылку vless://, vmess://, trojan://, ss://, URL подписки или JSON
                  (Ctrl+V)
                </span>
              </>
            )}
          </div>
          <Button variant="subtle" size="sm" onClick={onGoServers}>
            Серверы
          </Button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        <div className="flex min-w-0 flex-col justify-between gap-2 rounded-xl border border-border bg-card p-3.5">
          <div className="flex items-center justify-between gap-1 text-xs text-muted-foreground">
            <span className="truncate">Трафик</span>
            <span className="shrink-0 font-mono-num text-turq-text">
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
          <div className="flex items-center justify-between gap-1 font-mono-num text-xs text-muted-foreground">
            <span className="truncate">↓ {formatBytes(traffic.totalDown)}</span>
            <span className="truncate">↑ {formatBytes(traffic.totalUp)}</span>
          </div>
        </div>

        <div className="flex min-w-0 flex-col justify-between gap-2 rounded-xl border border-border bg-card p-3.5">
          <span className="text-xs text-muted-foreground">Маршрутизация</span>
          <span className="truncate text-sm font-medium">{activePreset.name}</span>
          <div className="flex items-center justify-between gap-1 text-xs">
            <span className="truncate text-muted-foreground">
              Правил: {activePreset.rules.filter((r) => r.enabled).length}
            </span>
            <button
              type="button"
              onClick={onGoRouting}
              className="shrink-0 font-medium text-turq-text hover:underline cursor-pointer"
            >
              Настроить
            </button>
          </div>
        </div>

        <div className="flex min-w-0 flex-col justify-between gap-2 rounded-xl border border-border bg-card p-3.5">
          <span className="text-xs text-muted-foreground">Быстрый импорт</span>
          <span className="text-xs text-muted-foreground">
            URI, подписка или сырой Xray JSON
          </span>
          <Button size="sm" className="w-full" onClick={onOpenImport}>
            Вставить конфиг
          </Button>
        </div>
      </div>
    </section>
  )
}
