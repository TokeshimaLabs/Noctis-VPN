import { memo, useEffect, useMemo, useRef, useState } from 'react'
import { Archive } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Switch } from '@/components/ui/switch'
import { formatLogTime } from '@/lib/format'
import { useLogsStore } from '@/lib/liveStore'
import type { LogEntry } from '@/lib/types'
import { cn } from '@/lib/utils'
import { extractDomainFromLog } from '@/lib/validators'

type LogLevelFilter = 'ALL' | 'INFO' | 'WARN' | 'ERROR' | 'DEBUG'

interface LogsViewProps {
  debugMode: boolean
  actionNotice: string | null
  onToggleDebugMode: (v: boolean) => void
  onClearLogs: () => void
  onOpenDiagnostics: () => void
  onAddDomainRule: (domain: string, action: 'proxy' | 'direct') => void
}

interface LogRowProps {
  entry: LogEntry
  onAddDomainRule: (domain: string, action: 'proxy' | 'direct') => void
}

const LogRow = memo(function LogRow({ entry, onAddDomainRule }: LogRowProps) {
  const domain = useMemo(() => extractDomainFromLog(entry.message), [entry.message])
  const timeText = useMemo(() => formatLogTime(entry.ts), [entry.ts])
  const lvlColor =
    entry.level === 'ERROR'
      ? 'text-destructive'
      : entry.level === 'WARN'
        ? 'text-warn'
        : entry.level === 'DEBUG'
          ? 'text-turq-text'
          : 'text-muted-foreground'

  return (
    <div className="group flex items-start gap-2 rounded px-1 py-0.5 break-all hover:bg-elevated/60">
      <span className="shrink-0 text-muted-foreground">{timeText}</span>
      <span className={cn('w-16 shrink-0 whitespace-nowrap font-semibold', lvlColor)}>
        [{entry.level}]
      </span>
      <span className="min-w-0 flex-1 text-foreground">{entry.message}</span>
      {domain ? (
        <span className="flex shrink-0 items-center gap-1 select-none">
          <button
            type="button"
            aria-label={`Направить ${domain} через Proxy`}
            title={`Направить ${domain} через VPN (добавить в текущий пресет)`}
            onClick={() => onAddDomainRule(domain, 'proxy')}
            className="rounded border border-turq-border bg-turq-soft px-1.5 py-px text-[10px] font-medium text-turq-text cursor-pointer hover:brightness-110"
          >
            + Proxy
          </button>
          <button
            type="button"
            aria-label={`Направить ${domain} напрямую (Direct)`}
            title={`Направить ${domain} напрямую (добавить в текущий пресет)`}
            onClick={() => onAddDomainRule(domain, 'direct')}
            className="rounded border border-border-strong bg-card px-1.5 py-px text-[10px] font-medium text-foreground cursor-pointer hover:bg-elevated"
          >
            + Direct
          </button>
        </span>
      ) : null}
    </div>
  )
})

export function LogsView({
  debugMode,
  actionNotice,
  onToggleDebugMode,
  onClearLogs,
  onOpenDiagnostics,
  onAddDomainRule,
}: LogsViewProps) {
  // Subscribe directly to external log store so Debug log bursts never re-render parent App.
  const logs = useLogsStore()
  const [logFilter, setLogFilter] = useState<LogLevelFilter>('ALL')
  const containerRef = useRef<HTMLDivElement | null>(null)
  const stickToBottomRef = useRef(true)

  const filteredLogs = useMemo(() => {
    if (logFilter === 'ALL') return logs
    return logs.filter((l) => l.level === logFilter)
  }, [logs, logFilter])

  const lastLogId = filteredLogs.length > 0 ? filteredLogs[filteredLogs.length - 1].id : 0

  useEffect(() => {
    const el = containerRef.current
    if (!el || !stickToBottomRef.current) return
    el.scrollTop = el.scrollHeight
  }, [lastLogId, logFilter])

  function handleScroll() {
    const el = containerRef.current
    if (!el) return
    stickToBottomRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 48
  }

  return (
    <section className="flex flex-1 flex-col gap-4 overflow-hidden p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-col gap-0.5">
          <h2 className="text-base font-semibold">Логи и диагностика</h2>
          <p className="text-xs text-muted-foreground">
            Включите режим Debug, чтобы видеть все подключения (включая кнопки + Proxy / + Direct).
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2 text-xs">
            <label htmlFor="logs-debug-switch" className="cursor-pointer text-muted-foreground">
              Режим Debug
            </label>
            <Switch
              id="logs-debug-switch"
              checked={debugMode}
              onCheckedChange={onToggleDebugMode}
            />
          </div>
          <Button variant="outline" size="sm" onClick={onClearLogs}>
            Очистить
          </Button>
          <Button variant="outline" size="sm" onClick={onOpenDiagnostics}>
            <Archive />
            Собрать архив (.zip)
          </Button>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {(['ALL', 'INFO', 'WARN', 'ERROR', 'DEBUG'] as const).map((lvl) => (
            <button
              key={lvl}
              type="button"
              aria-pressed={logFilter === lvl}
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
        {actionNotice ? (
          <span
            role="status"
            aria-live="polite"
            className="rounded-lg border border-turq-border bg-turq-soft px-2.5 py-1 text-xs font-medium text-turq-text"
          >
            {actionNotice}
          </span>
        ) : null}
      </div>

      <div
        ref={containerRef}
        onScroll={handleScroll}
        className="flex-1 select-text overflow-y-auto rounded-xl border border-border bg-sidebar p-4 font-mono-num text-xs leading-relaxed"
      >
        {filteredLogs.length === 0 ? (
          <div className="text-muted-foreground">Нет записей лога для выбранного фильтра.</div>
        ) : (
          filteredLogs.map((entry) => (
            <LogRow key={entry.id} entry={entry} onAddDomainRule={onAddDomainRule} />
          ))
        )}
      </div>
    </section>
  )
}
