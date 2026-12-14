import { useEffect, useMemo, useRef, useState } from 'react'
import { Archive } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Switch } from '@/components/ui/switch'
import { formatLogTime } from '@/lib/format'
import type { LogEntry } from '@/lib/types'
import { cn } from '@/lib/utils'

type LogLevelFilter = 'ALL' | 'INFO' | 'WARN' | 'ERROR' | 'DEBUG'

interface LogsViewProps {
  logs: LogEntry[]
  debugMode: boolean
  onToggleDebugMode: (v: boolean) => void
  onClearLogs: () => void
  onOpenDiagnostics: () => void
}

export function LogsView({
  logs,
  debugMode,
  onToggleDebugMode,
  onClearLogs,
  onOpenDiagnostics,
}: LogsViewProps) {
  const [logFilter, setLogFilter] = useState<LogLevelFilter>('ALL')
  const logsEndRef = useRef<HTMLDivElement | null>(null)

  const filteredLogs = useMemo(() => {
    if (logFilter === 'ALL') return logs
    return logs.filter((l) => l.level === logFilter)
  }, [logs, logFilter])

  useEffect(() => {
    logsEndRef.current?.scrollIntoView({ behavior: 'auto' })
  }, [logs.length])

  return (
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
            <Switch checked={debugMode} onCheckedChange={onToggleDebugMode} />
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
                <span className="shrink-0 text-muted-foreground">{formatLogTime(entry.ts)}</span>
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
  )
}
