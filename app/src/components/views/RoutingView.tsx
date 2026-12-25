import { useState } from 'react'
import { AlertTriangle, ArrowDown, ArrowUp, Check, Pencil, Plus, Trash2 } from 'lucide-react'
import { SettingRow } from '@/components/SettingRow'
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
import type { DomainStrategy, GeoTagIssue, Preferences, RoutingPreset } from '@/lib/types'
import { cn } from '@/lib/utils'

interface RoutingViewProps {
  prefs: Preferences
  activePreset: RoutingPreset
  geoIssues: GeoTagIssue[]
  invalidGeoTagSet: Set<string>
  remoteDnsDraft: string
  directDnsDraft: string
  fieldErrors: Record<string, string>
  onAddPreset: () => void
  onSelectPreset: (id: string) => void
  onRenameActivePreset: (name: string) => void
  onDeleteActivePreset: () => void
  onOpenRuleModal: () => void
  onEditRule: (ruleId: string) => void
  onChangeDomainStrategy: (val: DomainStrategy) => void
  onChangeDefaultOutbound: (val: 'proxy' | 'direct') => void
  onToggleRule: (ruleId: string, enabled: boolean) => void
  onMoveRule: (ruleId: string, dir: -1 | 1) => void
  onDeleteRule: (ruleId: string) => void
  onRemoteDnsDraftChange: (v: string) => void
  onDirectDnsDraftChange: (v: string) => void
  onCommitDns: (field: 'remoteDns' | 'directDns', raw: string) => void
  onRevertDns: (field: 'remoteDns' | 'directDns') => void
  onToggleFakeIp: (v: boolean) => void
}

export function RoutingView({
  prefs,
  activePreset,
  geoIssues,
  invalidGeoTagSet,
  remoteDnsDraft,
  directDnsDraft,
  fieldErrors,
  onAddPreset,
  onSelectPreset,
  onRenameActivePreset,
  onDeleteActivePreset,
  onOpenRuleModal,
  onEditRule,
  onChangeDomainStrategy,
  onChangeDefaultOutbound,
  onToggleRule,
  onMoveRule,
  onDeleteRule,
  onRemoteDnsDraftChange,
  onDirectDnsDraftChange,
  onCommitDns,
  onRevertDns,
  onToggleFakeIp,
}: RoutingViewProps) {
  const [renamingPresetId, setRenamingPresetId] = useState<string | null>(null)
  const [presetNameDraft, setPresetNameDraft] = useState('')
  const isRenamingPreset = renamingPresetId === activePreset.id && !activePreset.builtin

  function commitPresetRename() {
    const trimmed = presetNameDraft.trim()
    if (trimmed && trimmed !== activePreset.name) {
      onRenameActivePreset(trimmed)
    }
    setRenamingPresetId(null)
  }

  return (
    <section className="flex flex-1 flex-col gap-5 overflow-y-auto p-6">
      <div className="flex items-center justify-between gap-3">
        <div className="flex flex-col gap-0.5">
          <h2 className="text-base font-semibold">Маршрутизация и DNS</h2>
          <p className="text-xs text-muted-foreground">
            Кастомные пресеты по доменам, IP/CIDR и процессам ПК. Правила по процессам полноценно
            работают в режиме TUN.
          </p>
        </div>
        <Button size="sm" onClick={onAddPreset}>
          <Plus />
          Новый пресет
        </Button>
      </div>

      <div className="grid grid-cols-1 items-start gap-4 lg:grid-cols-12">
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:col-span-4 lg:flex lg:flex-col">
          {prefs.presets.map((preset) => {
            const active = preset.id === activePreset.id
            return (
              <button
                key={preset.id}
                type="button"
                aria-pressed={active}
                onClick={() => onSelectPreset(preset.id)}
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

        <div className="flex min-w-0 flex-col gap-4 rounded-xl border border-border bg-card p-4 lg:col-span-8">
          <div className="flex items-start justify-between gap-3 border-b border-border pb-3">
            <div className="flex min-w-0 flex-1 flex-col gap-0.5">
              <div className="flex items-center gap-2">
                {isRenamingPreset ? (
                  <div className="flex min-w-0 flex-1 items-center gap-1.5">
                    <Input
                      autoFocus
                      aria-label="Новое имя пресета"
                      className="h-7 text-sm font-semibold"
                      value={presetNameDraft}
                      onChange={(e) => setPresetNameDraft(e.target.value)}
                      onBlur={commitPresetRename}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') commitPresetRename()
                        if (e.key === 'Escape') {
                          setRenamingPresetId(null)
                        }
                      }}
                    />
                    <Button
                      variant="outline"
                      size="icon"
                      aria-label="Сохранить имя пресета"
                      onMouseDown={(e) => e.preventDefault()}
                      onClick={commitPresetRename}
                    >
                      <Check />
                    </Button>
                  </div>
                ) : (
                  <>
                    <h3 className="truncate text-sm font-semibold">{activePreset.name}</h3>
                    {!activePreset.builtin ? (
                      <Button
                        variant="ghost"
                        size="icon"
                        className="size-6 shrink-0"
                        aria-label="Переименовать пресет"
                        onClick={() => {
                          setPresetNameDraft(activePreset.name)
                          setRenamingPresetId(activePreset.id)
                        }}
                      >
                        <Pencil className="size-3.5" />
                      </Button>
                    ) : null}
                    <Badge variant="default">Активен</Badge>
                  </>
                )}
              </div>
              <p className="text-xs text-muted-foreground">{activePreset.description}</p>
            </div>
            <div className="flex shrink-0 items-center gap-2">
              {!activePreset.builtin ? (
                <Button variant="destructive" size="sm" onClick={onDeleteActivePreset}>
                  Удалить
                </Button>
              ) : null}
              <Button size="sm" onClick={onOpenRuleModal}>
                <Plus />
                Правило
              </Button>
            </div>
          </div>

          {geoIssues.length > 0 ? (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-lg border border-[var(--danger-border)] bg-[var(--danger-soft)] p-2.5 text-xs text-destructive"
            >
              <AlertTriangle className="mt-0.5 size-4 shrink-0" />
              <span>
                Неизвестные теги в текущей geo-базе:{' '}
                <span className="font-mono-num">{geoIssues.map((i) => i.tag).join(', ')}</span>.
                Удалите их, отключите правило или обновите geo-базу в Настройках.
              </span>
            </div>
          ) : null}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5">
              <span className="text-xs text-muted-foreground">DomainStrategy</span>
              <Select
                value={activePreset.domainStrategy}
                onValueChange={(val) => onChangeDomainStrategy(val as DomainStrategy)}
              >
                <SelectTrigger aria-label="DomainStrategy">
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
              <span className="text-xs text-muted-foreground">Маршрут по умолчанию</span>
              <Select
                value={activePreset.defaultOutbound}
                onValueChange={(val) => onChangeDefaultOutbound(val as 'proxy' | 'direct')}
              >
                <SelectTrigger aria-label="Маршрут по умолчанию">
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
                        aria-label={`Переключить правило ${rule.name}`}
                        checked={rule.enabled}
                        onCheckedChange={(v) => onToggleRule(rule.id, v)}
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
                        onClick={() => onEditRule(rule.id)}
                        aria-label={`Редактировать правило ${rule.name}`}
                      >
                        <Pencil />
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon"
                        disabled={idx === 0}
                        onClick={() => onMoveRule(rule.id, -1)}
                        aria-label={`Переместить правило ${rule.name} выше`}
                      >
                        <ArrowUp />
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon"
                        disabled={idx === activePreset.rules.length - 1}
                        onClick={() => onMoveRule(rule.id, 1)}
                        aria-label={`Переместить правило ${rule.name} ниже`}
                      >
                        <ArrowDown />
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon"
                        onClick={() => onDeleteRule(rule.id)}
                        aria-label={`Удалить правило ${rule.name}`}
                        className="text-muted-foreground hover:text-destructive"
                      >
                        <Trash2 />
                      </Button>
                    </div>
                  </div>

                  <div className="flex min-w-0 flex-wrap gap-1.5">
                    {rule.domains.map((d) => (
                      <Badge
                        key={`d-${d}`}
                        title={d}
                        className="max-w-full truncate"
                        variant={invalidGeoTagSet.has(`${rule.id}::${d}`) ? 'destructive' : 'muted'}
                      >
                        dom: {d}
                      </Badge>
                    ))}
                    {rule.ips.map((ip) => (
                      <Badge
                        key={`ip-${ip}`}
                        title={ip}
                        className="max-w-full truncate"
                        variant={
                          invalidGeoTagSet.has(`${rule.id}::${ip}`) ? 'destructive' : 'muted'
                        }
                      >
                        ip: {ip}
                      </Badge>
                    ))}
                    {rule.processes.map((proc) => (
                      <Badge
                        key={`p-${proc}`}
                        title={proc}
                        className="max-w-full truncate"
                        variant="default"
                      >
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

      <div className="flex flex-col gap-3 rounded-xl border border-border bg-card p-4">
        <div className="grid grid-cols-1 items-start gap-3 sm:grid-cols-2">
          <div className="flex min-w-0 flex-col gap-1.5">
            <label htmlFor="remote-dns" className="text-xs font-medium text-muted-foreground">
              Remote DNS (всегда через Proxy)
            </label>
            <Input
              id="remote-dns"
              spellCheck={false}
              aria-invalid={Boolean(fieldErrors.remoteDns)}
              aria-describedby={fieldErrors.remoteDns ? 'remote-dns-error' : undefined}
              className="font-mono-num"
              value={remoteDnsDraft}
              onChange={(e) => onRemoteDnsDraftChange(e.target.value)}
              onBlur={() => onCommitDns('remoteDns', remoteDnsDraft)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') onCommitDns('remoteDns', remoteDnsDraft)
                if (e.key === 'Escape') onRevertDns('remoteDns')
              }}
            />
            {fieldErrors.remoteDns ? (
              <span id="remote-dns-error" role="alert" className="text-xs text-destructive">
                {fieldErrors.remoteDns}
              </span>
            ) : null}
          </div>

          <div className="flex min-w-0 flex-col gap-1.5">
            <label htmlFor="direct-dns" className="text-xs font-medium text-muted-foreground">
              Direct DNS (для прямых доменов)
            </label>
            <Input
              id="direct-dns"
              spellCheck={false}
              aria-invalid={Boolean(fieldErrors.directDns)}
              aria-describedby={fieldErrors.directDns ? 'direct-dns-error' : undefined}
              className="font-mono-num"
              value={directDnsDraft}
              onChange={(e) => onDirectDnsDraftChange(e.target.value)}
              onBlur={() => onCommitDns('directDns', directDnsDraft)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') onCommitDns('directDns', directDnsDraft)
                if (e.key === 'Escape') onRevertDns('directDns')
              }}
            />
            {fieldErrors.directDns ? (
              <span id="direct-dns-error" role="alert" className="text-xs text-destructive">
                {fieldErrors.directDns}
              </span>
            ) : null}
          </div>
        </div>

        <div className="border-t border-border pt-3">
          <SettingRow
            title="FakeIP (TUN)"
            desc="Виртуальные IP для DNS в TUN; автоматический сброс DNS-кэша при выходе"
            checked={prefs.dns.fakeIp}
            onChange={onToggleFakeIp}
          />
        </div>
      </div>
    </section>
  )
}
