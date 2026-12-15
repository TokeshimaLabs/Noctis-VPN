import {
  AlertTriangle,
  Archive,
  Check,
  Download,
  ExternalLink,
  Folder,
  FolderOpen,
  Loader2,
  Plus,
  RefreshCw,
} from 'lucide-react'
import { ProcessChipList } from '@/components/ProcessChipList'
import { SettingRow } from '@/components/SettingRow'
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
import { formatBytes } from '@/lib/format'
import type {
  AppInfo,
  DiagnosticsExportResult,
  DiagnosticsPreview,
  ProcessCandidate,
  ProxyMode,
  RuleAction,
  UpdateCheckResult,
} from '@/lib/types'
import { cn } from '@/lib/utils'

export type ProcKindFilter = 'all' | 'app' | 'service'

export interface AppDialogsProps {
  appInfo: AppInfo
  proxyMode: ProxyMode
  formatVer: (v: string) => string

  uacOpen: boolean
  uacPending: boolean
  onUacOpenChange: (open: boolean) => void
  onConfirmUac: () => void

  taskDeleteOpen: boolean
  taskDeletePending: boolean
  onTaskDeleteOpenChange: (open: boolean) => void
  onConfirmRemoveTask: () => void

  diagOpen: boolean
  diagLoading: boolean
  diagPreview: DiagnosticsPreview | null
  diagExporting: boolean
  diagResult: DiagnosticsExportResult | null
  diagError: string | null
  onDiagOpenChange: (open: boolean) => void
  onExportDiagnostics: () => void
  onRevealDiagnostics: (path: string) => void

  updateOpen: boolean
  updateResult: UpdateCheckResult | null
  installingUpdate: boolean
  onUpdateOpenChange: (open: boolean) => void
  onOpenReleasePage: (url: string) => void
  onInstallUpdate: () => void

  importOpen: boolean
  importText: string
  importFeedback: string | null
  importing: boolean
  onImportOpenChange: (open: boolean) => void
  onImportTextChange: (v: string) => void
  onImportSubmit: () => void

  subOpen: boolean
  subName: string
  subUrl: string
  subViaTunnel: boolean
  subSubmitting: boolean
  subFeedback: string | null
  onSubOpenChange: (open: boolean) => void
  onSubNameChange: (v: string) => void
  onSubUrlChange: (v: string) => void
  onSubViaTunnelChange: (v: boolean) => void
  onAddSubscription: () => void

  ruleModalOpen: boolean
  draftRuleName: string
  draftRuleAction: RuleAction
  draftDomains: string
  draftIps: string
  draftProcesses: string[]
  draftProcInput: string
  filteredProcCandidates: ProcessCandidate[]
  procLoading: boolean
  procSearch: string
  procKindFilter: ProcKindFilter
  onRuleModalOpenChange: (open: boolean) => void
  onDraftRuleNameChange: (v: string) => void
  onDraftRuleActionChange: (v: RuleAction) => void
  onDraftDomainsChange: (v: string) => void
  onDraftIpsChange: (v: string) => void
  onDraftProcInputChange: (v: string) => void
  onProcSearchChange: (v: string) => void
  onProcKindFilterChange: (v: ProcKindFilter) => void
  onRefreshProcessList: () => void
  onAddDraftProcess: (token: string) => void
  onRemoveDraftProcess: (token: string) => void
  onToggleProcessToken: (token: string) => void
  onSaveDraftRule: () => void
}

export function AppDialogs(props: AppDialogsProps) {
  const { appInfo, proxyMode, formatVer } = props

  return (
    <>
      {/* UAC Elevation Confirmation Dialog */}
      <Dialog open={props.uacOpen} onOpenChange={props.onUacOpenChange}>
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
          {appInfo.uacSafetyWarning ? (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-lg border border-[rgba(251,191,36,0.38)] bg-elevated p-2.5 text-xs text-warn"
            >
              <AlertTriangle className="mt-0.5 size-4 shrink-0" />
              <span>{appInfo.uacSafetyWarning}</span>
            </div>
          ) : null}
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => props.onUacOpenChange(false)}>
              Остаться в System Proxy
            </Button>
            <Button disabled={props.uacPending} onClick={props.onConfirmUac}>
              {props.uacPending ? 'Ожидание UAC...' : 'Перезапустить от администратора'}
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {/* Elevated Scheduled Task Removal Confirmation Dialog */}
      <Dialog open={props.taskDeleteOpen} onOpenChange={props.onTaskDeleteOpenChange}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Нужно удалить задачу автозапуска администратора</DialogTitle>
            <DialogDescription>
              В Планировщике Windows осталась задача «NoctisVPN» с повышенными правами. Чтобы
              удалить её из обычной сессии, Windows запросит подтверждение UAC.
            </DialogDescription>
          </DialogHeader>
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => props.onTaskDeleteOpenChange(false)}>
              Оставить
            </Button>
            <Button disabled={props.taskDeletePending} onClick={props.onConfirmRemoveTask}>
              {props.taskDeletePending ? 'Ожидание UAC…' : 'Удалить задачу (UAC)'}
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {/* Diagnostics Archive Preview & Export Dialog */}
      <Dialog open={props.diagOpen} onOpenChange={props.onDiagOpenChange}>
        <DialogContent className="max-w-xl">
          <DialogHeader>
            <DialogTitle>Архив диагностики (.zip)</DialogTitle>
            <DialogDescription>
              Проверьте состав файлов перед сохранением. Все ключи, адреса серверов, SNI, URL
              подписок, локальные IP и MAC-адреса маскируются автоматически.
            </DialogDescription>
          </DialogHeader>

          {props.diagLoading ? (
            <div className="flex items-center gap-2 py-6 text-xs text-muted-foreground">
              <Loader2 className="size-4 animate-spin" />
              Подготовка предпросмотра архива…
            </div>
          ) : props.diagPreview ? (
            <div className="flex flex-col gap-3">
              {!props.diagPreview.debugEnabled ? (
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
                {props.diagPreview.files.map((file) => (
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
                <span>{props.diagPreview.warning}</span>
              </div>

              <div className="truncate font-mono-num text-xs text-muted-foreground">
                Путь: {props.diagResult?.path ?? props.diagPreview.suggestedPath}
              </div>

              {props.diagResult ? (
                <div className="flex items-center justify-between gap-2 rounded-lg border border-turq-border bg-turq-soft px-3 py-2 text-xs text-turq-text">
                  <span>
                    Сохранено ({props.diagResult.fileCount} файлов,{' '}
                    {formatBytes(props.diagResult.sizeBytes)})
                  </span>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => props.onRevealDiagnostics(props.diagResult!.path)}
                  >
                    <FolderOpen />
                    Показать в Проводнике
                  </Button>
                </div>
              ) : null}
            </div>
          ) : null}

          {props.diagError ? (
            <div
              role="alert"
              className="rounded-lg border border-[rgba(248,113,113,0.32)] bg-[var(--danger-soft)] p-2.5 text-xs text-destructive"
            >
              {props.diagError}
            </div>
          ) : null}

          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => props.onDiagOpenChange(false)}>
              Закрыть
            </Button>
            <Button
              disabled={props.diagLoading || props.diagExporting || !props.diagPreview}
              onClick={props.onExportDiagnostics}
            >
              <Archive />
              {props.diagExporting ? 'Сохранение…' : 'Сохранить .zip'}
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {/* App Updates Dialog */}
      <Dialog open={props.updateOpen} onOpenChange={props.onUpdateOpenChange}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {props.updateResult?.updateAvailable
                ? `Доступна версия ${formatVer(props.updateResult.latestVersion ?? '')}`
                : 'Проверка обновлений'}
            </DialogTitle>
            <DialogDescription>
              Текущая версия: {formatVer(props.updateResult?.currentVersion ?? appInfo.version)} (
              {appInfo.isPortable ? 'Portable' : 'Installer'}).
            </DialogDescription>
          </DialogHeader>

          {props.updateResult?.updateAvailable ? (
            <div className="flex flex-col gap-3">
              {props.updateResult.releaseNotes ? (
                <div className="max-h-48 overflow-y-auto whitespace-pre-wrap rounded-xl border border-border bg-background p-3 text-xs text-muted-foreground">
                  {props.updateResult.releaseNotes}
                </div>
              ) : null}
              <p className="text-xs text-muted-foreground">
                {props.updateResult.canAutoInstall
                  ? 'Обновление подписано Ed25519. Перед запуском установщика Noctis автоматически отключит туннель и вернёт прокси.'
                  : props.updateResult.isPortable
                    ? 'В Portable-режиме скачайте свежий .zip из GitHub Releases и замените файлы, сохранив папку data\\.'
                    : 'Скачайте свежий установщик со страницы GitHub Releases.'}
              </p>
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">
              {props.updateResult?.message ?? 'Установлена актуальная версия Noctis.'}
            </p>
          )}

          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => props.onUpdateOpenChange(false)}>
              Закрыть
            </Button>
            {props.updateResult ? (
              <Button
                variant={props.updateResult.canAutoInstall ? 'outline' : 'default'}
                onClick={() =>
                  props.onOpenReleasePage(
                    props.updateResult!.downloadUrl ?? props.updateResult!.releaseUrl,
                  )
                }
              >
                <ExternalLink />
                {props.updateResult.downloadUrl && props.updateResult.updateAvailable
                  ? props.updateResult.isPortable
                    ? 'Скачать Portable (.zip)'
                    : 'Скачать с GitHub'
                  : 'Открыть GitHub Releases'}
              </Button>
            ) : null}
            {props.updateResult?.updateAvailable && props.updateResult.canAutoInstall ? (
              <Button disabled={props.installingUpdate} onClick={props.onInstallUpdate}>
                <Download />
                {props.installingUpdate ? 'Установка…' : 'Установить обновление'}
              </Button>
            ) : null}
          </div>
        </DialogContent>
      </Dialog>

      {/* Import Config Dialog */}
      <Dialog open={props.importOpen} onOpenChange={props.onImportOpenChange}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Вставить конфиг или подписку</DialogTitle>
            <DialogDescription>
              Поддерживаются ссылки vless://, vmess://, trojan://, ss://, URL подписок
              (https://...), base64 и сырой Xray JSON — можно по одной ссылке на строку.
              {appInfo.isElevated
                ? ' При запуске от администратора перетаскивание файлов из Проводника блокируется Windows (UIPI) — используйте Ctrl+V.'
                : ''}
            </DialogDescription>
          </DialogHeader>
          <Textarea
            rows={6}
            className="font-mono-num"
            placeholder={
              'vless://uuid@host:443?security=reality&sni=example.com&pbk=...#Server\nhttps://example.com/sub/...'
            }
            value={props.importText}
            onChange={(e) => props.onImportTextChange(e.target.value)}
          />
          {props.importFeedback ? (
            <div
              role="alert"
              className="whitespace-pre-wrap rounded-lg border border-[rgba(248,113,113,0.32)] bg-[var(--danger-soft)] p-2.5 text-xs text-destructive"
            >
              {props.importFeedback}
            </div>
          ) : null}
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => props.onImportOpenChange(false)}>
              Отмена
            </Button>
            <Button
              disabled={props.importing || !props.importText.trim()}
              onClick={props.onImportSubmit}
            >
              {props.importing ? 'Импорт...' : 'Импортировать'}
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {/* Add Subscription Dialog */}
      <Dialog open={props.subOpen} onOpenChange={props.onSubOpenChange}>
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
                value={props.subName}
                onChange={(e) => props.onSubNameChange(e.target.value)}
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
                value={props.subUrl}
                onChange={(e) => props.onSubUrlChange(e.target.value)}
              />
            </div>
            <SettingRow
              title="Обновлять через туннель"
              desc="Использовать активный SOCKS5 прокси Noctis при загрузке"
              checked={props.subViaTunnel}
              onChange={props.onSubViaTunnelChange}
            />
            {props.subFeedback ? (
              <div
                role="alert"
                className="whitespace-pre-wrap rounded-lg border border-[rgba(248,113,113,0.32)] bg-[var(--danger-soft)] p-2.5 text-xs text-destructive"
              >
                {props.subFeedback}
              </div>
            ) : null}
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => props.onSubOpenChange(false)}>
              Отмена
            </Button>
            <Button
              disabled={props.subSubmitting || !props.subUrl.trim()}
              onClick={props.onAddSubscription}
            >
              {props.subSubmitting ? 'Загрузка...' : 'Добавить'}
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {/* Add Routing Rule Dialog */}
      <Dialog open={props.ruleModalOpen} onOpenChange={props.onRuleModalOpenChange}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>Новое правило маршрутизации</DialogTitle>
            <DialogDescription>
              Комбинируйте домены, IP/CIDR и процессы ПК (по имени без .exe или по папке с / на
              конце для автообновляемых приложений).
            </DialogDescription>
          </DialogHeader>

          {proxyMode !== 'tun' ? (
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
                value={props.draftRuleName}
                onChange={(e) => props.onDraftRuleNameChange(e.target.value)}
              />
            </div>
            <div className="col-span-5 flex flex-col gap-1.5">
              <span className="text-xs text-muted-foreground">Действие</span>
              <Select
                value={props.draftRuleAction}
                onValueChange={(v) => props.onDraftRuleActionChange(v as RuleAction)}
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
                value={props.draftDomains}
                onChange={(e) => props.onDraftDomainsChange(e.target.value)}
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
                value={props.draftIps}
                onChange={(e) => props.onDraftIpsChange(e.target.value)}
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
                      onClick={() => props.onProcKindFilterChange(k)}
                      className={cn(
                        'h-6 rounded-md px-2 font-medium cursor-pointer transition-colors',
                        props.procKindFilter === k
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
                  disabled={props.procLoading}
                  aria-label="Обновить список процессов"
                  onClick={props.onRefreshProcessList}
                >
                  <RefreshCw className={cn(props.procLoading && 'animate-spin')} />
                </Button>
              </div>
            </div>

            <div className="grid grid-cols-12 gap-2">
              <div className="col-span-6">
                <Input
                  placeholder="Поиск процесса или службы..."
                  value={props.procSearch}
                  onChange={(e) => props.onProcSearchChange(e.target.value)}
                />
              </div>
              <div className="col-span-6 flex gap-1.5">
                <Input
                  className="font-mono-num"
                  placeholder="Вручную: Discord или C:/.../Discord/"
                  value={props.draftProcInput}
                  onChange={(e) => props.onDraftProcInputChange(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && props.draftProcInput.trim()) {
                      e.preventDefault()
                      props.onAddDraftProcess(props.draftProcInput.trim())
                    }
                  }}
                />
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => {
                    const next = props.draftProcInput.trim()
                    if (next) props.onAddDraftProcess(next)
                  }}
                >
                  <Plus />
                </Button>
              </div>
            </div>

            <ProcessChipList items={props.draftProcesses} onRemove={props.onRemoveDraftProcess} />

            <div className="grid max-h-44 grid-cols-2 gap-1.5 overflow-y-auto pr-1">
              {props.filteredProcCandidates.length === 0 ? (
                <div className="col-span-2 py-4 text-center text-xs text-muted-foreground">
                  {props.procLoading ? 'Сканирование процессов и служб...' : 'Ничего не найдено.'}
                </div>
              ) : (
                props.filteredProcCandidates.map((cand) => {
                  const nameSelected = props.draftProcesses.includes(cand.matchName)
                  const folderSelected = cand.matchFolder
                    ? props.draftProcesses.includes(cand.matchFolder)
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
                        onClick={() => props.onToggleProcessToken(cand.matchName)}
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
                              onClick={() => props.onToggleProcessToken(cand.matchFolder!)}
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
                            onClick={() => props.onToggleProcessToken(cand.matchName)}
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
            <Button variant="outline" onClick={() => props.onRuleModalOpenChange(false)}>
              Отмена
            </Button>
            <Button onClick={props.onSaveDraftRule}>Сохранить правило</Button>
          </div>
        </DialogContent>
      </Dialog>
    </>
  )
}
