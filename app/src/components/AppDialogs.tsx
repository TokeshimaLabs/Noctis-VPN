import { useRef } from 'react'
import {
  AlertTriangle,
  Archive,
  Check,
  Copy,
  Download,
  ExternalLink,
  Folder,
  FolderOpen,
  KeyRound,
  Loader2,
  Plus,
  QrCode,
  RefreshCw,
  Upload,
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
import { useUpdateProgressStore } from '@/lib/liveStore'
import type {
  AppInfo,
  BackupExportResult,
  DiagnosticsExportResult,
  DiagnosticsPreview,
  ProcessCandidate,
  ProxyMode,
  RuleAction,
  UpdateCheckResult,
} from '@/lib/types'
import { cn } from '@/lib/utils'
import { splitUniqueTokens } from '@/lib/validators'

export type ProcKindFilter = 'all' | 'app' | 'service'
export type SubUaPreset = 'default' | 'compat' | 'custom'
export type BackupTab = 'export' | 'import'

export interface ConfirmDialogState {
  title: string
  description: string
  confirmLabel: string
  onConfirm: () => void
}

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

  installAllUsersOpen: boolean
  installingAllUsers: boolean
  onInstallAllUsersOpenChange: (open: boolean) => void
  onConfirmInstallAllUsers: () => void

  importOpen: boolean
  importText: string
  importFeedback: string | null
  importing: boolean
  onImportOpenChange: (open: boolean) => void
  onImportTextChange: (v: string) => void
  onImportQrFile: (blob: Blob) => void
  onImportSubmit: () => void

  qrModalOpen: boolean
  qrServerName: string
  qrUri: string
  qrDataUrl: string | null
  qrWarning: string | null
  qrCopied: boolean
  qrError: string | null
  onQrModalOpenChange: (open: boolean) => void
  onCopyQrUri: () => void

  subOpen: boolean
  subName: string
  subUrl: string
  subViaTunnel: boolean
  subUaPreset: SubUaPreset
  subCustomUa: string
  subSubmitting: boolean
  subFeedback: string | null
  onSubOpenChange: (open: boolean) => void
  onSubNameChange: (v: string) => void
  onSubUrlChange: (v: string) => void
  onSubViaTunnelChange: (v: boolean) => void
  onSubUaPresetChange: (v: SubUaPreset) => void
  onSubCustomUaChange: (v: string) => void
  onAddSubscription: () => void

  backupOpen: boolean
  backupTab: BackupTab
  backupPassword: string
  backupPasswordConfirm: string
  backupImportFileName: string | null
  backupImportRaw: string
  backupBusy: boolean
  backupExportResult: BackupExportResult | null
  backupFeedback: string | null
  onBackupOpenChange: (open: boolean) => void
  onBackupTabChange: (tab: BackupTab) => void
  onBackupPasswordChange: (v: string) => void
  onBackupPasswordConfirmChange: (v: string) => void
  onBackupSelectFile: (name: string, content: string) => void
  onBackupFileError: (msg: string) => void
  onBackupExport: () => void
  onBackupImport: () => void
  onRevealBackup: (path: string) => void

  ruleModalOpen: boolean
  editingRuleId: string | null
  draftRuleName: string
  draftRuleAction: RuleAction
  draftDomains: string
  draftIps: string
  draftProcesses: string[]
  draftProcInput: string
  filteredProcCandidates: ProcessCandidate[]
  procLoading: boolean
  procError: string | null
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

  confirmDialog: ConfirmDialogState | null
  onConfirmDialogClose: () => void
}

function UpdateProgressSection() {
  const updateProgress = useUpdateProgressStore()
  const updatePct =
    updateProgress?.total && updateProgress.total > 0
      ? Math.min(100, Math.round((updateProgress.downloaded / updateProgress.total) * 100))
      : null

  return (
    <div className="flex flex-col gap-1.5 rounded-lg border border-border bg-elevated p-3">
      <div className="flex items-center justify-between font-mono-num text-xs">
        <span className="text-muted-foreground">
          {updateProgress
            ? `Загрузка обновления: ${formatBytes(updateProgress.downloaded)}${
                updateProgress.total ? ` / ${formatBytes(updateProgress.total)}` : ''
              }`
            : 'Подготовка и проверка подписи Ed25519…'}
        </span>
        {updatePct !== null ? <span className="text-turq-text">{updatePct}%</span> : null}
      </div>
      <div
        role="progressbar"
        aria-label="Загрузка обновления"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={updatePct ?? undefined}
        className="h-1.5 w-full overflow-hidden rounded-full bg-background"
      >
        <div
          className="h-full rounded-full bg-primary transition-[width] duration-150"
          style={{ width: `${updatePct ?? 15}%` }}
        />
      </div>
    </div>
  )
}

export function AppDialogs(props: AppDialogsProps) {
  const { appInfo, proxyMode, formatVer } = props
  const qrFileInputRef = useRef<HTMLInputElement | null>(null)
  const backupFileInputRef = useRef<HTMLInputElement | null>(null)

  const backupPasswordChars = [...props.backupPassword].length
  const backupExportHint =
    backupPasswordChars > 0 && backupPasswordChars < 8
      ? 'Пароль должен содержать минимум 8 символов.'
      : props.backupPasswordConfirm.length > 0 &&
          props.backupPassword !== props.backupPasswordConfirm
        ? 'Пароли не совпадают.'
        : null

  const canSaveRule =
    splitUniqueTokens(props.draftDomains).length > 0 ||
    splitUniqueTokens(props.draftIps).length > 0 ||
    props.draftProcesses.length > 0 ||
    props.draftProcInput.trim().length > 0

  const stayInModeLabel =
    proxyMode === 'manual' ? 'Остаться в Manual' : 'Остаться в System Proxy'

  return (
    <>
      {/* UAC Elevation Confirmation Dialog */}
      <Dialog
        open={props.uacOpen}
        onOpenChange={(open) => {
          if (!open && props.uacPending) return
          props.onUacOpenChange(open)
        }}
      >
        <DialogContent disableClose={props.uacPending}>
          <DialogHeader>
            <DialogTitle>Требуются права администратора</DialogTitle>
            <DialogDescription>
              Для создания сетевого адаптера Wintun, системных маршрутов и WFP-фильтров защиты от
              утечек Noctis перезапустится с запросом UAC. Если отменить окно UAC, приложение
              продолжит работу без повышения прав. Если подтвердить UAC учётной записью другого
              администратора, будут использованы его профили %APPDATA% и HKCU — для обычных
              учётных записей рекомендуется Portable-версия.
            </DialogDescription>
          </DialogHeader>
          {appInfo.uacSafetyWarning ? (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-lg border border-[var(--warn-border)] bg-elevated p-2.5 text-xs text-warn"
            >
              <AlertTriangle className="mt-0.5 size-4 shrink-0" />
              <span>{appInfo.uacSafetyWarning}</span>
            </div>
          ) : null}
          <div className="flex justify-end gap-2">
            <Button
              variant="outline"
              disabled={props.uacPending}
              onClick={() => props.onUacOpenChange(false)}
            >
              {stayInModeLabel}
            </Button>
            <Button disabled={props.uacPending} onClick={props.onConfirmUac}>
              {props.uacPending ? 'Ожидание UAC…' : 'Перезапустить от администратора'}
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {/* Elevated Scheduled Task Removal Confirmation Dialog */}
      <Dialog
        open={props.taskDeleteOpen}
        onOpenChange={(open) => {
          if (!open && props.taskDeletePending) return
          props.onTaskDeleteOpenChange(open)
        }}
      >
        <DialogContent disableClose={props.taskDeletePending}>
          <DialogHeader>
            <DialogTitle>Нужно удалить задачу автозапуска администратора</DialogTitle>
            <DialogDescription>
              В Планировщике Windows осталась задача «NoctisVPN» с повышенными правами. Чтобы
              удалить её из обычной сессии, Windows запросит подтверждение UAC.
            </DialogDescription>
          </DialogHeader>
          <div className="flex justify-end gap-2">
            <Button
              variant="outline"
              disabled={props.taskDeletePending}
              onClick={() => props.onTaskDeleteOpenChange(false)}
            >
              Оставить
            </Button>
            <Button disabled={props.taskDeletePending} onClick={props.onConfirmRemoveTask}>
              {props.taskDeletePending ? 'Ожидание UAC…' : 'Удалить задачу (UAC)'}
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {/* Diagnostics Archive Preview & Export Dialog */}
      <Dialog
        open={props.diagOpen}
        onOpenChange={(open) => {
          if (!open && props.diagExporting) return
          props.onDiagOpenChange(open)
        }}
      >
        <DialogContent className="max-w-xl" disableClose={props.diagExporting}>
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

              <div className="flex items-start gap-2 rounded-lg border border-[var(--warn-border)] bg-elevated p-2.5 text-xs text-muted-foreground">
                <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn" />
                <span>{props.diagPreview.warning}</span>
              </div>

              <div className="select-text truncate font-mono-num text-xs text-muted-foreground">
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
              className="rounded-lg border border-[var(--danger-border)] bg-[var(--danger-soft)] p-2.5 text-xs text-destructive"
            >
              {props.diagError}
            </div>
          ) : null}

          <div className="flex justify-end gap-2">
            <Button
              variant="outline"
              disabled={props.diagExporting}
              onClick={() => props.onDiagOpenChange(false)}
            >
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
      <Dialog
        open={props.updateOpen}
        onOpenChange={(open) => {
          if (!open && props.installingUpdate) return
          props.onUpdateOpenChange(open)
        }}
      >
        <DialogContent disableClose={props.installingUpdate}>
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

          {props.installingUpdate ? <UpdateProgressSection /> : null}

          <div className="flex justify-end gap-2">
            <Button
              variant="outline"
              disabled={props.installingUpdate}
              onClick={() => props.onUpdateOpenChange(false)}
            >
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

      {/* Install All Users (Program Files) Dialog */}
      <Dialog
        open={props.installAllUsersOpen}
        onOpenChange={(open) => {
          if (!open && props.installingAllUsers) return
          props.onInstallAllUsersOpenChange(open)
        }}
      >
        <DialogContent disableClose={props.installingAllUsers}>
          <DialogHeader>
            <DialogTitle>
              {appInfo.isPortable
                ? 'Установить Noctis для всех пользователей?'
                : 'Перенести Noctis в Program Files?'}
            </DialogTitle>
            <DialogDescription>
              {appInfo.isPortable
                ? 'Noctis загрузит официальный установщик с проверкой подписи Ed25519, перенесёт ваши серверы, подписки и настройки в %APPDATA%\\Noctis с шифрованием Windows DPAPI и установится в Program Files.'
                : 'Noctis загрузит официальный установщик с проверкой подписи Ed25519 и установится в Program Files для всех пользователей. Все ваши серверы, подписки и настройки в %APPDATA%\\Noctis сохранятся.'}
            </DialogDescription>
          </DialogHeader>

          {appInfo.isPortable && appInfo.roamingConfigExists ? (
            <div className="flex items-start gap-2 rounded-lg border border-[var(--warn-border)] bg-elevated p-2.5 text-xs text-muted-foreground">
              <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn" />
              <span>
                В %APPDATA%\Noctis уже найден settings.json — перед переносом будет создана его
                резервная копия (settings.json.pre-migrate-*.bak). При отмене UAC исходный файл
                вернётся обратно.
              </span>
            </div>
          ) : null}

          <p className="text-xs text-muted-foreground">
            {appInfo.isPortable
              ? 'Потребуется подтвердить запрос UAC. После установки откроется новая версия из Program Files, а исходную папку Portable можно будет удалить вручную.'
              : 'Потребуется подтвердить запрос UAC. После установки приложение автоматически запустится из Program Files.'}
          </p>

          {props.installingAllUsers ? <UpdateProgressSection /> : null}

          <div className="flex justify-end gap-2">
            <Button
              variant="outline"
              disabled={props.installingAllUsers}
              onClick={() => props.onInstallAllUsersOpenChange(false)}
            >
              Отмена
            </Button>
            <Button disabled={props.installingAllUsers} onClick={props.onConfirmInstallAllUsers}>
              <Download />
              {props.installingAllUsers ? 'Установка…' : 'Установить'}
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {/* Import Config Dialog */}
      <Dialog
        open={props.importOpen}
        onOpenChange={(open) => {
          if (!open && props.importing) return
          props.onImportOpenChange(open)
        }}
      >
        <DialogContent disableClose={props.importing}>
          <DialogHeader>
            <DialogTitle>Вставить конфиг или подписку</DialogTitle>
            <DialogDescription>
              Поддерживаются ссылки vless://, vmess://, trojan://, ss://, URL подписок
              (https://...), base64, сырой Xray JSON и QR-коды (файл или скриншот через Ctrl+V).
              {appInfo.isElevated
                ? ' При запуске от администратора перетаскивание файлов из Проводника блокируется Windows (UIPI) — используйте Ctrl+V или кнопку QR.'
                : ''}
            </DialogDescription>
          </DialogHeader>
          <Textarea
            rows={6}
            aria-label="Ссылки профилей, URL подписок или Xray JSON"
            className="font-mono-num"
            placeholder={
              'vless://uuid@host:443?security=reality&sni=example.com&pbk=...#Server\nhttps://example.com/sub/...'
            }
            value={props.importText}
            onChange={(e) => props.onImportTextChange(e.target.value)}
            onPaste={(e) => {
              const items = e.clipboardData?.items
              if (!items) return
              for (const item of items) {
                if (item.type.startsWith('image/')) {
                  const file = item.getAsFile()
                  if (file) {
                    e.preventDefault()
                    props.onImportQrFile(file)
                    return
                  }
                }
              }
            }}
          />
          <input
            ref={qrFileInputRef}
            type="file"
            accept="image/*"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0]
              if (file) props.onImportQrFile(file)
              e.target.value = ''
            }}
          />
          {props.importFeedback ? (
            <div
              role="alert"
              className="whitespace-pre-wrap rounded-lg border border-[var(--danger-border)] bg-[var(--danger-soft)] p-2.5 text-xs text-destructive"
            >
              {props.importFeedback}
            </div>
          ) : null}
          <div className="flex items-center justify-between gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={props.importing}
              onClick={() => qrFileInputRef.current?.click()}
            >
              <QrCode />
              Из QR-картинки
            </Button>
            <div className="flex items-center gap-2">
              <Button
                variant="outline"
                disabled={props.importing}
                onClick={() => props.onImportOpenChange(false)}
              >
                Отмена
              </Button>
              <Button
                disabled={props.importing || !props.importText.trim()}
                onClick={props.onImportSubmit}
              >
                {props.importing ? 'Импорт…' : 'Импортировать'}
              </Button>
            </div>
          </div>
        </DialogContent>
      </Dialog>

      {/* Server Share / QR Code Dialog */}
      <Dialog open={props.qrModalOpen} onOpenChange={props.onQrModalOpenChange}>
        <DialogContent className="max-w-sm">
          <DialogHeader>
            <DialogTitle className="truncate">{props.qrServerName || 'QR-код профиля'}</DialogTitle>
            <DialogDescription>
              Отсканируйте QR-код на телефоне или скопируйте ссылку профиля.
            </DialogDescription>
          </DialogHeader>
          <div className="flex flex-col items-center gap-3">
            {props.qrDataUrl ? (
              <div className="rounded-xl border border-border bg-white p-3">
                <img
                  src={props.qrDataUrl}
                  alt={`QR-код ${props.qrServerName}`}
                  className="size-56"
                />
              </div>
            ) : !props.qrError ? (
              <div className="flex size-56 items-center justify-center rounded-xl border border-border bg-elevated text-xs text-muted-foreground">
                Генерация QR…
              </div>
            ) : null}
            {props.qrUri ? (
              <div className="w-full select-text truncate rounded-lg border border-border bg-elevated px-2.5 py-2 font-mono-num text-[11px] text-muted-foreground">
                {props.qrUri}
              </div>
            ) : null}
            {props.qrError ? (
              <div
                role="alert"
                className="w-full rounded-lg border border-[var(--danger-border)] bg-[var(--danger-soft)] p-2.5 text-xs text-destructive"
              >
                {props.qrError}
              </div>
            ) : null}
            {props.qrWarning ? (
              <div
                role="alert"
                className="flex w-full items-start gap-2 rounded-lg border border-[var(--warn-border)] bg-elevated p-2.5 text-xs text-warn"
              >
                <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                <span>{props.qrWarning}</span>
              </div>
            ) : null}
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => props.onQrModalOpenChange(false)}>
              Закрыть
            </Button>
            <Button disabled={!props.qrUri} onClick={props.onCopyQrUri}>
              {props.qrCopied ? <Check /> : <Copy />}
              {props.qrCopied ? 'Скопировано' : 'Скопировать ссылку'}
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {/* Add Subscription Dialog */}
      <Dialog
        open={props.subOpen}
        onOpenChange={(open) => {
          if (!open && props.subSubmitting) return
          props.onSubOpenChange(open)
        }}
      >
        <DialogContent disableClose={props.subSubmitting}>
          <DialogHeader>
            <DialogTitle>Добавить подписку</DialogTitle>
            <DialogDescription>
              Загружает список серверов по HTTPS/HTTP и читает заголовки трафика и срока действия.
            </DialogDescription>
          </DialogHeader>
          <form
            className="flex flex-col gap-4"
            onSubmit={(e) => {
              e.preventDefault()
              if (!props.subSubmitting && props.subUrl.trim()) {
                props.onAddSubscription()
              }
            }}
          >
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
                  type="url"
                  spellCheck={false}
                  className="font-mono-num"
                  placeholder="https://example.com/sub/…"
                  value={props.subUrl}
                  onChange={(e) => props.onSubUrlChange(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <span className="text-xs text-muted-foreground">User-Agent запроса</span>
                <Select
                  value={props.subUaPreset}
                  onValueChange={(v) => props.onSubUaPresetChange(v as SubUaPreset)}
                >
                  <SelectTrigger aria-label="User-Agent запроса">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      <SelectItem value="default">Noctis (по умолчанию)</SelectItem>
                      <SelectItem value="compat">Совместимый (URI / base64)</SelectItem>
                      <SelectItem value="custom">Свой…</SelectItem>
                    </SelectGroup>
                  </SelectContent>
                </Select>
                {props.subUaPreset === 'custom' ? (
                  <Input
                    aria-label="Пользовательский User-Agent"
                    spellCheck={false}
                    className="font-mono-num"
                    placeholder="Например: MyClient/1.0"
                    value={props.subCustomUa}
                    onChange={(e) => props.onSubCustomUaChange(e.target.value)}
                  />
                ) : null}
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
                  className="whitespace-pre-wrap rounded-lg border border-[var(--danger-border)] bg-[var(--danger-soft)] p-2.5 text-xs text-destructive"
                >
                  {props.subFeedback}
                </div>
              ) : null}
            </div>
            <div className="flex justify-end gap-2">
              <Button
                type="button"
                variant="outline"
                disabled={props.subSubmitting}
                onClick={() => props.onSubOpenChange(false)}
              >
                Отмена
              </Button>
              <Button type="submit" disabled={props.subSubmitting || !props.subUrl.trim()}>
                {props.subSubmitting ? 'Загрузка…' : 'Добавить'}
              </Button>
            </div>
          </form>
        </DialogContent>
      </Dialog>

      {/* Add Routing Rule Dialog */}
      <Dialog open={props.ruleModalOpen} onOpenChange={props.onRuleModalOpenChange}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>
              {props.editingRuleId
                ? 'Редактировать правило маршрутизации'
                : 'Новое правило маршрутизации'}
            </DialogTitle>
            <DialogDescription>
              Укажите домены, IP/CIDR или процессы ПК — условия внутри одного правила работают
              через ИЛИ (имя без .exe или папка с / на конце для автообновляемых приложений).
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
                <SelectTrigger aria-label="Действие правила">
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
                      aria-pressed={props.procKindFilter === k}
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
                  aria-label="Поиск процесса или службы"
                  placeholder="Поиск процесса или службы…"
                  value={props.procSearch}
                  onChange={(e) => props.onProcSearchChange(e.target.value)}
                />
              </div>
              <div className="col-span-6 flex gap-1.5">
                <Input
                  aria-label="Добавить процесс вручную"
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
                  aria-label="Добавить процесс в правило"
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

            {props.procError ? (
              <div
                role="alert"
                className="rounded-lg border border-[var(--danger-border)] bg-[var(--danger-soft)] p-2.5 text-xs text-destructive"
              >
                {props.procError}
              </div>
            ) : null}

            <div className="grid max-h-44 grid-cols-1 gap-1.5 overflow-y-auto pr-1 sm:grid-cols-2">
              {props.filteredProcCandidates.length === 0 ? (
                <div className="col-span-2 py-4 text-center text-xs text-muted-foreground">
                  {props.procLoading ? 'Сканирование процессов и служб…' : 'Ничего не найдено.'}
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
                        aria-pressed={nameSelected}
                        onClick={() => props.onToggleProcessToken(cand.matchName)}
                        className="flex min-w-0 flex-1 items-center justify-between gap-2 text-left cursor-pointer disabled:cursor-not-allowed"
                      >
                        <span className="flex min-w-0 flex-1 flex-col">
                          <span className="truncate font-medium">{cand.displayName}</span>
                          <span className="truncate font-mono-num text-[11px] text-muted-foreground">
                            {cand.unsupportedSvchost
                              ? 'svchost.exe · общая служба (не поддерживается)'
                              : cand.fullPath || cand.exeName}
                          </span>
                        </span>
                        {!cand.unsupportedSvchost ? (
                          <span
                            aria-hidden="true"
                            className={cn(
                              'flex size-6 shrink-0 items-center justify-center rounded-md border',
                              nameSelected
                                ? 'border-turq-border bg-primary text-primary-foreground'
                                : 'border-border bg-elevated text-muted-foreground',
                            )}
                          >
                            {nameSelected ? <Check className="size-3.5" /> : null}
                          </span>
                        ) : null}
                      </button>
                      {!cand.unsupportedSvchost && cand.matchFolder ? (
                        <button
                          type="button"
                          aria-pressed={folderSelected}
                          aria-label={`Выбрать папку для ${cand.displayName}`}
                          title={`Сопоставлять всю папку: ${cand.matchFolder}`}
                          onClick={() => props.onToggleProcessToken(cand.matchFolder!)}
                          className={cn(
                            'flex h-6 shrink-0 items-center gap-1 rounded-md border px-1.5 font-mono-num text-[11px] cursor-pointer',
                            folderSelected
                              ? 'border-turq-border bg-primary text-primary-foreground'
                              : 'border-border bg-elevated text-muted-foreground hover:text-foreground',
                          )}
                        >
                          <Folder className="size-3" />
                          Папка
                        </button>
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
            <Button disabled={!canSaveRule} onClick={props.onSaveDraftRule}>
              Сохранить правило
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {/* Encrypted Backup Export / Import Dialog */}
      <Dialog
        open={props.backupOpen}
        onOpenChange={(open) => {
          if (!open && props.backupBusy) return
          props.onBackupOpenChange(open)
        }}
      >
        <DialogContent className="max-w-md" disableClose={props.backupBusy}>
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <KeyRound className="size-4 text-turq-text" />
              Зашифрованная резервная копия
            </DialogTitle>
            <DialogDescription>
              Сохраняет серверы, подписки, DNS и маршруты в файл .noctis с шифрованием Argon2id +
              ChaCha20-Poly1305.
            </DialogDescription>
          </DialogHeader>

          <div
            className="grid grid-cols-2 rounded-lg border border-border bg-elevated p-0.5 text-xs"
            role="tablist"
            aria-label="Режим резервной копии"
          >
            {(
              [
                ['export', 'Экспорт'],
                ['import', 'Импорт'],
              ] as const
            ).map(([t, label]) => (
              <button
                key={t}
                type="button"
                id={`backup-tab-${t}`}
                role="tab"
                disabled={props.backupBusy}
                aria-selected={props.backupTab === t}
                aria-controls={`backup-panel-${t}`}
                tabIndex={props.backupTab === t ? 0 : -1}
                onClick={() => {
                  if (!props.backupBusy) props.onBackupTabChange(t)
                }}
                onKeyDown={(e) => {
                  if (props.backupBusy) return
                  if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
                    e.preventDefault()
                    const next: BackupTab = props.backupTab === 'export' ? 'import' : 'export'
                    props.onBackupTabChange(next)
                    document.getElementById(`backup-tab-${next}`)?.focus()
                  }
                }}
                className={cn(
                  'h-7 rounded-md font-medium transition-colors cursor-pointer',
                  props.backupTab === t
                    ? 'bg-primary text-primary-foreground'
                    : 'text-muted-foreground hover:text-foreground',
                )}
              >
                {label}
              </button>
            ))}
          </div>

          <form
            className="flex flex-col gap-4"
            onSubmit={(e) => {
              e.preventDefault()
              if (props.backupTab === 'export') {
                if (
                  !props.backupBusy &&
                  backupPasswordChars >= 8 &&
                  props.backupPassword === props.backupPasswordConfirm
                ) {
                  props.onBackupExport()
                }
              } else if (!props.backupBusy && props.backupImportRaw && props.backupPassword) {
                props.onBackupImport()
              }
            }}
          >
            {props.backupTab === 'export' ? (
              <div
                id="backup-panel-export"
                role="tabpanel"
                aria-labelledby="backup-tab-export"
                className="flex flex-col gap-3"
              >
                <div className="flex flex-col gap-1.5">
                  <label htmlFor="backup-pass-exp" className="text-xs text-muted-foreground">
                    Пароль шифрования (минимум 8 символов)
                  </label>
                  <Input
                    id="backup-pass-exp"
                    type="password"
                    autoComplete="new-password"
                    disabled={props.backupBusy}
                    value={props.backupPassword}
                    onChange={(e) => props.onBackupPasswordChange(e.target.value)}
                  />
                </div>
                <div className="flex flex-col gap-1.5">
                  <label htmlFor="backup-pass-confirm" className="text-xs text-muted-foreground">
                    Повторите пароль
                  </label>
                  <Input
                    id="backup-pass-confirm"
                    type="password"
                    autoComplete="new-password"
                    disabled={props.backupBusy}
                    value={props.backupPasswordConfirm}
                    onChange={(e) => props.onBackupPasswordConfirmChange(e.target.value)}
                  />
                </div>
                {backupExportHint ? (
                  <span role="alert" className="text-xs text-destructive">
                    {backupExportHint}
                  </span>
                ) : null}
                <p className="text-xs text-muted-foreground">
                  Файл сохраняется на Рабочий стол (или в папку данных Noctis). Пароль нигде не
                  сохраняется — без него копию невозможно расшифровать.
                </p>
                {props.backupExportResult ? (
                  <div className="flex flex-col gap-2 rounded-lg border border-turq-border bg-turq-soft px-3 py-2 text-xs text-turq-text">
                    <div className="flex items-center justify-between gap-2">
                      <span>Сохранено ({formatBytes(props.backupExportResult.sizeBytes)})</span>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => props.onRevealBackup(props.backupExportResult!.path)}
                      >
                        <FolderOpen />
                        Показать в Проводнике
                      </Button>
                    </div>
                    <span className="select-text truncate font-mono-num text-[11px]">
                      {props.backupExportResult.path}
                    </span>
                  </div>
                ) : null}
              </div>
            ) : (
              <div
                id="backup-panel-import"
                role="tabpanel"
                aria-labelledby="backup-tab-import"
                className="flex flex-col gap-3"
              >
                <input
                  ref={backupFileInputRef}
                  type="file"
                  accept=".noctis,.json"
                  className="hidden"
                  onChange={(e) => {
                    const file = e.target.files?.[0]
                    if (file) {
                      if (file.size > 10 * 1024 * 1024) {
                        props.onBackupFileError(
                          'Размер файла резервной копии превышает лимит 10 МБ.',
                        )
                      } else {
                        void file
                          .text()
                          .then((txt) => props.onBackupSelectFile(file.name, txt))
                          .catch(() =>
                            props.onBackupFileError('Не удалось прочитать выбранный файл .noctis.'),
                          )
                      }
                    }
                    e.target.value = ''
                  }}
                />
                <div className="flex items-center justify-between gap-2 rounded-lg border border-border bg-elevated px-3 py-2 text-xs">
                  <span className="truncate font-mono-num text-muted-foreground">
                    {props.backupImportFileName ?? 'Файл .noctis не выбран'}
                  </span>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={props.backupBusy}
                    onClick={() => backupFileInputRef.current?.click()}
                  >
                    <Upload />
                    Выбрать файл
                  </Button>
                </div>
                <div className="flex flex-col gap-1.5">
                  <label htmlFor="backup-pass-imp" className="text-xs text-muted-foreground">
                    Пароль от резервной копии
                  </label>
                  <Input
                    id="backup-pass-imp"
                    type="password"
                    autoComplete="current-password"
                    disabled={props.backupBusy}
                    value={props.backupPassword}
                    onChange={(e) => props.onBackupPasswordChange(e.target.value)}
                  />
                </div>
                <div className="flex items-start gap-2 rounded-lg border border-[var(--warn-border)] bg-elevated p-2.5 text-xs text-muted-foreground">
                  <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn" />
                  <span>
                    Импорт остановит активное подключение и заменит серверы, подписки, DNS и
                    маршруты. Настройки конкретного ПК (автозапуск, автоповышение TUN и доступ из
                    LAN) останутся текущими.
                  </span>
                </div>
              </div>
            )}

            {props.backupFeedback ? (
              <div
                role="alert"
                className="rounded-lg border border-[var(--danger-border)] bg-[var(--danger-soft)] p-2.5 text-xs text-destructive"
              >
                {props.backupFeedback}
              </div>
            ) : null}

            <div className="flex justify-end gap-2">
              <Button
                type="button"
                variant="outline"
                disabled={props.backupBusy}
                onClick={() => props.onBackupOpenChange(false)}
              >
                Закрыть
              </Button>
              {props.backupTab === 'export' ? (
                <Button
                  type="submit"
                  disabled={
                    props.backupBusy ||
                    backupPasswordChars < 8 ||
                    props.backupPassword !== props.backupPasswordConfirm
                  }
                >
                  <Download />
                  {props.backupBusy ? 'Шифрование…' : 'Сохранить .noctis'}
                </Button>
              ) : (
                <Button
                  type="submit"
                  disabled={props.backupBusy || !props.backupImportRaw || !props.backupPassword}
                >
                  <Upload />
                  {props.backupBusy ? 'Расшифровка…' : 'Восстановить'}
                </Button>
              )}
            </div>
          </form>
        </DialogContent>
      </Dialog>

      {/* Destructive Action Confirmation Dialog */}
      <Dialog
        open={props.confirmDialog !== null}
        onOpenChange={(open) => {
          if (!open) props.onConfirmDialogClose()
        }}
      >
        <DialogContent className="max-w-sm">
          <DialogHeader>
            <DialogTitle>{props.confirmDialog?.title ?? ''}</DialogTitle>
            <DialogDescription>{props.confirmDialog?.description ?? ''}</DialogDescription>
          </DialogHeader>
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={props.onConfirmDialogClose}>
              Отмена
            </Button>
            <Button
              variant="destructive"
              onClick={() => {
                const action = props.confirmDialog?.onConfirm
                props.onConfirmDialogClose()
                action?.()
              }}
            >
              {props.confirmDialog?.confirmLabel ?? 'Удалить'}
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </>
  )
}
