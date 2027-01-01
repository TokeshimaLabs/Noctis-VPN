import { Download, KeyRound, RefreshCw, RotateCcw, Search, ShieldCheck } from 'lucide-react'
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
import type { AppInfo, GeoSource, Preferences, UpdateCheckResult } from '@/lib/types'
import { cn } from '@/lib/utils'

interface SettingsViewProps {
  appInfo: AppInfo
  prefs: Preferences
  displayVersion: string
  formatVer: (v: string) => string
  socksDraft: string
  httpDraft: string
  mtuDraft: string
  tunNameDraft: string
  lanUserDraft: string
  lanPassDraft: string
  fieldErrors: Record<string, string>
  updatingGeo: boolean
  xrayOp: 'check' | 'update' | 'reset' | null
  coreBusy: boolean
  xrayUpdateNotice: string | null
  xrayUpdateAvailable: boolean
  xrayLatestVersion: string | null
  xrayCanInstall: boolean
  xrayNeedsElevation: boolean
  checkingUpdate: boolean
  installingUpdate: boolean
  installingAllUsers: boolean
  resettingNetwork: boolean
  updateResult: UpdateCheckResult | null
  onUpdatePrefs: (updater: (prev: Preferences) => Preferences) => void
  onUpdateGeo: () => void
  onCheckXrayCore: () => void
  onUpdateXrayCore: () => void
  onResetXrayCore: () => void
  onResetNetwork: () => void
  onSocksDraftChange: (v: string) => void
  onHttpDraftChange: (v: string) => void
  onCommitPort: (field: 'socksPort' | 'httpPort', raw: string) => void
  onRevertPort: (field: 'socksPort' | 'httpPort') => void
  onLanUserDraftChange: (v: string) => void
  onLanPassDraftChange: (v: string) => void
  onCommitLanAuth: (user: string, pass: string) => void
  onRevertLanAuth: () => void
  onTunNameDraftChange: (v: string) => void
  onCommitTunName: (raw: string) => void
  onRevertTunName: () => void
  onMtuDraftChange: (v: string) => void
  onCommitMtu: (raw: string) => void
  onRevertMtu: () => void
  onRequestAdmin: () => void
  onCheckUpdates: () => void
  onOpenInstallAllUsers: () => void
  onOpenBackup: () => void
}

export function SettingsView({
  appInfo,
  prefs,
  displayVersion,
  formatVer,
  socksDraft,
  httpDraft,
  mtuDraft,
  tunNameDraft,
  lanUserDraft,
  lanPassDraft,
  fieldErrors,
  updatingGeo,
  xrayOp,
  coreBusy,
  xrayUpdateNotice,
  xrayUpdateAvailable,
  xrayLatestVersion,
  xrayCanInstall,
  xrayNeedsElevation,
  checkingUpdate,
  installingUpdate,
  installingAllUsers,
  resettingNetwork,
  updateResult,
  onUpdatePrefs,
  onUpdateGeo,
  onCheckXrayCore,
  onUpdateXrayCore,
  onResetXrayCore,
  onResetNetwork,
  onSocksDraftChange,
  onHttpDraftChange,
  onCommitPort,
  onRevertPort,
  onLanUserDraftChange,
  onLanPassDraftChange,
  onCommitLanAuth,
  onRevertLanAuth,
  onTunNameDraftChange,
  onCommitTunName,
  onRevertTunName,
  onMtuDraftChange,
  onCommitMtu,
  onRevertMtu,
  onRequestAdmin,
  onCheckUpdates,
  onOpenInstallAllUsers,
  onOpenBackup,
}: SettingsViewProps) {
  return (
    <section className="flex flex-1 flex-col gap-5 overflow-y-auto p-6">
      <div className="flex flex-col gap-0.5">
        <h2 className="text-base font-semibold">Настройки ядра, системы и обновлений</h2>
        <p className="text-xs text-muted-foreground">
          Хранилище: <span className="select-text font-mono-num">{appInfo.dataDir}</span>
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="flex min-w-0 flex-col gap-4 rounded-xl border border-border bg-card p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="min-w-0 truncate text-sm font-medium">Ядро и локальные порты</span>
            <Badge variant="default">Xray-core {appInfo.xrayVersion}</Badge>
          </div>

          <div className="flex flex-col gap-2.5 rounded-lg border border-border bg-elevated p-3">
            <div className="flex flex-col gap-2.5">
              <div className="flex min-w-0 flex-col">
                <span className="text-xs font-medium text-foreground">
                  {appInfo.xrayIsCustom
                    ? `Обновлённое ядро (встроенное: ${appInfo.xrayPinnedVersion})`
                    : 'Обновление ядра Xray-core'}
                </span>
                <span className="text-[11px] text-muted-foreground">
                  SHA-256 + тест совместимости перед заменой
                </span>
              </div>
              <div
                className={cn(
                  'grid gap-1.5',
                  appInfo.xrayIsCustom ? 'grid-cols-3' : 'grid-cols-2',
                )}
              >
                {appInfo.xrayIsCustom ? (
                  <span
                    className="block min-w-0"
                    title={
                      xrayNeedsElevation
                        ? 'Для сброса ядра в защищённой папке установки сначала нажмите «Запустить от админа»'
                        : `Вернуть встроенное ядро ${appInfo.xrayPinnedVersion}`
                    }
                  >
                    <Button
                      variant="outline"
                      size="sm"
                      className="w-full min-w-0 gap-1 px-1.5 [&_svg]:size-3.5"
                      disabled={
                        coreBusy || xrayOp !== null || appInfo.readOnly || xrayNeedsElevation
                      }
                      onClick={onResetXrayCore}
                    >
                      <RotateCcw className={cn(xrayOp === 'reset' && 'animate-spin')} />
                      <span className="truncate">{xrayOp === 'reset' ? 'Сброс…' : 'Сбросить'}</span>
                    </Button>
                  </span>
                ) : null}
                <span
                  className="block min-w-0"
                  title={
                    xrayNeedsElevation
                      ? 'Для установки обновления в защищённой папке установки сначала нажмите «Запустить от админа»'
                      : xrayLatestVersion
                        ? `Скачать и установить Xray-core ${xrayLatestVersion}`
                        : 'Скачать и установить последнюю версию Xray-core'
                  }
                >
                  <Button
                    variant={xrayUpdateAvailable && xrayCanInstall ? 'default' : 'outline'}
                    size="sm"
                    className="w-full min-w-0 gap-1 px-1.5 [&_svg]:size-3.5"
                    disabled={
                      coreBusy || xrayOp !== null || appInfo.readOnly || xrayNeedsElevation
                    }
                    onClick={onUpdateXrayCore}
                  >
                    <RefreshCw className={cn(xrayOp === 'update' && 'animate-spin')} />
                    <span className="truncate">
                      {xrayOp === 'update' ? 'Обновл…' : 'Обновить'}
                    </span>
                  </Button>
                </span>
                <Button
                  variant="outline"
                  size="sm"
                  className="w-full min-w-0 gap-1 px-1.5 [&_svg]:size-3.5"
                  disabled={coreBusy || xrayOp !== null}
                  title="Проверить наличие новой версии Xray-core на GitHub"
                  onClick={onCheckXrayCore}
                >
                  <Search className={cn(xrayOp === 'check' && 'animate-pulse')} />
                  <span className="truncate">
                    {xrayOp === 'check' ? 'Провер…' : 'Проверить'}
                  </span>
                </Button>
              </div>
            </div>
            {xrayUpdateNotice ? (
              <span role="status" aria-live="polite" className="text-xs text-turq-text">
                {xrayUpdateNotice}
              </span>
            ) : null}
            {xrayNeedsElevation && !xrayUpdateAvailable ? (
              <span className="text-[11px] text-muted-foreground">
                Для изменения ядра в защищённой папке установки сначала нажмите «Запустить от админа».
              </span>
            ) : null}
          </div>

          <div className="flex flex-col gap-1.5">
            <span className="text-xs text-muted-foreground">Источник geo-баз</span>
            <div className="flex min-w-0 items-center gap-2">
              <Select
                value={prefs.geoSource}
                onValueChange={(v) =>
                  onUpdatePrefs((prev) => ({ ...prev, geoSource: v as GeoSource }))
                }
              >
                <SelectTrigger aria-label="Источник geo-баз" className="min-w-0 flex-1">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    <SelectItem value="v2fly">v2fly / Loyalsoldier (стандартная)</SelectItem>
                    <SelectItem value="ru-blocked">Расширенная (geosite:ru-blocked)</SelectItem>
                  </SelectGroup>
                </SelectContent>
              </Select>
              <Button
                variant="outline"
                size="sm"
                className="shrink-0 whitespace-nowrap"
                disabled={updatingGeo || appInfo.readOnly}
                onClick={onUpdateGeo}
              >
                <RefreshCw className={cn(updatingGeo && 'animate-spin')} />
                {updatingGeo ? 'Загрузка…' : 'Обновить'}
              </Button>
            </div>
          </div>

          <SettingRow
            title="Автообновление geo-баз раз в неделю"
            desc="Фоново проверяет и обновляет geoip.dat / geosite.dat с проверкой SHA-256"
            checked={prefs.autoUpdateGeo}
            onChange={(v) => onUpdatePrefs((prev) => ({ ...prev, autoUpdateGeo: v }))}
          />

          <div className="grid grid-cols-2 gap-3">
            <div className="flex flex-col gap-1.5">
              <label htmlFor="socks-port" className="text-xs text-muted-foreground">
                SOCKS5 порт
              </label>
              <Input
                id="socks-port"
                inputMode="numeric"
                aria-invalid={Boolean(fieldErrors.socksPort)}
                aria-describedby={fieldErrors.socksPort ? 'socks-port-error' : undefined}
                className="font-mono-num"
                value={socksDraft}
                onChange={(e) => onSocksDraftChange(e.target.value)}
                onBlur={() => onCommitPort('socksPort', socksDraft)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') onCommitPort('socksPort', socksDraft)
                  if (e.key === 'Escape') onRevertPort('socksPort')
                }}
              />
              {fieldErrors.socksPort ? (
                <span id="socks-port-error" role="alert" className="text-xs text-destructive">
                  {fieldErrors.socksPort}
                </span>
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
                aria-describedby={fieldErrors.httpPort ? 'http-port-error' : undefined}
                className="font-mono-num"
                value={httpDraft}
                onChange={(e) => onHttpDraftChange(e.target.value)}
                onBlur={() => onCommitPort('httpPort', httpDraft)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') onCommitPort('httpPort', httpDraft)
                  if (e.key === 'Escape') onRevertPort('httpPort')
                }}
              />
              {fieldErrors.httpPort ? (
                <span id="http-port-error" role="alert" className="text-xs text-destructive">
                  {fieldErrors.httpPort}
                </span>
              ) : null}
            </div>
          </div>

          <SettingRow
            title="Разрешить подключения из LAN"
            desc="Открывает прокси в локальной сети (учтите Брандмауэр Windows)"
            checked={prefs.allowLan}
            onChange={(v) => onUpdatePrefs((prev) => ({ ...prev, allowLan: v }))}
          />
          {prefs.allowLan ? (
            <div className="flex flex-col gap-2 rounded-lg border border-border bg-elevated p-3">
              <div className="grid grid-cols-2 gap-2.5">
                <div className="flex flex-col gap-1">
                  <label htmlFor="lan-user" className="text-xs text-muted-foreground">
                    Логин LAN (опционально)
                  </label>
                  <Input
                    id="lan-user"
                    autoComplete="off"
                    spellCheck={false}
                    aria-invalid={Boolean(fieldErrors.lanAuth)}
                    aria-describedby={fieldErrors.lanAuth ? 'lan-auth-error' : undefined}
                    value={lanUserDraft}
                    onChange={(e) => onLanUserDraftChange(e.target.value)}
                    onBlur={(e) => {
                      if (e.relatedTarget instanceof HTMLElement && e.relatedTarget.id === 'lan-pass') {
                        return
                      }
                      onCommitLanAuth(lanUserDraft, lanPassDraft)
                    }}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') onCommitLanAuth(lanUserDraft, lanPassDraft)
                      if (e.key === 'Escape') onRevertLanAuth()
                    }}
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <label htmlFor="lan-pass" className="text-xs text-muted-foreground">
                    Пароль LAN (опционально)
                  </label>
                  <Input
                    id="lan-pass"
                    type="password"
                    autoComplete="new-password"
                    placeholder={
                      appInfo?.lanPassConfigured && prefs.lanUser
                        ? '•••••••• (сохранён)'
                        : undefined
                    }
                    aria-invalid={Boolean(fieldErrors.lanAuth)}
                    aria-describedby={fieldErrors.lanAuth ? 'lan-auth-error' : undefined}
                    value={lanPassDraft}
                    onChange={(e) => onLanPassDraftChange(e.target.value)}
                    onBlur={(e) => {
                      if (e.relatedTarget instanceof HTMLElement && e.relatedTarget.id === 'lan-user') {
                        return
                      }
                      onCommitLanAuth(lanUserDraft, lanPassDraft)
                    }}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') onCommitLanAuth(lanUserDraft, lanPassDraft)
                      if (e.key === 'Escape') onRevertLanAuth()
                    }}
                  />
                </div>
              </div>
              {fieldErrors.lanAuth ? (
                <span id="lan-auth-error" role="alert" className="text-xs text-destructive">
                  {fieldErrors.lanAuth}
                </span>
              ) : !prefs.lanUser ? (
                <span className="text-xs text-warn">
                  Без логина и пароля прокси доступен любому устройству в вашей LAN.
                </span>
              ) : null}
            </div>
          ) : null}

          <SettingRow
            title="Mux (мультиплексирование)"
            desc="Отключается для XTLS Vision; на Xray 26.12+ работает только для VLESS/VMess без XHTTP"
            checked={prefs.muxEnabled}
            onChange={(v) => onUpdatePrefs((prev) => ({ ...prev, muxEnabled: v }))}
          />
          <SettingRow
            title="TLS Fragment"
            desc="Выключено по умолчанию — применяется к соединению до сервера"
            checked={prefs.tlsFragment}
            onChange={(v) => onUpdatePrefs((prev) => ({ ...prev, tlsFragment: v }))}
          />
        </div>

        <div className="flex min-w-0 flex-col gap-4 rounded-xl border border-border bg-card p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="min-w-0 truncate text-sm font-medium">TUN и система</span>
            {appInfo.isElevated ? (
              <Badge variant="default">
                <ShieldCheck className="mr-1 size-3 shrink-0" />
                Права админа активны
              </Badge>
            ) : (
              <Button
                variant="outline"
                size="sm"
                className="shrink-0 whitespace-nowrap"
                onClick={onRequestAdmin}
              >
                Запустить от админа
              </Button>
            )}
          </div>

          <div className="grid grid-cols-2 items-start gap-3">
            <div className="flex min-w-0 flex-col gap-1.5">
              <label
                htmlFor="tun-name"
                className="truncate whitespace-nowrap text-xs text-muted-foreground"
              >
                Интерфейс Wintun
              </label>
              <Input
                id="tun-name"
                spellCheck={false}
                aria-invalid={Boolean(fieldErrors.tunName)}
                aria-describedby={fieldErrors.tunName ? 'tun-name-error' : undefined}
                className="font-mono-num"
                value={tunNameDraft}
                onChange={(e) => onTunNameDraftChange(e.target.value)}
                onBlur={() => onCommitTunName(tunNameDraft)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') onCommitTunName(tunNameDraft)
                  if (e.key === 'Escape') onRevertTunName()
                }}
              />
              {fieldErrors.tunName ? (
                <span id="tun-name-error" role="alert" className="text-xs text-destructive">
                  {fieldErrors.tunName}
                </span>
              ) : null}
            </div>
            <div className="flex min-w-0 flex-col gap-1.5">
              <label
                htmlFor="tun-mtu"
                className="truncate whitespace-nowrap text-xs text-muted-foreground"
              >
                MTU (дефолт: 1500)
              </label>
              <Input
                id="tun-mtu"
                inputMode="numeric"
                aria-invalid={Boolean(fieldErrors.tunMtu)}
                aria-describedby={fieldErrors.tunMtu ? 'tun-mtu-error' : undefined}
                className="font-mono-num"
                value={mtuDraft}
                onChange={(e) => onMtuDraftChange(e.target.value)}
                onBlur={() => onCommitMtu(mtuDraft)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') onCommitMtu(mtuDraft)
                  if (e.key === 'Escape') onRevertMtu()
                }}
              />
              {fieldErrors.tunMtu ? (
                <span id="tun-mtu-error" role="alert" className="text-xs text-destructive">
                  {fieldErrors.tunMtu}
                </span>
              ) : null}
            </div>
          </div>

          <SettingRow
            title="Защита от утечек WFP (dns, misconfigtun)"
            desc="Может мешать NAT VM, captive portal и другим VPN"
            checked={prefs.tunWfpBlockLeak}
            onChange={(v) => onUpdatePrefs((prev) => ({ ...prev, tunWfpBlockLeak: v }))}
          />
          <SettingRow
            title="Автоповышение прав при старте в TUN"
            desc="Запрашивает UAC при запуске, если выбран режим TUN"
            checked={prefs.tunAutoElevate}
            onChange={(v) => onUpdatePrefs((prev) => ({ ...prev, tunAutoElevate: v }))}
          />
          <SettingRow
            title="Kill Switch (только в TUN)"
            desc="Динамическая WFP-сессия: блокирует трафик мимо VPN (включая входящий RDP из интернета и overlay-сети вроде Tailscale); LAN и DHCPv4 сохраняются"
            checked={prefs.killSwitch}
            disabled={prefs.proxyMode !== 'tun'}
            onChange={(v) => onUpdatePrefs((prev) => ({ ...prev, killSwitch: v }))}
          />
          <SettingRow
            title="Запускать вместе с Windows"
            desc={
              prefs.proxyMode === 'tun' || prefs.tunAutoElevate
                ? 'Задача Планировщика (Program Files) или HKCU\\Run с запросом UAC'
                : 'Обычный запуск через HKCU\\Run без окна UAC'
            }
            checked={prefs.autostart}
            onChange={(v) => onUpdatePrefs((prev) => ({ ...prev, autostart: v }))}
          />
          <SettingRow
            title="Автоподключение при запуске"
            desc="Сразу подключается к выбранному серверу при открытии Noctis"
            checked={prefs.autoConnectOnStart}
            onChange={(v) => onUpdatePrefs((prev) => ({ ...prev, autoConnectOnStart: v }))}
          />
          <SettingRow
            title="Переподключаться после сна и смены сети"
            desc="Перезапускает Xray и сбрасывает зависшие сокеты при выходе ПК из сна или смене основного маршрута сети"
            checked={prefs.autoReconnectNetwork}
            onChange={(v) => onUpdatePrefs((prev) => ({ ...prev, autoReconnectNetwork: v }))}
          />
          <SettingRow
            title="Автопереключение при отказе сервера"
            desc="Проверяет соединение каждые 45 с и после 3 сбоев переключается на быстрый сервер той же подписки"
            checked={prefs.autoFailover}
            onChange={(v) => onUpdatePrefs((prev) => ({ ...prev, autoFailover: v }))}
          />
          <SettingRow
            title="Автообновление подписок по расписанию"
            desc="Фоново обновляет подписки по интервалу от провайдера"
            checked={prefs.autoUpdateSubscriptions}
            onChange={(v) => onUpdatePrefs((prev) => ({ ...prev, autoUpdateSubscriptions: v }))}
          />
          <SettingRow
            title="Сворачивать в трей при закрытии"
            desc="Откат прокси происходит только при выходе из приложения"
            checked={prefs.minimizeToTray}
            onChange={(v) => onUpdatePrefs((prev) => ({ ...prev, minimizeToTray: v }))}
          />
          <SettingRow
            title="Автоматически проверять обновления"
            desc={
              updateResult?.updateAvailable && updateResult.latestVersion
                ? `Текущая: ${displayVersion} · Доступна ${formatVer(updateResult.latestVersion)}`
                : `Текущая версия: ${displayVersion} (${appInfo.isPortable ? 'Portable' : 'Installer'})`
            }
            checked={prefs.autoCheckUpdates}
            onChange={(v) => onUpdatePrefs((prev) => ({ ...prev, autoCheckUpdates: v }))}
          />
          <div className="flex flex-col gap-2.5 border-t border-border pt-3">
            <div className="grid grid-cols-2 gap-2">
              <Button
                variant="outline"
                size="sm"
                className="w-full"
                onClick={onOpenBackup}
                title="Экспорт и импорт настроек, серверов и подписок с шифрованием по паролю"
              >
                <KeyRound />
                Резервная копия
              </Button>
              <Button
                variant="outline"
                size="sm"
                className="w-full"
                disabled={coreBusy}
                onClick={onResetNetwork}
                title="Остановить ядро, вернуть системный прокси Windows и очистить DNS-кэш"
              >
                <RotateCcw className={cn(resettingNetwork && 'animate-spin')} />
                {resettingNetwork ? 'Сброс…' : 'Сбросить сеть'}
              </Button>
            </div>
            <Button
              variant="outline"
              size="sm"
              className="w-full"
              disabled={checkingUpdate || installingUpdate || installingAllUsers}
              onClick={onCheckUpdates}
            >
              <RefreshCw className={cn((checkingUpdate || installingUpdate) && 'animate-spin')} />
              {installingUpdate
                ? 'Установка обновления…'
                : checkingUpdate
                  ? 'Проверка…'
                  : 'Проверить обновления'}
            </Button>
            {!appInfo.isProtectedInstall ? (
              <div className="flex flex-col gap-2 rounded-lg border border-border bg-elevated p-3">
                <div className="flex min-w-0 flex-col gap-0.5">
                  <span className="text-xs font-medium text-foreground">
                    {appInfo.isPortable
                      ? 'Установить для всех пользователей'
                      : 'Перенести в Program Files'}
                  </span>
                  <span className="text-[11px] text-muted-foreground">
                    {appInfo.isPortable
                      ? 'Установит Noctis в Program Files и перенесёт серверы, подписки и настройки с шифрованием DPAPI.'
                      : 'Установит Noctis для всех пользователей (Program Files) для полной защиты в режиме TUN.'}
                  </span>
                </div>
                <Button
                  variant="outline"
                  size="sm"
                  className="w-full"
                  disabled={
                    installingAllUsers ||
                    installingUpdate ||
                    (appInfo.isPortable && appInfo.readOnly)
                  }
                  onClick={onOpenInstallAllUsers}
                >
                  <Download />
                  {installingAllUsers ? 'Установка…' : 'Установить для всех'}
                </Button>
              </div>
            ) : null}
            {updateResult?.updateAvailable && updateResult.latestVersion ? (
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="text-muted-foreground">Статус обновлений</span>
                <Badge variant="default">Доступна {formatVer(updateResult.latestVersion)}</Badge>
              </div>
            ) : updateResult?.message ? (
              <p className="text-center text-xs text-muted-foreground">{updateResult.message}</p>
            ) : null}
          </div>
        </div>
      </div>
    </section>
  )
}
