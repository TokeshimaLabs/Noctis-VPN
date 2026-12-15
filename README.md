<p align="center">
  <img src="app/src/assets/logo.svg" width="96" height="96" alt="Логотип Noctis" />
</p>

<h1 align="center">Noctis</h1>

<p align="center">
  Минималистичный десктопный VPN-клиент для Windows на базе <strong>Xray-core</strong>.
</p>

<p align="center">
  <strong>Русский</strong> · <a href="./docs/README.en.md">English</a> · <a href="https://github.com/TokeshimaLabs/Noctis-VPN/releases/latest">Скачать v0.3.4 Beta</a>
</p>

---

## Скачать

Актуальная версия: **`v0.3.4 Beta`** (Windows 10 / 11, x64) — [перейти к релизам](https://github.com/TokeshimaLabs/Noctis-VPN/releases/latest).

- **Установщик (`Noctis_0.3.4_x64-setup.exe`)** — стандартная установка (для текущего пользователя или в `Program Files`), хранит настройки в `%APPDATA%\Noctis\` (секреты шифруются Windows DPAPI).
- **Portable (`Noctis-v0.3.4-windows-x64-portable.zip`)** — распакуйте в любую папку и запустите `Noctis.exe`; все настройки и базы хранятся рядом в `.\data\`.

## Возможности

- **Протоколы и подписки:** `VLESS` (Reality, TLS, XHTTP, gRPC, HTTPUpgrade, Vision), `VMess`, `Trojan`, `Shadowsocks` (SIP002 / SS2022), подписки с отображением трафика и срока действия (включая обновление через туннель), импорт сырого Xray JSON и быстрая вставка серверов или URL подписок по `Ctrl+V`.
- **Режимы `System Proxy` и `TUN`:** системный прокси с автоматическим возвратом исходных настроек Windows, полноценный нативный `TUN` (Wintun, IPv4 + IPv6) с `FakeIP DNS`, защитой от утечек и **Kill Switch** (блокирует утечки трафика при обрыве ядра).
- **Гибкая маршрутизация и DNS:** кастомные пресеты правил (`Proxy` / `Direct` / `Block`) по доменам, `geosite`/`geoip`, IP/CIDR, а также по отдельным программам, папкам и выделенным службам Windows; обновление расширенных geo-баз (`v2fly`, `geosite:ru-blocked`) прямо из приложения.
- **Удобство в работе:** точный замер пинга (`Real Delay`), живой график скорости, тёмная и светлая темы, автозапуск с Windows, адаптивная иконка в системном трее, проверка обновлений и экспорт архива диагностики `.zip` с автоматическим скрытием ключей и адресов.

## Полезные заметки

- **Windows SmartScreen:** тестовые Beta-сборки не подписаны платным EV-сертификатом, поэтому при первом запуске установщика Windows может показать стандартное предупреждение SmartScreen.
- **Хранение ключей в Portable:** `.\data\settings.json` хранит профили и ссылки подписок в открытом виде — на общем ПК держите Portable-папку внутри своего профиля Windows или используйте установщик (`%APPDATA%\Noctis\`).
- **WebView2 (Windows 10):** для Portable-версии на старых сборках Windows 10 требуется [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/en-us/microsoft-edge/webview2/) (в Windows 11 уже встроен).
- **Ручной сброс сети:** если нужно вернуть исходные настройки прокси Windows и очистить DNS-кэш вручную (без сброса автозапуска), выполните:
  ```powershell
  Noctis.exe --reset-network
  ```

## Лицензия

MIT — см. [LICENSE](./LICENSE) и [docs/THIRD_PARTY_NOTICES.md](./docs/THIRD_PARTY_NOTICES.md).
