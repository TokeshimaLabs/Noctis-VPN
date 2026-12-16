<p align="center">
  <img src="app/src/assets/logo.svg" width="96" height="96" alt="Логотип Noctis" />
</p>

<h1 align="center">Noctis</h1>

<p align="center">
  Минималистичный десктопный VPN-клиент для Windows на базе <strong>Xray-core</strong>.
</p>

<p align="center">
  <strong>Русский</strong> · <a href="./docs/README.en.md">English</a> · <a href="https://github.com/TokeshimaLabs/Noctis-VPN/releases/latest">Скачать v0.4.2 Beta</a>
</p>

---

## Скачать

Актуальная версия: **`v0.4.2 Beta`** (Windows 10 / 11, x64) — [перейти к релизам](https://github.com/TokeshimaLabs/Noctis-VPN/releases/latest).

- **Установщик (`Noctis_0.4.2_x64-setup.exe`)** — стандартная установка (для текущего пользователя или в `Program Files`), хранит настройки в `%APPDATA%\Noctis\` (секреты шифруются Windows DPAPI), поддерживает автоматическое обновление внутри приложения.
- **Portable (`Noctis-v0.4.2-windows-x64-portable.zip`)** — распакуйте в любую папку и запустите `Noctis.exe`; все настройки и базы хранятся рядом в `.\data\`.

## Возможности

- **Протоколы, подписки и QR:** `VLESS` (Reality, TLS, XHTTP, gRPC, HTTPUpgrade, Vision), `VMess`, `Trojan`, `Shadowsocks` (SIP002 / SS2022), подписки с настраиваемым `User-Agent`, отображением трафика/срока действия и автообновлением по расписанию (включая обновление через туннель), импорт сырого Xray JSON, быстрая вставка серверов, URL подписок и QR-кодов (`Ctrl+V` или картинка), копирование ссылки и QR-код любого профиля.
- **Режимы `System Proxy` и `TUN`:** системный прокси с автоматическим возвратом исходных настроек Windows, полноценный нативный `TUN` (Wintun, IPv4 + IPv6) с `FakeIP DNS`, защитой от утечек, **Kill Switch**, проверкой живости сервера с опциональным автопереключением на быстрый запасной узел, автопереподключением после сна/смены сети и кнопкой «Сбросить сеть» в настройках.
- **Гибкая маршрутизация и DNS:** переименовываемые кастомные пресеты и редактируемые правила (`Proxy` / `Direct` / `Block`) по доменам, `geosite`/`geoip`, IP/CIDR, отдельным программам, папкам и выделенным службам Windows; добавление доменов в правила прямо из логов (`+ Proxy` / `+ Direct`); ручное и еженедельное автообновление geo-баз (`v2fly`, `geosite:ru-blocked`) с проверкой SHA-256.
- **Удобство и резервное копирование:** точный замер пинга (`Real Delay`), поиск, сортировка по пингу, выбор самого быстрого сервера в один клик и переключение серверов из системного трея, зашифрованный экспорт/импорт всех настроек и профилей (`.noctis`, `Argon2id` + `ChaCha20-Poly1305`), живой график скорости, тёмная и светлая темы, автозапуск и автоподключение, подписанные автообновления с прогресс-баром, ротируемый лог на диске и экспорт архива диагностики `.zip` с автоматическим скрытием секретов.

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
