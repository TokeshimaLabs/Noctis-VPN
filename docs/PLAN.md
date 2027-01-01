# Noctis — План проекта и дизайн-спецификация (v6)

Десктопный VPN-клиент для Windows на **Rust (Tauri v2) + React + TypeScript + Tailwind + shadcn/ui** с единственным ядром **Xray-core (закреплённая и минимальная версия `v26.11.9`)**, чёрно-бело-бирюзовой эстетикой и гибкой маршрутизацией.

---

## 1. Бренд и иконки

![Утверждённый логотип Noctis — Вариант 7](./noctis-logo-v7.jpg)

- **Основной логотип (Вариант 7):** белая контурная монолиния полумесяца, переходящая в пик «N», с бирюзовым кристаллом-ромбом по центру на обсидиановом фоне (`#060709`). Переводится в чистый `logo.svg` с ровной толщиной линии.
- **Точки присутствия:**
  - **Шапка сайдбара (слева сверху):** векторный `logo.svg` Noctis (вместо заглушки-щита).
  - **Окно и панель задач Windows (taskbar):** `.ico` (32×32 – 256×256).
  - **Системный трей Windows (16×16):** **упрощённый читаемый знак** (только полумесяц + ромб) в **четырёх вариантах** — тёмный/светлый контур по ключу реестра `SystemUsesLightTheme` (тема панели задач Windows) × состояние (нейтральный = отключено, бирюзовый ромб = подключено). Тема самого окна в режиме «Как в системе» читает `AppsUseLightTheme`.
  - **GitHub `README.md`:** векторная эмблема.

---

## 2. Дизайн-система и правила UI

Визуальный черновик Этапа 0 (по компоновке и цветам): [ui-prototype.html](./ui-prototype.html).
> **Важно:** `ui-prototype.html` — архивный черновик, не обновлявшийся после ревизий; по всем техническим полям (TUN, версия Xray, DNS, дефолт TLS Fragment, удаление профилей) единственным источником правды является этот документ.

### Полная таблица токенов (WCAG AA проверен)

| Токен | Тёмная тема (по умолчанию) | Светлая тема | Контраст / назначение |
| :--- | :--- | :--- | :--- |
| `--bg-app` | `#060709` | `#F5F7F9` | Основной фон окна |
| `--bg-sidebar` | `#0B0D10` | `#FFFFFF` | Левое меню и панель логов |
| `--bg-surface` | `#111419` | `#FFFFFF` | Карточки, таблицы, диалоги, выпадающие меню |
| `--bg-elevated` | `#171B22` | `#EDF1F5` | Поля ввода, строки правил |
| `--border-subtle` | `#1F252E` | `#E1E6EC` | Тонкие разделители (`1px`) |
| `--border-strong` | `#2C3440` | `#CBD3DC` | Границы инпутов, кнопок, диалогов |
| `--ink-main` | `#F7F9FA` | `#0B0D10` | Основной текст |
| `--ink-muted` | `#8B95A1` | `#5A6572` | Подписи и метаданные |
| `--turq` | `#00DFC8` | `#00A896` | Заливки кнопок (с тёмным текстом `#060709`), кольцо подключения, графики |
| `--turq-text` | `#00DFC8` (`12.6:1`) | `#007265` (`~5.8:1` на белом, `~5.1:1` на `#EDF1F5`) | Бирюзовый текст, ссылки, бейдж `Proxy` (WCAG AA ≥ 4.5:1) |
| `--turq-hover` | `#24F0DA` | `#008F80` | Наведение залитых бирюзовых кнопок |
| `--turq-soft` | `rgba(0, 223, 200, 0.11)` | `rgba(0, 114, 101, 0.10)` | Фон активных вкладок, строк и бейджей |
| `--turq-border` | `rgba(0, 223, 200, 0.34)` | `rgba(0, 114, 101, 0.34)` | Рамка активных карточек и чипсов |
| `--danger` | `#F87171` | `#DC2626` | Ошибки, удаление, действие `Block` |
| `--warn` | `#FBBF24` | `#B45309` | Предупреждения, высокий пинг |

### Жёсткие правила вёрстки и UX
- **Единая сетка 4px и ровные линии:** верхняя полоса (`h-14` = 56px) в сайдбаре и основной области выровнена в одну линию; фиксированные высоты контролов (`h-9`), `table-fixed` / CSS Grid для таблиц, `tabular-nums` для пинга, портов и трафика.
- **Размер окна Tauri:** минимальный размер **`800×600`** (дефолт **`1040×680`**), без поломок от `800px` и выше.
- **Кастомные выпадающие списки:** никаких нативных квадратных `<select>` — только `shadcn/ui Select` (Radix) со скруглённым меню (`rounded-xl`), `--bg-surface` и `--border-strong`.
- **Разделённые бейджи протокола:** два отдельных тега рядом — `VLESS` `REALITY`, `Trojan` `TLS`, `VMess` `WS`, `Shadowsocks` `SS2022` (и `Shadowsocks` `AEAD` для старых шифров).
- **Сворачиваемый список чипсов процессов:** до **2 строк** целиком → свыше 2 строк кнопка со стрелочкой (`⌄`), раскрывающая область до **5 строк** → при переполнении 5 строк внутренний вертикальный скролл в стиле приложения.
- **Анимации (`design-motion-principles`, Emil + Jakub):** отклик нажатия `scale(0.97)` за `130ms`, кольцо подключения `420ms` (`cubic-bezier(0.22, 1, 0.36, 1)`), только `transform`/`opacity`, без бесконечных пульсаций, обязательный `prefers-reduced-motion`.

### 5 экранов приложения
1. **Подключение (Home):** центральное кольцо питания, таймер сессии, активный профиль (два раздельных бейджа протокола), живой график скорости и трафика, быстрая кнопка «Вставить конфиг», **единый верхний переключатель режима `System Proxy / TUN / Manual`**.
2. **Серверы и подписки:** таблица профилей с двумя бейджами протокола, группы подписок (чтение `subscription-userinfo` и `profile-update-interval`), опция «Обновлять подписку через туннель», массовый тест `Real Delay`, вставка из буфера (`Ctrl+V`) и **кнопка удаления профиля** в каждой строке (с безопасным отключением при удалении активного сервера).
3. **Маршруты и DNS:**
   - **Пресеты и правила:** master–detail редактор кастомных пресетов (`+ Новый пресет`, дублирование, удаление, кастомные `Select` для `DomainStrategy` и маршрута по умолчанию `Proxy` / `Direct`). Упорядоченный список правил (`↑`/`↓`, тумблер, действия **`Proxy` / `Direct` / `Block`**), комбинирующий:
     - **Домены / Geosite** (компилятор проверяет все теги `geosite:` / `geoip:` по реально загруженному `.dat` файлу и подсвечивает неизвестные коды вроде `geosite:ru-blocked` при базе `v2fly` прямо в редакторе до запуска ядра);
     - **IP / CIDR / GeoIP**;
     - **Процессы `.exe` и службы с собственным бинарником** (матчинг по **имени процесса** или **папке с `/` на конце**, чтобы автообновляемые приложения вроде `Discord\app-1.0.xxxx\` не ломались; службы внутри `svchost.exe` явно помечаются как неподдерживаемые).
     - *Предупреждение в UI:* правила по процессам полноценно работают в режиме **TUN**; в `System Proxy` они касаются только программ, использующих системный прокси (игры, Discord Voice и UDP мимо прокси не пойдут).
   - **Секция DNS:**
     - **Remote DNS** (через туннель, дефолт `https://1.1.1.1/dns-query`),
     - **Direct DNS** (для прямых доменов, дефолт `77.88.8.8`),
     - **FakeIP** (переключатель для TUN: `fakedns` + `destOverride: ["http", "tls", "quic", "fakedns"]`).
     - Генерирует блок `dns` (с явным `dns.tag: "dns-in"`, где у сервера Direct DNS задаются `domains` из прямых правил пресета и `skipFallback: true`), правило перехвата строго на входе TUN (`inboundTag: ["tun-in"], port: "53"` → `dns-out`, чтобы собственные запросы к Direct DNS `77.88.8.8:53` не зацикливались) и безусловные правила приоритетом выше пресета, привязанные к `inboundTag: ["dns-in"]`: **Remote DNS → `proxy`**, **Direct DNS → `direct`** (независимо от маршрута по умолчанию в пресете и без захвата обычного трафика к `1.1.1.1`/`77.88.8.8`).
4. **Настройки ядра, системы и обновлений:**
   - **Ядро и geo-базы:** отображается закреплённая версия (`Xray-core v26.11.9`, обновляется только вместе с релизами Noctis для гарантии совместимости и проверки SHA-256), выбор источника geo-баз (`v2fly` / расширенные с `geosite:ru-blocked`) + кнопка **«Обновить geo-базы»**.
   - **Локальные порты:** `SOCKS5` (дефолт `10808`, проверка занятости до старта) / `HTTP` (`10809`), `Allow LAN` (предупреждение про Брандмауэр Windows + опциональный логин/пароль), `Mux`, `TLS Fragment` (**выключен по умолчанию**, применяется к исходящему соединению до прокси-сервера).
   - **TUN и права (Xray native `proxy/tun`):** `MTU` (дефолт **`1500`**), имя адаптера (`noctis0`), отключаемый тумблер **«Защита от утечек WFP (`dns`, `misconfigtun`)»** (с подсказкой, что может мешать VM с NAT, captive portal и другим VPN), **Kill Switch (только в TUN — собственные WFP-фильтры Noctis)**, опция **«Автоматически запускать от администратора при старте в режиме TUN»**.
   - **Система и обновления:** тема (`Тёмная / Светлая / Как в системе`), автозапуск с Windows (`HKCU\Run` для обычного режима; задача Планировщика Windows с наивысшими правами для TUN), сворачивание в трей при закрытии окна, кнопка **«Проверить обновления»** + тумблер **«Автоматически отслеживать обновления»**.
5. **Логи и диагностика (Debug):** потоковый вывод ядра с фильтрацией по уровню, переключатель **режима Debug** (с уведомлением, что смена уровня перезапускает ядро) и кнопка **«Собрать архив диагностики (.zip)»** с окном предпросмотра содержимого.

---

## 3. Архитектура (Tauri v2 + Rust + Xray-core `v26.11.9`)

```mermaid
flowchart LR
  UI["React + Tailwind + shadcn/ui (WebView2)"]
  IPC["Tauri IPC Commands & Events (narrow capabilities)"]
  CFG["Config Parser (vless/vmess/trojan/ss/subs/JSON)"]
  STORE["Atomic Store (settings.json + schema_version)"]
  RTE["Routing & DNS Compiler (Presets + Geo Validator + Process)"]
  SYS["Windows Layer (Proxy + Job Object + WFP Kill Switch + Tray + UAC)"]
  CORE["Xray Process Manager (stdin EOF + HTTP metrics)"]
  XRAY["xray.exe + wintun.dll (SOCKS/HTTP + Native TUN + /debug/vars)"]

  UI <--> IPC
  IPC --> CFG
  IPC --> STORE
  IPC --> RTE
  IPC --> SYS
  CFG --> CORE
  RTE --> CORE
  CORE <--> XRAY
```

### Ключевые инженерные решения (сверено с официальной документацией)
- **Конфиг через `stdin:` + обязательный EOF:** `xray.exe` запускается массивом аргументов `xray run -c stdin:` без `cmd /c`; после записи JSON в `stdin` поток **немедленно закрывается (`drop(stdin)`)**, иначе Xray ждёт конца ввода.
- **Счётчик скорости и `Real Delay` через `/debug/vars` (без gRPC):**
  - В конфиге основного ядра включаются `"stats": {}`, `"policy": { "system": { "statsOutboundUplink": true, "statsOutboundDownlink": true } }` и `"metrics": { "listen": "127.0.0.1:<free_port>" }` для опроса живого трафика (`GET /debug/vars`).
  - Массовый замер **`Real Delay`** (`burstObservatory` + чтение `observatory` из `/debug/vars`) запускается в **отдельном временном процессе `xray.exe`** со своим свободным портом метрик, чтобы не перезапускать основное ядро и не рвать текущие соединения пользователя (в режиме TUN его трафик автоматически обходит туннель через правило `xray/`).
- **Жизненный цикл `xray.exe`, System Proxy и `single-instance`:**
  - `xray.exe` запускается в Windows **Job Object** (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), чтобы ядро гарантированно завершалось при падении Noctis.
  - Перед включением `System Proxy` сохраняются **исходные параметры реестра прокси пользователя** (включая корпоративные) и восстанавливаются при **отключении / выходе из приложения** (а при старте проверяется «грязный» флаг после краша). Записывается полный список `ProxyOverride` (`<local>;127.*;10.*;172.16.*;172.17.*;...;172.31.*;192.168.*`), после чего вызывается `InternetSetOptionW` (`SETTINGS_CHANGED` + `REFRESH`).
  - `tauri-plugin-single-instance` + **безопасный handoff при UAC-перезапуске:** старая копия сначала вызывает `ShellExecuteExW("runas", "--elevated-handoff=<old_pid>")`. Если пользователь отменил UAC (`ERROR_CANCELLED`), старая копия остаётся работать в `System Proxy` с уведомлением. Только после успешного возврата `ShellExecuteExW` старая копия штатно останавливает `xray.exe`, возвращает прокси (снимает «грязный» флаг) и завершается; новая повышенная копия ждёт завершения `<old_pid>` (таймаут ~3 с) и захватывает `single-instance` (если за 3 с старая копия не завершилась — новая показывает ошибку и выходит, не создавая дубль). *(Сценарий UAC под другим аккаунтом администратора с чужим `%APPDATA%`/`HKCU` не поддерживается — для таких систем рекомендуется Portable-режим.)*
- **Нативный Xray TUN (`proxy/tun`), FakeIP DNS и WFP Kill Switch:**
  - `wintun.dll` лежит рядом с `xray.exe`. В конфиге TUN задаются `mtu: 1500`, явный dual-stack `gateway: ["172.19.0.1/30", "fc00::1/64"]` (для корректной работы IPv6 с `"::/0"`), `dns`, `autoSystemRoutingTable: ["0.0.0.0/0", "::/0"]`, `autoOutboundsInterface: "auto"` и отключаемый `autoSystemWfpBlockLeak: ["dns", "misconfigtun"]`.
  - **Сброс DNS-кэша при FakeIP:** при остановке TUN или отключении FakeIP вызывается `DnsFlushResolverCache` (`dnsapi.dll`) с запасным вызовом `ipconfig /flushdns`, чтобы в кэше Windows не оставались битые записи `198.18.x.x`.
  - **Kill Switch (только в TUN):** реализуется **собственными WFP-фильтрами Noctis** под уникальным provider/sublayer GUID в **динамической сессии (`FWPM_SESSION_FLAG_DYNAMIC`)** — фильтры разрешают весь исходящий трафик `xray.exe` (по пути exe — покрывает сервер, правила `Direct` и временный замер пинга), весь трафик через интерфейс `wintun` (`noctis0`), а также loopback и LAN, блокируя всё остальное. Поскольку адаптер `wintun` существует только пока запущен Xray, WFP-разрешение по его LUID добавляется после появления адаптера и переставляется при каждом перезапуске ядра (короткая блокировка при смене пресета/Debug — штатное поведение). Динамическая сессия покрывает падение `xray.exe`, но автоматически снимается Windows при завершении/краше самого Noctis, исключая «вечную потерю интернета».
  - **Сетевой сброс и деинсталляция (два раздельных флага):**
    - `Noctis.exe --reset-network` — только восстановление сети (возвращает исходный прокси из папки данных `%APPDATA%\Noctis\` или `.\data\` и сбрасывает DNS-кэш, не трогая автозапуск).
    - `Noctis.exe --uninstall-cleanup` — вызывается деинсталлятором NSIS вместо дублирования логики (выполняет сброс сети, очищает `HKCU\Run` и при наличии задачи Планировщика запрашивает UAC для её удаления). Саму задачу Планировщика «с наивысшими правами» Noctis также удаляет сразу при выключении автозапуска или выходе из TUN.
  - **Правила по процессам в Xray:** компилятор нормализует пути в `/` (прямые слэши), отбрасывает `.exe` для матчинга по имени, сохраняет точный регистр из WinAPI (сравнение в Xray регистрозависимо), поддерживает матчинг по папке (`C:/.../Discord/`) для автообновляемых программ и автоматически добавляет защиту от петель `self/` и `xray/`.
- **Хранение данных, Portable и geo-базы:**
  - **Installer** → `%APPDATA%\Noctis\`; **Portable** (маркер `portable` рядом с `Noctis.exe`) → `.\data\`. В Portable при каждом запуске сверяется путь в `HKCU\Run` / задаче Планировщика и обновляется автоматически, если папку перенесли.
  - `settings.json` хранит `schema_version` с миграциями и пишется атомарно (`tmp` → `rename`).
  - **Geo-базы (`XRAY_LOCATION_ASSET`):** хранятся в пользовательской папке (`%APPDATA%\Noctis\geo\` или `.\data\geo\`). При первом запуске (или отсутствии файлов) автоматически копируются встроенные `geoip.dat` / `geosite.dat` из `resources/`. После смены источника или обновления geo-баз автоматически перепроверяются все сохранённые пресеты маршрутизации на неизвестные коды.

### Структура репозитория (`D:\Development\Noctis`)

```text
Noctis/
├── .github/
│   └── workflows/
│       ├── ci.yml                  # windows-latest: fetch-xray, fmt, clippy, tsc, eslint, test, audit
│       └── release.yml             # по тегу v*: проверка версий, сборка Installer + Portable, подпись, Releases
├── app/                            # исходники, конфиги и сборка приложения
│   ├── scripts/
│   │   └── fetch-xray.ps1          # скачивание Xray v26.11.9 + wintun.dll с проверкой зашитых SHA-256
│   ├── src/                        # React + TS + Tailwind + shadcn/ui
│   │   ├── components/ui/          # Button, Select, Dialog, Switch, Badge, Input
│   │   ├── lib/                    # IPC-обёртки, типы, утилиты
│   │   └── styles/                 # токены тёмной/светлой темы (WCAG AA)
│   ├── src-tauri/                  # Rust (Tauri v2)
│   │   ├── capabilities/           # минимальные разрешения WebView2
│   │   ├── binaries/               # xray-x86_64-pc-windows-msvc.exe + wintun.dll (.gitignore)
│   │   ├── resources/              # дефолтные geoip.dat, geosite.dat (.gitignore)
│   │   └── src/
│   │       ├── commands/           # Tauri IPC-команды
│   │       ├── store/              # settings.json (schema_version, atomic write, Portable/AppData)
│   │       ├── xray/               # парсер URI/подписок, генератор конфига+DNS, stdin runner, metrics/observatory
│   │       ├── routing/            # пресеты, валидатор geo-тегов, компилятор правил Xray
│   │       └── system/             # Windows Proxy (HKCU+ProxyOverride+refresh), Job Object, WFP Kill Switch, трей, процессы, UAC, диагностика
│   └── package.json                # и конфиги Vite, TS, ESLint, shadcn
├── docs/                           # PLAN.md, CHANGELOG.md, THIRD_PARTY_NOTICES.md, licenses/, логотип, архивный ui-prototype.html
├── LICENSE
├── README.md
├── .gitattributes
└── .gitignore
```

---

## 4. Поэтапная дорожная карта

| Этап / Релиз | Что входит | Критерий готовности |
| :--- | :--- | :--- |
| **Этап 1. Каркас и CI** *(без релиза)* | Каркас Tauri v2 + React + TS + Tailwind + `shadcn/ui` в `D:\Development\Noctis\app`, `git` (`main` + `test`), `ci.yml` (`windows-latest`), `app/scripts/fetch-xray.ps1` (закреплённая `v26.11.9` + зашитые SHA-256), `store/` (`schema_version` + атомарная запись), `tauri-plugin-single-instance`, векторный `logo.svg` и базовый минимальный UI. | `npm run build`, `cargo check`, `cargo clippy -- -D warnings`, запуск `npm run tauri dev`. |
| **Этап 2. MVP → Релиз `v0.1.1`** | Парсер (`vless://` Reality/XHTTP/gRPC/httpupgrade/Vision, `vmess://` оба формата, `trojan://`, `ss://` SIP002/SS2022/legacy, подписки base64/plain/JSON + `subscription-userinfo`, raw JSON, явные ошибки для `hy2://`/`tuic://`), удаление профилей, `xray run -c stdin:` (с закрытием `stdin`) в Job Object, `System Proxy` (возврат исходного прокси + полный `ProxyOverride` `172.16–172.31` + `InternetSetOptionW`), проверка занятости портов, **`Real Delay`** (отдельный временный `xray.exe` с `burstObservatory` / `/debug/vars`), счётчик скорости (`stats` + `policy` + `/debug/vars`), маршрутизация (кастомные пресеты: Домены + IP + `Proxy`/`Direct`/`Block` + авто-копирование geo-баз из `resources/` и валидатор geo-тегов), **DNS (Remote / Direct)**, логи, **`release.yml`** + сборка **Installer** (с очисткой в деинсталляторе NSIS). | `cargo test` (**JSON snapshot-тесты эталонных ключей** + `xray run -test` после `fetch-xray.ps1`), реальное подключение в Windows, публикация **`v0.1.1`**. |
| **Этап 3. TUN, процессы, трей → Релиз `v0.2.1`** | Первым шагом — короткий прототип нативного `Xray TUN` (`wintun.dll`, `MTU 1500`, dual-stack `gateway`, `autoSystemRoutingTable`, `autoOutboundsInterface`, отключаемый `autoSystemWfpBlockLeak: ["dns", "misconfigtun"]`, FakeIP DNS + `DnsFlushResolverCache`, проверка прав админа, реинициализация после сна/смены сети). Далее: сканер процессов `.exe` и выделенных служб (матчинг по имени/папке + `self/`/`xray/`, 2→5-строчный скролл чипсов, предупреждение в UI для `System Proxy`), **Kill Switch (динамическая WFP-сессия Noctis: разрешены `xray.exe`, `wintun`, loopback и LAN + флаг `--reset-network`)**, безопасный UAC-перезапуск (выход старой копии только после успеха `ShellExecuteExW`), автозапуск (`HKCU\Run` + Планировщик Windows для TUN), 4-вариантный упрощённый трей (`SystemUsesLightTheme`), `TLS Fragment` (off по умолчанию), `Allow LAN` (с опциональным логином/паролем), обновление geo-баз с перевалидацией всех пресетов. | Проверка TUN (IPv4+IPv6), сброса DNS при FakeIP, маршрутизации по `.exe`/папкам, Kill Switch + `--reset-network`, UAC/Планировщика и трея → публикация **`v0.2.1`**. |
| **Этап 4. Portable, Updater, Debug → Релиз `v0.3.1`** | Сборка **Portable (`.zip` с маркером `portable`, `.\data\` и авто-синхронизацией путей автозапуска при переносе папки)**, автообновление **`tauri-plugin-updater`** (Ed25519 + `latest.json` для NSIS/MSI; для Portable — проверка GitHub Releases и ссылка на `.zip`), режим **Debug** + экспорт `.zip`-архива диагностики (с предпросмотром и маскированием секретов/адресов/SNI/IP/MAC), `web-design-guidelines`, `security-and-hardening`, `ponytail-review`, Playwright-проверка ровности вёрстки. | Зелёный CI и `release.yml`, проверенный запуск Installer и Portable, чистый аудит → публикация **`v0.3.1`**. |

---

## 5. Безопасность и приватность (`security-and-hardening`)

- **Недоверенный ввод:** URI и JSON валидируются строгими структурами Rust (`serde`); `xray.exe` запускается напрямую массивом аргументов, конфиг передаётся в `stdin:` с закрытием потока.
- **Подписки:** по умолчанию `https://` (для `http://` и локальных/private-адресов показывается предупреждение, без жёсткой блокировки LAN-панелей); таймаут, лимит размера ответа и опция «Обновлять через туннель».
- **Секреты и Debug-архив:** в логах и при экспорте `.zip` маскируются `uuid`, `password`, публичный ключ Reality `pbk`, `shortId` (`sid`), адреса/хосты серверов, `sni`, URL подписок, локальные IP и MAC-адреса. Перед сохранением архива показывается список включаемых файлов и предупреждение, что Debug-лог может содержать посещённые домены.
- **Права и сетевое восстановление:** узкие `app/src-tauri/capabilities/`, строгий CSP; при отмене UAC старая копия не закрывается и остаётся в `System Proxy`; динамическая WFP-сессия Kill Switch автоматически снимается при выходе/краше Noctis; `Noctis.exe --reset-network` восстанавливает сеть (прокси и DNS-кэш), а деинсталлятор NSIS вызывает `Noctis.exe --uninstall-cleanup` (сеть, `HKCU\Run` и задача Планировщика с UAC при наличии).
- **Юридическая чистота и поставка:** `LICENSE` для Noctis + `docs/THIRD_PARTY_NOTICES.md` и `docs/licenses/` (MPL-2.0 для `Xray-core`, Wintun Prebuilt Binaries License и geo-базы); в `README.md` указаны SmartScreen для неподписанных сборок и требование WebView2 Runtime на Windows 10 для Portable.

---

## 6. GitHub: ветки `main` / `test`, версии и CI/CD

```mermaid
flowchart LR
  FEAT["Изменения / фичи"] --> TEST["Ветка test (разработка и тесты)"]
  TEST --> CI["GitHub Actions CI (windows-latest)"]
  CI -->|"PR test → main после зелёного CI и проверки"| MAIN["Ветка main (релизы + теги)"]
  MAIN --> REL["release.yml (Installer + Portable → GitHub Releases)"]
```

- **`main`** — стабильный проверенный код и релизные теги. *(Branch Protection на `main` включается для публичного репо; на приватном бесплатном плане правило PR `test → main` соблюдается вручную.)*
- **`test`** — основная рабочая ветка.
- **Схема версий:** `v0.1.X` (небольшие фичи и исправления), `v0.X.1` (существенные дополнения: `v0.2.1`, `v0.3.1`), `v1.0.0` (первый стабильный релиз).
- **`ci.yml` (`runs-on: windows-latest`, на `push` в `test` и `pull_request` в `main`):**
  1. `app/scripts/fetch-xray.ps1` (скачивает закреплённую `v26.11.9` с проверкой SHA-256 для `xray run -test`)
  2. `npm run lint`, `npm run build` (`tsc --noEmit && vite build`)
  3. `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`
  4. `npm audit --omit=dev --audit-level=high` и `cargo audit` (через `taiki-e/install-action`)
- **`release.yml` (добавляется уже в Этапе 2, триггер на тег `v*`):** сверяет совпадение тега с версиями в `app/package.json`, `app/package-lock.json`, `app/src-tauri/Cargo.toml`, `app/src-tauri/Cargo.lock`, `app/src-tauri/tauri.conf.json` и наличие секции в `docs/CHANGELOG.md`, собирает **Installer** и **Portable `.zip`** в `build-windows` (без приватного ключа), затем подписывает Ed25519 в изолированной джобе `sign-windows` (`environment: release`, проверка `SHA256SUMS.txt` и SHA-512 `@tauri-apps/cli`) и публикует в GitHub Releases. Приватный ключ подписи апдейтера хранится в секретах GitHub Environment `release` (`TAURI_UPDATER_PUBKEY` — в Repository Variables) + резервная копия у владельца.
