# Changelog

All notable changes to Noctis are documented in this file.

## [0.4.5] - 2026-12-26

### Fixed
- **Routing rule OR semantics & `IPIfNonMatch` GeoIP fix (`xray/config.rs`, `AppDialogs.tsx`):** emitted `process`, `domain`, and `ip` as independent OR rules inside each user rule (matching standard client behavior) without excluding combined-rule domains from Direct DNS; removed the catch-all `network: "tcp,udp"` rule and placed `preset.default_outbound` at `outbounds[0]` so `IPIfNonMatch` Pass 2 properly evaluates `geoip:*` and CIDR rules for domain traffic.
- **Per-role DNS routing tags & rule order (`xray/config.rs`):** tagged Direct and Remote DNS entries separately (`dns-direct` / `dns-remote`) so identical Direct/Remote DNS IPs never shadow each other, preserved exact preset priority order for interleaved `direct -> proxy -> direct` rules, and defaulted unmatched DNS to `direct_dns` when `defaultOutbound: "direct"`.
- **VPN-only traffic counter (`xray/runner.rs`):** counted only `/stats/outbound/proxy` bytes in live speed/totals so bypassed `direct` traffic (e.g. Steam/games/RU) no longer inflates VPN traffic counters, and guarded post-`stop()` traffic emission against stale ticks.
- **NSIS auto-update preserving autostart (`nsis/hooks.nsh`, `system/autostart.rs`):** skipped `--uninstall-cleanup` during NSIS upgrades (`$UpdateMode == 1`), handled `ERROR_ACCESS_DENIED` in `scheduled_task_exists()` and UAC exit codes in `delete_scheduled_task()`, and prevented duplicate `HKCU\Run` entries when the `NoctisVPN` Scheduled Task already exists.
- **Crash recovery, UAC handoff & lifecycle concurrency (`xray/runner.rs`, `commands/*`, `system/tray.rs`, `system/health.rs`, `lib.rs`):** removed stale generation check from Xray crash watcher, aborted in-flight `start()` immediately on `stop()`, raised UAC handoff wait to 10s, handled deleting/refreshing servers during in-flight `connect()`, unified geo-validation + start across all paths, and logged `store.save()` failures in background threads.
- **Parsers, `netwatch`, processes & geo databases (`xray/parser.rs`, `xray/config.rs`, `system/netwatch.rs`, `system/processes.rs`, `routing/mod.rs`, `system/mod.rs`):** fixed `ss://` URIs on port 80, VMess CDN `host` TLS SNI fallback, `"sockopt": null` / `"streamSettings": null`, `mux` stripping on Vision in Real Delay probing, `netwatch` `InterfaceMetric` (Wi-Fi <-> Ethernet) + non-route event starvation, `%ProgramFiles%` expansion in service scanner, two-file atomic geo swaps, and `ProxyServer`-before-`ProxyEnable` ordering.
- **Frontend state, Disconnect/Kill Switch resilience, UI & a11y (`App.tsx`, `AppDialogs.tsx`, `views/*`, `globals.css`, `ipc.ts`, `validators.ts`, `format.ts`, `layout.spec.ts`):** ensured Disconnect and Kill Switch release never block on `savePreferences`, replaced `dirtyRef` with monotonic version tracking + buffered early startup events + eager Tauri `invoke` caching, fixed empty Servers table `colSpan` alignment at `800x600`, darkened Crème Brûlée light-theme `--danger` / `--turq-text` for >= 4.5:1 AA contrast on elevated cards, kept oversized QR URIs copyable in-modal, made `startupWarning` dismissible, aligned DNS/backup-password validation with Rust, improved ARIA labels, and upgraded Playwright overflow checks.

### Security
- **Complete elevated NTFS junction hardening (`system/autostart.rs`, `lib.rs`, `store/mod.rs`, `routing/mod.rs`, `system/mod.rs`, `diagnostics.rs`, `backup.rs`):** detected dangling junctions and symlinked data files without `Path::exists()`, deferred `create_dir_all` until after the junction check, and enforced elevated reparse-point checks before every disk write (`Store::save`, `update_geo_databases`, `enable_system_proxy`, diagnostics & backup exports).
- **Diagnostics redaction, speed, import caps, DPAPI zeroization & release audits (`diagnostics.rs`, `parser.rs`, `backup.rs`, `dpapi.rs`, `Cargo.toml`, `release.yml`):** redacted inline TLS `key`/`certificate`, `verifyPeerCertByName`, `mldsa65Verify`, `seed`, and trailing-period local IPv4s; added ASCII prefiltering to eliminate multi-GB redaction churn; capped batch import servers/errors against memory DoS; sanitized backup subscription URLs/UAs and deduplicated `add_subscription`; zeroized DPAPI plaintext buffers before `LocalFree`; bumped MSRV to Rust 1.82; and added `npm audit` + `cargo audit` gates to `release.yml`.

## [0.4.4] - 2026-12-25

### Added & Improved
- **Direct DNS bootstrap for domain-based VPN servers (`xray/config.rs`):** enforces `sockopt.domainStrategy: "UseIP"` on the proxy outbound (and nested XHTTP `downloadSettings`) and prepends a dedicated `dns-bootstrap` chain routed directly out the physical NIC (`Direct DNS` -> encrypted IPv4/IPv6 DoH `8.8.8.8` / `1.1.1.1` / `2606:4700:4700::1111` -> UDP `8.8.8.8`, plus last-resort OS `"localhost"` fallback in System Proxy / Manual mode) with `unexpectedIPs` sinkhole/FakeIPv4+v6 filtering and `finalQuery: true`. Eliminates 15–60 minute Windows `Dnscache` negative/FakeIP poisoning and TUN DNS loops for domain-based VPN servers, and flushes Windows DNS cache on every TUN stop/crash.
- **Warm Crème Brûlée light theme (`globals.css`):** replaced stark white light-mode surfaces with soft low-glare custard cream tones (`#f3ead8` / `#f8f2e6` / `#ede1cb`) and WCAG AA (>= 4.5:1) espresso/teal/crimson/amber text contrast.
- **UI feedback, log copy & confirmations:** enabled text selection in Logs/paths/QR URI, added instant visual confirmation on server URI copy and Logs `+ Proxy` / `+ Direct` actions, added confirmation dialogs before deleting subscriptions or custom presets, and wrapped Subscription/Backup dialogs in `<form>` with inline password hints.

### Fixed
- **CSS Cascade Layers border override (`globals.css`):** wrapped base reset rules inside `@layer base` so Tailwind v4 utility `border-*` colors (active turquoise accents, error/warning borders, input outlines) are no longer overridden to `--border-subtle`.
- **Real Delay probe DNS deadlock (`xray/config.rs`):** placed `direct` at `outbounds[0]` and added `dns-probe -> direct` routing in `build_delay_probe_config` so domain-based servers never deadlock or fail through `p-0` during delay checks or `auto_failover`.
- **Hardened DNS validation & routing rules (`xray/config.rs`, `validators.ts`):** rejected bare `ip:port` / schemeless paths (Xray exit 23), `*+local://` schemes (Remote DNS leak / TUN stall), and `"localhost"`/`"fakedns"`; fixed `proxy` rules placed between two `direct` rules (e.g. between LAN and RU) so they resolve via Remote DNS; handled mixed-case `StreamSettings`/`Sockopt` without duplicating keys.
- **Transparent PNG QR-code decoding (`qr.ts`):** painted an opaque white canvas background before drawing QR images so transparent PNGs no longer decode as solid black in `jsQR`.
- **Health self-heal, netwatch & tray concurrency (`health.rs`, `netwatch.rs`, `tray.rs`):** preserved `auto_failover` and accurate tray status if self-heal fails, validated geo tags before mutating `active_server_id`, and guarded `netwatch` / tray reconnects with generation CAS so manual Disconnect is never undone.
- **UI layout, disconnect state, a11y & state races (`App.tsx`, `views/*`, `AppDialogs.tsx`):** fixed disconnect showing `"Запуск..."` + snapping ring backward + stale traffic on crash, fixed `ProtocolBadges` and long process-folder badge overflows, fixed `focus-visible:-outline-offset-2` and `aria-current` on server rows, aligned Wintun/MTU inputs (`items-start`), fixed `flushDirtyPrefs` / Refresh-vs-Delete races, prevented closing busy dialogs mid-request, and synced dependency updates (`tauri`, `tauri-build`, `@radix-ui/*`, `lucide-react`, `@playwright/test`, `@tauri-apps/cli`, `typescript-eslint`, GitHub Actions).

### Security
- **Mixed-case server hostname redaction (`diagnostics.rs`):** matched known secrets case-insensitively and explicitly redacted `dns-bootstrap` domain lists in `xray-config-redacted.json`.
- **Complete elevated NTFS junction read-only guard (`lib.rs`, `store/mod.rs`, `routing/mod.rs`, `system_ops.rs`):** prevented any settings/geo disk writes or renames when running as Administrator with a junction in `data_dir`, reading bundled geo databases directly from `resource_dir` and enforcing `ensure_writable` in `update_geo_files`.

## [0.4.3] - 2026-12-24

### Added & Improved
- **Automatic stale-socket self-healing (`health.rs`):** when 3 consecutive liveness probes fail while the PC has an active physical upstream route, Noctis automatically performs a one-shot silent session restart on the current server (dropping half-open TCP / wedged gRPC HTTP/2 sockets in ~0.5 s while keeping WFP Kill Switch locked in TUN mode, with a 120 s anti-flap cooldown), verifies recovery immediately, and seamlessly falls through to `auto_failover` if the server itself is genuinely unreachable.
- **Xray TCP keepalive & gRPC anti-stall defaults (`xray/config.rs`):** injects safe default `sockopt.tcpKeepAliveIdle: 30` / `tcpKeepAliveInterval: 15` on proxy outbounds and `grpcSettings` keepalive/window tuning (`idle_timeout: 60`, `health_check_timeout: 20`, `permit_without_stream: false`, `initial_windows_size: 524288`) whenever a profile does not specify them explicitly, preventing silent NAT drops and collapsed HTTP/2 flow-control windows.
- **Sleep & network-change socket reset in `System Proxy` mode (`netwatch.rs`):** extends automatic post-sleep / route-change reconnect to both `TUN` and `System Proxy` sessions so stale sockets are cleared immediately after waking Windows or switching Wi-Fi.

### Fixed
- **Suppressed Xray access-log disk spam when Debug mode is off:** sets `"access": "none"` in Xray's `"log"` block whenever `debugMode` is disabled so visited domains are never spammed to stdout or persisted to `noctis.log` during normal use.
- **Eliminated false `[ERROR]` log noise in TUN mode:** demoted benign Wintun first-create adapter probe (`Failed to find matching adapter name`) and short-lived Windows socket PID lookup warnings (`Unables to find local process name`) to `DEBUG`.

## [0.4.2] - 2026-12-17

### Fixed
- **Signed in-app auto-updater while connected to VPN:** passed local `http://127.0.0.1:<http_port>` proxy URL (HTTP CONNECT) instead of `socks5h://` to `tauri-plugin-updater` (`reqwest` without `socks` feature) so update checks and signed downloads succeed over an active VPN tunnel.
- **Xray-core v26.11.9 `allowInsecure` compatibility & resilient Real Delay probing:** stopped emitting removed `allowInsecure` (exit 23 in Xray v26.11+) while preserving the UI badge, added `pcs` (`pinnedPeerCertSha256`) and `vcn` (`verifyPeerCertByName`) URI support, and bisected failing `probe_real_delays` batches so a single malformed or unsupported server in a subscription never breaks ping checks or auto-failover for all other nodes.
- **TUN auto-failover & Real Delay DNS deadlock:** added direct IP DNS + `sockopt.domainStrategy: "UseIP"` to temporary delay probe configs so domain-based sibling servers resolve directly out the physical NIC even when the active TUN server is down.
- **TUN + FakeIP IPv6 SSRF false positive:** allowed Xray's `fc00::/18` FakeIPv6 pool alongside `198.18.0.0/15` in `SsrfSafeResolver` only while Noctis's own TUN+FakeIP session is active, keeping `fd00::/8` LANs and literal FakeIP URLs strictly blocked.
- **QR-code image import under strict CSP:** decoded QR blobs via `createImageBitmap(blob)` (with `data:` URL fallback) instead of `blob:` URLs blocked by `img-src 'self' data:`.
- **Lifecycle, crash-watcher, tray, netwatch & health monitor races:** moved `bump_generation()` inside `settings.lock()` in `connect_blocking`, held `ConnectingGuard` across `save_preferences`/`select_server` restarts, synchronized crash-watcher cleanup under `lifecycle` + `generation`, preserved live `kill_switch_active` on tray/netwatch errors, tracked `last_seen_gen` + atomic CAS generation checks in `health.rs`, and fixed `u32` overflow on `MIB_IPROUTE_METRIC_UNUSED` IPv6 routes in `netwatch.rs`.
- **Parser, export, DNS routing & store edge cases:** fixed case-insensitive `Mux`/`Flow` guards, VMess fallback export (`wsSettings.host`, `httpupgrade`/`xhttp`, `"net": "tcp"`), Trojan passwords containing `:`, SIP002 SS `%3D`, literal `+` in URI queries, BOM inside base64 subscriptions, mixed-case `Vmess://`/`Ss://`, `dpapi:` prefix validation in `lan_pass`, and `direct_domains` ignoring process-scoped rules or higher-priority `proxy` rules.
- **Frontend `readOnly`, async save races & Russian `Ctrl+V`:** enforced `appInfo.readOnly` without bricking Connect/Backup/Geo actions, tracked in-flight `savePreferences` promises for `flushDirtyPrefs` and `validatePresetGeo`, fixed React 19 `StrictMode` startup update timer cancellation, switched global `Ctrl+V` to physical `KeyV` (works in Russian layout), cleared sensitive secrets when closing modals, and enforced a 10 MB size cap on `.noctis` file reads.
- **Light theme, Settings footer & responsive UI polish:** aligned Settings footer buttons (`grid-cols-2` + full-width update action), boosted light-theme contrast (`#007d6f` / `#ffffff`, semantic danger/warn borders, white Switch thumb), stacked Routing view and redesigned DNS block at `800×600`, hid secondary header badges below `lg:`, widened `SelectContent` (`min-w-`), and added keyboard selection for server rows + missing ARIA labels.

### Security
- **Blocked `customSockopt` in untrusted outbounds:** added `customSockopt` to `sanitize_outbound_json` to prevent arbitrary Win32 `setsockopt` calls from imported subscriptions or JSON.
- **Hardened elevated NTFS junction & ancestor DACL checks:** checked all non-root path ancestors plus `data_dir\{geo,backups,diagnostics}` before UAC elevation, in `relaunch_as_admin`, and on elevated startup (switching to `read_only` and skipping disk writes if a junction is present).
- **Hardened disk logs, diagnostics redaction & network reset:** held `DISK_LOGGER` across log reads/rotation, unified case-insensitive KV redaction (`secret=`, `auth=`) and trailing-colon IPv6 / case-insensitive JSON redaction, fixed `\\?\UNC\` Explorer reveal paths, passed normalized `Url` strings to `explorer.exe`/`ShellExecuteW`, preferred live process paths for active Windows services, and cleared stuck `127.0.0.1` System Proxy in `--reset-network` even when `proxy-backup.json` is missing.

## [0.4.1] - 2026-12-16

### Added
- **Active server liveness monitor & optional auto-failover:** polls a dedicated authenticated loopback `health-in` SOCKS5 inbound routed unconditionally to `proxy` every 45 s; after 3 consecutive failures marks the connection as degraded in the UI header («Нет ответа») and tray icon (amber diamond), and — when «Автопереключение при отказе сервера» (off by default) is enabled and a physical upstream route exists — probes sibling servers in the same subscription and switches to the fastest reachable node.
- **Persistent buffered disk log & panic recovery:** installs a global `std::panic::set_hook` and wraps background watchers/schedulers in `catch_unwind`; persists redacted non-`DEBUG` logs via a buffered writer to `<data_dir>/noctis.log` + `noctis.log.1` (2 × 1 MB, flushed on `WARN`/`ERROR`/`PANIC`, every 2 s, and on exit), included as `noctis-history.log` inside Diagnostics `.zip` archives.
- **Per-subscription custom `User-Agent`:** defaults to `Noctis/<version>` with quick presets (`Noctis (по умолчанию)`, `Совместимый (URI / base64)`, `Свой…`) when adding a subscription and quick switching on existing subscription cards.
- **Password-encrypted backup Export / Import (`.noctis`):** full settings, presets, servers, and subscriptions backup encrypted with `Argon2id` + `ChaCha20-Poly1305` (OS CSPRNG salt/nonce, `zeroize` key/plaintext wiping, atomic Rust-side file save with Reveal in Explorer, full outbound sanitization and preservation of machine-local autostart/LAN/auto-elevate settings on restore).
- **Quick server switcher in system tray:** adds a «Серверы» submenu to the tray icon (up to 15 fastest-sorted nodes of the active group with checkmark and ping) for switching servers without opening the main window.
- **One-click domain routing from Logs:** adds inline `+ Proxy` and `+ Direct` actions on log lines containing routable domains to append them straight into the active routing preset.
- **Weekly automatic geo-database refresh:** optional background `autoUpdateGeo` toggle (enabled by default) keeping `geoip.dat`/`geosite.dat` fresh every 7 days with SHA-256 verification.
- **Routing rule editing & custom preset renaming:** edit existing routing rules in-place (preserving order and tags) and rename custom presets directly in «Маршруты и DNS».
- **Server search, latency sorting, and «Лучший» fastest-server picker:** filter servers by name/address/protocol, sort live nodes by lowest `Real Delay`, and pick the fastest available server in one click.
- **QR-code import & lossless profile sharing:** decode QR codes from image files or pasted clipboard screenshots (`Ctrl+V`) inside «Вставить конфиг», plus one-click Copy URI and QR-code sharing modal preserving the original imported URI (encrypted via DPAPI in Installer mode) with an explicit warning when reconstructing URIs from raw Xray JSON profiles.
- **Auto-reconnect on sleep & network change (TUN):** listens to Windows suspend/resume (`PowerRegisterSuspendResumeNotification`) and IP interface changes (`NotifyIpInterfaceChange`), excludes Noctis's own Wintun LUID and unrelated virtual NICs by tracking the physical default route (`GetIpForwardTable2`), and cleanly reconnects active TUN sessions without looping.
- **Scheduled subscription auto-refresh & auto-connect on startup:** refreshes subscriptions automatically according to their `profile-update-interval` header (emitting live updates to the UI and logging warnings with 1 h backoff on failure), plus optional auto-connect on app launch.
- **In-app «Сбросить сеть» & update download progress bar:** one-click network reset button in Settings (stops Xray, restores Windows System Proxy, flushes DNS cache) and live download progress bar (`update-progress` event) for signed Ed25519 in-app updates.
- **End-to-end Xray VLESS test, Playwright UI checks, Xray release watcher & QA checklist:** added live local `xray.exe` VLESS client→server HTTP roundtrip test in `cargo test`, `vitest` frontend unit tests, Playwright `800×600` / `1040×680` layout & screenshot checks in CI, weekly `.github/workflows/check-xray-release.yml`, and manual Windows release checklist in `docs/TESTING.md`.

### Performance & Fixed
- **Faster connection startup (~500–600 ms saved):** delayed initial `/debug/vars` TCP probe in `XrayManager::start` by 350 ms so Windows loopback SYN retries never stall fast startups.
- **Zero DPAPI rewrites on latency probe:** kept session `pingMs` in memory (`skip_serializing`) so `Real Delay` probing on large subscriptions never triggers hundreds of `CryptProtectData` disk rewrites.
- **External `useSyncExternalStore` for live traffic & logs:** moved both `xray-traffic` (preserving speed graph across tab switches) and `xray-log` out of root `App` state so 1-second traffic ticks and Debug log bursts never re-render `App` or inactive tabs.
- **Fixed `LogsView` sticky auto-scroll:** tracks last entry `id` instead of `logs.length` (fixing frozen scroll at 500 lines) and pauses auto-scroll while the user reads earlier entries.
- **Allowed server switching in `read_only` mode:** `select_server` updates `active_server_id` in memory when `read_only` is active instead of failing.
- **Hardened security, lifecycle & SSRF defenses:** stripped all non-ASCII keys in outbound JSON (blocking Go `encoding/json` Unicode case-folding bypasses like `maſterKeyLog` / `KeyFile`), moved `recover_dirty_proxy` and `tun_auto_elevate` into `.setup()` after `single-instance`, made tray refreshes async via `run_on_main_thread` (preventing `RunEvent::Exit` deadlock), preserved active Kill Switch when TUN restart fails, enforced connect-time SSRF IP checks (`SsrfSafeResolver` + `198.18.0.0/15`), validated `.noctis` backup protocols and `dpapi:` prefixes, and optimized `LogsView` with `React.memo`, shared `Intl.DateTimeFormat`, and `requestAnimationFrame` coalescing.
- **Hardened live log redaction & updater handoff:** made `redact_log_line` case-insensitive with `token=`/`secret=`/`auth=`, flushed pending preferences before `installAppUpdate`, stopped Xray cleanly inside `before_install` prior to NSIS launch, deduplicated `apply_subscription_refresh`, and removed unused `@radix-ui/react-slot`.

## [0.3.4] - 2026-12-15

### Added
- **Subscription URLs in Quick Import & `Ctrl+V`:** «Вставить конфиг» (and global `Ctrl+V`) now accepts `https://` / `http://` subscription links directly alongside `vless://`, `vmess://`, `trojan://`, `ss://`, base64, and raw Xray JSON — automatically fetching, naming, and deduplicating/refreshing subscriptions with all existing SSRF and redirect protections.

### Security
- **DPAPI secret encryption (Installer mode):** encrypts `outbound`, `lanPass`, and subscription `url` in `%APPDATA%\Noctis\settings.json` with Windows DPAPI (`CryptProtectData`, current-user scope, `schemaVersion: 4`) and automatically migrates legacy plaintext `settings.json` files on first startup after upgrade, while keeping Portable `.\data\settings.json` plaintext for cross-PC portability; locks `read_only` with an explicit warning if decryption fails on another account/machine.
- **Pre-UAC folder & junction safety warning + startup gate:** reuses live Windows DACL checks and `FILE_ATTRIBUTE_REPARSE_POINT` detection on the executable folder and `data_dir`, displaying a clear warning inside the UAC confirmation dialog before `runas` (recommending per-machine `Program Files` installation) and skipping silent startup auto-elevation (`tunAutoElevate`) when the directory is user-writable or symlinked/junctioned.
- **SLSA build provenance (`actions/attest-build-provenance`):** signs GitHub Release `.exe` and `.zip` artifacts with verifiable build provenance attestations (`gh attestation verify`).

### Changed
- **Modularized backend & frontend:** split `commands/mod.rs` into `commands/{mod,connection,subscriptions,system_ops}.rs` and extracted all 7 modal dialogs out of `App.tsx` into `AppDialogs.tsx`.
- **Dependencies & CI maintenance:** updated GitHub Actions (`checkout` v7.0.1, `setup-node` v7.2.0, `upload-artifact` v7.0.2, `action-gh-release` v3.0.5), bumped `getrandom` to `0.4` and `lucide-react` to `1.x`, and configured `.github/dependabot.yml` to group updates and ignore breaking `semver-major` bumps.

## [0.3.3] - 2026-12-14

### Security
- **Recursive outbound JSON sanitization:** recursively strips `masterKeyLog`, `certificateFile`, `keyFile`, `proxySettings`, `sendThrough`, `dialerProxy`, `interface`, and `tproxy` (case-insensitively, including nested `xhttpSettings.extra.downloadSettings`) while preserving inline PEM `certificates` pinning; adds an `Insecure` badge in the server table when `allowInsecure` is enabled; enforces a 5 MB cap on raw imports.
- **Subscription SSRF & redirect hardening:** disables automatic redirects and validates up to 5 hops pre-request (blocking HTTPS→HTTP downgrade, non-HTTP(S) schemes, IPv4-mapped IPv6 `[::ffff:127.0.0.1]`, `0.0.0.0/8`, CGNAT `100.64.0.0/10`, link-local/ULA IPv6, and direct DNS targets resolving to local/private IPs).
- **Authoritative Windows paths & elevation hygiene:** resolves `schtasks.exe`, `explorer.exe`, and `ipconfig.exe` via Win32 `GetSystemDirectoryW` / `GetWindowsDirectoryW` (immune to `%SystemRoot%` spoofing), fails closed when current user SID cannot be queried for Task Scheduler XML, uses OS CSPRNG (`getrandom`) for local SOCKS5 probe passwords and temp filenames, and opens release URLs via `explorer.exe` when elevated so the browser is never spawned as Admin.
- **Diagnostics redaction & CI/CD hardening:** redacts `encryption`, `authorization`, `cookie`, custom `headers` objects, and Cyrillic user profile paths case-insensitively; sets `permissions: contents: read` in `ci.yml`, pins all GitHub Actions to 40-char commit SHAs, and moves all `${{ ... }}` expressions into `env:` in `release.yml`.

### Fixed
- **LAN authentication + System Proxy & tunnel requests:** adds a loopback-only `system-http-in` inbound when LAN auth is active in System Proxy mode (fixing `407 Proxy Authentication Required`) and passes percent-encoded LAN credentials to internal SOCKS5 clients (subscriptions, geo-updates, app updates).
- **`Real Delay` 4 KB Windows pipe deadlock:** sends temporary probe `xray.exe` `stdout`/`stderr` to `Stdio::null` so large server lists never deadlock on warning output.
- **Win32 FFI alignment safety:** uses 8-byte aligned `Vec<u64>` buffers with size checks for `ENUM_SERVICE_STATUS_PROCESSW`, `QUERY_SERVICE_CONFIGW`, and `TOKEN_USER`.
- **Restart & subscription lifecycle races:** bumps a monotonic generation counter on `stop()`, `connect`, `save_preferences`, and `select_server` (plus a frontend sequence guard) so stale async restarts never resurrect a disconnected session; stops Xray with a warning if the active server is removed on subscription refresh; skips disabled routing rules during geo-tag validation; emits `connection-state` if Kill Switch activation fails; raises signed update download timeout to 300 s; splits `App.tsx` into per-tab view components isolating the 1-second session clock.

## [0.3.2] - 2026-12-14

### Fixed
- **Extended geo-database update (`runetfreedom`):** raised per-file download limit from 45 MB to 150 MB and timeout to 120 s so ~89 MB `geosite.dat` downloads cleanly with SHA-256 verification.
- **Accurate `Real Delay` measurement:** replaced cold single-shot HTTPS `burstObservatory` check (which included 7–8 RTTs of DNS + outer/inner TLS handshakes) with a warmed HTTP/1.1 keep-alive `HEAD /generate_204` RTT probe through an isolated authenticated SOCKS5 Xray instance.
- **Responsive layout at narrow window widths (`800×600`):** enforced single-line `whitespace-nowrap` on all badges (`v0.3.2 Beta`, `Права админа активны`), `System Proxy / TUN / Manual` mode switcher, log level badges (`[ERROR]`, `[DEBUG]`), and responsive stacking (`grid-cols-1 lg:grid-cols-2`) + aligned Wintun/MTU inputs and non-overflowing geo «Обновить» button on Settings.
- **Diagnostics & log classification:** honored Xray's explicit `[Info]`/`[Warning]`/`[Error]`/`[Debug]` tags before substring fallback (removing false `[ERROR]` highlights on empty IPv6 AAAA DNS replies), and added gRPC/WS/XHTTP `authority`/`serviceName`/`path` redaction to diagnostics export.
- **NSIS installer icons & GitHub Releases:** embedded Noctis `icon.ico` as `installerIcon` / `uninstallerIcon`, and set `prerelease: false` in `release.yml` so `/releases/latest` works for `v0.x` Beta releases.

## [0.3.1] - 2026-12-13

### Added
- **Debug Diagnostics Archive (`.zip`):** preview dialog listing every included file (`system-info.json`, `settings-redacted.json`, `xray-config-redacted.json`, `noctis.log`) with explicit warning about visited domains in Debug logs, automatic redaction of UUIDs, passwords, Reality `pbk`/`sid`, SNI, server hosts, subscription URLs, LAN auth, local IPs, and MAC addresses, atomic ZIP export, and safe Reveal in Explorer.
- **App Updates (`tauri-plugin-updater` + GitHub Releases):** Ed25519-verified `latest.json` updater for signed NSIS Installer builds (downloads and verifies before cleanly stopping Xray and releasing System Proxy/TUN/Kill Switch), GitHub Releases check + verified download links for Portable and unsigned builds, plus optional startup auto-check.
- **Portable `.zip` Packaging & Release Pipeline:** `app/scripts/build-portable.ps1` assembling self-contained `Noctis-v<version>-windows-x64-portable.zip` (with `portable` marker, `xray.exe`, `wintun.dll`, geo databases, and licenses) and updated `.github/workflows/release.yml` publishing NSIS Installer, Portable `.zip`, optional Ed25519 `.sig`/`latest.json`, `SHA256SUMS.txt`, and pre-tag workflow artifacts.
- **UI & Accessibility Polish:** `color-scheme` dark/light sync, `meta[name="theme-color"]` sync, `overscroll-behavior: contain` + `max-h-[90vh]` on dialogs for `800×600` windows, `aria-live="polite"` status announcements, and visible `:focus-visible` outlines.

## [0.2.1] - 2026-12-13

### Added
- Native **Xray-core `v26.11.9` TUN** (`wintun.dll`, `MTU 1500`, dual-stack `gateway` `172.19.0.1/30` + `fd00:6e6f:6374::1/64`, `autoSystemRoutingTable`, `autoOutboundsInterface: "auto"`, toggleable `autoSystemWfpBlockLeak: ["dns", "misconfigtun"]`) and **FakeIP DNS** (`fakedns` + `DnsFlushResolverCache` / `ipconfig /flushdns` cleanup).
- **Dynamic WFP Kill Switch** (`FWPM_SESSION_FLAG_DYNAMIC`) permitting `xray.exe`, live Wintun LUID, loopback, and LAN while blocking leaks across `xray.exe` crashes and auto-releasing on Noctis exit.
- **Process & Windows Service picker** in the routing editor: exact WinAPI case `.exe` names, stable folder matching (`.../Discord/`) for auto-updating apps, dedicated service binaries, explicit `svchost.exe` unsupported badges, and `self/` + `xray/` loop guards.
- **Safe UAC elevation handoff** (`ShellExecuteExW("runas")`, `--elevated-handoff=<pid>`, clean rollback before old instance exit, and graceful fallback to `System Proxy` on UAC cancel).
- **Windows autostart** (`HKCU\Run` for standard mode, Task Scheduler `ONLOGON /RL HIGHEST` for TUN, and automatic Portable path sync on folder move) plus separate `--reset-network` and `--uninstall-cleanup` CLI flags.
- **4-variant simplified system tray** adapting to Windows taskbar `SystemUsesLightTheme` × connected/disconnected state, with minimize-to-tray on window close.
- **Allow LAN authentication** (optional username/password on SOCKS5 & HTTP inbounds) and **Geo-database updater** (`v2fly` / `ru-blocked`) with `.sha256sum` verification, `.geo-meta.json` custom origin tracking, and full preset re-validation.

## [0.1.1] - 2026-12-12

### Added
- URI & config parser supporting `vless://` (Reality, TLS, XHTTP, gRPC, HTTPUpgrade, `xtls-rprx-vision`), `vmess://` (base64 JSON and URI query), `trojan://`, `ss://` (SIP002, SS2022, legacy base64), base64 bundles, and raw Xray JSON, with explicit errors for unsupported schemes (`hy2://`, `tuic://`, etc.).
- Subscription manager with `subscription-userinfo` traffic/expiry parsing, `profile-update-interval`, HTTP/LAN warning, and optional update via active SOCKS5 tunnel.
- Xray-core `v26.11.9` config & DNS generator (`dns.tag: "dns-in"`, Direct DNS `domains` + `skipFallback: true`, priority `inboundTag: ["dns-in"]` routing rules, `stats` + `policy` + `/debug/vars` metrics), verified with JSON snapshot tests and `xray run -test -c stdin:`.
- Zero-dependency `geoip.dat` / `geosite.dat` tag validator with automatic first-run copy into `<data_dir>/geo/` and inline warnings in the routing editor.
- Xray process runner using `xray run -c stdin:` inside a Windows Job Object (`KILL_ON_JOB_CLOSE`), live speed counter + sparkline, live log stream, and isolated temporary `xray.exe` `Real Delay` (`burstObservatory`) testing.
- Windows System Proxy integration with atomic original-proxy backup/restore, full `172.16.*–172.31.*` `ProxyOverride`, `InternetSetOptionW` refresh, crash recovery on startup, and `--reset-network` / `--uninstall-cleanup` NSIS uninstall hook.
- Granular Tauri IPC commands keeping server secrets and subscription tokens on the Rust side (`schemaVersion: 2` with automatic migration from v1).
- Windows release workflow (`.github/workflows/release.yml`) for NSIS installer builds with version tag validation.
