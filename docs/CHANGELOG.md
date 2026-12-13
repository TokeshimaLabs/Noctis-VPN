# Changelog

All notable changes to Noctis are documented in this file.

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
