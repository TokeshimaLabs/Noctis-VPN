<p align="center">
  <img src="app/src/assets/logo.svg" width="96" height="96" alt="Noctis Logo" />
</p>

<h1 align="center">Noctis</h1>

<p align="center">
  Minimalist Windows desktop VPN client built with <strong>Rust (Tauri v2)</strong>, <strong>React</strong>, and <strong>Xray-core</strong>.
</p>

> **Status:** Stage 4 (`v0.3.1`) is implemented — Installer (NSIS) + Portable `.zip` builds, `tauri-plugin-updater` (Ed25519) + GitHub Releases update check, redacted Debug diagnostics `.zip` archive with preview, native Xray TUN (`wintun.dll`), dynamic WFP Kill Switch, process routing, and 4-variant system tray. See [docs/PLAN.md](./docs/PLAN.md).

## Implemented (`v0.3.1`)

- **Core & Protocols:** `vless://` (Reality, TLS, XHTTP, gRPC, HTTPUpgrade, Vision), `vmess://`, `trojan://`, `ss://` (SIP002 / SS2022 / legacy), subscriptions (`subscription-userinfo`, optional update via tunnel), and raw Xray JSON.
- **Native Xray TUN & System Proxy:** `xray run -c stdin:` inside a Windows Job Object (`KILL_ON_JOB_CLOSE`), dual-stack Wintun (`172.19.0.1/30` + `fd00:6e6f:6374::1/64`), toggleable WFP leak protection (`dns`, `misconfigtun`), FakeIP DNS with `DnsFlushResolverCache` cleanup, and System Proxy with original-proxy restore (`172.16–172.31` bypass + `InternetSetOptionW`).
- **Kill Switch & Network Recovery:** Dynamic WFP Kill Switch (`FWPM_SESSION_FLAG_DYNAMIC`) blocking leaks (including LAN DNS 53/853) if `xray.exe` crashes while automatically clearing if Noctis exits; manual network recovery via `Noctis.exe --reset-network`.
- **Process Routing, Geo Updater & Telemetry:** Process/folder routing (`Discord`, `C:/.../Discord/`, dedicated Windows services with `svchost.exe` guard, `self/`/`xray/` loop guard), SHA-256-verified geo updater (`v2fly` / `ru-blocked`) with preset re-validation, live speed (`/debug/vars`), and isolated `Real Delay` (`burstObservatory`).
- **Windows Integration & Security:** Safe UAC handoff (`--elevated-handoff`), hardened `HKCU\Run` + Program Files ACL-verified Task Scheduler autostart, 4-variant taskbar-theme-aware system tray (`SystemUsesLightTheme`), and optional `Allow LAN` credentials.
- **Portable, Updates & Debug Diagnostics:** Self-contained Portable `.zip` (`portable` marker, `.\data\`, automatic autostart path sync), Ed25519 `tauri-plugin-updater` for signed NSIS builds + GitHub Releases check for Portable builds, and previewable `.zip` diagnostic bundle with full secret/IP/MAC redaction.

## Building Portable & Signed Releases

```powershell
cd app
# Build NSIS installer
npx tauri build --bundles nsis
# Package self-contained Portable .zip
./scripts/build-portable.ps1
```

To enable Ed25519 auto-updates in `.github/workflows/release.yml`, set `TAURI_SIGNING_PRIVATE_KEY` (and optional `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`) in GitHub Actions Secrets and `TAURI_UPDATER_PUBKEY` in Repository Variables. Without them, releases still build and publish unsigned NSIS + Portable `.zip` + `SHA256SUMS.txt`.

## Development Setup (Windows)

Requirements: Rust (`msvc`), Node.js LTS, and Visual Studio C++ Build Tools.

```powershell
cd app

# 1. Fetch pinned Xray-core + wintun.dll + geo databases (verified by SHA-256)
./scripts/fetch-xray.ps1

# 2. Install frontend dependencies
npm install

# 3. Run in development mode
npm run tauri dev
```

## Network Recovery & Notes

- **Manual network reset:** run `Noctis.exe --reset-network` to restore original Windows System Proxy settings and flush the Windows DNS cache without altering autostart settings.
- **Unsigned builds & WebView2:** unsigned test installers trigger a standard Windows SmartScreen prompt; Portable builds on older Windows 10 systems require Microsoft Edge WebView2 Runtime.

## License

MIT — see [LICENSE](./LICENSE) and [docs/THIRD_PARTY_NOTICES.md](./docs/THIRD_PARTY_NOTICES.md).
