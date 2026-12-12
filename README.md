<p align="center">
  <img src="app/src/assets/logo.svg" width="96" height="96" alt="Noctis Logo" />
</p>

<h1 align="center">Noctis</h1>

<p align="center">
  Minimalist Windows desktop VPN client built with <strong>Rust (Tauri v2)</strong>, <strong>React</strong>, and <strong>Xray-core</strong>.
</p>

> **Status:** Stage 2 (`v0.1.1` MVP) is implemented — URI/subscription/JSON import, Xray-core `v26.11.9` runner, Windows System Proxy, live speed & Real Delay, Domain/IP routing + DNS, live logs, and NSIS Installer workflow. See [docs/PLAN.md](./docs/PLAN.md).

## Implemented (`v0.1.1`)

- **Core & Protocols:** `vless://` (Reality, TLS, XHTTP, gRPC, HTTPUpgrade, Vision), `vmess://`, `trojan://`, `ss://` (SIP002 / SS2022 / legacy), subscriptions (`subscription-userinfo`, optional update via tunnel), and raw Xray JSON.
- **Xray Runner & Windows System Proxy:** `xray run -c stdin:` inside a Windows Job Object (`KILL_ON_JOB_CLOSE`), original user proxy backup/restore with full `172.16–172.31` bypass + `InternetSetOptionW` refresh, crash recovery, and NSIS uninstaller cleanup (`--uninstall-cleanup`).
- **Routing, DNS & Telemetry:** Custom presets (`Proxy` / `Direct` / `Block`), live `geosite:` / `geoip:` tag validation against bundled `.dat` files, Remote/Direct DNS rules bound to `dns-in`, live traffic speed (`/debug/vars`), isolated `Real Delay` (`burstObservatory`), and streaming logs.
- **Security & Storage:** Atomic `settings.json` (`schemaVersion: 2`) with secret-free WebView projections, pinned **Xray-core (`v26.11.9`)** SHA-256 download script, and `windows-latest` CI + NSIS release workflow.

## Planned Roadmap

- **Stage 3 (`v0.2.1`):** Native Xray TUN (`wintun.dll`), process/folder routing, FakeIP DNS cache flush, dynamic WFP Kill Switch, UAC elevation handoff, and 4-variant system tray.
- **Stage 4 (`v0.3.1`):** Portable `.zip` release, `tauri-plugin-updater` (Ed25519), Debug diagnostic `.zip` bundle, and full accessibility/motion audit.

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

## License

MIT — see [LICENSE](./LICENSE) and [docs/THIRD_PARTY_NOTICES.md](./docs/THIRD_PARTY_NOTICES.md).
