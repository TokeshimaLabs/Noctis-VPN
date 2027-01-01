<p align="center">
  <img src="../app/src/assets/logo.svg" width="96" height="96" alt="Noctis Logo" />
</p>

<h1 align="center">Noctis</h1>

<p align="center">
  Minimalist desktop VPN client for Windows powered by <strong>Xray-core</strong>.
</p>

<p align="center">
  <a href="../README.md">Русский</a> · <strong>English</strong> · <a href="https://github.com/TokeshimaLabs/Noctis-VPN/releases/latest">Download v0.4.10 Beta</a>
</p>

---

## Download

Latest release: **`v0.4.10 Beta`** (Windows 10 / 11, x64) — [view releases](https://github.com/TokeshimaLabs/Noctis-VPN/releases/latest).

- **Installer (`Noctis_0.4.10_x64-setup.exe`)** — standard Windows installer (per-user or `Program Files`), stores configuration in `%APPDATA%\Noctis\` (secrets encrypted with Windows DPAPI), supports signed in-app auto-updates.
- **Portable (`Noctis-v0.4.10-windows-x64-portable.zip`)** — extract to any folder and run `Noctis.exe`; all settings and databases are stored locally in `.\data\`. Includes one-click migration to an All-Users (`Program Files`) install with automatic DPAPI config transfer in Settings.

## Features

- **Protocols, Subscriptions & QR:** `VLESS` (Reality, TLS, XHTTP, gRPC, HTTPUpgrade, Vision), `VMess`, `Trojan`, `Shadowsocks` (SIP002 / SS2022), subscriptions with configurable `User-Agent`, traffic/expiry display, and scheduled auto-refresh (including updates via tunnel), raw Xray JSON import, quick `Ctrl+V` paste for server links, subscription URLs, and QR screenshots, plus URI copy and QR-code sharing for any server.
- **`System Proxy` & `TUN` Modes:** Windows System Proxy with automatic rollback of original settings, native dual-stack `TUN` (Wintun, IPv4 + IPv6) with `FakeIP DNS`, leak protection, **Kill Switch**, active server liveness checks with optional auto-failover to the fastest sibling node, automatic reconnect after sleep or network changes, and an in-app Reset Network button.
- **Flexible Routing & DNS:** renameable custom presets and editable rules (`Proxy` / `Direct` / `Block`) by domains, `geosite`/`geoip`, IP/CIDR, individual apps, folders, and dedicated Windows services; one-click `+ Proxy` / `+ Direct` domain routing directly from live Logs; manual and weekly SHA-256 verified geo-database updates (`v2fly`, `geosite:ru-blocked`).
- **Everyday Experience, Updates & Backups:** safe in-app **Xray-core** updater (SHA-256 verification against `.dgst`, `run -test` compatibility gate before swap, automatic rollback on startup failure, and one-click reset to the bundled core), warmed `Real Delay` latency checks, server search, latency sorting, one-click fastest server selection, quick server switching from the system tray, password-encrypted full config backup export/import (`.noctis`, `Argon2id` + `ChaCha20-Poly1305`), live speed graph, dark and light themes, Windows autostart & auto-connect, signed in-app updates with progress bar, rotating disk logs, and `.zip` diagnostics export with automatic secret redaction.

## Notes

- **Windows SmartScreen:** Beta builds are not signed with a commercial EV certificate, so Windows may show a standard SmartScreen prompt on first launch.
- **Portable Key Storage:** `.\data\settings.json` stores server profiles and subscription URLs in plaintext — on shared PCs keep Portable inside your user folder or use the Installer (`%APPDATA%\Noctis\`).
- **WebView2 (Windows 10):** Portable builds on older Windows 10 installations require [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/en-us/microsoft-edge/webview2/) (pre-installed on Windows 11).
- **Manual Network Reset:** to restore original Windows System Proxy settings and flush the DNS cache manually (without changing autostart), run:
  ```powershell
  Noctis.exe --reset-network
  ```

## License

MIT — see [LICENSE](../LICENSE) and [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md).
