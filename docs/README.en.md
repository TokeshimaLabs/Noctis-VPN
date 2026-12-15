<p align="center">
  <img src="../app/src/assets/logo.svg" width="96" height="96" alt="Noctis Logo" />
</p>

<h1 align="center">Noctis</h1>

<p align="center">
  Minimalist desktop VPN client for Windows powered by <strong>Xray-core</strong>.
</p>

<p align="center">
  <a href="../README.md">Русский</a> · <strong>English</strong> · <a href="https://github.com/TokeshimaLabs/Noctis-VPN/releases/latest">Download v0.3.4 Beta</a>
</p>

---

## Download

Latest release: **`v0.3.4 Beta`** (Windows 10 / 11, x64) — [view releases](https://github.com/TokeshimaLabs/Noctis-VPN/releases/latest).

- **Installer (`Noctis_0.3.4_x64-setup.exe`)** — standard Windows installer (per-user or `Program Files`), stores configuration in `%APPDATA%\Noctis\` (secrets encrypted with Windows DPAPI).
- **Portable (`Noctis-v0.3.4-windows-x64-portable.zip`)** — extract to any folder and run `Noctis.exe`; all settings and databases are stored locally in `.\data\`.

## Features

- **Protocols & Subscriptions:** `VLESS` (Reality, TLS, XHTTP, gRPC, HTTPUpgrade, Vision), `VMess`, `Trojan`, `Shadowsocks` (SIP002 / SS2022), subscriptions with traffic and expiry display (including updates via tunnel), raw Xray JSON import, and quick `Ctrl+V` paste for both server links and subscription URLs.
- **`System Proxy` & `TUN` Modes:** Windows System Proxy with automatic rollback of original settings, native dual-stack `TUN` (Wintun, IPv4 + IPv6) with `FakeIP DNS`, leak protection, and **Kill Switch** (blocks traffic leaks if the core process drops).
- **Flexible Routing & DNS:** custom rule presets (`Proxy` / `Direct` / `Block`) by domains, `geosite`/`geoip`, IP/CIDR, individual apps, folders, and dedicated Windows services; in-app geo-database updates (`v2fly`, `geosite:ru-blocked`).
- **Everyday Experience:** warmed `Real Delay` latency checks, live speed graph, dark and light themes, Windows autostart, theme-aware system tray icon, in-app update checks, and `.zip` diagnostics export with automatic secret and address redaction.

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
