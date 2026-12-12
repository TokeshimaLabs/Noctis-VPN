<p align="center">
  <img src="src/assets/logo.svg" width="96" height="96" alt="Noctis Logo" />
</p>

<h1 align="center">Noctis</h1>

<p align="center">
  Minimalist Windows desktop VPN client built with <strong>Rust (Tauri v2)</strong>, <strong>React</strong>, and <strong>Xray-core</strong>.
</p>

## Highlights

- **Single Core:** powered exclusively by pinned **Xray-core (`v26.11.9`)** with config passed over `stdin:` (no plaintext secrets written to `config.json`).
- **Flexible Routing & DNS:** custom routing presets combining Domains/Geosite, IP/CIDR/GeoIP, and Windows processes (`.exe` / folder match), plus Remote/Direct DNS and FakeIP.
- **No UAC by Default:** launches as a standard user for System Proxy and Manual modes; elevation is requested only when enabling TUN mode.
- **Installer & Portable:** stores data in `%APPDATA%\Noctis\` (Installer) or `.\data\` next to `Noctis.exe` when a `portable` marker file is present.

## Development Setup (Windows)

Requirements: Rust (`msvc`), Node.js LTS, and Visual Studio C++ Build Tools.

```powershell
# 1. Fetch pinned Xray-core + wintun.dll (verified by SHA-256)
./scripts/fetch-xray.ps1

# 2. Install frontend dependencies
npm install

# 3. Run in development mode
npm run tauri dev
```

## Notes for Windows Users

- Unsigned community builds may trigger a Windows SmartScreen warning.
- Portable builds require **Microsoft Edge WebView2 Runtime** (preinstalled on Windows 11 and most Windows 10 systems).
- To restore original Windows proxy settings and flush DNS cache without touching autostart: `Noctis.exe --reset-network`.

## License

MIT — see [LICENSE](./LICENSE) and [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md).
