<p align="center">
  <img src="app/src/assets/logo.svg" width="96" height="96" alt="Noctis Logo" />
</p>

<h1 align="center">Noctis</h1>

<p align="center">
  Minimalist Windows desktop VPN client built with <strong>Rust (Tauri v2)</strong>, <strong>React</strong>, and <strong>Xray-core</strong>.
</p>

> **Status:** Stage 1 (application scaffold, UI shell, atomic `settings.json` store, and CI) is complete. Core runtime features below are implemented incrementally across Stages 2–4 (see [docs/PLAN.md](./docs/PLAN.md)).

## Implemented (Stage 1)

- Tauri v2 + Rust + React + TypeScript + Tailwind v4 + `shadcn/ui` desktop shell (`800×600` minimum, WCAG AA dark/light/system themes).
- Atomic `settings.json` store with `schema_version`, corrupt-file backup, Portable marker detection (`portable` → `.\data\`), and Rust boundary validation.
- Pinned **Xray-core (`v26.11.9`)** download script with repo-pinned SHA-256 verification and `windows-latest` CI.

## Planned Roadmap

- **Stage 2 (`v0.1.1`):** URI/subscription/JSON parser, `xray run -c stdin:` in a Windows Job Object, System Proxy with original-proxy restore, `Real Delay`, live speed counter (`/debug/vars`), Domain/IP routing + DNS, and NSIS Installer.
- **Stage 3 (`v0.2.1`):** Native Xray TUN (`wintun.dll`), process/folder routing, FakeIP DNS cache flush, dynamic WFP Kill Switch, UAC elevation handoff, and system tray.
- **Stage 4 (`v0.3.1`):** Portable `.zip` release, `tauri-plugin-updater`, Debug diagnostic `.zip` bundle, and `--reset-network` / `--uninstall-cleanup` flags.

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
