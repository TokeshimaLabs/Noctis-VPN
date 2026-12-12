# Changelog

All notable changes to Noctis are documented in this file.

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
