# Third-Party Notices

Noctis uses or bundles the following third-party software and data assets:

1. **Xray-core** (`https://github.com/XTLS/Xray-core`)
   - License: Mozilla Public License 2.0 (MPL-2.0)
   - Used as an unmodified external sidecar executable (`xray.exe`).

2. **Wintun** (`https://www.wintun.net/`)
   - License: GPL-2.0-only with WireGuard/Wintun prebuilt signed binary distribution terms
   - Used as an optional Windows TUN driver (`wintun.dll`) distributed alongside Xray-core releases.

3. **GeoIP / GeoSite Databases**
   - `v2fly/domain-list-community` (MIT License)
   - `Loyalsoldier/v2ray-rules-dat` (GPL-3.0 / Creative Commons Attribution-ShareAlike 4.0 for GeoLite2 data)

4. **Tauri / React / Radix UI / Lucide Icons**
   - Licensed under MIT / Apache-2.0 / ISC licenses (see `package.json` and `src-tauri/Cargo.toml`).
