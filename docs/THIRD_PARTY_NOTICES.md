# Third-Party Notices

Noctis uses or bundles the following third-party software and data assets:

1. **Xray-core** (`https://github.com/XTLS/Xray-core`)
   - License: Mozilla Public License 2.0 (MPL-2.0 — full text in `licenses/MPL-2.0.txt`).
   - Used as an unmodified external sidecar executable (`xray.exe`).

2. **Wintun** (`https://www.wintun.net/`)
   - Prebuilt signed `wintun.dll` is distributed under the **Wintun Prebuilt Binaries License** (`https://www.wintun.net/` — full text in `licenses/WINTUN-LICENSE.txt`).

3. **GeoIP / GeoSite Databases (bundled with Xray-core releases)**
   - `v2fly/domain-list-community` (`geosite.dat`): MIT License.
   - `v2fly/geoip` (`geoip.dat`): includes GeoLite2 data created by MaxMind, available from `https://www.maxmind.com`, licensed under Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0).
   - Optional user-selected rule sets (e.g. extended `ru-blocked` lists) retain their respective upstream licenses.

4. **Tauri / React / Radix UI / Lucide Icons**
   - Licensed under MIT / Apache-2.0 / ISC licenses (see the upstream source repository for the full dependency manifest).
