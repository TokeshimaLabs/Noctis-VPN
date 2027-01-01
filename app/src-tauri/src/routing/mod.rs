use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use crate::{store::RoutingPreset, XRAY_PINNED_VERSION};

const BUNDLED_VERSION_MARKER: &str = ".bundled-version";
const GEO_META_FILE: &str = ".geo-meta.json";
const MAX_GEO_FILE_BYTES: usize = 150 * 1024 * 1024;
const GEO_CONNECT_TIMEOUT_SECS: u64 = 15;
const GEO_RESPONSE_TIMEOUT_SECS: u64 = 30;
const GEO_BODY_TIMEOUT_SECS: u64 = 300;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeoMeta {
    /// `"bundled"` for copies extracted from the installer, `"custom"` for user-downloaded updates.
    pub origin: String,
    pub source: String,
    pub bundled_version: String,
    pub updated_at: u64,
}

fn geo_fs_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn synced_bundled_geo() -> &'static Mutex<HashSet<(PathBuf, String)>> {
    static SYNCED: OnceLock<Mutex<HashSet<(PathBuf, String)>>> = OnceLock::new();
    SYNCED.get_or_init(|| Mutex::new(HashSet::new()))
}

#[derive(Debug, Default, Clone)]
pub struct GeoIndex {
    pub geosite: HashSet<String>,
    pub geoip: HashSet<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct GeoTagIssue {
    pub rule_id: String,
    pub rule_name: String,
    pub tag: String,
}

/// Ensures `<data_dir>/geo/{geoip.dat,geosite.dat}` exist and refreshes them when the
/// bundled `XRAY_PINNED_VERSION` changes (independent of archive mtimes). Copies atomically
/// via `.tmp` + `fs::rename` under a process-wide mutex so concurrent callers never read partial `.dat` files.
/// Returns `(geo_dir, any_file_updated)`.
pub fn ensure_geo_files(
    data_dir: &Path,
    resource_dir: Option<&Path>,
) -> Result<(PathBuf, bool), String> {
    let _guard = geo_fs_lock().lock().unwrap_or_else(|e| e.into_inner());
    ensure_geo_files_with_version(data_dir, resource_dir, XRAY_PINNED_VERSION)
}

const ALLOWED_GEO_HOSTS: &[&str] = &[
    "github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

/// Resolves the writable geo directory: on DACL-protected Program Files installs, store custom
/// geo databases in `<install_dir>\geo-override` (Admin-protected) so an unprivileged process can
/// never tamper with elevated `xray.exe` routing rules or plant junctions in `%APPDATA%\Noctis\geo`.
fn resolved_geo_dir(data_dir: &Path) -> (PathBuf, bool) {
    if let Ok(exe) = std::env::current_exe() {
        if crate::system::autostart::is_exe_base_dacl_protected(&exe) {
            if let Some(install_dir) = exe.parent() {
                return (install_dir.join("geo-override"), true);
            }
        }
    }
    (data_dir.join("geo"), false)
}

fn ensure_geo_files_with_version(
    data_dir: &Path,
    resource_dir: Option<&Path>,
    bundled_version: &str,
) -> Result<(PathBuf, bool), String> {
    let mut search_dirs: Vec<PathBuf> = Vec::new();
    if let Some(res) = resource_dir {
        search_dirs.push(res.join("resources"));
        search_dirs.push(res.to_path_buf());
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            search_dirs.push(dir.join("resources"));
            search_dirs.push(dir.to_path_buf());
        }
    }
    #[cfg(debug_assertions)]
    {
        search_dirs.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources"));
    }

    let (geo_dir, is_protected_install) = resolved_geo_dir(data_dir);
    let bundled_fallback = search_dirs
        .iter()
        .find(|d| d.join("geoip.dat").exists() && d.join("geosite.dat").exists());

    // On DACL-protected installs: use `geo-override` if trustworthy and populated; otherwise read
    // the bundled `resources/` directory directly without needing Admin writes to Program Files
    // or writing as Admin into user-writable `%APPDATA%`.
    if is_protected_install {
        let override_ready = geo_dir.join("geoip.dat").exists()
            && geo_dir.join("geosite.dat").exists()
            && !crate::system::autostart::has_reparse_point_in_ancestors(&geo_dir)
            && crate::system::autostart::is_path_dacl_protected(&geo_dir);
        if override_ready {
            return Ok((geo_dir, false));
        }
        if let Some(bundled) = bundled_fallback {
            return Ok((bundled.clone(), false));
        }
    }

    // Never write into a user-planted NTFS junction/symlink under `data_dir` when running as Admin:
    // read bundled `geoip.dat`/`geosite.dat` directly from the install resource directory instead.
    if crate::system::is_elevated()
        && crate::system::autostart::has_reparse_point_in_data_dir(data_dir)
    {
        if let Some(bundled) = bundled_fallback {
            return Ok((bundled.clone(), false));
        }
        return Err(
            "Запись в папку geo заблокирована из-за символьной ссылки/junction при запуске от администратора."
                .to_string(),
        );
    }

    fs::create_dir_all(&geo_dir).map_err(|e| format!("Не удалось создать папку geo: {e}"))?;

    let meta_path = geo_dir.join(GEO_META_FILE);
    let marker_path = geo_dir.join(BUNDLED_VERSION_MARKER);

    let existing_meta: Option<GeoMeta> = fs::read_to_string(&meta_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());
    let is_custom_download = existing_meta.as_ref().is_some_and(|m| m.origin == "custom");
    let legacy_marker = fs::read_to_string(&marker_path)
        .ok()
        .map(|s| s.trim().to_string());
    let effective_version = existing_meta
        .as_ref()
        .map(|m| m.bundled_version.as_str())
        .or(legacy_marker.as_deref());

    let already_synced_in_proc = synced_bundled_geo()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(&(geo_dir.clone(), bundled_version.to_string()));
    // Never overwrite user-downloaded custom geo databases on app update unless files are missing.
    let version_changed = !is_custom_download
        && effective_version != Some(bundled_version)
        && !already_synced_in_proc;

    let mut updated = false;
    let mut all_present = true;
    for filename in ["geoip.dat", "geosite.dat"] {
        let dst = geo_dir.join(filename);
        let dst_missing = !dst.exists() || fs::metadata(&dst).is_ok_and(|m| m.len() == 0);
        if !dst_missing && !version_changed {
            continue;
        }
        let Some(src) = search_dirs
            .iter()
            .map(|d| d.join(filename))
            .find(|p| p.exists())
        else {
            if dst_missing {
                all_present = false;
            }
            continue;
        };

        let bytes = fs::read(&src)
            .map_err(|e| format!("Не удалось прочитать {filename} из {}: {e}", src.display()))?;
        crate::system::write_file_atomic_checked(&geo_dir, filename, &bytes)?;
        updated = true;
    }

    if !all_present {
        return Err(
            "Файлы geoip.dat / geosite.dat не найдены рядом с приложением. Переустановите Noctis или обновите geo-базы."
                .to_string(),
        );
    }

    if version_changed {
        if let Err(err) = write_geo_meta_atomic(
            &geo_dir,
            &GeoMeta {
                origin: "bundled".to_string(),
                source: "v2fly".to_string(),
                bundled_version: bundled_version.to_string(),
                updated_at: crate::system::now_unix_secs(),
            },
        ) {
            crate::system::logfile::append_log_line(
                crate::system::now_unix_secs(),
                "WARN",
                &format!("Не удалось сохранить .geo-meta.json после обновления встроенных geo-баз: {err}"),
            );
        }
        synced_bundled_geo()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((geo_dir.clone(), bundled_version.to_string()));
    }

    Ok((geo_dir, updated))
}

fn write_geo_meta_atomic(geo_dir: &Path, meta: &GeoMeta) -> Result<(), String> {
    let payload = serde_json::to_string_pretty(meta)
        .map_err(|e| format!("Не удалось сериализовать метаданные geo: {e}"))?;
    crate::system::write_file_atomic_checked(geo_dir, GEO_META_FILE, payload.as_bytes())?;
    Ok(())
}

/// Returns the unix timestamp of the last geo-database install/update, taking the maximum of
/// `.geo-meta.json`'s `updated_at` and `geosite.dat`'s mtime so a read-only meta file can never
/// trigger endless 10-minute re-downloads.
pub fn geo_last_updated_at(data_dir: &Path) -> Option<u64> {
    let (geo_dir, _) = resolved_geo_dir(data_dir);
    let meta_ts = fs::read_to_string(geo_dir.join(GEO_META_FILE))
        .ok()
        .and_then(|s| serde_json::from_str::<GeoMeta>(&s).ok())
        .map(|m| m.updated_at);
    let dat_ts = fs::metadata(geo_dir.join("geosite.dat"))
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs());
    match (meta_ts, dat_ts) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    }
}

/// Downloads fresh `geoip.dat` and `geosite.dat` for `geo_source` (`"v2fly"` or `"ru-blocked"`),
/// verifies SHA-256 against upstream `.sha256sum`, writes atomically under the geo lock, marks
/// `.geo-meta.json` as `"custom"`, and refreshes [`GeoIndex`].
pub fn update_geo_databases(
    geo_cache: &Mutex<Option<Arc<GeoIndex>>>,
    data_dir: &Path,
    geo_source: &str,
    socks_proxy_url: Option<&str>,
) -> Result<Arc<GeoIndex>, String> {
    let (geoip_url, geoip_sum_url, geosite_url, geosite_sum_url) = match geo_source {
        "ru-blocked" => (
            "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geoip.dat",
            "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geoip.dat.sha256sum",
            "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geosite.dat",
            "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geosite.dat.sha256sum",
        ),
        _ => (
            "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
            "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat.sha256sum",
            "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
            "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat.sha256sum",
        ),
    };

    let mut cfg = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .http_status_as_error(false)
        .max_idle_connections(0)
        .timeout_connect(Some(Duration::from_secs(GEO_CONNECT_TIMEOUT_SECS)))
        .timeout_recv_response(Some(Duration::from_secs(GEO_RESPONSE_TIMEOUT_SECS)))
        .timeout_recv_body(Some(Duration::from_secs(GEO_BODY_TIMEOUT_SECS)));
    if let Some(proxy_url) = socks_proxy_url {
        let proxy = ureq::Proxy::new(proxy_url)
            .map_err(|e| format!("Не удалось настроить SOCKS5 для загрузки geo-баз: {e}"))?;
        cfg = cfg.proxy(Some(proxy));
    } else {
        cfg = cfg.proxy(None);
    }
    let agent: ureq::Agent = cfg.build().into();

    let (geo_dir, is_protected_install) = resolved_geo_dir(data_dir);
    if is_protected_install && !crate::system::is_elevated() {
        return Err(
            "Приложение установлено в защищённую папку — для обновления geo-баз сначала нажмите «Запустить от админа»."
                .to_string(),
        );
    }

    let geoip_bytes = download_verified_dat(&agent, "geoip.dat", geoip_url, geoip_sum_url)?;
    let geosite_bytes = download_verified_dat(&agent, "geosite.dat", geosite_url, geosite_sum_url)?;

    let mut cache_guard = geo_cache.lock().unwrap_or_else(|e| e.into_inner());
    let _fs_guard = geo_fs_lock().lock().unwrap_or_else(|e| e.into_inner());

    // Re-check NTFS reparse points / ACLs under the geo lock to close elevated TOCTOU.
    if is_protected_install
        && geo_dir.exists()
        && (crate::system::autostart::has_reparse_point_in_ancestors(&geo_dir)
            || !crate::system::autostart::is_path_dacl_protected(&geo_dir))
    {
        return Err(
            "Обновление geo-баз заблокировано: папка geo-override имеет небезопасные права доступа или символьную ссылку."
                .to_string(),
        );
    }
    if !is_protected_install
        && crate::system::is_elevated()
        && crate::system::autostart::has_reparse_point_in_data_dir(data_dir)
    {
        return Err(
            "Обновление geo-баз заблокировано: обнаружена символьная ссылка/junction при запуске от администратора."
                .to_string(),
        );
    }

    fs::create_dir_all(&geo_dir).map_err(|e| format!("Не удалось создать папку geo: {e}"))?;

    // Write and fsync BOTH temporary files before renaming either target so disk-full/AV errors
    // cannot leave `geoip.dat` and `geosite.dat` mismatched across sources.
    let pairs = [
        ("geoip.dat", geoip_bytes.as_slice()),
        ("geosite.dat", geosite_bytes.as_slice()),
    ];
    let mut staged: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(2);
    for (filename, bytes) in pairs {
        let tmp = geo_dir.join(format!("{filename}.tmp"));
        let dst = geo_dir.join(filename);
        let write_res: Result<(), String> = (|| {
            let mut f = File::create(&tmp)
                .map_err(|e| format!("Не удалось создать {}: {e}", tmp.display()))?;
            f.write_all(bytes)
                .map_err(|e| format!("Ошибка записи {filename}: {e}"))?;
            f.sync_all()
                .map_err(|e| format!("Ошибка синхронизации {filename}: {e}"))?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp);
            for (prev_tmp, _) in &staged {
                let _ = fs::remove_file(prev_tmp);
            }
            return Err(err);
        }
        staged.push((tmp, dst));
    }
    let mut backed_up: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(2);
    for (tmp, dst) in &staged {
        let prev = geo_dir.join(format!(
            "{}.prev",
            dst.file_name().and_then(|n| n.to_str()).unwrap_or("geo")
        ));
        let _ = fs::remove_file(&prev);
        if dst.exists() {
            if let Err(e) = fs::rename(dst, &prev) {
                // Roll back any already-swapped files and invalidate in-memory cache.
                for (bak, orig) in backed_up.iter().rev() {
                    let _ = fs::rename(bak, orig);
                }
                for (rem_tmp, _) in &staged {
                    let _ = fs::remove_file(rem_tmp);
                }
                *cache_guard = None;
                return Err(format!(
                    "Не удалось подготовить замену {}: {e}",
                    dst.display()
                ));
            }
            backed_up.push((prev.clone(), dst.clone()));
        }
        if let Err(e) = fs::rename(tmp, dst) {
            for (bak, orig) in backed_up.iter().rev() {
                let _ = fs::rename(bak, orig);
            }
            for (rem_tmp, _) in &staged {
                let _ = fs::remove_file(rem_tmp);
            }
            *cache_guard = None;
            return Err(format!("Не удалось заменить {}: {e}", dst.display()));
        }
    }
    for (bak, _) in &backed_up {
        let _ = fs::remove_file(bak);
    }

    // Update the in-memory index BEFORE writing `.geo-meta.json` so a metadata write failure
    // never leaves the cache stale relative to the new `.dat` files already on disk.
    let idx = Arc::new(GeoIndex {
        geosite: parse_geo_dat_codes(&geosite_bytes),
        geoip: parse_geo_dat_codes(&geoip_bytes),
    });
    *cache_guard = Some(Arc::clone(&idx));

    // `.dat` swap and in-memory index already succeeded; a transient `.geo-meta.json` write error
    // (e.g. AV scanner lock) must not fail the update, but log a warning so it isn't silent.
    if let Err(err) = write_geo_meta_atomic(
        &geo_dir,
        &GeoMeta {
            origin: "custom".to_string(),
            source: geo_source.to_string(),
            bundled_version: XRAY_PINNED_VERSION.to_string(),
            updated_at: crate::system::now_unix_secs(),
        },
    ) {
        crate::system::logfile::append_log_line(
            crate::system::now_unix_secs(),
            "WARN",
            &format!("Geo-базы обновлены, но не удалось записать .geo-meta.json: {err}"),
        );
    }

    Ok(idx)
}

fn download_geo_bytes_with_retry(
    agent: &ureq::Agent,
    url: &str,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    crate::system::fetch_https_with_allowed_redirects(
        agent,
        url,
        ALLOWED_GEO_HOSTS,
        max_bytes,
        label,
        None,
    )
}

fn download_verified_dat(
    agent: &ureq::Agent,
    label: &str,
    dat_url: &str,
    sum_url: &str,
) -> Result<Vec<u8>, String> {
    let sum_buf =
        download_geo_bytes_with_retry(agent, sum_url, 4096, &format!("SHA-256 для {label}"))?;
    let sum_text = String::from_utf8_lossy(&sum_buf);
    let expected_hex = sum_text
        .split_whitespace()
        .next()
        .filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()))
        .ok_or_else(|| format!("Некорректный формат .sha256sum для {label}."))?
        .to_ascii_lowercase();

    let bytes = download_geo_bytes_with_retry(agent, dat_url, MAX_GEO_FILE_BYTES, label)?;

    let digest = Sha256::digest(&bytes);
    let actual_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    if actual_hex != expected_hex {
        return Err(format!(
            "Не совпал SHA-256 для {label} (ожидался {expected_hex}, получен {actual_hex})."
        ));
    }
    Ok(bytes)
}

/// Ensures bundled geo `.dat` files are up to date and loads/reuses [`GeoIndex`]
/// under a single lock so concurrent warmup and validation calls never see partial files.
pub fn get_or_load_geo_index(
    geo_cache: &Mutex<Option<Arc<GeoIndex>>>,
    data_dir: &Path,
    resource_dir: Option<&Path>,
) -> Result<(PathBuf, Arc<GeoIndex>), String> {
    let mut cache_guard = geo_cache.lock().unwrap_or_else(|e| e.into_inner());
    let (geo_dir, updated) = ensure_geo_files(data_dir, resource_dir)?;
    if !updated {
        if let Some(cached) = cache_guard.as_ref() {
            return Ok((geo_dir, Arc::clone(cached)));
        }
    }
    let idx = Arc::new(load_geo_index(&geo_dir));
    *cache_guard = Some(Arc::clone(&idx));
    Ok((geo_dir, idx))
}

/// Reads all country/site codes from `<geo_dir>/geosite.dat` and `<geo_dir>/geoip.dat`
/// using the minimal protobuf wire layout (`repeated Entry { string country_code = 1; }`).
pub fn load_geo_index(geo_dir: &Path) -> GeoIndex {
    let geosite = fs::read(geo_dir.join("geosite.dat"))
        .map(|bytes| parse_geo_dat_codes(&bytes))
        .unwrap_or_default();
    let geoip = fs::read(geo_dir.join("geoip.dat"))
        .map(|bytes| parse_geo_dat_codes(&bytes))
        .unwrap_or_default();
    GeoIndex { geosite, geoip }
}

/// Validates every `geosite:*` and `geoip:*` reference in enabled rules of a preset against loaded `.dat` files.
pub fn validate_preset_geo_tags(preset: &RoutingPreset, index: &GeoIndex) -> Vec<GeoTagIssue> {
    let mut issues = Vec::new();
    for rule in &preset.rules {
        if !rule.enabled {
            continue;
        }
        for raw in &rule.domains {
            let trimmed = raw.trim();
            if let Some(rest) = trimmed
                .strip_prefix("geosite:")
                .or_else(|| trimmed.strip_prefix("GEOSITE:"))
            {
                // Strip optional attribute suffix (`geosite:google@cn` -> `google`).
                let code = rest.split('@').next().unwrap_or("").to_ascii_lowercase();
                if !index.geosite.is_empty() && !index.geosite.contains(&code) {
                    issues.push(GeoTagIssue {
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                        tag: trimmed.to_string(),
                    });
                }
            }
        }
        for raw in &rule.ips {
            let trimmed = raw.trim();
            if let Some(rest) = trimmed
                .strip_prefix("geoip:")
                .or_else(|| trimmed.strip_prefix("GEOIP:"))
            {
                let code = rest
                    .trim_start_matches('!')
                    .split('@')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if !index.geoip.is_empty() && !index.geoip.contains(&code) {
                    issues.push(GeoTagIssue {
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                        tag: trimmed.to_string(),
                    });
                }
            }
        }
    }
    issues
}

/// Normalizes a Windows process rule for Xray:
/// converts `\` to `/`, preserves exact case and trailing `/` for folders,
/// and strips `.exe` suffix for bare process names.
pub fn normalize_process_rule(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let slashed = trimmed.replace('\\', "/");
    if slashed.ends_with('/') {
        return Some(slashed);
    }
    if !slashed.contains('/') {
        let stripped = if slashed.len() >= 4
            && slashed.as_bytes()[slashed.len() - 4..].eq_ignore_ascii_case(b".exe")
        {
            &slashed[..slashed.len() - 4]
        } else {
            &slashed
        };
        return (!stripped.is_empty()).then(|| stripped.to_string());
    }
    Some(slashed)
}

fn parse_geo_dat_codes(data: &[u8]) -> HashSet<String> {
    let mut codes = HashSet::new();
    let mut pos = 0;
    while pos < data.len() {
        let Some((tag, next)) = read_varint(data, pos) else {
            break;
        };
        pos = next;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x7) as u8;
        match wire_type {
            2 => {
                let Some((len, start)) = read_varint(data, pos) else {
                    break;
                };
                let Ok(len_usize) = usize::try_from(len) else {
                    break;
                };
                let end = start.saturating_add(len_usize);
                if end > data.len() {
                    break;
                }
                if field_num == 1 {
                    if let Some(code) = extract_entry_country_code(&data[start..end]) {
                        codes.insert(code.to_ascii_lowercase());
                    }
                }
                pos = end;
            }
            _ => {
                let Some(next) = skip_field(data, pos, wire_type) else {
                    break;
                };
                pos = next;
            }
        }
    }
    codes
}

fn extract_entry_country_code(entry: &[u8]) -> Option<String> {
    let mut pos = 0;
    while pos < entry.len() {
        let (tag, next) = read_varint(entry, pos)?;
        pos = next;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x7) as u8;
        if field_num == 1 && wire_type == 2 {
            let (len, start) = read_varint(entry, pos)?;
            let len_usize = usize::try_from(len).ok()?;
            let end = start.checked_add(len_usize)?;
            if end <= entry.len() {
                return std::str::from_utf8(&entry[start..end])
                    .ok()
                    .map(str::to_string);
            }
            return None;
        }
        pos = skip_field(entry, pos, wire_type)?;
    }
    None
}

fn read_varint(data: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut value: u64 = 0;
    let mut shift = 0u32;
    while pos < data.len() && shift < 64 {
        let b = data[pos];
        pos += 1;
        value |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Some((value, pos));
        }
        shift += 7;
    }
    None
}

fn skip_field(data: &[u8], pos: usize, wire_type: u8) -> Option<usize> {
    match wire_type {
        0 => read_varint(data, pos).map(|(_, next)| next),
        1 => pos.checked_add(8).filter(|&end| end <= data.len()),
        2 => {
            let (len, start) = read_varint(data, pos)?;
            let len_usize = usize::try_from(len).ok()?;
            start
                .checked_add(len_usize)
                .filter(|&end| end <= data.len())
        }
        5 => pos.checked_add(4).filter(|&end| end <= data.len()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{RoutingPreset, RoutingRule};

    #[test]
    fn normalizes_process_rules() {
        assert_eq!(
            normalize_process_rule("Discord.exe").as_deref(),
            Some("Discord")
        );
        assert_eq!(
            normalize_process_rule(r"C:\Users\Me\AppData\Local\Discord\").as_deref(),
            Some("C:/Users/Me/AppData/Local/Discord/")
        );
        assert_eq!(normalize_process_rule("   "), None);
    }

    #[test]
    fn reads_real_bundled_geo_dat_and_detects_missing_tags() {
        let res_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources");
        if !res_dir.join("geosite.dat").exists() || !res_dir.join("geoip.dat").exists() {
            return;
        }
        let idx = load_geo_index(&res_dir);
        assert!(idx.geosite.contains("private"));
        assert!(idx.geosite.contains("category-ads-all"));
        assert!(idx.geoip.contains("private"));
        assert!(idx.geoip.contains("ru"));

        let preset = RoutingPreset {
            id: "t".to_string(),
            name: "Test".to_string(),
            description: String::new(),
            builtin: false,
            domain_strategy: "IPIfNonMatch".to_string(),
            default_outbound: "proxy".to_string(),
            rules: vec![RoutingRule {
                id: "r1".to_string(),
                name: "Missing".to_string(),
                action: "proxy".to_string(),
                enabled: true,
                domains: vec![
                    "geosite:private".to_string(),
                    "geosite:definitely-nonexistent-tag".to_string(),
                ],
                ips: vec!["geoip:ru".to_string(), "geoip:zz-nope".to_string()],
                processes: vec![],
            }],
        };

        let issues = validate_preset_geo_tags(&preset, &idx);
        assert_eq!(issues.len(), 2);
        assert_eq!(issues[0].tag, "geosite:definitely-nonexistent-tag");
        assert_eq!(issues[1].tag, "geoip:zz-nope");

        // Disabled rules with missing tags must not block connection.
        let mut disabled_preset = preset;
        disabled_preset.rules[0].enabled = false;
        assert!(validate_preset_geo_tags(&disabled_preset, &idx).is_empty());
    }

    #[test]
    fn updates_geo_files_atomically_when_bundled_version_changes() {
        let root = std::env::temp_dir().join(format!("noctis_geo_ver_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let res = root.join("res");
        let data = root.join("data");
        fs::create_dir_all(&res).unwrap();
        fs::write(res.join("geoip.dat"), b"v1-geoip").unwrap();
        fs::write(res.join("geosite.dat"), b"v1-geosite").unwrap();

        let (geo_dir, updated1) = ensure_geo_files_with_version(&data, Some(&res), "v1").unwrap();
        assert!(updated1);
        assert_eq!(fs::read(geo_dir.join("geoip.dat")).unwrap(), b"v1-geoip");
        assert!(!geo_dir.join("geoip.dat.tmp").exists());

        // Same version -> no redundant copy.
        let (_, updated2) = ensure_geo_files_with_version(&data, Some(&res), "v1").unwrap();
        assert!(!updated2);

        // New bundled version with updated content -> atomically refreshed even without newer mtime.
        fs::write(res.join("geoip.dat"), b"v2-geoip-updated").unwrap();
        let (_, updated3) = ensure_geo_files_with_version(&data, Some(&res), "v2").unwrap();
        assert!(updated3);
        assert_eq!(
            fs::read(geo_dir.join("geoip.dat")).unwrap(),
            b"v2-geoip-updated"
        );

        // User-downloaded custom geo databases must NOT be overwritten when bundled version advances.
        write_geo_meta_atomic(
            &geo_dir,
            &GeoMeta {
                origin: "custom".to_string(),
                source: "ru-blocked".to_string(),
                bundled_version: "v2".to_string(),
                updated_at: 100,
            },
        )
        .unwrap();
        fs::write(geo_dir.join("geoip.dat"), b"custom-user-geoip").unwrap();
        fs::write(res.join("geoip.dat"), b"v3-bundled").unwrap();
        let (_, updated4) = ensure_geo_files_with_version(&data, Some(&res), "v3").unwrap();
        assert!(!updated4);
        assert_eq!(
            fs::read(geo_dir.join("geoip.dat")).unwrap(),
            b"custom-user-geoip"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn handles_malformed_truncated_protobuf_and_case_insensitive_exe() {
        assert_eq!(
            normalize_process_rule("Discord.Exe"),
            Some("Discord".to_string())
        );
        assert_eq!(normalize_process_rule("app.ExE"), Some("app".to_string()));

        // Overlong varint, truncated length-delimited field, unknown wire type (7), invalid UTF-8:
        // parser must terminate cleanly without panicking or OOMing.
        assert!(parse_geo_dat_codes(&[0xFF; 20]).is_empty());
        assert!(parse_geo_dat_codes(&[0x0A, 0xFF, 0xFF, 0xFF, 0x01, b'x']).is_empty());
        assert!(parse_geo_dat_codes(&[0x0F, 0x01, 0x02]).is_empty());
        assert!(parse_geo_dat_codes(&[0x0A, 0x04, 0x0A, 0x02, 0xFF, 0xFE]).is_empty());
    }
}
