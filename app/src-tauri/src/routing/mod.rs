use serde::Serialize;
use std::{
    collections::HashSet,
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
};

use crate::{store::RoutingPreset, XRAY_PINNED_VERSION};

const BUNDLED_VERSION_MARKER: &str = ".bundled-version";

fn geo_fs_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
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

fn ensure_geo_files_with_version(
    data_dir: &Path,
    resource_dir: Option<&Path>,
    bundled_version: &str,
) -> Result<(PathBuf, bool), String> {
    let geo_dir = data_dir.join("geo");
    fs::create_dir_all(&geo_dir).map_err(|e| format!("Не удалось создать папку geo: {e}"))?;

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

    let marker_path = geo_dir.join(BUNDLED_VERSION_MARKER);
    let current_marker = fs::read_to_string(&marker_path)
        .ok()
        .map(|s| s.trim().to_string());
    let version_changed = current_marker.as_deref() != Some(bundled_version);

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

        let tmp = geo_dir.join(format!("{filename}.tmp"));
        fs::copy(&src, &tmp)
            .map_err(|e| format!("Не удалось скопировать {filename} в {}: {e}", tmp.display()))?;
        if let Ok(f) = File::open(&tmp) {
            let _ = f.sync_all();
        }
        fs::rename(&tmp, &dst)
            .map_err(|e| format!("Не удалось обновить {filename} в {}: {e}", dst.display()))?;
        updated = true;
    }

    if all_present && version_changed {
        let tmp_marker = geo_dir.join(format!("{BUNDLED_VERSION_MARKER}.tmp"));
        if let Ok(mut f) = File::create(&tmp_marker) {
            if f.write_all(bundled_version.as_bytes()).is_ok() && f.sync_all().is_ok() {
                let _ = fs::rename(&tmp_marker, &marker_path);
            }
        }
    }

    Ok((geo_dir, updated))
}

/// Ensures bundled geo `.dat` files are up to date and loads/reuses [`GeoIndex`]
/// under a single lock so concurrent warmup and validation calls never see partial files.
pub fn get_or_load_geo_index(
    geo_cache: &Mutex<Option<GeoIndex>>,
    data_dir: &Path,
    resource_dir: Option<&Path>,
) -> Result<(PathBuf, GeoIndex), String> {
    let mut cache_guard = geo_cache.lock().unwrap_or_else(|e| e.into_inner());
    let (geo_dir, updated) = ensure_geo_files(data_dir, resource_dir)?;
    if !updated {
        if let Some(cached) = cache_guard.as_ref() {
            return Ok((geo_dir, cached.clone()));
        }
    }
    let idx = load_geo_index(&geo_dir);
    *cache_guard = Some(idx.clone());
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

/// Validates every `geosite:*` and `geoip:*` reference in a preset against loaded `.dat` files.
pub fn validate_preset_geo_tags(preset: &RoutingPreset, index: &GeoIndex) -> Vec<GeoTagIssue> {
    let mut issues = Vec::new();
    for rule in &preset.rules {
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
        let stripped = slashed
            .strip_suffix(".exe")
            .or_else(|| slashed.strip_suffix(".EXE"))
            .unwrap_or(&slashed);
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
                let end = start.saturating_add(len as usize);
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
            let end = start.checked_add(len as usize)?;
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
            start
                .checked_add(len as usize)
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

        let _ = fs::remove_dir_all(&root);
    }
}
