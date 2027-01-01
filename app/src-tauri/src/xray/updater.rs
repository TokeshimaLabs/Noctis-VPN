use flate2::{read::DeflateDecoder, Crc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    cmp::Ordering,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering as AtomicOrdering},
        Mutex, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard,
    },
    thread,
    time::{Duration, Instant, SystemTime},
};
use url::Url;

use crate::{
    routing::ensure_geo_files,
    store::{Preferences, RoutingPreset, ServerProfile},
    system::{
        autostart::{
            has_reparse_point_in_ancestors, has_reparse_point_in_data_dir,
            is_exe_base_dacl_protected, is_path_dacl_protected,
        },
        is_elevated, now_unix_secs, random_hex_128, JobGuard,
    },
    xray::{
        config::{build_delay_probe_config, build_xray_config_for_version},
        parser::parse_single_uri,
        runner::resolve_bundled_xray_binary,
    },
    XRAY_PINNED_VERSION,
};

const XRAY_RELEASES_API_URL: &str = "https://api.github.com/repos/XTLS/Xray-core/releases/latest";
const XRAY_DOWNLOAD_PREFIX: &str = "https://github.com/XTLS/Xray-core/releases/download/";
const XRAY_ZIP_ASSET: &str = "Xray-windows-64.zip";
const XRAY_DGST_ASSET: &str = "Xray-windows-64.zip.dgst";
const XRAY_META_FILE: &str = ".xray-meta.json";
const MAX_DGST_BYTES: usize = 64 * 1024;
const MAX_XRAY_ZIP_BYTES: usize = 100 * 1024 * 1024;
const MAX_EXTRACTED_FILE_BYTES: usize = 120 * 1024 * 1024;
const XRAY_CONNECT_TIMEOUT_SECS: u64 = 15;
const XRAY_RESPONSE_TIMEOUT_SECS: u64 = 30;
const XRAY_BODY_TIMEOUT_SECS: u64 = 180;
const XRAY_CHECK_TIMEOUT_SECS: u64 = 15;

#[cfg(windows)]
use crate::system::CREATE_NO_WINDOW;

static XRAY_UPDATE_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
static PROBE_CANCEL_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Fail-fast RAII guard preventing concurrent Xray update/reset commands without blocking
/// on long network downloads inside a lock.
pub struct XrayUpdateBusyGuard;

impl Drop for XrayUpdateBusyGuard {
    fn drop(&mut self) {
        XRAY_UPDATE_IN_PROGRESS.store(false, AtomicOrdering::Release);
    }
}

pub fn acquire_xray_update_guard() -> Result<XrayUpdateBusyGuard, String> {
    if XRAY_UPDATE_IN_PROGRESS
        .compare_exchange(false, true, AtomicOrdering::AcqRel, AtomicOrdering::Acquire)
        .is_err()
    {
        return Err("Операция обновления или сброса ядра Xray-core уже выполняется.".to_string());
    }
    Ok(XrayUpdateBusyGuard)
}

fn xray_fs_lock() -> &'static RwLock<()> {
    static LOCK: OnceLock<RwLock<()>> = OnceLock::new();
    LOCK.get_or_init(|| RwLock::new(()))
}

pub fn is_probe_cancel_requested() -> bool {
    PROBE_CANCEL_REQUESTED.load(AtomicOrdering::Acquire)
}

pub fn is_xray_update_in_progress() -> bool {
    XRAY_UPDATE_IN_PROGRESS.load(AtomicOrdering::Acquire)
}

pub struct ProbeXrayReadGuard(#[allow(dead_code)] RwLockReadGuard<'static, ()>);

/// Acquires shared access to the active Xray binary for temporary `probe_real_delays` processes.
/// Returns `None` if a core swap/reset is already cancelling active probes.
pub fn acquire_probe_xray_read_guard() -> Option<ProbeXrayReadGuard> {
    if is_probe_cancel_requested() {
        return None;
    }
    let guard = xray_fs_lock().read().unwrap_or_else(|e| e.into_inner());
    if is_probe_cancel_requested() {
        return None;
    }
    Some(ProbeXrayReadGuard(guard))
}

struct XrayFsWriteGuard(#[allow(dead_code)] RwLockWriteGuard<'static, ()>);

impl XrayFsWriteGuard {
    fn acquire() -> Self {
        PROBE_CANCEL_REQUESTED.store(true, AtomicOrdering::Release);
        let guard = xray_fs_lock().write().unwrap_or_else(|e| e.into_inner());
        Self(guard)
    }
}

impl Drop for XrayFsWriteGuard {
    fn drop(&mut self) {
        PROBE_CANCEL_REQUESTED.store(false, AtomicOrdering::Release);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct XrayMeta {
    version: String,
    sha256: String,
    #[serde(default)]
    xray_sha256: Option<String>,
    #[serde(default)]
    wintun_sha256: Option<String>,
    updated_at: u64,
}

#[derive(Debug, Clone)]
pub struct ResolvedXray {
    pub binary_path: PathBuf,
    pub version: String,
    pub is_custom: bool,
}

#[derive(Debug)]
pub struct StagedXrayInstall {
    pub version: String,
    pub sha256: String,
    pub xray_sha256: String,
    pub wintun_sha256: String,
    pub target_dir: PathBuf,
    pub staging_dir: PathBuf,
    pub is_protected_install: bool,
}

impl Drop for StagedXrayInstall {
    fn drop(&mut self) {
        if self.staging_dir.exists() {
            let _ = fs::remove_dir_all(&self.staging_dir);
        }
    }
}

#[derive(Debug, Clone)]
pub struct PreviousXrayBackup {
    target_dir: PathBuf,
    had_prev_override: bool,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

/// Parses numeric version components from `v26.11.9` / `26.12.22`.
pub fn parse_xray_version(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let mut parts = trimmed.split('.');
    let a = parts.next()?.parse::<u64>().ok()?;
    let b = parts.next()?.parse::<u64>().ok()?;
    let c = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((a, b, c))
}

pub fn compare_xray_versions(a: &str, b: &str) -> Option<Ordering> {
    Some(parse_xray_version(a)?.cmp(&parse_xray_version(b)?))
}

fn override_core_dir(data_dir: &Path) -> (PathBuf, bool) {
    if let Ok(exe) = std::env::current_exe() {
        // Check `exe` + `install_dir` DACL (independent of `core-override\*`) so a weakened
        // override ACL or custom Admin-protected install outside Program Files can NEVER fall back
        // to user-writable `%APPDATA%\Noctis\core`.
        if is_exe_base_dacl_protected(&exe) {
            if let Some(install_dir) = exe.parent() {
                return (install_dir.join("core-override"), true);
            }
        }
    }
    (data_dir.join("core"), false)
}

const ALLOWED_XRAY_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let digest = h.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn file_sha256_hex(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    Some(sha256_hex(&bytes))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OverrideCacheKey {
    dir: PathBuf,
    is_protected_install: bool,
    xray_stamp: (u64, Option<SystemTime>),
    wintun_stamp: (u64, Option<SystemTime>),
    meta_stamp: (u64, Option<SystemTime>),
}

fn file_stamp(path: &Path) -> Option<(u64, Option<SystemTime>)> {
    let meta = fs::metadata(path).ok()?;
    Some((meta.len(), meta.modified().ok()))
}

type OverrideCacheEntry = (OverrideCacheKey, Option<ResolvedXray>);

fn override_verify_cache() -> &'static Mutex<Option<OverrideCacheEntry>> {
    static CACHE: OnceLock<Mutex<Option<OverrideCacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

fn invalidate_override_cache() {
    *override_verify_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = None;
}

fn cleanup_stale_staging_dirs(target_dir: &Path) {
    let Ok(entries) = fs::read_dir(target_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if !name.starts_with(".staging-") {
            continue;
        }
        if has_reparse_point_in_ancestors(&path) {
            continue;
        }
        if path.is_dir() {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

fn is_override_trustworthy(dir: &Path, data_dir: &Path, is_protected_install: bool) -> bool {
    let xray = dir.join("xray.exe");
    let wintun = dir.join("wintun.dll");
    if !xray.exists() || !wintun.exists() {
        return false;
    }
    if has_reparse_point_in_ancestors(&xray) || has_reparse_point_in_ancestors(&wintun) {
        return false;
    }
    if is_protected_install {
        if !is_path_dacl_protected(dir)
            || !is_path_dacl_protected(&xray)
            || !is_path_dacl_protected(&wintun)
        {
            return false;
        }
    } else if has_reparse_point_in_data_dir(data_dir) {
        // Per-user / Portable installs already run noctis.exe from a user-writable folder;
        // still block NTFS junctions/symlinks in data_dir even when running elevated (TUN).
        return false;
    }
    true
}

/// Validates elevation, ACL, and reparse-point preconditions BEFORE stopping a live VPN session.
pub fn preflight_modify_xray_core(
    data_dir: &Path,
    action_genitive: &str,
) -> Result<(PathBuf, bool), String> {
    preflight_modify_xray_core_with_elevation(data_dir, action_genitive, is_elevated())
}

fn preflight_modify_xray_core_with_elevation(
    data_dir: &Path,
    action_genitive: &str,
    elevated: bool,
) -> Result<(PathBuf, bool), String> {
    let (target_dir, is_protected_install) = override_core_dir(data_dir);
    if is_protected_install && !elevated {
        return Err(format!(
            "Приложение установлено в защищённую папку — для {action_genitive} ядра Xray-core сначала нажмите «Запустить от админа»."
        ));
    }
    if is_protected_install
        && target_dir.exists()
        && (has_reparse_point_in_ancestors(&target_dir) || !is_path_dacl_protected(&target_dir))
    {
        return Err(format!(
            "Операция {action_genitive} ядра заблокирована: папка core-override имеет небезопасные права доступа или символьную ссылку."
        ));
    }
    if !is_protected_install
        && (has_reparse_point_in_data_dir(data_dir)
            || (target_dir.exists() && has_reparse_point_in_ancestors(&target_dir)))
    {
        return Err(format!(
            "Операция {action_genitive} ядра заблокирована: в папке данных обнаружена символьная ссылка или NTFS junction."
        ));
    }
    Ok((target_dir, is_protected_install))
}

/// Resolves the active `xray.exe` binary and its version: uses a verified updated override only
/// when it is strictly newer than the bundled `XRAY_PINNED_VERSION`, passes ACL/reparse checks,
/// and matches recorded per-file SHA-256 digests when present; otherwise falls back to bundled.
pub fn resolve_active_xray(data_dir: &Path) -> Result<ResolvedXray, String> {
    let (dir, is_protected_install) = override_core_dir(data_dir);
    let xray_path = dir.join("xray.exe");
    let wintun_path = dir.join("wintun.dll");
    let meta_path = dir.join(XRAY_META_FILE);
    if is_override_trustworthy(&dir, data_dir, is_protected_install) {
        let cache_key = file_stamp(&xray_path)
            .zip(file_stamp(&wintun_path))
            .zip(file_stamp(&meta_path))
            .map(
                |((xray_stamp, wintun_stamp), meta_stamp)| OverrideCacheKey {
                    dir: dir.clone(),
                    is_protected_install,
                    xray_stamp,
                    wintun_stamp,
                    meta_stamp,
                },
            );
        if let Some(ref key) = cache_key {
            if let Some((cached_key, cached_opt)) = override_verify_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
            {
                if cached_key == key {
                    if let Some(resolved) = cached_opt {
                        return Ok(resolved.clone());
                    }
                    return Ok(ResolvedXray {
                        binary_path: resolve_bundled_xray_binary()?,
                        version: XRAY_PINNED_VERSION.to_string(),
                        is_custom: false,
                    });
                }
            }
        }
        let mut verified_override: Option<ResolvedXray> = None;
        if let Ok(raw) = fs::read_to_string(&meta_path) {
            if let Ok(meta) = serde_json::from_str::<XrayMeta>(&raw) {
                // Compare version BEFORE hashing ~30 MB of override binaries so stale overrides
                // (after an app update ships a newer bundled core) never re-hash on every call.
                let is_newer = compare_xray_versions(&meta.version, XRAY_PINNED_VERSION)
                    == Some(Ordering::Greater);
                if is_newer {
                    let hashes_ok = meta
                        .xray_sha256
                        .as_deref()
                        .is_none_or(|exp| file_sha256_hex(&xray_path).as_deref() == Some(exp))
                        && meta.wintun_sha256.as_deref().is_none_or(|exp| {
                            file_sha256_hex(&wintun_path).as_deref() == Some(exp)
                        });
                    if hashes_ok {
                        verified_override = Some(ResolvedXray {
                            binary_path: xray_path,
                            version: meta.version,
                            is_custom: true,
                        });
                    }
                }
            }
        }
        if let Some(key) = cache_key {
            *override_verify_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some((key, verified_override.clone()));
        }
        if let Some(resolved) = verified_override {
            return Ok(resolved);
        }
    }

    Ok(ResolvedXray {
        binary_path: resolve_bundled_xray_binary()?,
        version: XRAY_PINNED_VERSION.to_string(),
        is_custom: false,
    })
}

/// Parses the 64-char SHA-256 hex digest from an official XTLS/Xray-core `.dgst` file
/// (`SHA2-256= <hex>` or `SHA256= <hex>`).
pub fn parse_xray_dgst_sha256(dgst_text: &str) -> Option<String> {
    for line in dgst_text.lines() {
        let trimmed = line.trim();
        let Some((label, value)) = trimmed.split_once('=') else {
            continue;
        };
        let norm_label = label.trim().to_ascii_uppercase();
        if norm_label == "SHA2-256" || norm_label == "SHA256" {
            let hex = value.trim().to_ascii_lowercase();
            if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(hex);
            }
        }
    }
    None
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(data);
    crc.sum()
}

/// Extracts an exact top-level file (`xray.exe` or `wintun.dll`) from a ZIP archive in memory,
/// verifying Central Directory headers, method (Stored/Deflate), decompressed size cap, and CRC-32.
/// Immune to zip-slip because only exact bare filenames without path separators are matched.
pub fn extract_zip_entry(zip_bytes: &[u8], wanted_name: &str) -> Result<Vec<u8>, String> {
    const EOCD_SIG: u32 = 0x0605_4b50;
    const CD_SIG: u32 = 0x0201_4b50;
    const LFH_SIG: u32 = 0x0403_4b50;

    if zip_bytes.len() < 22 {
        return Err("Архив Xray-core повреждён (слишком короткий).".to_string());
    }
    let min_eocd = zip_bytes.len().saturating_sub(22 + 65535);
    let mut eocd_off = None;
    let mut pos = zip_bytes.len() - 22;
    loop {
        if read_u32_le(zip_bytes, pos) == Some(EOCD_SIG) {
            let comment_len = read_u16_le(zip_bytes, pos + 20).unwrap_or(0) as usize;
            if pos + 22 + comment_len == zip_bytes.len() {
                eocd_off = Some(pos);
                break;
            }
        }
        if pos == min_eocd {
            break;
        }
        pos -= 1;
    }
    let eocd = eocd_off.ok_or_else(|| "В архиве Xray-core не найден заголовок ZIP.".to_string())?;
    let total_entries = read_u16_le(zip_bytes, eocd + 10).unwrap_or(0) as usize;
    let cd_size = read_u32_le(zip_bytes, eocd + 12).unwrap_or(0) as usize;
    let cd_offset = read_u32_le(zip_bytes, eocd + 16).unwrap_or(0) as usize;
    let cd_end = cd_offset
        .checked_add(cd_size)
        .filter(|&end| end <= zip_bytes.len())
        .ok_or_else(|| "Повреждённый каталог архива Xray-core.".to_string())?;

    let mut cursor = cd_offset;
    for _ in 0..total_entries {
        if cursor + 46 > cd_end || read_u32_le(zip_bytes, cursor) != Some(CD_SIG) {
            return Err("Некорректная запись каталога в архиве Xray-core.".to_string());
        }
        let method = read_u16_le(zip_bytes, cursor + 10).unwrap_or(u16::MAX);
        let expected_crc = read_u32_le(zip_bytes, cursor + 16).unwrap_or(0);
        let comp_size = read_u32_le(zip_bytes, cursor + 20).unwrap_or(0) as usize;
        let uncomp_size = read_u32_le(zip_bytes, cursor + 24).unwrap_or(0) as usize;
        let name_len = read_u16_le(zip_bytes, cursor + 28).unwrap_or(0) as usize;
        let extra_len = read_u16_le(zip_bytes, cursor + 30).unwrap_or(0) as usize;
        let comment_len = read_u16_le(zip_bytes, cursor + 32).unwrap_or(0) as usize;
        let local_off = read_u32_le(zip_bytes, cursor + 42).unwrap_or(0) as usize;

        let name_start = cursor + 46;
        let name_end = name_start
            .checked_add(name_len)
            .filter(|&end| end <= cd_end)
            .ok_or_else(|| "Повреждённое имя файла в архиве Xray-core.".to_string())?;
        let name = std::str::from_utf8(&zip_bytes[name_start..name_end]).unwrap_or("");
        cursor = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .filter(|&end| end <= cd_end)
            .ok_or_else(|| "Повреждённое смещение записи ZIP.".to_string())?;

        // Match only exact top-level file name (never paths containing `/` or `\`).
        if name.contains('/') || name.contains('\\') || !name.eq_ignore_ascii_case(wanted_name) {
            continue;
        }
        if uncomp_size > MAX_EXTRACTED_FILE_BYTES {
            return Err(format!(
                "Файл {wanted_name} в архиве превышает лимит размера ({} МБ).",
                MAX_EXTRACTED_FILE_BYTES / (1024 * 1024)
            ));
        }

        if local_off + 30 > zip_bytes.len() || read_u32_le(zip_bytes, local_off) != Some(LFH_SIG) {
            return Err(format!("Повреждённый локальный заголовок {wanted_name}."));
        }
        let lfh_name_len = read_u16_le(zip_bytes, local_off + 26).unwrap_or(0) as usize;
        let lfh_extra_len = read_u16_le(zip_bytes, local_off + 28).unwrap_or(0) as usize;
        let data_start = local_off
            .checked_add(30)
            .and_then(|v| v.checked_add(lfh_name_len))
            .and_then(|v| v.checked_add(lfh_extra_len))
            .ok_or_else(|| "Переполнение смещения ZIP.".to_string())?;
        let data_end = data_start
            .checked_add(comp_size)
            .filter(|&end| end <= zip_bytes.len())
            .ok_or_else(|| format!("Усечённые данные файла {wanted_name} в архиве."))?;
        let comp_slice = &zip_bytes[data_start..data_end];

        let out = match method {
            0 => {
                if comp_slice.len() > MAX_EXTRACTED_FILE_BYTES {
                    return Err(format!("Файл {wanted_name} превышает лимит размера."));
                }
                comp_slice.to_vec()
            }
            8 => {
                let mut decoder = DeflateDecoder::new(comp_slice);
                let mut buf = Vec::with_capacity(uncomp_size.min(16 * 1024 * 1024));
                decoder
                    .by_ref()
                    .take((MAX_EXTRACTED_FILE_BYTES + 1) as u64)
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("Ошибка распаковки {wanted_name}: {e}"))?;
                if buf.len() > MAX_EXTRACTED_FILE_BYTES {
                    return Err(format!(
                        "Распакованный файл {wanted_name} превышает лимит размера."
                    ));
                }
                buf
            }
            other => {
                return Err(format!(
                    "Неподдерживаемый метод сжатия ZIP ({other}) для {wanted_name}."
                ));
            }
        };

        if out.len() != uncomp_size || crc32_ieee(&out) != expected_crc {
            return Err(format!(
                "Несовпадение контрольной суммы CRC-32 для {wanted_name} в архиве."
            ));
        }
        return Ok(out);
    }

    Err(format!(
        "В архиве {XRAY_ZIP_ASSET} отсутствует обязательный файл {wanted_name}."
    ))
}

fn wait_child_with_timeout(
    mut child: std::process::Child,
    stdin_payload: Option<Vec<u8>>,
    timeout: Duration,
    label: &str,
) -> Result<std::process::Output, String> {
    let deadline = Instant::now() + timeout;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let out_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stdout_pipe {
            let _ = r.take(256 * 1024).read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stderr_pipe {
            let _ = r.take(256 * 1024).read_to_end(&mut buf);
        }
        buf
    });
    // Write stdin on a separate thread AFTER stdout/stderr drain threads are running and the
    // deadline is started so a stuck or verbose child can never block or bypass the timeout.
    let stdin_handle = child.stdin.take().map(|mut stdin| {
        thread::spawn(move || {
            if let Some(payload) = stdin_payload {
                let _ = stdin.write_all(&payload);
            }
        })
    });

    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stdin_handle {
                        let _ = h.join();
                    }
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err(format!(
                        "Превышен таймаут ожидания ({} с) при проверке нового ядра ({label}).",
                        timeout.as_secs()
                    ));
                }
                thread::sleep(Duration::from_millis(40));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stdin_handle {
                    let _ = h.join();
                }
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(format!("Ошибка ожидания проверки нового ядра: {e}"));
            }
        }
    };

    if let Some(h) = stdin_handle {
        let _ = h.join();
    }
    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

pub(crate) fn harden_xray_command(cmd: &mut Command, xray_bin: &Path) {
    if let Some(bin_dir) = xray_bin.parent() {
        cmd.current_dir(bin_dir);
    }
    for var in [
        "XRAY_BROWSER_DIALER",
        "XRAY_LOCATION_CERT",
        "XRAY_LOCATION_CONFIG",
        "XRAY_LOCATION_CONFDIR",
        "XRAY_CONF_GEOLOADER",
        "SSLKEYLOGFILE",
    ] {
        cmd.env_remove(var);
    }
}

fn run_xray_config_test(xray_bin: &Path, geo_dir: &Path, config_json: &str) -> Result<(), String> {
    let job = JobGuard::new()?;
    let mut cmd = Command::new(xray_bin);
    harden_xray_command(&mut cmd, xray_bin);
    cmd.args(["run", "-test", "-c", "stdin:"])
        .env("XRAY_LOCATION_ASSET", geo_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Не удалось запустить новое ядро для проверки: {e}"))?;
    if let Err(err) = job.assign(&child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }
    let out = wait_child_with_timeout(
        child,
        Some(config_json.as_bytes().to_vec()),
        Duration::from_secs(XRAY_CHECK_TIMEOUT_SECS),
        "run -test",
    )?;
    drop(job);
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let detail = stderr
            .lines()
            .chain(stdout.lines())
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("неизвестная ошибка")
            .trim();
        return Err(detail.to_string());
    }
    Ok(())
}

/// Verifies a staged `xray.exe` binary before activating it:
/// 1. Confirms `xray.exe version` exits cleanly and matches `expected_version` as an exact token.
/// 2. Runs `xray.exe run -test` on Noctis's standard System Proxy, TUN+FakeIP+Fragment,
///    all 4 protocols, Real Delay probe, and the user's actual active server/preset (if present).
pub fn verify_staged_xray(
    staged_xray: &Path,
    expected_version: &str,
    geo_dir: &Path,
    active_user_ctx: Option<(&Preferences, &ServerProfile, &RoutingPreset)>,
) -> Result<(), String> {
    let ver_job = JobGuard::new()?;
    let mut ver_cmd = Command::new(staged_xray);
    harden_xray_command(&mut ver_cmd, staged_xray);
    ver_cmd
        .arg("version")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        ver_cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut ver_child = ver_cmd
        .spawn()
        .map_err(|e| format!("Не удалось проверить версию нового ядра: {e}"))?;
    if let Err(err) = ver_job.assign(&ver_child) {
        let _ = ver_child.kill();
        let _ = ver_child.wait();
        return Err(err);
    }
    let ver_out = wait_child_with_timeout(
        ver_child,
        None,
        Duration::from_secs(XRAY_CHECK_TIMEOUT_SECS),
        "version",
    )?;
    drop(ver_job);
    if !ver_out.status.success() {
        return Err(format!(
            "Новое ядро завершилось с ошибкой при проверке версии ({}).",
            ver_out.status
        ));
    }
    let ver_text = String::from_utf8_lossy(&ver_out.stdout);
    let bare_ver = expected_version.trim_start_matches(['v', 'V']);
    let first_line = ver_text.lines().next().unwrap_or("").trim();
    let mut tokens = first_line.split_whitespace();
    let ver_matches = tokens.next() == Some("Xray") && tokens.next() == Some(bare_ver);
    if !ver_matches {
        return Err(format!(
            "Версия скачанного бинарника не совпадает с релизом {expected_version}: {first_line}"
        ));
    }

    let sample_vless = parse_single_uri(
        "vless://11111111-1111-1111-1111-111111111111@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01ab&type=tcp#SmokeVLESS",
    )?;
    let sample_vmess = parse_single_uri(
        "vmess://11111111-1111-1111-1111-111111111111@example.com:443?type=ws&security=tls&sni=example.com&host=example.com&path=%2Fws#SmokeVMess",
    )?;
    let sample_trojan = parse_single_uri(
        "trojan://smoke-pass@example.com:443?type=grpc&security=tls&sni=example.com&serviceName=grpc#SmokeTrojan",
    )?;
    let sample_ss = parse_single_uri("ss://aes-256-gcm:smoke-pass@example.com:8388#SmokeSS")?;

    let sys_prefs = Preferences::default();
    let sys_preset = sys_prefs
        .active_preset()
        .cloned()
        .ok_or_else(|| "Не найден встроенный пресет для проверки ядра.".to_string())?;
    let sys_cfg = build_xray_config_for_version(
        &sys_prefs,
        &sample_vless,
        &sys_preset,
        19401,
        None,
        Some((19408, "smoke-hp")),
        Some(expected_version),
    )?;

    let mut tun_prefs = Preferences {
        proxy_mode: "tun".to_string(),
        tls_fragment: true,
        ..Default::default()
    };
    tun_prefs.dns.fake_ip = true;
    let tun_cfg = build_xray_config_for_version(
        &tun_prefs,
        &sample_vless,
        &sys_preset,
        19402,
        None,
        None,
        Some(expected_version),
    )?;

    let mux_prefs = Preferences {
        mux_enabled: true,
        ..Default::default()
    };
    let vmess_mux_cfg = build_xray_config_for_version(
        &mux_prefs,
        &sample_vmess,
        &sys_preset,
        19405,
        None,
        None,
        Some(expected_version),
    )?;
    let trojan_cfg = build_xray_config_for_version(
        &mux_prefs,
        &sample_trojan,
        &sys_preset,
        19406,
        None,
        None,
        Some(expected_version),
    )?;
    let ss_cfg = build_xray_config_for_version(
        &sys_prefs,
        &sample_ss,
        &sys_preset,
        19407,
        None,
        None,
        Some(expected_version),
    )?;

    let (probe_cfg, _) = build_delay_probe_config(
        &[sample_vless, sample_vmess, sample_trojan, sample_ss],
        19403,
        "smoke-pass",
        Some("77.88.8.8"),
    );

    let mut checks: Vec<(&str, String)> = vec![
        ("System Proxy (VLESS)", sys_cfg.to_string()),
        ("TUN + FakeIP + Fragment", tun_cfg.to_string()),
        ("VMess + WS + Mux", vmess_mux_cfg.to_string()),
        ("Trojan + gRPC", trojan_cfg.to_string()),
        ("Shadowsocks", ss_cfg.to_string()),
        ("Real Delay Probe", probe_cfg.to_string()),
    ];

    if let Some((prefs, srv, preset)) = active_user_ctx {
        if let Ok(user_cfg) = build_xray_config_for_version(
            prefs,
            srv,
            preset,
            19404,
            None,
            None,
            Some(expected_version),
        ) {
            checks.push(("текущий профиль и пресет", user_cfg.to_string()));
        }
    }

    for (label, cfg_json) in checks {
        if let Err(detail) = run_xray_config_test(staged_xray, geo_dir, &cfg_json) {
            return Err(format!(
                "Новое ядро Xray-core {expected_version} несовместимо с конфигом Noctis ({label}): {detail}. Обновление отменено — текущее ядро не затронуто."
            ));
        }
    }

    Ok(())
}

fn build_http_agent(socks_proxy_url: Option<&str>) -> Result<ureq::Agent, String> {
    let mut cfg = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .http_status_as_error(false)
        // Disable keep-alive pooling so GitHub / Azure CDN redirect sockets are never reused
        // after remote close without TLS close_notify ("peer disconnected").
        .max_idle_connections(0)
        .timeout_connect(Some(Duration::from_secs(XRAY_CONNECT_TIMEOUT_SECS)))
        .timeout_recv_response(Some(Duration::from_secs(XRAY_RESPONSE_TIMEOUT_SECS)))
        .timeout_recv_body(Some(Duration::from_secs(XRAY_BODY_TIMEOUT_SECS)));
    if let Some(proxy_url) = socks_proxy_url {
        let proxy = ureq::Proxy::new(proxy_url)
            .map_err(|e| format!("Не удалось настроить SOCKS5 для загрузки Xray-core: {e}"))?;
        cfg = cfg.proxy(Some(proxy));
    } else {
        cfg = cfg.proxy(None);
    }
    Ok(cfg.build().into())
}

fn download_bytes(
    agent: &ureq::Agent,
    url: &str,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    let parsed = Url::parse(url).map_err(|_| format!("Некорректный URL загрузки {label}."))?;
    let normalized = parsed.as_str();
    if parsed.scheme() != "https"
        || (!normalized.starts_with(XRAY_DOWNLOAD_PREFIX) && normalized != XRAY_RELEASES_API_URL)
    {
        return Err(format!(
            "Заблокирован неожиданный URL загрузки {label} (допустим только официальный репозиторий XTLS/Xray-core)."
        ));
    }
    crate::system::fetch_https_with_allowed_redirects(
        agent,
        normalized,
        ALLOWED_XRAY_HOSTS,
        max_bytes,
        label,
        Some("application/vnd.github+json"),
    )
}

fn rename_with_retry(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut last_err = None;
    for attempt in 0..5 {
        match fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if attempt < 4 {
                    thread::sleep(Duration::from_millis(80 * (attempt + 1) as u64));
                }
            }
        }
    }
    Err(last_err.unwrap())
}

fn remove_file_with_retry(path: &Path) -> std::io::Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let mut last_err = None;
    for attempt in 0..5 {
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if attempt < 4 {
                    thread::sleep(Duration::from_millis(80 * (attempt + 1) as u64));
                }
            }
        }
    }
    Err(last_err.unwrap())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct XrayCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub is_custom: bool,
    pub pinned_version: String,
    pub can_install: bool,
    pub needs_elevation: bool,
    pub message: String,
}

fn fetch_latest_xray_release(agent: &ureq::Agent) -> Result<(GithubRelease, String), String> {
    let release_bytes = download_bytes(
        agent,
        XRAY_RELEASES_API_URL,
        512 * 1024,
        "метаданные релиза Xray-core",
    )?;
    let release: GithubRelease = serde_json::from_slice(&release_bytes)
        .map_err(|e| format!("Некорректный ответ GitHub API для Xray-core: {e}"))?;
    if release.draft || release.prerelease {
        return Err(
            "Последний релиз Xray-core помечен как черновик/pre-release и пропущен.".to_string(),
        );
    }
    let latest_tag = release.tag_name.trim().to_string();
    if parse_xray_version(&latest_tag).is_none() {
        return Err(format!(
            "Нераспознанный формат версии релиза Xray-core: «{latest_tag}»."
        ));
    }
    Ok((release, latest_tag))
}

/// Returns `true` when modifying the Xray-core override directory requires Administrator elevation
/// (consistent across bootstrap state, `check_xray_core_update`, and `preflight_modify_xray_core`).
pub fn xray_core_needs_elevation(data_dir: &Path) -> bool {
    let (_, is_protected_install) = override_core_dir(data_dir);
    is_protected_install && !is_elevated()
}

/// Checks GitHub for a newer official stable XTLS/Xray-core Windows x64 release without downloading or modifying files.
pub fn check_xray_core_update(
    data_dir: &Path,
    socks_proxy_url: Option<&str>,
    read_only: bool,
) -> Result<XrayCheckResult, String> {
    if is_xray_update_in_progress() {
        return Err("Операция обновления или сброса ядра Xray-core уже выполняется.".to_string());
    }
    let current = {
        let _fs = xray_fs_lock().read().unwrap_or_else(|e| e.into_inner());
        resolve_active_xray(data_dir)?
    };
    let agent = build_http_agent(socks_proxy_url)?;
    let (release, latest_tag) = fetch_latest_xray_release(&agent)?;
    let has_win_assets = release.assets.iter().any(|a| a.name == XRAY_ZIP_ASSET)
        && release.assets.iter().any(|a| a.name == XRAY_DGST_ASSET);
    let newer = compare_xray_versions(&latest_tag, &current.version) == Some(Ordering::Greater);
    let update_available = newer && has_win_assets;
    let needs_elevation = xray_core_needs_elevation(data_dir);
    let preflight_res = preflight_modify_xray_core(data_dir, "обновления");
    let can_install = !read_only && preflight_res.is_ok();
    let message = if update_available {
        if needs_elevation {
            format!(
                "Доступна новая версия Xray-core: {latest_tag} (установлена {}). Для установки в защищённой папке установки сначала нажмите «Запустить от админа».",
                current.version
            )
        } else if read_only {
            format!(
                "Доступна новая версия Xray-core: {latest_tag} (установлена {}). Установка недоступна в режиме только для чтения.",
                current.version
            )
        } else if let Err(reason) = &preflight_res {
            format!(
                "Доступна новая версия Xray-core: {latest_tag} (установлена {}). {reason}",
                current.version
            )
        } else {
            format!(
                "Доступна новая версия Xray-core: {latest_tag} (установлена {}).",
                current.version
            )
        }
    } else if newer && !has_win_assets {
        format!(
            "На GitHub вышел релиз Xray-core {latest_tag}, но сборка Windows x64 ({XRAY_ZIP_ASSET}) ещё не опубликована."
        )
    } else {
        format!(
            "Установлена актуальная версия Xray-core ({}).",
            current.version
        )
    };
    Ok(XrayCheckResult {
        current_version: current.version,
        latest_version: latest_tag,
        update_available,
        is_custom: current.is_custom,
        pinned_version: XRAY_PINNED_VERSION.to_string(),
        can_install,
        needs_elevation,
        message,
    })
}

/// Checks GitHub for a newer official XTLS/Xray-core Windows release, verifies SHA-256 against
/// `.dgst`, extracts `xray.exe` + `wintun.dll` safely, and runs the full `run -test` compatibility
/// gate inside a staging directory without touching the currently running core.
pub fn stage_xray_core_update(
    data_dir: &Path,
    resource_dir: Option<&Path>,
    socks_proxy_url: Option<&str>,
    active_user_ctx: Option<(&Preferences, &ServerProfile, &RoutingPreset)>,
) -> Result<Option<StagedXrayInstall>, String> {
    let (target_dir, is_protected_install) = preflight_modify_xray_core(data_dir, "обновления")?;

    let current = resolve_active_xray(data_dir)?;
    let agent = build_http_agent(socks_proxy_url)?;
    let (release, latest_tag) = fetch_latest_xray_release(&agent)?;

    if compare_xray_versions(&latest_tag, &current.version) != Some(Ordering::Greater) {
        return Ok(None);
    }

    let zip_url = release
        .assets
        .iter()
        .find(|a| a.name == XRAY_ZIP_ASSET)
        .map(|a| a.browser_download_url.clone())
        .ok_or_else(|| format!("В релизе Xray-core {latest_tag} не найден {XRAY_ZIP_ASSET}."))?;
    let dgst_url = release
        .assets
        .iter()
        .find(|a| a.name == XRAY_DGST_ASSET)
        .map(|a| a.browser_download_url.clone())
        .ok_or_else(|| format!("В релизе Xray-core {latest_tag} не найден {XRAY_DGST_ASSET}."))?;

    let dgst_bytes = download_bytes(&agent, &dgst_url, MAX_DGST_BYTES, XRAY_DGST_ASSET)?;
    let dgst_text = String::from_utf8_lossy(&dgst_bytes);
    let expected_sha256 = parse_xray_dgst_sha256(&dgst_text).ok_or_else(|| {
        format!("Не удалось найти SHA2-256 в {XRAY_DGST_ASSET} для {latest_tag}.")
    })?;

    let zip_bytes = download_bytes(&agent, &zip_url, MAX_XRAY_ZIP_BYTES, XRAY_ZIP_ASSET)?;
    let actual_sha256: String = Sha256::digest(&zip_bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if actual_sha256 != expected_sha256 {
        return Err(format!(
            "Несовпадение SHA-256 для {XRAY_ZIP_ASSET} ({latest_tag}): ожидалось {expected_sha256}, получено {actual_sha256}."
        ));
    }

    let xray_exe_bytes = extract_zip_entry(&zip_bytes, "xray.exe")?;
    let wintun_dll_bytes = extract_zip_entry(&zip_bytes, "wintun.dll")?;

    // Re-check ACL/reparse invariants right after the multi-second download before touching disk.
    if is_protected_install
        && target_dir.exists()
        && (has_reparse_point_in_ancestors(&target_dir) || !is_path_dacl_protected(&target_dir))
    {
        return Err(
            "Обновление ядра заблокировано: папка core-override имеет небезопасные права доступа или символьную ссылку."
                .to_string(),
        );
    }
    if !is_protected_install && is_elevated() && has_reparse_point_in_data_dir(data_dir) {
        return Err(
            "Обновление ядра заблокировано: обнаружена символьная ссылка/junction при запуске от администратора."
                .to_string(),
        );
    }

    let (geo_dir, _) = ensure_geo_files(data_dir, resource_dir)?;
    fs::create_dir_all(&target_dir).map_err(|e| {
        format!(
            "Не удалось создать папку ядра {}: {e}",
            target_dir.display()
        )
    })?;
    cleanup_stale_staging_dirs(&target_dir);

    let staging_dir = target_dir.join(format!(".staging-{}", random_hex_128()));
    fs::create_dir_all(&staging_dir)
        .map_err(|e| format!("Не удалось создать временную папку проверки ядра: {e}"))?;

    let write_and_verify = (|| -> Result<(), String> {
        let staged_xray = staging_dir.join("xray.exe");
        let staged_wintun = staging_dir.join("wintun.dll");
        for (path, bytes) in [
            (&staged_xray, &xray_exe_bytes),
            (&staged_wintun, &wintun_dll_bytes),
        ] {
            let mut f = File::create(path)
                .map_err(|e| format!("Не удалось записать {}: {e}", path.display()))?;
            f.write_all(bytes)
                .map_err(|e| format!("Ошибка записи {}: {e}", path.display()))?;
            f.sync_all()
                .map_err(|e| format!("Ошибка синхронизации {}: {e}", path.display()))?;
        }
        verify_staged_xray(&staged_xray, &latest_tag, &geo_dir, active_user_ctx)?;
        Ok(())
    })();

    if let Err(err) = write_and_verify {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(err);
    }

    let xray_sha256 = sha256_hex(&xray_exe_bytes);
    let wintun_sha256 = sha256_hex(&wintun_dll_bytes);

    Ok(Some(StagedXrayInstall {
        version: latest_tag,
        sha256: actual_sha256,
        xray_sha256,
        wintun_sha256,
        target_dir,
        staging_dir,
        is_protected_install,
    }))
}

fn rollback_xray_backup_unlocked(backup: &PreviousXrayBackup) {
    invalidate_override_cache();
    let dir = &backup.target_dir;
    if is_elevated() && has_reparse_point_in_ancestors(dir) {
        return;
    }
    let xray_dst = dir.join("xray.exe");
    let wintun_dst = dir.join("wintun.dll");
    let meta_dst = dir.join(XRAY_META_FILE);
    let xray_prev = dir.join("xray.exe.prev");
    let wintun_prev = dir.join("wintun.dll.prev");
    let meta_prev = dir.join(format!("{XRAY_META_FILE}.prev"));

    let _ = remove_file_with_retry(&meta_dst);
    let rm_xray = remove_file_with_retry(&xray_dst);
    let rm_wintun = remove_file_with_retry(&wintun_dst);

    if backup.had_prev_override {
        let restored_all = rm_xray.is_ok()
            && rm_wintun.is_ok()
            && rename_with_retry(&xray_prev, &xray_dst).is_ok()
            && rename_with_retry(&wintun_prev, &wintun_dst).is_ok()
            && rename_with_retry(&meta_prev, &meta_dst).is_ok();
        if !restored_all {
            // Never leave a mixed-version override: remove metadata so `resolve_active_xray`
            // cleanly falls back to the bundled pinned Xray binary.
            let _ = remove_file_with_retry(&meta_dst);
            let _ = remove_file_with_retry(&meta_prev);
        }
    } else {
        let _ = remove_file_with_retry(&xray_prev);
        let _ = remove_file_with_retry(&wintun_prev);
        let _ = remove_file_with_retry(&meta_prev);
    }
}

/// Atomically activates a previously verified `StagedXrayInstall` (caller must stop active Xray
/// under `XrayManager::lifecycle` first). Keeps `.prev` backups so the caller can roll back if
/// live reconnect fails.
pub fn activate_staged_xray(
    data_dir: &Path,
    staged: &StagedXrayInstall,
) -> Result<PreviousXrayBackup, String> {
    let _guard = XrayFsWriteGuard::acquire();
    if staged.is_protected_install
        && staged.target_dir.exists()
        && (has_reparse_point_in_ancestors(&staged.target_dir)
            || !is_path_dacl_protected(&staged.target_dir))
    {
        return Err(
            "Активация ядра заблокирована: папка core-override имеет небезопасные права доступа или символьную ссылку."
                .to_string(),
        );
    }
    if !staged.is_protected_install
        && (has_reparse_point_in_data_dir(data_dir)
            || (staged.target_dir.exists() && has_reparse_point_in_ancestors(&staged.target_dir)))
    {
        return Err(
            "Активация ядра заблокирована: в папке данных обнаружена символьная ссылка или NTFS junction."
                .to_string(),
        );
    }

    let dir = &staged.target_dir;
    let xray_dst = dir.join("xray.exe");
    let wintun_dst = dir.join("wintun.dll");
    let meta_dst = dir.join(XRAY_META_FILE);
    let xray_prev = dir.join("xray.exe.prev");
    let wintun_prev = dir.join("wintun.dll.prev");
    let meta_prev = dir.join(format!("{XRAY_META_FILE}.prev"));

    let _ = remove_file_with_retry(&xray_prev);
    let _ = remove_file_with_retry(&wintun_prev);
    let _ = remove_file_with_retry(&meta_prev);

    let had_prev_override = xray_dst.exists() && wintun_dst.exists() && meta_dst.exists();
    if had_prev_override {
        rename_with_retry(&xray_dst, &xray_prev)
            .map_err(|e| format!("Не удалось сохранить резервную копию xray.exe: {e}"))?;
        if let Err(e) = rename_with_retry(&wintun_dst, &wintun_prev) {
            let _ = rename_with_retry(&xray_prev, &xray_dst);
            return Err(format!(
                "Не удалось сохранить резервную копию wintun.dll: {e}"
            ));
        }
        let _ = rename_with_retry(&meta_dst, &meta_prev);
    }

    let swap_res: Result<(), String> = (|| {
        rename_with_retry(&staged.staging_dir.join("xray.exe"), &xray_dst)
            .map_err(|e| format!("Не удалось установить новый xray.exe: {e}"))?;
        rename_with_retry(&staged.staging_dir.join("wintun.dll"), &wintun_dst)
            .map_err(|e| format!("Не удалось установить новый wintun.dll: {e}"))?;
        let meta = XrayMeta {
            version: staged.version.clone(),
            sha256: staged.sha256.clone(),
            xray_sha256: Some(staged.xray_sha256.clone()),
            wintun_sha256: Some(staged.wintun_sha256.clone()),
            updated_at: now_unix_secs(),
        };
        let payload = serde_json::to_string_pretty(&meta).map_err(|e| e.to_string())?;
        crate::system::write_file_atomic_checked(dir, XRAY_META_FILE, payload.as_bytes())?;
        if !is_override_trustworthy(dir, data_dir, staged.is_protected_install) {
            return Err(
                "Установленное ядро не прошло проверку прав доступа (ACL/symlink) — выполнен откат."
                    .to_string(),
            );
        }
        Ok(())
    })();

    let _ = fs::remove_dir_all(&staged.staging_dir);

    let backup = PreviousXrayBackup {
        target_dir: dir.clone(),
        had_prev_override,
    };
    if let Err(err) = swap_res {
        // Call unlocked helper — `_guard` is already held by this thread.
        rollback_xray_backup_unlocked(&backup);
        return Err(err);
    }
    invalidate_override_cache();
    Ok(backup)
}

/// Restores the previous override (or removes the failed override to fall back to bundled Xray).
pub fn rollback_xray_backup(backup: &PreviousXrayBackup) {
    let _guard = XrayFsWriteGuard::acquire();
    rollback_xray_backup_unlocked(backup);
}

pub fn cleanup_xray_backup(backup: &PreviousXrayBackup) {
    let _guard = XrayFsWriteGuard::acquire();
    let dir = &backup.target_dir;
    if is_elevated() && has_reparse_point_in_ancestors(dir) {
        return;
    }
    let _ = remove_file_with_retry(&dir.join("xray.exe.prev"));
    let _ = remove_file_with_retry(&dir.join("wintun.dll.prev"));
    let _ = remove_file_with_retry(&dir.join(format!("{XRAY_META_FILE}.prev")));
}

/// Removes any custom Xray-core override so Noctis immediately returns to bundled `XRAY_PINNED_VERSION`.
pub fn remove_xray_core_override(data_dir: &Path) -> Result<(), String> {
    let _guard = XrayFsWriteGuard::acquire();
    invalidate_override_cache();
    let (dir, _) = preflight_modify_xray_core(data_dir, "сброса")?;
    cleanup_stale_staging_dirs(&dir);
    for name in [
        "xray.exe",
        "wintun.dll",
        XRAY_META_FILE,
        "xray.exe.prev",
        "wintun.dll.prev",
        ".xray-meta.json.prev",
        ".xray-meta.json.tmp",
    ] {
        let p = dir.join(name);
        remove_file_with_retry(&p)
            .map_err(|e| format!("Не удалось удалить {}: {e}", p.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::DeflateEncoder, Compression};

    fn build_test_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, data, deflate) in entries {
            let offset = out.len() as u32;
            let crc = crc32_ieee(data);
            let (method, payload) = if deflate {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                enc.write_all(data).unwrap();
                (8u16, enc.finish().unwrap())
            } else {
                (0u16, data.to_vec())
            };
            let name_bytes = name.as_bytes();
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(&payload);

            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&offset.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }
        let cd_offset = out.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn parses_dgst_and_compares_xray_versions() {
        let dgst = "MD5= 09fa5573cc9e4694427a6b6f69f2f7fd\nSHA2-256= 911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d\n";
        assert_eq!(
            parse_xray_dgst_sha256(dgst).as_deref(),
            Some("911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d")
        );
        assert_eq!(
            compare_xray_versions("v26.12.22", "v26.11.9"),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_xray_versions("v26.11.9", "v26.11.9"),
            Some(Ordering::Equal)
        );
        assert_eq!(
            compare_xray_versions("v26.10.1", "v26.11.9"),
            Some(Ordering::Less)
        );
        assert_eq!(parse_xray_version("not-a-ver"), None);
    }

    #[test]
    fn extracts_deflated_and_stored_zip_entries_and_rejects_traversal() {
        let zip = build_test_zip(&[
            ("../xray.exe", b"evil", false),
            ("sub/xray.exe", b"nested", true),
            ("xray.exe", b"real-xray-binary-payload-123456", true),
            ("wintun.dll", b"real-wintun-dll", false),
        ]);
        assert_eq!(
            extract_zip_entry(&zip, "xray.exe").unwrap(),
            b"real-xray-binary-payload-123456"
        );
        assert_eq!(
            extract_zip_entry(&zip, "wintun.dll").unwrap(),
            b"real-wintun-dll"
        );
        assert!(extract_zip_entry(&zip, "missing.exe").is_err());

        let mut bad_zip = build_test_zip(&[("xray.exe", b"hello-xray", false)]);
        if let Some(pos) = bad_zip.windows(10).position(|w| w == b"hello-xray") {
            bad_zip[pos] ^= 0xFF;
        }
        assert!(extract_zip_entry(&bad_zip, "xray.exe").is_err());
    }

    #[test]
    fn activates_rolls_back_without_deadlock_and_removes_override() {
        let root = std::env::temp_dir().join(format!(
            "noctis_xray_swap_{}_{}",
            std::process::id(),
            random_hex_128()
        ));
        let core_dir = root.join("core");
        let st1 = core_dir.join(".staging-1");
        fs::create_dir_all(&st1).unwrap();
        fs::write(st1.join("xray.exe"), b"xray-v1").unwrap();
        fs::write(st1.join("wintun.dll"), b"wintun-v1").unwrap();

        let staged1 = StagedXrayInstall {
            version: "v26.12.22".to_string(),
            sha256: "a".repeat(64),
            xray_sha256: sha256_hex(b"xray-v1"),
            wintun_sha256: sha256_hex(b"wintun-v1"),
            target_dir: core_dir.clone(),
            staging_dir: st1,
            is_protected_install: false,
        };
        // Per-user / Portable override activates cleanly (both normal and elevated TUN mode),
        // writes per-file hashes, and persists across app updates when newer than pinned version.
        assert!(preflight_modify_xray_core_with_elevation(&root, "обновления", true).is_ok());
        let b1 = activate_staged_xray(&root, &staged1).unwrap();
        cleanup_xray_backup(&b1);
        assert_eq!(fs::read(core_dir.join("xray.exe")).unwrap(), b"xray-v1");
        assert_eq!(fs::read(core_dir.join("wintun.dll")).unwrap(), b"wintun-v1");
        assert!(is_override_trustworthy(&core_dir, &root, false));
        let resolved = resolve_active_xray(&root).unwrap();
        assert!(resolved.is_custom);
        assert_eq!(resolved.version, "v26.12.22");

        // Legacy v0.4.7 meta (without per-file xraySha256/wintunSha256) remains valid on upgrade,
        // while an override older than or equal to bundled XRAY_PINNED_VERSION yields to bundled.
        let legacy_meta = serde_json::json!({
            "version": "v26.12.22",
            "sha256": "a".repeat(64),
            "updatedAt": 1_798_329_619u64
        });
        fs::write(core_dir.join(XRAY_META_FILE), legacy_meta.to_string()).unwrap();
        let resolved_legacy = resolve_active_xray(&root).unwrap();
        assert!(resolved_legacy.is_custom);
        assert_eq!(resolved_legacy.version, "v26.12.22");

        let older_meta = serde_json::json!({
            "version": XRAY_PINNED_VERSION,
            "sha256": "a".repeat(64),
            "updatedAt": 1_798_329_619u64
        });
        fs::write(core_dir.join(XRAY_META_FILE), older_meta.to_string()).unwrap();
        if resolve_bundled_xray_binary().is_ok() {
            let resolved_bundled = resolve_active_xray(&root).unwrap();
            assert!(!resolved_bundled.is_custom);
            assert_eq!(resolved_bundled.version, XRAY_PINNED_VERSION);
        }

        // Forced swap failure (missing staged wintun.dll) must roll back to v1 WITHOUT deadlocking.
        let st2 = core_dir.join(".staging-2");
        fs::create_dir_all(&st2).unwrap();
        fs::write(st2.join("xray.exe"), b"xray-v2-broken").unwrap();
        let staged2 = StagedXrayInstall {
            version: "v26.13.0".to_string(),
            sha256: "b".repeat(64),
            xray_sha256: sha256_hex(b"xray-v2-broken"),
            wintun_sha256: sha256_hex(b""),
            target_dir: core_dir.clone(),
            staging_dir: st2,
            is_protected_install: false,
        };
        assert!(activate_staged_xray(&root, &staged2).is_err());
        assert_eq!(fs::read(core_dir.join("xray.exe")).unwrap(), b"xray-v1");
        assert_eq!(fs::read(core_dir.join("wintun.dll")).unwrap(), b"wintun-v1");

        remove_xray_core_override(&root).unwrap();
        assert!(!core_dir.join("xray.exe").exists());
        assert!(!core_dir.join("wintun.dll").exists());
        assert!(!core_dir.join(XRAY_META_FILE).exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn compatibility_gate_verifies_bundled_xray_binary() {
        let Ok(bundled) = resolve_bundled_xray_binary() else {
            return;
        };
        let geo_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources");
        if !geo_dir.join("geoip.dat").exists() || !geo_dir.join("geosite.dat").exists() {
            return;
        }
        verify_staged_xray(&bundled, XRAY_PINNED_VERSION, &geo_dir, None)
            .expect("bundled xray binary must pass Noctis compatibility gate");

        // When a newer Xray binary (e.g. v26.12.22) is provided via env var during release QA,
        // run the complete compatibility gate + legacy nested settings.json migration test live.
        if let Ok(ext_path) = std::env::var("NOCTIS_TEST_XRAY_V26_12") {
            let ext_bin = PathBuf::from(ext_path);
            let legacy_user_srv = ServerProfile {
                id: "legacy-user".into(),
                name: "Legacy User Node".into(),
                protocol: "VLESS".into(),
                security: "REALITY".into(),
                transport: "TCP".into(),
                address: "vpn.example.com".into(),
                port: 443,
                ping_ms: None,
                subscription_id: None,
                allow_insecure: false,
                raw_uri: None,
                outbound: serde_json::json!({
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "vpn.example.com",
                            "port": 443,
                            "users": [{
                                "id": "11111111-1111-1111-1111-111111111111",
                                "encryption": "none",
                                "flow": "xtls-rprx-vision"
                            }]
                        }]
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {
                            "serverName": "www.cloudflare.com",
                            "fingerprint": "chrome",
                            "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                            "shortId": "01ab"
                        }
                    }
                }),
            };
            let mut full_prefs = Preferences {
                proxy_mode: "tun".into(),
                allow_lan: true,
                lan_user: "u".into(),
                lan_pass: "p".into(),
                mux_enabled: true,
                tls_fragment: true,
                debug_mode: true,
                ..Default::default()
            };
            full_prefs.dns.fake_ip = true;
            let preset = full_prefs.active_preset().unwrap().clone();
            verify_staged_xray(
                &ext_bin,
                "v26.12.22",
                &geo_dir,
                Some((&full_prefs, &legacy_user_srv, &preset)),
            )
            .expect("v26.12.22 binary must pass Noctis compatibility gate on all configs");

            // Also verify `default_outbound: "direct"`, Manual mode, XHTTP, and HTTPUpgrade.
            let mut direct_preset = preset.clone();
            direct_preset.default_outbound = "direct".into();
            let mut manual_prefs = Preferences {
                proxy_mode: "manual".into(),
                mux_enabled: true,
                tls_fragment: true,
                ..Default::default()
            };
            manual_prefs.dns.direct_dns = "udp://77.88.8.8:53".into();
            let xhttp_srv = parse_single_uri(
                "vless://11111111-1111-1111-1111-111111111111@cdn.example.com:443?type=xhttp&security=tls&sni=cdn.example.com&host=cdn.example.com&path=%2Fx&mode=auto#XHTTP",
            )
            .unwrap();
            let hu_srv = parse_single_uri(
                "vless://11111111-1111-1111-1111-111111111111@hu.example.com:443?type=httpupgrade&security=tls&sni=hu.example.com&host=hu.example.com&path=%2Fhu#HU",
            )
            .unwrap();
            for (label, prefs_i, srv_i, preset_i) in [
                (
                    "TUN direct-default",
                    &full_prefs,
                    &legacy_user_srv,
                    &direct_preset,
                ),
                (
                    "Manual XHTTP + udp DNS + Mux + Fragment",
                    &manual_prefs,
                    &xhttp_srv,
                    &preset,
                ),
                (
                    "System HTTPUpgrade + Mux + Fragment",
                    &manual_prefs,
                    &hu_srv,
                    &direct_preset,
                ),
            ] {
                let cfg = build_xray_config_for_version(
                    prefs_i,
                    srv_i,
                    preset_i,
                    19411,
                    Some(19412),
                    Some((19413, "hp")),
                    Some("v26.12.22"),
                )
                .unwrap();
                run_xray_config_test(&ext_bin, &geo_dir, &cfg.to_string())
                    .unwrap_or_else(|e| panic!("v26.12.22 failed on {label}: {e}"));
            }
        }
    }

    #[test]
    fn fetch_xray_script_matches_pinned_version() {
        let script_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("scripts")
            .join("fetch-xray.ps1");
        let content = fs::read_to_string(&script_path)
            .expect("app/scripts/fetch-xray.ps1 must exist for version alignment check");
        let expected = format!("$XrayVersion = \"{}\"", crate::XRAY_PINNED_VERSION);
        assert!(
            content.contains(&expected),
            "app/scripts/fetch-xray.ps1 must pin {expected} to match XRAY_PINNED_VERSION"
        );
    }

    #[test]
    fn formats_transient_network_errors_with_clear_user_hint() {
        let msg = crate::system::format_network_error("Xray-windows-64.zip", "peer disconnected");
        assert!(msg.contains("оборвал соединение"));
        assert!(msg.contains("peer disconnected"));

        let timeout = crate::system::format_network_error("geoip.dat", "connection timed out");
        assert!(timeout.contains("превышено время ожидания"));

        assert!(!crate::system::is_retryable_ureq_error(
            &ureq::Error::StatusCode(404)
        ));
        assert!(crate::system::is_retryable_ureq_error(
            &ureq::Error::StatusCode(502)
        ));
    }
}
