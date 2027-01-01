use serde::Serialize;
use serde_json::Value;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};
use tauri_plugin_updater::UpdaterExt;
use url::Url;

pub const RELEASES_API_URL: &str =
    "https://api.github.com/repos/TokeshimaLabs/Noctis-VPN/releases/latest";
pub const RELEASES_PAGE_URL: &str = "https://github.com/TokeshimaLabs/Noctis-VPN/releases";
pub const UPDATER_LATEST_JSON_URL: &str =
    "https://github.com/TokeshimaLabs/Noctis-VPN/releases/latest/download/latest.json";
const ALLOWED_RELEASE_URL_PREFIX: &str = "https://github.com/TokeshimaLabs/Noctis-VPN/";
const MAX_API_BODY_BYTES: u64 = 1024 * 1024;
const MAX_INSTALLER_BYTES: usize = 150 * 1024 * 1024;

pub struct DownloadedInstaller {
    pub dir: std::path::PathBuf,
    pub path: std::path::PathBuf,
    pub sha256: [u8; 32],
    pub version: String,
    /// Open `FILE_SHARE_READ`-only handle held across migration + `ShellExecuteExW` so no
    /// sibling process can overwrite or replace the verified installer in `%TEMP%` before UAC.
    _read_lock: std::fs::File,
}

impl DownloadedInstaller {
    /// Re-hashes the locked file handle right before launch to guarantee byte-for-byte integrity.
    pub fn verify_locked_integrity(&mut self) -> Result<(), String> {
        use sha2::{Digest, Sha256};
        use std::io::{Seek, SeekFrom};

        self._read_lock
            .seek(SeekFrom::Start(0))
            .map_err(|e| format!("Не удалось перечитать файл установщика: {e}"))?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = self
                ._read_lock
                .read(&mut buf)
                .map_err(|e| format!("Ошибка проверки целостности установщика: {e}"))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let actual: [u8; 32] = hasher.finalize().into();
        if actual != self.sha256 {
            return Err(
                "Контрольная сумма временного установщика изменилась до запуска — установка отменена."
                    .to_string(),
            );
        }
        Ok(())
    }

    pub fn cleanup(self) {
        drop(self._read_lock);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateProgress {
    pub downloaded: u64,
    pub total: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub is_portable: bool,
    pub can_auto_install: bool,
    pub release_url: String,
    pub download_url: Option<String>,
    pub release_notes: Option<String>,
    pub message: Option<String>,
}

pub fn updater_pubkey() -> Option<&'static str> {
    option_env!("NOCTIS_UPDATER_PUBKEY")
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub fn parse_allowed_release_url(url: &str) -> Option<Url> {
    let parsed = Url::parse(url.trim()).ok()?;
    (parsed.scheme() == "https" && parsed.as_str().starts_with(ALLOWED_RELEASE_URL_PREFIX))
        .then_some(parsed)
}

pub fn is_allowed_release_url(url: &str) -> bool {
    parse_allowed_release_url(url).is_some()
}

fn parse_semver_tuple(raw: &str) -> Option<(u64, u64, u64, bool)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let (core, is_prerelease) = match trimmed.split_once('-') {
        Some((c, _)) => (c, true),
        None => (trimmed, false),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch, is_prerelease))
}

/// Returns `true` when `latest` is strictly newer than `current` (stable beats pre-release of same tuple).
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    let (Some((cmaj, cmin, cpat, cpre)), Some((lmaj, lmin, lpat, lpre))) =
        (parse_semver_tuple(current), parse_semver_tuple(latest))
    else {
        return false;
    };
    match (lmaj, lmin, lpat).cmp(&(cmaj, cmin, cpat)) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => cpre && !lpre,
    }
}

fn build_http_agent(socks_proxy_url: Option<&str>) -> Result<ureq::Agent, String> {
    let mut cfg = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .http_status_as_error(false);
    if let Some(proxy_url) = socks_proxy_url {
        let proxy = ureq::Proxy::new(proxy_url).map_err(|e| {
            format!("Не удалось настроить SOCKS5-прокси для проверки обновлений: {e}")
        })?;
        cfg = cfg.proxy(Some(proxy));
    } else {
        cfg = cfg.proxy(None);
    }
    Ok(cfg.build().into())
}

fn check_github_releases(
    is_portable: bool,
    socks_proxy_url: Option<&str>,
) -> Result<UpdateCheckResult, String> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let agent = build_http_agent(socks_proxy_url)?;
    let resp = agent
        .get(RELEASES_API_URL)
        .header("User-Agent", &format!("Noctis/{current}"))
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| format!("Не удалось проверить обновления на GitHub: {e}"))?;

    let status = resp.status().as_u16();
    if status == 404 {
        return Ok(UpdateCheckResult {
            current_version: current,
            latest_version: None,
            update_available: false,
            is_portable,
            can_auto_install: false,
            release_url: RELEASES_PAGE_URL.to_string(),
            download_url: None,
            release_notes: None,
            message: Some(
                "Релизы на GitHub не найдены (релиз ещё не опубликован или репозиторий приватный)."
                    .to_string(),
            ),
        });
    }
    if !(200..300).contains(&status) {
        return Err(format!("GitHub Releases вернул HTTP {status}."));
    }

    let mut body = Vec::new();
    resp.into_body()
        .into_reader()
        .take(MAX_API_BODY_BYTES)
        .read_to_end(&mut body)
        .map_err(|e| format!("Ошибка чтения ответа GitHub Releases: {e}"))?;

    let json: Value = serde_json::from_slice(&body)
        .map_err(|e| format!("Некорректный JSON от GitHub Releases: {e}"))?;

    let tag = json
        .get("tag_name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim();
    if tag.is_empty() {
        return Err("В ответе GitHub Releases отсутствует tag_name.".to_string());
    }

    let html_url = json
        .get("html_url")
        .and_then(Value::as_str)
        .filter(|u| is_allowed_release_url(u))
        .unwrap_or(RELEASES_PAGE_URL)
        .to_string();

    let release_notes = json
        .get("body")
        .and_then(Value::as_str)
        .and_then(|s| format_release_notes(s, 1500));

    let assets = json
        .get("assets")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let download_url = assets.iter().find_map(|asset| {
        let name = asset
            .get("name")
            .and_then(Value::as_str)?
            .to_ascii_lowercase();
        let url = asset.get("browser_download_url").and_then(Value::as_str)?;
        if !is_allowed_release_url(url) {
            return None;
        }
        let matches = if is_portable {
            name.contains("portable") && name.ends_with(".zip")
        } else {
            name.ends_with(".exe")
        };
        matches.then(|| url.to_string())
    });

    let latest_clean = tag.trim_start_matches(['v', 'V']).to_string();
    let update_available = is_newer_version(&current, &latest_clean);

    Ok(UpdateCheckResult {
        current_version: current,
        latest_version: Some(latest_clean),
        update_available,
        is_portable,
        can_auto_install: false,
        release_url: html_url,
        download_url,
        release_notes,
        message: if update_available {
            None
        } else {
            Some("Установлена актуальная версия Noctis.".to_string())
        },
    })
}

/// Checks for updates:
/// - Installer builds with a baked Ed25519 `NOCTIS_UPDATER_PUBKEY` verify `latest.json` via `tauri-plugin-updater`.
/// - Portable builds (and unsigned dev/test builds) query GitHub Releases and return a verified download link.
pub async fn check_updates(
    app: &AppHandle,
    is_portable: bool,
    http_proxy_url: Option<String>,
    socks_proxy_url: Option<String>,
) -> Result<UpdateCheckResult, String> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    if !is_portable {
        if let Some(pk) = updater_pubkey() {
            let endpoint = Url::parse(UPDATER_LATEST_JSON_URL).map_err(|e| e.to_string())?;
            let mut builder = app
                .updater_builder()
                .pubkey(pk.to_string())
                .endpoints(vec![endpoint])
                .map_err(|e| format!("Некорректный endpoint апдейтера: {e}"))?
                .timeout(Duration::from_secs(15));
            // `tauri-plugin-updater` uses `reqwest` built without the `socks` feature, so pass HTTP CONNECT.
            if let Some(ref raw_proxy) = http_proxy_url {
                if let Ok(proxy_url) = Url::parse(raw_proxy) {
                    builder = builder.proxy(proxy_url);
                }
            }
            let updater = builder
                .build()
                .map_err(|e| format!("Не удалось инициализировать модуль обновлений: {e}"))?;
            return match updater.check().await {
                Ok(Some(update)) => Ok(UpdateCheckResult {
                    current_version: current,
                    latest_version: Some(update.version.clone()),
                    update_available: true,
                    is_portable: false,
                    can_auto_install: true,
                    release_url: format!(
                        "{RELEASES_PAGE_URL}/tag/v{}",
                        update.version.trim_start_matches(['v', 'V'])
                    ),
                    download_url: None,
                    release_notes: update
                        .body
                        .as_deref()
                        .and_then(|s| format_release_notes(s, 1500)),
                    message: None,
                }),
                Ok(None) => Ok(UpdateCheckResult {
                    current_version: current,
                    latest_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                    update_available: false,
                    is_portable: false,
                    can_auto_install: false,
                    release_url: RELEASES_PAGE_URL.to_string(),
                    download_url: None,
                    release_notes: None,
                    message: Some("Установлена актуальная версия Noctis.".to_string()),
                }),
                Err(e) => Err(format!("Ошибка проверки подписанного обновления: {e}")),
            };
        }
    }

    tauri::async_runtime::spawn_blocking(move || {
        check_github_releases(is_portable, socks_proxy_url.as_deref())
    })
    .await
    .map_err(|e| format!("Ошибка фоновой проверки обновлений: {e}"))?
}

/// Downloads, verifies Ed25519 signature, runs `before_install` (to stop Xray and release
/// System Proxy/TUN/Kill Switch cleanly), and installs an Installer update via `tauri-plugin-updater`.
pub async fn install_signed_update<F>(
    app: &AppHandle,
    is_portable: bool,
    http_proxy_url: Option<String>,
    before_install: F,
) -> Result<(), String>
where
    F: FnOnce() + Send,
{
    if is_portable {
        return Err(
            "В Portable-режиме автоустановка отключена — скачайте свежий .zip из GitHub Releases."
                .to_string(),
        );
    }
    let pk = updater_pubkey().ok_or_else(|| {
        "Эта сборка не содержит публичный ключ Ed25519 для автоустановки — скачайте обновление вручную с GitHub Releases."
            .to_string()
    })?;
    let endpoint = Url::parse(UPDATER_LATEST_JSON_URL).map_err(|e| e.to_string())?;
    let mut builder = app
        .updater_builder()
        .pubkey(pk.to_string())
        .endpoints(vec![endpoint])
        .map_err(|e| format!("Некорректный endpoint апдейтера: {e}"))?
        .timeout(Duration::from_secs(300));
    if let Some(ref raw_proxy) = http_proxy_url {
        if let Ok(proxy_url) = Url::parse(raw_proxy) {
            builder = builder.proxy(proxy_url);
        }
    }
    let updater = builder
        .build()
        .map_err(|e| format!("Не удалось инициализировать модуль обновлений: {e}"))?;
    let Some(update) = updater
        .check()
        .await
        .map_err(|e| format!("Не удалось проверить обновление: {e}"))?
    else {
        return Err("Новое обновление не найдено.".to_string());
    };

    let mut hook = Some(before_install);
    let mut downloaded: u64 = 0;
    let mut last_emit = Instant::now();
    let app_progress = app.clone();
    update
        .download_and_install(
            move |chunk_len, total| {
                downloaded = downloaded.saturating_add(chunk_len as u64);
                let finished = total.is_some_and(|t| downloaded >= t);
                if finished || last_emit.elapsed() >= Duration::from_millis(120) {
                    last_emit = Instant::now();
                    let _ =
                        app_progress.emit("update-progress", UpdateProgress { downloaded, total });
                }
            },
            move || {
                if let Some(f) = hook.take() {
                    f();
                }
            },
        )
        .await
        .map_err(|e| format!("Не удалось загрузить или проверить подпись обновления: {e}"))?;
    Ok(())
}

/// Downloads the latest official Windows NSIS installer from `latest.json`, verifies its
/// Ed25519 minisign signature against the compile-time `NOCTIS_UPDATER_PUBKEY`, validates PE
/// magic bytes and size cap, and writes it to a CSPRNG-named temp file (`create_new`).
pub async fn download_verified_installer(
    app: &AppHandle,
    http_proxy_url: Option<String>,
) -> Result<DownloadedInstaller, String> {
    let pk = updater_pubkey().ok_or_else(|| {
        "Эта сборка не содержит публичный ключ Ed25519 — скачайте установщик вручную со страницы GitHub Releases."
            .to_string()
    })?;
    let endpoint = Url::parse(UPDATER_LATEST_JSON_URL).map_err(|e| e.to_string())?;
    let mut builder = app
        .updater_builder()
        .pubkey(pk.to_string())
        .endpoints(vec![endpoint])
        .map_err(|e| format!("Некорректный endpoint апдейтера: {e}"))?
        .version_comparator(|current, remote| remote.version >= current)
        .timeout(Duration::from_secs(300));
    if let Some(ref raw_proxy) = http_proxy_url {
        if let Ok(proxy_url) = Url::parse(raw_proxy) {
            builder = builder.proxy(proxy_url);
        }
    }
    let updater = builder
        .build()
        .map_err(|e| format!("Не удалось инициализировать модуль загрузки установщика: {e}"))?;
    let Some(update) = updater
        .check()
        .await
        .map_err(|e| format!("Не удалось получить метаданные релиза Noctis: {e}"))?
    else {
        return Err("Установщик для Windows не найден в последнем релизе GitHub.".to_string());
    };
    if !is_allowed_release_url(update.download_url.as_str()) {
        return Err(
            "Загрузка заблокирована: ссылка на установщик не принадлежит официальному репозиторию Noctis."
                .to_string(),
        );
    }

    let mut downloaded: u64 = 0;
    let mut last_emit = Instant::now();
    let app_progress = app.clone();
    // `update.download` streams the installer AND runs full Ed25519 signature verification.
    let bytes = update
        .download(
            move |chunk_len, total| {
                downloaded = downloaded.saturating_add(chunk_len as u64);
                let finished = total.is_some_and(|t| downloaded >= t);
                if finished || last_emit.elapsed() >= Duration::from_millis(120) {
                    last_emit = Instant::now();
                    let _ =
                        app_progress.emit("update-progress", UpdateProgress { downloaded, total });
                }
            },
            || {},
        )
        .await
        .map_err(|e| format!("Не удалось загрузить или проверить подпись установщика: {e}"))?;

    if bytes.len() < 2 || bytes.len() > MAX_INSTALLER_BYTES || !bytes.starts_with(b"MZ") {
        return Err(
            "Загруженный файл установщика повреждён или не является исполняемым файлом Windows."
                .to_string(),
        );
    }

    use sha2::{Digest, Sha256};
    let expected_sha256: [u8; 32] = Sha256::digest(&bytes).into();

    let temp_dir = std::env::temp_dir();
    if crate::system::autostart::has_reparse_point_in_ancestors(&temp_dir) {
        return Err(
            "Запись установщика заблокирована: временная папка содержит символьную ссылку."
                .to_string(),
        );
    }
    let subdir = temp_dir.join(format!("noctis-inst-{}", crate::system::random_hex_128()));
    std::fs::create_dir(&subdir)
        .map_err(|e| format!("Не удалось создать временную папку установщика: {e}"))?;
    let (path, read_lock) = match write_and_lock_installer_file(&subdir, &bytes) {
        Ok(pair) => pair,
        Err(err) => {
            let _ = std::fs::remove_dir_all(&subdir);
            return Err(err);
        }
    };

    let mut inst = DownloadedInstaller {
        dir: subdir,
        path,
        sha256: expected_sha256,
        version: update.version,
        _read_lock: read_lock,
    };
    if let Err(err) = inst.verify_locked_integrity() {
        inst.cleanup();
        return Err(err);
    }
    Ok(inst)
}

fn write_and_lock_installer_file(
    subdir: &Path,
    bytes: &[u8],
) -> Result<(PathBuf, std::fs::File), String> {
    use std::io::Write as _;

    let path = subdir.join("Noctis-setup.exe");
    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.read(true).write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // `FILE_SHARE_READ` (1): prevent other processes from opening for write/delete during write.
        open_opts.share_mode(1);
    }
    let mut file = open_opts
        .open(&path)
        .map_err(|e| format!("Не удалось создать временный файл установщика: {e}"))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("Не удалось записать установщик на диск: {e}"))?;
    // Close the write handle BEFORE reopening read-only with `FILE_SHARE_READ` — otherwise Windows
    // returns ERROR_SHARING_VIOLATION because the open write handle conflicts with `share_mode(1)`.
    // Callers follow up with `verify_locked_integrity()` across the locked read handle before launch.
    drop(file);

    let mut ro_opts = std::fs::OpenOptions::new();
    ro_opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        ro_opts.share_mode(1);
    }
    let read_lock = ro_opts
        .open(&path)
        .map_err(|e| format!("Не удалось заблокировать файл установщика: {e}"))?;
    Ok((path, read_lock))
}

/// Removes leftover `%TEMP%\noctis-inst-*` installer staging directories older than 24 hours.
pub fn cleanup_stale_installer_dirs() {
    let temp_dir = std::env::temp_dir();
    if crate::system::autostart::has_reparse_point_in_ancestors(&temp_dir) {
        return;
    }
    let Ok(entries) = std::fs::read_dir(&temp_dir) else {
        return;
    };
    let cutoff = std::time::SystemTime::now()
        .checked_sub(Duration::from_secs(24 * 3600))
        .unwrap_or(std::time::UNIX_EPOCH);
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if !name.starts_with("noctis-inst-") {
            continue;
        }
        let path = entry.path();
        if crate::system::autostart::has_reparse_point_in_ancestors(&path) {
            continue;
        }
        let is_old = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .is_some_and(|mtime| mtime < cutoff);
        if is_old && path.is_dir() {
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

/// Replaces inline markdown links `[label](https://...)` with plain `label`.
fn strip_markdown_links(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(open_br) = rest.find('[') {
        out.push_str(&rest[..open_br]);
        let after_br = &rest[open_br + 1..];
        let Some(mid) = after_br.find("](") else {
            out.push('[');
            rest = after_br;
            continue;
        };
        let label = &after_br[..mid];
        let after_url_open = &after_br[mid + 2..];
        let Some(close_paren) = after_url_open.find(')') else {
            out.push('[');
            rest = after_br;
            continue;
        };
        out.push_str(label);
        rest = &after_url_open[close_paren + 1..];
    }
    out.push_str(rest);
    out
}

/// Converts raw markdown release notes into clean, line-bounded plain text for the in-app dialog.
fn format_release_notes(raw: &str, max_chars: usize) -> Option<String> {
    let mut lines_out: Vec<(String, bool)> = Vec::new();
    let mut char_count = 0usize;
    let mut truncated = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if !lines_out.is_empty()
                && !lines_out.last().is_some_and(|(s, _)| s.is_empty())
                && char_count + 1 < max_chars
            {
                lines_out.push((String::new(), false));
                char_count += 1;
            }
            continue;
        }
        let is_heading = trimmed.starts_with('#');
        let cleaned = strip_markdown_links(trimmed.trim_start_matches('#').trim_start())
            .replace("**", "")
            .replace('`', "");
        let normalized = if let Some(rest) = cleaned
            .strip_prefix("- ")
            .or_else(|| cleaned.strip_prefix("* "))
        {
            format!("• {rest}")
        } else {
            cleaned
        };
        let line_chars = normalized.chars().count();
        let extra = usize::from(!lines_out.is_empty());
        if char_count + extra + line_chars > max_chars {
            truncated = true;
            break;
        }
        lines_out.push((normalized, is_heading));
        char_count += extra + line_chars;
    }
    if truncated {
        // Never leave a dangling section header (or blank line) right above the ellipsis.
        while lines_out
            .last()
            .is_some_and(|(text, is_heading)| *is_heading || text.is_empty())
        {
            lines_out.pop();
        }
    }
    let mut out = lines_out
        .into_iter()
        .map(|(s, _)| s)
        .collect::<Vec<_>>()
        .join("\n");
    if truncated && !out.is_empty() {
        out.push_str("\n…");
    }
    let final_text = out.trim().to_string();
    (!final_text.is_empty()).then_some(final_text)
}

/// Opens a verified Noctis GitHub Releases URL in the user's default browser.
pub fn open_verified_release_url(url: &str) -> Result<(), String> {
    let Some(parsed) = parse_allowed_release_url(url) else {
        return Err(
            "Открытие разрешено только для официальных ссылок GitHub Releases Noctis.".to_string(),
        );
    };
    let normalized = parsed.as_str();
    #[cfg(windows)]
    {
        use crate::system::{is_elevated, to_wide, windows_dir};
        // When running elevated (TUN mode), delegate URL opening to explorer.exe so the
        // user's default browser is never launched with Administrator privileges.
        if is_elevated() {
            std::process::Command::new(windows_dir().join("explorer.exe"))
                .arg(normalized)
                .spawn()
                .map_err(|_| "Не удалось открыть страницу релиза в браузере.".to_string())?;
            return Ok(());
        }
        use std::ptr::null;
        use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};
        let verb = to_wide("open");
        let target = to_wide(normalized);
        let res = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                target.as_ptr(),
                null(),
                null(),
                SW_SHOWNORMAL,
            )
        };
        if (res as isize) <= 32 {
            return Err("Не удалось открыть страницу релиза в браузере.".to_string());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_versions_accurately() {
        assert!(is_newer_version("0.3.1", "0.3.2"));
        assert!(is_newer_version("0.3.1", "v0.4.0"));
        assert!(is_newer_version("0.3.1", "1.0.0"));
        assert!(is_newer_version("0.3.1-rc.1", "0.3.1"));
        assert!(!is_newer_version("0.3.1", "0.3.1"));
        assert!(!is_newer_version("0.3.1", "0.3.1-rc.1"));
        assert!(!is_newer_version("0.3.1", "0.2.9"));
        assert!(!is_newer_version("0.3.1", "not-a-version"));
    }

    #[test]
    fn allows_only_official_https_github_release_urls() {
        assert!(is_allowed_release_url(
            "https://github.com/TokeshimaLabs/Noctis-VPN/releases/tag/v0.3.1"
        ));
        assert!(is_allowed_release_url(
            "https://github.com/TokeshimaLabs/Noctis-VPN/releases/download/v0.3.1/Noctis-v0.3.1-windows-x64-portable.zip"
        ));
        assert!(!is_allowed_release_url(
            "http://github.com/TokeshimaLabs/Noctis-VPN/releases"
        ));
        assert!(!is_allowed_release_url(
            "https://evil.example.com/noctis.exe"
        ));
        assert!(!is_allowed_release_url(
            "file:///C:/Windows/System32/cmd.exe"
        ));
    }

    #[test]
    fn tauri_conf_declares_updater_plugin_object_so_startup_never_panics() {
        let raw = include_str!("../../tauri.conf.json");
        let cfg: Value = serde_json::from_str(raw).expect("valid tauri.conf.json");
        let updater = cfg
            .pointer("/plugins/updater")
            .and_then(Value::as_object)
            .expect("plugins.updater must be an object for tauri-plugin-updater startup");
        assert!(updater.get("pubkey").and_then(Value::as_str).is_some());
        assert!(updater.get("endpoints").and_then(Value::as_array).is_some());
    }

    #[test]
    fn locks_and_verifies_installer_file_without_sharing_violation() {
        use sha2::{Digest, Sha256};

        let subdir = std::env::temp_dir().join(format!(
            "noctis-inst-test-{}",
            crate::system::random_hex_128()
        ));
        std::fs::create_dir(&subdir).unwrap();
        let payload = b"MZ\x90\x00test-installer-payload";
        let expected_sha256: [u8; 32] = Sha256::digest(payload).into();

        let (path, read_lock) = write_and_lock_installer_file(&subdir, payload)
            .expect("must lock without sharing error");
        let mut inst = DownloadedInstaller {
            dir: subdir.clone(),
            path: path.clone(),
            sha256: expected_sha256,
            version: "0.4.10".to_string(),
            _read_lock: read_lock,
        };
        inst.verify_locked_integrity()
            .expect("locked integrity verification must succeed");

        #[cfg(windows)]
        {
            // While `read_lock` is held with FILE_SHARE_READ, opening for write must be rejected.
            let write_attempt = std::fs::OpenOptions::new().write(true).open(&path);
            assert!(
                write_attempt.is_err(),
                "installer must remain write-locked while DownloadedInstaller is alive"
            );
        }

        inst.cleanup();
        assert!(!subdir.exists());
    }

    #[test]
    fn formats_release_notes_without_markdown_and_truncates_on_line_boundary() {
        let raw = "### Added\n- **Feature A** with `code`\n* **Feature B** via [PR #12](https://github.com/example/pull/12)\n\n### Fixed\n- Bug fix\n";
        let formatted = format_release_notes(raw, 200).unwrap();
        assert!(!formatted.contains("**"));
        assert!(!formatted.contains('`'));
        assert!(!formatted.contains("###"));
        assert!(!formatted.contains("https://"));
        assert!(formatted
            .contains("Added\n• Feature A with code\n• Feature B via PR #12\n\nFixed\n• Bug fix"));

        let truncated = format_release_notes(raw, 35).unwrap();
        assert!(truncated.ends_with("\n…"));
        assert!(truncated.contains("• Feature A with code"));
        assert!(!truncated.contains("Feature B"));
    }
}
