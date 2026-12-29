use serde::Serialize;
use serde_json::Value;
use std::io::Read;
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
    pub path: std::path::PathBuf,
    pub version: String,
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
        .map(|s| s.trim().chars().take(1500).collect::<String>())
        .filter(|s| !s.is_empty());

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
                    release_notes: update.body.clone(),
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
    use std::io::Write as _;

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
        .version_comparator(|_, _| true)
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

    let temp_dir = std::env::temp_dir();
    if crate::system::autostart::has_reparse_point_in_ancestors(&temp_dir) {
        return Err(
            "Запись установщика заблокирована: временная папка содержит символьную ссылку."
                .to_string(),
        );
    }
    let file_name = format!("Noctis-setup-{}.exe", crate::system::random_hex_128());
    let path = temp_dir.join(file_name);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| format!("Не удалось создать временный файл установщика: {e}"))?;
    if let Err(e) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&path);
        return Err(format!("Не удалось записать установщик на диск: {e}"));
    }
    drop(file);

    Ok(DownloadedInstaller {
        path,
        version: update.version,
    })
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
}
