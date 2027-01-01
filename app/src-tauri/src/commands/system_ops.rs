use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tauri::{AppHandle, Manager, State};

static ALL_USERS_INSTALL_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

struct AllUsersInstallGuard;

impl AllUsersInstallGuard {
    fn acquire() -> Result<Self, String> {
        if ALL_USERS_INSTALL_IN_PROGRESS
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err("Установка для всех пользователей уже выполняется.".to_string());
        }
        Ok(Self)
    }
}

impl Drop for AllUsersInstallGuard {
    fn drop(&mut self) {
        ALL_USERS_INSTALL_IN_PROGRESS.store(false, Ordering::Release);
    }
}

use crate::{
    commands::{
        ensure_writable, get_bootstrap_state, BootstrapState, GeoUpdateResponse, PresetGeoReport,
    },
    routing::{get_or_load_geo_index, update_geo_databases, validate_preset_geo_tags, GeoTagIssue},
    system::{
        autostart::{has_reparse_point_in_data_dir, remove_elevated_task_with_uac},
        backup::{
            export_encrypted_backup_to_file, preserve_machine_local_prefs, BackupExportResult,
        },
        diagnostics::{
            export_diagnostics_zip, preview_diagnostics, reveal_diagnostics_file,
            DiagnosticsContext, DiagnosticsExportResult, DiagnosticsPreview,
        },
        flush_dns_cache, force_reset_system_proxy, is_elevated,
        processes::{scan_processes_and_services, ProcessCandidate},
        request_uac_relaunch,
        updater::{
            check_updates, download_verified_installer, install_signed_update,
            open_verified_release_url, UpdateCheckResult,
        },
    },
    xray::runner::ConnectionStatus,
    AppState,
};

#[tauri::command]
pub async fn validate_preset_geo(
    app: AppHandle,
    state: State<'_, AppState>,
    preset_id: String,
) -> Result<Vec<GeoTagIssue>, String> {
    let store = Arc::clone(&state.store);
    let settings_arc = Arc::clone(&state.settings);
    let geo_cache = Arc::clone(&state.geo_index);
    let res_dir = app.path().resource_dir().ok();

    tauri::async_runtime::spawn_blocking(move || {
        let preset = {
            let guard = settings_arc
                .lock()
                .map_err(|_| "settings lock poisoned".to_string())?;
            guard
                .prefs
                .presets
                .iter()
                .find(|p| p.id == preset_id)
                .cloned()
                .ok_or_else(|| "Пресет не найден.".to_string())?
        };
        let (_, idx) = get_or_load_geo_index(&geo_cache, store.data_dir(), res_dir.as_deref())?;
        Ok(validate_preset_geo_tags(&preset, &idx))
    })
    .await
    .map_err(|e| format!("Ошибка проверки geo-тегов: {e}"))?
}

/// Safely relaunches Noctis with Administrator rights via UAC (`ShellExecuteExW` `"runas"`):
/// - If the user cancels UAC, returns `Ok(false)` without closing the current instance!
/// - If approved, stops Xray, restores System Proxy (clearing dirty flag), and exits so the
///   elevated instance waiting on `--elevated-handoff=<pid>` acquires `single-instance`.
#[tauri::command]
pub async fn relaunch_as_admin(
    app: AppHandle,
    state: State<'_, AppState>,
    activate_tun: bool,
) -> Result<bool, String> {
    if is_elevated() {
        return Ok(true);
    }
    if has_reparse_point_in_data_dir(state.store.data_dir()) {
        return Err(
            "Повышение прав заблокировано: папка хранилища данных Noctis или её подпапка является символьной ссылкой/junction."
                .to_string(),
        );
    }
    let xray = Arc::clone(&state.xray);
    tauri::async_runtime::spawn_blocking(move || {
        let extra: &[&str] = if activate_tun {
            &["--activate-tun"]
        } else {
            &[]
        };
        let approved = request_uac_relaunch(extra)?;
        if !approved {
            return Ok(false);
        }
        // Stop core and clean up System Proxy BEFORE exiting so the new elevated copy sees a clean state.
        let _ = xray.stop(None);
        let handle = app.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            handle.exit(0);
        });
        Ok(true)
    })
    .await
    .map_err(|e| format!("Ошибка UAC-перезапуска: {e}"))?
}

#[tauri::command]
pub async fn remove_elevated_autostart_task(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<bool, String> {
    let xray = Arc::clone(&state.xray);
    let settings_arc = Arc::clone(&state.settings);
    tauri::async_runtime::spawn_blocking(move || {
        let removed = remove_elevated_task_with_uac(
            || {
                let g = settings_arc.lock().unwrap_or_else(|e| e.into_inner());
                (
                    g.prefs.autostart,
                    g.prefs.proxy_mode == "tun" || g.prefs.tun_auto_elevate,
                )
            },
            is_elevated(),
        );
        xray.push_log(
            Some(&app),
            if removed { "INFO" } else { "WARN" },
            if removed {
                "Задача Планировщика «NoctisVPN» удалена.".to_string()
            } else {
                "Задача Планировщика «NoctisVPN» не удалена (UAC отменён).".to_string()
            },
        );
        removed
    })
    .await
    .map_err(|e| format!("Ошибка удаления задачи Планировщика: {e}"))
}

#[tauri::command]
pub async fn list_processes() -> Result<Vec<ProcessCandidate>, String> {
    tauri::async_runtime::spawn_blocking(scan_processes_and_services)
        .await
        .map_err(|e| format!("Ошибка сканирования процессов: {e}"))?
}

#[tauri::command]
pub async fn update_geo_files(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<GeoUpdateResponse, String> {
    ensure_writable(state.read_only)?;
    let (geo_source, socks_proxy_url, presets) = {
        let guard = state
            .settings
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        let socks = state
            .xray
            .status()
            .connected
            .then(|| guard.prefs.local_socks5_proxy_url());
        (
            guard.prefs.geo_source.clone(),
            socks,
            guard.prefs.presets.clone(),
        )
    };

    let store = Arc::clone(&state.store);
    let geo_cache = Arc::clone(&state.geo_index);
    let xray = Arc::clone(&state.xray);

    state.xray.push_log(
        Some(&app),
        "INFO",
        format!("Обновление geo-баз (источник: {geo_source})..."),
    );

    tauri::async_runtime::spawn_blocking(move || {
        let idx = update_geo_databases(
            &geo_cache,
            store.data_dir(),
            &geo_source,
            socks_proxy_url.as_deref(),
        )?;
        let mut preset_reports = Vec::new();
        for preset in &presets {
            let issues = validate_preset_geo_tags(preset, &idx);
            if !issues.is_empty() {
                preset_reports.push(PresetGeoReport {
                    preset_id: preset.id.clone(),
                    preset_name: preset.name.clone(),
                    issues,
                });
            }
        }
        xray.push_log(
            Some(&app),
            "INFO",
            format!(
                "Geo-базы обновлены ({geo_source}): geosite={}, geoip={}.",
                idx.geosite.len(),
                idx.geoip.len()
            ),
        );
        Ok(GeoUpdateResponse {
            source: geo_source,
            geosite_count: idx.geosite.len(),
            geoip_count: idx.geoip.len(),
            preset_reports,
        })
    })
    .await
    .map_err(|e| format!("Ошибка обновления geo-баз: {e}"))?
}

#[tauri::command]
pub async fn preview_diagnostics_archive(
    state: State<'_, AppState>,
) -> Result<DiagnosticsPreview, String> {
    let mut settings = state
        .settings
        .lock()
        .map_err(|_| "settings lock poisoned".to_string())?
        .clone();
    settings.prefs = state.effective_prefs(&settings.prefs);
    let conn = state.xray.status();
    let logs = state.xray.logs();
    let is_portable = state.store.is_portable();
    let data_dir = state.store.data_dir().to_path_buf();

    tauri::async_runtime::spawn_blocking(move || {
        let ctx = DiagnosticsContext {
            settings: &settings,
            connection: &conn,
            logs: &logs,
            is_portable,
            is_elevated: is_elevated(),
            data_dir: &data_dir,
        };
        preview_diagnostics(&ctx)
    })
    .await
    .map_err(|e| format!("Ошибка подготовки предпросмотра архива: {e}"))
}

#[tauri::command]
pub async fn export_diagnostics_archive(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<DiagnosticsExportResult, String> {
    let mut settings = state
        .settings
        .lock()
        .map_err(|_| "settings lock poisoned".to_string())?
        .clone();
    settings.prefs = state.effective_prefs(&settings.prefs);
    let conn = state.xray.status();
    let logs = state.xray.logs();
    let is_portable = state.store.is_portable();
    let data_dir = state.store.data_dir().to_path_buf();
    let xray = Arc::clone(&state.xray);

    tauri::async_runtime::spawn_blocking(move || {
        let ctx = DiagnosticsContext {
            settings: &settings,
            connection: &conn,
            logs: &logs,
            is_portable,
            is_elevated: is_elevated(),
            data_dir: &data_dir,
        };
        let res = export_diagnostics_zip(&ctx, None)?;
        xray.push_log(
            Some(&app),
            "INFO",
            format!(
                "Собран архив диагностики ({} файлов, {} Б): {}",
                res.file_count, res.size_bytes, res.path
            ),
        );
        Ok(res)
    })
    .await
    .map_err(|e| format!("Ошибка экспорта архива диагностики: {e}"))?
}

#[tauri::command]
pub async fn reveal_diagnostics_archive(
    state: State<'_, AppState>,
    path: String,
) -> Result<(), String> {
    let data_dir = state.store.data_dir().to_path_buf();
    tauri::async_runtime::spawn_blocking(move || {
        reveal_diagnostics_file(std::path::Path::new(&path), &data_dir)
    })
    .await
    .map_err(|e| format!("Ошибка открытия Проводника: {e}"))?
}

#[tauri::command]
pub async fn check_for_updates(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<UpdateCheckResult, String> {
    let is_portable = state.store.is_portable();
    let (http_proxy_url, socks_proxy_url) = {
        let guard = state
            .settings
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        if state.xray.status().connected {
            (
                Some(guard.prefs.local_http_proxy_url()),
                Some(guard.prefs.local_socks5_proxy_url()),
            )
        } else {
            (None, None)
        }
    };
    let res = check_updates(&app, is_portable, http_proxy_url, socks_proxy_url).await?;
    if res.update_available {
        state.xray.push_log(
            Some(&app),
            "INFO",
            format!(
                "Доступно обновление Noctis v{} (текущая v{}).",
                res.latest_version.as_deref().unwrap_or("?"),
                res.current_version
            ),
        );
    }
    Ok(res)
}

#[tauri::command]
pub async fn install_app_update(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let is_portable = state.store.is_portable();
    let http_proxy_url = {
        let guard = state
            .settings
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        state
            .xray
            .status()
            .connected
            .then(|| guard.prefs.local_http_proxy_url())
    };
    state.xray.push_log(
        Some(&app),
        "INFO",
        "Загрузка и проверка Ed25519-подписи обновления Noctis...".to_string(),
    );
    let xray = Arc::clone(&state.xray);
    let app_for_stop = app.clone();
    // Download & verify first (using active tunnel if connected), then stop Xray cleanly on a
    // dedicated OS thread right before the NSIS installer takes over.
    install_signed_update(&app, is_portable, http_proxy_url, move || {
        let _ = std::thread::spawn(move || {
            let _ = xray.stop(Some(&app_for_stop));
        })
        .join();
    })
    .await?;
    app.restart();
}

/// Downloads the Ed25519-verified NSIS installer, migrates Portable settings into
/// `%APPDATA%\Noctis\settings.json` (DPAPI-encrypted, with backup and full rollback on UAC cancel),
/// launches the installer elevated with `/AllUsers /P /R`, and exits cleanly so the new
/// `Program Files\Noctis` instance launches immediately.
#[tauri::command]
pub async fn install_all_users(app: AppHandle, state: State<'_, AppState>) -> Result<bool, String> {
    let _guard = AllUsersInstallGuard::acquire()?;
    let is_protected = std::env::current_exe()
        .map(|exe| crate::system::autostart::is_exe_in_protected_install_dir(&exe))
        .unwrap_or(false);
    if is_protected {
        return Err("Noctis уже установлен для всех пользователей в Program Files.".to_string());
    }
    let is_portable = state.store.is_portable();
    if is_portable {
        ensure_writable(state.read_only)?;
    }

    let (http_proxy_url, settings_snapshot) = {
        let guard = state
            .settings
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        let proxy = state
            .xray
            .status()
            .connected
            .then(|| guard.prefs.local_http_proxy_url());
        (proxy, guard.clone())
    };
    let portable_data_dir = state.store.data_dir().to_path_buf();

    state.xray.push_log(
        Some(&app),
        "INFO",
        "Загрузка и проверка Ed25519-подписи установщика Noctis для всех пользователей..."
            .to_string(),
    );

    let mut downloaded = download_verified_installer(&app, http_proxy_url).await?;
    let installer_version = downloaded.version.clone();
    let xray = Arc::clone(&state.xray);
    let app_clone = app.clone();

    tauri::async_runtime::spawn_blocking(move || {
        let migration_guard = if is_portable {
            let roaming_dir = match crate::store::default_roaming_data_dir() {
                Ok(dir) => dir,
                Err(err) => {
                    downloaded.cleanup();
                    return Err(err);
                }
            };
            match crate::store::migrate_portable_data_to_roaming(
                &settings_snapshot,
                &portable_data_dir,
                &roaming_dir,
            ) {
                Ok(g) => Some(g),
                Err(err) => {
                    downloaded.cleanup();
                    return Err(err);
                }
            }
        } else {
            None
        };

        if let Err(err) = downloaded.verify_locked_integrity() {
            if let Some(g) = migration_guard {
                g.rollback();
            }
            downloaded.cleanup();
            return Err(err);
        }

        let launch_res =
            crate::system::launch_installer_elevated(&downloaded.path, "/AllUsers /P /R");
        match launch_res {
            Ok(true) => {
                xray.push_log(
                    Some(&app_clone),
                    "INFO",
                    if let Some(ref g) = migration_guard {
                        if let Some(bak) = g.backup_file() {
                            format!(
                                "Настройки Portable перенесены в %APPDATA%\\Noctis (бэкап: {}); запущена установка Noctis v{installer_version} для всех пользователей.",
                                bak.file_name().unwrap_or_default().to_string_lossy()
                            )
                        } else {
                            format!(
                                "Настройки Portable перенесены в %APPDATA%\\Noctis с шифрованием DPAPI; запущена установка Noctis v{installer_version} для всех пользователей."
                            )
                        }
                    } else {
                        format!(
                            "Запущена установка Noctis v{installer_version} для всех пользователей (Program Files)."
                        )
                    },
                );
                let _ = xray.stop(None);
                let handle = app_clone.clone();
                // Leak `_read_lock` intentionally until the OS closes all handles on process exit
                // so the verified installer stays write/rename-locked while NSIS initializes.
                std::mem::forget(downloaded);
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(60));
                    handle.exit(0);
                });
                Ok(true)
            }
            Ok(false) => {
                if let Some(g) = migration_guard {
                    g.rollback();
                }
                downloaded.cleanup();
                xray.push_log(
                    Some(&app_clone),
                    "INFO",
                    "Установка для всех пользователей отменена (UAC отклонён).".to_string(),
                );
                Ok(false)
            }
            Err(err) => {
                if let Some(g) = migration_guard {
                    g.rollback();
                }
                downloaded.cleanup();
                Err(err)
            }
        }
    })
    .await
    .map_err(|e| format!("Ошибка запуска установщика: {e}"))?
}

#[tauri::command]
pub async fn reset_network_state(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<ConnectionStatus, String> {
    let xray = Arc::clone(&state.xray);
    let data_dir = state.store.data_dir().to_path_buf();
    tauri::async_runtime::spawn_blocking(move || {
        let status = xray.stop(Some(&app))?;
        let _ = force_reset_system_proxy(&data_dir);
        flush_dns_cache();
        xray.push_log(
            Some(&app),
            "INFO",
            "Сеть сброшена: системный прокси Windows восстановлен и DNS-кэш очищен.".to_string(),
        );
        Ok(status)
    })
    .await
    .map_err(|e| format!("Ошибка сброса сети: {e}"))?
}

#[tauri::command]
pub fn copy_secret_to_clipboard(text: String) -> Result<(), String> {
    let secret = zeroize::Zeroizing::new(text);
    crate::system::copy_secret_to_clipboard(&secret)
}

#[tauri::command]
pub async fn export_encrypted_backup(
    app: AppHandle,
    state: State<'_, AppState>,
    password: String,
) -> Result<BackupExportResult, String> {
    let password = zeroize::Zeroizing::new(password);
    let settings = state
        .settings
        .lock()
        .map_err(|_| "settings lock poisoned".to_string())?
        .clone();
    let data_dir = state.store.data_dir().to_path_buf();
    let xray = Arc::clone(&state.xray);
    tauri::async_runtime::spawn_blocking(move || {
        let res = export_encrypted_backup_to_file(&settings, &password, &data_dir)?;
        xray.push_log(
            Some(&app),
            "INFO",
            format!(
                "Сохранена зашифрованная резервная копия ({} Б): {}",
                res.size_bytes, res.path
            ),
        );
        Ok(res)
    })
    .await
    .map_err(|e| format!("Ошибка создания резервной копии: {e}"))?
}

#[tauri::command]
pub async fn import_encrypted_backup(
    app: AppHandle,
    state: State<'_, AppState>,
    raw: String,
    password: String,
) -> Result<BootstrapState, String> {
    let password = zeroize::Zeroizing::new(password);
    ensure_writable(state.read_only)?;
    let store = Arc::clone(&state.store);
    let settings_arc = Arc::clone(&state.settings);
    let xray = Arc::clone(&state.xray);
    let session_mode_arc = Arc::clone(&state.session_proxy_mode);
    let app_clone = app.clone();

    let (needs_task_removal, skipped_servers) = tauri::async_runtime::spawn_blocking(move || {
        let (mut restored, skipped_insecure) =
            crate::system::backup::import_encrypted_backup_with_report(&raw, &password)?;
        let should_sync = {
            let mut guard = settings_arc
                .lock()
                .map_err(|_| "settings lock poisoned".to_string())?;
            let prev_needs_task =
                guard.prefs.proxy_mode == "tun" || guard.prefs.tun_auto_elevate;
            preserve_machine_local_prefs(&mut restored, &guard);
            let next_needs_task =
                restored.prefs.proxy_mode == "tun" || restored.prefs.tun_auto_elevate;
            let should_sync = restored.prefs.autostart && prev_needs_task != next_needs_task;
            store.save(&restored)?;
            *guard = restored;
            *session_mode_arc.lock().unwrap_or_else(|e| e.into_inner()) = None;
            should_sync
        };
        let _ = xray.stop(Some(&app_clone));
        let mut needs_elevated_task_removal = false;
        if should_sync {
            let settings_for_sync = Arc::clone(&settings_arc);
            match crate::system::autostart::sync_autostart(
                || {
                    let g = settings_for_sync
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    (
                        g.prefs.autostart,
                        g.prefs.proxy_mode == "tun" || g.prefs.tun_auto_elevate,
                    )
                },
                is_elevated(),
                false,
            ) {
                Ok(outcome) => {
                    needs_elevated_task_removal = outcome.needs_elevated_task_removal;
                    if let Some(note) = outcome.notice {
                        xray.push_log(Some(&app_clone), "WARN", note);
                    }
                }
                Err(err) => xray.push_log(Some(&app_clone), "WARN", err),
            }
        }
        if skipped_insecure > 0 {
            xray.push_log(
                Some(&app_clone),
                "WARN",
                format!(
                    "Из резервной копии пропущено серверов с неподдерживаемым шифрованием или без TLS: {skipped_insecure}."
                ),
            );
        }
        xray.push_log(
            Some(&app_clone),
            "INFO",
            "Настройки, серверы и подписки восстановлены из зашифрованной резервной копии (локальные настройки автозапуска и LAN сохранены)."
                .to_string(),
        );
        crate::system::tray::refresh_tray_status(&app_clone, false, None, false);
        Ok::<(bool, usize), String>((needs_elevated_task_removal, skipped_insecure))
    })
    .await
    .map_err(|e| format!("Ошибка импорта резервной копии: {e}"))??;

    let mut boot = get_bootstrap_state(state)?;
    boot.connection.needs_elevated_task_removal = needs_task_removal;
    boot.skipped_servers = skipped_servers;
    Ok(boot)
}

#[tauri::command]
pub async fn check_xray_core_update(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<crate::xray::updater::XrayCheckResult, String> {
    let socks_proxy_url = {
        let guard = state
            .settings
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        state
            .xray
            .status()
            .connected
            .then(|| guard.prefs.local_socks5_proxy_url())
    };
    let data_dir = state.store.data_dir().to_path_buf();
    let read_only = state.read_only;
    let xray = Arc::clone(&state.xray);
    let start_gen = xray.current_generation();
    tauri::async_runtime::spawn_blocking(move || {
        match crate::xray::updater::check_xray_core_update(
            &data_dir,
            socks_proxy_url.as_deref(),
            read_only,
        ) {
            Ok(res) => {
                xray.push_log(Some(&app), "INFO", res.message.clone());
                Ok(res)
            }
            Err(err) => {
                // If VPN state changed mid-check (e.g. server switch, tray disconnect, netwatch),
                // return a clean neutral result instead of surfacing a transient socket error.
                if xray.current_generation() != start_gen {
                    let current = crate::xray::updater::resolve_active_xray(&data_dir).ok();
                    let current_ver = current
                        .as_ref()
                        .map(|r| r.version.clone())
                        .unwrap_or_else(|| crate::XRAY_PINNED_VERSION.to_string());
                    let is_custom = current.as_ref().is_some_and(|r| r.is_custom);
                    let needs_elevation =
                        crate::xray::updater::xray_core_needs_elevation(&data_dir);
                    return Ok(crate::xray::updater::XrayCheckResult {
                        current_version: current_ver.clone(),
                        latest_version: current_ver,
                        update_available: false,
                        is_custom,
                        pinned_version: crate::XRAY_PINNED_VERSION.to_string(),
                        can_install: !read_only && !needs_elevation,
                        needs_elevation,
                        message:
                            "Проверка прервана из-за переключения подключения — повторите попытку."
                                .to_string(),
                    });
                }
                Err(err)
            }
        }
    })
    .await
    .map_err(|e| format!("Ошибка проверки версии Xray-core: {e}"))?
}

#[tauri::command]
pub async fn update_xray_core(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<crate::commands::XrayUpdateResponse, String> {
    ensure_writable(state.read_only)?;
    let (socks_proxy_url, user_ctx) = {
        let guard = state
            .settings
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        let socks = state
            .xray
            .status()
            .connected
            .then(|| guard.prefs.local_socks5_proxy_url());
        let srv = guard
            .active_server_id
            .as_deref()
            .and_then(|id| guard.servers.iter().find(|s| s.id == id))
            .or_else(|| guard.servers.first())
            .cloned();
        let preset = guard.prefs.active_preset().cloned();
        let eff_prefs = state.effective_prefs(&guard.prefs);
        let ctx = srv.zip(preset).map(|(s, p)| (eff_prefs, s, p));
        (socks, ctx)
    };

    let data_dir = state.store.data_dir().to_path_buf();
    let res_dir = app.path().resource_dir().ok();
    let app_clone = app.clone();

    state.xray.push_log(
        Some(&app),
        "INFO",
        "Проверка обновлений ядра Xray-core на GitHub...".to_string(),
    );

    tauri::async_runtime::spawn_blocking(move || {
        let _busy_guard = crate::xray::updater::acquire_xray_update_guard()?;
        let st_ref = app_clone.state::<AppState>();
        let user_ctx_refs = user_ctx.as_ref().map(|(prefs, s, p)| (prefs, s, p));
        let staged_opt = match crate::xray::updater::stage_xray_core_update(
            &data_dir,
            res_dir.as_deref(),
            socks_proxy_url.as_deref(),
            user_ctx_refs,
        ) {
            Ok(v) => v,
            Err(err) => {
                st_ref.xray.push_log(
                    Some(&app_clone),
                    "WARN",
                    format!("Обновление ядра Xray-core не выполнено: {err}"),
                );
                return Err(err);
            }
        };
        let Some(staged) = staged_opt else {
            let cur = crate::xray::updater::resolve_active_xray(&data_dir)?;
            let msg = format!("Установлена актуальная версия Xray-core ({}).", cur.version);
            st_ref.xray.push_log(Some(&app_clone), "INFO", msg.clone());
            return Ok(crate::commands::XrayUpdateResponse {
                updated: false,
                version: cur.version,
                pinned_version: crate::XRAY_PINNED_VERSION.to_string(),
                is_custom: cur.is_custom,
                message: msg,
                connection: None,
            });
        };

        // Validate active preset geo tags BEFORE stopping VPN so invalid geo rules never
        // trigger a false Xray-core rollback blaming the new binary.
        if let Some((_, _, ref preset)) = user_ctx {
            let (_, geo_idx) =
                get_or_load_geo_index(&st_ref.geo_index, &data_dir, res_dir.as_deref())?;
            let issues = validate_preset_geo_tags(preset, &geo_idx);
            if !issues.is_empty() {
                let tags: Vec<String> = issues.into_iter().map(|i| i.tag).collect();
                return Err(format!(
                    "Обновление ядра отменено: неизвестные geo-теги в активном пресете ({}). Исправьте правила или обновите geo-базу.",
                    tags.join(", ")
                ));
            }
        }

        let (was_active, post_gen, activate_res) =
            st_ref
                .xray
                .stop_and_run_exclusive(Some(&app_clone), false, || {
                    crate::xray::updater::activate_staged_xray(&data_dir, &staged)
                });
        let backup = match activate_res {
            Ok(b) => b,
            Err(err) => {
                if was_active {
                    let _ = crate::commands::connection::connect_blocking_if_gen(
                        &app_clone, &st_ref, post_gen,
                    );
                }
                return Err(err);
            }
        };

        let connection = if was_active {
            match crate::commands::connection::connect_blocking_if_gen(
                &app_clone, &st_ref, post_gen,
            ) {
                crate::commands::connection::CasConnectOutcome::Connected
                | crate::commands::connection::CasConnectOutcome::Superseded => {
                    crate::xray::updater::cleanup_xray_backup(&backup);
                    Some(st_ref.xray.status())
                }
                crate::commands::connection::CasConnectOutcome::Failed {
                    error: start_err, ..
                } => {
                    st_ref.xray.push_log(
                        Some(&app_clone),
                        "WARN",
                        format!(
                            "Новое ядро Xray-core {} не смогло запуститься ({start_err}) — выполняется автоматический откат...",
                            staged.version
                        ),
                    );
                    let (_, rb_gen, _) =
                        st_ref
                            .xray
                            .stop_and_run_exclusive(Some(&app_clone), true, || {
                                crate::xray::updater::rollback_xray_backup(&backup);
                            });
                    if let crate::commands::connection::CasConnectOutcome::Failed {
                        error: rollback_err,
                        ..
                    } = crate::commands::connection::connect_blocking_if_gen(
                        &app_clone, &st_ref, rb_gen,
                    ) {
                        st_ref.xray.push_log(
                            Some(&app_clone),
                            "ERROR",
                            format!(
                                "Не удалось восстановить соединение после отката ядра: {rollback_err}"
                            ),
                        );
                        let mut st = st_ref.xray.status();
                        st.error = Some(rollback_err);
                        let _ = tauri::Emitter::emit(&app_clone, "connection-state", &st);
                    }
                    return Err(format!(
                        "Новое ядро Xray-core {} не смогло запуститься ({start_err}). Выполнен автоматический откат на предыдущую рабочую версию.",
                        staged.version
                    ));
                }
            }
        } else {
            crate::xray::updater::cleanup_xray_backup(&backup);
            None
        };

        let msg = format!(
            "Ядро Xray-core обновлено до {} (SHA-256 и совместимость конфига проверены).",
            staged.version
        );
        st_ref.xray.push_log(Some(&app_clone), "INFO", msg.clone());
        Ok(crate::commands::XrayUpdateResponse {
            updated: true,
            version: staged.version.clone(),
            pinned_version: crate::XRAY_PINNED_VERSION.to_string(),
            is_custom: true,
            message: msg,
            connection,
        })
    })
    .await
    .map_err(|e| format!("Ошибка обновления ядра Xray-core: {e}"))?
}

#[tauri::command]
pub async fn reset_xray_core(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<crate::commands::XrayUpdateResponse, String> {
    ensure_writable(state.read_only)?;
    let data_dir = state.store.data_dir().to_path_buf();
    let app_clone = app.clone();

    tauri::async_runtime::spawn_blocking(move || {
        let _busy_guard = crate::xray::updater::acquire_xray_update_guard()?;
        // Verify elevation/reparse preconditions BEFORE stopping the live VPN connection.
        crate::xray::updater::preflight_modify_xray_core(&data_dir, "сброса")?;
        let st_ref = app_clone.state::<AppState>();
        let (was_active, post_gen, remove_res) =
            st_ref
                .xray
                .stop_and_run_exclusive(Some(&app_clone), false, || {
                    crate::xray::updater::remove_xray_core_override(&data_dir)
                });
        if let Err(err) = remove_res {
            if was_active {
                let _ = crate::commands::connection::connect_blocking_if_gen(
                    &app_clone, &st_ref, post_gen,
                );
            }
            return Err(err);
        }
        let connection = if was_active {
            match crate::commands::connection::connect_blocking_if_gen(
                &app_clone, &st_ref, post_gen,
            ) {
                crate::commands::connection::CasConnectOutcome::Connected
                | crate::commands::connection::CasConnectOutcome::Superseded => {
                    Some(st_ref.xray.status())
                }
                crate::commands::connection::CasConnectOutcome::Failed { error: err, .. } => {
                    let mut st = st_ref.xray.status();
                    st.error = Some(err);
                    Some(st)
                }
            }
        } else {
            None
        };
        let msg = format!(
            "Возвращено встроенное ядро Xray-core {}.",
            crate::XRAY_PINNED_VERSION
        );
        st_ref.xray.push_log(Some(&app_clone), "INFO", msg.clone());
        Ok(crate::commands::XrayUpdateResponse {
            updated: true,
            version: crate::XRAY_PINNED_VERSION.to_string(),
            pinned_version: crate::XRAY_PINNED_VERSION.to_string(),
            is_custom: false,
            message: msg,
            connection,
        })
    })
    .await
    .map_err(|e| format!("Ошибка сброса ядра Xray-core: {e}"))?
}

#[tauri::command]
pub fn open_release_page(url: String) -> Result<(), String> {
    open_verified_release_url(&url)
}
