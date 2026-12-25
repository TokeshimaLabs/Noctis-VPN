use std::{sync::Arc, time::Duration};
use tauri::{AppHandle, Manager, State};

use crate::{
    commands::{
        ensure_writable, get_bootstrap_state, BootstrapState, GeoUpdateResponse, PresetGeoReport,
    },
    routing::{get_or_load_geo_index, update_geo_databases, validate_preset_geo_tags, GeoTagIssue},
    system::{
        autostart::{has_reparse_point_in_data_dir, remove_elevated_task_with_uac},
        backup::{
            export_encrypted_backup_to_file, import_encrypted_backup as parse_encrypted_backup,
            preserve_machine_local_prefs, BackupExportResult,
        },
        diagnostics::{
            export_diagnostics_zip, preview_diagnostics, reveal_diagnostics_file,
            DiagnosticsContext, DiagnosticsExportResult, DiagnosticsPreview,
        },
        flush_dns_cache, force_reset_system_proxy, is_elevated,
        processes::{scan_processes_and_services, ProcessCandidate},
        request_uac_relaunch,
        updater::{
            check_updates, install_signed_update, open_verified_release_url, UpdateCheckResult,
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
    tauri::async_runtime::spawn_blocking(move || {
        let removed = remove_elevated_task_with_uac(is_elevated());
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
    let settings = state
        .settings
        .lock()
        .map_err(|_| "settings lock poisoned".to_string())?
        .clone();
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
    let settings = state
        .settings
        .lock()
        .map_err(|_| "settings lock poisoned".to_string())?
        .clone();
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
pub async fn export_encrypted_backup(
    app: AppHandle,
    state: State<'_, AppState>,
    password: String,
) -> Result<BackupExportResult, String> {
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
    ensure_writable(state.read_only)?;
    let store = Arc::clone(&state.store);
    let settings_arc = Arc::clone(&state.settings);
    let xray = Arc::clone(&state.xray);
    let app_clone = app.clone();

    tauri::async_runtime::spawn_blocking(move || {
        let mut restored = parse_encrypted_backup(&raw, &password)?;
        let _ = xray.stop(Some(&app_clone));
        let autostart_resync = {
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
            should_sync.then_some(next_needs_task)
        };
        if let Some(needs_task) = autostart_resync {
            if let Err(err) = crate::system::autostart::sync_autostart(
                true,
                needs_task,
                is_elevated(),
                false,
            ) {
                xray.push_log(Some(&app_clone), "WARN", err);
            }
        }
        xray.push_log(
            Some(&app_clone),
            "INFO",
            "Настройки, серверы и подписки восстановлены из зашифрованной резервной копии (локальные настройки автозапуска и LAN сохранены)."
                .to_string(),
        );
        crate::system::tray::refresh_tray_status(&app_clone, false, None, false);
        Ok::<(), String>(())
    })
    .await
    .map_err(|e| format!("Ошибка импорта резервной копии: {e}"))??;

    get_bootstrap_state(state)
}

#[tauri::command]
pub fn open_release_page(url: String) -> Result<(), String> {
    open_verified_release_url(&url)
}
