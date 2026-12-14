use serde::Serialize;
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tauri::{AppHandle, Manager, State};

use crate::{
    routing::{get_or_load_geo_index, update_geo_databases, validate_preset_geo_tags, GeoTagIssue},
    store::{Preferences, ServerProfile, ServerView, Subscription, SubscriptionView},
    system::{
        autostart::{remove_elevated_task_with_uac, sync_autostart},
        diagnostics::{
            export_diagnostics_zip, preview_diagnostics, reveal_diagnostics_file,
            DiagnosticsContext, DiagnosticsExportResult, DiagnosticsPreview,
        },
        flush_dns_cache, is_elevated,
        processes::{scan_processes_and_services, ProcessCandidate},
        request_uac_relaunch,
        updater::{
            check_updates, install_signed_update, open_verified_release_url, UpdateCheckResult,
        },
    },
    xray::{
        parser::{fetch_subscription, next_id, parse_import_text},
        runner::{probe_real_delays, ConnectionStatus, LogEntry, TrafficStats},
    },
    AppState, XRAY_PINNED_VERSION,
};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    pub version: String,
    pub xray_version: String,
    pub is_portable: bool,
    pub is_elevated: bool,
    pub data_dir: String,
    pub startup_warning: Option<String>,
    pub read_only: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapState {
    pub info: AppInfo,
    pub prefs: Preferences,
    pub servers: Vec<ServerView>,
    pub subscriptions: Vec<SubscriptionView>,
    pub active_server_id: Option<String>,
    pub connection: ConnectionStatus,
    pub traffic: TrafficStats,
    pub logs: Vec<LogEntry>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportResponse {
    pub servers: Vec<ServerView>,
    pub active_server_id: Option<String>,
    pub imported_count: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteServerResponse {
    pub servers: Vec<ServerView>,
    pub active_server_id: Option<String>,
    pub connection: ConnectionStatus,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionMutationResponse {
    pub subscriptions: Vec<SubscriptionView>,
    pub servers: Vec<ServerView>,
    pub active_server_id: Option<String>,
    pub imported_count: usize,
    pub warning: Option<String>,
    pub errors: Vec<String>,
    pub connection: Option<ConnectionStatus>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PresetGeoReport {
    pub preset_id: String,
    pub preset_name: String,
    pub issues: Vec<GeoTagIssue>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoUpdateResponse {
    pub source: String,
    pub geosite_count: usize,
    pub geoip_count: usize,
    pub preset_reports: Vec<PresetGeoReport>,
}

fn ensure_writable(read_only: bool) -> Result<(), String> {
    if read_only {
        return Err(
            "Сохранение отключено: исходный settings.json открыт в режиме только для чтения."
                .to_string(),
        );
    }
    Ok(())
}

fn core_prefs_changed(old: &Preferences, new: &Preferences) -> bool {
    old.proxy_mode != new.proxy_mode
        || old.socks_port != new.socks_port
        || old.http_port != new.http_port
        || old.allow_lan != new.allow_lan
        || old.lan_user != new.lan_user
        || old.lan_pass != new.lan_pass
        || old.mux_enabled != new.mux_enabled
        || old.tls_fragment != new.tls_fragment
        || old.tun_mtu != new.tun_mtu
        || old.tun_name != new.tun_name
        || old.tun_wfp_block_leak != new.tun_wfp_block_leak
        || old.kill_switch != new.kill_switch
        || old.debug_mode != new.debug_mode
        || old.active_preset_id != new.active_preset_id
        || old.dns != new.dns
        || old.presets != new.presets
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Preserves existing server IDs for matching `(name, address, port)` entries during
/// subscription refresh so active connections and selection stay linked to the same ID.
fn preserve_subscription_server_ids(
    old_sub_servers: &[ServerProfile],
    new_servers: &mut [ServerProfile],
) {
    let mut old_ids: HashMap<(String, String, u16), Vec<String>> = HashMap::new();
    for srv in old_sub_servers {
        old_ids
            .entry((srv.name.clone(), srv.address.clone(), srv.port))
            .or_default()
            .push(srv.id.clone());
    }
    for srv in new_servers {
        let key = (srv.name.clone(), srv.address.clone(), srv.port);
        if let Some(bucket) = old_ids.get_mut(&key) {
            if let Some(existing_id) = bucket.pop() {
                srv.id = existing_id;
            }
        }
    }
}

pub(crate) fn connect_blocking(
    app: &AppHandle,
    state: &AppState,
) -> Result<ConnectionStatus, String> {
    let (prefs, server, preset) = {
        let guard = state
            .settings
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        let srv = guard
            .active_server_id
            .as_deref()
            .and_then(|id| guard.servers.iter().find(|s| s.id == id))
            .or_else(|| guard.servers.first())
            .cloned()
            .ok_or_else(|| {
                "Сначала добавьте профиль сервера через «Вставить конфиг».".to_string()
            })?;
        let preset = guard
            .prefs
            .active_preset()
            .cloned()
            .ok_or_else(|| "Не найден активный пресет маршрутизации.".to_string())?;
        (guard.prefs.clone(), srv, preset)
    };

    let my_gen = state.xray.bump_generation();
    let res_dir = app.path().resource_dir().ok();
    let (_, geo_idx) =
        get_or_load_geo_index(&state.geo_index, state.store.data_dir(), res_dir.as_deref())?;
    let issues = validate_preset_geo_tags(&preset, &geo_idx);
    if !issues.is_empty() {
        let tags: Vec<String> = issues.into_iter().map(|i| i.tag).collect();
        return Err(format!(
            "Неизвестные geo-теги в активном пресете ({}): исправьте правила или обновите geo-базу.",
            tags.join(", ")
        ));
    }

    state.xray.start(
        app,
        state.store.data_dir(),
        res_dir.as_deref(),
        &prefs,
        &server,
        &preset,
        Some(my_gen),
    )
}

#[tauri::command]
pub fn get_bootstrap_state(state: State<'_, AppState>) -> Result<BootstrapState, String> {
    let guard = state
        .settings
        .lock()
        .map_err(|_| "settings lock poisoned".to_string())?;
    Ok(BootstrapState {
        info: AppInfo {
            version: env!("CARGO_PKG_VERSION").to_string(),
            xray_version: XRAY_PINNED_VERSION.to_string(),
            is_portable: state.store.is_portable(),
            is_elevated: is_elevated(),
            data_dir: state.store.data_dir().to_string_lossy().into_owned(),
            startup_warning: state.startup_warning.clone(),
            read_only: state.read_only,
        },
        prefs: guard.prefs.clone(),
        servers: guard.servers.iter().map(ServerView::from).collect(),
        subscriptions: guard
            .subscriptions
            .iter()
            .map(SubscriptionView::from)
            .collect(),
        active_server_id: guard.active_server_id.clone(),
        connection: state.xray.status(),
        traffic: state.xray.traffic(),
        logs: state.xray.logs(),
    })
}

#[tauri::command]
pub async fn save_preferences(
    app: AppHandle,
    state: State<'_, AppState>,
    prefs: Preferences,
) -> Result<ConnectionStatus, String> {
    ensure_writable(state.read_only)?;
    prefs.validate()?;

    let store = Arc::clone(&state.store);
    let settings_arc = Arc::clone(&state.settings);
    let xray = Arc::clone(&state.xray);
    let geo_cache = Arc::clone(&state.geo_index);
    let res_dir = app.path().resource_dir().ok();

    tauri::async_runtime::spawn_blocking(move || {
        let (should_restart, sync_auto, flush_fakeip, active_server, active_preset, my_gen) = {
            let mut guard = settings_arc
                .lock()
                .map_err(|_| "settings lock poisoned".to_string())?;
            let changed = core_prefs_changed(&guard.prefs, &prefs);
            let auto_changed = guard.prefs.autostart != prefs.autostart
                || guard.prefs.proxy_mode != prefs.proxy_mode
                || guard.prefs.tun_auto_elevate != prefs.tun_auto_elevate;
            let fakeip_disabled = guard.prefs.dns.fake_ip && !prefs.dns.fake_ip;

            let mut updated = guard.clone();
            updated.prefs = prefs.clone();
            store.save(&updated)?;
            *guard = updated;
            let gen_val = xray.bump_generation();

            let connected = xray.status().connected;
            if connected && changed {
                let srv = guard
                    .active_server_id
                    .as_deref()
                    .and_then(|id| guard.servers.iter().find(|s| s.id == id))
                    .or_else(|| guard.servers.first())
                    .cloned();
                let preset = guard.prefs.active_preset().cloned();
                (true, auto_changed, fakeip_disabled, srv, preset, gen_val)
            } else {
                (false, auto_changed, fakeip_disabled, None, None, gen_val)
            }
        };

        if flush_fakeip {
            flush_dns_cache();
        }

        let mut notice: Option<String> = None;
        let mut needs_elevated_task_removal = false;
        if sync_auto {
            let needs_task = prefs.proxy_mode == "tun" || prefs.tun_auto_elevate;
            // Never pop a surprise UAC dialog on background settings save; ask the UI to confirm first.
            match sync_autostart(prefs.autostart, needs_task, is_elevated(), false) {
                Ok(outcome) => {
                    needs_elevated_task_removal = outcome.needs_elevated_task_removal;
                    if let Some(note) = outcome.notice {
                        xray.push_log(Some(&app), "WARN", note.clone());
                        notice = Some(note);
                    }
                }
                Err(err) => {
                    xray.push_log(Some(&app), "WARN", err.clone());
                    notice = Some(err);
                }
            }
        }

        let mut status = if should_restart {
            if let (Some(srv), Some(preset)) = (active_server, active_preset) {
                let (_, geo_idx) =
                    get_or_load_geo_index(&geo_cache, store.data_dir(), res_dir.as_deref())?;
                let issues = validate_preset_geo_tags(&preset, &geo_idx);
                if !issues.is_empty() {
                    let tags: Vec<String> = issues.into_iter().map(|i| i.tag).collect();
                    let _ = xray.stop(Some(&app));
                    return Err(format!(
                        "Подключение остановлено: неизвестные geo-теги в пресете: {}.",
                        tags.join(", ")
                    ));
                }
                xray.start(
                    &app,
                    store.data_dir(),
                    res_dir.as_deref(),
                    &prefs,
                    &srv,
                    &preset,
                    Some(my_gen),
                )?
            } else {
                xray.status()
            }
        } else {
            xray.status()
        };

        status.needs_elevated_task_removal = needs_elevated_task_removal;
        if status.error.is_none() {
            status.error = notice;
        }
        Ok(status)
    })
    .await
    .map_err(|e| format!("Ошибка фоновой задачи сохранения: {e}"))?
}

#[tauri::command]
pub async fn select_server(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<ConnectionStatus, String> {
    ensure_writable(state.read_only)?;

    let store = Arc::clone(&state.store);
    let settings_arc = Arc::clone(&state.settings);
    let xray = Arc::clone(&state.xray);
    let res_dir = app.path().resource_dir().ok();

    tauri::async_runtime::spawn_blocking(move || {
        let (reconnect_target, prefs, preset, my_gen) = {
            let mut guard = settings_arc
                .lock()
                .map_err(|_| "settings lock poisoned".to_string())?;
            let srv = guard
                .servers
                .iter()
                .find(|s| s.id == id)
                .cloned()
                .ok_or_else(|| "Выбранный сервер не найден.".to_string())?;

            let mut updated = guard.clone();
            updated.active_server_id = Some(id.clone());
            store.save(&updated)?;
            *guard = updated;
            let gen_val = xray.bump_generation();

            let status = xray.status();
            if status.connected && status.server_id.as_deref() != Some(id.as_str()) {
                (
                    Some(srv),
                    Some(guard.prefs.clone()),
                    guard.prefs.active_preset().cloned(),
                    gen_val,
                )
            } else {
                (None, None, None, gen_val)
            }
        };

        if let (Some(srv), Some(prefs), Some(preset)) = (reconnect_target, prefs, preset) {
            return xray.start(
                &app,
                store.data_dir(),
                res_dir.as_deref(),
                &prefs,
                &srv,
                &preset,
                Some(my_gen),
            );
        }

        Ok(xray.status())
    })
    .await
    .map_err(|e| format!("Ошибка переключения сервера: {e}"))?
}

#[tauri::command]
pub async fn import_configs(
    app: AppHandle,
    state: State<'_, AppState>,
    raw: String,
) -> Result<ImportResponse, String> {
    ensure_writable(state.read_only)?;

    let store = Arc::clone(&state.store);
    let settings_arc = Arc::clone(&state.settings);
    let xray = Arc::clone(&state.xray);

    tauri::async_runtime::spawn_blocking(move || {
        let parsed = parse_import_text(&raw);
        if parsed.servers.is_empty() {
            return Err(parsed.errors.join("\n"));
        }

        let imported_count = parsed.servers.len();
        let (servers_view, active_server_id) = {
            let mut guard = settings_arc
                .lock()
                .map_err(|_| "settings lock poisoned".to_string())?;
            let mut updated = guard.clone();
            updated.servers.extend(parsed.servers);
            if updated.active_server_id.is_none() {
                updated.active_server_id = updated.servers.first().map(|s| s.id.clone());
            }
            store.save(&updated)?;
            *guard = updated;
            (
                guard.servers.iter().map(ServerView::from).collect(),
                guard.active_server_id.clone(),
            )
        };

        xray.push_log(
            Some(&app),
            "INFO",
            format!("Импортировано профилей: {imported_count}."),
        );

        Ok(ImportResponse {
            servers: servers_view,
            active_server_id,
            imported_count,
            errors: parsed.errors,
        })
    })
    .await
    .map_err(|e| format!("Ошибка импорта: {e}"))?
}

#[tauri::command]
pub async fn delete_server(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<DeleteServerResponse, String> {
    ensure_writable(state.read_only)?;

    let store = Arc::clone(&state.store);
    let settings_arc = Arc::clone(&state.settings);
    let xray = Arc::clone(&state.xray);

    tauri::async_runtime::spawn_blocking(move || {
        let (servers_view, active_server_id, should_stop) = {
            let mut guard = settings_arc
                .lock()
                .map_err(|_| "settings lock poisoned".to_string())?;
            let mut updated = guard.clone();
            updated.servers.retain(|s| s.id != id);
            if updated.active_server_id.as_deref() == Some(id.as_str()) {
                updated.active_server_id = updated.servers.first().map(|s| s.id.clone());
            }
            store.save(&updated)?;
            *guard = updated;

            let status = xray.status();
            let orphaned = status.connected
                && status
                    .server_id
                    .as_deref()
                    .is_some_and(|sid| sid == id || !guard.servers.iter().any(|s| s.id == sid));
            (
                guard.servers.iter().map(ServerView::from).collect(),
                guard.active_server_id.clone(),
                orphaned,
            )
        };

        let connection = if should_stop {
            xray.stop(Some(&app))?
        } else {
            xray.status()
        };

        Ok(DeleteServerResponse {
            servers: servers_view,
            active_server_id,
            connection,
        })
    })
    .await
    .map_err(|e| format!("Ошибка удаления профиля: {e}"))?
}

#[tauri::command]
pub async fn add_subscription(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
    url: String,
    via_tunnel: bool,
) -> Result<SubscriptionMutationResponse, String> {
    ensure_writable(state.read_only)?;

    let socks_proxy_url = if via_tunnel {
        if !state.xray.status().connected {
            return Err(
                "Чтобы загрузить подписку через туннель, сначала подключитесь к серверу."
                    .to_string(),
            );
        }
        let guard = state
            .settings
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        Some(guard.prefs.local_socks5_proxy_url())
    } else {
        None
    };

    let url_trimmed = url.trim().to_string();
    let fetched = tauri::async_runtime::spawn_blocking(move || {
        fetch_subscription(&url_trimmed, socks_proxy_url.as_deref())
    })
    .await
    .map_err(|e| format!("Ошибка фоновой задачи подписки: {e}"))??;

    let sub_id = next_id("sub");
    let resolved_name = if !name.trim().is_empty() {
        name.trim().to_string()
    } else if let Some(hint) = fetched.name_hint {
        hint
    } else {
        url::Url::parse(url.trim())
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_else(|| "Подписка".to_string())
    };

    let mut servers = fetched.servers;
    for srv in &mut servers {
        srv.subscription_id = Some(sub_id.clone());
    }
    let imported_count = servers.len();

    let sub = Subscription {
        id: sub_id,
        name: resolved_name.clone(),
        url: url.trim().to_string(),
        via_tunnel,
        upload: fetched.upload,
        download: fetched.download,
        total: fetched.total,
        expire: fetched.expire,
        update_interval_hours: fetched.update_interval_hours,
        updated_at: Some(now_unix_secs()),
    };

    let (subs_view, servers_view, active_server_id) = {
        let mut guard = state
            .settings
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        let mut updated = guard.clone();
        updated.subscriptions.push(sub);
        updated.servers.extend(servers);
        if updated.active_server_id.is_none() {
            updated.active_server_id = updated.servers.first().map(|s| s.id.clone());
        }
        state.store.save(&updated)?;
        *guard = updated;
        (
            guard
                .subscriptions
                .iter()
                .map(SubscriptionView::from)
                .collect(),
            guard.servers.iter().map(ServerView::from).collect(),
            guard.active_server_id.clone(),
        )
    };

    state.xray.push_log(
        Some(&app),
        "INFO",
        format!("Подписка «{resolved_name}» добавлена ({imported_count} серверов)."),
    );

    Ok(SubscriptionMutationResponse {
        subscriptions: subs_view,
        servers: servers_view,
        active_server_id,
        imported_count,
        warning: fetched.warning,
        errors: fetched.errors,
        connection: None,
    })
}

#[tauri::command]
pub async fn refresh_subscription(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<SubscriptionMutationResponse, String> {
    ensure_writable(state.read_only)?;

    let (sub_url, via_tunnel, socks_proxy_url, sub_name) = {
        let guard = state
            .settings
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        let sub = guard
            .subscriptions
            .iter()
            .find(|s| s.id == id)
            .ok_or_else(|| "Подписка не найдена.".to_string())?;
        (
            sub.url.clone(),
            sub.via_tunnel,
            guard.prefs.local_socks5_proxy_url(),
            sub.name.clone(),
        )
    };

    let proxy_url = if via_tunnel {
        if !state.xray.status().connected {
            return Err(
                "Для этой подписки включено обновление через туннель — сначала подключитесь."
                    .to_string(),
            );
        }
        Some(socks_proxy_url)
    } else {
        None
    };

    let fetched = tauri::async_runtime::spawn_blocking(move || {
        fetch_subscription(&sub_url, proxy_url.as_deref())
    })
    .await
    .map_err(|e| format!("Ошибка обновления подписки: {e}"))??;

    let mut new_servers = fetched.servers;
    for srv in &mut new_servers {
        srv.subscription_id = Some(id.clone());
    }
    let imported_count = new_servers.len();

    let (subs_view, servers_view, active_server_id, should_stop) = {
        let mut guard = state
            .settings
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        let status = state.xray.status();
        let mut updated = guard.clone();

        let old_sub_servers: Vec<ServerProfile> = updated
            .servers
            .iter()
            .filter(|s| s.subscription_id.as_deref() == Some(id.as_str()))
            .cloned()
            .collect();
        preserve_subscription_server_ids(&old_sub_servers, &mut new_servers);

        let prev_active_name = updated
            .active_server_id
            .as_deref()
            .and_then(|aid| old_sub_servers.iter().find(|s| s.id == aid))
            .map(|s| s.name.clone());

        updated
            .servers
            .retain(|s| s.subscription_id.as_deref() != Some(id.as_str()));
        updated.servers.extend(new_servers);

        if let Some(sub) = updated.subscriptions.iter_mut().find(|s| s.id == id) {
            sub.upload = fetched.upload;
            sub.download = fetched.download;
            sub.total = fetched.total;
            sub.expire = fetched.expire;
            sub.update_interval_hours = fetched.update_interval_hours;
            sub.updated_at = Some(now_unix_secs());
        }

        let active_still_exists = updated
            .active_server_id
            .as_ref()
            .is_some_and(|aid| updated.servers.iter().any(|s| &s.id == aid));
        if !active_still_exists {
            if let Some(name) = prev_active_name {
                updated.active_server_id = updated
                    .servers
                    .iter()
                    .find(|s| s.subscription_id.as_deref() == Some(id.as_str()) && s.name == name)
                    .or_else(|| updated.servers.first())
                    .map(|s| s.id.clone());
            } else {
                updated.active_server_id = updated.servers.first().map(|s| s.id.clone());
            }
        }

        state.store.save(&updated)?;
        *guard = updated;

        let orphaned = status.connected
            && status
                .server_id
                .as_deref()
                .is_some_and(|sid| !guard.servers.iter().any(|s| s.id == sid));
        (
            guard
                .subscriptions
                .iter()
                .map(SubscriptionView::from)
                .collect(),
            guard.servers.iter().map(ServerView::from).collect(),
            guard.active_server_id.clone(),
            orphaned,
        )
    };

    let (connection, stop_notice) = if should_stop {
        let xray = Arc::clone(&state.xray);
        let app_stop = app.clone();
        let stopped = tauri::async_runtime::spawn_blocking(move || xray.stop(Some(&app_stop)))
            .await
            .map_err(|e| format!("Ошибка остановки удалённого сервера: {e}"))??;
        let msg = format!(
            "Текущий сервер был удалён из подписки «{sub_name}» — подключение остановлено."
        );
        state.xray.push_log(Some(&app), "WARN", msg.clone());
        (Some(stopped), Some(msg))
    } else {
        (None, None)
    };

    let combined_warning = match (stop_notice, fetched.warning) {
        (Some(a), Some(b)) => Some(format!("{a} {b}")),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    state.xray.push_log(
        Some(&app),
        "INFO",
        format!("Подписка «{sub_name}» обновлена ({imported_count} серверов)."),
    );

    Ok(SubscriptionMutationResponse {
        subscriptions: subs_view,
        servers: servers_view,
        active_server_id,
        imported_count,
        warning: combined_warning,
        errors: fetched.errors,
        connection,
    })
}

#[tauri::command]
pub async fn set_subscription_via_tunnel(
    state: State<'_, AppState>,
    id: String,
    via_tunnel: bool,
) -> Result<Vec<SubscriptionView>, String> {
    ensure_writable(state.read_only)?;
    let store = Arc::clone(&state.store);
    let settings_arc = Arc::clone(&state.settings);

    tauri::async_runtime::spawn_blocking(move || {
        let mut guard = settings_arc
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        let mut updated = guard.clone();
        let sub = updated
            .subscriptions
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or_else(|| "Подписка не найдена.".to_string())?;
        sub.via_tunnel = via_tunnel;
        store.save(&updated)?;
        *guard = updated;
        Ok(guard
            .subscriptions
            .iter()
            .map(SubscriptionView::from)
            .collect())
    })
    .await
    .map_err(|e| format!("Ошибка обновления подписки: {e}"))?
}

#[tauri::command]
pub async fn delete_subscription(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<SubscriptionMutationResponse, String> {
    ensure_writable(state.read_only)?;

    let store = Arc::clone(&state.store);
    let settings_arc = Arc::clone(&state.settings);
    let xray = Arc::clone(&state.xray);

    tauri::async_runtime::spawn_blocking(move || {
        let (subs_view, servers_view, active_server_id, should_stop) = {
            let mut guard = settings_arc
                .lock()
                .map_err(|_| "settings lock poisoned".to_string())?;
            let status = xray.status();
            let mut updated = guard.clone();
            updated.subscriptions.retain(|s| s.id != id);
            updated
                .servers
                .retain(|s| s.subscription_id.as_deref() != Some(id.as_str()));
            if updated
                .active_server_id
                .as_ref()
                .is_some_and(|aid| !updated.servers.iter().any(|s| &s.id == aid))
            {
                updated.active_server_id = updated.servers.first().map(|s| s.id.clone());
            }
            store.save(&updated)?;
            *guard = updated;

            let orphaned = status.connected
                && status
                    .server_id
                    .as_deref()
                    .is_some_and(|sid| !guard.servers.iter().any(|s| s.id == sid));
            (
                guard
                    .subscriptions
                    .iter()
                    .map(SubscriptionView::from)
                    .collect(),
                guard.servers.iter().map(ServerView::from).collect(),
                guard.active_server_id.clone(),
                orphaned,
            )
        };

        let connection = if should_stop {
            Some(xray.stop(Some(&app))?)
        } else {
            None
        };

        Ok(SubscriptionMutationResponse {
            subscriptions: subs_view,
            servers: servers_view,
            active_server_id,
            imported_count: 0,
            warning: None,
            errors: Vec::new(),
            connection,
        })
    })
    .await
    .map_err(|e| format!("Ошибка удаления подписки: {e}"))?
}

#[tauri::command]
pub async fn connect(app: AppHandle) -> Result<ConnectionStatus, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        connect_blocking(&app, &state)
    })
    .await
    .map_err(|e| format!("Ошибка запуска подключения: {e}"))?
}

#[tauri::command]
pub async fn disconnect(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<ConnectionStatus, String> {
    let xray = Arc::clone(&state.xray);
    tauri::async_runtime::spawn_blocking(move || xray.stop(Some(&app)))
        .await
        .map_err(|e| format!("Ошибка отключения: {e}"))?
}

#[tauri::command]
pub async fn test_all_delays(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<ServerView>, String> {
    let servers = {
        let guard = state
            .settings
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        guard.servers.clone()
    };
    if servers.is_empty() {
        return Ok(Vec::new());
    }

    let data_dir = state.store.data_dir().to_path_buf();
    let res_dir = app.path().resource_dir().ok();
    state.xray.push_log(
        Some(&app),
        "INFO",
        format!("Запуск замера Real Delay для {} серверов...", servers.len()),
    );

    let delays = tauri::async_runtime::spawn_blocking(move || {
        probe_real_delays(&data_dir, res_dir.as_deref(), &servers)
    })
    .await
    .map_err(|e| format!("Ошибка фонового замера Real Delay: {e}"))??;

    let views = {
        let mut guard = state
            .settings
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        for srv in &mut guard.servers {
            if let Some(&ms) = delays.get(&srv.id) {
                srv.ping_ms = Some(ms);
            }
        }
        if !state.read_only {
            let _ = state.store.save(&guard);
        }
        guard.servers.iter().map(ServerView::from).collect()
    };

    Ok(views)
}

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
pub fn clear_logs(state: State<'_, AppState>) {
    state.xray.clear_logs();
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
    let res = check_updates(&app, is_portable, socks_proxy_url).await?;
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
    state.xray.push_log(
        Some(&app),
        "INFO",
        "Загрузка и проверка Ed25519-подписи обновления Noctis...".to_string(),
    );
    let xray = Arc::clone(&state.xray);
    let app_for_stop = app.clone();
    // Download & verify first (using active tunnel if connected), then stop Xray right before installer runs.
    install_signed_update(&app, is_portable, socks_proxy_url, move || {
        let _ = xray.stop(Some(&app_for_stop));
    })
    .await?;
    app.restart();
}

#[tauri::command]
pub fn open_release_page(url: String) -> Result<(), String> {
    open_verified_release_url(&url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_server_ids_across_subscription_refresh() {
        let old = vec![
            ServerProfile {
                id: "old-1".to_string(),
                name: "DE".to_string(),
                address: "1.1.1.1".to_string(),
                port: 443,
                ..Default::default()
            },
            ServerProfile {
                id: "old-2".to_string(),
                name: "NL".to_string(),
                address: "2.2.2.2".to_string(),
                port: 443,
                ..Default::default()
            },
        ];
        let mut refreshed = vec![
            ServerProfile {
                id: "new-a".to_string(),
                name: "DE".to_string(),
                address: "1.1.1.1".to_string(),
                port: 443,
                ..Default::default()
            },
            ServerProfile {
                id: "new-b".to_string(),
                name: "US".to_string(),
                address: "3.3.3.3".to_string(),
                port: 443,
                ..Default::default()
            },
        ];
        preserve_subscription_server_ids(&old, &mut refreshed);
        assert_eq!(refreshed[0].id, "old-1");
        assert_eq!(refreshed[1].id, "new-b");
    }
}
