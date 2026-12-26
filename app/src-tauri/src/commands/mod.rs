pub mod connection;
pub mod subscriptions;
pub mod system_ops;

pub use connection::*;
pub use subscriptions::*;
pub use system_ops::*;

use serde::Serialize;
use std::sync::Arc;
use tauri::{AppHandle, Manager, State};

use crate::{
    routing::GeoTagIssue,
    store::{Preferences, ServerView, SubscriptionView},
    system::{
        autostart::{check_uac_elevation_safety, sync_autostart},
        flush_dns_cache, is_elevated,
    },
    xray::runner::{ConnectionStatus, LogEntry, TrafficStats},
    AppState, XRAY_PINNED_VERSION,
};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    pub version: String,
    pub xray_version: String,
    pub xray_pinned_version: String,
    pub xray_is_custom: bool,
    pub is_portable: bool,
    pub is_elevated: bool,
    pub data_dir: String,
    pub startup_warning: Option<String>,
    pub uac_safety_warning: Option<String>,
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
    pub subscriptions: Vec<SubscriptionView>,
    pub active_server_id: Option<String>,
    pub imported_count: usize,
    pub subscriptions_count: usize,
    pub warning: Option<String>,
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

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct XrayUpdateResponse {
    pub updated: bool,
    pub version: String,
    pub pinned_version: String,
    pub is_custom: bool,
    pub message: String,
    pub connection: Option<ConnectionStatus>,
}

pub(crate) fn ensure_writable(read_only: bool) -> Result<(), String> {
    if read_only {
        return Err(
            "Сохранение отключено: исходный settings.json открыт в режиме только для чтения."
                .to_string(),
        );
    }
    Ok(())
}

pub(crate) fn now_unix_secs() -> u64 {
    crate::system::now_unix_secs()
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

#[tauri::command]
pub fn get_bootstrap_state(state: State<'_, AppState>) -> Result<BootstrapState, String> {
    let guard = state
        .settings
        .lock()
        .map_err(|_| "settings lock poisoned".to_string())?;
    let elevated = is_elevated();
    let uac_safety_warning = if !elevated {
        std::env::current_exe()
            .ok()
            .and_then(|exe| check_uac_elevation_safety(&exe, state.store.data_dir()))
    } else {
        None
    };

    let (xray_version, xray_is_custom) =
        crate::xray::updater::resolve_active_xray(state.store.data_dir())
            .map(|r| (r.version, r.is_custom))
            .unwrap_or_else(|_| (XRAY_PINNED_VERSION.to_string(), false));

    Ok(BootstrapState {
        info: AppInfo {
            version: env!("CARGO_PKG_VERSION").to_string(),
            xray_version,
            xray_pinned_version: XRAY_PINNED_VERSION.to_string(),
            xray_is_custom,
            is_portable: state.store.is_portable(),
            is_elevated: elevated,
            data_dir: state.store.data_dir().to_string_lossy().into_owned(),
            startup_warning: state.startup_warning.clone(),
            uac_safety_warning,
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
        let mut _connecting_guard = None;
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

            let active_or_connecting = xray.status().connected || xray.is_connecting();
            if active_or_connecting && changed {
                // Keep `is_connecting() == true` across `sync_autostart` and geo validation so a
                // concurrent `select_server` cannot miss our pending restart.
                _connecting_guard = Some(xray.begin_connecting());
                let gen_val = xray.bump_generation();
                let srv = guard
                    .active_server_id
                    .as_deref()
                    .and_then(|id| guard.servers.iter().find(|s| s.id == id))
                    .or_else(|| guard.servers.first())
                    .cloned();
                let preset = guard.prefs.active_preset().cloned();
                (true, auto_changed, fakeip_disabled, srv, preset, gen_val)
            } else {
                (false, auto_changed, fakeip_disabled, None, None, 0)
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
                connection::validate_and_start_xray(
                    &app,
                    &xray,
                    &geo_cache,
                    store.data_dir(),
                    res_dir.as_deref(),
                    &prefs,
                    &srv,
                    &preset,
                    Some(my_gen),
                    true,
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
pub fn clear_logs(state: State<'_, AppState>) {
    state.xray.clear_logs();
}
