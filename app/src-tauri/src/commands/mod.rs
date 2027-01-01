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
    store::{Preferences, ServerProfile, ServerView, SubscriptionView},
    system::{autostart::sync_autostart, flush_dns_cache, is_elevated},
    xray::runner::{ConnectionStatus, LogEntry, TrafficStats, XrayManager},
    AppState, XRAY_PINNED_VERSION,
};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    pub version: String,
    pub xray_version: String,
    pub xray_pinned_version: String,
    pub xray_is_custom: bool,
    pub xray_needs_elevation: bool,
    pub is_portable: bool,
    pub is_protected_install: bool,
    pub roaming_config_exists: bool,
    pub is_elevated: bool,
    pub data_dir: String,
    pub startup_warning: Option<String>,
    pub uac_safety_warning: Option<String>,
    pub read_only: bool,
    pub session_proxy_mode_override: bool,
    pub lan_pass_configured: bool,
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
    #[serde(skip_serializing_if = "is_zero_usize")]
    pub skipped_servers: usize,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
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

/// Checks whether the currently connected or connecting server was removed from `servers`
/// (or matches `deleted_id`), bumping generation so any in-flight start aborts cleanly.
pub(crate) fn check_and_mark_orphaned_server(
    xray: &XrayManager,
    status: &ConnectionStatus,
    prev_active_id: Option<&str>,
    servers: &[ServerProfile],
    deleted_id: Option<&str>,
) -> bool {
    let connected_orphaned = status.connected
        && status.server_id.as_deref().is_some_and(|sid| {
            deleted_id.is_some_and(|d| d == sid) || !servers.iter().any(|s| s.id == sid)
        });
    let connecting_orphaned = xray.is_connecting()
        && prev_active_id.is_some_and(|sid| {
            deleted_id.is_some_and(|d| d == sid) || !servers.iter().any(|s| s.id == sid)
        });
    let orphaned = connected_orphaned || connecting_orphaned;
    if orphaned {
        xray.bump_generation();
    }
    orphaned
}

/// Preserves persisted `proxy_mode` on disk while a one-session fallback override (e.g.
/// System Proxy after cancelled TUN UAC) is active and the user edits unrelated preferences.
/// Explicitly switching `proxy_mode` to another value clears the session override and persists it.
fn merge_session_proxy_mode(
    persisted_mode: &str,
    incoming_mode: &str,
    session_override: &mut Option<String>,
) -> String {
    if let Some(active_override) = session_override.as_deref() {
        if incoming_mode == active_override {
            return persisted_mode.to_string();
        }
        *session_override = None;
    }
    incoming_mode.to_string()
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

    let (xray_version, xray_is_custom) =
        crate::xray::updater::resolve_active_xray(state.store.data_dir())
            .map(|r| (r.version, r.is_custom))
            .unwrap_or_else(|_| (XRAY_PINNED_VERSION.to_string(), false));

    let session_proxy_mode_override = state
        .session_proxy_mode
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_some();

    let mut ui_prefs = state.effective_prefs(&guard.prefs);
    let lan_pass_configured = !ui_prefs.lan_pass.is_empty();
    // Never send plaintext LAN proxy passwords across the Rust -> WebView IPC boundary.
    ui_prefs.lan_pass.clear();

    let is_protected_install = std::env::current_exe()
        .map(|exe| crate::system::autostart::is_exe_in_protected_install_dir(&exe))
        .unwrap_or(false);
    let roaming_config_exists = state.store.is_portable()
        && crate::store::default_roaming_data_dir()
            .map(|dir| dir.join("settings.json").exists())
            .unwrap_or(false);

    Ok(BootstrapState {
        info: AppInfo {
            version: env!("CARGO_PKG_VERSION").to_string(),
            xray_version,
            xray_pinned_version: XRAY_PINNED_VERSION.to_string(),
            xray_is_custom,
            xray_needs_elevation: crate::xray::updater::xray_core_needs_elevation(
                state.store.data_dir(),
            ),
            is_portable: state.store.is_portable(),
            is_protected_install,
            roaming_config_exists,
            is_elevated: elevated,
            data_dir: state.store.data_dir().to_string_lossy().into_owned(),
            startup_warning: state
                .startup_warning
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            uac_safety_warning: state.uac_safety_warning.clone(),
            read_only: state.read_only,
            session_proxy_mode_override,
            lan_pass_configured,
        },
        prefs: ui_prefs,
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
        skipped_servers: 0,
    })
}

#[tauri::command]
pub async fn save_preferences(
    app: AppHandle,
    state: State<'_, AppState>,
    prefs: Preferences,
    commit_proxy_mode: Option<bool>,
) -> Result<ConnectionStatus, String> {
    ensure_writable(state.read_only)?;

    let store = Arc::clone(&state.store);
    let settings_arc = Arc::clone(&state.settings);
    let xray = Arc::clone(&state.xray);
    let geo_cache = Arc::clone(&state.geo_index);
    let session_mode_arc = Arc::clone(&state.session_proxy_mode);
    let commit_mode = commit_proxy_mode.unwrap_or(false);
    let res_dir = app.path().resource_dir().ok();

    tauri::async_runtime::spawn_blocking(move || {
        let mut _connecting_guard = None;
        let (
            effective_incoming,
            should_restart,
            sync_auto,
            flush_fakeip,
            active_server,
            active_preset,
            my_gen,
        ) = {
            let mut guard = settings_arc
                .lock()
                .map_err(|_| "settings lock poisoned".to_string())?;
            let mut session_guard = session_mode_arc.lock().unwrap_or_else(|e| e.into_inner());
            let mut old_effective = guard.prefs.clone();
            if let Some(ref ov) = *session_guard {
                old_effective.proxy_mode = ov.clone();
            }
            let mut next_session_override = if commit_mode {
                None
            } else {
                session_guard.clone()
            };
            let mut effective_incoming = prefs.clone();
            if effective_incoming.lan_user.trim().is_empty() {
                effective_incoming.lan_pass.clear();
            } else if effective_incoming.lan_pass.is_empty() && !guard.prefs.lan_pass.is_empty() {
                // Keep the Rust-side LAN password when the WebView submits an unchanged empty field.
                effective_incoming.lan_pass = guard.prefs.lan_pass.clone();
            }
            effective_incoming.validate()?;

            let persisted_proxy_mode = merge_session_proxy_mode(
                &guard.prefs.proxy_mode,
                &effective_incoming.proxy_mode,
                &mut next_session_override,
            );
            let mut persisted_prefs = effective_incoming.clone();
            persisted_prefs.proxy_mode = persisted_proxy_mode;

            let changed = core_prefs_changed(&old_effective, &effective_incoming);
            let auto_changed = guard.prefs.autostart != persisted_prefs.autostart
                || guard.prefs.proxy_mode != persisted_prefs.proxy_mode
                || guard.prefs.tun_auto_elevate != persisted_prefs.tun_auto_elevate;
            let fakeip_disabled = guard.prefs.dns.fake_ip && !effective_incoming.dns.fake_ip;

            let mut updated = guard.clone();
            updated.prefs = persisted_prefs;
            store.save(&updated)?;
            *guard = updated;
            *session_guard = next_session_override;
            drop(session_guard);

            let active_or_connecting = xray.status().connected || xray.is_connecting();
            if active_or_connecting && changed {
                // Keep `is_connecting() == true` across geo validation and Xray restart so a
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
                (
                    effective_incoming,
                    true,
                    auto_changed,
                    fakeip_disabled,
                    srv,
                    preset,
                    gen_val,
                )
            } else {
                (
                    effective_incoming,
                    false,
                    auto_changed,
                    fakeip_disabled,
                    None,
                    None,
                    0,
                )
            }
        };

        if flush_fakeip {
            flush_dns_cache();
        }

        let mut status = if should_restart {
            if let (Some(srv), Some(preset)) = (active_server, active_preset) {
                match connection::validate_and_start_xray(
                    &app,
                    &xray,
                    &geo_cache,
                    store.data_dir(),
                    res_dir.as_deref(),
                    &effective_incoming,
                    &srv,
                    &preset,
                    Some(my_gen),
                    true,
                ) {
                    Ok(st) => {
                        if !st.connected {
                            drop(_connecting_guard);
                            _connecting_guard = None;
                            let cur = xray.status();
                            crate::system::tray::refresh_tray_status(
                                &app,
                                cur.connected,
                                cur.server_name.as_deref(),
                                cur.degraded,
                            );
                        }
                        st
                    }
                    Err(err) => {
                        drop(_connecting_guard);
                        _connecting_guard = None;
                        xray.clear_desired_connected_if_gen(my_gen);
                        let mut st = xray.status();
                        crate::system::tray::refresh_tray_status(
                            &app,
                            st.connected,
                            st.server_name.as_deref(),
                            st.degraded,
                        );
                        xray.push_log(
                            Some(&app),
                            "WARN",
                            format!(
                                "Настройки сохранены, но перезапуск Xray-core не удался: {err}"
                            ),
                        );
                        st.error = Some(err);
                        st
                    }
                }
            } else {
                xray.status()
            }
        } else {
            xray.status()
        };
        // Release `_connecting_guard` BEFORE calling `sync_autostart` so slow `schtasks` or a
        // concurrent UAC dialog never holds `is_connecting() == true` or delays Xray restart.
        drop(_connecting_guard);

        let mut notice: Option<String> = None;
        let mut needs_elevated_task_removal = false;
        if sync_auto {
            // Re-read latest autostart settings under `AUTOSTART_SYNC_LOCK` so overlapping saves
            // or backup imports never apply stale values out of order.
            let settings_for_sync = Arc::clone(&settings_arc);
            match sync_autostart(
                || {
                    let g = settings_for_sync.lock().unwrap_or_else(|e| e.into_inner());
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

        status.needs_elevated_task_removal = needs_elevated_task_removal;
        status.error = match (status.error.take(), notice) {
            (Some(err), Some(note)) => Some(format!("{err} {note}")),
            (Some(err), None) => Some(err),
            (None, Some(note)) => Some(note),
            (None, None) => None,
        };
        Ok(status)
    })
    .await
    .map_err(|e| format!("Ошибка фоновой задачи сохранения: {e}"))?
}

#[tauri::command]
pub fn clear_logs(state: State<'_, AppState>) {
    state.xray.clear_logs();
}

#[cfg(test)]
mod tests {
    use super::merge_session_proxy_mode;

    #[test]
    fn preserves_persisted_tun_while_session_system_override_active() {
        let mut ov = Some("system".to_string());
        // Saving an unrelated pref while UI reflects session "system" keeps "tun" on disk.
        assert_eq!(merge_session_proxy_mode("tun", "system", &mut ov), "tun");
        assert_eq!(ov.as_deref(), Some("system"));

        // Explicitly switching mode to "manual" clears the session override and persists "manual".
        assert_eq!(merge_session_proxy_mode("tun", "manual", &mut ov), "manual");
        assert!(ov.is_none());
    }
}
