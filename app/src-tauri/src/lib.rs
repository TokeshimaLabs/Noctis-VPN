pub mod commands;
pub mod routing;
pub mod store;
pub mod system;
pub mod xray;

use routing::GeoIndex;
use std::sync::{Arc, Mutex};
use store::{NoctisSettings, Store};
use tauri::{Emitter, Manager, RunEvent, WindowEvent};
use xray::runner::XrayManager;

pub const XRAY_PINNED_VERSION: &str = "v26.11.9";

pub struct AppState {
    pub store: Arc<Store>,
    pub settings: Arc<Mutex<NoctisSettings>>,
    pub xray: Arc<XrayManager>,
    pub geo_index: Arc<Mutex<Option<Arc<GeoIndex>>>>,
    /// One-session proxy mode override (e.g. `"system"` when TUN UAC auto-elevation was skipped
    /// or cancelled) so persisted `"tun"` in `settings.json` is never silently overwritten.
    pub session_proxy_mode: Arc<Mutex<Option<String>>>,
    pub startup_warning: Arc<Mutex<Option<String>>>,
    pub uac_safety_warning: Option<String>,
    pub read_only: bool,
}

impl AppState {
    pub fn effective_prefs(&self, persisted: &store::Preferences) -> store::Preferences {
        let mut prefs = persisted.clone();
        if let Some(mode) = self
            .session_proxy_mode
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            prefs.proxy_mode = mode.clone();
        }
        prefs
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let args: Vec<String> = std::env::args().collect();
    let store = Arc::new(Store::resolve().expect("failed to resolve Noctis data directory"));

    // Split CLI recovery flags (PLAN.md v6):
    // - `--reset-network` restores Windows System Proxy and flushes FakeIP DNS cache without touching autostart.
    // - `--uninstall-cleanup` (invoked by NSIS uninstaller) restores network AND cleans HKCU\Run + Scheduled Task.
    if args.iter().any(|a| a == "--reset-network") {
        let _ = system::force_reset_system_proxy(store.data_dir());
        system::flush_dns_cache();
        return;
    }
    if args.iter().any(|a| a == "--uninstall-cleanup") {
        let _ = system::force_reset_system_proxy(store.data_dir());
        system::flush_dns_cache();
        system::autostart::cleanup_all_autostart_for_uninstall(system::is_elevated());
        return;
    }

    // UAC elevation handoff: wait up to 10s for the non-elevated instance to stop Xray and exit.
    if let Some(old_pid) = args
        .iter()
        .find_map(|a| a.strip_prefix("--elevated-handoff="))
        .and_then(|s| s.parse::<u32>().ok())
    {
        if !system::wait_for_handoff_pid(old_pid, 10_000) {
            system::show_handoff_timeout_error();
            return;
        }
        // Brief pause so trailing WebView2 child processes of the previous instance release the user-data lock.
        std::thread::sleep(std::time::Duration::from_millis(150));
    }

    let activate_tun_arg = args.iter().any(|a| a == "--activate-tun");
    let store_for_setup = Arc::clone(&store);
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            system::tray::show_main_window(app);
        }))
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(move |app| {
            // Everything below runs ONLY in the sole primary instance (after `single-instance`
            // has already terminated any secondary launch), so a second launch can never revert
            // an active System Proxy backup, touch autostart, or trigger a spurious UAC prompt.
            let elevated = system::is_elevated();
            let elevated_junction_risk = elevated
                && system::autostart::has_reparse_point_in_data_dir(store_for_setup.data_dir());
            if !elevated_junction_risk {
                let _ = store_for_setup.ensure_data_dir();
                system::logfile::init_disk_logger(store_for_setup.data_dir());
            }
            install_panic_hook();

            let proxy_notice = if elevated_junction_risk {
                None
            } else {
                system::recover_dirty_proxy(store_for_setup.data_dir())
            };
            let mut loaded = store_for_setup.load_with_recovery_opts(elevated_junction_risk);
            let mut extra_notices: Vec<String> = Vec::new();
            if elevated_junction_risk {
                loaded.read_only = true;
                extra_notices.push(
                    "Обнаружена символьная ссылка/junction в папке данных Noctis при запуске от администратора — запись на диск отключена (режим только для чтения)."
                        .to_string(),
                );
            }
            if let Some(w) = loaded.warning.take() {
                extra_notices.push(w);
            }
            if let Some(p) = proxy_notice {
                extra_notices.push(p);
            }

            if activate_tun_arg && !loaded.read_only {
                loaded.settings.prefs.proxy_mode = "tun".to_string();
                let _ = store_for_setup.save(&loaded.settings);
            }

            let uac_safety_warning = if !elevated {
                std::env::current_exe().ok().and_then(|exe| {
                    system::autostart::check_uac_elevation_safety(&exe, store_for_setup.data_dir())
                })
            } else {
                None
            };
            let mut session_proxy_override: Option<String> = None;

            // Auto-elevate on startup if the user opted into TUN auto-elevation and we are not yet elevated.
            if loaded.settings.prefs.proxy_mode == "tun"
                && loaded.settings.prefs.tun_auto_elevate
                && !elevated
            {
                if let Some(warn) = uac_safety_warning.as_ref() {
                    // Never silently auto-elevate from a user-writable or symlinked/junctioned folder.
                    session_proxy_override = Some("system".to_string());
                    extra_notices.push(format!(
                        "Автоповышение прав для TUN пропущено — эта сессия запущена в режиме System Proxy. {warn}"
                    ));
                } else {
                    match system::request_uac_relaunch(&[]) {
                        Ok(true) => {
                            app.handle().exit(0);
                            return Ok(());
                        }
                        Ok(false) => {
                            // Keep `proxy_mode: "tun"` and `tun_auto_elevate` saved on disk,
                            // falling back ONLY this session to System Proxy.
                            session_proxy_override = Some("system".to_string());
                            extra_notices.push(
                                "Окно UAC было отменено — эта сессия запущена в режиме System Proxy (настройка автоповышения для TUN сохранена)."
                                    .to_string(),
                            );
                        }
                        Err(err) => {
                            session_proxy_override = Some("system".to_string());
                            extra_notices.push(err);
                        }
                    }
                }
            }

            let read_only_for_autostart = loaded.read_only;

            let startup_warning =
                Arc::new(Mutex::new((!extra_notices.is_empty()).then(|| extra_notices.join(" "))));
            let geo_index = Arc::new(Mutex::new(None));
            let settings_arc = Arc::new(Mutex::new(loaded.settings));
            app.manage(AppState {
                store: Arc::clone(&store_for_setup),
                settings: Arc::clone(&settings_arc),
                xray: Arc::new(XrayManager::new()),
                geo_index: Arc::clone(&geo_index),
                session_proxy_mode: Arc::new(Mutex::new(session_proxy_override)),
                startup_warning: Arc::clone(&startup_warning),
                uac_safety_warning,
                read_only: loaded.read_only,
            });

            // Run schtasks autostart synchronization and temp cleanup off the main UI thread so
            // slow or hung Task Scheduler RPC never delays initial window creation. Re-reads live
            // settings under `AUTOSTART_SYNC_LOCK` so a concurrent `save_preferences` cannot race.
            {
                let handle = app.handle().clone();
                let warn_arc = Arc::clone(&startup_warning);
                let settings_for_sync = Arc::clone(&settings_arc);
                std::thread::spawn(move || {
                    if !read_only_for_autostart {
                        if let Some(warn) = system::autostart::sync_autostart_on_startup(
                            || {
                                let g = settings_for_sync
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner());
                                (
                                    g.prefs.autostart,
                                    g.prefs.proxy_mode == "tun" || g.prefs.tun_auto_elevate,
                                )
                            },
                            elevated,
                        ) {
                            let combined = {
                                let mut g = warn_arc.lock().unwrap_or_else(|e| e.into_inner());
                                let next = match g.as_deref() {
                                    Some(prev) if !prev.is_empty() => format!("{prev} {warn}"),
                                    _ => warn.clone(),
                                };
                                *g = Some(next.clone());
                                next
                            };
                            if let Some(st) = handle.try_state::<AppState>() {
                                st.xray.push_log(Some(&handle), "WARN", warn);
                            }
                            let _ = handle.emit("startup-warning", combined);
                        }
                    }
                    if elevated {
                        system::autostart::cleanup_stale_task_xml_files();
                    }
                    system::updater::cleanup_stale_installer_dirs();
                });
            }

            let state = app.state::<AppState>();
            let data_dir = state.store.data_dir().to_path_buf();
            let res_dir = app.path().resource_dir().ok();
            let geo_cache = Arc::clone(&state.geo_index);

            let _ = system::tray::init_tray(app.handle());

            // Warm geo files & index off the main UI thread under the shared cache lock.
            std::thread::spawn(move || {
                let _ = routing::get_or_load_geo_index(&geo_cache, &data_dir, res_dir.as_deref());
            });

            // Watch Windows network interface changes and sleep/wake jumps for auto-reconnect.
            system::netwatch::spawn_network_watcher(app.handle().clone());

            // Watch active server liveness and optionally fail over to fastest sibling node.
            system::health::spawn_health_watcher(app.handle().clone());

            // Background scheduler for subscriptions and weekly geo-database updates.
            spawn_subscription_scheduler(app.handle().clone());

            // Optional auto-connect on app launch (skipped in TUN without Admin rights).
            let should_auto_connect = state
                .settings
                .lock()
                .map(|g| {
                    let eff = state.effective_prefs(&g.prefs);
                    eff.auto_connect_on_start
                        && !g.servers.is_empty()
                        && (eff.proxy_mode != "tun" || elevated)
                })
                .unwrap_or(false);
            if should_auto_connect {
                let handle = app.handle().clone();
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    let st = handle.state::<AppState>();
                    if let Err(err) = commands::connect_blocking(&handle, &st) {
                        st.xray.push_log(
                            Some(&handle),
                            "WARN",
                            format!("Автоподключение при запуске не удалось: {err}"),
                        );
                        let _ = handle.emit(
                            "connection-state",
                            xray::runner::ConnectionStatus {
                                connected: false,
                                error: Some(err),
                                ..Default::default()
                            },
                        );
                    }
                });
            }
            let active_xray_ver = xray::updater::resolve_active_xray(state.store.data_dir())
                .map(|r| r.version)
                .unwrap_or_else(|_| XRAY_PINNED_VERSION.to_string());
            state.xray.push_log(
                None,
                "INFO",
                format!(
                    "Noctis v{} · Xray {active_xray_ver} · права админа: {} · хранилище {}",
                    env!("CARGO_PKG_VERSION"),
                    if elevated { "да" } else { "нет" },
                    state.store.data_dir().display()
                ),
            );
            // Reveal the main window only after single-instance and UAC auto-elevation checks pass
            // so no blank window flashes behind the UAC prompt.
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let minimize = window
                    .try_state::<AppState>()
                    .and_then(|state| state.settings.lock().ok().map(|g| g.prefs.minimize_to_tray))
                    .unwrap_or(true);
                if minimize {
                    // Hide to system tray without stopping Xray or reverting System Proxy.
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_bootstrap_state,
            commands::save_preferences,
            commands::select_server,
            commands::export_server_uri,
            commands::import_configs,
            commands::delete_server,
            commands::add_subscription,
            commands::refresh_subscription,
            commands::set_subscription_via_tunnel,
            commands::set_subscription_user_agent,
            commands::delete_subscription,
            commands::connect,
            commands::disconnect,
            commands::test_all_delays,
            commands::validate_preset_geo,
            commands::relaunch_as_admin,
            commands::remove_elevated_autostart_task,
            commands::reset_network_state,
            commands::list_processes,
            commands::update_geo_files,
            commands::check_xray_core_update,
            commands::update_xray_core,
            commands::reset_xray_core,
            commands::clear_logs,
            commands::preview_diagnostics_archive,
            commands::export_diagnostics_archive,
            commands::reveal_diagnostics_archive,
            commands::export_encrypted_backup,
            commands::import_encrypted_backup,
            commands::copy_secret_to_clipboard,
            commands::check_for_updates,
            commands::install_app_update,
            commands::install_all_users,
            commands::open_release_page,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Noctis");

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            if let Some(state) = app_handle.try_state::<AppState>() {
                let _ = state.xray.stop(None);
            }
            system::logfile::flush_disk_logger();
        }
    });
}

fn install_panic_hook() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        let thread_name = thread.name().unwrap_or("unnamed");
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".to_string());
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "non-string panic payload".to_string()
        };
        let msg = xray::runner::redact_log_line(&format!(
            "PANIC in thread '{thread_name}' at {location}: {payload}"
        ));
        system::logfile::log_panic(&msg);
        prev(info);
    }));
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SubscriptionsUpdatedEvent {
    pub(crate) subscriptions: Vec<store::SubscriptionView>,
    pub(crate) servers: Vec<store::ServerView>,
    pub(crate) active_server_id: Option<String>,
}

const GEO_AUTO_UPDATE_INTERVAL_SECS: u64 = 7 * 24 * 3600;
const GEO_AUTO_UPDATE_RETRY_BACKOFF_SECS: u64 = 6 * 3600;

fn spawn_subscription_scheduler(app: tauri::AppHandle) {
    let _ = std::thread::Builder::new()
        .name("noctis-scheduler".to_string())
        .spawn(move || {
            // Initial grace delay so startup UI and optional auto-connect finish first.
            std::thread::sleep(std::time::Duration::from_secs(25));
            let mut last_failed: std::collections::HashMap<String, std::time::Instant> =
                std::collections::HashMap::new();
            let mut last_geo_failed: Option<std::time::Instant> = None;
            // In-memory fallback guard in case `fs::metadata(geosite.dat)` fails after an update.
            let mut last_geo_succeeded: Option<std::time::Instant> = None;
            loop {
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run_scheduler_tick(
                        &app,
                        &mut last_failed,
                        &mut last_geo_failed,
                        &mut last_geo_succeeded,
                    );
                }));
                if res.is_err() {
                    std::thread::sleep(std::time::Duration::from_secs(30));
                }
                std::thread::sleep(std::time::Duration::from_secs(600));
            }
        });
}

fn run_scheduler_tick(
    app: &tauri::AppHandle,
    last_failed: &mut std::collections::HashMap<String, std::time::Instant>,
    last_geo_failed: &mut Option<std::time::Instant>,
    last_geo_succeeded: &mut Option<std::time::Instant>,
) {
    let state = app.state::<AppState>();
    if state.read_only {
        return;
    }
    let due: Vec<(String, String, String, String, Option<String>)> = {
        let now = system::now_unix_secs();
        let connected = state.xray.status().connected;
        state
            .settings
            .lock()
            .map(|g| {
                if !g.prefs.auto_update_subscriptions {
                    return Vec::new();
                }
                let sub_socks_proxy = state.xray.subscription_socks_url(true);
                let sub_socks_direct = if state.xray.is_tun_fakeip_active() {
                    state.xray.subscription_socks_url(false)
                } else {
                    None
                };
                g.subscriptions
                    .iter()
                    .filter_map(|sub| {
                        let hours = sub.update_interval_hours.filter(|&h| h >= 1).unwrap_or(24);
                        let age = now.saturating_sub(sub.updated_at.unwrap_or(0));
                        if age < u64::from(hours) * 3600 {
                            return None;
                        }
                        if last_failed
                            .get(&sub.id)
                            .is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(3600))
                        {
                            return None;
                        }
                        if sub.via_tunnel && !connected {
                            return None;
                        }
                        Some((
                            sub.id.clone(),
                            sub.name.clone(),
                            sub.url.clone(),
                            sub.user_agent.clone(),
                            if sub.via_tunnel {
                                sub_socks_proxy.clone()
                            } else {
                                sub_socks_direct.clone()
                            },
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default()
    };

    for (sub_id, sub_name_hint, sub_url, sub_ua, proxy_url) in due {
        let allow_fakeip = state.xray.is_tun_fakeip_active();
        let fetched = match xray::parser::fetch_subscription(
            &sub_url,
            proxy_url.as_deref(),
            (!sub_ua.is_empty()).then_some(sub_ua.as_str()),
            allow_fakeip,
        ) {
            Ok(f) => {
                last_failed.remove(&sub_id);
                f
            }
            Err(err) => {
                last_failed.insert(sub_id, std::time::Instant::now());
                state.xray.push_log(
                    Some(app),
                    "WARN",
                    format!("Не удалось обновить подписку «{sub_name_hint}» по расписанию: {err}"),
                );
                continue;
            }
        };
        let applied = {
            let Ok(mut guard) = state.settings.lock() else {
                continue;
            };
            let status = state.xray.status();
            let mut updated = guard.clone();
            let Some(sub_idx) = updated
                .subscriptions
                .iter()
                .position(|s| s.id == sub_id && s.url == sub_url)
            else {
                continue;
            };
            let prev_active_id = guard.active_server_id.clone();
            let (sub_name, count) =
                commands::subscriptions::apply_subscription_refresh(&mut updated, sub_idx, fetched);
            if let Err(err) = state.store.save(&updated) {
                state.xray.push_log(
                    Some(app),
                    "WARN",
                    format!(
                        "Не удалось сохранить подписку «{sub_name}» после автообновления: {err}"
                    ),
                );
                continue;
            }
            *guard = updated;
            let orphaned = commands::check_and_mark_orphaned_server(
                &state.xray,
                &status,
                prev_active_id.as_deref(),
                &guard.servers,
                None,
            );
            let payload = SubscriptionsUpdatedEvent {
                subscriptions: guard
                    .subscriptions
                    .iter()
                    .map(store::SubscriptionView::from)
                    .collect(),
                servers: guard.servers.iter().map(store::ServerView::from).collect(),
                active_server_id: guard.active_server_id.clone(),
            };
            Some((sub_name, count, orphaned, payload))
        };

        if let Some((sub_name, count, orphaned, payload)) = applied {
            if orphaned {
                let _ = state.xray.stop(Some(app));
            } else {
                let st = state.xray.status();
                system::tray::refresh_tray_status(
                    app,
                    st.connected,
                    st.server_name.as_deref(),
                    st.degraded,
                );
            }
            state.xray.push_log(
                Some(app),
                "INFO",
                format!("Подписка «{sub_name}» обновлена по расписанию ({count} серверов)."),
            );
            let _ = app.emit("subscriptions-updated", payload);
        }
    }

    // Weekly automatic geo-database refresh (if enabled and not recently failed).
    let geo_due = {
        let now = system::now_unix_secs();
        let backoff_active = last_geo_failed.is_some_and(|t| {
            t.elapsed() < std::time::Duration::from_secs(GEO_AUTO_UPDATE_RETRY_BACKOFF_SECS)
        }) || last_geo_succeeded.is_some_and(|t| {
            t.elapsed() < std::time::Duration::from_secs(GEO_AUTO_UPDATE_INTERVAL_SECS)
        });
        if backoff_active {
            None
        } else {
            let last_updated = routing::geo_last_updated_at(state.store.data_dir()).unwrap_or(0);
            if now.saturating_sub(last_updated) < GEO_AUTO_UPDATE_INTERVAL_SECS {
                None
            } else {
                let connected = state.xray.status().connected;
                state.settings.lock().ok().and_then(|g| {
                    if !g.prefs.auto_update_geo {
                        return None;
                    }
                    let socks = connected.then(|| g.prefs.local_socks5_proxy_url());
                    Some((g.prefs.geo_source.clone(), socks))
                })
            }
        }
    };

    if let Some((geo_source, socks_proxy)) = geo_due {
        match routing::update_geo_databases(
            &state.geo_index,
            state.store.data_dir(),
            &geo_source,
            socks_proxy.as_deref(),
        ) {
            Ok(idx) => {
                *last_geo_failed = None;
                *last_geo_succeeded = Some(std::time::Instant::now());
                let _ = app.emit("geo-updated", ());
                state.xray.push_log(
                    Some(app),
                    "INFO",
                    format!(
                        "Geo-базы автоматически обновлены ({geo_source}): geosite={}, geoip={}.",
                        idx.geosite.len(),
                        idx.geoip.len()
                    ),
                );
            }
            Err(err) => {
                *last_geo_failed = Some(std::time::Instant::now());
                state.xray.push_log(
                    Some(app),
                    "WARN",
                    format!("Не удалось автоматически обновить geo-базы ({geo_source}): {err}"),
                );
            }
        }
    }
}
