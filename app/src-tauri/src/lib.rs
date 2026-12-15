pub mod commands;
pub mod routing;
pub mod store;
pub mod system;
pub mod xray;

use routing::GeoIndex;
use std::sync::{Arc, Mutex};
use store::{NoctisSettings, Store};
use tauri::{Manager, RunEvent, WindowEvent};
use xray::runner::XrayManager;

pub const XRAY_PINNED_VERSION: &str = "v26.11.9";

pub struct AppState {
    pub store: Arc<Store>,
    pub settings: Arc<Mutex<NoctisSettings>>,
    pub xray: Arc<XrayManager>,
    pub geo_index: Arc<Mutex<Option<GeoIndex>>>,
    pub startup_warning: Option<String>,
    pub read_only: bool,
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let args: Vec<String> = std::env::args().collect();
    let store = Arc::new(Store::resolve().expect("failed to resolve Noctis data directory"));

    // Split CLI recovery flags (PLAN.md v6):
    // - `--reset-network` restores Windows System Proxy and flushes FakeIP DNS cache without touching autostart.
    // - `--uninstall-cleanup` (invoked by NSIS uninstaller) restores network AND cleans HKCU\Run + Scheduled Task.
    if args.iter().any(|a| a == "--reset-network") {
        let _ = system::restore_system_proxy(store.data_dir());
        system::flush_dns_cache();
        return;
    }
    if args.iter().any(|a| a == "--uninstall-cleanup") {
        let _ = system::restore_system_proxy(store.data_dir());
        system::flush_dns_cache();
        system::autostart::cleanup_all_autostart_for_uninstall(system::is_elevated());
        return;
    }

    // UAC elevation handoff: wait up to 3s for the non-elevated instance to release `single-instance`.
    if let Some(old_pid) = args
        .iter()
        .find_map(|a| a.strip_prefix("--elevated-handoff="))
        .and_then(|s| s.parse::<u32>().ok())
    {
        if !system::wait_for_handoff_pid(old_pid, 3000) {
            system::show_handoff_timeout_error();
            return;
        }
        // Brief pause so trailing WebView2 child processes of the previous instance release the user-data lock.
        std::thread::sleep(std::time::Duration::from_millis(150));
    }

    let elevated = system::is_elevated();
    let proxy_notice = system::recover_dirty_proxy(store.data_dir());
    let mut loaded = store.load_with_recovery();
    let mut extra_notices: Vec<String> = Vec::new();
    if let Some(w) = loaded.warning.take() {
        extra_notices.push(w);
    }
    if let Some(p) = proxy_notice {
        extra_notices.push(p);
    }

    if args.iter().any(|a| a == "--activate-tun") && !loaded.read_only {
        loaded.settings.prefs.proxy_mode = "tun".to_string();
        let _ = store.save(&loaded.settings);
    }

    // Auto-elevate on startup if the user opted into TUN auto-elevation and we are not yet elevated.
    if loaded.settings.prefs.proxy_mode == "tun"
        && loaded.settings.prefs.tun_auto_elevate
        && !elevated
    {
        let safety_warning = std::env::current_exe()
            .ok()
            .and_then(|exe| system::autostart::check_uac_elevation_safety(&exe, store.data_dir()));
        if let Some(warn) = safety_warning {
            // Never silently auto-elevate from a user-writable or symlinked/junctioned folder.
            loaded.settings.prefs.proxy_mode = "system".to_string();
            extra_notices.push(format!(
                "Автоповышение прав для TUN пропущено — эта сессия запущена в режиме System Proxy. {warn}"
            ));
        } else {
            match system::request_uac_relaunch(&[]) {
                Ok(true) => return,
                Ok(false) => {
                    // Keep `tun_auto_elevate` saved on disk, but fall back this session to System Proxy.
                    loaded.settings.prefs.proxy_mode = "system".to_string();
                    extra_notices.push(
                        "Окно UAC было отменено — эта сессия запущена в режиме System Proxy (настройка автоповышения для TUN сохранена)."
                            .to_string(),
                    );
                }
                Err(err) => {
                    loaded.settings.prefs.proxy_mode = "system".to_string();
                    extra_notices.push(err);
                }
            }
        }
    }

    // Keep Portable autostart registry/task paths in sync if the user moved the Portable folder.
    system::autostart::sync_portable_autostart_on_startup(
        store.is_portable(),
        loaded.settings.prefs.autostart,
        elevated,
    );
    if elevated {
        system::autostart::cleanup_stale_task_xml_files();
    }

    let startup_warning = (!extra_notices.is_empty()).then(|| extra_notices.join(" "));

    let geo_index = Arc::new(Mutex::new(None));
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            system::tray::show_main_window(app);
        }))
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(AppState {
            store: Arc::clone(&store),
            settings: Arc::new(Mutex::new(loaded.settings)),
            xray: Arc::new(XrayManager::new()),
            geo_index: Arc::clone(&geo_index),
            startup_warning,
            read_only: loaded.read_only,
        })
        .setup(move |app| {
            let state = app.state::<AppState>();
            let data_dir = state.store.data_dir().to_path_buf();
            let res_dir = app.path().resource_dir().ok();
            let geo_cache = Arc::clone(&state.geo_index);

            let _ = system::tray::init_tray(app.handle());

            // Warm geo files & index off the main UI thread under the shared cache lock.
            std::thread::spawn(move || {
                let _ = routing::get_or_load_geo_index(&geo_cache, &data_dir, res_dir.as_deref());
            });
            state.xray.push_log(
                None,
                "INFO",
                format!(
                    "Noctis v{} · Xray {XRAY_PINNED_VERSION} · права админа: {} · хранилище {}",
                    env!("CARGO_PKG_VERSION"),
                    if elevated { "да" } else { "нет" },
                    state.store.data_dir().display()
                ),
            );
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let state = window.state::<AppState>();
                let minimize = state
                    .settings
                    .lock()
                    .map(|g| g.prefs.minimize_to_tray)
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
            commands::import_configs,
            commands::delete_server,
            commands::add_subscription,
            commands::refresh_subscription,
            commands::set_subscription_via_tunnel,
            commands::delete_subscription,
            commands::connect,
            commands::disconnect,
            commands::test_all_delays,
            commands::validate_preset_geo,
            commands::relaunch_as_admin,
            commands::remove_elevated_autostart_task,
            commands::list_processes,
            commands::update_geo_files,
            commands::clear_logs,
            commands::preview_diagnostics_archive,
            commands::export_diagnostics_archive,
            commands::reveal_diagnostics_archive,
            commands::check_for_updates,
            commands::install_app_update,
            commands::open_release_page,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Noctis");

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            let state = app_handle.state::<AppState>();
            let _ = state.xray.stop(None);
        }
    });
}
