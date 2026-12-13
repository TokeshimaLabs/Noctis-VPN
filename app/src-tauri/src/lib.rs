pub mod commands;
pub mod routing;
pub mod store;
pub mod system;
pub mod xray;

use routing::GeoIndex;
use std::sync::{Arc, Mutex};
use store::{NoctisSettings, Store};
use tauri::{Manager, RunEvent};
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
    let store = Arc::new(Store::resolve().expect("failed to resolve Noctis data directory"));

    // shortcut: Stage 2 restores System Proxy only; DNS cache flush (--reset-network) and
    // HKCU\Run / Task Scheduler cleanup (--uninstall-cleanup) are added in Stage 3 with TUN/autostart.
    if std::env::args().any(|a| a == "--reset-network" || a == "--uninstall-cleanup") {
        let _ = system::restore_system_proxy(store.data_dir());
        return;
    }

    let proxy_notice = system::recover_dirty_proxy(store.data_dir());
    let loaded = store.load_with_recovery();
    let startup_warning = match (loaded.warning, proxy_notice) {
        (Some(a), Some(b)) => Some(format!("{a} {b}")),
        (a, b) => a.or(b),
    };

    let geo_index = Arc::new(Mutex::new(None));
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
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
            // Warm geo files & index off the main UI thread so window startup never blocks.
            std::thread::spawn(move || {
                if let Ok((geo_dir, _)) = routing::ensure_geo_files(&data_dir, res_dir.as_deref()) {
                    let idx = routing::load_geo_index(&geo_dir);
                    *geo_cache.lock().unwrap_or_else(|e| e.into_inner()) = Some(idx);
                }
            });
            state.xray.push_log(
                None,
                "INFO",
                format!(
                    "Noctis v{} · Xray {XRAY_PINNED_VERSION} · хранилище {}",
                    env!("CARGO_PKG_VERSION"),
                    state.store.data_dir().display()
                ),
            );
            Ok(())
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
            commands::clear_logs,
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
