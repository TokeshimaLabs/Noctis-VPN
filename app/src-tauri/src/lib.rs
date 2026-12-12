pub mod commands;
pub mod routing;
pub mod store;
pub mod system;
pub mod xray;

use std::sync::Mutex;
use store::{NoctisSettings, Store};
use tauri::{Manager, RunEvent};
use xray::runner::XrayManager;

pub const XRAY_PINNED_VERSION: &str = "v26.11.9";

pub struct AppState {
    pub store: Store,
    pub settings: Mutex<NoctisSettings>,
    pub xray: XrayManager,
    pub startup_warning: Option<String>,
    pub read_only: bool,
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let store = Store::resolve().expect("failed to resolve Noctis data directory");

    // Headless recovery mode for manual rescue and NSIS uninstaller cleanup.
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

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
        .manage(AppState {
            store,
            settings: Mutex::new(loaded.settings),
            xray: XrayManager::new(),
            startup_warning,
            read_only: loaded.read_only,
        })
        .setup(|app| {
            let state = app.state::<AppState>();
            let res_dir = app.path().resource_dir().ok();
            let _ = routing::ensure_geo_files(state.store.data_dir(), res_dir.as_deref());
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
