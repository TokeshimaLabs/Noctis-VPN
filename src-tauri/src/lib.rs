pub mod commands;
pub mod store;

use std::sync::Mutex;
use store::{NoctisSettings, Store};
use tauri::Manager;

pub const XRAY_PINNED_VERSION: &str = "v26.11.9";

pub struct AppState {
    pub store: Store,
    pub settings: Mutex<NoctisSettings>,
    pub startup_warning: Option<String>,
    pub read_only_newer_schema: bool,
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let store = Store::resolve().expect("failed to resolve Noctis data directory");
    let loaded = store.load_with_recovery();

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
        .manage(AppState {
            store,
            settings: Mutex::new(loaded.settings),
            startup_warning: loaded.warning,
            read_only_newer_schema: loaded.read_only_newer_schema,
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_settings,
            commands::save_settings,
            commands::get_app_info,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Noctis");
}
