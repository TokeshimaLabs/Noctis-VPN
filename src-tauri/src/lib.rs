pub mod commands;
pub mod store;

use std::sync::Mutex;
use store::{NoctisSettings, Store};
use tauri::Manager;

pub const XRAY_PINNED_VERSION: &str = "v26.11.9";

pub struct AppState {
    pub store: Store,
    pub settings: Mutex<NoctisSettings>,
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let store = Store::resolve().expect("failed to resolve Noctis data directory");
    let initial_settings = store.load().unwrap_or_default();

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
        .manage(AppState {
            store,
            settings: Mutex::new(initial_settings),
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_settings,
            commands::save_settings,
            commands::get_app_info,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Noctis");
}
