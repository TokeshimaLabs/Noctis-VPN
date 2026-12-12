use serde::Serialize;
use tauri::State;

use crate::{store::NoctisSettings, AppState, XRAY_PINNED_VERSION};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    pub version: String,
    pub xray_version: String,
    pub is_portable: bool,
    pub data_dir: String,
}

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> Result<NoctisSettings, String> {
    let guard = state
        .settings
        .lock()
        .map_err(|_| "settings lock poisoned".to_string())?;
    Ok(guard.clone())
}

#[tauri::command]
pub fn save_settings(state: State<'_, AppState>, settings: NoctisSettings) -> Result<(), String> {
    state.store.save(&settings)?;
    let mut guard = state
        .settings
        .lock()
        .map_err(|_| "settings lock poisoned".to_string())?;
    *guard = settings;
    Ok(())
}

#[tauri::command]
pub fn get_app_info(state: State<'_, AppState>) -> AppInfo {
    AppInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        xray_version: XRAY_PINNED_VERSION.to_string(),
        is_portable: state.store.is_portable(),
        data_dir: state.store.data_dir().to_string_lossy().into_owned(),
    }
}
