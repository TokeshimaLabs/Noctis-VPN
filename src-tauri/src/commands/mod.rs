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
    pub startup_warning: Option<String>,
    pub read_only_newer_schema: bool,
}

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> Result<NoctisSettings, String> {
    let guard = state
        .settings
        .lock()
        .map_err(|_| "settings lock poisoned".to_string())?;
    Ok(guard.clone())
}

// shortcut: whole-object save for Stage 1 shell; replace with granular IPC commands in Stage 2
// before backend subscription refresh / secret fields are introduced.
#[tauri::command]
pub fn save_settings(state: State<'_, AppState>, settings: NoctisSettings) -> Result<(), String> {
    if state.read_only_newer_schema {
        return Err(
            "Сохранение отключено: settings.json создан более новой версией Noctis.".to_string(),
        );
    }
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
        startup_warning: state.startup_warning.clone(),
        read_only_newer_schema: state.read_only_newer_schema,
    }
}
