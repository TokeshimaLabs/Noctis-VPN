// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::LibraryLoader::{
            SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
        };
        use windows_sys::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID;
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
        // Match the Tauri NSIS Start Menu shortcut AppUserModelID (`tauri.conf.json` identifier)
        // before any window or tray icon is created so taskbar pinning, UAC relaunch, Scheduled
        // Task autostart, and tray restore always group into one single taskbar button.
        const APP_USER_MODEL_ID: &str = "com.tokeshimalabs.noctis\0";
        let app_id: Vec<u16> = APP_USER_MODEL_ID.encode_utf16().collect();
        let _ = SetCurrentProcessExplicitAppUserModelID(app_id.as_ptr());
    }
    noctis_lib::run()
}
