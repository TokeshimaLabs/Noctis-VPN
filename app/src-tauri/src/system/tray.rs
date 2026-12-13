use std::sync::Arc;
use tauri::{
    image::Image,
    menu::{MenuBuilder, MenuItemBuilder},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager,
};

use crate::AppState;

const TRAY_ID: &str = "noctis-tray";
const MENU_SHOW: &str = "show";
const MENU_TOGGLE: &str = "toggle";
const MENU_QUIT: &str = "quit";

/// Reads `SystemUsesLightTheme` from Windows registry so the tray icon contrast always matches
/// the Windows taskbar (independent of the app's own window theme).
pub fn system_taskbar_uses_light_theme() -> bool {
    #[cfg(windows)]
    {
        use winreg::{enums::HKEY_CURRENT_USER, RegKey};
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(key) =
            hkcu.open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
        {
            if let Ok(val) = key.get_value::<u32, _>("SystemUsesLightTheme") {
                return val != 0;
            }
        }
        false
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Renders one of the 4 simplified 32×32 RGBA tray icons (crisp at 16×16 DPI scaling):
/// simplified Noctis crescent arc + center crystal diamond:
/// - `light_taskbar` selects dark (`#0B0D10`) vs light (`#F7F9FA`) crescent stroke;
/// - `connected` selects bright turquoise (`#00DFC8` / `#008F80`) vs muted slate diamond.
pub fn render_tray_icon_rgba(light_taskbar: bool, connected: bool) -> (Vec<u8>, u32, u32) {
    const SIZE: u32 = 32;
    let mut buf = vec![0u8; (SIZE * SIZE * 4) as usize];

    let crescent_rgb: [u8; 3] = if light_taskbar {
        [0x0B, 0x0D, 0x10]
    } else {
        [0xF7, 0xF9, 0xFA]
    };
    let diamond_rgb: [u8; 3] = match (connected, light_taskbar) {
        (true, false) => [0x00, 0xDF, 0xC8],
        (true, true) => [0x00, 0x8F, 0x80],
        (false, false) => [0x6E, 0x78, 0x85],
        (false, true) => [0x7A, 0x85, 0x94],
    };

    // 4x4 supersampling for clean anti-aliased edges when Windows downscales to 16x16 / 20x20 / 24x24.
    for py in 0..SIZE {
        for px in 0..SIZE {
            let mut cres_hits = 0u32;
            let mut diam_hits = 0u32;
            for sy in 0..4 {
                for sx in 0..4 {
                    let x = px as f32 + (sx as f32 + 0.5) * 0.25;
                    let y = py as f32 + (sy as f32 + 0.5) * 0.25;

                    // Center crystal diamond at (17.5, 16.0), Manhattan radius 4.8
                    let md = (x - 17.5).abs() * 1.15 + (y - 16.0).abs() * 0.92;
                    if md <= 4.7 {
                        diam_hits += 1;
                        continue;
                    }

                    // Bold simplified crescent: outer circle (15.5, 16.0, r=13.2) minus inner cutout (20.2, 14.8, r=10.6)
                    let d_outer = ((x - 15.5).powi(2) + (y - 16.0).powi(2)).sqrt();
                    let d_inner = ((x - 20.2).powi(2) + (y - 14.8).powi(2)).sqrt();
                    if d_outer <= 13.2 && d_inner >= 10.4 {
                        cres_hits += 1;
                    }
                }
            }

            let idx = ((py * SIZE + px) * 4) as usize;
            if diam_hits > 0 {
                let a = ((diam_hits * 255) / 16) as u8;
                buf[idx] = diamond_rgb[0];
                buf[idx + 1] = diamond_rgb[1];
                buf[idx + 2] = diamond_rgb[2];
                buf[idx + 3] = a;
            } else if cres_hits > 0 {
                let a = ((cres_hits * 255) / 16) as u8;
                buf[idx] = crescent_rgb[0];
                buf[idx + 1] = crescent_rgb[1];
                buf[idx + 2] = crescent_rgb[2];
                buf[idx + 3] = a;
            }
        }
    }

    (buf, SIZE, SIZE)
}

fn build_tray_menu(
    app: &AppHandle,
    connected: bool,
) -> tauri::Result<tauri::menu::Menu<tauri::Wry>> {
    let show = MenuItemBuilder::with_id(MENU_SHOW, "Показать Noctis").build(app)?;
    let toggle_label = if connected {
        "Отключить VPN"
    } else {
        "Подключить VPN"
    };
    let toggle = MenuItemBuilder::with_id(MENU_TOGGLE, toggle_label).build(app)?;
    let quit = MenuItemBuilder::with_id(MENU_QUIT, "Выход").build(app)?;
    MenuBuilder::new(app)
        .items(&[&show, &toggle, &quit])
        .build()
}

pub fn init_tray(app: &AppHandle) -> Result<(), String> {
    let light = system_taskbar_uses_light_theme();
    let (rgba, w, h) = render_tray_icon_rgba(light, false);
    let icon = Image::new_owned(rgba, w, h);
    let menu = build_tray_menu(app, false).map_err(|e| e.to_string())?;

    TrayIconBuilder::with_id(TRAY_ID)
        .icon(icon)
        .tooltip("Noctis — Отключено")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        })
        .on_menu_event(|app_handle, event| match event.id().as_ref() {
            MENU_SHOW => show_main_window(app_handle),
            MENU_TOGGLE => {
                let handle = app_handle.clone();
                tauri::async_runtime::spawn_blocking(move || {
                    let state = handle.state::<AppState>();
                    if state.xray.status().connected {
                        let _ = state.xray.stop(Some(&handle));
                    } else {
                        let result = crate::commands::connect_blocking(&handle, &state);
                        if let Err(err) = result {
                            let _ = handle.emit(
                                "connection-state",
                                crate::xray::runner::ConnectionStatus {
                                    connected: false,
                                    error: Some(err),
                                    ..Default::default()
                                },
                            );
                        }
                    }
                });
            }
            MENU_QUIT => {
                let handle = app_handle.clone();
                // Stop Xray / restore proxy / flush FakeIP DNS on a worker thread, then exit cleanly.
                let xray = Arc::clone(&handle.state::<AppState>().xray);
                std::thread::spawn(move || {
                    let _ = xray.stop(None);
                    handle.exit(0);
                });
            }
            _ => {}
        })
        .build(app)
        .map_err(|e| format!("Не удалось создать иконку в трее: {e}"))?;

    Ok(())
}

pub fn refresh_tray_status(app: &AppHandle, connected: bool, server_name: Option<&str>) {
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };
    let light = system_taskbar_uses_light_theme();
    let (rgba, w, h) = render_tray_icon_rgba(light, connected);
    let _ = tray.set_icon(Some(Image::new_owned(rgba, w, h)));
    let tooltip = match (connected, server_name) {
        (true, Some(name)) if !name.is_empty() => format!("Noctis — Подключено ({name})"),
        (true, _) => "Noctis — Подключено".to_string(),
        (false, _) => "Noctis — Отключено".to_string(),
    };
    let _ = tray.set_tooltip(Some(&tooltip));
    if let Ok(menu) = build_tray_menu(app, connected) {
        let _ = tray.set_menu(Some(menu));
    }
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_all_four_distinct_tray_icon_variants() {
        let (dark_off, w, h) = render_tray_icon_rgba(false, false);
        let (dark_on, _, _) = render_tray_icon_rgba(false, true);
        let (light_off, _, _) = render_tray_icon_rgba(true, false);
        let (light_on, _, _) = render_tray_icon_rgba(true, true);

        assert_eq!((w, h), (32, 32));
        assert_eq!(dark_off.len(), 32 * 32 * 4);
        assert_ne!(dark_off, dark_on);
        assert_ne!(light_off, light_on);
        assert_ne!(dark_on, light_on);
        assert_ne!(dark_off, light_off);
    }
}
