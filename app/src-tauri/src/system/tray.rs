use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex, OnceLock,
};
use tauri::{
    image::Image,
    menu::{MenuBuilder, MenuItemBuilder, SubmenuBuilder},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager,
};

use crate::{
    store::{ServerView, SubscriptionView},
    AppState,
};

const TRAY_ID: &str = "noctis-tray";
const MENU_SHOW: &str = "show";
const MENU_TOGGLE: &str = "toggle";
const MENU_QUIT: &str = "quit";
const MENU_SRV_PREFIX: &str = "srv:";
const MAX_TRAY_SERVERS: usize = 15;

static TRAY_SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(0);
static LAST_APPLIED_TRAY_SEQ: AtomicU64 = AtomicU64::new(0);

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

/// Renders the simplified 32×32 RGBA tray icon (crisp at 16×16 DPI scaling):
/// - `light_taskbar` selects dark (`#0B0D10`) vs light (`#F7F9FA`) crescent stroke;
/// - `connected` + `degraded` selects turquoise (connected), amber (degraded), or muted slate (idle).
pub fn render_tray_icon_rgba_state(
    light_taskbar: bool,
    connected: bool,
    degraded: bool,
) -> (Vec<u8>, u32, u32) {
    const SIZE: u32 = 32;
    let mut buf = vec![0u8; (SIZE * SIZE * 4) as usize];

    let crescent_rgb: [u8; 3] = if light_taskbar {
        [0x0B, 0x0D, 0x10]
    } else {
        [0xF7, 0xF9, 0xFA]
    };
    let diamond_rgb: [u8; 3] = match (connected, degraded, light_taskbar) {
        (true, true, _) => [0xFB, 0xBF, 0x24],
        (true, false, false) => [0x00, 0xDF, 0xC8],
        (true, false, true) => [0x00, 0x8F, 0x80],
        (false, _, false) => [0x6E, 0x78, 0x85],
        (false, _, true) => [0x7A, 0x85, 0x94],
    };

    for py in 0..SIZE {
        for px in 0..SIZE {
            let mut cres_hits = 0u32;
            let mut diam_hits = 0u32;
            for sy in 0..4 {
                for sx in 0..4 {
                    let x = px as f32 + (sx as f32 + 0.5) * 0.25;
                    let y = py as f32 + (sy as f32 + 0.5) * 0.25;

                    let md = (x - 17.5).abs() * 1.15 + (y - 16.0).abs() * 0.92;
                    if md <= 4.7 {
                        diam_hits += 1;
                        continue;
                    }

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

type TrayServerEntry = (String, String, Option<i32>);
type TrayServerCache = (Option<String>, Vec<TrayServerEntry>);

fn cached_tray_servers() -> &'static Mutex<TrayServerCache> {
    static CACHE: OnceLock<Mutex<TrayServerCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new((None, Vec::new())))
}

fn collect_tray_servers(app: &AppHandle, nonblocking: bool) -> TrayServerCache {
    let state = app.state::<AppState>();
    let guard = if nonblocking {
        // When called under `XrayManager::lifecycle`, never block on `store.save()` (DPAPI+fsync).
        match state.settings.try_lock() {
            Ok(g) => g,
            Err(_) => {
                return cached_tray_servers()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
            }
        }
    } else {
        match state.settings.lock() {
            Ok(g) => g,
            Err(_) => {
                return cached_tray_servers()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
            }
        }
    };
    let active_id = guard.active_server_id.clone();
    let active_sub = active_id.as_deref().and_then(|aid| {
        guard
            .servers
            .iter()
            .find(|s| s.id == aid)
            .and_then(|s| s.subscription_id.clone())
    });
    let mut items: Vec<TrayServerEntry> = guard
        .servers
        .iter()
        .filter(|s| s.subscription_id == active_sub)
        .map(|s| (s.id.clone(), s.name.clone(), s.ping_ms))
        .collect();
    if items.is_empty() {
        items = guard
            .servers
            .iter()
            .map(|s| (s.id.clone(), s.name.clone(), s.ping_ms))
            .collect();
    }
    // Put lowest measured ping first, then untested, then timed-out servers.
    items.sort_by_key(|(_, _, ping)| match ping {
        Some(ms) if *ms > 0 => (0u8, *ms),
        None => (1u8, i32::MAX),
        Some(_) => (2u8, i32::MAX),
    });
    // Ensure the active server always stays visible in the top MAX_TRAY_SERVERS entries.
    if let Some(ref aid) = active_id {
        if let Some(pos) = items.iter().position(|(id, _, _)| id == aid) {
            if pos >= MAX_TRAY_SERVERS {
                let active_entry = items.remove(pos);
                items.insert(0, active_entry);
            }
        }
    }
    items.truncate(MAX_TRAY_SERVERS);
    let snapshot = (active_id, items);
    *cached_tray_servers()
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = snapshot.clone();
    snapshot
}

fn build_tray_menu_with_servers(
    app: &AppHandle,
    toggle_label: &str,
    active_id: Option<&str>,
    servers: &[TrayServerEntry],
) -> tauri::Result<tauri::menu::Menu<tauri::Wry>> {
    let show = MenuItemBuilder::with_id(MENU_SHOW, "Показать Noctis").build(app)?;
    let toggle = MenuItemBuilder::with_id(MENU_TOGGLE, toggle_label).build(app)?;
    let quit = MenuItemBuilder::with_id(MENU_QUIT, "Выход").build(app)?;

    if !servers.is_empty() {
        let mut sub_builder = SubmenuBuilder::new(app, "Серверы");
        for (id, name, ping) in servers {
            let prefix = if active_id == Some(id.as_str()) {
                "✓ "
            } else {
                ""
            };
            let suffix = match ping {
                Some(ms) if *ms > 0 => format!(" ({ms} ms)"),
                Some(_) => " (таймаут)".to_string(),
                None => String::new(),
            };
            let label = format!("{prefix}{name}{suffix}");
            let item =
                MenuItemBuilder::with_id(format!("{MENU_SRV_PREFIX}{id}"), label).build(app)?;
            sub_builder = sub_builder.item(&item);
        }
        let servers_submenu = sub_builder.build()?;
        return MenuBuilder::new(app)
            .items(&[&show, &toggle, &servers_submenu, &quit])
            .build();
    }

    MenuBuilder::new(app)
        .items(&[&show, &toggle, &quit])
        .build()
}

pub fn init_tray(app: &AppHandle) -> Result<(), String> {
    let light = system_taskbar_uses_light_theme();
    let (rgba, w, h) = render_tray_icon_rgba_state(light, false, false);
    let icon = Image::new_owned(rgba, w, h);
    let (active_id, servers) = collect_tray_servers(app, false);
    let menu = build_tray_menu_with_servers(app, "Подключить VPN", active_id.as_deref(), &servers)
        .map_err(|e| e.to_string())?;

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
        .on_menu_event(|app_handle, event| {
            let id_str = event.id().as_ref();
            if let Some(srv_id) = id_str.strip_prefix(MENU_SRV_PREFIX) {
                let target_id = srv_id.to_string();
                let handle = app_handle.clone();
                tauri::async_runtime::spawn_blocking(move || {
                    let state = handle.state::<AppState>();
                    let mut _connecting_guard = None;
                    let (synced, reconnect_plan) = {
                        let Ok(mut guard) = state.settings.lock() else {
                            return;
                        };
                        let Some(srv) = guard.servers.iter().find(|s| s.id == target_id).cloned()
                        else {
                            return;
                        };
                        guard.active_server_id = Some(target_id.clone());
                        if !state.read_only {
                            if let Err(err) = state.store.save(&guard) {
                                state.xray.push_log(
                                    Some(&handle),
                                    "WARN",
                                    format!("Не удалось сохранить выбор сервера из трея: {err}"),
                                );
                            }
                        }
                        let payload = crate::SubscriptionsUpdatedEvent {
                            subscriptions: guard
                                .subscriptions
                                .iter()
                                .map(SubscriptionView::from)
                                .collect(),
                            servers: guard.servers.iter().map(ServerView::from).collect(),
                            active_server_id: guard.active_server_id.clone(),
                        };
                        let status = state.xray.status();
                        let active_or_connecting = status.connected || state.xray.is_connecting();
                        let plan = if active_or_connecting
                            && status.server_id.as_deref() != Some(target_id.as_str())
                        {
                            _connecting_guard = Some(state.xray.begin_connecting());
                            let my_gen = state.xray.bump_generation();
                            guard.prefs.active_preset().cloned().map(|preset| {
                                (srv, state.effective_prefs(&guard.prefs), preset, my_gen)
                            })
                        } else {
                            None
                        };
                        (payload, plan)
                    };
                    let _ = handle.emit("subscriptions-updated", synced);
                    if let Some((srv, prefs, preset, my_gen)) = reconnect_plan {
                        let res_dir = handle.path().resource_dir().ok();
                        let res = crate::commands::connection::validate_and_start_xray(
                            &handle,
                            &state.xray,
                            &state.geo_index,
                            state.store.data_dir(),
                            res_dir.as_deref(),
                            &prefs,
                            &srv,
                            &preset,
                            Some(my_gen),
                            false,
                        );
                        match res {
                            Ok(st) if st.connected => {}
                            Ok(_) => {
                                drop(_connecting_guard);
                                let st = state.xray.status();
                                refresh_tray_status(
                                    &handle,
                                    st.connected,
                                    st.server_name.as_deref(),
                                    st.degraded,
                                );
                            }
                            Err(err) => {
                                drop(_connecting_guard);
                                state.xray.clear_desired_connected_if_gen(my_gen);
                                let mut st = state.xray.status();
                                refresh_tray_status(
                                    &handle,
                                    st.connected,
                                    st.server_name.as_deref(),
                                    st.degraded,
                                );
                                st.error = Some(err);
                                let _ = handle.emit("connection-state", &st);
                            }
                        }
                    } else {
                        let st = state.xray.status();
                        refresh_tray_status(
                            &handle,
                            st.connected,
                            st.server_name.as_deref(),
                            st.degraded,
                        );
                    }
                });
                return;
            }
            match id_str {
                MENU_SHOW => show_main_window(app_handle),
                MENU_TOGGLE => {
                    let handle = app_handle.clone();
                    tauri::async_runtime::spawn_blocking(move || {
                        let state = handle.state::<AppState>();
                        let cur = state.xray.status();
                        if cur.connected
                            || cur.kill_switch_active
                            || state.xray.is_connecting()
                            || state.xray.is_desired_connected()
                        {
                            let _ = state.xray.stop(Some(&handle));
                        } else {
                            let result = crate::commands::connect_blocking(&handle, &state);
                            if let Err(err) = result {
                                // `connect_blocking` already released `is_connecting` and refreshed tray.
                                let mut st = state.xray.status();
                                st.error = Some(err);
                                let _ = handle.emit("connection-state", &st);
                            }
                        }
                    });
                }
                MENU_QUIT => {
                    let handle = app_handle.clone();
                    let xray = Arc::clone(&handle.state::<AppState>().xray);
                    std::thread::spawn(move || {
                        let _ = xray.stop(None);
                        handle.exit(0);
                    });
                }
                _ => {}
            }
        })
        .build(app)
        .map_err(|e| format!("Не удалось создать иконку в трее: {e}"))?;

    Ok(())
}

pub fn refresh_tray_status(
    app: &AppHandle,
    connected: bool,
    server_name: Option<&str>,
    degraded: bool,
) {
    refresh_tray_status_inner(app, connected, server_name, degraded, false);
}

/// Non-blocking variant for callers holding `XrayManager::lifecycle`: uses `try_lock` on
/// `settings` with cached server list fallback so `stop()` / `start()` never stall behind `store.save()`.
pub fn refresh_tray_status_nonblocking(
    app: &AppHandle,
    connected: bool,
    server_name: Option<&str>,
    degraded: bool,
) {
    refresh_tray_status_inner(app, connected, server_name, degraded, true);
}

fn refresh_tray_status_inner(
    app: &AppHandle,
    connected: bool,
    server_name: Option<&str>,
    degraded: bool,
    nonblocking: bool,
) {
    let seq = TRAY_SNAPSHOT_SEQ.fetch_add(1, Ordering::AcqRel) + 1;
    // Snapshot server list and toggle state on the caller thread BEFORE dispatching to the main
    // UI thread so the main thread never blocks on `settings.lock()` during disk saves / DPAPI.
    let (active_id, servers) = collect_tray_servers(app, nonblocking);
    let (ks_active, connecting_or_desired) = app
        .try_state::<AppState>()
        .map(|s| {
            (
                s.xray.status().kill_switch_active,
                s.xray.is_connecting() || s.xray.is_desired_connected(),
            )
        })
        .unwrap_or((false, false));
    let toggle_label: &'static str = if connected || connecting_or_desired {
        "Отключить VPN"
    } else if ks_active {
        "Снять Kill Switch"
    } else {
        "Подключить VPN"
    };
    // Dispatch asynchronously to the main UI thread so calling `refresh_tray_status` from
    // worker threads holding `XrayManager::lifecycle` can never deadlock with `RunEvent::Exit`.
    let app_handle = app.clone();
    let srv_owned = server_name.map(str::to_string);
    let _ = app.run_on_main_thread(move || {
        // Drop stale out-of-order snapshots so an older worker can never overwrite a newer menu.
        let prev = LAST_APPLIED_TRAY_SEQ.load(Ordering::Acquire);
        if seq < prev {
            return;
        }
        LAST_APPLIED_TRAY_SEQ.store(seq, Ordering::Release);
        let Some(tray) = app_handle.tray_by_id(TRAY_ID) else {
            return;
        };
        let light = system_taskbar_uses_light_theme();
        let (rgba, w, h) = render_tray_icon_rgba_state(light, connected, degraded);
        let _ = tray.set_icon(Some(Image::new_owned(rgba, w, h)));
        let tooltip = match (connected, degraded, ks_active, srv_owned.as_deref()) {
            (true, true, _, Some(name)) if !name.is_empty() => {
                format!("Noctis — Нет ответа ({name})")
            }
            (true, true, _, _) => "Noctis — Сервер не отвечает".to_string(),
            (true, false, _, Some(name)) if !name.is_empty() => {
                format!("Noctis — Подключено ({name})")
            }
            (true, false, _, _) => "Noctis — Подключено".to_string(),
            (false, _, true, _) => "Noctis — Kill Switch активен".to_string(),
            (false, _, false, _) => "Noctis — Отключено".to_string(),
        };
        let _ = tray.set_tooltip(Some(&tooltip));
        if let Ok(menu) =
            build_tray_menu_with_servers(&app_handle, toggle_label, active_id.as_deref(), &servers)
        {
            let _ = tray.set_menu(Some(menu));
        }
    });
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
        let (dark_off, w, h) = render_tray_icon_rgba_state(false, false, false);
        let (dark_on, _, _) = render_tray_icon_rgba_state(false, true, false);
        let (light_off, _, _) = render_tray_icon_rgba_state(true, false, false);
        let (light_on, _, _) = render_tray_icon_rgba_state(true, true, false);
        let (degraded, _, _) = render_tray_icon_rgba_state(false, true, true);

        assert_eq!((w, h), (32, 32));
        assert_eq!(dark_off.len(), 32 * 32 * 4);
        assert_ne!(dark_off, dark_on);
        assert_ne!(light_off, light_on);
        assert_ne!(dark_on, light_on);
        assert_ne!(dark_off, light_off);
        assert_ne!(dark_on, degraded);
    }
}
