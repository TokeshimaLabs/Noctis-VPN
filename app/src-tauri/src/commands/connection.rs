use std::sync::Arc;
use tauri::{AppHandle, Manager, State};

use crate::{
    commands::{
        check_and_mark_orphaned_server, ensure_writable, now_unix_secs,
        subscriptions::apply_subscription_refresh, DeleteServerResponse, ImportResponse,
    },
    routing::{get_or_load_geo_index, validate_preset_geo_tags, GeoIndex},
    store::{
        Preferences, RoutingPreset, ServerProfile, ServerView, Subscription, SubscriptionView,
    },
    xray::{
        parser::{
            export_server_uri as build_server_uri, fetch_subscription, next_id, parse_import_text,
            split_import_input, subscription_display_host, subscription_name_from_url,
            ExportedServerUri, MAX_IMPORT_SUBSCRIPTIONS,
        },
        runner::{probe_real_delays, ConnectionStatus, XrayManager},
    },
    AppState,
};
use std::path::Path;
use std::sync::Mutex;

/// Shared geo-index load + preset geo-tag check + `xray.start(...)` helper so every connect/switch
/// path enforces the exact same validation before launching Xray.
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_and_start_xray(
    app: &AppHandle,
    xray: &XrayManager,
    geo_cache: &Mutex<Option<Arc<GeoIndex>>>,
    data_dir: &Path,
    res_dir: Option<&Path>,
    prefs: &Preferences,
    server: &ServerProfile,
    preset: &RoutingPreset,
    expected_gen: Option<u64>,
    stop_on_invalid_geo: bool,
) -> Result<ConnectionStatus, String> {
    let (_, geo_idx) = get_or_load_geo_index(geo_cache, data_dir, res_dir)?;
    let issues = validate_preset_geo_tags(preset, &geo_idx);
    if !issues.is_empty() {
        let tags: Vec<String> = issues.into_iter().map(|i| i.tag).collect();
        if stop_on_invalid_geo {
            // Stop only if our generation is still current, and preserve any active WFP Kill Switch (fail-closed).
            let _ = xray.stop_if_gen_preserving_kill_switch(app, expected_gen);
            return Err(format!(
                "Подключение остановлено: неизвестные geo-теги в пресете: {}.",
                tags.join(", ")
            ));
        }
        return Err(format!(
            "Неизвестные geo-теги в активном пресете ({}): исправьте правила или обновите geo-базу.",
            tags.join(", ")
        ));
    }
    xray.start(app, data_dir, res_dir, prefs, server, preset, expected_gen)
}

pub(crate) enum CasConnectOutcome {
    Connected,
    Superseded,
    Failed {
        claimed_gen: Option<u64>,
        error: String,
    },
}

/// Connects only if `state.xray` generation still equals `expected_gen` (CAS), returning
/// `Superseded` when a concurrent manual Disconnect or server switch took over.
pub(crate) fn connect_blocking_if_gen(
    app: &AppHandle,
    state: &AppState,
    expected_gen: u64,
) -> CasConnectOutcome {
    let _connecting = state.xray.begin_connecting();
    let (prefs, server, preset, my_gen) = {
        let Ok(guard) = state.settings.lock() else {
            return CasConnectOutcome::Failed {
                claimed_gen: None,
                error: "settings lock poisoned".to_string(),
            };
        };
        let Some(srv) = guard
            .active_server_id
            .as_deref()
            .and_then(|id| guard.servers.iter().find(|s| s.id == id))
            .or_else(|| guard.servers.first())
            .cloned()
        else {
            return CasConnectOutcome::Failed {
                claimed_gen: None,
                error: "Сначала добавьте профиль сервера через «Вставить конфиг».".to_string(),
            };
        };
        let Some(preset) = guard.prefs.active_preset().cloned() else {
            return CasConnectOutcome::Failed {
                claimed_gen: None,
                error: "Не найден активный пресет маршрутизации.".to_string(),
            };
        };
        let Some(my_gen) = state.xray.try_bump_generation(expected_gen) else {
            return CasConnectOutcome::Superseded;
        };
        (state.effective_prefs(&guard.prefs), srv, preset, my_gen)
    };

    let res_dir = app.path().resource_dir().ok();
    match validate_and_start_xray(
        app,
        &state.xray,
        &state.geo_index,
        state.store.data_dir(),
        res_dir.as_deref(),
        &prefs,
        &server,
        &preset,
        Some(my_gen),
        false,
    ) {
        Ok(st) if st.connected => CasConnectOutcome::Connected,
        Ok(_) => CasConnectOutcome::Superseded,
        Err(error) => CasConnectOutcome::Failed {
            claimed_gen: Some(my_gen),
            error,
        },
    }
}

pub(crate) fn connect_blocking(
    app: &AppHandle,
    state: &AppState,
) -> Result<ConnectionStatus, String> {
    // Mark in-flight connect BEFORE locking settings so any concurrent `save_preferences` or
    // `select_server` that runs after we read `prefs` is guaranteed to see `is_connecting() == true`
    // and restart with the newly saved settings.
    let connecting = state.xray.begin_connecting();
    let st_before = state.xray.status();
    crate::system::tray::refresh_tray_status(
        app,
        st_before.connected,
        st_before.server_name.as_deref(),
        st_before.degraded,
    );
    let plan = (|| {
        let guard = state
            .settings
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        let srv = guard
            .active_server_id
            .as_deref()
            .and_then(|id| guard.servers.iter().find(|s| s.id == id))
            .or_else(|| guard.servers.first())
            .cloned()
            .ok_or_else(|| {
                "Сначала добавьте профиль сервера через «Вставить конфиг».".to_string()
            })?;
        let preset = guard
            .prefs
            .active_preset()
            .cloned()
            .ok_or_else(|| "Не найден активный пресет маршрутизации.".to_string())?;
        // Bump generation INSIDE `settings.lock()` so a concurrent `save_preferences` or
        // `select_server` that acquires `settings.lock()` afterward always gets a strictly higher gen.
        let my_gen = state.xray.bump_generation();
        Ok::<_, String>((state.effective_prefs(&guard.prefs), srv, preset, my_gen))
    })();
    let (prefs, server, preset, my_gen) = match plan {
        Ok(p) => p,
        Err(err) => {
            drop(connecting);
            let st = state.xray.status();
            crate::system::tray::refresh_tray_status(
                app,
                st.connected,
                st.server_name.as_deref(),
                st.degraded,
            );
            return Err(err);
        }
    };

    let res_dir = app.path().resource_dir().ok();
    let res = validate_and_start_xray(
        app,
        &state.xray,
        &state.geo_index,
        state.store.data_dir(),
        res_dir.as_deref(),
        &prefs,
        &server,
        &preset,
        Some(my_gen),
        false,
    );
    if !res.as_ref().is_ok_and(|s| s.connected) {
        // Release `is_connecting` BEFORE refreshing tray so menu label returns to "Подключить VPN"
        // both on errors and on cancelled/superseded starts (`Ok(status{connected: false})`).
        drop(connecting);
        let st = state.xray.status();
        crate::system::tray::refresh_tray_status(
            app,
            st.connected,
            st.server_name.as_deref(),
            st.degraded,
        );
    }
    res
}

#[tauri::command]
pub async fn connect(app: AppHandle) -> Result<ConnectionStatus, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        connect_blocking(&app, &state)
    })
    .await
    .map_err(|e| format!("Ошибка запуска подключения: {e}"))?
}

#[tauri::command]
pub async fn disconnect(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<ConnectionStatus, String> {
    let xray = Arc::clone(&state.xray);
    tauri::async_runtime::spawn_blocking(move || xray.stop(Some(&app)))
        .await
        .map_err(|e| format!("Ошибка отключения: {e}"))?
}

#[tauri::command]
pub async fn select_server(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<ConnectionStatus, String> {
    let read_only = state.read_only;
    let store = Arc::clone(&state.store);
    let settings_arc = Arc::clone(&state.settings);
    let xray = Arc::clone(&state.xray);
    let geo_cache = Arc::clone(&state.geo_index);
    let session_mode_arc = Arc::clone(&state.session_proxy_mode);
    let res_dir = app.path().resource_dir().ok();

    tauri::async_runtime::spawn_blocking(move || {
        let mut _connecting_guard = None;
        let (reconnect_target, prefs, preset, my_gen) = {
            let mut guard = settings_arc
                .lock()
                .map_err(|_| "settings lock poisoned".to_string())?;
            let srv = guard
                .servers
                .iter()
                .find(|s| s.id == id)
                .cloned()
                .ok_or_else(|| "Выбранный сервер не найден.".to_string())?;

            let mut updated = guard.clone();
            updated.active_server_id = Some(id.clone());
            // Allow switching servers in memory even in read-only downgrade mode without touching disk.
            if !read_only {
                store.save(&updated)?;
            }
            *guard = updated;

            let status = xray.status();
            let active_or_connecting = status.connected || xray.is_connecting();
            if active_or_connecting && status.server_id.as_deref() != Some(id.as_str()) {
                _connecting_guard = Some(xray.begin_connecting());
                let gen_val = xray.bump_generation();
                let mut eff = guard.prefs.clone();
                if let Some(mode) = session_mode_arc
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                {
                    eff.proxy_mode = mode.clone();
                }
                (
                    Some(srv),
                    Some(eff),
                    guard.prefs.active_preset().cloned(),
                    gen_val,
                )
            } else {
                (None, None, None, 0)
            }
        };

        if let (Some(srv), Some(prefs), Some(preset)) = (reconnect_target, prefs, preset) {
            return match validate_and_start_xray(
                &app,
                &xray,
                &geo_cache,
                store.data_dir(),
                res_dir.as_deref(),
                &prefs,
                &srv,
                &preset,
                Some(my_gen),
                false,
            ) {
                Ok(st) => {
                    if !st.connected {
                        drop(_connecting_guard);
                        let cur = xray.status();
                        crate::system::tray::refresh_tray_status(
                            &app,
                            cur.connected,
                            cur.server_name.as_deref(),
                            cur.degraded,
                        );
                    }
                    Ok(st)
                }
                Err(err) => {
                    // `active_server_id` is already saved, so return Ok with `status.error`
                    // instead of Err so the UI keeps selection synced with persisted state.
                    drop(_connecting_guard);
                    xray.clear_desired_connected_if_gen(my_gen);
                    let mut st = xray.status();
                    st.error = Some(err);
                    crate::system::tray::refresh_tray_status(
                        &app,
                        st.connected,
                        st.server_name.as_deref(),
                        st.degraded,
                    );
                    Ok(st)
                }
            };
        }

        let st = xray.status();
        crate::system::tray::refresh_tray_status(
            &app,
            st.connected,
            st.server_name.as_deref(),
            st.degraded,
        );
        Ok(st)
    })
    .await
    .map_err(|e| format!("Ошибка переключения сервера: {e}"))?
}

#[tauri::command]
pub async fn import_configs(
    app: AppHandle,
    state: State<'_, AppState>,
    raw: String,
) -> Result<ImportResponse, String> {
    ensure_writable(state.read_only)?;

    let store = Arc::clone(&state.store);
    let settings_arc = Arc::clone(&state.settings);
    let xray = Arc::clone(&state.xray);

    tauri::async_runtime::spawn_blocking(move || {
        let split = split_import_input(&raw)?;
        let mut errors: Vec<String> = Vec::new();
        let mut warnings: Vec<String> = Vec::new();

        let direct_servers = if !split.remaining_text.is_empty() {
            let parsed = parse_import_text(&split.remaining_text);
            errors.extend(parsed.errors);
            parsed.servers
        } else {
            Vec::new()
        };

        let is_connected = xray.status().connected;
        let sub_urls_count = split.subscription_urls.len();
        if sub_urls_count > MAX_IMPORT_SUBSCRIPTIONS {
            errors.push(format!(
                "Пропущено лишних ссылок подписок: {} (максимум {MAX_IMPORT_SUBSCRIPTIONS} за один импорт).",
                sub_urls_count - MAX_IMPORT_SUBSCRIPTIONS
            ));
        }

        let existing_uas: std::collections::HashMap<String, String> = settings_arc
            .lock()
            .map(|g| {
                g.subscriptions
                    .iter()
                    .map(|s| (s.url.clone(), s.user_agent.clone()))
                    .collect()
            })
            .unwrap_or_default();

        let mut fetched_subs = Vec::new();
        for sub_url in split
            .subscription_urls
            .into_iter()
            .take(MAX_IMPORT_SUBSCRIPTIONS)
        {
            let host = subscription_display_host(&sub_url);
            let ua_opt = existing_uas
                .get(&sub_url)
                .map(String::as_str)
                .filter(|s| !s.is_empty());
            let allow_fakeip = xray.is_tun_fakeip_active();
            let sub_socks = if allow_fakeip {
                xray.subscription_socks_url(false)
            } else {
                None
            };
            match fetch_subscription(&sub_url, sub_socks.as_deref(), ua_opt, allow_fakeip) {
                Ok(fetched) => {
                    if let Some(w) = fetched.warning.clone() {
                        warnings.push(w);
                    }
                    for e in &fetched.errors {
                        errors.push(format!("Подписка ({host}): {e}"));
                    }
                    fetched_subs.push((sub_url, fetched));
                }
                Err(err) => {
                    let hint = if is_connected {
                        " (если ссылка недоступна напрямую, добавьте её через «Подписка» с опцией «Через туннель»)"
                    } else {
                        ""
                    };
                    errors.push(format!("Подписка ({host}): {err}{hint}"));
                }
            }
        }

        if direct_servers.is_empty() && fetched_subs.is_empty() {
            return Err(if errors.is_empty() {
                "Не найдено поддерживаемых ссылок или подписок.".to_string()
            } else {
                errors.join("\n")
            });
        }

        let direct_count = direct_servers.len();
        let subscriptions_count = fetched_subs.len();
        let mut imported_count = direct_count;
        let mut sub_log_lines: Vec<String> = Vec::new();

        let (servers_view, subs_view, active_server_id, should_stop) = {
            let mut guard = settings_arc
                .lock()
                .map_err(|_| "settings lock poisoned".to_string())?;
            let status = xray.status();
            let mut updated = guard.clone();
            updated.servers.extend(direct_servers);

            for (sub_url, fetched) in fetched_subs {
                if let Some(existing_idx) = updated
                    .subscriptions
                    .iter()
                    .position(|s| s.url == sub_url)
                {
                    let (sub_name, count) =
                        apply_subscription_refresh(&mut updated, existing_idx, fetched);
                    imported_count += count;
                    sub_log_lines.push(format!(
                        "Подписка «{sub_name}» обновлена через быстрый импорт ({count} серверов)."
                    ));
                } else {
                    let sub_id = next_id("sub");
                    let resolved_name = subscription_name_from_url(&sub_url, fetched.name_hint);
                    let mut new_servers = fetched.servers;
                    let count = new_servers.len();
                    imported_count += count;
                    for srv in &mut new_servers {
                        srv.subscription_id = Some(sub_id.clone());
                    }
                    updated.subscriptions.push(Subscription {
                        id: sub_id,
                        name: resolved_name.clone(),
                        url: sub_url,
                        via_tunnel: false,
                        user_agent: String::new(),
                        upload: fetched.upload,
                        download: fetched.download,
                        total: fetched.total,
                        expire: fetched.expire,
                        update_interval_hours: fetched.update_interval_hours,
                        updated_at: Some(now_unix_secs()),
                    });
                    updated.servers.extend(new_servers);
                    sub_log_lines.push(format!(
                        "Подписка «{resolved_name}» добавлена через быстрый импорт ({count} серверов)."
                    ));
                }
            }

            let prev_active_id = guard.active_server_id.clone();
            if updated.active_server_id.is_none() {
                updated.active_server_id = updated.servers.first().map(|s| s.id.clone());
            }
            store.save(&updated)?;
            *guard = updated;

            let orphaned = check_and_mark_orphaned_server(
                &xray,
                &status,
                prev_active_id.as_deref(),
                &guard.servers,
                None,
            );
            (
                guard.servers.iter().map(ServerView::from).collect(),
                guard
                    .subscriptions
                    .iter()
                    .map(SubscriptionView::from)
                    .collect(),
                guard.active_server_id.clone(),
                orphaned,
            )
        };

        if should_stop {
            let _ = xray.stop(Some(&app));
        }

        if direct_count > 0 {
            xray.push_log(
                Some(&app),
                "INFO",
                format!("Импортировано профилей: {direct_count}."),
            );
        }
        for line in sub_log_lines {
            xray.push_log(Some(&app), "INFO", line);
        }

        let st = xray.status();
        crate::system::tray::refresh_tray_status(&app, st.connected, st.server_name.as_deref(), st.degraded);
        let warning = (!warnings.is_empty()).then(|| warnings.join(" "));

        Ok(ImportResponse {
            servers: servers_view,
            subscriptions: subs_view,
            active_server_id,
            imported_count,
            subscriptions_count,
            warning,
            errors,
        })
    })
    .await
    .map_err(|e| format!("Ошибка импорта: {e}"))?
}

#[tauri::command]
pub async fn delete_server(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<DeleteServerResponse, String> {
    ensure_writable(state.read_only)?;

    let store = Arc::clone(&state.store);
    let settings_arc = Arc::clone(&state.settings);
    let xray = Arc::clone(&state.xray);

    tauri::async_runtime::spawn_blocking(move || {
        let (servers_view, active_server_id, should_stop) = {
            let mut guard = settings_arc
                .lock()
                .map_err(|_| "settings lock poisoned".to_string())?;
            let prev_active_id = guard.active_server_id.clone();
            let mut updated = guard.clone();
            updated.servers.retain(|s| s.id != id);
            if updated.active_server_id.as_deref() == Some(id.as_str()) {
                updated.active_server_id = updated.servers.first().map(|s| s.id.clone());
            }
            store.save(&updated)?;
            *guard = updated;

            let status = xray.status();
            let orphaned = check_and_mark_orphaned_server(
                &xray,
                &status,
                prev_active_id.as_deref(),
                &guard.servers,
                Some(id.as_str()),
            );
            (
                guard.servers.iter().map(ServerView::from).collect(),
                guard.active_server_id.clone(),
                orphaned,
            )
        };

        let connection = if should_stop {
            xray.stop(Some(&app))?
        } else {
            let st = xray.status();
            crate::system::tray::refresh_tray_status(
                &app,
                st.connected,
                st.server_name.as_deref(),
                st.degraded,
            );
            st
        };

        Ok(DeleteServerResponse {
            servers: servers_view,
            active_server_id,
            connection,
        })
    })
    .await
    .map_err(|e| format!("Ошибка удаления профиля: {e}"))?
}

#[tauri::command]
pub async fn test_all_delays(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<ServerView>, String> {
    let (servers, direct_dns) = {
        let guard = state
            .settings
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        (guard.servers.clone(), guard.prefs.dns.direct_dns.clone())
    };
    if servers.is_empty() {
        return Ok(Vec::new());
    }

    let data_dir = state.store.data_dir().to_path_buf();
    let res_dir = app.path().resource_dir().ok();
    state.xray.push_log(
        Some(&app),
        "INFO",
        format!("Запуск замера Real Delay для {} серверов...", servers.len()),
    );

    let delays = tauri::async_runtime::spawn_blocking(move || {
        probe_real_delays(
            &data_dir,
            res_dir.as_deref(),
            &servers,
            Some(direct_dns.as_str()),
        )
    })
    .await
    .map_err(|e| format!("Ошибка фонового замера Real Delay: {e}"))??;

    let views = {
        let mut guard = state
            .settings
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        for srv in &mut guard.servers {
            if let Some(&ms) = delays.get(&srv.id) {
                srv.ping_ms = Some(ms);
            }
        }
        // Keep session latency in memory so probing large subscriptions never re-encrypts DPAPI on disk.
        guard.servers.iter().map(ServerView::from).collect()
    };

    let st = state.xray.status();
    crate::system::tray::refresh_tray_status(
        &app,
        st.connected,
        st.server_name.as_deref(),
        st.degraded,
    );
    Ok(views)
}

#[tauri::command]
pub fn export_server_uri(
    state: State<'_, AppState>,
    id: String,
) -> Result<ExportedServerUri, String> {
    let guard = state
        .settings
        .lock()
        .map_err(|_| "settings lock poisoned".to_string())?;
    let srv = guard
        .servers
        .iter()
        .find(|s| s.id == id)
        .ok_or_else(|| "Профиль сервера не найден.".to_string())?;
    build_server_uri(srv)
}
