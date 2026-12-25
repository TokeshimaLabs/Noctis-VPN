use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
};
use tauri::{AppHandle, State};

use crate::{
    commands::{ensure_writable, now_unix_secs, SubscriptionMutationResponse},
    store::{NoctisSettings, ServerProfile, ServerView, Subscription, SubscriptionView},
    xray::parser::{
        fetch_subscription, next_id, subscription_name_from_url, SubscriptionFetchResult,
    },
    AppState,
};

/// Preserves existing server IDs for matching `(name, address, port)` entries during
/// subscription refresh so active connections and selection stay linked to the same ID.
pub(crate) fn preserve_subscription_server_ids(
    old_sub_servers: &[ServerProfile],
    new_servers: &mut [ServerProfile],
) {
    let mut old_ids: HashMap<(String, String, u16), VecDeque<String>> = HashMap::new();
    for srv in old_sub_servers {
        old_ids
            .entry((srv.name.clone(), srv.address.clone(), srv.port))
            .or_default()
            .push_back(srv.id.clone());
    }
    for srv in new_servers {
        let key = (srv.name.clone(), srv.address.clone(), srv.port);
        if let Some(bucket) = old_ids.get_mut(&key) {
            if let Some(existing_id) = bucket.pop_front() {
                srv.id = existing_id;
            }
        }
    }
}

/// Applies a fetched subscription payload to `updated.subscriptions[sub_idx]` in-place:
/// preserves matching server IDs, updates metadata/timestamps, and recovers `active_server_id`.
/// Returns `(subscription_name, imported_server_count)`.
pub(crate) fn apply_subscription_refresh(
    updated: &mut NoctisSettings,
    sub_idx: usize,
    fetched: SubscriptionFetchResult,
) -> (String, usize) {
    let sub_id = updated.subscriptions[sub_idx].id.clone();
    let sub_name = updated.subscriptions[sub_idx].name.clone();

    let mut new_servers = fetched.servers;
    for srv in &mut new_servers {
        srv.subscription_id = Some(sub_id.clone());
    }
    let imported_count = new_servers.len();

    let old_sub_servers: Vec<ServerProfile> = updated
        .servers
        .iter()
        .filter(|s| s.subscription_id.as_deref() == Some(sub_id.as_str()))
        .cloned()
        .collect();
    preserve_subscription_server_ids(&old_sub_servers, &mut new_servers);

    let prev_active_name = updated
        .active_server_id
        .as_deref()
        .and_then(|aid| old_sub_servers.iter().find(|s| s.id == aid))
        .map(|s| s.name.clone());

    updated
        .servers
        .retain(|s| s.subscription_id.as_deref() != Some(sub_id.as_str()));
    updated.servers.extend(new_servers);

    let sub = &mut updated.subscriptions[sub_idx];
    sub.upload = fetched.upload;
    sub.download = fetched.download;
    sub.total = fetched.total;
    sub.expire = fetched.expire;
    sub.update_interval_hours = fetched.update_interval_hours;
    sub.updated_at = Some(now_unix_secs());

    let active_still_exists = updated
        .active_server_id
        .as_ref()
        .is_some_and(|aid| updated.servers.iter().any(|s| &s.id == aid));
    if !active_still_exists {
        if let Some(name) = prev_active_name {
            updated.active_server_id = updated
                .servers
                .iter()
                .find(|s| s.subscription_id.as_deref() == Some(sub_id.as_str()) && s.name == name)
                .or_else(|| updated.servers.first())
                .map(|s| s.id.clone());
        } else {
            updated.active_server_id = updated.servers.first().map(|s| s.id.clone());
        }
    }

    (sub_name, imported_count)
}

#[tauri::command]
pub async fn add_subscription(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
    url: String,
    via_tunnel: bool,
    user_agent: Option<String>,
) -> Result<SubscriptionMutationResponse, String> {
    ensure_writable(state.read_only)?;

    let socks_proxy_url = if via_tunnel {
        if !state.xray.status().connected {
            return Err(
                "Чтобы загрузить подписку через туннель, сначала подключитесь к серверу."
                    .to_string(),
            );
        }
        let guard = state
            .settings
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        Some(guard.prefs.local_socks5_proxy_url())
    } else {
        None
    };

    let clean_ua = crate::xray::parser::clean_user_agent(user_agent.as_deref().unwrap_or(""));
    let url_trimmed = url.trim().to_string();
    let ua_for_fetch = clean_ua.clone();
    let allow_fakeip = state.xray.is_tun_fakeip_active();
    let fetched = tauri::async_runtime::spawn_blocking(move || {
        fetch_subscription(
            &url_trimmed,
            socks_proxy_url.as_deref(),
            (!ua_for_fetch.is_empty()).then_some(ua_for_fetch.as_str()),
            allow_fakeip,
        )
    })
    .await
    .map_err(|e| format!("Ошибка фоновой задачи подписки: {e}"))??;

    let url_clean = url.trim().to_string();
    let custom_name = name.trim().to_string();
    let resolved_name_fallback = if !custom_name.is_empty() {
        custom_name.clone()
    } else {
        subscription_name_from_url(&url_clean, fetched.name_hint.clone())
    };
    let warning = fetched.warning.clone();
    let errors = fetched.errors.clone();

    let (
        subs_view,
        servers_view,
        active_server_id,
        resolved_name,
        imported_count,
        was_duplicate,
        should_stop,
    ) = {
        let mut guard = state
            .settings
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        let status = state.xray.status();
        let prev_active_id = guard.active_server_id.clone();
        let mut updated = guard.clone();
        let (final_name, final_count, deduped) = if let Some(existing_idx) = updated
            .subscriptions
            .iter()
            .position(|s| s.url == url_clean)
        {
            if !custom_name.is_empty() {
                updated.subscriptions[existing_idx].name = custom_name;
            }
            updated.subscriptions[existing_idx].via_tunnel = via_tunnel;
            updated.subscriptions[existing_idx].user_agent = clean_ua;
            let (n, c) = apply_subscription_refresh(&mut updated, existing_idx, fetched);
            (n, c, true)
        } else {
            let sub_id = next_id("sub");
            let mut servers = fetched.servers;
            for srv in &mut servers {
                srv.subscription_id = Some(sub_id.clone());
            }
            let count = servers.len();
            let sub = Subscription {
                id: sub_id,
                name: resolved_name_fallback.clone(),
                url: url_clean,
                via_tunnel,
                user_agent: clean_ua,
                upload: fetched.upload,
                download: fetched.download,
                total: fetched.total,
                expire: fetched.expire,
                update_interval_hours: fetched.update_interval_hours,
                updated_at: Some(now_unix_secs()),
            };
            updated.subscriptions.push(sub);
            updated.servers.extend(servers);
            (resolved_name_fallback, count, false)
        };
        if updated.active_server_id.is_none() {
            updated.active_server_id = updated.servers.first().map(|s| s.id.clone());
        }
        state.store.save(&updated)?;
        *guard = updated;
        let connected_orphaned = status.connected
            && status
                .server_id
                .as_deref()
                .is_some_and(|sid| !guard.servers.iter().any(|s| s.id == sid));
        let connecting_orphaned = state.xray.is_connecting()
            && prev_active_id
                .as_deref()
                .is_some_and(|sid| !guard.servers.iter().any(|s| s.id == sid));
        let orphaned = connected_orphaned || connecting_orphaned;
        if orphaned {
            state.xray.bump_generation();
        }
        (
            guard
                .subscriptions
                .iter()
                .map(SubscriptionView::from)
                .collect(),
            guard.servers.iter().map(ServerView::from).collect(),
            guard.active_server_id.clone(),
            final_name,
            final_count,
            deduped,
            orphaned,
        )
    };

    let connection = if should_stop {
        let xray = Arc::clone(&state.xray);
        let app_stop = app.clone();
        Some(
            tauri::async_runtime::spawn_blocking(move || xray.stop(Some(&app_stop)))
                .await
                .map_err(|e| format!("Ошибка остановки удалённого сервера: {e}"))??,
        )
    } else {
        None
    };

    let st = state.xray.status();
    crate::system::tray::refresh_tray_status(
        &app,
        st.connected,
        st.server_name.as_deref(),
        st.degraded,
    );
    state.xray.push_log(
        Some(&app),
        "INFO",
        if was_duplicate {
            format!(
                "Подписка «{resolved_name}» уже добавлена — обновлена ({imported_count} серверов)."
            )
        } else {
            format!("Подписка «{resolved_name}» добавлена ({imported_count} серверов).")
        },
    );

    Ok(SubscriptionMutationResponse {
        subscriptions: subs_view,
        servers: servers_view,
        active_server_id,
        imported_count,
        warning,
        errors,
        connection,
    })
}

#[tauri::command]
pub async fn refresh_subscription(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<SubscriptionMutationResponse, String> {
    ensure_writable(state.read_only)?;

    let (sub_url, via_tunnel, sub_ua, socks_proxy_url, sub_name) = {
        let guard = state
            .settings
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        let sub = guard
            .subscriptions
            .iter()
            .find(|s| s.id == id)
            .ok_or_else(|| "Подписка не найдена.".to_string())?;
        (
            sub.url.clone(),
            sub.via_tunnel,
            sub.user_agent.clone(),
            guard.prefs.local_socks5_proxy_url(),
            sub.name.clone(),
        )
    };

    let proxy_url = if via_tunnel {
        if !state.xray.status().connected {
            return Err(
                "Для этой подписки включено обновление через туннель — сначала подключитесь."
                    .to_string(),
            );
        }
        Some(socks_proxy_url)
    } else {
        None
    };

    let allow_fakeip = state.xray.is_tun_fakeip_active();
    let fetched = tauri::async_runtime::spawn_blocking(move || {
        fetch_subscription(
            &sub_url,
            proxy_url.as_deref(),
            (!sub_ua.is_empty()).then_some(sub_ua.as_str()),
            allow_fakeip,
        )
    })
    .await
    .map_err(|e| format!("Ошибка обновления подписки: {e}"))??;

    let warning = fetched.warning.clone();
    let errors = fetched.errors.clone();

    let (subs_view, servers_view, active_server_id, imported_count, should_stop) = {
        let mut guard = state
            .settings
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        let status = state.xray.status();
        let mut updated = guard.clone();
        let sub_idx = updated
            .subscriptions
            .iter()
            .position(|s| s.id == id)
            .ok_or_else(|| "Подписка не найдена.".to_string())?;
        let prev_active_id = guard.active_server_id.clone();
        let (_, imported_count) = apply_subscription_refresh(&mut updated, sub_idx, fetched);

        state.store.save(&updated)?;
        *guard = updated;

        let connected_orphaned = status.connected
            && status
                .server_id
                .as_deref()
                .is_some_and(|sid| !guard.servers.iter().any(|s| s.id == sid));
        let connecting_orphaned = state.xray.is_connecting()
            && prev_active_id
                .as_deref()
                .is_some_and(|sid| !guard.servers.iter().any(|s| s.id == sid));
        let orphaned = connected_orphaned || connecting_orphaned;
        if orphaned {
            state.xray.bump_generation();
        }
        (
            guard
                .subscriptions
                .iter()
                .map(SubscriptionView::from)
                .collect(),
            guard.servers.iter().map(ServerView::from).collect(),
            guard.active_server_id.clone(),
            imported_count,
            orphaned,
        )
    };

    let (connection, stop_notice) = if should_stop {
        let xray = Arc::clone(&state.xray);
        let app_stop = app.clone();
        let stopped = tauri::async_runtime::spawn_blocking(move || xray.stop(Some(&app_stop)))
            .await
            .map_err(|e| format!("Ошибка остановки удалённого сервера: {e}"))??;
        let msg = format!(
            "Текущий сервер был удалён из подписки «{sub_name}» — подключение остановлено."
        );
        state.xray.push_log(Some(&app), "WARN", msg.clone());
        (Some(stopped), Some(msg))
    } else {
        (None, None)
    };

    let combined_warning = match (stop_notice, warning) {
        (Some(a), Some(b)) => Some(format!("{a} {b}")),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let st = state.xray.status();
    crate::system::tray::refresh_tray_status(
        &app,
        st.connected,
        st.server_name.as_deref(),
        st.degraded,
    );
    state.xray.push_log(
        Some(&app),
        "INFO",
        format!("Подписка «{sub_name}» обновлена ({imported_count} серверов)."),
    );

    Ok(SubscriptionMutationResponse {
        subscriptions: subs_view,
        servers: servers_view,
        active_server_id,
        imported_count,
        warning: combined_warning,
        errors,
        connection,
    })
}

#[tauri::command]
pub async fn set_subscription_via_tunnel(
    state: State<'_, AppState>,
    id: String,
    via_tunnel: bool,
) -> Result<Vec<SubscriptionView>, String> {
    ensure_writable(state.read_only)?;
    let store = Arc::clone(&state.store);
    let settings_arc = Arc::clone(&state.settings);

    tauri::async_runtime::spawn_blocking(move || {
        let mut guard = settings_arc
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        let mut updated = guard.clone();
        let sub = updated
            .subscriptions
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or_else(|| "Подписка не найдена.".to_string())?;
        sub.via_tunnel = via_tunnel;
        store.save(&updated)?;
        *guard = updated;
        Ok(guard
            .subscriptions
            .iter()
            .map(SubscriptionView::from)
            .collect())
    })
    .await
    .map_err(|e| format!("Ошибка обновления подписки: {e}"))?
}

#[tauri::command]
pub async fn set_subscription_user_agent(
    state: State<'_, AppState>,
    id: String,
    user_agent: String,
) -> Result<Vec<SubscriptionView>, String> {
    ensure_writable(state.read_only)?;
    let store = Arc::clone(&state.store);
    let settings_arc = Arc::clone(&state.settings);
    let clean_ua = crate::xray::parser::clean_user_agent(&user_agent);

    tauri::async_runtime::spawn_blocking(move || {
        let mut guard = settings_arc
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        let mut updated = guard.clone();
        let sub = updated
            .subscriptions
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or_else(|| "Подписка не найдена.".to_string())?;
        sub.user_agent = clean_ua;
        store.save(&updated)?;
        *guard = updated;
        Ok(guard
            .subscriptions
            .iter()
            .map(SubscriptionView::from)
            .collect())
    })
    .await
    .map_err(|e| format!("Ошибка обновления User-Agent подписки: {e}"))?
}

#[tauri::command]
pub async fn delete_subscription(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<SubscriptionMutationResponse, String> {
    ensure_writable(state.read_only)?;

    let store = Arc::clone(&state.store);
    let settings_arc = Arc::clone(&state.settings);
    let xray = Arc::clone(&state.xray);

    tauri::async_runtime::spawn_blocking(move || {
        let (subs_view, servers_view, active_server_id, should_stop) = {
            let mut guard = settings_arc
                .lock()
                .map_err(|_| "settings lock poisoned".to_string())?;
            let status = xray.status();
            let prev_active_id = guard.active_server_id.clone();
            let mut updated = guard.clone();
            updated.subscriptions.retain(|s| s.id != id);
            updated
                .servers
                .retain(|s| s.subscription_id.as_deref() != Some(id.as_str()));
            if updated
                .active_server_id
                .as_ref()
                .is_some_and(|aid| !updated.servers.iter().any(|s| &s.id == aid))
            {
                updated.active_server_id = updated.servers.first().map(|s| s.id.clone());
            }
            store.save(&updated)?;
            *guard = updated;

            let connected_orphaned = status.connected
                && status
                    .server_id
                    .as_deref()
                    .is_some_and(|sid| !guard.servers.iter().any(|s| s.id == sid));
            let connecting_orphaned = xray.is_connecting()
                && prev_active_id
                    .as_deref()
                    .is_some_and(|sid| !guard.servers.iter().any(|s| s.id == sid));
            let orphaned = connected_orphaned || connecting_orphaned;
            if orphaned {
                xray.bump_generation();
            }
            (
                guard
                    .subscriptions
                    .iter()
                    .map(SubscriptionView::from)
                    .collect(),
                guard.servers.iter().map(ServerView::from).collect(),
                guard.active_server_id.clone(),
                orphaned,
            )
        };

        let connection = if should_stop {
            Some(xray.stop(Some(&app))?)
        } else {
            let st = xray.status();
            crate::system::tray::refresh_tray_status(
                &app,
                st.connected,
                st.server_name.as_deref(),
                st.degraded,
            );
            None
        };

        Ok(SubscriptionMutationResponse {
            subscriptions: subs_view,
            servers: servers_view,
            active_server_id,
            imported_count: 0,
            warning: None,
            errors: Vec::new(),
            connection,
        })
    })
    .await
    .map_err(|e| format!("Ошибка удаления подписки: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_server_ids_across_subscription_refresh() {
        let old = vec![
            ServerProfile {
                id: "old-1".to_string(),
                name: "DE".to_string(),
                address: "1.1.1.1".to_string(),
                port: 443,
                ..Default::default()
            },
            ServerProfile {
                id: "old-2".to_string(),
                name: "NL".to_string(),
                address: "2.2.2.2".to_string(),
                port: 443,
                ..Default::default()
            },
        ];
        let mut refreshed = vec![
            ServerProfile {
                id: "new-a".to_string(),
                name: "DE".to_string(),
                address: "1.1.1.1".to_string(),
                port: 443,
                ..Default::default()
            },
            ServerProfile {
                id: "new-b".to_string(),
                name: "US".to_string(),
                address: "3.3.3.3".to_string(),
                port: 443,
                ..Default::default()
            },
        ];
        preserve_subscription_server_ids(&old, &mut refreshed);
        assert_eq!(refreshed[0].id, "old-1");
        assert_eq!(refreshed[1].id, "new-b");
    }
}
