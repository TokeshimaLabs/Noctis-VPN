use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
};
use tauri::{AppHandle, State};

use crate::{
    commands::{
        check_and_mark_orphaned_server, ensure_writable, now_unix_secs,
        SubscriptionMutationResponse,
    },
    store::{NoctisSettings, ServerProfile, ServerView, Subscription, SubscriptionView},
    xray::parser::{
        fetch_subscription, next_id, subscription_name_from_url, SubscriptionFetchResult,
    },
    AppState,
};

fn server_identity_key(srv: &ServerProfile) -> Option<String> {
    if let Some(uri) = srv.raw_uri.as_deref() {
        let base = uri.split('#').next().unwrap_or(uri).trim();
        let lower = base.to_ascii_lowercase();
        // Legacy base64 `vmess://eyJ...` embeds the mutable display name (`ps`) inside the
        // base64 JSON; fall through to the canonical `outbound` JSON (which omits `ps` and `tag`)
        // so panel traffic-counter renames preserve server identity.
        let is_base64_vmess = lower.starts_with("vmess://") && !base.contains('@');
        if !base.is_empty() && !is_base64_vmess {
            return Some(format!("uri:{base}"));
        }
    }
    if srv.outbound.is_object() {
        let mut normalized = srv.outbound.clone();
        if let Some(obj) = normalized.as_object_mut() {
            obj.retain(|k, _| !k.eq_ignore_ascii_case("tag"));
        }
        return Some(format!(
            "json:{}",
            serde_json::to_string(&normalized).unwrap_or_default()
        ));
    }
    None
}

/// Preserves existing server IDs and measured `ping_ms` across subscription refresh:
/// 1. Pass 1 matches by canonical config identity (`raw_uri` without `#fragment`, or `outbound`
///    without `tag` for JSON / base64 VMess) so same-host multi-transport nodes never steal IDs
///    even when panels like 3x-ui/Marzban rename nodes or reuse identical labels.
/// 2. Pass 2 matches remaining servers by exact `(name, protocol, transport, security, address, port)`.
/// 3. Pass 3 matches remaining servers by `(protocol, transport, security, address, port)`.
pub(crate) fn preserve_subscription_server_ids(
    old_sub_servers: &[ServerProfile],
    new_servers: &mut [ServerProfile],
) {
    let mut used_old = vec![false; old_sub_servers.len()];
    let mut matched_new = vec![false; new_servers.len()];

    // Pass 1a: match by `(identity, name)` so two identical configs with distinct labels keep
    // their own labels even when reordered.
    let mut named_identity_buckets: HashMap<(String, String), VecDeque<usize>> = HashMap::new();
    for (idx, srv) in old_sub_servers.iter().enumerate() {
        if let Some(key) = server_identity_key(srv) {
            named_identity_buckets
                .entry((key, srv.name.clone()))
                .or_default()
                .push_back(idx);
        }
    }
    for (new_idx, srv) in new_servers.iter_mut().enumerate() {
        let Some(key) = server_identity_key(srv) else {
            continue;
        };
        if let Some(bucket) = named_identity_buckets.get_mut(&(key, srv.name.clone())) {
            if let Some(old_idx) = bucket.pop_front() {
                srv.id = old_sub_servers[old_idx].id.clone();
                srv.ping_ms = old_sub_servers[old_idx].ping_ms;
                used_old[old_idx] = true;
                matched_new[new_idx] = true;
            }
        }
    }

    // Pass 1b: match remaining servers by canonical `identity` alone (handles dynamic traffic-counter renames).
    let mut identity_buckets: HashMap<String, VecDeque<usize>> = HashMap::new();
    for (idx, srv) in old_sub_servers.iter().enumerate() {
        if !used_old[idx] {
            if let Some(key) = server_identity_key(srv) {
                identity_buckets.entry(key).or_default().push_back(idx);
            }
        }
    }

    for (new_idx, srv) in new_servers.iter_mut().enumerate() {
        if matched_new[new_idx] {
            continue;
        }
        let Some(key) = server_identity_key(srv) else {
            continue;
        };
        if let Some(bucket) = identity_buckets.get_mut(&key) {
            if let Some(old_idx) = bucket.pop_front() {
                srv.id = old_sub_servers[old_idx].id.clone();
                srv.ping_ms = old_sub_servers[old_idx].ping_ms;
                used_old[old_idx] = true;
                matched_new[new_idx] = true;
            }
        }
    }

    type ExactMatchKey = (String, String, String, String, String, u16);
    let mut exact_buckets: HashMap<ExactMatchKey, VecDeque<usize>> = HashMap::new();
    for (idx, srv) in old_sub_servers.iter().enumerate() {
        if !used_old[idx] {
            exact_buckets
                .entry((
                    srv.name.clone(),
                    srv.protocol.to_ascii_lowercase(),
                    srv.transport.to_ascii_lowercase(),
                    srv.security.to_ascii_lowercase(),
                    srv.address.clone(),
                    srv.port,
                ))
                .or_default()
                .push_back(idx);
        }
    }

    for (new_idx, srv) in new_servers.iter_mut().enumerate() {
        if matched_new[new_idx] {
            continue;
        }
        let key = (
            srv.name.clone(),
            srv.protocol.to_ascii_lowercase(),
            srv.transport.to_ascii_lowercase(),
            srv.security.to_ascii_lowercase(),
            srv.address.clone(),
            srv.port,
        );
        if let Some(bucket) = exact_buckets.get_mut(&key) {
            if let Some(old_idx) = bucket.pop_front() {
                srv.id = old_sub_servers[old_idx].id.clone();
                srv.ping_ms = old_sub_servers[old_idx].ping_ms;
                used_old[old_idx] = true;
                matched_new[new_idx] = true;
            }
        }
    }

    let mut endpoint_buckets: HashMap<(String, String, String, String, u16), VecDeque<usize>> =
        HashMap::new();
    for (idx, srv) in old_sub_servers.iter().enumerate() {
        if !used_old[idx] {
            endpoint_buckets
                .entry((
                    srv.protocol.to_ascii_lowercase(),
                    srv.transport.to_ascii_lowercase(),
                    srv.security.to_ascii_lowercase(),
                    srv.address.clone(),
                    srv.port,
                ))
                .or_default()
                .push_back(idx);
        }
    }

    for (new_idx, srv) in new_servers.iter_mut().enumerate() {
        if matched_new[new_idx] {
            continue;
        }
        let key = (
            srv.protocol.to_ascii_lowercase(),
            srv.transport.to_ascii_lowercase(),
            srv.security.to_ascii_lowercase(),
            srv.address.clone(),
            srv.port,
        );
        if let Some(bucket) = endpoint_buckets.get_mut(&key) {
            if let Some(old_idx) = bucket.pop_front() {
                srv.id = old_sub_servers[old_idx].id.clone();
                srv.ping_ms = old_sub_servers[old_idx].ping_ms;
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
        let same_sub_first = || {
            updated
                .servers
                .iter()
                .find(|s| s.subscription_id.as_deref() == Some(sub_id.as_str()))
        };
        updated.active_server_id = prev_active_name
            .and_then(|name| {
                updated.servers.iter().find(|s| {
                    s.subscription_id.as_deref() == Some(sub_id.as_str()) && s.name == name
                })
            })
            .or_else(same_sub_first)
            .or_else(|| updated.servers.first())
            .map(|s| s.id.clone());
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

    let allow_fakeip = state.xray.is_tun_fakeip_active();
    let socks_proxy_url = if via_tunnel {
        let Some(sub_socks) = state.xray.subscription_socks_url(true) else {
            return Err(
                "Чтобы загрузить подписку через туннель, сначала подключитесь к серверу."
                    .to_string(),
            );
        };
        Some(sub_socks)
    } else if allow_fakeip {
        state.xray.subscription_socks_url(false)
    } else {
        None
    };

    let clean_ua = crate::xray::parser::clean_user_agent(user_agent.as_deref().unwrap_or(""));
    let url_trimmed = url.trim().to_string();
    let ua_for_fetch = clean_ua.clone();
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
    let custom_name = crate::xray::parser::clean_display_name(&name);
    let resolved_name_fallback = if !custom_name.is_empty() {
        custom_name.clone()
    } else {
        crate::xray::parser::clean_display_name(&subscription_name_from_url(
            &url_clean,
            fetched.name_hint.clone(),
        ))
    };
    let warning = fetched.warning.clone();
    let errors = fetched.errors.clone();

    let store = Arc::clone(&state.store);
    let settings_arc = Arc::clone(&state.settings);
    let xray = Arc::clone(&state.xray);
    let (
        subs_view,
        servers_view,
        active_server_id,
        resolved_name,
        imported_count,
        was_duplicate,
        should_stop,
    ) = tauri::async_runtime::spawn_blocking(move || {
        let mut guard = settings_arc
            .lock()
            .map_err(|_| "settings lock poisoned".to_string())?;
        let status = xray.status();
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
        store.save(&updated)?;
        *guard = updated;
        let orphaned = check_and_mark_orphaned_server(
            &xray,
            &status,
            prev_active_id.as_deref(),
            &guard.servers,
            None,
        );
        Ok::<_, String>((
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
        ))
    })
    .await
    .map_err(|e| format!("Ошибка сохранения подписки: {e}"))??;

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

    let (sub_url, via_tunnel, sub_ua, sub_name) = {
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
            sub.name.clone(),
        )
    };

    let allow_fakeip = state.xray.is_tun_fakeip_active();
    let proxy_url = if via_tunnel {
        let Some(sub_socks) = state.xray.subscription_socks_url(true) else {
            return Err(
                "Для этой подписки включено обновление через туннель — сначала подключитесь."
                    .to_string(),
            );
        };
        Some(sub_socks)
    } else if allow_fakeip {
        state.xray.subscription_socks_url(false)
    } else {
        None
    };
    let sub_url_check = sub_url.clone();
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

    let store = Arc::clone(&state.store);
    let settings_arc = Arc::clone(&state.settings);
    let xray = Arc::clone(&state.xray);
    let (subs_view, servers_view, active_server_id, imported_count, should_stop) =
        tauri::async_runtime::spawn_blocking(move || {
            let mut guard = settings_arc
                .lock()
                .map_err(|_| "settings lock poisoned".to_string())?;
            let status = xray.status();
            let mut updated = guard.clone();
            let sub_idx = updated
                .subscriptions
                .iter()
                .position(|s| s.id == id && s.url == sub_url_check)
                .ok_or_else(|| {
                    "Подписка была изменена или удалена во время обновления.".to_string()
                })?;
            let prev_active_id = guard.active_server_id.clone();
            let (_, imported_count) = apply_subscription_refresh(&mut updated, sub_idx, fetched);

            store.save(&updated)?;
            *guard = updated;

            let orphaned = check_and_mark_orphaned_server(
                &xray,
                &status,
                prev_active_id.as_deref(),
                &guard.servers,
                None,
            );
            Ok::<_, String>((
                guard
                    .subscriptions
                    .iter()
                    .map(SubscriptionView::from)
                    .collect(),
                guard.servers.iter().map(ServerView::from).collect(),
                guard.active_server_id.clone(),
                imported_count,
                orphaned,
            ))
        })
        .await
        .map_err(|e| format!("Ошибка сохранения подписки: {e}"))??;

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

            let orphaned = check_and_mark_orphaned_server(
                &xray,
                &status,
                prev_active_id.as_deref(),
                &guard.servers,
                None,
            );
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

    #[test]
    fn preserves_id_and_ping_when_panel_renames_server_with_dynamic_traffic() {
        let old = vec![ServerProfile {
            id: "old-de".to_string(),
            name: "DE 📊9.8GB ⏳12D".to_string(),
            protocol: "VLESS".to_string(),
            address: "de.example.com".to_string(),
            port: 443,
            ping_ms: Some(42),
            ..Default::default()
        }];
        let mut refreshed = vec![ServerProfile {
            id: "new-de".to_string(),
            name: "DE 📊8.1GB ⏳11D".to_string(),
            protocol: "VLESS".to_string(),
            address: "de.example.com".to_string(),
            port: 443,
            ping_ms: None,
            ..Default::default()
        }];
        preserve_subscription_server_ids(&old, &mut refreshed);
        assert_eq!(refreshed[0].id, "old-de");
        assert_eq!(refreshed[0].ping_ms, Some(42));
    }

    #[test]
    fn preserves_distinct_transports_on_same_host_and_port_when_reordered_or_deleted() {
        let old = vec![
            ServerProfile {
                id: "id-ws".to_string(),
                name: "CDN WS 📊10GB".to_string(),
                protocol: "VLESS".to_string(),
                security: "TLS".to_string(),
                transport: "WS".to_string(),
                address: "cdn.example.com".to_string(),
                port: 443,
                ping_ms: Some(35),
                raw_uri: Some(
                    "vless://u1@cdn.example.com:443?type=ws&security=tls#CDN%20WS".to_string(),
                ),
                ..Default::default()
            },
            ServerProfile {
                id: "id-grpc".to_string(),
                name: "CDN gRPC 📊10GB".to_string(),
                protocol: "VLESS".to_string(),
                security: "TLS".to_string(),
                transport: "gRPC".to_string(),
                address: "cdn.example.com".to_string(),
                port: 443,
                ping_ms: Some(80),
                raw_uri: Some(
                    "vless://u1@cdn.example.com:443?type=grpc&security=tls#CDN%20gRPC".to_string(),
                ),
                ..Default::default()
            },
        ];
        // Panel removes WS node and renames gRPC node: gRPC must keep its own id/ping, NOT inherit id-ws!
        let mut refreshed = vec![ServerProfile {
            id: "new-grpc".to_string(),
            name: "CDN gRPC 📊8GB".to_string(),
            protocol: "VLESS".to_string(),
            security: "TLS".to_string(),
            transport: "gRPC".to_string(),
            address: "cdn.example.com".to_string(),
            port: 443,
            ping_ms: None,
            raw_uri: Some(
                "vless://u1@cdn.example.com:443?type=grpc&security=tls#CDN%20gRPC%208GB"
                    .to_string(),
            ),
            ..Default::default()
        }];
        preserve_subscription_server_ids(&old, &mut refreshed);
        assert_eq!(refreshed[0].id, "id-grpc");
        assert_eq!(refreshed[0].ping_ms, Some(80));
    }

    #[test]
    fn refresh_fallback_prefers_same_subscription_before_other_groups() {
        let mut settings = NoctisSettings::default();
        settings.subscriptions.push(Subscription {
            id: "sub-a".to_string(),
            name: "Sub A".to_string(),
            ..Default::default()
        });
        settings.servers.push(ServerProfile {
            id: "manual-1".to_string(),
            name: "Manual".to_string(),
            address: "1.1.1.1".to_string(),
            port: 443,
            subscription_id: None,
            ..Default::default()
        });
        settings.servers.push(ServerProfile {
            id: "sub-a-old".to_string(),
            name: "OldNode".to_string(),
            address: "2.2.2.2".to_string(),
            port: 443,
            subscription_id: Some("sub-a".to_string()),
            ..Default::default()
        });
        settings.active_server_id = Some("sub-a-old".to_string());

        let fetched = SubscriptionFetchResult {
            servers: vec![ServerProfile {
                id: "sub-a-new".to_string(),
                name: "NewNode".to_string(),
                address: "3.3.3.3".to_string(),
                port: 443,
                ..Default::default()
            }],
            name_hint: None,
            upload: None,
            download: None,
            total: None,
            expire: None,
            update_interval_hours: None,
            warning: None,
            errors: Vec::new(),
        };
        apply_subscription_refresh(&mut settings, 0, fetched);
        assert_eq!(settings.active_server_id.as_deref(), Some("sub-a-new"));
    }

    #[test]
    fn matches_identity_before_name_and_handles_base64_vmess_ps_renames() {
        use base64::{engine::general_purpose, Engine as _};
        // Two nodes share identical label/host/port but different transports; panel swaps order.
        let old = vec![
            ServerProfile {
                id: "id-ws".to_string(),
                name: "CDN".to_string(),
                protocol: "VLESS".to_string(),
                security: "TLS".to_string(),
                transport: "WS".to_string(),
                address: "cdn.example.com".to_string(),
                port: 443,
                ping_ms: Some(25),
                raw_uri: Some(
                    "vless://u1@cdn.example.com:443?type=ws&security=tls#CDN".to_string(),
                ),
                ..Default::default()
            },
            ServerProfile {
                id: "id-grpc".to_string(),
                name: "CDN".to_string(),
                protocol: "VLESS".to_string(),
                security: "TLS".to_string(),
                transport: "gRPC".to_string(),
                address: "cdn.example.com".to_string(),
                port: 443,
                ping_ms: Some(90),
                raw_uri: Some(
                    "vless://u1@cdn.example.com:443?type=grpc&security=tls#CDN".to_string(),
                ),
                ..Default::default()
            },
        ];
        let mut refreshed = vec![
            ServerProfile {
                id: "new-1".to_string(),
                name: "CDN".to_string(),
                protocol: "VLESS".to_string(),
                security: "TLS".to_string(),
                transport: "gRPC".to_string(),
                address: "cdn.example.com".to_string(),
                port: 443,
                raw_uri: Some(
                    "vless://u1@cdn.example.com:443?type=grpc&security=tls#CDN".to_string(),
                ),
                ..Default::default()
            },
            ServerProfile {
                id: "new-2".to_string(),
                name: "CDN".to_string(),
                protocol: "VLESS".to_string(),
                security: "TLS".to_string(),
                transport: "WS".to_string(),
                address: "cdn.example.com".to_string(),
                port: 443,
                raw_uri: Some(
                    "vless://u1@cdn.example.com:443?type=ws&security=tls#CDN".to_string(),
                ),
                ..Default::default()
            },
        ];
        preserve_subscription_server_ids(&old, &mut refreshed);
        assert_eq!(refreshed[0].id, "id-grpc");
        assert_eq!(refreshed[0].ping_ms, Some(90));
        assert_eq!(refreshed[1].id, "id-ws");
        assert_eq!(refreshed[1].ping_ms, Some(25));

        // Base64 VMess node renamed via `ps` must still match by canonical outbound.
        let v1_json = r#"{"v":"2","ps":"DE 10GB","add":"1.2.3.4","port":"443","id":"22222222-2222-2222-2222-222222222222","net":"ws","path":"/a","tls":"tls"}"#;
        let v2_json = r#"{"v":"2","ps":"DE 9GB","add":"1.2.3.4","port":"443","id":"22222222-2222-2222-2222-222222222222","net":"ws","path":"/a","tls":"tls"}"#;
        let mut old_vm = crate::xray::parser::parse_single_uri(&format!(
            "vmess://{}",
            general_purpose::STANDARD.encode(v1_json.as_bytes())
        ))
        .unwrap();
        old_vm.id = "vmess-keep".to_string();
        old_vm.ping_ms = Some(55);
        let new_vm = crate::xray::parser::parse_single_uri(&format!(
            "vmess://{}",
            general_purpose::STANDARD.encode(v2_json.as_bytes())
        ))
        .unwrap();
        let mut list = vec![new_vm];
        preserve_subscription_server_ids(&[old_vm], &mut list);
        assert_eq!(list[0].id, "vmess-keep");
        assert_eq!(list[0].ping_ms, Some(55));

        // Duplicate identical configs with distinct labels must keep their own IDs when reordered.
        let dup_old = vec![
            ServerProfile {
                id: "dup-main".to_string(),
                name: "DE Main".to_string(),
                protocol: "VLESS".to_string(),
                security: "TLS".to_string(),
                transport: "TCP".to_string(),
                address: "de.example.com".to_string(),
                port: 443,
                ping_ms: Some(30),
                raw_uri: Some(
                    "vless://u2@de.example.com:443?type=tcp&security=tls#DE%20Main".to_string(),
                ),
                ..Default::default()
            },
            ServerProfile {
                id: "dup-backup".to_string(),
                name: "DE Backup".to_string(),
                protocol: "VLESS".to_string(),
                security: "TLS".to_string(),
                transport: "TCP".to_string(),
                address: "de.example.com".to_string(),
                port: 443,
                ping_ms: Some(45),
                raw_uri: Some(
                    "vless://u2@de.example.com:443?type=tcp&security=tls#DE%20Backup".to_string(),
                ),
                ..Default::default()
            },
        ];
        let mut dup_new = vec![
            ServerProfile {
                id: "fresh-1".to_string(),
                name: "DE Backup".to_string(),
                protocol: "VLESS".to_string(),
                security: "TLS".to_string(),
                transport: "TCP".to_string(),
                address: "de.example.com".to_string(),
                port: 443,
                raw_uri: Some(
                    "vless://u2@de.example.com:443?type=tcp&security=tls#DE%20Backup".to_string(),
                ),
                ..Default::default()
            },
            ServerProfile {
                id: "fresh-2".to_string(),
                name: "DE Main".to_string(),
                protocol: "VLESS".to_string(),
                security: "TLS".to_string(),
                transport: "TCP".to_string(),
                address: "de.example.com".to_string(),
                port: 443,
                raw_uri: Some(
                    "vless://u2@de.example.com:443?type=tcp&security=tls#DE%20Main".to_string(),
                ),
                ..Default::default()
            },
        ];
        preserve_subscription_server_ids(&dup_old, &mut dup_new);
        assert_eq!(dup_new[0].id, "dup-backup");
        assert_eq!(dup_new[0].ping_ms, Some(45));
        assert_eq!(dup_new[1].id, "dup-main");
        assert_eq!(dup_new[1].ping_ms, Some(30));
    }
}
