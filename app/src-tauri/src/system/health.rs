use std::{
    net::SocketAddr,
    panic::{catch_unwind, AssertUnwindSafe},
    thread,
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter, Manager};

use crate::{
    commands::connection::{connect_blocking_if_gen, validate_and_start_xray, CasConnectOutcome},
    routing::{get_or_load_geo_index, validate_preset_geo_tags},
    store::{ServerView, SubscriptionView},
    system::{is_elevated, netwatch::has_physical_default_route, tray::refresh_tray_status},
    xray::runner::{probe_active_socks5_rtt, probe_real_delays, ConnectionStatus},
    AppState, SubscriptionsUpdatedEvent,
};

const HEALTH_POLL_SECS: u64 = 45;
const STARTUP_GRACE_SECS: u64 = 20;
const FAILURE_THRESHOLD: u8 = 3;
const SELF_HEAL_COOLDOWN_SECS: u64 = 120;
const SELF_HEAL_SETTLE_MS: u64 = 1500;
const FAILOVER_COOLDOWN_SECS: u64 = 90;
const DISCONNECTED_RECOVERY_COOLDOWN_SECS: u64 = 60;

struct HealthState {
    last_seen_gen: u64,
    consecutive_failures: u8,
    degraded_notified: bool,
    offline_failover_logged: bool,
    self_heal_attempted: bool,
    last_self_heal: Option<Instant>,
    last_failover: Option<Instant>,
    last_disconnected_retry: Option<Instant>,
}

impl HealthState {
    fn new() -> Self {
        Self {
            last_seen_gen: 0,
            consecutive_failures: 0,
            degraded_notified: false,
            offline_failover_logged: false,
            self_heal_attempted: false,
            last_self_heal: None,
            last_failover: None,
            last_disconnected_retry: None,
        }
    }

    fn reset_for_generation(&mut self, gen: u64) {
        if self.last_seen_gen != gen {
            self.last_seen_gen = gen;
            self.consecutive_failures = 0;
            self.degraded_notified = false;
            self.offline_failover_logged = false;
            self.self_heal_attempted = false;
        }
    }

    fn clear_failures(&mut self) {
        self.consecutive_failures = 0;
        self.degraded_notified = false;
        self.offline_failover_logged = false;
        self.self_heal_attempted = false;
    }

    fn can_attempt_self_heal(&self) -> bool {
        !self.self_heal_attempted
            && !self
                .last_self_heal
                .is_some_and(|t| t.elapsed() < Duration::from_secs(SELF_HEAL_COOLDOWN_SECS))
    }
}

/// Periodically verifies live tunnel connectivity through Xray's dedicated loopback `health-in`
/// SOCKS5 inbound (routed unconditionally to `proxy` as the first routing rule so preset
/// `defaultOutbound: "direct"` or Cloudflare/block rules can never skew liveness checks).
/// After 3 consecutive failures, flags the connection as degraded in the UI/tray and — if
/// `auto_failover` is enabled and the PC has a physical upstream default route — probes sibling
/// servers from the same subscription and switches to the fastest reachable node automatically.
pub fn spawn_health_watcher(app: AppHandle) {
    let _ = thread::Builder::new()
        .name("noctis-health".to_string())
        .spawn(move || {
            let mut hs = HealthState::new();

            loop {
                thread::sleep(Duration::from_secs(HEALTH_POLL_SECS));
                let res = catch_unwind(AssertUnwindSafe(|| {
                    run_health_tick(&app, &mut hs);
                }));
                if res.is_err() {
                    thread::sleep(Duration::from_secs(10));
                }
            }
        });
}

fn run_health_tick(app: &AppHandle, hs: &mut HealthState) {
    if crate::xray::updater::is_xray_update_in_progress() {
        return;
    }
    let state = app.state::<AppState>();
    let mut start_gen = state.xray.current_generation();
    hs.reset_for_generation(start_gen);
    let status = state.xray.status();
    if !status.connected {
        hs.clear_failures();
        // If the user still wants VPN connected and auto-reconnect is enabled (e.g. a previous
        // self-heal or crash left the session down while Kill Switch stays locked), retry once a
        // physical route is up.
        if state.xray.is_desired_connected()
            && !state.xray.is_connecting()
            && !crate::xray::updater::is_xray_update_in_progress()
            && !hs.last_disconnected_retry.is_some_and(|t| {
                t.elapsed() < Duration::from_secs(DISCONNECTED_RECOVERY_COOLDOWN_SECS)
            })
        {
            let (auto_reconnect, tun_name, proxy_mode) = state
                .settings
                .lock()
                .map(|g| {
                    let eff = state.effective_prefs(&g.prefs);
                    (eff.auto_reconnect_network, eff.tun_name, eff.proxy_mode)
                })
                .unwrap_or_default();
            let can_start_mode = proxy_mode == "system" || (proxy_mode == "tun" && is_elevated());
            if auto_reconnect && can_start_mode && has_physical_default_route(&tun_name) {
                hs.last_disconnected_retry = Some(Instant::now());
                state.xray.push_log(
                    Some(app),
                    "INFO",
                    "Проверка живости: попытка восстановить прерванное подключение...".to_string(),
                );
                if let CasConnectOutcome::Failed { error: err, .. } =
                    connect_blocking_if_gen(app, &state, start_gen)
                {
                    state.xray.push_log(
                        Some(app),
                        "WARN",
                        format!("Не удалось восстановить подключение: {err}"),
                    );
                }
            }
        }
        return;
    }
    if state
        .xray
        .elapsed_since_last_start()
        .is_some_and(|d| d < Duration::from_secs(STARTUP_GRACE_SECS))
    {
        hs.consecutive_failures = 0;
        return;
    }

    let Some((health_port, health_pass)) = state.xray.health_probe_endpoint() else {
        return;
    };

    let (
        auto_failover,
        auto_reconnect_network,
        tun_name,
        direct_dns,
        current_srv_id,
        current_srv_name,
    ) = {
        let Ok(guard) = state.settings.lock() else {
            return;
        };
        (
            guard.prefs.auto_failover,
            guard.prefs.auto_reconnect_network,
            guard.prefs.tun_name.clone(),
            guard.prefs.dns.direct_dns.clone(),
            status.server_id.clone(),
            status.server_name.clone().unwrap_or_default(),
        )
    };

    let addr: SocketAddr = ([127, 0, 0, 1], health_port).into();
    let alive = probe_active_socks5_rtt(
        addr,
        Some(("health", health_pass.as_str())),
        Duration::from_secs(6),
    )
    .is_some();

    if alive {
        if hs.degraded_notified {
            state.xray.set_degraded(false);
            state.xray.push_log(
                Some(app),
                "INFO",
                format!("Соединение через сервер «{current_srv_name}» восстановлено."),
            );
            refresh_tray_status(app, true, Some(&current_srv_name), false);
            let st = state.xray.status();
            let _ = app.emit("connection-state", &st);
        }
        hs.clear_failures();
        return;
    }

    hs.consecutive_failures = hs.consecutive_failures.saturating_add(1);
    if hs.consecutive_failures < FAILURE_THRESHOLD {
        return;
    }

    // Re-check generation before flagging degraded in case user disconnected or switched server.
    if state.xray.current_generation() != start_gen || !state.xray.status().connected {
        hs.clear_failures();
        return;
    }

    // Self-heal stalled/half-open sockets (e.g. wedged gRPC HTTP/2 or NAT-dropped TCP) once per
    // outage when auto-reconnect or auto-failover is enabled and the PC has a working physical route.
    let mut self_heal_stopped_session = false;
    if (auto_reconnect_network || auto_failover)
        && hs.can_attempt_self_heal()
        && has_physical_default_route(&tun_name)
    {
        let res_dir = app.path().resource_dir().ok();
        let _connecting = state.xray.begin_connecting();
        let heal_plan = {
            let Ok(guard) = state.settings.lock() else {
                return;
            };
            if !state.xray.status().connected {
                hs.clear_failures();
                return;
            }
            let target_srv = current_srv_id
                .as_deref()
                .and_then(|cid| guard.servers.iter().find(|s| s.id == cid))
                .cloned();
            let preset = guard.prefs.active_preset().cloned();
            match (target_srv, preset) {
                (Some(srv), Some(preset)) => state
                    .xray
                    .try_bump_generation(start_gen)
                    .map(|new_gen| (new_gen, state.effective_prefs(&guard.prefs), srv, preset)),
                _ => None,
            }
        };

        if let Some((new_gen, prefs, srv, preset)) = heal_plan {
            hs.last_seen_gen = new_gen;
            hs.last_self_heal = Some(Instant::now());
            hs.self_heal_attempted = true;
            hs.degraded_notified = false;
            start_gen = new_gen;
            state.xray.push_log(
                Some(app),
                "WARN",
                format!(
                    "Сервер «{current_srv_name}» не отвечает — сброс зависших сокетов и переподключение..."
                ),
            );
            match validate_and_start_xray(
                app,
                &state.xray,
                &state.geo_index,
                state.store.data_dir(),
                res_dir.as_deref(),
                &prefs,
                &srv,
                &preset,
                Some(new_gen),
                false,
            ) {
                Ok(_) => {
                    drop(_connecting);
                    thread::sleep(Duration::from_millis(SELF_HEAL_SETTLE_MS));
                    if state.xray.current_generation() != start_gen
                        || !state.xray.status().connected
                    {
                        hs.clear_failures();
                        return;
                    }
                    if let Some((hp, pass)) = state.xray.health_probe_endpoint() {
                        let probe_addr: SocketAddr = ([127, 0, 0, 1], hp).into();
                        if probe_active_socks5_rtt(
                            probe_addr,
                            Some(("health", pass.as_str())),
                            Duration::from_secs(5),
                        )
                        .is_some()
                        {
                            state.xray.set_degraded(false);
                            state.xray.push_log(
                                Some(app),
                                "INFO",
                                format!(
                                    "Соединение через «{current_srv_name}» восстановлено после сброса зависших сокетов."
                                ),
                            );
                            refresh_tray_status(app, true, Some(&current_srv_name), false);
                            let st = state.xray.status();
                            let _ = app.emit("connection-state", &st);
                            hs.clear_failures();
                            return;
                        }
                    }
                }
                Err(err) => {
                    self_heal_stopped_session = true;
                    state.xray.push_log(
                        Some(app),
                        "WARN",
                        format!(
                            "Переподключение «{current_srv_name}» при сбросе сокетов не удалось: {err}"
                        ),
                    );
                }
            }
        }
    }

    if !hs.degraded_notified {
        hs.degraded_notified = true;
        let still_connected = state.xray.status().connected;
        state.xray.set_degraded(still_connected);
        let msg = format!(
            "Сервер «{current_srv_name}» не отвечает ({FAILURE_THRESHOLD} проверки подряд)."
        );
        state.xray.push_log(Some(app), "WARN", msg.clone());
        refresh_tray_status(
            app,
            still_connected,
            still_connected.then_some(current_srv_name.as_str()),
            still_connected,
        );
        let mut st: ConnectionStatus = state.xray.status();
        st.error = Some(msg);
        let _ = app.emit("connection-state", &st);
    }

    if !auto_failover {
        return;
    }
    if hs
        .last_failover
        .is_some_and(|t| t.elapsed() < Duration::from_secs(FAILOVER_COOLDOWN_SECS))
    {
        return;
    }

    // Do not spawn temporary Xray probes when the machine itself has no upstream internet route.
    if !has_physical_default_route(&tun_name) {
        if !hs.offline_failover_logged {
            hs.offline_failover_logged = true;
            state.xray.push_log(
                Some(app),
                "WARN",
                "Автопереключение отложено: отсутствует активный сетевой маршрут по умолчанию."
                    .to_string(),
            );
        }
        return;
    }
    hs.offline_failover_logged = false;
    hs.last_failover = Some(Instant::now());

    // Gather sibling servers from the same subscription (excluding the unresponsive server).
    let candidates = {
        let Ok(guard) = state.settings.lock() else {
            return;
        };
        let cur_sub = current_srv_id.as_deref().and_then(|cid| {
            guard
                .servers
                .iter()
                .find(|s| s.id == cid)
                .and_then(|s| s.subscription_id.clone())
        });
        guard
            .servers
            .iter()
            .filter(|s| {
                Some(s.id.as_str()) != current_srv_id.as_deref() && s.subscription_id == cur_sub
            })
            .cloned()
            .collect::<Vec<_>>()
    };

    if candidates.is_empty() {
        state.xray.push_log(
            Some(app),
            "WARN",
            "Автопереключение: нет других серверов в текущей группе для резерва.".to_string(),
        );
        return;
    }

    let res_dir = app.path().resource_dir().ok();
    let Ok(delays) = probe_real_delays(
        state.store.data_dir(),
        res_dir.as_deref(),
        &candidates,
        Some(direct_dns.as_str()),
    ) else {
        return;
    };

    let best = candidates
        .iter()
        .filter_map(|s| {
            delays
                .get(&s.id)
                .copied()
                .filter(|&ms| ms > 0)
                .map(|ms| (s, ms))
        })
        .min_by_key(|(_, ms)| *ms);

    let Some((best_srv, best_ms)) = best else {
        state.xray.push_log(
            Some(app),
            "WARN",
            "Автопереключение: ни один запасной сервер не ответил на проверку.".to_string(),
        );
        return;
    };

    // Validate active preset geo tags BEFORE mutating `active_server_id` or claiming generation.
    let active_preset_check = {
        let Ok(guard) = state.settings.lock() else {
            return;
        };
        guard.prefs.active_preset().cloned()
    };
    let Some(preset_check) = active_preset_check else {
        return;
    };
    let geo_ok =
        get_or_load_geo_index(&state.geo_index, state.store.data_dir(), res_dir.as_deref())
            .map(|(_, idx)| validate_preset_geo_tags(&preset_check, &idx).is_empty())
            .unwrap_or(false);
    if !geo_ok {
        return;
    }

    let best_id = best_srv.id.clone();
    let best_name = best_srv.name.clone();
    let _connecting = state.xray.begin_connecting();
    // Atomically verify under `settings` lock that the server still exists AND claim the next
    // generation via CAS so failover can never override a concurrent Disconnect or server switch.
    // Allow proceeding when `self_heal_stopped_session` is true (still guarded by `try_bump_generation`).
    let failover_plan = {
        let Ok(mut guard) = state.settings.lock() else {
            return;
        };
        if !state.xray.status().connected && !self_heal_stopped_session {
            hs.clear_failures();
            return;
        }
        let Some(target_srv) = guard.servers.iter().find(|s| s.id == best_id).cloned() else {
            return;
        };
        let Some(preset) = guard.prefs.active_preset().cloned() else {
            return;
        };
        let Some(new_gen) = state.xray.try_bump_generation(start_gen) else {
            hs.clear_failures();
            return;
        };
        for srv in &mut guard.servers {
            if let Some(&ms) = delays.get(&srv.id) {
                srv.ping_ms = Some(ms);
            }
        }
        guard.active_server_id = Some(best_id.clone());
        if !state.read_only {
            if let Err(err) = state.store.save(&guard) {
                state.xray.push_log(
                    Some(app),
                    "WARN",
                    format!("Не удалось сохранить автопереключение сервера на диск: {err}"),
                );
            }
        }
        let payload = SubscriptionsUpdatedEvent {
            subscriptions: guard
                .subscriptions
                .iter()
                .map(SubscriptionView::from)
                .collect(),
            servers: guard.servers.iter().map(ServerView::from).collect(),
            active_server_id: guard.active_server_id.clone(),
        };
        (
            new_gen,
            state.effective_prefs(&guard.prefs),
            target_srv,
            preset,
            payload,
        )
    };
    let (new_gen, prefs, target_srv, preset, updated_payload) = failover_plan;
    hs.last_seen_gen = new_gen;

    state.xray.push_log(
        Some(app),
        "INFO",
        format!("Автопереключение на запасной сервер «{best_name}» ({best_ms} ms)..."),
    );
    let _ = app.emit("subscriptions-updated", updated_payload);

    match validate_and_start_xray(
        app,
        &state.xray,
        &state.geo_index,
        state.store.data_dir(),
        res_dir.as_deref(),
        &prefs,
        &target_srv,
        &preset,
        Some(new_gen),
        false,
    ) {
        Ok(_) => {
            hs.clear_failures();
        }
        Err(err) => {
            state.xray.push_log(
                Some(app),
                "WARN",
                format!("Не удалось переключиться на «{best_name}»: {err}"),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resets_failure_counters_when_generation_changes() {
        let mut hs = HealthState::new();
        hs.reset_for_generation(1);
        hs.consecutive_failures = 3;
        hs.degraded_notified = true;
        hs.offline_failover_logged = true;

        // Same generation preserves state.
        hs.reset_for_generation(1);
        assert_eq!(hs.consecutive_failures, 3);
        assert!(hs.degraded_notified);

        // Switching servers / reconnecting bumps generation and resets failure state cleanly.
        hs.reset_for_generation(2);
        assert_eq!(hs.last_seen_gen, 2);
        assert_eq!(hs.consecutive_failures, 0);
        assert!(!hs.degraded_notified);
        assert!(!hs.offline_failover_logged);
        assert!(!hs.self_heal_attempted);
        assert!(hs.can_attempt_self_heal());

        // Once self-heal runs for an outage, it must not loop until recovery or cooldown.
        hs.self_heal_attempted = true;
        hs.last_self_heal = Some(Instant::now());
        assert!(!hs.can_attempt_self_heal());
        hs.clear_failures();
        // Cooldown still protects against rapid flapping even after recovery.
        assert!(!hs.can_attempt_self_heal());
    }
}
