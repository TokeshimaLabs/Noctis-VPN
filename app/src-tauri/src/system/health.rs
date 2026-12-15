use std::{
    net::SocketAddr,
    panic::{catch_unwind, AssertUnwindSafe},
    thread,
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter, Manager};

use crate::{
    store::{ServerView, SubscriptionView},
    system::{netwatch::has_physical_default_route, tray::refresh_tray_status},
    xray::runner::{probe_active_socks5_rtt, probe_real_delays, ConnectionStatus},
    AppState,
};

const HEALTH_POLL_SECS: u64 = 45;
const STARTUP_GRACE_SECS: u64 = 20;
const FAILURE_THRESHOLD: u8 = 3;
const FAILOVER_COOLDOWN_SECS: u64 = 90;

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct FailoverStatePayload {
    subscriptions: Vec<SubscriptionView>,
    servers: Vec<ServerView>,
    active_server_id: Option<String>,
}

struct HealthState {
    consecutive_failures: u8,
    degraded_notified: bool,
    offline_failover_logged: bool,
    last_failover: Option<Instant>,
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
            let mut hs = HealthState {
                consecutive_failures: 0,
                degraded_notified: false,
                offline_failover_logged: false,
                last_failover: None,
            };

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
    let state = app.state::<AppState>();
    let start_gen = state.xray.current_generation();
    let status = state.xray.status();
    if !status.connected {
        hs.consecutive_failures = 0;
        hs.degraded_notified = false;
        hs.offline_failover_logged = false;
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

    let (auto_failover, tun_name, current_srv_id, current_srv_name) = {
        let Ok(guard) = state.settings.lock() else {
            return;
        };
        (
            guard.prefs.auto_failover,
            guard.prefs.tun_name.clone(),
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
        hs.consecutive_failures = 0;
        hs.degraded_notified = false;
        hs.offline_failover_logged = false;
        return;
    }

    hs.consecutive_failures = hs.consecutive_failures.saturating_add(1);
    if hs.consecutive_failures < FAILURE_THRESHOLD {
        return;
    }

    // Re-check generation before flagging degraded in case user disconnected or switched server.
    if state.xray.current_generation() != start_gen || !state.xray.status().connected {
        hs.consecutive_failures = 0;
        hs.degraded_notified = false;
        return;
    }

    if !hs.degraded_notified {
        hs.degraded_notified = true;
        state.xray.set_degraded(true);
        let msg = format!(
            "Сервер «{current_srv_name}» не отвечает ({FAILURE_THRESHOLD} проверки подряд)."
        );
        state.xray.push_log(Some(app), "WARN", msg.clone());
        refresh_tray_status(app, true, Some(&current_srv_name), true);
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
    let Ok(delays) = probe_real_delays(state.store.data_dir(), res_dir.as_deref(), &candidates)
    else {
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

    // Abort failover if the user disconnected, reconnected, or switched server while probing.
    if state.xray.current_generation() != start_gen || !state.xray.status().connected {
        hs.consecutive_failures = 0;
        hs.degraded_notified = false;
        return;
    }

    let best_id = best_srv.id.clone();
    let best_name = best_srv.name.clone();
    let updated_payload = {
        let Ok(mut guard) = state.settings.lock() else {
            return;
        };
        for srv in &mut guard.servers {
            if let Some(&ms) = delays.get(&srv.id) {
                srv.ping_ms = Some(ms);
            }
        }
        guard.active_server_id = Some(best_id);
        if !state.read_only {
            let _ = state.store.save(&guard);
        }
        FailoverStatePayload {
            subscriptions: guard
                .subscriptions
                .iter()
                .map(SubscriptionView::from)
                .collect(),
            servers: guard.servers.iter().map(ServerView::from).collect(),
            active_server_id: guard.active_server_id.clone(),
        }
    };

    state.xray.push_log(
        Some(app),
        "INFO",
        format!("Автопереключение на запасной сервер «{best_name}» ({best_ms} ms)..."),
    );
    let _ = app.emit("subscriptions-updated", updated_payload);
    match crate::commands::connect_blocking(app, &state) {
        Ok(_) => {
            hs.consecutive_failures = 0;
            hs.degraded_notified = false;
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
