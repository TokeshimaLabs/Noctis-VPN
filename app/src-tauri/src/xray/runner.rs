use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter};

use crate::{
    routing::ensure_geo_files,
    store::{Preferences, RoutingPreset, ServerProfile},
    system::{
        check_port_available, enable_system_proxy, flush_dns_cache, is_elevated,
        pick_free_local_port, random_hex_128, restore_system_proxy,
        tray::refresh_tray_status_nonblocking, wfp::WfpKillSwitch, JobGuard,
    },
    xray::config::{build_delay_probe_config, build_xray_config_for_version},
};

const MAX_LOG_LINES: usize = 500;
const METRICS_POLL_MS: u64 = 1000;
const STARTUP_WAIT_MS: u64 = 3000;
const STARTUP_WAIT_TUN_MS: u64 = 6500;

#[cfg(windows)]
use crate::system::CREATE_NO_WINDOW;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub id: u64,
    pub ts: u64,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TrafficStats {
    pub up_bps: u64,
    pub down_bps: u64,
    pub total_up: u64,
    pub total_down: u64,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionStatus {
    pub connected: bool,
    pub server_id: Option<String>,
    pub server_name: Option<String>,
    pub proxy_mode: String,
    pub started_at: Option<u64>,
    pub kill_switch_active: bool,
    pub degraded: bool,
    pub needs_elevated_task_removal: bool,
    pub error: Option<String>,
}

struct ActiveSession {
    child: Child,
    _job: JobGuard,
    stop_flag: Arc<AtomicBool>,
    server_id: String,
    server_name: String,
    proxy_mode: String,
    fake_ip_used: bool,
    started_at: u64,
    data_dir: PathBuf,
    health_probe: (u16, String),
}

pub struct ConnectingGuard<'a>(&'a AtomicUsize);

impl Drop for ConnectingGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct XrayManager {
    /// Serializes `start()`, `stop()`, and crash-watcher cleanup so concurrent async commands,
    /// unexpected exits, or `RunEvent::Exit` can never race.
    lifecycle: Arc<Mutex<()>>,
    /// Monotonic generation bumped on every connect/disconnect/settings save so stale async
    /// restarts (e.g. `save_preferences` finishing after user clicked Disconnect) are dropped.
    generation: Arc<AtomicU64>,
    in_flight_connects: AtomicUsize,
    /// Tracks whether the user intends VPN to stay connected (cleared only by explicit `stop()`).
    desired_connected: Arc<AtomicBool>,
    degraded: AtomicBool,
    last_start: Mutex<Option<Instant>>,
    /// Timestamp of the last SUCCESSFUL Xray start (unlike `last_start`, excludes failed attempts).
    last_successful_start: Mutex<Option<Instant>>,
    session: Arc<Mutex<Option<ActiveSession>>>,
    /// Dynamic WFP Kill Switch kept outside `ActiveSession` so it stays active if `xray.exe` crashes.
    kill_switch: Arc<Mutex<Option<WfpKillSwitch>>>,
    logs: Arc<Mutex<VecDeque<LogEntry>>>,
    log_seq: Arc<Mutex<u64>>,
    traffic: Arc<Mutex<TrafficStats>>,
}

impl Default for XrayManager {
    fn default() -> Self {
        Self::new()
    }
}

impl XrayManager {
    pub fn new() -> Self {
        Self {
            lifecycle: Arc::new(Mutex::new(())),
            generation: Arc::new(AtomicU64::new(0)),
            in_flight_connects: AtomicUsize::new(0),
            desired_connected: Arc::new(AtomicBool::new(false)),
            degraded: AtomicBool::new(false),
            last_start: Mutex::new(None),
            last_successful_start: Mutex::new(None),
            session: Arc::new(Mutex::new(None)),
            kill_switch: Arc::new(Mutex::new(None)),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOG_LINES))),
            log_seq: Arc::new(Mutex::new(1)),
            traffic: Arc::new(Mutex::new(TrafficStats::default())),
        }
    }

    pub fn bump_generation(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Atomically bumps generation only if it still equals `expected` (CAS), preventing
    /// background failover from overriding a concurrent manual disconnect or server switch.
    pub fn try_bump_generation(&self, expected: u64) -> Option<u64> {
        let next = expected.wrapping_add(1);
        self.generation
            .compare_exchange(expected, next, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| next)
    }

    pub fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn elapsed_since_last_start(&self) -> Option<Duration> {
        self.last_start
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map(|t| t.elapsed())
    }

    pub fn last_successful_start_instant(&self) -> Option<Instant> {
        *self
            .last_successful_start
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub fn health_probe_endpoint(&self) -> Option<(u16, String)> {
        self.session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|s| s.health_probe.clone())
    }

    pub fn set_degraded(&self, value: bool) {
        self.degraded.store(value, Ordering::Release);
    }

    pub fn begin_connecting(&self) -> ConnectingGuard<'_> {
        self.in_flight_connects.fetch_add(1, Ordering::AcqRel);
        ConnectingGuard(&self.in_flight_connects)
    }

    pub fn is_connecting(&self) -> bool {
        self.in_flight_connects.load(Ordering::Acquire) > 0
    }

    pub fn is_desired_connected(&self) -> bool {
        self.desired_connected.load(Ordering::Acquire)
    }

    /// Atomically clears `desired_connected` only if `expected_gen` is still current and no
    /// session is active, preventing a failing background restart from wiping a newer connect's flag.
    pub fn clear_desired_connected_if_gen(&self, expected_gen: u64) {
        let _op = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        let has_session = self
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        if !has_session && self.generation.load(Ordering::Acquire) == expected_gen {
            self.desired_connected.store(false, Ordering::Release);
        }
    }

    /// Returns an authenticated loopback SOCKS5 URL routed through the SSRF-hardened `health-in`
    /// subscription accounts (`sub-proxy` or `sub-direct`), which block all private/loopback/LAN
    /// IP destinations inside Xray before forwarding.
    pub fn subscription_socks_url(&self, via_tunnel: bool) -> Option<String> {
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let active = guard.as_ref()?;
        let user = if via_tunnel {
            "sub-proxy"
        } else {
            "sub-direct"
        };
        Some(crate::system::format_local_socks5_url(
            active.health_probe.0,
            Some((user, active.health_probe.1.as_str())),
        ))
    }

    pub fn is_tun_fakeip_active(&self) -> bool {
        self.session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|s| s.fake_ip_used)
    }

    pub fn status(&self) -> ConnectionStatus {
        let ks_active = self
            .kill_switch
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        let degraded = self.degraded.load(Ordering::Acquire);
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(s) => ConnectionStatus {
                connected: true,
                server_id: Some(s.server_id.clone()),
                server_name: Some(s.server_name.clone()),
                proxy_mode: s.proxy_mode.clone(),
                started_at: Some(s.started_at),
                kill_switch_active: ks_active,
                degraded,
                needs_elevated_task_removal: false,
                error: None,
            },
            None => ConnectionStatus {
                connected: false,
                server_id: None,
                server_name: None,
                proxy_mode: String::new(),
                started_at: None,
                kill_switch_active: ks_active,
                degraded: false,
                needs_elevated_task_removal: false,
                error: None,
            },
        }
    }

    pub fn traffic(&self) -> TrafficStats {
        self.traffic
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn logs(&self) -> Vec<LogEntry> {
        self.logs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    pub fn clear_logs(&self) {
        self.logs.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    pub fn push_log(&self, app: Option<&AppHandle>, level: &str, message: impl Into<String>) {
        push_log_shared(&self.logs, &self.log_seq, app, level, message.into(), true);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start(
        &self,
        app: &AppHandle,
        data_dir: &Path,
        resource_dir: Option<&Path>,
        prefs: &Preferences,
        server: &ServerProfile,
        preset: &RoutingPreset,
        expected_gen: Option<u64>,
    ) -> Result<ConnectionStatus, String> {
        let _op = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        let start_gen = if let Some(expected) = expected_gen {
            if self.generation.load(Ordering::Acquire) != expected {
                return Ok(self.status());
            }
            expected
        } else {
            self.generation.load(Ordering::Acquire)
        };
        let is_tun = prefs.proxy_mode == "tun";
        let want_kill_switch = is_tun && prefs.kill_switch;
        let had_active_session = self
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        let had_kill_switch = self
            .kill_switch
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();

        // Keep existing WFP Kill Switch locked during in-place TUN restarts so no packets leak
        // between stopping old xray.exe and starting the new one; still send log entries to UI
        // (`Some(app)`) while suppressing transient disconnected status/tray flicker (`emit_status = false`).
        let _ = self.stop_session_internal(Some(app), !want_kill_switch, false);

        let res = {
            let _conn_guard = self.begin_connecting();
            self.start_locked(
                app,
                data_dir,
                resource_dir,
                prefs,
                server,
                preset,
                start_gen,
                is_tun,
                want_kill_switch,
            )
        };
        // `_conn_guard` is now dropped, so `refresh_tray_status` sees the real post-attempt state.
        // Skip emitting a transient "disconnected" state if a newer generation already superseded us.
        if !res.as_ref().is_ok_and(|s| s.connected)
            && self.generation.load(Ordering::Acquire) == start_gen
        {
            if had_active_session || had_kill_switch {
                let st = self.status();
                let reset_traffic = TrafficStats::default();
                refresh_tray_status_nonblocking(app, false, None, false);
                let _ = app.emit("xray-traffic", &reset_traffic);
                let _ = app.emit("connection-state", &st);
            } else if res.is_err() {
                refresh_tray_status_nonblocking(app, false, None, false);
            }
        }
        res
    }

    #[allow(clippy::too_many_arguments)]
    fn start_locked(
        &self,
        app: &AppHandle,
        data_dir: &Path,
        resource_dir: Option<&Path>,
        prefs: &Preferences,
        server: &ServerProfile,
        preset: &RoutingPreset,
        start_gen: u64,
        is_tun: bool,
        want_kill_switch: bool,
    ) -> Result<ConnectionStatus, String> {
        if is_tun && !is_elevated() {
            let _ = self
                .kill_switch
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            return Err(
                "Для режима TUN требуются права администратора. Подтвердите перезапуск через UAC."
                    .to_string(),
            );
        }

        let listen_host = if prefs.allow_lan {
            "0.0.0.0"
        } else {
            "127.0.0.1"
        };
        check_port_available(listen_host, prefs.socks_port)?;
        check_port_available(listen_host, prefs.http_port)?;
        let metrics_port = pick_free_local_port()?;
        let health_port = pick_free_local_port()?;
        let health_pass = random_hex_128();
        // When LAN auth is active in System Proxy mode, add a loopback-only HTTP inbound without
        // credentials for Windows System Proxy so local browsers don't hit 407 Proxy Auth Required.
        let local_sys_http_port = if prefs.proxy_mode == "system" && prefs.has_lan_auth() {
            Some(pick_free_local_port()?)
        } else {
            None
        };

        let (geo_dir, _) = ensure_geo_files(data_dir, resource_dir)?;
        let resolved_xray = crate::xray::updater::resolve_active_xray(data_dir)?;
        let xray_bin = resolved_xray.binary_path;
        if is_tun {
            let wintun = xray_bin
                .parent()
                .map(|d| d.join("wintun.dll"))
                .filter(|p| p.exists());
            if wintun.is_none() {
                return Err(
                    "Рядом с xray.exe не найден wintun.dll. Запустите app/scripts/fetch-xray.ps1."
                        .to_string(),
                );
            }
            // Ensure System Proxy is not left enabled when switching into TUN mode.
            let _ = restore_system_proxy(data_dir);
        }

        let config = build_xray_config_for_version(
            prefs,
            server,
            preset,
            metrics_port,
            local_sys_http_port,
            Some((health_port, health_pass.as_str())),
            Some(resolved_xray.version.as_str()),
        )?;
        let config_json = serde_json::to_string(&config).map_err(|e| e.to_string())?;

        // Mark startup attempt timestamp before spawning xray so netwatch ignores Wintun bring-up events.
        // (`last_successful_start` is updated ONLY after startup actually succeeds.)
        *self.last_start.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
        self.degraded.store(false, Ordering::Release);

        // Omit raw server address/port from the persistent log so historical logs never leak
        // hostnames of later-deleted servers in Diagnostics archives.
        self.push_log(
            Some(app),
            "INFO",
            format!(
                "Запуск Xray-core для «{}» (режим: {})",
                server.name, prefs.proxy_mode
            ),
        );

        let (mut child, job) = spawn_xray_with_stdin(&xray_bin, &geo_dir, &config_json, true)?;

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let started_flag = Arc::new(AtomicBool::new(false));
        let capture_startup = Arc::new(AtomicBool::new(true));
        let startup_lines = Arc::new(Mutex::new(VecDeque::<String>::with_capacity(32)));
        let debug_mode = prefs.debug_mode;

        // Stream stdout/stderr immediately so startup readiness and errors are captured live.
        for (stream, is_stderr) in [
            stdout.map(|s| (Box::new(s) as Box<dyn Read + Send>, false)),
            stderr.map(|s| (Box::new(s) as Box<dyn Read + Send>, true)),
        ]
        .into_iter()
        .flatten()
        {
            let logs = Arc::clone(&self.logs);
            let seq = Arc::clone(&self.log_seq);
            let started = Arc::clone(&started_flag);
            let capturing = Arc::clone(&capture_startup);
            let captured = Arc::clone(&startup_lines);
            let app_clone = app.clone();
            thread::spawn(move || {
                let reader = BufReader::new(stream);
                for line in reader.lines().map_while(Result::ok) {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let lower = trimmed.to_ascii_lowercase();
                    let redacted = redact_log_line(trimmed);
                    if lower.contains(" started") {
                        started.store(true, Ordering::Relaxed);
                    }
                    if capturing.load(Ordering::Relaxed) {
                        let mut buf = captured.lock().unwrap_or_else(|e| e.into_inner());
                        if buf.len() >= 32 {
                            buf.pop_front();
                        }
                        buf.push_back(redacted.clone());
                    }
                    let level = classify_xray_log_level_lower(&lower);
                    // In Debug mode Xray writes high-frequency access lines to stdout; keep them
                    // and `[Info]`/`[Debug]` in memory/UI only so visited domains never land in
                    // `noctis.log`, while persisting ALL stderr lines (full Go panic/fatal stacks)
                    // plus stdout WARN/ERROR and startup diagnostics to disk.
                    let is_access = lower.contains("from ")
                        && (lower.contains(" accepted ") || lower.contains(" rejected "));
                    let persist_to_disk = if debug_mode {
                        if is_stderr {
                            !is_access && !lower.contains("[debug]")
                        } else {
                            !is_access
                                && !lower.contains("[info]")
                                && !lower.contains("[debug]")
                                && (matches!(level, "ERROR" | "WARN")
                                    || capturing.load(Ordering::Relaxed))
                        }
                    } else {
                        !matches!(level, "DEBUG")
                    };
                    push_log_shared(
                        &logs,
                        &seq,
                        Some(&app_clone),
                        level,
                        redacted,
                        persist_to_disk,
                    );
                }
            });
        }

        // Wait for Xray readiness ("started" banner or live /debug/vars) or early exit.
        // Delay the first TCP /debug/vars probe by 350ms so Windows loopback SYN retries on an
        // unopened port never stall fast startups by 600ms.
        let wait_ms = if is_tun {
            STARTUP_WAIT_TUN_MS
        } else {
            STARTUP_WAIT_MS
        };
        let start_time = Instant::now();
        let deadline = start_time + Duration::from_millis(wait_ms);
        let mut last_probe = start_time;
        let mut ready = false;
        while Instant::now() < deadline {
            if self.generation.load(Ordering::Acquire) != start_gen {
                // Aborted by `stop()` or a newer connect/UAC handoff while starting up.
                let _ = child.kill();
                let _ = child.wait();
                drop(job);
                return Ok(self.status());
            }
            if let Ok(Some(exit_status)) = child.try_wait() {
                // Give reader threads a brief moment to flush final stderr lines.
                thread::sleep(Duration::from_millis(60));
                let detail = startup_lines
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .rev()
                    .find(|l| !l.trim().is_empty())
                    .cloned()
                    .unwrap_or_else(|| "неизвестная ошибка".to_string());
                drop(job);
                return Err(format!(
                    "Xray-core завершился при запуске ({exit_status}): {detail}"
                ));
            }
            if started_flag.load(Ordering::Relaxed) {
                ready = true;
                break;
            }
            if start_time.elapsed() >= Duration::from_millis(350)
                && last_probe.elapsed() >= Duration::from_millis(250)
            {
                last_probe = Instant::now();
                if fetch_debug_vars_with_timeout(metrics_port, Duration::from_millis(150)).is_ok() {
                    ready = true;
                    break;
                }
            }
            thread::sleep(Duration::from_millis(25));
        }

        if !ready {
            if let Ok(Some(exit_status)) = child.try_wait() {
                drop(job);
                return Err(format!("Xray-core завершился при запуске ({exit_status})."));
            }
        }
        capture_startup.store(false, Ordering::Relaxed);

        if self.generation.load(Ordering::Acquire) != start_gen {
            let _ = child.kill();
            let _ = child.wait();
            drop(job);
            return Ok(self.status());
        }

        if prefs.proxy_mode == "system" {
            let sys_port = local_sys_http_port.unwrap_or(prefs.http_port);
            if let Err(err) = enable_system_proxy(data_dir, sys_port) {
                // Roll back in case ProxyEnable=1 succeeded before ProxyServer failed.
                let _ = restore_system_proxy(data_dir);
                drop(job);
                let _ = child.kill();
                let _ = child.wait();
                return Err(err);
            }
        }

        if want_kill_switch {
            let mut ks_guard = self.kill_switch.lock().unwrap_or_else(|e| e.into_inner());
            let had_existing = ks_guard.is_some();
            let ks_res = match ks_guard.as_mut() {
                Some(existing) => existing.refresh_for(&xray_bin, prefs.tun_name.trim()),
                None => match WfpKillSwitch::activate(&xray_bin, prefs.tun_name.trim()) {
                    Ok(created) => {
                        *ks_guard = Some(created);
                        Ok(())
                    }
                    Err(e) => Err(e),
                },
            };
            if let Err(err) = ks_res {
                // Keep an already-active Kill Switch engaged on TUN restart failure so traffic
                // never leaks; only drop it when initial activation itself failed.
                if !had_existing {
                    *ks_guard = None;
                }
                drop(ks_guard);
                drop(job);
                let _ = child.kill();
                let _ = child.wait();
                if is_tun {
                    flush_dns_cache();
                }
                let _ = app.emit("connection-state", self.status());
                return Err(err);
            }
        }

        if self.generation.load(Ordering::Acquire) != start_gen {
            if prefs.proxy_mode == "system" {
                let _ = restore_system_proxy(data_dir);
            }
            let _ = child.kill();
            let _ = child.wait();
            drop(job);
            if is_tun {
                flush_dns_cache();
            }
            return Ok(self.status());
        }

        let started_at = now_unix_secs();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let status = ConnectionStatus {
            connected: true,
            server_id: Some(server.id.clone()),
            server_name: Some(server.name.clone()),
            proxy_mode: prefs.proxy_mode.clone(),
            started_at: Some(started_at),
            kill_switch_active: want_kill_switch,
            degraded: false,
            needs_elevated_task_removal: false,
            error: None,
        };

        {
            let mut t = self.traffic.lock().unwrap_or_else(|e| e.into_inner());
            *t = TrafficStats::default();
        }
        {
            let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(ActiveSession {
                child,
                _job: job,
                stop_flag: Arc::clone(&stop_flag),
                server_id: server.id.clone(),
                server_name: server.name.clone(),
                proxy_mode: prefs.proxy_mode.clone(),
                fake_ip_used: is_tun && prefs.dns.fake_ip && preset.default_outbound != "direct",
                started_at,
                data_dir: data_dir.to_path_buf(),
                health_probe: (health_port, health_pass),
            });
            self.desired_connected.store(true, Ordering::Release);
        }

        // Poll /debug/vars for live traffic & detect unexpected process exit.
        let lifecycle_arc = Arc::clone(&self.lifecycle);
        let session_arc = Arc::clone(&self.session);
        let ks_arc = Arc::clone(&self.kill_switch);
        let traffic_arc = Arc::clone(&self.traffic);
        let logs_arc = Arc::clone(&self.logs);
        let seq_arc = Arc::clone(&self.log_seq);
        let stop_watch = Arc::clone(&stop_flag);
        let app_watch = app.clone();
        let data_dir_watch = data_dir.to_path_buf();
        let auto_reconnect_watch = prefs.auto_reconnect_network;
        let desired_watch = Arc::clone(&self.desired_connected);

        thread::spawn(move || {
            let mut prev_up: u64 = 0;
            let mut prev_down: u64 = 0;
            let mut last_sample = Instant::now();

            while !stop_watch.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(METRICS_POLL_MS));
                if stop_watch.load(Ordering::Relaxed) {
                    break;
                }

                // Peek without holding `lifecycle` on the happy path; if exited, re-verify under
                // `lifecycle` so cleanup can never race with a newly started session.
                let saw_exit = {
                    let mut guard = session_arc.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(active) = guard.as_mut() {
                        if !Arc::ptr_eq(&active.stop_flag, &stop_watch) {
                            break;
                        }
                        matches!(active.child.try_wait(), Ok(Some(_)))
                    } else {
                        break;
                    }
                };

                if saw_exit {
                    let _op = lifecycle_arc.lock().unwrap_or_else(|e| e.into_inner());
                    if stop_watch.load(Ordering::Acquire) {
                        break;
                    }
                    let exited = {
                        let mut guard = session_arc.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(active) = guard.as_mut() {
                            if !Arc::ptr_eq(&active.stop_flag, &stop_watch) {
                                None
                            } else if let Ok(Some(st)) = active.child.try_wait() {
                                let was_tun = active.proxy_mode == "tun";
                                guard.take();
                                Some((st, was_tun))
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    };
                    let Some((st, was_tun)) = exited else {
                        break;
                    };
                    let _ = restore_system_proxy(&data_dir_watch);
                    if was_tun {
                        flush_dns_cache();
                    }
                    let ks_still_on = ks_arc.lock().unwrap_or_else(|e| e.into_inner()).is_some();
                    if !ks_still_on && !auto_reconnect_watch {
                        // Without auto-reconnect or Kill Switch, clear `desired_connected` so the
                        // tray menu shows "Подключить VPN" instead of a stuck "Отключить VPN".
                        desired_watch.store(false, Ordering::Release);
                    }
                    let reason = if ks_still_on {
                        format!(
                            "Xray-core неожиданно завершился ({st}). Kill Switch блокирует трафик — переподключитесь или нажмите «Снять Kill Switch»."
                        )
                    } else {
                        format!("Xray-core неожиданно завершился ({st}).")
                    };
                    push_log_shared(
                        &logs_arc,
                        &seq_arc,
                        Some(&app_watch),
                        "ERROR",
                        reason.clone(),
                        true,
                    );
                    let reset = TrafficStats::default();
                    *traffic_arc.lock().unwrap_or_else(|e| e.into_inner()) = reset.clone();
                    refresh_tray_status_nonblocking(&app_watch, false, None, false);
                    let _ = app_watch.emit("xray-traffic", &reset);
                    let _ = app_watch.emit(
                        "connection-state",
                        ConnectionStatus {
                            connected: false,
                            kill_switch_active: ks_still_on,
                            error: Some(reason),
                            ..Default::default()
                        },
                    );
                    break;
                }

                if let Ok(vars) = fetch_debug_vars(metrics_port) {
                    if stop_watch.load(Ordering::Relaxed) {
                        break;
                    }
                    let (total_up, total_down) = parse_outbound_traffic(&vars);
                    let elapsed = last_sample.elapsed().as_secs_f64().max(0.2);
                    last_sample = Instant::now();
                    let up_bps = ((total_up.saturating_sub(prev_up)) as f64 / elapsed) as u64;
                    let down_bps = ((total_down.saturating_sub(prev_down)) as f64 / elapsed) as u64;
                    prev_up = total_up;
                    prev_down = total_down;

                    let sample = TrafficStats {
                        up_bps,
                        down_bps,
                        total_up,
                        total_down,
                    };
                    let mut guard = traffic_arc.lock().unwrap_or_else(|e| e.into_inner());
                    if stop_watch.load(Ordering::Acquire) {
                        break;
                    }
                    *guard = sample.clone();
                    drop(guard);
                    let _ = app_watch.emit("xray-traffic", &sample);
                }
            }
        });

        let now_ok = Instant::now();
        *self.last_start.lock().unwrap_or_else(|e| e.into_inner()) = Some(now_ok);
        *self
            .last_successful_start
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(now_ok);
        refresh_tray_status_nonblocking(app, true, Some(&server.name), false);
        let _ = app.emit("connection-state", &status);
        Ok(status)
    }

    /// Stops an active session due to a restart validation error (e.g. unknown geo-tags) ONLY if
    /// `expected_gen` is still current, while preserving any active WFP Kill Switch (fail-closed).
    pub fn stop_if_gen_preserving_kill_switch(
        &self,
        app: &AppHandle,
        expected_gen: Option<u64>,
    ) -> Result<ConnectionStatus, String> {
        let _op = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(exp) = expected_gen {
            if self.generation.load(Ordering::Acquire) != exp {
                return Ok(self.status());
            }
        }
        self.stop_session_internal(Some(app), false, true)
    }

    pub fn stop(&self, app: Option<&AppHandle>) -> Result<ConnectionStatus, String> {
        // Clear desired_connected and invalidate any in-flight restart before waiting on lifecycle,
        // then clear again under `lifecycle` so a racing `start()` can never leave it set.
        self.desired_connected.store(false, Ordering::Release);
        self.bump_generation();
        let _op = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        self.desired_connected.store(false, Ordering::Release);
        self.stop_session_internal(app, true, true)
    }

    /// Stops any running/in-flight Xray session and executes `f` while holding `lifecycle` so
    /// binary swaps/resets never race with concurrent `start()`, `netwatch`, or `health` restarts.
    /// Returns `(was_active_or_connecting, post_gen, f_result)`.
    pub fn stop_and_run_exclusive<T, F: FnOnce() -> T>(
        &self,
        app: Option<&AppHandle>,
        preserve_kill_switch: bool,
        f: F,
    ) -> (bool, u64, T) {
        let was_connecting = self.is_connecting();
        let post_gen = self.bump_generation();
        let _op = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        let was_connected = self
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        let had_ks = self
            .kill_switch
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        let was_active = was_connected || was_connecting;
        // Preserve any already-active WFP Kill Switch across planned swaps or rollbacks so
        // core updates/resets can never silently drop a crash-held Kill Switch.
        let _ =
            self.stop_session_internal(app, !(was_active || preserve_kill_switch || had_ks), true);
        (was_active, post_gen, f())
    }

    fn stop_session_internal(
        &self,
        app: Option<&AppHandle>,
        drop_kill_switch: bool,
        emit_status: bool,
    ) -> Result<ConnectionStatus, String> {
        self.degraded.store(false, Ordering::Release);
        let taken = self
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();

        if let Some(mut active) = taken {
            active.stop_flag.store(true, Ordering::Release);
            if active.proxy_mode == "system" {
                let _ = restore_system_proxy(&active.data_dir);
            }
            let _ = active.child.kill();
            let _ = active.child.wait();
            drop(active._job);
            if active.proxy_mode == "tun" {
                flush_dns_cache();
            }
            self.push_log(app, "INFO", "Подключение остановлено.");
        }

        if drop_kill_switch {
            let had_ks = self
                .kill_switch
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .is_some();
            if had_ks {
                self.push_log(app, "INFO", "Динамические WFP-фильтры Kill Switch сняты.");
            }
        }

        let reset_traffic = TrafficStats::default();
        *self.traffic.lock().unwrap_or_else(|e| e.into_inner()) = reset_traffic.clone();

        let ks_active = self
            .kill_switch
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        let status = ConnectionStatus {
            kill_switch_active: ks_active,
            ..Default::default()
        };
        if emit_status {
            if let Some(app_handle) = app {
                refresh_tray_status_nonblocking(app_handle, false, None, false);
                let _ = app_handle.emit("xray-traffic", &reset_traffic);
                let _ = app_handle.emit("connection-state", &status);
            }
        }
        Ok(status)
    }
}

/// Measures true `Real Delay` (ms) for all servers in an isolated temporary `xray.exe` process
/// without disturbing the user's active connection. Uses a 16-worker queue with a strict 12s
/// overall deadline, random per-run SOCKS5 credentials, and a warmed HTTP/1.1 keep-alive
/// `HEAD /generate_204` over the encrypted tunnel so all numeric values represent consistent
/// single-RTT latency.
pub fn probe_real_delays(
    data_dir: &Path,
    resource_dir: Option<&Path>,
    servers: &[ServerProfile],
    direct_dns: Option<&str>,
) -> Result<HashMap<String, i32>, String> {
    const PROBE_OVERALL_DEADLINE: Duration = Duration::from_secs(12);

    if servers.is_empty() {
        return Ok(HashMap::new());
    }

    let (geo_dir, _) = ensure_geo_files(data_dir, resource_dir)?;
    let Some(_probe_guard) = crate::xray::updater::acquire_probe_xray_read_guard() else {
        return Err("Выполняется обновление ядра Xray-core — повторите замер позже.".to_string());
    };
    let xray_bin = resolve_xray_binary_for(data_dir)?;
    let overall_deadline = Instant::now() + PROBE_OVERALL_DEADLINE;
    let mut final_results = HashMap::with_capacity(servers.len());

    probe_batch_resilient(
        &xray_bin,
        &geo_dir,
        servers,
        direct_dns,
        overall_deadline,
        &mut final_results,
    )?;

    if crate::xray::updater::is_probe_cancel_requested() {
        return Err("Замер Real Delay прерван из-за обновления ядра Xray-core.".to_string());
    }

    for srv in servers {
        final_results.entry(srv.id.clone()).or_insert(-1);
    }
    Ok(final_results)
}

/// Probes a batch of servers via one temporary `xray.exe` process; if Xray exits before opening
/// `probe-in` (e.g. one profile has an unsupported cipher or malformed outbound), bisects the
/// slice so a single broken subscription entry never poisons delay checks for all valid servers.
fn probe_batch_resilient(
    xray_bin: &Path,
    geo_dir: &Path,
    servers: &[ServerProfile],
    direct_dns: Option<&str>,
    overall_deadline: Instant,
    out: &mut HashMap<String, i32>,
) -> Result<(), String> {
    const MAX_PROBE_WORKERS: usize = 16;

    if servers.is_empty()
        || Instant::now() >= overall_deadline
        || crate::xray::updater::is_probe_cancel_requested()
    {
        return Ok(());
    }

    let socks_port = pick_free_local_port()?;
    let probe_pass = random_hex_128();
    let (cfg, tag_map) = build_delay_probe_config(servers, socks_port, &probe_pass, direct_dns);
    if tag_map.is_empty() {
        return Ok(());
    }

    let cfg_json = serde_json::to_string(&cfg).map_err(|e| e.to_string())?;
    // Pass `capture_output = false` (`Stdio::null`) so Xray warnings never fill Windows' 4 KB pipe and deadlock.
    let (mut child, job) = spawn_xray_with_stdin(xray_bin, geo_dir, &cfg_json, false)?;

    let listen_addr: SocketAddr = ([127, 0, 0, 1], socks_port).into();
    let ready_deadline = (Instant::now() + Duration::from_millis(2500)).min(overall_deadline);
    let mut ready = false;
    let mut exited_early = false;
    while Instant::now() < ready_deadline && !crate::xray::updater::is_probe_cancel_requested() {
        if let Ok(Some(_)) = child.try_wait() {
            exited_early = true;
            break;
        }
        if TcpStream::connect_timeout(&listen_addr, Duration::from_millis(120)).is_ok() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(40));
    }

    let results = Arc::new(Mutex::new(HashMap::<String, i32>::new()));
    let mut handles = Vec::new();
    if ready {
        let total = tag_map.len();
        let completed = Arc::new(AtomicUsize::new(0));
        let queue = Arc::new(Mutex::new(VecDeque::from(tag_map.clone())));
        let pass = Arc::new(probe_pass);
        let worker_count = total.min(MAX_PROBE_WORKERS);

        for _ in 0..worker_count {
            let queue_c = Arc::clone(&queue);
            let results_c = Arc::clone(&results);
            let completed_c = Arc::clone(&completed);
            let pass_c = Arc::clone(&pass);
            handles.push(thread::spawn(move || loop {
                if Instant::now() >= overall_deadline
                    || crate::xray::updater::is_probe_cancel_requested()
                {
                    break;
                }
                let next = {
                    let mut q = queue_c.lock().unwrap_or_else(|e| e.into_inner());
                    q.pop_front()
                };
                let Some((tag, server_id)) = next else {
                    break;
                };
                let ms = measure_socks5_http_rtt_opt(
                    listen_addr,
                    Some((&tag, &pass_c)),
                    overall_deadline,
                )
                .unwrap_or(-1);
                results_c
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(server_id, ms);
                completed_c.fetch_add(1, Ordering::Relaxed);
            }));
        }

        // Enforce the overall deadline: killing temporary xray.exe closes local sockets so
        // any blocked worker threads exit immediately rather than hanging past the deadline.
        while completed.load(Ordering::Relaxed) < total
            && Instant::now() < overall_deadline
            && !crate::xray::updater::is_probe_cancel_requested()
        {
            thread::sleep(Duration::from_millis(50));
        }
    }

    let _ = child.kill();
    let _ = child.wait();
    drop(job);

    for h in handles {
        let _ = h.join();
    }

    if !ready
        && exited_early
        && servers.len() > 1
        && Instant::now() < overall_deadline
        && !crate::xray::updater::is_probe_cancel_requested()
    {
        let mid = servers.len() / 2;
        probe_batch_resilient(
            xray_bin,
            geo_dir,
            &servers[..mid],
            direct_dns,
            overall_deadline,
            out,
        )?;
        probe_batch_resilient(
            xray_bin,
            geo_dir,
            &servers[mid..],
            direct_dns,
            overall_deadline,
            out,
        )?;
        return Ok(());
    }

    let batch = results.lock().unwrap_or_else(|e| e.into_inner());
    for (k, v) in batch.iter() {
        out.insert(k.clone(), *v);
    }
    Ok(())
}

fn read_http_head_status(stream: &mut TcpStream) -> Option<u16> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 256];
    while buf.len() < 4096 {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let header = std::str::from_utf8(&buf).ok()?;
    let status_line = header.lines().next()?;
    let code_str = status_line.split_whitespace().nth(1)?;
    code_str.parse::<u16>().ok()
}

/// Probes liveness of the active Xray session through its local SOCKS5 inbound.
pub fn probe_active_socks5_rtt(
    proxy_addr: SocketAddr,
    auth: Option<(&str, &str)>,
    timeout: Duration,
) -> Option<i32> {
    measure_socks5_http_rtt_opt(proxy_addr, auth, Instant::now() + timeout)
}

fn measure_socks5_http_rtt_opt(
    proxy_addr: SocketAddr,
    auth: Option<(&str, &str)>,
    overall_deadline: Instant,
) -> Option<i32> {
    const TARGET_HOST: &str = "cp.cloudflare.com";
    const TARGET_PORT: u16 = 80;

    let remaining = overall_deadline.checked_duration_since(Instant::now())?;
    if remaining < Duration::from_millis(200) {
        return None;
    }
    let io_timeout = remaining.min(Duration::from_secs(4));

    let mut stream =
        TcpStream::connect_timeout(&proxy_addr, io_timeout.min(Duration::from_secs(2))).ok()?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(io_timeout));
    let _ = stream.set_write_timeout(Some(io_timeout));

    // 1. SOCKS5 greeting (method 0x02 = user/pass, or 0x00 = no auth).
    if let Some((user, pass)) = auth {
        stream.write_all(&[0x05, 0x01, 0x02]).ok()?;
        let mut greet = [0u8; 2];
        stream.read_exact(&mut greet).ok()?;
        if greet != [0x05, 0x02] {
            return None;
        }
        // 2. RFC 1929 username/password subnegotiation.
        let ubytes = user.as_bytes();
        let pbytes = pass.as_bytes();
        let mut auth_pkt = Vec::with_capacity(3 + ubytes.len() + pbytes.len());
        auth_pkt.push(0x01);
        auth_pkt.push(ubytes.len() as u8);
        auth_pkt.extend_from_slice(ubytes);
        auth_pkt.push(pbytes.len() as u8);
        auth_pkt.extend_from_slice(pbytes);
        stream.write_all(&auth_pkt).ok()?;
        let mut auth_resp = [0u8; 2];
        stream.read_exact(&mut auth_resp).ok()?;
        if auth_resp[1] != 0x00 {
            return None;
        }
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).ok()?;
        let mut greet = [0u8; 2];
        stream.read_exact(&mut greet).ok()?;
        if greet != [0x05, 0x00] {
            return None;
        }
    }

    // 3. SOCKS5 CONNECT to cp.cloudflare.com:80 (plain HTTP inside encrypted VPN tunnel).
    let hbytes = TARGET_HOST.as_bytes();
    let mut req = Vec::with_capacity(7 + hbytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, hbytes.len() as u8]);
    req.extend_from_slice(hbytes);
    req.extend_from_slice(&TARGET_PORT.to_be_bytes());
    stream.write_all(&req).ok()?;

    let mut rep = [0u8; 4];
    stream.read_exact(&mut rep).ok()?;
    if rep[0] != 0x05 || rep[1] != 0x00 {
        return None;
    }
    match rep[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).ok()?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).ok()?;
            let mut skip = vec![0u8; usize::from(len[0]) + 2];
            stream.read_exact(&mut skip).ok()?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).ok()?;
        }
        _ => return None,
    }

    // 4. First HEAD warms up the outer VPN tunnel and remote target socket.
    let rem_before_warmup = overall_deadline.checked_duration_since(Instant::now())?;
    let _ = stream.set_read_timeout(Some(rem_before_warmup.min(Duration::from_secs(4))));
    stream
        .write_all(
            b"HEAD /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: keep-alive\r\n\r\n",
        )
        .ok()?;
    let status1 = read_http_head_status(&mut stream)?;
    if !(200..400).contains(&status1) {
        return None;
    }

    // 5. Second HEAD on the same keep-alive stream measures true single-RTT delay.
    // Never fall back to cold warmup timing so all numeric values in the table stay comparable.
    let rem_before_rtt = overall_deadline.checked_duration_since(Instant::now())?;
    let _ = stream.set_read_timeout(Some(rem_before_rtt.min(Duration::from_secs(4))));
    let rtt_start = Instant::now();
    stream
        .write_all(
            b"HEAD /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n",
        )
        .ok()?;
    let status2 = read_http_head_status(&mut stream)?;
    if !(200..400).contains(&status2) {
        return None;
    }
    Some(rtt_start.elapsed().as_millis().clamp(1, i32::MAX as u128) as i32)
}

pub fn resolve_bundled_xray_binary() -> Result<PathBuf, String> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("xray.exe"));
            candidates.push(dir.join("xray-x86_64-pc-windows-msvc.exe"));
            candidates.push(dir.join("binaries").join("xray-x86_64-pc-windows-msvc.exe"));
        }
    }
    #[cfg(debug_assertions)]
    {
        candidates.push(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("binaries")
                .join("xray-x86_64-pc-windows-msvc.exe"),
        );
    }

    candidates.into_iter().find(|p| p.exists()).ok_or_else(|| {
        "Не найден бинарник xray.exe. Запустите app/scripts/fetch-xray.ps1.".to_string()
    })
}

pub fn resolve_xray_binary_for(data_dir: &Path) -> Result<PathBuf, String> {
    crate::xray::updater::resolve_active_xray(data_dir).map(|r| r.binary_path)
}

#[cfg(test)]
pub fn resolve_xray_binary() -> Result<PathBuf, String> {
    resolve_bundled_xray_binary()
}

fn spawn_xray_with_stdin(
    xray_bin: &Path,
    geo_dir: &Path,
    config_json: &str,
    capture_output: bool,
) -> Result<(Child, JobGuard), String> {
    let mut cmd = Command::new(xray_bin);
    crate::xray::updater::harden_xray_command(&mut cmd, xray_bin);
    cmd.args(["run", "-c", "stdin:"])
        .env("XRAY_LOCATION_ASSET", geo_dir)
        .stdin(Stdio::piped())
        .stdout(if capture_output {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(if capture_output {
            Stdio::piped()
        } else {
            Stdio::null()
        });

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let job = JobGuard::new()?;
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Не удалось запустить xray.exe: {e}"))?;

    if let Err(err) = job.assign(&child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }

    // Write JSON config and drop stdin on a helper thread when stdout/stderr are piped so large
    // configs can never deadlock against unread child pipe buffers before reader threads attach.
    if let Some(mut stdin) = child.stdin.take() {
        if capture_output {
            let payload = zeroize::Zeroizing::new(config_json.as_bytes().to_vec());
            thread::spawn(move || {
                let _ = stdin.write_all(payload.as_slice());
            });
        } else if let Err(err) = stdin.write_all(config_json.as_bytes()) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "Не удалось передать конфиг в stdin xray.exe: {err}"
            ));
        }
    }

    Ok((child, job))
}

#[derive(Deserialize, Default)]
struct XrayDebugVars {
    #[serde(default)]
    stats: Option<XrayStatsSection>,
}

#[derive(Deserialize, Default)]
struct XrayStatsSection {
    #[serde(default)]
    outbound: Option<XrayOutboundStats>,
}

#[derive(Deserialize, Default)]
struct XrayOutboundStats {
    #[serde(default)]
    proxy: Option<XrayTrafficCounter>,
}

#[derive(Deserialize, Default)]
struct XrayTrafficCounter {
    #[serde(default)]
    uplink: u64,
    #[serde(default)]
    downlink: u64,
}

fn fetch_debug_vars(port: u16) -> Result<XrayDebugVars, String> {
    fetch_debug_vars_with_timeout(port, Duration::from_millis(600))
}

fn fetch_debug_vars_with_timeout(
    port: u16,
    connect_timeout: Duration,
) -> Result<XrayDebugVars, String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream =
        TcpStream::connect_timeout(&addr, connect_timeout).map_err(|e| e.to_string())?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));

    // HTTP/1.0 avoids chunked transfer encoding in Go's net/http so the body is plain JSON.
    let req = format!("GET /debug/vars HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;

    let mut raw = Vec::new();
    stream
        .take(2 * 1024 * 1024)
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;

    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "invalid HTTP response from /debug/vars".to_string())?;
    let body = &raw[sep + 4..];
    serde_json::from_slice(body).map_err(|e| e.to_string())
}

fn parse_outbound_traffic(vars: &XrayDebugVars) -> (u64, u64) {
    // Count only VPN tunnel (`proxy`) outbound bytes; exclude `direct`, `block`, and internal tags.
    let Some(proxy) = vars
        .stats
        .as_ref()
        .and_then(|s| s.outbound.as_ref())
        .and_then(|o| o.proxy.as_ref())
    else {
        return (0, 0);
    };
    (proxy.uplink, proxy.downlink)
}

#[cfg(test)]
fn classify_xray_log_level(line: &str) -> &'static str {
    classify_xray_log_level_lower(&line.to_ascii_lowercase())
}

fn classify_xray_log_level_lower(lower: &str) -> &'static str {
    // Demote known benign Windows/Wintun operational noise to DEBUG so normal TUN startups and
    // short-lived Windows sockets don't spam red [ERROR] lines into `noctis.log` or the UI.
    if lower.contains("failed to find matching adapter name")
        || lower.contains("unables to find local process name")
    {
        return "DEBUG";
    }
    // Classify Xray access-log lines (`from ... accepted/rejected tcp:...`) before generic
    // substring heuristics so domains containing "warn" (e.g. warnerbros.com) stay INFO.
    if lower.contains("from ") && (lower.contains(" accepted ") || lower.contains(" rejected ")) {
        return "INFO";
    }
    // Honor Xray's explicit bracket level tags first (so `[Info] ... failed to lookup AAAA` isn't marked ERROR).
    if lower.contains("[error]") {
        "ERROR"
    } else if lower.contains("[warning]") {
        "WARN"
    } else if lower.contains("[debug]") {
        "DEBUG"
    } else if lower.contains("[info]") {
        "INFO"
    } else if lower.contains("failed to ") || lower.contains("panic:") {
        "ERROR"
    } else if lower.contains("warn") {
        "WARN"
    } else {
        "INFO"
    }
}

pub(crate) fn redact_log_line(line: &str) -> String {
    const MARKERS: &[&str] = &[
        "password=",
        "pbk=",
        "sid=",
        "uuid=",
        "publickey=",
        "token=",
        "secret=",
        "auth=",
    ];
    crate::system::diagnostics::redact_kv_markers_with(line, MARKERS, "***")
}

fn push_log_shared(
    logs: &Arc<Mutex<VecDeque<LogEntry>>>,
    seq: &Arc<Mutex<u64>>,
    app: Option<&AppHandle>,
    level: &str,
    message: String,
    persist_to_disk: bool,
) {
    let id = {
        let mut s = seq.lock().unwrap_or_else(|e| e.into_inner());
        let cur = *s;
        *s = s.saturating_add(1);
        cur
    };
    let entry = LogEntry {
        id,
        ts: now_unix_secs(),
        level: level.to_string(),
        message,
    };
    {
        let mut buf = logs.lock().unwrap_or_else(|e| e.into_inner());
        if buf.len() >= MAX_LOG_LINES {
            buf.pop_front();
        }
        buf.push_back(entry.clone());
    }
    if persist_to_disk {
        crate::system::logfile::append_log_line(entry.ts, &entry.level, &entry.message);
    }
    if let Some(app_handle) = app {
        let _ = app_handle.emit("xray-log", &entry);
    }
}

fn now_unix_secs() -> u64 {
    crate::system::now_unix_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn counts_only_proxy_outbound_traffic() {
        let vars: XrayDebugVars = serde_json::from_value(json!({
            "stats": {
                "outbound": {
                    "proxy": { "uplink": 1200, "downlink": 4800 },
                    "direct": { "uplink": 300, "downlink": 700 },
                    "block": { "uplink": 999, "downlink": 999 }
                }
            }
        }))
        .unwrap();
        assert_eq!(parse_outbound_traffic(&vars), (1200, 4800));
    }

    #[test]
    fn redacts_secrets_from_log_lines() {
        let s = redact_log_line(
            "pbk=FirstKey&SID=ab12 publicKey=SecondKey Password=topsecret token=tok999 secret=sec1",
        );
        assert!(!s.contains("FirstKey"));
        assert!(!s.contains("SecondKey"));
        assert!(!s.contains("ab12"));
        assert!(!s.contains("topsecret"));
        assert!(!s.contains("tok999"));
        assert!(!s.contains("sec1"));
        assert_eq!(
            s,
            "pbk=***&SID=*** publicKey=*** Password=*** token=*** secret=***"
        );
    }

    #[test]
    fn classifies_xray_log_levels_by_explicit_bracket_tags_first() {
        assert_eq!(
            classify_xray_log_level(
                "2026/12/14 00:31:13 [Info] app/dns: failed to lookup ip for domain api.vk.ru > empty response"
            ),
            "INFO"
        );
        assert_eq!(
            classify_xray_log_level("2026/12/14 00:31:13 [Warning] something"),
            "WARN"
        );
        assert_eq!(
            classify_xray_log_level("2026/12/14 00:31:13 [Error] dial failed"),
            "ERROR"
        );
        assert_eq!(
            classify_xray_log_level("2026/12/14 00:31:13 [Debug] detail"),
            "DEBUG"
        );
        assert_eq!(
            classify_xray_log_level(
                "2026/12/24 21:20:21 Failed to find matching adapter name: Элемент не найден. (Code 0x00000490)"
            ),
            "DEBUG"
        );
        assert_eq!(
            classify_xray_log_level(
                "2026/12/24 21:24:23 [Error] app/router: Unables to find local process name: common/net: not found"
            ),
            "DEBUG"
        );
        assert_eq!(
            classify_xray_log_level(
                "2026/12/24 21:00:00 from 127.0.0.1:1234 accepted tcp:www.warnerbros.com:443 [tun-in -> proxy]"
            ),
            "INFO"
        );
    }
}
