use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{HashMap, VecDeque},
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tauri::{AppHandle, Emitter};

use crate::{
    routing::ensure_geo_files,
    store::{Preferences, RoutingPreset, ServerProfile},
    system::{
        check_port_available, enable_system_proxy, flush_dns_cache, is_elevated,
        pick_free_local_port, restore_system_proxy, tray::refresh_tray_status, wfp::WfpKillSwitch,
        JobGuard,
    },
    xray::config::{build_delay_probe_config, build_xray_config},
};

const MAX_LOG_LINES: usize = 500;
const METRICS_POLL_MS: u64 = 1000;
const STARTUP_WAIT_MS: u64 = 3000;
const STARTUP_WAIT_TUN_MS: u64 = 6500;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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
}

pub struct XrayManager {
    /// Serializes `start()` and `stop()` so concurrent async commands or `RunEvent::Exit`
    /// can never race during the Xray startup wait window.
    lifecycle: Mutex<()>,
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
            lifecycle: Mutex::new(()),
            session: Arc::new(Mutex::new(None)),
            kill_switch: Arc::new(Mutex::new(None)),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOG_LINES))),
            log_seq: Arc::new(Mutex::new(1)),
            traffic: Arc::new(Mutex::new(TrafficStats::default())),
        }
    }

    pub fn status(&self) -> ConnectionStatus {
        let ks_active = self
            .kill_switch
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(s) => ConnectionStatus {
                connected: true,
                server_id: Some(s.server_id.clone()),
                server_name: Some(s.server_name.clone()),
                proxy_mode: s.proxy_mode.clone(),
                started_at: Some(s.started_at),
                kill_switch_active: ks_active,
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
        push_log_shared(&self.logs, &self.log_seq, app, level, message.into());
    }

    pub fn start(
        &self,
        app: &AppHandle,
        data_dir: &Path,
        resource_dir: Option<&Path>,
        prefs: &Preferences,
        server: &ServerProfile,
        preset: &RoutingPreset,
    ) -> Result<ConnectionStatus, String> {
        let _op = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());

        let is_tun = prefs.proxy_mode == "tun";
        let want_kill_switch = is_tun && prefs.kill_switch;

        // Keep existing WFP Kill Switch locked during in-place TUN restarts so no packets leak
        // between stopping old xray.exe and starting the new one; drop it if leaving TUN / disabling KS.
        let _ = self.stop_session_internal(Some(app), !want_kill_switch);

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

        let (geo_dir, _) = ensure_geo_files(data_dir, resource_dir)?;
        let xray_bin = resolve_xray_binary()?;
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

        let config = build_xray_config(prefs, server, preset, metrics_port)?;
        let config_json = serde_json::to_string(&config).map_err(|e| e.to_string())?;

        self.push_log(
            Some(app),
            "INFO",
            format!(
                "Запуск Xray-core для «{}» ({}:{}, режим: {})",
                server.name, server.address, server.port, prefs.proxy_mode
            ),
        );

        let (mut child, job) = spawn_xray_with_stdin(&xray_bin, &geo_dir, &config_json)?;

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let started_flag = Arc::new(AtomicBool::new(false));
        let startup_lines = Arc::new(Mutex::new(Vec::<String>::new()));

        // Stream stdout/stderr immediately so startup readiness and errors are captured live.
        for stream in [
            stdout.map(|s| Box::new(s) as Box<dyn Read + Send>),
            stderr.map(|s| Box::new(s) as Box<dyn Read + Send>),
        ]
        .into_iter()
        .flatten()
        {
            let logs = Arc::clone(&self.logs);
            let seq = Arc::clone(&self.log_seq);
            let started = Arc::clone(&started_flag);
            let captured = Arc::clone(&startup_lines);
            let app_clone = app.clone();
            thread::spawn(move || {
                let reader = BufReader::new(stream);
                for line in reader.lines().map_while(Result::ok) {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let redacted = redact_log_line(trimmed);
                    if trimmed.to_ascii_lowercase().contains(" started") {
                        started.store(true, Ordering::Relaxed);
                    }
                    {
                        let mut buf = captured.lock().unwrap_or_else(|e| e.into_inner());
                        if buf.len() < 32 {
                            buf.push(redacted.clone());
                        }
                    }
                    let level = classify_xray_log_level(trimmed);
                    push_log_shared(&logs, &seq, Some(&app_clone), level, redacted);
                }
            });
        }

        // Wait for Xray readiness ("started" banner or live /debug/vars) or early exit.
        let wait_ms = if is_tun {
            STARTUP_WAIT_TUN_MS
        } else {
            STARTUP_WAIT_MS
        };
        let deadline = Instant::now() + Duration::from_millis(wait_ms);
        let mut ready = false;
        while Instant::now() < deadline {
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
            if started_flag.load(Ordering::Relaxed) || fetch_debug_vars(metrics_port).is_ok() {
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(40));
        }

        if !ready {
            if let Ok(Some(exit_status)) = child.try_wait() {
                drop(job);
                return Err(format!("Xray-core завершился при запуске ({exit_status})."));
            }
        }

        if prefs.proxy_mode == "system" {
            if let Err(err) = enable_system_proxy(data_dir, prefs.http_port) {
                drop(job);
                let _ = child.kill();
                let _ = child.wait();
                return Err(err);
            }
        }

        if want_kill_switch {
            let mut ks_guard = self.kill_switch.lock().unwrap_or_else(|e| e.into_inner());
            let ks_res = match ks_guard.as_mut() {
                Some(existing) => existing.refresh_tun_interface(prefs.tun_name.trim()),
                None => match WfpKillSwitch::activate(&xray_bin, prefs.tun_name.trim()) {
                    Ok(created) => {
                        *ks_guard = Some(created);
                        Ok(())
                    }
                    Err(e) => Err(e),
                },
            };
            if let Err(err) = ks_res {
                *ks_guard = None;
                drop(ks_guard);
                drop(job);
                let _ = child.kill();
                let _ = child.wait();
                if is_tun && prefs.dns.fake_ip {
                    flush_dns_cache();
                }
                return Err(err);
            }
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
                fake_ip_used: is_tun && prefs.dns.fake_ip,
                started_at,
                data_dir: data_dir.to_path_buf(),
            });
        }

        // Poll /debug/vars for live traffic & detect unexpected process exit.
        let session_arc = Arc::clone(&self.session);
        let ks_arc = Arc::clone(&self.kill_switch);
        let traffic_arc = Arc::clone(&self.traffic);
        let logs_arc = Arc::clone(&self.logs);
        let seq_arc = Arc::clone(&self.log_seq);
        let stop_watch = Arc::clone(&stop_flag);
        let app_watch = app.clone();
        let data_dir_watch = data_dir.to_path_buf();

        thread::spawn(move || {
            let mut prev_up: u64 = 0;
            let mut prev_down: u64 = 0;
            let mut last_sample = Instant::now();

            while !stop_watch.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(METRICS_POLL_MS));
                if stop_watch.load(Ordering::Relaxed) {
                    break;
                }

                // Check if xray.exe crashed or exited unexpectedly.
                let exited = {
                    let mut guard = session_arc.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(active) = guard.as_mut() {
                        if !Arc::ptr_eq(&active.stop_flag, &stop_watch) {
                            break;
                        }
                        match active.child.try_wait() {
                            Ok(Some(st)) => {
                                let had_fake_ip = active.fake_ip_used;
                                guard.take();
                                Some((st, had_fake_ip))
                            }
                            _ => None,
                        }
                    } else {
                        break;
                    }
                };

                if let Some((st, had_fake_ip)) = exited {
                    let _ = restore_system_proxy(&data_dir_watch);
                    if had_fake_ip {
                        flush_dns_cache();
                    }
                    let ks_still_on = ks_arc.lock().unwrap_or_else(|e| e.into_inner()).is_some();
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
                    );
                    let reset = TrafficStats::default();
                    *traffic_arc.lock().unwrap_or_else(|e| e.into_inner()) = reset.clone();
                    refresh_tray_status(&app_watch, false, None);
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
                    *traffic_arc.lock().unwrap_or_else(|e| e.into_inner()) = sample.clone();
                    let _ = app_watch.emit("xray-traffic", &sample);
                }
            }
        });

        refresh_tray_status(app, true, Some(&server.name));
        let _ = app.emit("connection-state", &status);
        Ok(status)
    }

    pub fn stop(&self, app: Option<&AppHandle>) -> Result<ConnectionStatus, String> {
        let _op = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        self.stop_session_internal(app, true)
    }

    fn stop_session_internal(
        &self,
        app: Option<&AppHandle>,
        drop_kill_switch: bool,
    ) -> Result<ConnectionStatus, String> {
        let taken = self
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();

        if let Some(mut active) = taken {
            active.stop_flag.store(true, Ordering::Relaxed);
            if active.proxy_mode == "system" {
                let _ = restore_system_proxy(&active.data_dir);
            }
            let _ = active.child.kill();
            let _ = active.child.wait();
            drop(active._job);
            if active.fake_ip_used {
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
        if let Some(app_handle) = app {
            refresh_tray_status(app_handle, false, None);
            let _ = app_handle.emit("xray-traffic", &reset_traffic);
            let _ = app_handle.emit("connection-state", &status);
        }
        Ok(status)
    }
}

/// Runs Real Delay measurement across all servers using an isolated temporary `xray.exe`
/// instance (`burstObservatory` + `/debug/vars`) so the active user connection is never disrupted.
pub fn probe_real_delays(
    data_dir: &Path,
    resource_dir: Option<&Path>,
    servers: &[ServerProfile],
) -> Result<HashMap<String, i32>, String> {
    if servers.is_empty() {
        return Ok(HashMap::new());
    }

    let (geo_dir, _) = ensure_geo_files(data_dir, resource_dir)?;
    let xray_bin = resolve_xray_binary()?;
    let metrics_port = pick_free_local_port()?;
    let (cfg, tag_map) = build_delay_probe_config(servers, metrics_port);
    if tag_map.is_empty() {
        return Ok(HashMap::new());
    }

    let cfg_json = serde_json::to_string(&cfg).map_err(|e| e.to_string())?;
    let (mut child, job) = spawn_xray_with_stdin(&xray_bin, &geo_dir, &cfg_json)?;

    let mut results: HashMap<String, i32> = HashMap::new();
    let deadline = Instant::now() + Duration::from_millis(7500);

    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            break;
        }
        if let Ok(vars) = fetch_debug_vars(metrics_port) {
            if let Some(obs) = vars.get("observatory").and_then(Value::as_object) {
                for (tag, server_id) in &tag_map {
                    if let Some(entry) = obs.get(tag) {
                        let alive = entry.get("alive").and_then(Value::as_bool).unwrap_or(false);
                        let delay = entry.get("delay").and_then(Value::as_i64).unwrap_or(0);
                        let all = entry
                            .pointer("/health_ping/all")
                            .or_else(|| entry.pointer("/healthPing/all"))
                            .and_then(Value::as_i64)
                            .unwrap_or(0);
                        if alive && delay > 0 {
                            results
                                .insert(server_id.clone(), delay.min(i64::from(i32::MAX)) as i32);
                        } else if !alive && (all > 0 || entry.get("alive").is_some()) {
                            results.insert(server_id.clone(), -1);
                        }
                    }
                }
            }
            if results.len() == tag_map.len() {
                break;
            }
        }
        thread::sleep(Duration::from_millis(250));
    }

    // Mark servers that did not respond before timeout as failed (-1).
    for (_, server_id) in &tag_map {
        results.entry(server_id.clone()).or_insert(-1);
    }

    let _ = child.kill();
    let _ = child.wait();
    drop(job);
    Ok(results)
}

pub fn resolve_xray_binary() -> Result<PathBuf, String> {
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

fn spawn_xray_with_stdin(
    xray_bin: &Path,
    geo_dir: &Path,
    config_json: &str,
) -> Result<(Child, JobGuard), String> {
    let mut cmd = Command::new(xray_bin);
    cmd.args(["run", "-c", "stdin:"])
        .env("XRAY_LOCATION_ASSET", geo_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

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

    // Write JSON config and immediately drop stdin so Xray receives EOF and starts.
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(err) = stdin.write_all(config_json.as_bytes()) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "Не удалось передать конфиг в stdin xray.exe: {err}"
            ));
        }
    }

    Ok((child, job))
}

fn fetch_debug_vars(port: u16) -> Result<Value, String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_millis(600)).map_err(|e| e.to_string())?;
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

fn parse_outbound_traffic(vars: &Value) -> (u64, u64) {
    let Some(outbounds) = vars.pointer("/stats/outbound").and_then(Value::as_object) else {
        return (0, 0);
    };
    let mut up: u64 = 0;
    let mut down: u64 = 0;
    for (tag, counters) in outbounds {
        if tag == "block" || tag == "dns-out" || tag == "metrics-out" {
            continue;
        }
        up = up.saturating_add(counters.get("uplink").and_then(Value::as_u64).unwrap_or(0));
        down = down.saturating_add(
            counters
                .get("downlink")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        );
    }
    (up, down)
}

fn classify_xray_log_level(line: &str) -> &'static str {
    let lower = line.to_ascii_lowercase();
    if lower.contains("[error]") || lower.contains("failed to ") || lower.contains("panic:") {
        "ERROR"
    } else if lower.contains("[warning]") || lower.contains("warn") {
        "WARN"
    } else if lower.contains("[debug]") {
        "DEBUG"
    } else {
        "INFO"
    }
}

fn redact_log_line(line: &str) -> String {
    let mut out = line.to_string();
    for marker in ["password=", "pbk=", "sid=", "uuid=", "publicKey="] {
        let mut cursor = 0;
        while let Some(rel) = out[cursor..].find(marker) {
            let start = cursor + rel + marker.len();
            let end = out[start..]
                .find(['&', ' ', '"', '\'', ',', ';'])
                .map(|i| start + i)
                .unwrap_or(out.len());
            out.replace_range(start..end, "***");
            cursor = start + 3;
        }
    }
    out
}

fn push_log_shared(
    logs: &Arc<Mutex<VecDeque<LogEntry>>>,
    seq: &Arc<Mutex<u64>>,
    app: Option<&AppHandle>,
    level: &str,
    message: String,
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
    if let Some(app_handle) = app {
        let _ = app_handle.emit("xray-log", &entry);
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sums_proxy_and_direct_outbound_traffic() {
        let vars = json!({
            "stats": {
                "outbound": {
                    "proxy": { "uplink": 1200, "downlink": 4800 },
                    "direct": { "uplink": 300, "downlink": 700 },
                    "block": { "uplink": 999, "downlink": 999 }
                }
            }
        });
        assert_eq!(parse_outbound_traffic(&vars), (1500, 5500));
    }

    #[test]
    fn redacts_secrets_from_log_lines() {
        let s = redact_log_line("pbk=FirstKey&sid=ab12 pbk=SecondKey password=topsecret");
        assert!(!s.contains("FirstKey"));
        assert!(!s.contains("SecondKey"));
        assert!(!s.contains("ab12"));
        assert!(!s.contains("topsecret"));
        assert_eq!(s, "pbk=***&sid=*** pbk=*** password=***");
    }
}
