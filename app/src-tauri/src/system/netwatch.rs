use std::{
    panic::{catch_unwind, AssertUnwindSafe},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter, Manager};

use crate::AppState;

const RECONNECT_DEBOUNCE_SECS: u64 = 3;
const STARTUP_COOLDOWN_SECS: u64 = 7;
const WAKE_ROUTE_WAIT_SECS: u64 = 30;
const RETRY_INTERVAL_SECS: u64 = 6;
const RETRY_MAX_WINDOW_SECS: u64 = 60;
const RETRY_MAX_ATTEMPTS: u8 = 4;

static NET_EVENT_SEQ: AtomicU64 = AtomicU64::new(0);
static RESUME_EVENT_SEQ: AtomicU64 = AtomicU64::new(0);
/// LUID of Noctis's own Wintun adapter so its creation/metric/IPv6 notifications are ignored.
static IGNORED_TUN_LUID: AtomicU64 = AtomicU64::new(0);

/// Fingerprint of the active physical upstream default route: `(interface_luid, family, next_hop_bytes)`.
type RouteFingerprint = (u64, u16, [u8; 16]);

#[cfg(windows)]
mod win {
    use super::*;
    use crate::system::to_wide;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{
        Foundation::HANDLE,
        NetworkManagement::{
            IpHelper::{
                ConvertInterfaceAliasToLuid, FreeMibTable, GetIfEntry2, GetIpForwardTable2,
                GetIpInterfaceEntry, InitializeIpInterfaceEntry, NotifyIpInterfaceChange,
                MIB_IF_ROW2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
                MIB_NOTIFICATION_TYPE,
            },
            Ndis::NET_LUID_LH,
        },
        Networking::WinSock::{AF_INET, AF_INET6},
        System::Power::{
            PowerRegisterSuspendResumeNotification, DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS,
        },
        UI::WindowsAndMessaging::{
            DEVICE_NOTIFY_CALLBACK, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND,
        },
    };

    const AF_UNSPEC: u16 = 0;

    unsafe extern "system" fn on_interface_change(
        _caller_context: *const c_void,
        row: *const MIB_IPINTERFACE_ROW,
        _notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        if !row.is_null() {
            let luid = unsafe { (*row).InterfaceLuid.Value };
            let ignored = IGNORED_TUN_LUID.load(Ordering::Acquire);
            if ignored != 0 && luid == ignored {
                return;
            }
        }
        NET_EVENT_SEQ.fetch_add(1, Ordering::AcqRel);
    }

    unsafe extern "system" fn on_power_event(
        _context: *const c_void,
        event_type: u32,
        _setting: *const c_void,
    ) -> u32 {
        if event_type == PBT_APMRESUMEAUTOMATIC || event_type == PBT_APMRESUMESUSPEND {
            RESUME_EVENT_SEQ.fetch_add(1, Ordering::AcqRel);
        }
        0
    }

    pub fn register_notifications() {
        let mut net_handle: HANDLE = null_mut();
        // SAFETY: static callback function pointer with null context stays valid for process lifetime.
        let _ = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(on_interface_change),
                null(),
                false,
                &mut net_handle,
            )
        };

        // Keep subscription parameters alive in leaked Box because Windows invokes the callback
        // for the entire lifetime of the process.
        let params = Box::leak(Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
            Callback: Some(on_power_event),
            Context: null_mut(),
        }));
        let mut power_handle: *mut c_void = null_mut();
        // SAFETY: `params` is leaked for `'static` lifetime; `DEVICE_NOTIFY_CALLBACK` expects its pointer.
        let _ = unsafe {
            PowerRegisterSuspendResumeNotification(
                DEVICE_NOTIFY_CALLBACK,
                (params as *mut DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS).cast::<c_void>(),
                &mut power_handle,
            )
        };
    }

    const IF_TYPE_PROP_VIRTUAL: u32 = 53;

    /// Verifies that `luid` belongs to a virtual non-hardware Wintun adapter (rejects physical
    /// NICs such as "Ethernet" or "Wi-Fi" even if a config sets `tunName` to their alias).
    pub fn is_wintun_interface_luid(luid: u64) -> bool {
        if luid == 0 {
            return false;
        }
        let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
        row.InterfaceLuid = NET_LUID_LH { Value: luid };
        if unsafe { GetIfEntry2(&mut row) } != 0 {
            return false;
        }
        let is_hardware = (row.InterfaceAndOperStatusFlags._bitfield & 0x01) != 0;
        if row.Type != IF_TYPE_PROP_VIRTUAL || is_hardware {
            return false;
        }
        let desc_len = row
            .Description
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(row.Description.len());
        let desc = String::from_utf16_lossy(&row.Description[..desc_len]).to_ascii_lowercase();
        desc.contains("wintun")
    }

    pub fn resolve_interface_luid(alias: &str) -> u64 {
        let trimmed = alias.trim();
        if trimmed.is_empty() {
            return 0;
        }
        let alias_w = to_wide(trimmed);
        let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
        let st = unsafe { ConvertInterfaceAliasToLuid(alias_w.as_ptr(), &mut luid) };
        if st == 0 {
            let val = unsafe { luid.Value };
            if is_wintun_interface_luid(val) {
                val
            } else {
                0
            }
        } else {
            0
        }
    }

    /// Returns the lowest-metric non-loopback default route (`0.0.0.0/0` or `::/0`),
    /// excluding `exclude_luid` (Noctis's own Wintun adapter). Supports IPv4 with gateway,
    /// IPv4 on-link (PPPoE / USB modems), and IPv6-only networks, while ignoring unrelated
    /// virtual NICs without a default route (Hyper-V, Docker, Bluetooth, VirtualBox).
    pub fn physical_default_route(exclude_luid: u64) -> Option<RouteFingerprint> {
        let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = null_mut();
        let st = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table_ptr) };
        if st != 0 || table_ptr.is_null() {
            return None;
        }
        let best = unsafe {
            let count = (*table_ptr).NumEntries as usize;
            let base = (&raw const (*table_ptr).Table).cast::<MIB_IPFORWARD_ROW2>();
            let rows = std::slice::from_raw_parts(base, count);
            let mut winner: Option<(u32, RouteFingerprint)> = None;
            for row in rows {
                if row.Loopback || row.DestinationPrefix.PrefixLength != 0 {
                    continue;
                }
                let luid = row.InterfaceLuid.Value;
                if exclude_luid != 0 && luid == exclude_luid {
                    continue;
                }
                let family = row.DestinationPrefix.Prefix.si_family;
                let mut hop = [0u8; 16];
                if family == AF_INET {
                    hop[..4].copy_from_slice(&row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
                } else if family == AF_INET6 {
                    hop.copy_from_slice(&row.NextHop.Ipv6.sin6_addr.u.Byte);
                } else {
                    continue;
                }
                // Combine route metric with Windows InterfaceMetric so Wi-Fi <-> Ethernet switches
                // (where both routes often have RouteMetric == 0) pick the real active interface.
                let iface_metric = {
                    let mut iface: MIB_IPINTERFACE_ROW = std::mem::zeroed();
                    InitializeIpInterfaceEntry(&mut iface);
                    iface.Family = family;
                    iface.InterfaceLuid = row.InterfaceLuid;
                    if GetIpInterfaceEntry(&mut iface) == 0 {
                        iface.Metric
                    } else {
                        0
                    }
                };
                let effective_metric = row.Metric.saturating_add(iface_metric);
                // Prefer IPv4 default routes slightly on equal metric for deterministic fingerprinting.
                let sort_metric = route_sort_metric(effective_metric, family == AF_INET6);
                match winner {
                    Some((best_metric, _)) if sort_metric >= best_metric => {}
                    _ => winner = Some((sort_metric, (luid, family, hop))),
                }
            }
            FreeMibTable(table_ptr.cast::<c_void>());
            winner.map(|(_, fp)| fp)
        };
        best
    }

    pub fn has_physical_ipv6_default_route(exclude_luid: u64) -> bool {
        let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = null_mut();
        let st = unsafe { GetIpForwardTable2(AF_INET6, &mut table_ptr) };
        if st != 0 || table_ptr.is_null() {
            return false;
        }
        let found = unsafe {
            let count = (*table_ptr).NumEntries as usize;
            let base = (&raw const (*table_ptr).Table).cast::<MIB_IPFORWARD_ROW2>();
            let rows = std::slice::from_raw_parts(base, count);
            let hit = rows.iter().any(|row| {
                !row.Loopback
                    && row.DestinationPrefix.PrefixLength == 0
                    && (exclude_luid == 0 || row.InterfaceLuid.Value != exclude_luid)
            });
            FreeMibTable(table_ptr.cast::<c_void>());
            hit
        };
        found
    }
}

#[cfg(not(windows))]
mod win {
    use super::RouteFingerprint;
    pub fn register_notifications() {}
    pub fn resolve_interface_luid(_alias: &str) -> u64 {
        0
    }
    pub fn physical_default_route(_exclude_luid: u64) -> Option<RouteFingerprint> {
        None
    }
    pub fn has_physical_ipv6_default_route(_exclude_luid: u64) -> bool {
        false
    }
    pub fn is_wintun_interface_luid(_luid: u64) -> bool {
        false
    }
}

pub use win::is_wintun_interface_luid;

/// Returns `true` when the machine currently has a non-loopback upstream default route
/// (`0.0.0.0/0` or `::/0`) outside Noctis's own Wintun interface.
pub fn has_physical_default_route(tun_name: &str) -> bool {
    let exclude = win::resolve_interface_luid(tun_name);
    win::physical_default_route(exclude).is_some()
}

/// Returns `true` when the machine currently has a non-loopback physical IPv6 default route
/// (`::/0`) outside Noctis's own Wintun interface.
pub fn has_physical_ipv6_default_route(tun_name: &str) -> bool {
    let resolved = win::resolve_interface_luid(tun_name);
    let exclude = if resolved != 0 {
        resolved
    } else {
        IGNORED_TUN_LUID.load(Ordering::Acquire)
    };
    win::has_physical_ipv6_default_route(exclude)
}

struct RetryState {
    started_at: Instant,
    last_attempt: Instant,
    attempts: u8,
    expected_gen: u64,
}

/// Spawns a background watcher that listens to Windows suspend/resume notifications
/// (`PowerRegisterSuspendResumeNotification`) and IP interface changes (`NotifyIpInterfaceChange`),
/// filters out Noctis's own Wintun adapter and unrelated virtual NICs by verifying that the
/// physical default route (`0.0.0.0/0` or `::/0`) actually changed, waits for a route after wake,
/// and retries failed reconnects until a route appears or the user manually disconnects.
pub fn spawn_network_watcher(app: AppHandle) {
    win::register_notifications();

    let _ = thread::Builder::new()
        .name("noctis-netwatch".to_string())
        .spawn(move || {
            let mut last_net_seq = NET_EVENT_SEQ.load(Ordering::Acquire);
            let mut last_resume_seq = RESUME_EVENT_SEQ.load(Ordering::Acquire);
            let mut last_phys_route = win::physical_default_route(0);
            let mut pending: Option<(Instant, &'static str, bool)> = None;
            let mut retry: Option<RetryState> = None;

            loop {
                thread::sleep(Duration::from_secs(2));
                let res = catch_unwind(AssertUnwindSafe(|| {
                    run_netwatch_tick(
                        &app,
                        &mut last_net_seq,
                        &mut last_resume_seq,
                        &mut last_phys_route,
                        &mut pending,
                        &mut retry,
                    );
                }));
                if res.is_err() {
                    thread::sleep(Duration::from_secs(10));
                }
            }
        });
}

fn run_netwatch_tick(
    app: &AppHandle,
    last_net_seq: &mut u64,
    last_resume_seq: &mut u64,
    last_phys_route: &mut Option<RouteFingerprint>,
    pending: &mut Option<(Instant, &'static str, bool)>,
    retry: &mut Option<RetryState>,
) {
    let state = app.state::<AppState>();
    let observed_gen = state.xray.current_generation();
    let status = state.xray.status();
    let (enabled, tun_name, proxy_mode) = state
        .settings
        .lock()
        .map(|g| {
            let eff = state.effective_prefs(&g.prefs);
            (eff.auto_reconnect_network, eff.tun_name, eff.proxy_mode)
        })
        .unwrap_or((false, String::new(), String::new()));

    // Clear pending retry if user manually disconnected/reconnected, disabled the option,
    // switched to Manual mode, or exceeded retry limits.
    let mode_supported = matches!(proxy_mode.as_str(), "tun" | "system");
    let desired_connected = state.xray.is_desired_connected();
    if let Some(ref r) = retry {
        let user_acted = state.xray.current_generation() != r.expected_gen;
        if status.connected
            || !desired_connected
            || user_acted
            || !enabled
            || !mode_supported
            || r.attempts >= RETRY_MAX_ATTEMPTS
            || r.started_at.elapsed() >= Duration::from_secs(RETRY_MAX_WINDOW_SECS)
        {
            *retry = None;
        }
    }

    // Always resolve Noctis's configured Wintun adapter LUID (even while start() is still
    // bringing it up before `session` is stored) so manual connects never trigger a 7s retry.
    let tun_luid = win::resolve_interface_luid(&tun_name);
    IGNORED_TUN_LUID.store(tun_luid, Ordering::Release);

    let cur_resume_seq = RESUME_EVENT_SEQ.load(Ordering::Acquire);
    let cur_net_seq = NET_EVENT_SEQ.load(Ordering::Acquire);

    if cur_resume_seq != *last_resume_seq {
        *last_resume_seq = cur_resume_seq;
        *last_net_seq = cur_net_seq;
        *pending = Some((Instant::now(), "выход Windows из сна", true));
        return;
    }

    if cur_net_seq != *last_net_seq {
        *last_net_seq = cur_net_seq;
        let cur_phys_route = win::physical_default_route(tun_luid);
        if cur_phys_route != *last_phys_route {
            *last_phys_route = cur_phys_route;
            if cur_phys_route.is_some() && pending.is_none() {
                *pending = Some((Instant::now(), "смена сетевого маршрута", false));
            }
        }
    }

    // Decide whether to attempt a reconnect from either a fresh event or an active retry.
    let should_attempt: Option<&'static str> =
        if let Some((triggered_at, reason, is_wake)) = *pending {
            if triggered_at.elapsed() < Duration::from_secs(RECONNECT_DEBOUNCE_SECS) {
                None
            } else if is_wake
                && win::physical_default_route(tun_luid).is_none()
                && triggered_at.elapsed() < Duration::from_secs(WAKE_ROUTE_WAIT_SECS)
            {
                // After waking from sleep, wait up to 30s for Wi-Fi / Ethernet to acquire a route.
                None
            } else if state
                .xray
                .last_successful_start_instant()
                .is_some_and(|ls| ls > triggered_at)
            {
                // A fresh session already SUCCEEDED after this wake/network event (e.g. Xray-core
                // update reconnect or manual connect) — discard the stale pending reconnect.
                *pending = None;
                None
            } else if state
                .xray
                .elapsed_since_last_start()
                .is_some_and(|d| d < Duration::from_secs(STARTUP_COOLDOWN_SECS))
            {
                // Keep `pending` queued until startup cooldown finishes instead of dropping it.
                None
            } else if crate::xray::updater::is_xray_update_in_progress() {
                // Keep `pending` queued while a core update/reset is running instead of dropping it.
                None
            } else {
                *pending = None;
                let can_reconnect = enabled
                    && mode_supported
                    && ((status.connected && status.proxy_mode == proxy_mode)
                        || retry.is_some()
                        || desired_connected);
                can_reconnect.then_some(reason)
            }
        } else if let Some(ref r) = retry {
            if r.last_attempt.elapsed() >= Duration::from_secs(RETRY_INTERVAL_SECS)
                && win::physical_default_route(tun_luid).is_some()
                && !crate::xray::updater::is_xray_update_in_progress()
            {
                Some("повторное восстановление сети")
            } else {
                None
            }
        } else {
            None
        };

    let Some(reason) = should_attempt else {
        return;
    };

    let expected_gen = retry
        .as_ref()
        .map(|r| r.expected_gen)
        .unwrap_or(observed_gen);

    let mode_label = if proxy_mode == "tun" {
        "TUN"
    } else {
        "System Proxy"
    };
    state.xray.push_log(
        Some(app),
        "INFO",
        format!(
            "Обнаружено событие ({reason}) — сброс сокетов и переподключение Xray-core ({mode_label})..."
        ),
    );
    match crate::commands::connect_blocking_if_gen(app, &state, expected_gen) {
        crate::commands::CasConnectOutcome::Connected
        | crate::commands::CasConnectOutcome::Superseded => {
            *retry = None;
        }
        crate::commands::CasConnectOutcome::Failed {
            claimed_gen,
            error: err,
        } => {
            state.xray.push_log(
                Some(app),
                "WARN",
                format!("Автопереключение/переподключение не удалось: {err}"),
            );
            let mut cur = state.xray.status();
            cur.error = Some(err);
            let _ = app.emit("connection-state", &cur);
            if let Some(my_gen) = claimed_gen {
                // Only schedule retry if the user did not manually disconnect while start() ran.
                if state.xray.current_generation() == my_gen {
                    let now = Instant::now();
                    *retry = Some(match retry.take() {
                        Some(prev) => RetryState {
                            started_at: prev.started_at,
                            last_attempt: now,
                            attempts: prev.attempts.saturating_add(1),
                            expected_gen: my_gen,
                        },
                        None => RetryState {
                            started_at: now,
                            last_attempt: now,
                            attempts: 1,
                            expected_gen: my_gen,
                        },
                    });
                } else {
                    *retry = None;
                }
            } else {
                *retry = None;
            }
        }
    }

    // Re-sync LUID, route baseline, and counters after our own TUN restart so
    // self-triggered Wintun notifications can never start a reconnect loop.
    let fresh_luid = win::resolve_interface_luid(&tun_name);
    IGNORED_TUN_LUID.store(fresh_luid, Ordering::Release);
    *last_phys_route = win::physical_default_route(fresh_luid);
    *last_net_seq = NET_EVENT_SEQ.load(Ordering::Acquire);
    *last_resume_seq = RESUME_EVENT_SEQ.load(Ordering::Acquire);
}

#[cfg(any(windows, test))]
fn route_sort_metric(metric: u32, is_ipv6: bool) -> u32 {
    metric.saturating_mul(2).saturating_add(u32::from(is_ipv6))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_sort_metric_never_overflows_on_unused_metric() {
        assert_eq!(route_sort_metric(10, false), 20);
        assert_eq!(route_sort_metric(10, true), 21);
        assert_eq!(route_sort_metric(u32::MAX, true), u32::MAX);
        assert_eq!(route_sort_metric(0x8000_0000, true), u32::MAX);
    }
}
