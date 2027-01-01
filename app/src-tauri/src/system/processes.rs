use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ProcessCandidate {
    /// `"app"` for running `.exe` processes, `"service"` for Windows SCM services.
    pub kind: String,
    pub display_name: String,
    pub exe_name: String,
    pub full_path: String,
    /// Case-accurate bare process stem for Xray (`.exe` stripped, e.g. `"Discord"`).
    pub match_name: String,
    /// Stable folder rule ending in `/` (auto-lifts Squirrel/Electron `app-1.x.x` subfolders).
    pub match_folder: Option<String>,
    pub pid: Option<u32>,
    /// `true` when a Windows service shares `svchost.exe` and cannot be isolated by process in Xray.
    pub unsupported_svchost: bool,
}

/// Expands `%VAR%` environment placeholders in Windows `REG_EXPAND_SZ` service paths.
pub fn expand_windows_env_vars(raw: &str) -> String {
    if !raw.contains('%') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let var_name = &after[..end];
        if !var_name.is_empty() {
            if let Ok(val) = std::env::var(var_name) {
                out.push_str(&val);
            } else {
                out.push('%');
                out.push_str(var_name);
                out.push('%');
            }
        } else {
            out.push_str("%%");
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Computes a stable folder prefix ending in `/` for Xray process matching.
/// For versioned app directories like `.../Discord/app-1.0.9175/Discord.exe`, lifts to `.../Discord/`
/// so auto-updates do not break user routing rules.
pub fn compute_stable_folder(full_path: &str) -> Option<String> {
    let expanded = expand_windows_env_vars(full_path);
    let slashed = expanded.trim().replace('\\', "/");
    if slashed.contains('%') {
        return None;
    }
    let (dir, _) = slashed.rsplit_once('/')?;
    if dir.is_empty() {
        return None;
    }
    // Avoid broad system roots (`C:/Windows/System32/`, `C:/Program Files/`).
    let lower = dir.to_ascii_lowercase();
    if lower.ends_with("/windows/system32")
        || lower.ends_with("/windows/syswow64")
        || lower.ends_with("/windows")
        || lower.matches('/').count() < 2
    {
        return None;
    }

    let stable = if let Some((parent, leaf)) = dir.rsplit_once('/') {
        let leaf_lower = leaf.to_ascii_lowercase();
        let looks_versioned = leaf_lower.starts_with("app-")
            || leaf_lower
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit() && leaf_lower.contains('.'));
        if looks_versioned && parent.matches('/').count() >= 2 {
            parent
        } else {
            dir
        }
    } else {
        dir
    };

    Some(format!("{stable}/"))
}

/// Extracts an unquoted executable path from a Windows service `lpBinaryPathName` command line.
pub fn extract_service_exe_path(cmd_line: &str) -> Option<String> {
    let trimmed = cmd_line.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let (quoted, _) = rest.split_once('"')?;
        return (!quoted.trim().is_empty()).then(|| quoted.trim().to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(idx) = lower.find(".exe") {
        return Some(trimmed[..idx + 4].trim().to_string());
    }
    trimmed.split_whitespace().next().map(str::to_string)
}

#[cfg(windows)]
mod win {
    use super::*;
    use crate::system::pwstr_to_string;
    use std::{
        collections::BTreeMap,
        ffi::c_void,
        mem::size_of,
        ptr::{null, null_mut},
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, GetLastError, ERROR_MORE_DATA, INVALID_HANDLE_VALUE},
        System::{
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
                TH32CS_SNAPPROCESS,
            },
            Services::{
                CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW,
                QueryServiceConfigW, ENUM_SERVICE_STATUS_PROCESSW, QUERY_SERVICE_CONFIGW,
                SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE,
                SERVICE_QUERY_CONFIG, SERVICE_WIN32,
            },
            Threading::{
                OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
                PROCESS_QUERY_LIMITED_INFORMATION,
            },
        },
    };

    fn wide_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    fn query_process_full_path(pid: u32) -> Option<String> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = unsafe {
            QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut size)
        };
        unsafe { CloseHandle(handle) };
        if ok == 0 || size == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&buf[..size as usize]))
    }

    fn stem_without_exe(exe_name: &str) -> String {
        crate::routing::normalize_process_rule(exe_name).unwrap_or_else(|| exe_name.to_string())
    }

    pub fn scan_processes_and_services() -> Result<Vec<ProcessCandidate>, String> {
        let mut by_key: BTreeMap<String, ProcessCandidate> = BTreeMap::new();
        let self_pid = std::process::id();

        // 1. Enumerate running user/system processes via Toolhelp32.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap != INVALID_HANDLE_VALUE && !snap.is_null() {
            let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
            entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            let mut has = unsafe { Process32FirstW(snap, &mut entry) };
            while has != 0 {
                let pid = entry.th32ProcessID;
                if pid > 4 && pid != self_pid {
                    let fallback_name = wide_to_string(&entry.szExeFile);
                    let full_path = query_process_full_path(pid).unwrap_or_default();
                    let exe_name = full_path
                        .rsplit(['\\', '/'])
                        .next()
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&fallback_name)
                        .to_string();
                    let lower = exe_name.to_ascii_lowercase();
                    if !exe_name.is_empty()
                        && !matches!(
                            lower.as_str(),
                            "svchost.exe"
                                | "noctis.exe"
                                | "xray.exe"
                                | "xray-x86_64-pc-windows-msvc.exe"
                                | "conhost.exe"
                                | "csrss.exe"
                                | "smss.exe"
                                | "wininit.exe"
                                | "services.exe"
                                | "lsass.exe"
                                | "fontdrvhost.exe"
                                | "dwm.exe"
                        )
                    {
                        let match_name = stem_without_exe(&exe_name);
                        let dedup_key = format!("app::{}", match_name.to_ascii_lowercase());
                        by_key.entry(dedup_key).or_insert_with(|| ProcessCandidate {
                            kind: "app".to_string(),
                            display_name: exe_name.clone(),
                            exe_name: exe_name.clone(),
                            match_folder: compute_stable_folder(&full_path),
                            full_path: full_path.replace('\\', "/"),
                            match_name,
                            pid: Some(pid),
                            unsupported_svchost: false,
                        });
                    }
                }
                has = unsafe { Process32NextW(snap, &mut entry) };
            }
            unsafe { CloseHandle(snap) };
        }

        // 2. Enumerate active Win32 services via SCM; loop on `ERROR_MORE_DATA` so a newly started
        // service mid-scan never discards the whole service list.
        let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ENUMERATE_SERVICE) };
        if !scm.is_null() {
            let mut resume_handle = 0u32;
            let mut buf: Vec<u64> = vec![0u64; 4096]; // 32 KB initial aligned buffer
            for _ in 0..64 {
                let buf_bytes = buf.len() * size_of::<u64>();
                let mut bytes_needed = 0u32;
                let mut services_returned = 0u32;
                let ok = unsafe {
                    EnumServicesStatusExW(
                        scm,
                        SC_ENUM_PROCESS_INFO,
                        SERVICE_WIN32,
                        SERVICE_ACTIVE,
                        buf.as_mut_ptr().cast::<u8>(),
                        buf_bytes as u32,
                        &mut bytes_needed,
                        &mut services_returned,
                        &mut resume_handle,
                        null(),
                    )
                };
                let more = ok == 0 && unsafe { GetLastError() } == ERROR_MORE_DATA;
                if ok == 0 && !more {
                    break;
                }
                let count = services_returned as usize;
                let fits = count
                    .checked_mul(size_of::<ENUM_SERVICE_STATUS_PROCESSW>())
                    .is_some_and(|req| req <= buf_bytes);
                if count > 0 && fits {
                    let items = unsafe {
                        std::slice::from_raw_parts(
                            buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(),
                            count,
                        )
                    };
                    for item in items {
                        let svc_name = unsafe { pwstr_to_string(item.lpServiceName) };
                        let disp = unsafe { pwstr_to_string(item.lpDisplayName) };
                        let pid = item.ServiceStatusProcess.dwProcessId;
                        if svc_name.is_empty() {
                            continue;
                        }
                        let bin_path = (pid > 0)
                            .then(|| query_process_full_path(pid))
                            .flatten()
                            .or_else(|| {
                                query_service_binary(scm, item.lpServiceName)
                                    .and_then(|cmd| extract_service_exe_path(&cmd))
                                    .map(|p| expand_windows_env_vars(&p))
                            })
                            .unwrap_or_default();
                        if bin_path.is_empty() {
                            continue;
                        }
                        let exe_name = bin_path
                            .rsplit(['\\', '/'])
                            .next()
                            .unwrap_or(&bin_path)
                            .to_string();
                        let is_svchost = exe_name.eq_ignore_ascii_case("svchost.exe");
                        let match_name = stem_without_exe(&exe_name);
                        let label = if disp.is_empty() || disp == svc_name {
                            svc_name.clone()
                        } else {
                            format!("{svc_name} — {disp}")
                        };
                        let key = format!("svc::{}", svc_name.to_ascii_lowercase());
                        by_key.insert(
                            key,
                            ProcessCandidate {
                                kind: "service".to_string(),
                                display_name: label,
                                exe_name,
                                match_folder: (!is_svchost)
                                    .then(|| compute_stable_folder(&bin_path))
                                    .flatten(),
                                full_path: bin_path.replace('\\', "/"),
                                match_name,
                                pid: (pid > 0).then_some(pid),
                                unsupported_svchost: is_svchost,
                            },
                        );
                    }
                }
                if !more {
                    break;
                }
                if count == 0 && bytes_needed > 0 {
                    let needed_u64s = (bytes_needed as usize).div_ceil(size_of::<u64>());
                    if needed_u64s > buf.len() && needed_u64s <= 1024 * 1024 {
                        buf.resize(needed_u64s, 0);
                    } else {
                        break;
                    }
                }
            }
            unsafe { CloseServiceHandle(scm) };
        }

        let mut list: Vec<ProcessCandidate> = by_key.into_values().collect();
        // Put supported entries ahead of unsupported shared-svchost services.
        list.sort_by(|a, b| {
            a.unsupported_svchost
                .cmp(&b.unsupported_svchost)
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| {
                    a.display_name
                        .to_ascii_lowercase()
                        .cmp(&b.display_name.to_ascii_lowercase())
                })
        });
        Ok(list)
    }

    fn query_service_binary(scm: *mut c_void, svc_name: *const u16) -> Option<String> {
        let svc = unsafe { OpenServiceW(scm, svc_name, SERVICE_QUERY_CONFIG) };
        if svc.is_null() {
            return None;
        }
        let mut needed = 0u32;
        unsafe {
            let _ = QueryServiceConfigW(svc, null_mut(), 0, &mut needed);
        }
        if (needed as usize) < size_of::<QUERY_SERVICE_CONFIGW>() {
            unsafe { CloseServiceHandle(svc) };
            return None;
        }
        // Use u64-backed buffer so `QUERY_SERVICE_CONFIGW` (8-byte aligned on x64) is aligned.
        let mut buf = vec![0u64; (needed as usize).div_ceil(size_of::<u64>())];
        let buf_bytes = (buf.len() * size_of::<u64>()) as u32;
        let cfg_ptr = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        let ok = unsafe { QueryServiceConfigW(svc, cfg_ptr, buf_bytes, &mut needed) };
        let res = if ok != 0 && (needed as usize) >= size_of::<QUERY_SERVICE_CONFIGW>() {
            let bin = unsafe { pwstr_to_string((*cfg_ptr).lpBinaryPathName) };
            (!bin.is_empty()).then_some(bin)
        } else {
            None
        };
        unsafe { CloseServiceHandle(svc) };
        res
    }
}

#[cfg(not(windows))]
mod win {
    use super::*;

    pub fn scan_processes_and_services() -> Result<Vec<ProcessCandidate>, String> {
        Ok(Vec::new())
    }
}

pub use win::scan_processes_and_services;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifts_versioned_app_folder_and_skips_system32() {
        assert_eq!(
            compute_stable_folder(r"C:\Users\Me\AppData\Local\Discord\app-1.0.9175\Discord.exe")
                .as_deref(),
            Some("C:/Users/Me/AppData/Local/Discord/")
        );
        assert_eq!(
            compute_stable_folder(r"D:\Games\Steam\steam.exe").as_deref(),
            Some("D:/Games/Steam/")
        );
        assert_eq!(
            compute_stable_folder(r"C:\Windows\System32\svchost.exe"),
            None
        );
    }

    #[test]
    fn extracts_service_exe_from_quoted_and_unquoted_command_lines() {
        assert_eq!(
            extract_service_exe_path(r#""C:\Program Files\Tailscale\tailscaled.exe" /service"#)
                .as_deref(),
            Some(r"C:\Program Files\Tailscale\tailscaled.exe")
        );
        assert_eq!(
            extract_service_exe_path(r"C:\Windows\system32\svchost.exe -k netsvcs -p").as_deref(),
            Some(r"C:\Windows\system32\svchost.exe")
        );
    }

    #[cfg(windows)]
    #[test]
    fn scans_live_windows_processes_and_marks_shared_svchost_services() {
        let items = scan_processes_and_services().unwrap();
        assert!(!items.is_empty(), "expected running processes on Windows");
        assert!(
            items
                .iter()
                .any(|c| c.kind == "app" && !c.unsupported_svchost),
            "expected at least one running user/system app"
        );
        assert!(
            items
                .iter()
                .filter(|c| c.exe_name.eq_ignore_ascii_case("svchost.exe"))
                .all(|c| c.unsupported_svchost),
            "every svchost.exe service must be flagged unsupported"
        );
    }
}
