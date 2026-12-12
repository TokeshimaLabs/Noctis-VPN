use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::Write,
    net::TcpListener,
    path::{Path, PathBuf},
    process::Child,
};

pub const PROXY_OVERRIDE_LIST: &str = "<local>;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*";

const PROXY_BACKUP_FILE: &str = "proxy-backup.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ProxyBackup {
    pub proxy_enable: Option<u32>,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
    pub auto_config_url: Option<String>,
}

pub fn check_port_available(host: &str, port: u16) -> Result<(), String> {
    TcpListener::bind((host, port)).map(|_| ()).map_err(|_| {
        format!("Порт {port} ({host}) уже занят другой программой. Измените порт в настройках.")
    })
}

pub fn pick_free_local_port() -> Result<u16, String> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| format!("Не удалось выделить локальный порт для метрик: {e}"))?;
    listener
        .local_addr()
        .map(|a| a.port())
        .map_err(|e| format!("Не удалось определить порт метрик: {e}"))
}

fn backup_path(data_dir: &Path) -> PathBuf {
    data_dir.join(PROXY_BACKUP_FILE)
}

fn write_backup_atomic(data_dir: &Path, backup: &ProxyBackup) -> Result<(), String> {
    let path = backup_path(data_dir);
    let tmp = data_dir.join("proxy-backup.json.tmp");
    let data = serde_json::to_string_pretty(backup).map_err(|e| e.to_string())?;
    {
        let mut f = File::create(&tmp).map_err(|e| e.to_string())?;
        f.write_all(data.as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    fs::rename(&tmp, &path).map_err(|e| e.to_string())
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::{ffi::c_void, mem::size_of, os::windows::io::AsRawHandle, ptr::null_mut};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        Networking::WinInet::{
            InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
        },
        System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        },
    };
    use winreg::{enums::HKEY_CURRENT_USER, RegKey};

    const INTERNET_SETTINGS_PATH: &str =
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    /// Windows Job Object with `KILL_ON_JOB_CLOSE`: dropping this guard (or crashing Noctis)
    /// terminates every assigned child process (`xray.exe`) immediately.
    pub struct JobGuard {
        handle: HANDLE,
    }

    // SAFETY: Win32 Job Object handles are kernel objects safe to move/close across threads.
    unsafe impl Send for JobGuard {}
    unsafe impl Sync for JobGuard {}

    impl JobGuard {
        pub fn new() -> Result<Self, String> {
            // SAFETY: null security attrs & name create an anonymous job object owned by this process.
            let handle = unsafe { CreateJobObjectW(null_mut(), null_mut()) };
            if handle.is_null() {
                return Err(format!(
                    "CreateJobObjectW failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: `info` matches `JobObjectExtendedLimitInformation` and size_of.
            let ok = unsafe {
                SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    (&raw const info).cast::<c_void>(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                let err = std::io::Error::last_os_error();
                unsafe { CloseHandle(handle) };
                return Err(format!("SetInformationJobObject failed: {err}"));
            }
            Ok(Self { handle })
        }

        pub fn assign(&self, child: &Child) -> Result<(), String> {
            let proc_handle = child.as_raw_handle() as HANDLE;
            // SAFETY: both `self.handle` and `proc_handle` are valid Win32 handles.
            let ok = unsafe { AssignProcessToJobObject(self.handle, proc_handle) };
            if ok == 0 {
                return Err(format!(
                    "AssignProcessToJobObject failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(())
        }
    }

    impl Drop for JobGuard {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // SAFETY: closing the last handle with KILL_ON_JOB_CLOSE kills assigned children.
                unsafe { CloseHandle(self.handle) };
                self.handle = null_mut();
            }
        }
    }

    fn notify_wininet_proxy_changed() {
        // SAFETY: NULL handle notifies WinINet globally across the user session.
        unsafe {
            InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null_mut(), 0);
            InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null_mut(), 0);
        }
    }

    fn read_current_proxy() -> Result<ProxyBackup, String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key = hkcu
            .open_subkey(INTERNET_SETTINGS_PATH)
            .map_err(|e| format!("Не удалось прочитать настройки прокси Windows: {e}"))?;
        Ok(ProxyBackup {
            proxy_enable: key.get_value::<u32, _>("ProxyEnable").ok(),
            proxy_server: key.get_value::<String, _>("ProxyServer").ok(),
            proxy_override: key.get_value::<String, _>("ProxyOverride").ok(),
            auto_config_url: key.get_value::<String, _>("AutoConfigURL").ok(),
        })
    }

    pub fn enable_system_proxy(data_dir: &Path, http_port: u16) -> Result<(), String> {
        // Preserve original user proxy only if no backup is already active (avoid clobbering on crash/reconnect).
        if !backup_path(data_dir).exists() {
            let current = read_current_proxy()?;
            write_backup_atomic(data_dir, &current)?;
        }

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu
            .create_subkey(INTERNET_SETTINGS_PATH)
            .map_err(|e| format!("Не удалось открыть реестр прокси Windows: {e}"))?;

        key.set_value("ProxyEnable", &1u32)
            .map_err(|e| format!("Не удалось включить системный прокси: {e}"))?;
        key.set_value("ProxyServer", &format!("127.0.0.1:{http_port}"))
            .map_err(|e| format!("Не удалось записать ProxyServer: {e}"))?;
        key.set_value("ProxyOverride", &PROXY_OVERRIDE_LIST)
            .map_err(|e| format!("Не удалось записать ProxyOverride: {e}"))?;
        let _ = key.delete_value("AutoConfigURL");

        notify_wininet_proxy_changed();
        Ok(())
    }

    pub fn restore_system_proxy(data_dir: &Path) -> Result<bool, String> {
        let path = backup_path(data_dir);
        if !path.exists() {
            return Ok(false);
        }

        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("Не удалось прочитать proxy-backup.json: {e}"))?;
        let backup: ProxyBackup = serde_json::from_str(&raw)
            .map_err(|e| format!("Некорректный proxy-backup.json: {e}"))?;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu
            .create_subkey(INTERNET_SETTINGS_PATH)
            .map_err(|e| format!("Не удалось открыть реестр прокси Windows: {e}"))?;

        match backup.proxy_enable {
            Some(v) => key
                .set_value("ProxyEnable", &v)
                .map_err(|e| format!("Не удалось восстановить ProxyEnable: {e}"))?,
            None => {
                let _ = key.set_value("ProxyEnable", &0u32);
            }
        }
        match backup.proxy_server {
            Some(ref v) => key
                .set_value("ProxyServer", v)
                .map_err(|e| format!("Не удалось восстановить ProxyServer: {e}"))?,
            None => {
                let _ = key.delete_value("ProxyServer");
            }
        }
        match backup.proxy_override {
            Some(ref v) => key
                .set_value("ProxyOverride", v)
                .map_err(|e| format!("Не удалось восстановить ProxyOverride: {e}"))?,
            None => {
                let _ = key.delete_value("ProxyOverride");
            }
        }
        match backup.auto_config_url {
            Some(ref v) => key
                .set_value("AutoConfigURL", v)
                .map_err(|e| format!("Не удалось восстановить AutoConfigURL: {e}"))?,
            None => {
                let _ = key.delete_value("AutoConfigURL");
            }
        }

        notify_wininet_proxy_changed();
        let _ = fs::remove_file(&path);
        Ok(true)
    }
}

#[cfg(not(windows))]
mod win {
    use super::*;

    pub struct JobGuard;

    impl JobGuard {
        pub fn new() -> Result<Self, String> {
            Ok(Self)
        }
        pub fn assign(&self, _child: &Child) -> Result<(), String> {
            Ok(())
        }
    }

    pub fn enable_system_proxy(_data_dir: &Path, _http_port: u16) -> Result<(), String> {
        Ok(())
    }

    pub fn restore_system_proxy(_data_dir: &Path) -> Result<bool, String> {
        Ok(false)
    }
}

pub use win::{enable_system_proxy, restore_system_proxy, JobGuard};

/// On startup, checks whether a `proxy-backup.json` was left behind by a previous crash
/// and restores the user's original Windows proxy settings immediately.
pub fn recover_dirty_proxy(data_dir: &Path) -> Option<String> {
    if !backup_path(data_dir).exists() {
        return None;
    }
    match restore_system_proxy(data_dir) {
        Ok(true) => Some(
            "После предыдущего аварийного завершения были восстановлены исходные настройки системного прокси Windows."
                .to_string(),
        ),
        Ok(false) => None,
        Err(err) => Some(format!(
            "Обнаружен незавершённый прокси от прошлого запуска, но восстановить не удалось: {err}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_override_covers_full_172_16_to_31_range() {
        for octet in 16..=31 {
            assert!(
                PROXY_OVERRIDE_LIST.contains(&format!("172.{octet}.*")),
                "missing 172.{octet}.* in PROXY_OVERRIDE_LIST"
            );
        }
        assert!(PROXY_OVERRIDE_LIST.contains("<local>"));
        assert!(PROXY_OVERRIDE_LIST.contains("127.*"));
        assert!(PROXY_OVERRIDE_LIST.contains("10.*"));
        assert!(PROXY_OVERRIDE_LIST.contains("192.168.*"));
    }

    #[test]
    fn picks_free_local_port_and_detects_busy_port() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let busy_port = listener.local_addr().unwrap().port();
        assert!(check_port_available("127.0.0.1", busy_port).is_err());

        let free = pick_free_local_port().unwrap();
        assert!(free > 0);
        assert!(check_port_available("127.0.0.1", free).is_ok());
    }
}
