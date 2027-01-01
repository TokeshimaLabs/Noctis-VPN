pub mod autostart;
pub mod backup;
pub mod diagnostics;
pub mod dpapi;
pub mod health;
pub mod logfile;
pub mod netwatch;
pub mod processes;
pub mod tray;
pub mod updater;
pub mod wfp;

use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::Child,
    thread,
    time::Duration,
};
use url::Url;

pub const PROXY_OVERRIDE_LIST: &str = "<local>;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*";

#[cfg(windows)]
pub(crate) const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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
    let data = serde_json::to_string_pretty(backup).map_err(|e| e.to_string())?;
    write_file_atomic_checked(data_dir, PROXY_BACKUP_FILE, data.as_bytes()).map(|_| ())
}

/// Checks whether `host` matches one of `allowed_hosts` (exact host match, case-insensitive).
pub fn is_allowed_download_host(host: &str, allowed_hosts: &[&str]) -> bool {
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    allowed_hosts
        .iter()
        .any(|allowed| norm.eq_ignore_ascii_case(allowed))
}

/// Downloads bytes over HTTPS with manual redirect validation (max 5 hops, strictly `https://`
/// and every redirect hop host checked against `allowed_hosts`) plus up to 3 attempts on
/// transient CDN/socket resets. Requires `agent` to be configured with `.max_redirects(0)`.
pub fn fetch_https_with_allowed_redirects(
    agent: &ureq::Agent,
    initial_url: &str,
    allowed_hosts: &[&str],
    max_bytes: usize,
    label: &str,
    accept_header: Option<&str>,
) -> Result<Vec<u8>, String> {
    const MAX_REDIRECTS: usize = 5;
    const MAX_ATTEMPTS: usize = 3;

    let start_parsed =
        Url::parse(initial_url).map_err(|_| format!("Некорректный URL загрузки {label}."))?;
    if start_parsed.scheme() != "https"
        || !start_parsed
            .host_str()
            .is_some_and(|h| is_allowed_download_host(h, allowed_hosts))
    {
        return Err(format!(
            "Заблокирован неожиданный URL загрузки {label} (допустимы только официальные HTTPS-хосты)."
        ));
    }

    let mut last_err = String::new();
    for attempt in 1..=MAX_ATTEMPTS {
        let mut current = start_parsed.clone();
        let mut hops = 0usize;
        let outcome: Result<Vec<u8>, (String, bool)> = loop {
            let mut req = agent
                .get(current.as_str())
                .header("User-Agent", concat!("Noctis/", env!("CARGO_PKG_VERSION")))
                .header("Connection", "close");
            if let Some(accept) = accept_header {
                req = req.header("Accept", accept);
            }
            let resp = match req.call() {
                Ok(r) => r,
                Err(e) => {
                    let retryable = is_retryable_ureq_error(&e);
                    break Err((format_network_error(label, &e.to_string()), retryable));
                }
            };
            let status = resp.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if hops >= MAX_REDIRECTS {
                    break Err((
                        format!("Превышено число редиректов при загрузке {label}."),
                        false,
                    ));
                }
                let Some(loc) = resp.headers().get("location").and_then(|v| v.to_str().ok()) else {
                    break Err((
                        format!("Сервер вернул редирект без Location при загрузке {label}."),
                        false,
                    ));
                };
                let next = match current.join(loc.trim()) {
                    Ok(u) => u,
                    Err(e) => {
                        break Err((
                            format!("Некорректный адрес редиректа при загрузке {label}: {e}"),
                            false,
                        ));
                    }
                };
                if next.scheme() != "https"
                    || !next
                        .host_str()
                        .is_some_and(|h| is_allowed_download_host(h, allowed_hosts))
                {
                    break Err((
                        format!(
                            "Заблокирован редирект {label} на недоверенный хост ({}).",
                            next.host_str().unwrap_or("unknown")
                        ),
                        false,
                    ));
                }
                current = next;
                hops += 1;
                continue;
            }
            if !(200..300).contains(&status) {
                let retryable = status >= 500 || status == 429;
                break Err((
                    format!("Не удалось загрузить {label}: HTTP {status}"),
                    retryable,
                ));
            }
            let mut bytes = Vec::new();
            let mut reader = resp.into_body().into_reader().take(max_bytes as u64 + 1);
            if let Err(e) = reader.read_to_end(&mut bytes) {
                break Err((format_network_error(label, &e.to_string()), true));
            }
            if bytes.len() > max_bytes {
                break Err((format!("Файл {label} превышает допустимый размер."), false));
            }
            if bytes.is_empty() {
                break Err((format!("Получен пустой ответ при загрузке {label}."), true));
            }
            break Ok(bytes);
        };

        match outcome {
            Ok(bytes) => return Ok(bytes),
            Err((msg, retryable)) => {
                last_err = msg;
                if attempt < MAX_ATTEMPTS && retryable {
                    thread::sleep(Duration::from_millis(600 * attempt as u64));
                    continue;
                }
                return Err(last_err);
            }
        }
    }
    Err(last_err)
}

/// Writes `bytes` atomically into `dir/final_name` using a CSPRNG temporary filename opened with
/// `create_new(true)` (and `FILE_FLAG_OPEN_REPARSE_POINT` on Windows), verifying the opened handle's
/// canonical path stays inside `dir` when running elevated before writing or renaming.
pub fn write_file_atomic_checked(
    dir: &Path,
    final_name: &str,
    bytes: &[u8],
) -> Result<PathBuf, String> {
    if final_name.is_empty()
        || final_name.contains(['/', '\\', '\0'])
        || final_name == "."
        || final_name == ".."
    {
        return Err("Некорректное имя целевого файла.".to_string());
    }
    if is_elevated() && autostart::has_reparse_point_in_ancestors(dir) {
        return Err(
            "Запись файла заблокирована: обнаружена символьная ссылка/junction в пути при запуске от администратора."
                .to_string(),
        );
    }
    fs::create_dir_all(dir)
        .map_err(|e| format!("Не удалось создать папку {}: {e}", dir.display()))?;
    if is_elevated() && autostart::has_reparse_point_in_ancestors(dir) {
        return Err(
            "Запись файла заблокирована: обнаружена символьная ссылка/junction в папке при запуске от администратора."
                .to_string(),
        );
    }

    let tmp_name = format!(".{final_name}.{}.tmp", random_hex_128());
    let tmp_path = dir.join(&tmp_name);
    let target_path = dir.join(final_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = opts.open(&tmp_path).map_err(|e| {
        format!(
            "Не удалось создать временный файл {}: {e}",
            tmp_path.display()
        )
    })?;

    if is_elevated() {
        if let Err(err) = verify_elevated_file_handle(&file, dir) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    }

    let write_res: Result<(), String> = (|| {
        file.write_all(bytes)
            .map_err(|e| format!("Ошибка записи файла {final_name}: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("Ошибка синхронизации файла {final_name}: {e}"))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(file);

    if is_elevated()
        && (autostart::has_reparse_point_in_ancestors(dir)
            || autostart::has_reparse_point_in_ancestors(&target_path))
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(
            "Переименование файла заблокировано: обнаружена символьная ссылка/junction при запуске от администратора."
                .to_string(),
        );
    }

    if let Err(e) = fs::rename(&tmp_path, &target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Не удалось сохранить {final_name}: {e}"));
    }
    Ok(target_path)
}

#[cfg(windows)]
pub(crate) fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Converts a NUL-terminated UTF-16 pointer into a Rust `String`.
///
/// # Safety
/// `ptr` must be null or point to a valid NUL-terminated UTF-16 string.
#[cfg(windows)]
pub(crate) unsafe fn pwstr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

/// Returns the authoritative Windows `System32` directory via `GetSystemDirectoryW`
/// (immune to spoofable `%SystemRoot%` environment variables).
#[cfg(windows)]
pub(crate) fn windows_system_dir() -> PathBuf {
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut buf = [0u16; 260];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len > 0 && len < buf.len() {
        return PathBuf::from(String::from_utf16_lossy(&buf[..len]));
    }
    PathBuf::from(r"C:\Windows\System32")
}

/// Returns the authoritative Windows root directory via `GetWindowsDirectoryW`
/// (immune to spoofable `%SystemRoot%` environment variables).
#[cfg(windows)]
pub(crate) fn windows_dir() -> PathBuf {
    use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;
    let mut buf = [0u16; 260];
    let len = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len > 0 && len < buf.len() {
        return PathBuf::from(String::from_utf16_lossy(&buf[..len]));
    }
    PathBuf::from(r"C:\Windows")
}

/// Generates a 128-bit cryptographically secure random lowercase hex string via OS CSPRNG.
pub(crate) fn random_hex_128() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("OS CSPRNG unavailable");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Returns the current Unix timestamp in seconds.
pub fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Returns `true` for transient transport/server errors (peer disconnect, TCP reset, timeout, 5xx)
/// where retrying on a fresh connection is safe. Never retries 4xx client errors.
pub(crate) fn is_retryable_ureq_error(err: &ureq::Error) -> bool {
    !matches!(err, ureq::Error::StatusCode(code) if (400..500).contains(code))
}

/// Formats a network/I/O download error with a clear Russian explanation for common transient
/// drops (peer disconnect, EOF, reset, timeout, DNS) while preserving the raw technical detail.
pub(crate) fn format_network_error(label: &str, raw_err: &str) -> String {
    let lower = raw_err.to_ascii_lowercase();
    let hint = if lower.contains("peer")
        || lower.contains("unexpected eof")
        || lower.contains("connection reset")
        || lower.contains("connection aborted")
        || lower.contains("closed")
        || lower.contains("broken pipe")
    {
        "удалённый сервер GitHub или VPN-канал оборвал соединение — попробуйте ещё раз"
    } else if lower.contains("timeout") || lower.contains("timed out") {
        "превышено время ожидания ответа от GitHub — проверьте интернет или VPN-сервер"
    } else if lower.contains("dns") || lower.contains("host not found") || lower.contains("lookup")
    {
        "не удалось разрешить адрес GitHub — проверьте DNS или подключение"
    } else {
        return format!("Не удалось загрузить {label}: {raw_err}");
    };
    format!("Не удалось загрузить {label}: {hint} ({raw_err}).")
}

/// Formats a local `socks5h://` proxy URL with optional percent-encoded LAN credentials.
pub fn format_local_socks5_url(port: u16, auth: Option<(&str, &str)>) -> String {
    format_local_proxy_url("socks5h", port, auth)
}

/// Formats a local `http://` proxy URL with optional percent-encoded LAN credentials
/// (used by `tauri-plugin-updater` / `reqwest`, which supports HTTP CONNECT natively without `socks`).
pub fn format_local_http_url(port: u16, auth: Option<(&str, &str)>) -> String {
    format_local_proxy_url("http", port, auth)
}

fn format_local_proxy_url(scheme: &str, port: u16, auth: Option<(&str, &str)>) -> String {
    match auth {
        Some((user, pass)) if !user.is_empty() && !pass.is_empty() => {
            use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
            let u = utf8_percent_encode(user, NON_ALPHANUMERIC);
            let p = utf8_percent_encode(pass, NON_ALPHANUMERIC);
            format!("{scheme}://{u}:{p}@127.0.0.1:{port}")
        }
        _ => format!("{scheme}://127.0.0.1:{port}"),
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::{
        ffi::c_void,
        mem::size_of,
        os::windows::{io::AsRawHandle, process::CommandExt},
        process::Command,
        ptr::null_mut,
    };
    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, FreeLibrary, GetLastError, GlobalFree, ERROR_CANCELLED, HANDLE,
            WAIT_OBJECT_0,
        },
        Networking::WinInet::{
            InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
        },
        Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY},
        Storage::FileSystem::{
            FileDispositionInfo, GetFileInformationByHandle, GetFinalPathNameByHandleW,
            SetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, DELETE,
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO, FILE_FLAG_OPEN_REPARSE_POINT,
            VOLUME_NAME_DOS,
        },
        System::{
            DataExchange::{
                CloseClipboard, EmptyClipboard, OpenClipboard, RegisterClipboardFormatW,
                SetClipboardData,
            },
            JobObjects::{
                AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
                SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            },
            LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32},
            Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE},
            Threading::{
                GetCurrentProcess, OpenProcess, OpenProcessToken, WaitForSingleObject,
                PROCESS_SYNCHRONIZE,
            },
        },
        UI::{
            Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW},
            WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK, SW_SHOWNORMAL},
        },
    };
    use winreg::{enums::HKEY_CURRENT_USER, RegKey};

    const CF_UNICODETEXT: u32 = 13;

    fn normalize_win_final_path(raw: &str) -> String {
        let stripped = raw
            .trim()
            .strip_prefix(r"\\?\UNC\")
            .map(|rest| format!(r"\\{rest}"))
            .or_else(|| raw.trim().strip_prefix(r"\\?\").map(str::to_string))
            .unwrap_or_else(|| raw.trim().to_string());
        stripped
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    }

    /// Verifies on a live Windows file handle that the opened object is NOT a reparse point and
    /// that its kernel-resolved final path remains strictly inside `expected_dir`.
    pub fn verify_elevated_file_handle(file: &File, expected_dir: &Path) -> Result<(), String> {
        let handle = file.as_raw_handle() as HANDLE;
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
        if ok == 0 {
            return Err("Не удалось проверить атрибуты открытого файла.".to_string());
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(
                "Операция заблокирована: целевой файл является символьной ссылкой/reparse point."
                    .to_string(),
            );
        }
        if info.nNumberOfLinks > 1 {
            return Err(
                "Операция заблокирована: целевой файл имеет несколько жёстких ссылок (hard link)."
                    .to_string(),
            );
        }

        let mut buf = vec![0u16; 1024];
        let mut len = unsafe {
            GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, VOLUME_NAME_DOS)
        };
        if len as usize >= buf.len() {
            buf.resize(len as usize + 1, 0);
            len = unsafe {
                GetFinalPathNameByHandleW(
                    handle,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    VOLUME_NAME_DOS,
                )
            };
        }
        if len == 0 || (len as usize) >= buf.len() {
            return Err("Не удалось получить канонический путь открытого файла.".to_string());
        }
        let final_file = normalize_win_final_path(&String::from_utf16_lossy(&buf[..len as usize]));
        let canon_dir = fs::canonicalize(expected_dir)
            .map_err(|e| format!("Не удалось канонизировать целевую папку: {e}"))?;
        let expected_prefix = format!(
            "{}\\",
            normalize_win_final_path(&canon_dir.to_string_lossy())
        );
        if !final_file.starts_with(&expected_prefix) {
            return Err(
                "Операция заблокирована: открытый файл указывает за пределы ожидаемой папки (защита от junction/symlink)."
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Deletes `dir/file_name` safely when elevated by opening the file itself with
    /// `FILE_FLAG_OPEN_REPARSE_POINT | DELETE`, verifying its handle stays inside `dir`, and
    /// unlinking via `SetFileInformationByHandle(FileDispositionInfo)`.
    pub fn delete_file_checked(dir: &Path, file_name: &str) -> Result<(), String> {
        let path = dir.join(file_name);
        if !is_elevated() {
            let _ = fs::remove_file(&path);
            return Ok(());
        }
        if autostart::has_reparse_point_in_ancestors(dir) {
            return Err(
                "Удаление файла заблокировано: обнаружена символьная ссылка/junction при запуске от администратора."
                    .to_string(),
            );
        }
        use std::os::windows::fs::OpenOptionsExt;
        let file = match OpenOptions::new()
            .access_mode(DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("Не удалось открыть {file_name} для удаления: {e}")),
        };
        verify_elevated_file_handle(&file, dir)?;
        let disp = FILE_DISPOSITION_INFO { DeleteFile: true };
        let ok = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle() as HANDLE,
                FileDispositionInfo,
                (&raw const disp).cast::<c_void>(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(format!(
                "Не удалось безопасно удалить {file_name}: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn set_clipboard_bytes(format: u32, bytes: &[u8]) -> Result<(), String> {
        let hmem = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes.len()) };
        if hmem.is_null() {
            return Err("Не удалось выделить память для буфера обмена.".to_string());
        }
        let ptr = unsafe { GlobalLock(hmem) };
        if ptr.is_null() {
            unsafe { GlobalFree(hmem) };
            return Err("Не удалось заблокировать память буфера обмена.".to_string());
        }
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.cast::<u8>(), bytes.len());
            GlobalUnlock(hmem);
        }
        if unsafe { SetClipboardData(format, hmem) }.is_null() {
            unsafe { GlobalFree(hmem) };
            return Err("Не удалось записать данные в буфер обмена.".to_string());
        }
        Ok(())
    }

    /// Copies sensitive text (e.g. a VPN server URI with credentials) to the Windows clipboard
    /// while attaching `ExcludeClipboardContentFromMonitorProcessing` and
    /// `CanIncludeInClipboardHistory = 0` so Windows Clipboard History (`Win+V`) and Cloud Sync
    /// do not archive the secret.
    pub fn copy_secret_to_clipboard(text: &str) -> Result<(), String> {
        let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let text_bytes =
            unsafe { std::slice::from_raw_parts(wide.as_ptr().cast::<u8>(), wide.len() * 2) };

        let mut opened = false;
        for _ in 0..5 {
            if unsafe { OpenClipboard(null_mut()) } != 0 {
                opened = true;
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        if !opened {
            return Err("Не удалось открыть буфер обмена Windows.".to_string());
        }
        let res = (|| {
            if unsafe { EmptyClipboard() } == 0 {
                return Err("Не удалось очистить буфер обмена Windows.".to_string());
            }
            set_clipboard_bytes(CF_UNICODETEXT, text_bytes)?;

            let zero_dword = 0u32.to_ne_bytes();
            let fmt_history = unsafe {
                RegisterClipboardFormatW(to_wide("CanIncludeInClipboardHistory").as_ptr())
            };
            if fmt_history != 0 {
                let _ = set_clipboard_bytes(fmt_history, &zero_dword);
            }
            let fmt_cloud =
                unsafe { RegisterClipboardFormatW(to_wide("CanUploadToCloudClipboard").as_ptr()) };
            if fmt_cloud != 0 {
                let _ = set_clipboard_bytes(fmt_cloud, &zero_dword);
            }
            let fmt_monitor = unsafe {
                RegisterClipboardFormatW(
                    to_wide("ExcludeClipboardContentFromMonitorProcessing").as_ptr(),
                )
            };
            if fmt_monitor != 0 {
                let _ = set_clipboard_bytes(fmt_monitor, &zero_dword);
            }
            Ok(())
        })();
        unsafe {
            CloseClipboard();
        }
        res
    }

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

    /// Checks whether the current Noctis process holds an elevated Administrator token
    /// (cached for the lifetime of the process since token elevation cannot change).
    pub fn is_elevated() -> bool {
        static CACHED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *CACHED.get_or_init(|| {
            let mut token: HANDLE = null_mut();
            // SAFETY: pseudo-handle from GetCurrentProcess() is valid for OpenProcessToken.
            let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
            if opened == 0 || token.is_null() {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut ret_len = 0u32;
            // SAFETY: `elevation` buffer matches `TokenElevation` size.
            let ok = unsafe {
                GetTokenInformation(
                    token,
                    TokenElevation,
                    (&raw mut elevation).cast::<c_void>(),
                    size_of::<TOKEN_ELEVATION>() as u32,
                    &mut ret_len,
                )
            };
            unsafe { CloseHandle(token) };
            ok != 0 && elevation.TokenIsElevated != 0
        })
    }

    /// Flushes the Windows DNS resolver cache so FakeIP entries (`198.18.x.x` / `fc00::x`)
    /// never linger after TUN stops. Uses `DnsFlushResolverCache` from `System32\dnsapi.dll`
    /// with fallback to `ipconfig.exe /flushdns`.
    pub fn flush_dns_cache() {
        let dll = to_wide("dnsapi.dll");
        // SAFETY: LOAD_LIBRARY_SEARCH_SYSTEM32 restricts lookup to `%SystemRoot%\System32`.
        let module =
            unsafe { LoadLibraryExW(dll.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if !module.is_null() {
            let proc_addr =
                unsafe { GetProcAddress(module, c"DnsFlushResolverCache".as_ptr().cast::<u8>()) };
            if let Some(func) = proc_addr {
                // SAFETY: `DnsFlushResolverCache` takes no arguments and returns BOOL (i32).
                let flush_fn: unsafe extern "system" fn() -> i32 =
                    unsafe { std::mem::transmute(func) };
                let ok = unsafe { flush_fn() };
                unsafe { FreeLibrary(module) };
                if ok != 0 {
                    return;
                }
            } else {
                unsafe { FreeLibrary(module) };
            }
        }

        // Fallback: invoke authoritative `System32\ipconfig.exe /flushdns` directly without shell.
        let ipconfig = windows_system_dir().join("ipconfig.exe");
        let _ = Command::new(ipconfig)
            .arg("/flushdns")
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }

    /// Requests UAC elevation for a new copy of Noctis passing `--elevated-handoff=<pid>` and `extra_args`.
    /// Returns `Ok(true)` if the user approved UAC and the new copy started, `Ok(false)` if UAC was cancelled.
    pub fn request_uac_relaunch(extra_args: &[&str]) -> Result<bool, String> {
        let exe = std::env::current_exe()
            .map_err(|e| format!("Не удалось определить путь к Noctis.exe: {e}"))?;
        let exe_str = exe.to_string_lossy().into_owned();
        let mut params = format!("--elevated-handoff={}", std::process::id());
        for arg in extra_args {
            params.push(' ');
            params.push_str(arg);
        }

        let verb_w = to_wide("runas");
        let file_w = to_wide(&exe_str);
        let params_w = to_wide(&params);
        let dir_w = exe
            .parent()
            .map(|p| to_wide(&p.to_string_lossy()))
            .unwrap_or_else(|| to_wide("."));

        let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        sei.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = verb_w.as_ptr();
        sei.lpFile = file_w.as_ptr();
        sei.lpParameters = params_w.as_ptr();
        sei.lpDirectory = dir_w.as_ptr();
        sei.nShow = SW_SHOWNORMAL;

        // SAFETY: pointers in `sei` outlive the synchronous `ShellExecuteExW` call.
        let ok = unsafe { ShellExecuteExW(&mut sei) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_CANCELLED {
                return Ok(false);
            }
            return Err(format!(
                "Не удалось перезапустить Noctis с правами администратора (код {code})."
            ));
        }
        if !sei.hProcess.is_null() {
            unsafe { CloseHandle(sei.hProcess) };
        }
        Ok(true)
    }

    /// Launches a verified NSIS installer with Administrator elevation via UAC (`ShellExecuteExW` `"runas"`).
    /// Returns `Ok(true)` if UAC was approved and the installer started, `Ok(false)` if UAC was cancelled.
    pub fn launch_installer_elevated(installer_path: &Path, args: &str) -> Result<bool, String> {
        if autostart::has_reparse_point_in_ancestors(installer_path) {
            return Err(
                "Запуск установщика заблокирован: во временном пути обнаружена символьная ссылка."
                    .to_string(),
            );
        }
        let file_w = to_wide(&installer_path.to_string_lossy());
        let verb_w = to_wide("runas");
        let params_w = to_wide(args);
        // Set working directory to System32 so CWD stays out of %TEMP% (installer sits in a
        // fresh random subdir and Tauri's NSIS stub enables safe DLL search directories).
        let dir_w = to_wide(&windows_system_dir().to_string_lossy());

        let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        sei.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = verb_w.as_ptr();
        sei.lpFile = file_w.as_ptr();
        sei.lpParameters = params_w.as_ptr();
        sei.lpDirectory = dir_w.as_ptr();
        sei.nShow = SW_SHOWNORMAL;

        // SAFETY: pointers in `sei` outlive the synchronous `ShellExecuteExW` call.
        let ok = unsafe { ShellExecuteExW(&mut sei) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_CANCELLED {
                return Ok(false);
            }
            return Err(format!(
                "Не удалось запустить установщик с правами администратора (код {code})."
            ));
        }
        if !sei.hProcess.is_null() {
            unsafe { CloseHandle(sei.hProcess) };
        }
        Ok(true)
    }

    /// Waits up to `timeout_ms` for the non-elevated instance (`old_pid`) to release `single-instance` and exit.
    pub fn wait_for_handoff_pid(old_pid: u32, timeout_ms: u32) -> bool {
        // SAFETY: requesting only SYNCHRONIZE right to wait on process termination.
        let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, old_pid) };
        if handle.is_null() {
            // Process has already exited.
            return true;
        }
        let res = unsafe { WaitForSingleObject(handle, timeout_ms) };
        unsafe { CloseHandle(handle) };
        res == WAIT_OBJECT_0
    }

    pub fn show_handoff_timeout_error() {
        let title = to_wide("Noctis");
        let body = to_wide(
            "Предыдущая копия Noctis не завершилась за 10 секунд. Закройте приложение и повторите запуск.",
        );
        // SAFETY: null owner window + static wide buffers.
        unsafe {
            MessageBoxW(
                null_mut(),
                body.as_ptr(),
                title.as_ptr(),
                MB_OK | MB_ICONERROR,
            );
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
        if is_elevated() && autostart::has_reparse_point_in_data_dir(data_dir) {
            return Err(
                "Запись резервной копии прокси заблокирована: обнаружена символьная ссылка/junction при запуске от администратора."
                    .to_string(),
            );
        }
        if !backup_path(data_dir).exists() {
            let current = read_current_proxy()?;
            write_backup_atomic(data_dir, &current)?;
        }

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu
            .create_subkey(INTERNET_SETTINGS_PATH)
            .map_err(|e| format!("Не удалось открыть реестр прокси Windows: {e}"))?;

        // Write ProxyServer / ProxyOverride and clear AutoConfigURL BEFORE flipping ProxyEnable=1.
        key.set_value("ProxyServer", &format!("127.0.0.1:{http_port}"))
            .map_err(|e| format!("Не удалось записать ProxyServer: {e}"))?;
        key.set_value("ProxyOverride", &PROXY_OVERRIDE_LIST)
            .map_err(|e| format!("Не удалось записать ProxyOverride: {e}"))?;
        let _ = key.delete_value("AutoConfigURL");
        key.set_value("ProxyEnable", &1u32)
            .map_err(|e| format!("Не удалось включить системный прокси: {e}"))?;

        notify_wininet_proxy_changed();
        Ok(())
    }

    pub fn restore_system_proxy(data_dir: &Path) -> Result<bool, String> {
        if is_elevated() && autostart::has_reparse_point_in_data_dir(data_dir) {
            return Err(
                "Восстановление proxy-backup.json заблокировано: обнаружена символьная ссылка/junction при запуске от администратора."
                    .to_string(),
            );
        }
        let path = backup_path(data_dir);
        if !path.exists() {
            return Ok(false);
        }

        let mut opts = OpenOptions::new();
        opts.read(true);
        {
            use std::os::windows::fs::OpenOptionsExt;
            if is_elevated() {
                opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            }
        }
        let mut f = opts
            .open(&path)
            .map_err(|e| format!("Не удалось прочитать proxy-backup.json: {e}"))?;
        if is_elevated() {
            verify_elevated_file_handle(&f, data_dir)?;
        }
        let mut raw = String::new();
        f.read_to_string(&mut raw)
            .map_err(|e| format!("Не удалось прочитать proxy-backup.json: {e}"))?;
        drop(f);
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
        let _ = delete_file_checked(data_dir, PROXY_BACKUP_FILE);
        Ok(true)
    }

    /// Explicit recovery path (`--reset-network`, `reset_network_state`, `--uninstall-cleanup`):
    /// restores from `proxy-backup.json` when available, and if the backup is missing, corrupt,
    /// or blocked by an elevated junction check, still clears a stuck `127.0.0.1:<port>` Windows
    /// System Proxy so the user regains internet without touching untrusted files as Admin.
    pub fn force_reset_system_proxy(data_dir: &Path) -> Result<bool, String> {
        let junction_blocked = is_elevated() && autostart::has_reparse_point_in_data_dir(data_dir);
        if !junction_blocked {
            match restore_system_proxy(data_dir) {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                Err(_) => {
                    let _ = delete_file_checked(data_dir, PROXY_BACKUP_FILE);
                }
            }
        }

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let Ok((key, _)) = hkcu.create_subkey(INTERNET_SETTINGS_PATH) else {
            return Ok(false);
        };
        let enabled = key.get_value::<u32, _>("ProxyEnable").unwrap_or(0);
        let server = key
            .get_value::<String, _>("ProxyServer")
            .unwrap_or_default();
        if enabled == 1 && server.trim().starts_with("127.0.0.1:") {
            key.set_value("ProxyEnable", &0u32)
                .map_err(|e| format!("Не удалось отключить системный прокси Windows: {e}"))?;
            let _ = key.delete_value("ProxyServer");
            notify_wininet_proxy_changed();
            return Ok(true);
        }
        Ok(false)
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

    pub fn is_elevated() -> bool {
        false
    }

    pub fn flush_dns_cache() {}

    pub fn request_uac_relaunch(_extra_args: &[&str]) -> Result<bool, String> {
        Ok(false)
    }

    pub fn launch_installer_elevated(_installer_path: &Path, _args: &str) -> Result<bool, String> {
        Err("Установка для всех пользователей поддерживается только в Windows.".to_string())
    }

    pub fn wait_for_handoff_pid(_old_pid: u32, _timeout_ms: u32) -> bool {
        true
    }

    pub fn show_handoff_timeout_error() {}

    pub fn enable_system_proxy(_data_dir: &Path, _http_port: u16) -> Result<(), String> {
        Ok(())
    }

    pub fn restore_system_proxy(_data_dir: &Path) -> Result<bool, String> {
        Ok(false)
    }

    pub fn force_reset_system_proxy(_data_dir: &Path) -> Result<bool, String> {
        Ok(false)
    }

    pub fn verify_elevated_file_handle(_file: &File, _expected_dir: &Path) -> Result<(), String> {
        Ok(())
    }

    pub fn delete_file_checked(dir: &Path, file_name: &str) -> Result<(), String> {
        let _ = fs::remove_file(dir.join(file_name));
        Ok(())
    }

    pub fn copy_secret_to_clipboard(_text: &str) -> Result<(), String> {
        Err("Безопасное копирование в буфер обмена поддерживается только в Windows.".to_string())
    }
}

pub use win::{
    copy_secret_to_clipboard, delete_file_checked, enable_system_proxy, flush_dns_cache,
    force_reset_system_proxy, is_elevated, launch_installer_elevated, request_uac_relaunch,
    restore_system_proxy, show_handoff_timeout_error, verify_elevated_file_handle,
    wait_for_handoff_pid, JobGuard,
};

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

    #[test]
    fn formats_authenticated_local_socks5_url_accepted_by_ureq() {
        let plain = format_local_socks5_url(10808, None);
        assert_eq!(plain, "socks5h://127.0.0.1:10808");
        assert!(ureq::Proxy::new(&plain).is_ok());

        let with_auth = format_local_socks5_url(10808, Some(("my user", "p@ss:word/1")));
        assert!(with_auth.starts_with("socks5h://"));
        assert!(with_auth.ends_with("@127.0.0.1:10808"));
        assert!(ureq::Proxy::new(&with_auth).is_ok());
    }

    #[test]
    fn formats_local_http_url_for_signed_updater_proxy() {
        let plain = format_local_http_url(10809, None);
        assert_eq!(plain, "http://127.0.0.1:10809");
        assert!(url::Url::parse(&plain).is_ok());

        let with_auth = format_local_http_url(10809, Some(("lan user", "p@ss:word/2")));
        assert!(with_auth.starts_with("http://"));
        assert!(with_auth.ends_with("@127.0.0.1:10809"));
        let parsed = url::Url::parse(&with_auth).unwrap();
        assert_eq!(parsed.scheme(), "http");
        assert_eq!(parsed.port(), Some(10809));
    }
}
