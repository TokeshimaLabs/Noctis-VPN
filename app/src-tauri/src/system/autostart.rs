use std::path::{Component, Path, PathBuf};

pub const RUN_VALUE_NAME: &str = "Noctis";
pub const SCHEDULED_TASK_NAME: &str = "NoctisVPN";

#[derive(Debug, Clone, Default)]
pub struct AutostartSyncOutcome {
    pub notice: Option<String>,
    pub needs_elevated_task_removal: bool,
}

fn normalize_win_path(p: &Path) -> String {
    p.to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

/// Checks `exe` against known non-user-writable Program Files roots (queried via
/// `SHGetKnownFolderPath` on Windows, never trusting spoofable `HKCU\Environment` vars).
pub fn is_exe_in_protected_install_dir(exe: &Path) -> bool {
    // Reject relative paths or traversal segments (`..`).
    if !exe.is_absolute() || exe.components().any(|c| matches!(c, Component::ParentDir)) {
        return false;
    }
    let normalized = normalize_win_path(exe);
    let roots = win::protected_program_files_roots();
    roots
        .iter()
        .any(|root| normalized.starts_with(&format!("{root}\\")))
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Builds a Task Scheduler 1.2 XML definition that:
/// - scopes the LogonTrigger and Principal to the current user's SID (multi-user safe),
/// - runs on battery without stopping on AC unplug and without the 72-hour execution limit.
pub fn build_scheduled_task_xml(exe_path: &Path, user_id: Option<&str>) -> String {
    let cmd = xml_escape(&exe_path.to_string_lossy());
    let work_dir = exe_path
        .parent()
        .map(|p| xml_escape(&p.to_string_lossy()))
        .unwrap_or_default();
    let user_xml = user_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("\n      <UserId>{}</UserId>", xml_escape(u)))
        .unwrap_or_default();

    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Noctis VPN elevated logon autostart for TUN mode</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>{user_xml}
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">{user_xml}
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>false</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{cmd}</Command>
      <WorkingDirectory>{work_dir}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"#
    )
}

#[cfg(windows)]
mod win {
    use super::*;
    use crate::system::to_wide;
    use std::{
        collections::hash_map::RandomState,
        ffi::c_void,
        fs::{self, OpenOptions},
        hash::{BuildHasher, Hasher},
        io::Write,
        mem::size_of,
        os::windows::{fs::OpenOptionsExt, process::CommandExt},
        process::Command,
        ptr::null_mut,
    };
    use windows_sys::{
        core::{GUID, PWSTR},
        Win32::{
            Foundation::{CloseHandle, LocalFree, HANDLE},
            Security::{
                Authorization::{
                    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                    SDDL_REVISION_1,
                },
                GetTokenInformation, TokenUser, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
            },
            Storage::FileSystem::{CreateDirectoryW, FILE_SHARE_READ},
            System::{
                Com::CoTaskMemFree,
                Threading::{GetCurrentProcess, OpenProcessToken, WaitForSingleObject, INFINITE},
            },
            UI::{
                Shell::{
                    FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, SHGetKnownFolderPath,
                    ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
                },
                WindowsAndMessaging::SW_HIDE,
            },
        },
    };
    use winreg::{enums::HKEY_CURRENT_USER, RegKey};

    const RUN_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    // Protected DACL: blocks inheritance from %TEMP%, grants full control only to SYSTEM and Administrators.
    const ADMIN_ONLY_SDDL: &str = "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)";

    unsafe fn pwstr_to_string(ptr: PWSTR) -> String {
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }

    fn known_folder_path(folder_id: &GUID) -> Option<PathBuf> {
        let mut ptr: PWSTR = null_mut();
        // SAFETY: SHGetKnownFolderPath allocates a CoTaskMem UTF-16 string freed below.
        let hr = unsafe { SHGetKnownFolderPath(folder_id, 0, null_mut(), &mut ptr) };
        if hr != 0 || ptr.is_null() {
            return None;
        }
        let s = unsafe { pwstr_to_string(ptr) };
        unsafe { CoTaskMemFree(ptr.cast::<c_void>()) };
        (!s.is_empty()).then(|| PathBuf::from(s))
    }

    /// Queries authoritative Program Files roots from the Windows Shell API (immune to env spoofing).
    pub(super) fn protected_program_files_roots() -> Vec<String> {
        let mut roots = Vec::new();
        for folder in [&FOLDERID_ProgramFiles, &FOLDERID_ProgramFilesX86] {
            if let Some(p) = known_folder_path(folder) {
                let norm = normalize_win_path(&p);
                if !norm.is_empty() && !roots.contains(&norm) {
                    roots.push(norm);
                }
            }
        }
        if roots.is_empty() {
            roots.push(r"c:\program files".to_string());
            roots.push(r"c:\program files (x86)".to_string());
        }
        roots
    }

    /// Reads the current process token user SID (e.g. `S-1-5-21-...`) for `<LogonTrigger><UserId>`.
    pub(super) fn current_user_sid() -> Option<String> {
        let mut token: HANDLE = null_mut();
        // SAFETY: OpenProcessToken queries the current process token with read-only TOKEN_QUERY.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
            || token.is_null()
        {
            return None;
        }

        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            unsafe { CloseHandle(token) };
            return None;
        }

        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut needed,
            )
        };
        unsafe { CloseHandle(token) };
        if ok == 0 {
            return None;
        }

        // SAFETY: `buf` holds a valid `TOKEN_USER` structure populated by `GetTokenInformation`.
        let sid = unsafe { (*(buf.as_ptr().cast::<TOKEN_USER>())).User.Sid };
        let mut sid_ptr: PWSTR = null_mut();
        if unsafe { ConvertSidToStringSidW(sid, &mut sid_ptr) } == 0 || sid_ptr.is_null() {
            return None;
        }
        let sid_str = unsafe { pwstr_to_string(sid_ptr) };
        unsafe { LocalFree(sid_ptr.cast::<c_void>()) };
        (!sid_str.is_empty()).then_some(sid_str)
    }

    fn random_hex_128() -> String {
        let a = RandomState::new().build_hasher().finish();
        let b = RandomState::new().build_hasher().finish();
        format!("{a:016x}{b:016x}")
    }

    fn create_admin_only_temp_dir() -> Result<PathBuf, String> {
        let sddl_w = to_wide(ADMIN_ONLY_SDDL);
        let mut sd: *mut c_void = null_mut();
        // SAFETY: SDDL literal is NUL-terminated; resulting descriptor is freed with LocalFree.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(
                "Не удалось создать защищённый ACL для временной папки задачи.".to_string(),
            );
        }

        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };

        let dir = std::env::temp_dir().join(format!(
            "noctis-task-{}-{}",
            std::process::id(),
            random_hex_128()
        ));
        let dir_w = to_wide(&dir.to_string_lossy());
        // CreateDirectoryW fails if the directory already exists, blocking pre-creation attacks.
        let created = unsafe { CreateDirectoryW(dir_w.as_ptr(), &sa) };
        unsafe { LocalFree(sd) };

        if created == 0 {
            return Err(
                "Не удалось создать защищённую временную папку для XML задачи.".to_string(),
            );
        }
        Ok(dir)
    }

    fn schtasks_path() -> PathBuf {
        let sys_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        sys_root.join("System32").join("schtasks.exe")
    }

    fn current_exe_quoted() -> Result<String, String> {
        let exe = std::env::current_exe()
            .map_err(|e| format!("Не удалось определить путь к Noctis.exe: {e}"))?;
        Ok(format!("\"{}\"", exe.to_string_lossy()))
    }

    pub fn scheduled_task_exists() -> bool {
        Command::new(schtasks_path())
            .args(["/Query", "/TN", SCHEDULED_TASK_NAME])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .is_ok_and(|out| out.status.success())
    }

    fn create_scheduled_task_from_xml(exe: &Path) -> Result<(), String> {
        let user_sid = current_user_sid();
        let xml = build_scheduled_task_xml(exe, user_sid.as_deref());
        // Encode as UTF-16LE with BOM to match `encoding="UTF-16"` expected by schtasks /XML.
        let mut utf16_bytes = Vec::with_capacity(2 + xml.len() * 2);
        utf16_bytes.extend_from_slice(&[0xFF, 0xFE]);
        for u in xml.encode_utf16() {
            utf16_bytes.extend_from_slice(&u.to_le_bytes());
        }

        let tmp_dir = create_admin_only_temp_dir()?;
        let tmp_xml = tmp_dir.join("task.xml");

        let run_result = (|| -> Result<(), String> {
            {
                // Exclusive create_new inside our Admin+SYSTEM-only directory.
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .share_mode(0)
                    .open(&tmp_xml)
                    .map_err(|e| format!("Не удалось создать временный XML задачи: {e}"))?;
                f.write_all(&utf16_bytes)
                    .map_err(|e| format!("Не удалось записать XML задачи: {e}"))?;
                f.sync_all()
                    .map_err(|e| format!("Не удалось сбросить XML задачи на диск: {e}"))?;
            }

            // Hold a read-only handle with FILE_SHARE_READ while schtasks.exe reads the file:
            // blocks any write/rename/delete on both task.xml and its parent directory without
            // causing ERROR_SHARING_VIOLATION for schtasks.exe's read-only open.
            let _read_lock = OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .open(&tmp_xml)
                .map_err(|e| format!("Не удалось заблокировать XML задачи на чтение: {e}"))?;

            let out = Command::new(schtasks_path())
                .args(["/Create", "/TN", SCHEDULED_TASK_NAME, "/XML"])
                .arg(&tmp_xml)
                .arg("/F")
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("Не удалось вызвать schtasks.exe: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "Не удалось создать задачу автозапуска TUN в Планировщике: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            Ok(())
        })();

        let _ = fs::remove_file(&tmp_xml);
        let _ = fs::remove_dir(&tmp_dir);
        run_result
    }

    pub fn delete_scheduled_task(elevated: bool, prompt_uac_if_needed: bool) -> bool {
        if !scheduled_task_exists() {
            return true;
        }
        if elevated {
            let _ = Command::new(schtasks_path())
                .args(["/Delete", "/TN", SCHEDULED_TASK_NAME, "/F"])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            return !scheduled_task_exists();
        }
        if prompt_uac_if_needed {
            let verb_w = to_wide("runas");
            let file_w = to_wide(&schtasks_path().to_string_lossy());
            let params_w = to_wide(&format!("/Delete /TN \"{SCHEDULED_TASK_NAME}\" /F"));
            let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
            sei.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
            sei.fMask = SEE_MASK_NOCLOSEPROCESS;
            sei.lpVerb = verb_w.as_ptr();
            sei.lpFile = file_w.as_ptr();
            sei.lpParameters = params_w.as_ptr();
            sei.nShow = SW_HIDE;
            // SAFETY: pointers in `sei` remain valid for synchronous `ShellExecuteExW`.
            if unsafe { ShellExecuteExW(&mut sei) } != 0 && !sei.hProcess.is_null() {
                unsafe {
                    WaitForSingleObject(sei.hProcess, INFINITE);
                    CloseHandle(sei.hProcess);
                }
            }
        }
        !scheduled_task_exists()
    }

    fn set_hkcu_run(quoted_exe: Option<&str>) -> Result<(), String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu
            .create_subkey(RUN_KEY_PATH)
            .map_err(|e| format!("Не удалось открыть HKCU\\Run: {e}"))?;
        match quoted_exe {
            Some(val) => key
                .set_value(RUN_VALUE_NAME, &val)
                .map_err(|e| format!("Не удалось записать автозапуск в HKCU\\Run: {e}"))?,
            None => {
                let _ = key.delete_value(RUN_VALUE_NAME);
            }
        }
        Ok(())
    }

    /// Synchronizes Windows autostart safely:
    /// - Elevated Scheduled Task (`HighestAvailable`) is ONLY created when `Noctis.exe` is installed
    ///   in a non-user-writable Program Files folder (queried via `SHGetKnownFolderPath`).
    /// - When `allow_uac_delete == false` (background settings save), never pops a surprise UAC;
    ///   instead sets `needs_elevated_task_removal = true` so the UI can explain and ask first.
    pub fn sync_autostart(
        enabled: bool,
        needs_elevated_task: bool,
        is_elevated: bool,
        allow_uac_delete: bool,
    ) -> Result<AutostartSyncOutcome, String> {
        if !enabled {
            set_hkcu_run(None)?;
            if !delete_scheduled_task(is_elevated, allow_uac_delete) {
                return Ok(AutostartSyncOutcome {
                    notice: Some(if allow_uac_delete {
                        "Задача Планировщика «NoctisVPN» не удалена (отменён UAC) — автозапуск от администратора остаётся активным."
                            .to_string()
                    } else {
                        "В Планировщике Windows осталась задача автозапуска «NoctisVPN» от администратора — подтвердите её удаление."
                            .to_string()
                    }),
                    needs_elevated_task_removal: !allow_uac_delete,
                });
            }
            return Ok(AutostartSyncOutcome::default());
        }

        let exe = std::env::current_exe()
            .map_err(|e| format!("Не удалось определить путь к Noctis.exe: {e}"))?;
        let quoted = current_exe_quoted()?;

        if needs_elevated_task {
            if !is_exe_in_protected_install_dir(&exe) {
                set_hkcu_run(Some(&quoted))?;
                let removed = delete_scheduled_task(is_elevated, false);
                return Ok(AutostartSyncOutcome {
                    notice: Some(
                        "Автозапуск записан в HKCU\\Run (с обычным запросом UAC при старте TUN): задача Планировщика с повышенными правами разрешена только при установке в Program Files, чтобы исключить обход UAC."
                            .to_string(),
                    ),
                    needs_elevated_task_removal: !removed,
                });
            }
            if is_elevated {
                create_scheduled_task_from_xml(&exe)?;
                set_hkcu_run(None)?;
                Ok(AutostartSyncOutcome::default())
            } else {
                set_hkcu_run(Some(&quoted))?;
                Ok(AutostartSyncOutcome {
                    notice: Some(
                        "Автозапуск записан в HKCU\\Run. Чтобы автозапуск TUN в Program Files работал без окна UAC, включите его из сессии администратора."
                            .to_string(),
                    ),
                    needs_elevated_task_removal: false,
                })
            }
        } else {
            set_hkcu_run(Some(&quoted))?;
            if !delete_scheduled_task(is_elevated, allow_uac_delete) {
                return Ok(AutostartSyncOutcome {
                    notice: Some(if allow_uac_delete {
                        "Включён обычный автозапуск HKCU\\Run, но старая задача Планировщика «NoctisVPN» не удалена (отменён UAC)."
                            .to_string()
                    } else {
                        "Включён обычный автозапуск HKCU\\Run, но в Планировщике осталась задача «NoctisVPN» от администратора — подтвердите её удаление."
                            .to_string()
                    }),
                    needs_elevated_task_removal: !allow_uac_delete,
                });
            }
            Ok(AutostartSyncOutcome::default())
        }
    }

    /// Explicit user-confirmed deletion of the elevated `"NoctisVPN"` Scheduled Task (prompts UAC if needed).
    pub fn remove_elevated_task_with_uac(is_elevated: bool) -> bool {
        delete_scheduled_task(is_elevated, true)
    }

    /// In Portable mode, verifies stored `HKCU\Run` path on startup and updates it if the folder moved.
    pub fn sync_portable_autostart_on_startup(
        is_portable: bool,
        autostart_enabled: bool,
        _is_elevated: bool,
    ) {
        if !is_portable || !autostart_enabled {
            return;
        }
        let Ok(quoted) = current_exe_quoted() else {
            return;
        };

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(key) = hkcu.open_subkey(RUN_KEY_PATH) {
            if let Ok(existing) = key.get_value::<String, _>(RUN_VALUE_NAME) {
                if existing != quoted {
                    let _ = set_hkcu_run(Some(&quoted));
                }
            }
        }
    }

    /// Invoked by `Noctis.exe --uninstall-cleanup` from NSIS pre-uninstall hook.
    pub fn cleanup_all_autostart_for_uninstall(is_elevated: bool) {
        let _ = set_hkcu_run(None);
        let _ = delete_scheduled_task(is_elevated, true);
    }
}

#[cfg(not(windows))]
mod win {
    use super::AutostartSyncOutcome;

    pub(super) fn protected_program_files_roots() -> Vec<String> {
        vec![
            r"c:\program files".to_string(),
            r"c:\program files (x86)".to_string(),
        ]
    }

    pub fn sync_autostart(
        _enabled: bool,
        _needs_elevated_task: bool,
        _is_elevated: bool,
        _allow_uac_delete: bool,
    ) -> Result<AutostartSyncOutcome, String> {
        Ok(AutostartSyncOutcome::default())
    }

    pub fn remove_elevated_task_with_uac(_is_elevated: bool) -> bool {
        true
    }

    pub fn sync_portable_autostart_on_startup(
        _is_portable: bool,
        _autostart_enabled: bool,
        _is_elevated: bool,
    ) {
    }

    pub fn cleanup_all_autostart_for_uninstall(_is_elevated: bool) {}
}

pub use win::{
    cleanup_all_autostart_for_uninstall, remove_elevated_task_with_uac, sync_autostart,
    sync_portable_autostart_on_startup,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_elevated_task_only_for_program_files_installs() {
        assert!(is_exe_in_protected_install_dir(Path::new(
            r"C:\Program Files\Noctis\noctis.exe"
        )));
        assert!(!is_exe_in_protected_install_dir(Path::new(
            r"C:\Users\Tokeshima\AppData\Local\Noctis\noctis.exe"
        )));
        assert!(!is_exe_in_protected_install_dir(Path::new(
            r"D:\Portable\Noctis\noctis.exe"
        )));
        assert!(!is_exe_in_protected_install_dir(Path::new(
            r"C:\Program Files\..\Users\Tokeshima\noctis.exe"
        )));
    }

    #[test]
    fn scheduled_task_xml_scopes_user_disables_battery_and_72h_limits_and_escapes_path() {
        let xml = build_scheduled_task_xml(
            Path::new(r"C:\Program Files\Noctis & VPN\noctis.exe"),
            Some("S-1-5-21-1000-2000-3000-1001"),
        );
        assert!(xml.contains("<UserId>S-1-5-21-1000-2000-3000-1001</UserId>"));
        // Both <LogonTrigger> and <Principal> must carry the user SID.
        assert_eq!(xml.matches("<UserId>").count(), 2);
        assert!(xml.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
        assert!(xml.contains("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains(r"C:\Program Files\Noctis &amp; VPN\noctis.exe"));
    }

    #[cfg(windows)]
    #[test]
    fn resolves_current_user_sid_and_known_program_files_roots() {
        let sid = win::current_user_sid().expect("Windows token must expose current user SID");
        assert!(sid.starts_with("S-1-5-"), "unexpected SID format: {sid}");
        let roots = win::protected_program_files_roots();
        assert!(!roots.is_empty());
        assert!(roots.iter().any(|r| r.contains("program files")));
    }
}
