use std::path::{Component, Path, PathBuf};

pub const RUN_VALUE_NAME: &str = "Noctis";
pub const SCHEDULED_TASK_NAME: &str = "NoctisVPN";

/// Returns `true` only when `exe` sits inside a non-user-writable Windows Program Files directory.
/// Creating a `/RL HIGHEST` scheduled task pointing at a user-writable folder (`%LOCALAPPDATA%` or
/// Portable) would allow any unprivileged process to hijack elevation without UAC.
pub fn is_exe_in_protected_install_dir(exe: &Path) -> bool {
    // Reject relative paths or traversal segments (`..`).
    if !exe.is_absolute() || exe.components().any(|c| matches!(c, Component::ParentDir)) {
        return false;
    }
    let normalized = exe
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();

    let mut roots: Vec<String> = Vec::new();
    for var in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"] {
        if let Some(val) = std::env::var_os(var) {
            let s = val
                .to_string_lossy()
                .replace('/', "\\")
                .to_ascii_lowercase();
            let trimmed = s.trim_end_matches('\\').to_string();
            if !trimmed.is_empty() && !roots.contains(&trimmed) {
                roots.push(trimmed);
            }
        }
    }
    if roots.is_empty() {
        roots.push(r"c:\program files".to_string());
        roots.push(r"c:\program files (x86)".to_string());
    }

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

/// Builds a Task Scheduler 1.2 XML definition that works on laptops (battery allowed,
/// no termination on AC unplug, no 72-hour execution timeout).
pub fn build_scheduled_task_xml(exe_path: &Path) -> String {
    let cmd = xml_escape(&exe_path.to_string_lossy());
    let work_dir = exe_path
        .parent()
        .map(|p| xml_escape(&p.to_string_lossy()))
        .unwrap_or_default();

    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Noctis VPN elevated logon autostart for TUN mode</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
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
        fs::{self, File},
        io::Write,
        mem::size_of,
        os::windows::process::CommandExt,
        process::Command,
        ptr::null_mut,
    };
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{WaitForSingleObject, INFINITE},
        UI::{
            Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW},
            WindowsAndMessaging::SW_HIDE,
        },
    };
    use winreg::{enums::HKEY_CURRENT_USER, RegKey};

    const RUN_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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
        let xml = build_scheduled_task_xml(exe);
        // Encode as UTF-16LE with BOM to match `encoding="UTF-16"` expected by schtasks /XML.
        let mut utf16_bytes = Vec::with_capacity(2 + xml.len() * 2);
        utf16_bytes.extend_from_slice(&[0xFF, 0xFE]);
        for u in xml.encode_utf16() {
            utf16_bytes.extend_from_slice(&u.to_le_bytes());
        }

        let tmp_xml = std::env::temp_dir().join(format!("noctis-task-{}.xml", std::process::id()));
        {
            let mut f = File::create(&tmp_xml)
                .map_err(|e| format!("Не удалось создать временный XML задачи: {e}"))?;
            f.write_all(&utf16_bytes)
                .map_err(|e| format!("Не удалось записать XML задачи: {e}"))?;
        }

        let out = Command::new(schtasks_path())
            .args(["/Create", "/TN", SCHEDULED_TASK_NAME, "/XML"])
            .arg(&tmp_xml)
            .arg("/F")
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let _ = fs::remove_file(&tmp_xml);

        let out = out.map_err(|e| format!("Не удалось вызвать schtasks.exe: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "Не удалось создать задачу автозапуска TUN в Планировщике: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(())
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
            let _ = null_mut::<u8>();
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
    ///   in a non-user-writable Program Files folder (preventing silent UAC bypass).
    /// - For user-folder (`%LOCALAPPDATA%`) and Portable installs, uses `HKCU\Run` (+ normal UAC on TUN logon).
    /// - When turning autostart off or leaving TUN, requests UAC if an elevated task still exists.
    pub fn sync_autostart(
        enabled: bool,
        needs_elevated_task: bool,
        is_elevated: bool,
    ) -> Result<Option<String>, String> {
        if !enabled {
            set_hkcu_run(None)?;
            if !delete_scheduled_task(is_elevated, true) {
                return Ok(Some(
                    "Задача Планировщика «NoctisVPN» не удалена (отменён UAC) — автозапуск от администратора остаётся активным."
                        .to_string(),
                ));
            }
            return Ok(None);
        }

        let exe = std::env::current_exe()
            .map_err(|e| format!("Не удалось определить путь к Noctis.exe: {e}"))?;
        let quoted = current_exe_quoted()?;

        if needs_elevated_task {
            if !is_exe_in_protected_install_dir(&exe) {
                set_hkcu_run(Some(&quoted))?;
                let _ = delete_scheduled_task(is_elevated, false);
                return Ok(Some(
                    "Автозапуск записан в HKCU\\Run (с обычным запросом UAC при старте TUN): задача Планировщика с повышенными правами разрешена только при установке в Program Files, чтобы исключить обход UAC."
                        .to_string(),
                ));
            }
            if is_elevated {
                create_scheduled_task_from_xml(&exe)?;
                set_hkcu_run(None)?;
                Ok(None)
            } else {
                set_hkcu_run(Some(&quoted))?;
                Ok(Some(
                    "Автозапуск записан в HKCU\\Run. Чтобы автозапуск TUN в Program Files работал без окна UAC, включите его из сессии администратора."
                        .to_string(),
                ))
            }
        } else {
            set_hkcu_run(Some(&quoted))?;
            if !delete_scheduled_task(is_elevated, true) {
                return Ok(Some(
                    "Включён обычный автозапуск HKCU\\Run, но старая задача Планировщика «NoctisVPN» не удалена (отменён UAC)."
                        .to_string(),
                ));
            }
            Ok(None)
        }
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
    pub fn sync_autostart(
        _enabled: bool,
        _needs_elevated_task: bool,
        _is_elevated: bool,
    ) -> Result<Option<String>, String> {
        Ok(None)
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
    cleanup_all_autostart_for_uninstall, sync_autostart, sync_portable_autostart_on_startup,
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
    fn scheduled_task_xml_disables_battery_and_72h_limits_and_escapes_path() {
        let xml = build_scheduled_task_xml(Path::new(r"C:\Program Files\Noctis & VPN\noctis.exe"));
        assert!(xml.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
        assert!(xml.contains("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains(r"C:\Program Files\Noctis &amp; VPN\noctis.exe"));
    }
}
