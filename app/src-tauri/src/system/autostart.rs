use std::path::PathBuf;

pub const RUN_VALUE_NAME: &str = "Noctis";
pub const SCHEDULED_TASK_NAME: &str = "NoctisVPN";

#[cfg(windows)]
mod win {
    use super::*;
    use crate::system::to_wide;
    use std::{mem::size_of, os::windows::process::CommandExt, process::Command, ptr::null_mut};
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

    fn scheduled_task_xml() -> Option<String> {
        let out = Command::new(schtasks_path())
            .args(["/Query", "/TN", SCHEDULED_TASK_NAME, "/XML"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn create_scheduled_task(quoted_exe: &str) -> Result<(), String> {
        let out = Command::new(schtasks_path())
            .args([
                "/Create",
                "/TN",
                SCHEDULED_TASK_NAME,
                "/TR",
                quoted_exe,
                "/SC",
                "ONLOGON",
                "/RL",
                "HIGHEST",
                "/F",
            ])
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
    }

    pub fn delete_scheduled_task_quiet(elevated: bool, prompt_uac_if_needed: bool) {
        if !scheduled_task_exists() {
            return;
        }
        if elevated {
            let _ = Command::new(schtasks_path())
                .args(["/Delete", "/TN", SCHEDULED_TASK_NAME, "/F"])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            return;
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

    /// Synchronizes Windows autostart according to current preferences:
    /// - Disabled -> removes `HKCU\Run` entry and Scheduled Task (when elevated).
    /// - Enabled in TUN / `tun_auto_elevate` -> uses Scheduled Task (`ONLOGON /RL HIGHEST`) if elevated,
    ///   otherwise falls back to `HKCU\Run` and returns a hint that TUN autostart without UAC prompt needs elevation once.
    /// - Enabled in System Proxy / Manual -> writes `HKCU\Run` and removes Scheduled Task.
    pub fn sync_autostart(
        enabled: bool,
        needs_elevated_task: bool,
        is_elevated: bool,
    ) -> Result<Option<String>, String> {
        if !enabled {
            set_hkcu_run(None)?;
            delete_scheduled_task_quiet(is_elevated, false);
            return Ok(None);
        }

        let quoted = current_exe_quoted()?;
        if needs_elevated_task {
            if is_elevated {
                create_scheduled_task(&quoted)?;
                set_hkcu_run(None)?;
                Ok(None)
            } else {
                set_hkcu_run(Some(&quoted))?;
                Ok(Some(
                    "Автозапуск записан в HKCU\\Run. Чтобы автозапуск в режиме TUN работал без окна UAC при входе в Windows, один раз перезапустите Noctis от администратора."
                        .to_string(),
                ))
            }
        } else {
            set_hkcu_run(Some(&quoted))?;
            delete_scheduled_task_quiet(is_elevated, false);
            Ok(None)
        }
    }

    /// In Portable mode, verifies stored autostart paths on startup and updates them if the folder moved.
    pub fn sync_portable_autostart_on_startup(
        is_portable: bool,
        autostart_enabled: bool,
        is_elevated: bool,
    ) {
        if !is_portable || !autostart_enabled {
            return;
        }
        let Ok(quoted) = current_exe_quoted() else {
            return;
        };
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        let raw_exe = exe.to_string_lossy();

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(key) = hkcu.open_subkey(RUN_KEY_PATH) {
            if let Ok(existing) = key.get_value::<String, _>(RUN_VALUE_NAME) {
                if existing != quoted {
                    let _ = set_hkcu_run(Some(&quoted));
                }
            }
        }

        if is_elevated {
            if let Some(xml) = scheduled_task_xml() {
                if !xml.contains(raw_exe.as_ref()) {
                    let _ = create_scheduled_task(&quoted);
                }
            }
        }
    }

    /// Invoked by `Noctis.exe --uninstall-cleanup` from NSIS pre-uninstall hook.
    pub fn cleanup_all_autostart_for_uninstall(is_elevated: bool) {
        let _ = set_hkcu_run(None);
        delete_scheduled_task_quiet(is_elevated, true);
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
