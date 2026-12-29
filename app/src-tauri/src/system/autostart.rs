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

const PROTECTED_SIDECARS: &[&str] = &[
    "xray.exe",
    "xray-x86_64-pc-windows-msvc.exe",
    "binaries\\xray-x86_64-pc-windows-msvc.exe",
    "wintun.dll",
    "core-override",
    "core-override\\xray.exe",
    "core-override\\wintun.dll",
];

pub fn is_path_dacl_protected(path: &Path) -> bool {
    win::is_path_dacl_protected(path)
}

/// Returns `true` when `exe` and its parent install directory are owned/writable only by
/// privileged Windows principals (independent of `core-override\*`, so a weakened override ACL
/// can never make a protected install fall back to user-writable `%APPDATA%\Noctis\core`).
pub fn is_exe_base_dacl_protected(exe: &Path) -> bool {
    if !win::is_path_dacl_protected(exe) {
        return false;
    }
    let Some(install_dir) = exe.parent() else {
        return false;
    };
    win::is_path_dacl_protected(install_dir)
}

/// Verifies owner + DACL protection on `exe`, every ancestor directory (up to `stop_root` if
/// provided, otherwise every non-root ancestor), and colocated elevated sidecar binaries.
fn is_exe_tree_dacl_protected(exe: &Path, stop_root: Option<&str>) -> bool {
    if !win::is_path_dacl_protected(exe) {
        return false;
    }
    let Some(install_dir) = exe.parent() else {
        return false;
    };
    for anc in install_dir.ancestors() {
        if stop_root.is_none() && anc.parent().is_none() {
            break;
        }
        if !win::is_path_dacl_protected(anc) {
            return false;
        }
        if stop_root.is_some_and(|root| normalize_win_path(anc) == root) {
            break;
        }
    }
    for sidecar in PROTECTED_SIDECARS {
        let p = install_dir.join(sidecar);
        if p.exists() && !win::is_path_dacl_protected(&p) {
            return false;
        }
    }
    true
}

/// Returns `true` only when `exe` is inside Program Files AND the actual Windows owner + DACL
/// on `exe`, every ancestor directory up to the Program Files root, and colocated `xray.exe` /
/// `wintun.dll` (when present) block write/modify/delete for non-admin principals.
pub fn is_exe_in_protected_install_dir(exe: &Path) -> bool {
    let Some(matched_root) = matching_program_files_root(exe) else {
        return false;
    };
    is_exe_tree_dacl_protected(exe, Some(&matched_root))
}

/// Checks whether elevating `exe` (and writing into `data_dir`) carries local privilege risks:
/// - `exe`, its directory, or colocated `xray.exe`/`wintun.dll` is writable by non-admin users;
/// - `exe`'s folder or `data_dir` (or its parent) is a Windows reparse point (junction/symlink).
///
/// Returns a clear user-facing Russian warning to show BEFORE the UAC prompt, or `None` if safe.
pub fn check_uac_elevation_safety(exe: &Path, data_dir: &Path) -> Option<String> {
    let mut reasons: Vec<&'static str> = Vec::new();

    if has_reparse_point_in_paths(exe, data_dir) {
        reasons.push(
            "папка приложения или хранилища data\\ является символьной ссылкой/junction (повышенный процесс может записать файлы в другую папку)",
        );
    }

    let binaries_protected = is_exe_and_sidecars_dacl_protected(exe);
    if !binaries_protected {
        reasons.push(
            "папка приложения доступна на запись обычным программам без прав администратора (xray.exe/wintun.dll будут запущены от администратора из пользовательской папки)",
        );
    }

    if reasons.is_empty() {
        None
    } else {
        Some(format!(
            "Предупреждение безопасности перед UAC: {}. Для постоянной работы в TUN рекомендуется переустановить Noctis в режиме «для всех пользователей» (Program Files).",
            reasons.join("; ")
        ))
    }
}

pub fn has_reparse_point_in_ancestors(path: &Path) -> bool {
    for anc in path.ancestors() {
        // Stop before the volume root (e.g. `C:\`) which cannot be replaced by an unprivileged user.
        if anc.parent().is_none() {
            break;
        }
        if win::is_reparse_point(anc) {
            return true;
        }
    }
    false
}

/// Checks whether `data_dir`, any of its non-root ancestors, or its runtime subdirectories/files
/// (`geo`, `backups`, `diagnostics`, `settings.json`, `proxy-backup.json`, `noctis.log`) is an
/// NTFS reparse point (including dangling junctions/symlinks).
pub fn has_reparse_point_in_data_dir(data_dir: &Path) -> bool {
    if has_reparse_point_in_ancestors(data_dir) {
        return true;
    }
    for sub in [
        "geo",
        "geo\\geoip.dat",
        "geo\\geosite.dat",
        "geo\\.geo-meta.json",
        "geo\\geoip.dat.prev",
        "geo\\geosite.dat.prev",
        "geo\\geoip.dat.tmp",
        "geo\\geosite.dat.tmp",
        "geo\\.geo-meta.json.tmp",
        "core",
        "core\\xray.exe",
        "core\\wintun.dll",
        "core\\.xray-meta.json",
        "core\\xray.exe.prev",
        "core\\wintun.dll.prev",
        "core\\.xray-meta.json.tmp",
        "backups",
        "diagnostics",
        "settings.json",
        "settings.json.tmp",
        "proxy-backup.json",
        "proxy-backup.json.tmp",
        "noctis.log",
        "noctis.log.1",
    ] {
        let child = data_dir.join(sub);
        // Do NOT gate on `child.exists()`: `exists()` follows the link and returns `false` on
        // dangling junctions, whereas `GetFileAttributesW` inspects the reparse point itself.
        if win::is_reparse_point(&child) {
            return true;
        }
    }
    false
}

fn has_reparse_point_in_paths(exe: &Path, data_dir: &Path) -> bool {
    has_reparse_point_in_ancestors(exe) || has_reparse_point_in_data_dir(data_dir)
}

fn is_exe_and_sidecars_dacl_protected(exe: &Path) -> bool {
    is_exe_tree_dacl_protected(exe, None)
}

fn matching_program_files_root(exe: &Path) -> Option<String> {
    if !exe.is_absolute() || exe.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    let normalized = normalize_win_path(exe);
    win::protected_program_files_roots()
        .into_iter()
        .find(|root| normalized.starts_with(&format!("{root}\\")))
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
    use crate::system::{pwstr_to_string, random_hex_128, to_wide, windows_system_dir};
    use std::{
        ffi::c_void,
        fs::{self, OpenOptions},
        io::Write,
        mem::size_of,
        os::windows::process::CommandExt,
        process::Command,
        ptr::null_mut,
    };
    use windows_sys::{
        core::{GUID, PWSTR},
        Win32::{
            Foundation::{
                CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, HANDLE,
                INVALID_HANDLE_VALUE,
            },
            Security::{
                AclSizeInformation,
                Authorization::{ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT},
                GetAce, GetAclInformation, GetTokenInformation, TokenUser, ACCESS_ALLOWED_ACE,
                ACE_HEADER, ACL, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION,
                OWNER_SECURITY_INFORMATION, TOKEN_QUERY, TOKEN_USER,
            },
            Storage::FileSystem::{
                FindClose, FindFirstFileW, GetFileAttributesW, FILE_ATTRIBUTE_REPARSE_POINT,
                INVALID_FILE_ATTRIBUTES, WIN32_FIND_DATAW,
            },
            System::{
                Com::CoTaskMemFree,
                Threading::{
                    GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, WaitForSingleObject,
                    INFINITE,
                },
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

    use crate::system::CREATE_NO_WINDOW;
    const RUN_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
    const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
    const IO_REPARSE_TAG_NAME_SURROGATE_BIT: u32 = 0x2000_0000;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const INHERIT_ONLY_ACE: u8 = 0x08;
    // Any right allowing file/dir creation, overwrite, attribute/ACL change, rename, or deletion.
    const DANGEROUS_WRITE_MASK: u32 = 0x4000_0000 // GENERIC_WRITE
        | 0x1000_0000 // GENERIC_ALL
        | 0x0001_0000 // DELETE
        | 0x0004_0000 // WRITE_DAC
        | 0x0008_0000 // WRITE_OWNER
        | 0x0000_0002 // FILE_WRITE_DATA / FILE_ADD_FILE
        | 0x0000_0004 // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
        | 0x0000_0010 // FILE_WRITE_EA
        | 0x0000_0040 // FILE_DELETE_CHILD
        | 0x0000_0100; // FILE_WRITE_ATTRIBUTES
    const SID_SYSTEM: &str = "S-1-5-18";
    const SID_ADMINS: &str = "S-1-5-32-544";
    const SID_TRUSTED_INSTALLER: &str =
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    const SID_CREATOR_OWNER: &str = "S-1-3-0";

    unsafe fn sid_to_string(sid: *mut c_void) -> Option<String> {
        if sid.is_null() {
            return None;
        }
        let mut sid_ptr: PWSTR = null_mut();
        if ConvertSidToStringSidW(sid, &mut sid_ptr) == 0 || sid_ptr.is_null() {
            return None;
        }
        let s = pwstr_to_string(sid_ptr);
        LocalFree(sid_ptr.cast::<c_void>());
        (!s.is_empty()).then_some(s)
    }

    fn is_privileged_sid(sid: &str) -> bool {
        matches!(sid, SID_SYSTEM | SID_ADMINS | SID_TRUSTED_INSTALLER)
    }

    /// Returns `true` when `path` is a symlink, junction/mount point, or other name-surrogate
    /// reparse point (allowing non-redirecting cloud placeholder tags like OneDrive Cloud Files).
    pub(super) fn is_reparse_point(path: &Path) -> bool {
        let path_w = to_wide(&path.to_string_lossy());
        // SAFETY: `path_w` is NUL-terminated UTF-16.
        let attrs = unsafe { GetFileAttributesW(path_w.as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
            return false;
        }
        let mut find_data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
        let handle = unsafe { FindFirstFileW(path_w.as_ptr(), &mut find_data) };
        if handle == INVALID_HANDLE_VALUE {
            // Fail closed if the reparse tag cannot be inspected.
            return true;
        }
        unsafe { FindClose(handle) };
        let tag = find_data.dwReserved0;
        tag == IO_REPARSE_TAG_SYMLINK
            || tag == IO_REPARSE_TAG_MOUNT_POINT
            || (tag & IO_REPARSE_TAG_NAME_SURROGATE_BIT) != 0
    }

    /// Verifies the live Windows owner & DACL on `path` using a strict allowlist:
    /// only SYSTEM, Administrators, and TrustedInstaller (plus InheritOnly CREATOR OWNER
    /// inherited from Program Files) may own or hold write/modify/delete rights.
    pub(super) fn is_path_dacl_protected(path: &Path) -> bool {
        let path_w = to_wide(&path.to_string_lossy());
        let mut owner_sid: *mut c_void = null_mut();
        let mut dacl: *mut ACL = null_mut();
        let mut sd: *mut c_void = null_mut();

        // SAFETY: `path_w` is NUL-terminated; returned security descriptor is freed with LocalFree.
        let status = unsafe {
            GetNamedSecurityInfoW(
                path_w.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner_sid,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut sd,
            )
        };
        if status != 0 || sd.is_null() {
            return false;
        }

        let protected = (|| -> bool {
            // A NULL DACL grants Everyone Full Control — always reject.
            if owner_sid.is_null() || dacl.is_null() {
                return false;
            }
            let Some(owner) = (unsafe { sid_to_string(owner_sid) }) else {
                return false;
            };
            if !is_privileged_sid(&owner) {
                return false;
            }

            let mut info: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
            let ok = unsafe {
                GetAclInformation(
                    dacl,
                    (&raw mut info).cast::<c_void>(),
                    size_of::<ACL_SIZE_INFORMATION>() as u32,
                    AclSizeInformation,
                )
            };
            if ok == 0 {
                return false;
            }

            for idx in 0..info.AceCount {
                let mut ace_ptr: *mut c_void = null_mut();
                if unsafe { GetAce(dacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                    return false;
                }
                let header = unsafe { &*(ace_ptr.cast::<ACE_HEADER>()) };
                if header.AceType == ACCESS_DENIED_ACE_TYPE {
                    continue;
                }
                if header.AceType != ACCESS_ALLOWED_ACE_TYPE {
                    // Fail closed on callback/object/unknown ACE types that could grant write access.
                    return false;
                }
                let ace = unsafe { &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>()) };
                if (ace.Mask & DANGEROUS_WRITE_MASK) == 0 {
                    continue;
                }
                let sid_ptr = (&raw const ace.SidStart).cast::<c_void>().cast_mut();
                let Some(sid_str) = (unsafe { sid_to_string(sid_ptr) }) else {
                    return false;
                };
                if is_privileged_sid(&sid_str) {
                    continue;
                }
                // Standard Program Files template ACE (`CREATOR OWNER:(OI)(CI)(IO)(F)`):
                // safe because only privileged SIDs can create objects in this directory.
                if sid_str == SID_CREATOR_OWNER && (header.AceFlags & INHERIT_ONLY_ACE) != 0 {
                    continue;
                }
                return false;
            }
            true
        })();

        unsafe { LocalFree(sd) };
        protected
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
        if (needed as usize) < size_of::<TOKEN_USER>() {
            unsafe { CloseHandle(token) };
            return None;
        }

        // Allocate u64-backed storage so `TOKEN_USER` (8-byte aligned on x64) is always properly aligned.
        let mut buf = vec![0u64; (needed as usize).div_ceil(size_of::<u64>())];
        let buf_bytes = (buf.len() * size_of::<u64>()) as u32;
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast::<c_void>(),
                buf_bytes,
                &mut needed,
            )
        };
        unsafe { CloseHandle(token) };
        if ok == 0 || (needed as usize) < size_of::<TOKEN_USER>() {
            return None;
        }

        // SAFETY: `buf` is 8-byte aligned and holds a valid `TOKEN_USER` populated by `GetTokenInformation`.
        let sid = unsafe { (*(buf.as_ptr().cast::<TOKEN_USER>())).User.Sid };
        let mut sid_ptr: PWSTR = null_mut();
        if unsafe { ConvertSidToStringSidW(sid, &mut sid_ptr) } == 0 || sid_ptr.is_null() {
            return None;
        }
        let sid_str = unsafe { pwstr_to_string(sid_ptr) };
        unsafe { LocalFree(sid_ptr.cast::<c_void>()) };
        (!sid_str.is_empty()).then_some(sid_str)
    }

    fn schtasks_path() -> PathBuf {
        windows_system_dir().join("schtasks.exe")
    }

    fn current_exe_quoted() -> Result<String, String> {
        let exe = std::env::current_exe()
            .map_err(|e| format!("Не удалось определить путь к Noctis.exe: {e}"))?;
        Ok(format!("\"{}\"", exe.to_string_lossy()))
    }

    pub fn scheduled_task_exists() -> bool {
        let query_ok = Command::new(schtasks_path())
            .args(["/Query", "/TN", SCHEDULED_TASK_NAME])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .is_ok_and(|out| out.status.success());
        if query_ok {
            return true;
        }
        // Querying a `HighestAvailable` task non-elevated can fail with Access Denied; probing
        // `%SystemRoot%\System32\Tasks\NoctisVPN` distinguishes Access Denied (exists) from absent.
        let task_file = windows_system_dir().join("Tasks").join(SCHEDULED_TASK_NAME);
        let task_w = to_wide(&task_file.to_string_lossy());
        let attrs = unsafe { GetFileAttributesW(task_w.as_ptr()) };
        if attrs != INVALID_FILE_ATTRIBUTES {
            return true;
        }
        unsafe { GetLastError() == ERROR_ACCESS_DENIED }
    }

    fn create_scheduled_task_from_xml(exe: &Path) -> Result<(), String> {
        if !is_exe_in_protected_install_dir(exe) {
            return Err(
                "Создание задачи Планировщика разрешено только из защищённой папки Program Files."
                    .to_string(),
            );
        }
        let install_dir = exe
            .parent()
            .ok_or_else(|| "Не удалось определить папку установки Noctis.exe.".to_string())?;

        let user_sid = current_user_sid().ok_or_else(|| {
            "Не удалось определить SID текущего пользователя для задачи Планировщика.".to_string()
        })?;
        let xml = build_scheduled_task_xml(exe, Some(&user_sid));
        // Encode as UTF-16LE with BOM to match `encoding="UTF-16"` expected by schtasks /XML.
        let mut utf16_bytes = Vec::with_capacity(2 + xml.len() * 2);
        utf16_bytes.extend_from_slice(&[0xFF, 0xFE]);
        for u in xml.encode_utf16() {
            utf16_bytes.extend_from_slice(&u.to_le_bytes());
        }

        // Write next to Noctis.exe inside Program Files (non-user-writable, non-renamable):
        // closes all TOCTOU windows without %TEMP% ACL tricks or file-handle sharing conflicts.
        let tmp_xml = install_dir.join(format!(
            "noctis-task-{}-{}.xml",
            std::process::id(),
            random_hex_128()
        ));

        let run_result = (|| -> Result<(), String> {
            {
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp_xml)
                    .map_err(|e| format!("Не удалось создать временный XML задачи: {e}"))?;
                f.write_all(&utf16_bytes)
                    .map_err(|e| format!("Не удалось записать XML задачи: {e}"))?;
                f.sync_all()
                    .map_err(|e| format!("Не удалось сбросить XML задачи на диск: {e}"))?;
            }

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
                let mut exit_code: u32 = 1;
                unsafe {
                    WaitForSingleObject(sei.hProcess, INFINITE);
                    GetExitCodeProcess(sei.hProcess, &mut exit_code);
                    CloseHandle(sei.hProcess);
                }
                if exit_code == 0 {
                    return true;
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
            } else if scheduled_task_exists() {
                // Keep the existing elevated Scheduled Task without duplicating it into HKCU\Run.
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

    /// Verifies an existing `HKCU\Run` entry on startup and updates its path if the Portable
    /// folder moved or the user migrated from Portable / Per-User to Program Files.
    pub fn sync_portable_autostart_on_startup(_is_portable: bool, autostart_enabled: bool) {
        if !autostart_enabled {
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

    /// Removes any leftover `noctis-task-*.xml` files next to `Noctis.exe` (e.g. after a crash).
    /// Only runs inside a DACL-protected Program Files install directory where those files are created.
    pub fn cleanup_stale_task_xml_files() {
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        if !super::is_exe_in_protected_install_dir(&exe) {
            return;
        }
        let Some(dir) = exe.parent() else {
            return;
        };
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.starts_with("noctis-task-") && s.ends_with(".xml") {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    /// Invoked by `Noctis.exe --uninstall-cleanup` from NSIS pre-uninstall hook.
    pub fn cleanup_all_autostart_for_uninstall(is_elevated: bool) {
        let _ = set_hkcu_run(None);
        let _ = delete_scheduled_task(is_elevated, true);
        cleanup_stale_task_xml_files();
    }
}

#[cfg(not(windows))]
mod win {
    use super::AutostartSyncOutcome;
    use std::path::Path;

    pub(super) fn protected_program_files_roots() -> Vec<String> {
        vec![
            r"c:\program files".to_string(),
            r"c:\program files (x86)".to_string(),
        ]
    }

    pub(super) fn is_path_dacl_protected(_path: &Path) -> bool {
        true
    }

    pub(super) fn is_reparse_point(_path: &Path) -> bool {
        false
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

    pub fn sync_portable_autostart_on_startup(_is_portable: bool, _autostart_enabled: bool) {}

    pub fn cleanup_stale_task_xml_files() {}

    pub fn cleanup_all_autostart_for_uninstall(_is_elevated: bool) {}
}

pub use win::{
    cleanup_all_autostart_for_uninstall, cleanup_stale_task_xml_files,
    remove_elevated_task_with_uac, sync_autostart, sync_portable_autostart_on_startup,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_elevated_task_only_for_program_files_installs() {
        assert!(
            matching_program_files_root(Path::new(r"C:\Program Files\Noctis\noctis.exe")).is_some()
        );
        assert!(matching_program_files_root(Path::new(
            r"C:\Users\Tokeshima\AppData\Local\Noctis\noctis.exe"
        ))
        .is_none());
        assert!(matching_program_files_root(Path::new(r"D:\Portable\Noctis\noctis.exe")).is_none());
        assert!(matching_program_files_root(Path::new(
            r"C:\Program Files\..\Users\Tokeshima\noctis.exe"
        ))
        .is_none());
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

    #[cfg(windows)]
    #[test]
    fn verifies_real_windows_dacl_protection_and_rejects_user_writable_dirs() {
        assert!(win::is_path_dacl_protected(Path::new(r"C:\Program Files")));
        assert!(win::is_path_dacl_protected(Path::new(
            r"C:\Windows\System32\cmd.exe"
        )));
        // User-writable %TEMP% must never pass the ACL check.
        assert!(!win::is_path_dacl_protected(&std::env::temp_dir()));
        // Non-existent path inside Program Files must fail closed.
        assert!(!is_exe_in_protected_install_dir(Path::new(
            r"C:\Program Files\Noctis-NonExistent-Test\noctis.exe"
        )));
        // Relaxed Program Files subfolder (e.g. Steam with Users:FullControl) must be rejected if present.
        let steam_dir = Path::new(r"C:\Program Files (x86)\Steam");
        if steam_dir.exists() {
            assert!(!win::is_path_dacl_protected(steam_dir));
        }
        // User-writable folder triggers a UAC safety warning; protected System32 binary does not.
        let tmp_dir = std::env::temp_dir();
        assert!(check_uac_elevation_safety(&tmp_dir.join("noctis.exe"), &tmp_dir).is_some());
        assert!(
            check_uac_elevation_safety(Path::new(r"C:\Windows\System32\cmd.exe"), &tmp_dir)
                .is_none()
        );
    }

    #[cfg(windows)]
    #[test]
    fn detects_windows_junction_in_data_dir_and_geo_subdir() {
        use std::{fs, process::Command};

        let root = std::env::temp_dir().join(format!(
            "noctis_junction_test_{}_{}",
            std::process::id(),
            crate::system::now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&root);
        let data = root.join("data");
        let target = root.join("target_dir");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&target).unwrap();

        assert!(!has_reparse_point_in_data_dir(&data));

        let geo_junction = data.join("geo");
        let status = Command::new(crate::system::windows_system_dir().join("cmd.exe"))
            .args([
                "/C",
                "mklink",
                "/J",
                &geo_junction.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .status()
            .expect("cmd mklink /J");
        assert!(status.success(), "failed to create test NTFS junction");

        assert!(has_reparse_point_in_data_dir(&data));

        let _ = fs::remove_dir(&geo_junction);
        let _ = fs::remove_dir_all(&root);
    }
}
