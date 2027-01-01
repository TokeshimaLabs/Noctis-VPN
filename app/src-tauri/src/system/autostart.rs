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

fn has_runasadmin_token(flags: &str) -> bool {
    flags
        .split_whitespace()
        .any(|tok| tok.eq_ignore_ascii_case("RUNASADMIN"))
}

const APPCOMPAT_LAYERS_PATH: &str =
    r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers";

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
            Globalization::{MultiByteToWideChar, CP_OEMCP},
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

    fn user_task_name() -> String {
        match current_user_sid() {
            Some(sid) if !sid.is_empty() => format!("{SCHEDULED_TASK_NAME}-{sid}"),
            _ => SCHEDULED_TASK_NAME.to_string(),
        }
    }

    static AUTOSTART_SYNC_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Extracts `<Principal ...>...</Principal>` sections from Task Scheduler XML and checks
    /// whether the principal's `<UserId>` matches `sid` (ignoring `<LogonTrigger><UserId>`).
    pub(super) fn xml_principal_matches_sid(xml: &str, sid: &str) -> bool {
        let lower = xml.to_ascii_lowercase();
        let expected_uid = format!("<userid>{}</userid>", sid.to_ascii_lowercase());
        let mut rest = lower.as_str();
        while let Some(start) = rest.find("<principal") {
            let after_tag = &rest[start + "<principal".len()..];
            // Skip `<principals>` wrapper; match `<principal>` or `<principal ...>`.
            let is_principal_elem = after_tag
                .chars()
                .next()
                .is_some_and(|c| c == '>' || c.is_ascii_whitespace());
            if !is_principal_elem {
                rest = after_tag;
                continue;
            }
            let Some(end) = after_tag.find("</principal>") else {
                break;
            };
            let block = &after_tag[..end];
            if block.contains(&expected_uid) {
                return true;
            }
            rest = &after_tag[end + "</principal>".len()..];
        }
        false
    }

    pub(super) fn xml_command_matches_exe(xml: &str, exe: &Path) -> bool {
        let lower = xml.to_ascii_lowercase();
        let expected_cmd = format!(
            "<command>{}</command>",
            xml_escape(&exe.to_string_lossy()).to_ascii_lowercase()
        );
        lower.contains(&expected_cmd)
    }

    fn xml_command_inside_dir(xml: &str, dir: &Path) -> bool {
        let lower = xml.to_ascii_lowercase();
        let Some(start) = lower.find("<command>") else {
            return false;
        };
        let rest = &lower[start + "<command>".len()..];
        let Some(end) = rest.find("</command>") else {
            return false;
        };
        let cmd_raw = rest[..end]
            .trim()
            .trim_matches('"')
            .replace("&amp;", "&")
            .replace("&apos;", "'")
            .replace("&quot;", "\"")
            .replace("&lt;", "<")
            .replace("&gt;", ">");
        let cmd_norm = normalize_win_path(Path::new(&cmd_raw));
        let dir_norm = normalize_win_path(dir);
        !dir_norm.is_empty()
            && (cmd_norm == dir_norm
                || cmd_norm
                    .strip_prefix(&dir_norm)
                    .is_some_and(|tail| tail.starts_with('\\')))
    }

    /// Decodes Task Scheduler XML bytes: supports UTF-16LE/BE BOM (native `System32\Tasks`
    /// files), UTF-8 BOM, and OEM codepage output from `schtasks.exe /Query /XML` (e.g. CP866).
    pub(super) fn decode_task_xml_bytes(bytes: &[u8]) -> String {
        if bytes.starts_with(&[0xFF, 0xFE]) {
            let units: Vec<u16> = bytes[2..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .collect();
            return String::from_utf16_lossy(&units);
        }
        if bytes.starts_with(&[0xFE, 0xFF]) {
            let units: Vec<u16> = bytes[2..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_be_bytes(c))
                .collect();
            return String::from_utf16_lossy(&units);
        }
        if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            return String::from_utf8_lossy(&bytes[3..]).into_owned();
        }
        if !bytes.is_empty() && bytes.len() <= i32::MAX as usize {
            let needed = unsafe {
                MultiByteToWideChar(
                    CP_OEMCP,
                    0,
                    bytes.as_ptr(),
                    bytes.len() as i32,
                    null_mut(),
                    0,
                )
            };
            if needed > 0 {
                let mut wide = vec![0u16; needed as usize];
                let written = unsafe {
                    MultiByteToWideChar(
                        CP_OEMCP,
                        0,
                        bytes.as_ptr(),
                        bytes.len() as i32,
                        wide.as_mut_ptr(),
                        needed,
                    )
                };
                if written > 0 {
                    wide.truncate(written as usize);
                    return String::from_utf16_lossy(&wide);
                }
            }
        }
        String::from_utf8_lossy(bytes).into_owned()
    }

    fn query_task_xml(name: &str) -> Option<String> {
        const MAX_TASK_XML_BYTES: u64 = 256 * 1024;
        // Fast, lossless path: read `%SystemRoot%\System32\Tasks\<name>` directly (UTF-16LE XML),
        // ONLY if the file is DACL-protected (owned by Administrators/SYSTEM, rejecting spoofed
        // files dropped by unprivileged users into `System32\Tasks`) and within 256 KB.
        if !name.is_empty() && !name.contains(['\\', '/', ':']) && !name.contains("..") {
            let task_file = windows_system_dir().join("Tasks").join(name);
            let is_trusted_file = fs::metadata(&task_file)
                .ok()
                .is_some_and(|m| m.is_file() && m.len() > 0 && m.len() <= MAX_TASK_XML_BYTES)
                && is_path_dacl_protected(&task_file);
            if is_trusted_file {
                if let Ok(raw) = fs::read(&task_file) {
                    if !raw.is_empty() && (raw.len() as u64) <= MAX_TASK_XML_BYTES {
                        return Some(decode_task_xml_bytes(&raw));
                    }
                }
            }
        }
        let out = Command::new(schtasks_path())
            .args(["/Query", "/TN", name, "/XML"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| decode_task_xml_bytes(&out.stdout))
    }

    fn task_file_exists_or_denied(name: &str) -> bool {
        let task_file = windows_system_dir().join("Tasks").join(name);
        let task_w = to_wide(&task_file.to_string_lossy());
        let attrs = unsafe { GetFileAttributesW(task_w.as_ptr()) };
        if attrs != INVALID_FILE_ATTRIBUTES {
            // Reject spoofed user-owned files dropped into `System32\Tasks`.
            return is_path_dacl_protected(&task_file);
        }
        unsafe { GetLastError() == ERROR_ACCESS_DENIED }
    }

    fn task_exists_by_name(name: &str) -> bool {
        let query_ok = Command::new(schtasks_path())
            .args(["/Query", "/TN", name])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .is_ok_and(|out| out.status.success());
        if query_ok {
            return true;
        }
        // Querying a `HighestAvailable` task non-elevated can fail with Access Denied; probing
        // `%SystemRoot%\System32\Tasks\<name>` distinguishes Access Denied (exists) from absent.
        task_file_exists_or_denied(name)
    }

    /// Verifies that the task named `name` actually belongs to the current user's SID in
    /// `<Principal>` and launches `exe` (prevents trusting another user's task or a stale path).
    fn task_matches_current_user_and_exe(name: &str, exe: &Path) -> bool {
        let Some(sid) = current_user_sid() else {
            return false;
        };
        let Some(xml) = query_task_xml(name) else {
            return false;
        };
        xml_principal_matches_sid(&xml, &sid) && xml_command_matches_exe(&xml, exe)
    }

    /// Checks whether the legacy global `NoctisVPN` task exists AND belongs strictly to the
    /// current user's SID in `<Principal><UserId>`. Returns `false` if absent, unreadable,
    /// or owned by another user — works both elevated and non-elevated for the user's own task.
    fn legacy_task_owned_by_current_user() -> bool {
        let Some(sid) = current_user_sid() else {
            return false;
        };
        let Some(xml) = query_task_xml(SCHEDULED_TASK_NAME) else {
            return false;
        };
        xml_principal_matches_sid(&xml, &sid)
    }

    /// Returns `true` ONLY when a task XML was actually read AND verified to belong to the
    /// current user's `<Principal><UserId>` AND launch `exe`. Never trusts an unreadable task
    /// by name alone so another local user cannot spoof `NoctisVPN-<victim_sid>` to suppress `HKCU\Run`.
    fn verified_user_task_exists(exe: &Path) -> bool {
        let per_user = user_task_name();
        if task_matches_current_user_and_exe(&per_user, exe) {
            return true;
        }
        per_user != SCHEDULED_TASK_NAME
            && task_matches_current_user_and_exe(SCHEDULED_TASK_NAME, exe)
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
        let task_name = user_task_name();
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
                .args(["/Create", "/TN", &task_name, "/XML"])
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
            // Migrate away from any legacy global `NoctisVPN` task owned by this user (even if it
            // still pointed at an old pre-migration exe path).
            if task_name != SCHEDULED_TASK_NAME && legacy_task_owned_by_current_user() {
                let _ = Command::new(schtasks_path())
                    .args(["/Delete", "/TN", SCHEDULED_TASK_NAME, "/F"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .status();
            }
            Ok(())
        })();

        let _ = fs::remove_file(&tmp_xml);
        run_result
    }

    fn run_elevated_uac_sync(exe: &Path, params: &str) -> bool {
        let verb_w = to_wide("runas");
        let file_w = to_wide(&exe.to_string_lossy());
        let params_w = to_wide(params);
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
            return exit_code == 0;
        }
        false
    }

    fn delete_task_by_name(name: &str, elevated: bool, prompt_uac_if_needed: bool) -> bool {
        if !task_exists_by_name(name) {
            return true;
        }
        if elevated {
            let _ = Command::new(schtasks_path())
                .args(["/Delete", "/TN", name, "/F"])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            return !task_exists_by_name(name);
        }
        if prompt_uac_if_needed
            && run_elevated_uac_sync(&schtasks_path(), &format!("/Delete /TN \"{name}\" /F"))
        {
            return true;
        }
        !task_exists_by_name(name)
    }

    pub fn delete_scheduled_task(elevated: bool, prompt_uac_if_needed: bool) -> bool {
        let per_user = user_task_name();
        let mut to_delete: Vec<String> = Vec::new();
        if task_exists_by_name(&per_user) {
            to_delete.push(per_user.clone());
        }
        if per_user != SCHEDULED_TASK_NAME && legacy_task_owned_by_current_user() {
            to_delete.push(SCHEDULED_TASK_NAME.to_string());
        }
        if to_delete.is_empty() {
            return true;
        }
        if elevated {
            return to_delete
                .iter()
                .all(|name| delete_task_by_name(name, true, false));
        }
        if !prompt_uac_if_needed {
            return false;
        }
        if to_delete.len() == 1 {
            return delete_task_by_name(&to_delete[0], false, true);
        }
        // Delete both per-user and owned legacy tasks in ONE UAC prompt.
        let safe_names = to_delete.iter().all(|n| {
            !n.is_empty()
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
        if safe_names {
            let sch = schtasks_path();
            let sch_str = sch.to_string_lossy();
            let cmdline = to_delete
                .iter()
                .map(|n| format!("\"{sch_str}\" /Delete /TN \"{n}\" /F"))
                .collect::<Vec<_>>()
                .join(" & ");
            let _ = run_elevated_uac_sync(
                &windows_system_dir().join("cmd.exe"),
                &format!("/C \"{cmdline}\""),
            );
        }
        to_delete.iter().all(|n| {
            if n == SCHEDULED_TASK_NAME {
                !legacy_task_owned_by_current_user()
            } else {
                !task_exists_by_name(n)
            }
        })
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
        read_latest_prefs: impl FnOnce() -> (bool, bool),
        is_elevated: bool,
        allow_uac_delete: bool,
    ) -> Result<AutostartSyncOutcome, String> {
        let _lock = AUTOSTART_SYNC_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (enabled, needs_elevated_task) = read_latest_prefs();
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
            } else if verified_user_task_exists(&exe) {
                // Keep the verified elevated Scheduled Task without duplicating it into HKCU\Run.
                set_hkcu_run(None)?;
                Ok(AutostartSyncOutcome::default())
            } else {
                set_hkcu_run(Some(&quoted))?;
                let mut notice = "Автозапуск записан в HKCU\\Run. Чтобы автозапуск TUN в Program Files работал без окна UAC, включите его из сессии администратора.".to_string();
                if has_runasadmin_compat_flag(&exe) {
                    notice.push_str(" Внимание: в свойствах Noctis.exe стоит галочка «Запускать от имени администратора» — Windows пропустит HKCU\\Run при загрузке, пока не создана задача Планировщика.");
                }
                Ok(AutostartSyncOutcome {
                    notice: Some(notice),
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
            let notice = has_runasadmin_compat_flag(&exe).then(|| {
                "Автозапуск записан в HKCU\\Run, но в свойствах Noctis.exe включена галочка «Запускать от имени администратора» — Windows молча пропустит такой автозапуск при старте ПК. Снимите эту галочку в Свойствах → Совместимость."
                    .to_string()
            });
            Ok(AutostartSyncOutcome {
                notice,
                needs_elevated_task_removal: false,
            })
        }
    }

    /// Explicit user-confirmed deletion of the elevated `"NoctisVPN"` Scheduled Task (prompts UAC if needed).
    /// Re-reads live settings under `AUTOSTART_SYNC_LOCK` so a stale confirmation modal never
    /// deletes a task after the user re-enabled elevated TUN autostart.
    pub fn remove_elevated_task_with_uac(
        read_latest_prefs: impl FnOnce() -> (bool, bool),
        is_elevated: bool,
    ) -> bool {
        let _lock = AUTOSTART_SYNC_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (enabled, needs_elevated_task) = read_latest_prefs();
        if enabled && needs_elevated_task {
            return true;
        }
        delete_scheduled_task(is_elevated, true)
    }

    fn has_runasadmin_compat_flag(exe: &Path) -> bool {
        let target = normalize_win_path(exe);
        for root in [HKEY_CURRENT_USER, winreg::enums::HKEY_LOCAL_MACHINE] {
            let Ok(key) = RegKey::predef(root).open_subkey(APPCOMPAT_LAYERS_PATH) else {
                continue;
            };
            for (name, _) in key.enum_values().flatten() {
                if normalize_win_path(Path::new(&name)) == target {
                    if let Ok(flags) = key.get_value::<String, _>(&name) {
                        if has_runasadmin_token(&flags) {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    /// Synchronizes autostart on app startup:
    /// - When running elevated from DACL-protected Program Files with TUN/auto-elevate + autostart
    ///   enabled, automatically upgrades any legacy `HKCU\Run` entry (e.g. after migrating from
    ///   Portable or Per-User) into the elevated `NoctisVPN` Scheduled Task.
    /// - Otherwise refreshes an existing `HKCU\Run` path if the executable moved and warns if
    ///   Windows' `RUNASADMIN` compatibility flag would make Explorer silently skip `HKCU\Run`.
    pub fn sync_autostart_on_startup(
        read_latest_prefs: impl FnOnce() -> (bool, bool),
        is_elevated: bool,
    ) -> Option<String> {
        let _lock = AUTOSTART_SYNC_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (autostart_enabled, needs_elevated_task) = read_latest_prefs();
        // If autostart was disabled (or switched out of TUN) in a previous non-elevated session
        // and the elevated Scheduled Task was left behind, clean it up once we have elevation.
        if !autostart_enabled || !needs_elevated_task {
            if is_elevated
                && (task_exists_by_name(&user_task_name()) || legacy_task_owned_by_current_user())
            {
                let _ = delete_scheduled_task(true, false);
            }
            if !autostart_enabled {
                return None;
            }
        }
        let Ok(exe) = std::env::current_exe() else {
            return None;
        };

        if needs_elevated_task && is_elevated && super::is_exe_in_protected_install_dir(&exe) {
            let task_name = user_task_name();
            let valid = task_matches_current_user_and_exe(&task_name, &exe);
            if !valid {
                if let Err(err) = create_scheduled_task_from_xml(&exe) {
                    return Some(err);
                }
            } else if task_name != SCHEDULED_TASK_NAME && legacy_task_owned_by_current_user() {
                let _ = Command::new(schtasks_path())
                    .args(["/Delete", "/TN", SCHEDULED_TASK_NAME, "/F"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .status();
            }
            let _ = set_hkcu_run(None);
            return None;
        }

        let Ok(quoted) = current_exe_quoted() else {
            return None;
        };
        let mut has_hkcu_run = false;
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(key) = hkcu.open_subkey(RUN_KEY_PATH) {
            if let Ok(existing) = key.get_value::<String, _>(RUN_VALUE_NAME) {
                has_hkcu_run = true;
                if existing != quoted {
                    let _ = set_hkcu_run(Some(&quoted));
                }
            }
        }

        if has_hkcu_run && has_runasadmin_compat_flag(&exe) && !verified_user_task_exists(&exe) {
            return Some(
                "Автозапуск через HKCU\\Run пропускается Windows, так как в свойствах Noctis.exe включена галочка «Запускать от имени администратора». Снимите её или запустите Noctis из Program Files от администратора для создания задачи Планировщика «NoctisVPN»."
                    .to_string(),
            );
        }
        None
    }

    /// Removes stale `noctis-task-*.xml` files next to `Noctis.exe` (e.g. after a crash).
    /// Serialized with `AUTOSTART_SYNC_LOCK`, skips current-PID files, and ignores fresh files
    /// unless `force_all` is set (used only during uninstall).
    fn cleanup_task_xml_files_inner(force_all: bool) {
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
        let own_prefix = format!("noctis-task-{}-", std::process::id());
        let cutoff = std::time::SystemTime::now()
            .checked_sub(std::time::Duration::from_secs(5 * 60))
            .unwrap_or(std::time::UNIX_EPOCH);
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if !(s.starts_with("noctis-task-") && s.ends_with(".xml")) {
                continue;
            }
            if !force_all {
                if s.starts_with(&own_prefix) {
                    continue;
                }
                let is_stale = entry
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .is_some_and(|mtime| mtime <= cutoff);
                if !is_stale {
                    continue;
                }
            }
            let _ = fs::remove_file(entry.path());
        }
    }

    pub fn cleanup_stale_task_xml_files() {
        let _lock = AUTOSTART_SYNC_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cleanup_task_xml_files_inner(false);
    }

    /// Invoked by `Noctis.exe --uninstall-cleanup` from NSIS pre-uninstall hook.
    /// When elevated, removes ALL `\NoctisVPN*` tasks whose `<Command>` points inside this
    /// install directory (covering every user profile and over-the-shoulder UAC uninstalls).
    pub fn cleanup_all_autostart_for_uninstall(is_elevated: bool) {
        let _lock = AUTOSTART_SYNC_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _ = set_hkcu_run(None);
        let _ = delete_scheduled_task(is_elevated, true);
        if is_elevated {
            if let Some(install_dir) = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(Path::to_path_buf))
            {
                let tasks_dir = windows_system_dir().join("Tasks");
                if let Ok(entries) = fs::read_dir(&tasks_dir) {
                    for entry in entries.flatten() {
                        let name = entry.file_name();
                        let s = name.to_string_lossy();
                        if !s
                            .to_ascii_lowercase()
                            .starts_with(&SCHEDULED_TASK_NAME.to_ascii_lowercase())
                        {
                            continue;
                        }
                        if let Some(xml) = query_task_xml(&s) {
                            if xml_command_inside_dir(&xml, &install_dir) {
                                let _ = Command::new(schtasks_path())
                                    .args(["/Delete", "/TN", &s, "/F"])
                                    .creation_flags(CREATE_NO_WINDOW)
                                    .status();
                            }
                        }
                    }
                }
            }
        }
        cleanup_task_xml_files_inner(true);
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
        _read_latest_prefs: impl FnOnce() -> (bool, bool),
        _is_elevated: bool,
        _allow_uac_delete: bool,
    ) -> Result<AutostartSyncOutcome, String> {
        Ok(AutostartSyncOutcome::default())
    }

    pub fn remove_elevated_task_with_uac(
        _read_latest_prefs: impl FnOnce() -> (bool, bool),
        _is_elevated: bool,
    ) -> bool {
        true
    }

    pub fn sync_autostart_on_startup(
        _read_latest_prefs: impl FnOnce() -> (bool, bool),
        _is_elevated: bool,
    ) -> Option<String> {
        None
    }

    pub fn cleanup_stale_task_xml_files() {}

    pub fn cleanup_all_autostart_for_uninstall(_is_elevated: bool) {}
}

pub use win::{
    cleanup_all_autostart_for_uninstall, cleanup_stale_task_xml_files,
    remove_elevated_task_with_uac, sync_autostart, sync_autostart_on_startup,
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

        #[cfg(windows)]
        {
            assert!(win::xml_principal_matches_sid(
                &xml,
                "S-1-5-21-1000-2000-3000-1001"
            ));
            // `<UserId>` inside `<LogonTrigger>` alone must NOT satisfy Principal ownership.
            let spoofed_trigger = r#"<Task><Triggers><LogonTrigger><UserId>S-1-5-21-1000-2000-3000-1001</UserId></LogonTrigger></Triggers><Principals><Principal id="Author"><UserId>S-1-5-21-9999-9999-9999-1002</UserId></Principal></Principals></Task>"#;
            assert!(!win::xml_principal_matches_sid(
                spoofed_trigger,
                "S-1-5-21-1000-2000-3000-1001"
            ));
            // UTF-16LE BOM Task Scheduler file with Cyrillic install path must decode losslessly.
            let cyr_xml = build_scheduled_task_xml(
                Path::new(r"C:\Program Files\Ноктис\noctis.exe"),
                Some("S-1-5-21-1000-2000-3000-1001"),
            );
            let mut utf16 = vec![0xFF, 0xFE];
            for u in cyr_xml.encode_utf16() {
                utf16.extend_from_slice(&u.to_le_bytes());
            }
            let decoded = win::decode_task_xml_bytes(&utf16);
            assert!(win::xml_command_matches_exe(
                &decoded,
                Path::new(r"C:\Program Files\Ноктис\noctis.exe")
            ));
        }
    }

    #[test]
    fn detects_runasadmin_compat_flag_tokens() {
        assert!(has_runasadmin_token("~ RUNASADMIN"));
        assert!(has_runasadmin_token("~ HIGHDPIAWARE runasadmin WIN8RTM"));
        assert!(!has_runasadmin_token("~ PERPROCESSSYSTEMDPIFORCEOFF"));
        assert!(!has_runasadmin_token("~ NOTRUNASADMIN"));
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
