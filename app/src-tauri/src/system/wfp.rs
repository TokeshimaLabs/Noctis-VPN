use std::path::{Path, PathBuf};

#[cfg(windows)]
mod win {
    use super::*;
    use crate::system::to_wide;
    use std::{
        ffi::c_void,
        net::{Ipv4Addr, Ipv6Addr},
        ptr::{null, null_mut},
        thread,
        time::{Duration, Instant},
    };
    use windows_sys::{
        core::GUID,
        Win32::{
            Foundation::{LocalFree, HANDLE},
            NetworkManagement::{
                IpHelper::ConvertInterfaceAliasToLuid,
                Ndis::NET_LUID_LH,
                WindowsFilteringPlatform::{
                    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0,
                    FwpmFreeMemory0, FwpmGetAppIdFromFileName0, FwpmProviderAdd0, FwpmSubLayerAdd0,
                    FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
                    FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_ALE_USER_ID, FWPM_CONDITION_FLAGS,
                    FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_LOCAL_PORT,
                    FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    FWPM_CONDITION_IP_REMOTE_PORT, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                    FWPM_PROVIDER0, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0,
                    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_ACTION_TYPE, FWP_BYTE_BLOB,
                    FWP_BYTE_BLOB_TYPE, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_MATCH_EQUAL,
                    FWP_MATCH_FLAGS_ALL_SET, FWP_SECURITY_DESCRIPTOR_TYPE, FWP_UINT16, FWP_UINT32,
                    FWP_UINT64, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK,
                    FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK,
                },
            },
            Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
        },
    };

    const RPC_C_AUTHN_WINNT: u32 = 10;
    const SDDL_REVISION_1: u32 = 1;
    // Allow only elevated Administrators (BA) and SYSTEM (SY) tokens on the Xray WFP permit so an
    // unprivileged process cannot spawn `C:\Program Files\Noctis\xray.exe` to bypass Kill Switch.
    const ELEVATED_XRAY_SDDL: &str = "D:(A;;CC;;;BA)(A;;CC;;;SY)";
    // Allow only NT AUTHORITY\LOCAL SERVICE (LS) on DHCPv4 svchost permits (Windows `Dhcp` service).
    const DHCP_LOCAL_SERVICE_SDDL: &str = "D:(A;;CC;;;LS)";

    // Dedicated Noctis WFP Provider & SubLayer GUIDs.
    const NOCTIS_WFP_PROVIDER: GUID = GUID::from_u128(0x7e4e83a1_54f2_4d1a_9b6c_2f018c7d9101);
    const NOCTIS_WFP_SUBLAYER: GUID = GUID::from_u128(0x7e4e83a1_54f2_4d1a_9b6c_2f018c7d9102);

    /// Dynamic WFP Kill Switch owned by `Noctis.exe` (`FWPM_SESSION_FLAG_DYNAMIC`).
    /// Survives `xray.exe` crashes (blocking leaks until Xray restarts or user disconnects),
    /// while automatically tearing down in the Windows kernel if `Noctis.exe` itself exits or crashes.
    pub struct WfpKillSwitch {
        engine: HANDLE,
        xray_bin: PathBuf,
        xray_filter_ids: Vec<u64>,
        tun_filter_ids: Vec<u64>,
    }

    // SAFETY: WFP engine handle is thread-safe when synchronized behind XrayManager's mutex.
    unsafe impl Send for WfpKillSwitch {}
    unsafe impl Sync for WfpKillSwitch {}

    impl WfpKillSwitch {
        pub fn activate(xray_bin: &Path, tun_name: &str) -> Result<Self, String> {
            let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
            let mut name_w = to_wide("Noctis Kill Switch");
            session.displayData.name = name_w.as_mut_ptr();
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;

            let mut engine: HANDLE = null_mut();
            // SAFETY: dynamic WFP session opened with WinNT RPC auth.
            let status = unsafe {
                FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut engine)
            };
            if status != 0 || engine.is_null() {
                return Err(format!(
                    "Не удалось открыть WFP для Kill Switch (код 0x{status:08X}, требуются права администратора)."
                ));
            }

            let mut ks = Self {
                engine,
                xray_bin: xray_bin.to_path_buf(),
                xray_filter_ids: Vec::new(),
                tun_filter_ids: Vec::new(),
            };
            ks.setup_base_filters(xray_bin)?;
            ks.refresh_tun_interface(tun_name)?;
            Ok(ks)
        }

        fn with_transaction<T>(
            &mut self,
            f: impl FnOnce(&mut Self) -> Result<T, String>,
        ) -> Result<T, String> {
            let st = unsafe { FwpmTransactionBegin0(self.engine, 0) };
            if st != 0 {
                return Err(format!("FwpmTransactionBegin0 failed: 0x{st:08X}"));
            }
            match f(self) {
                Ok(val) => {
                    let cst = unsafe { FwpmTransactionCommit0(self.engine) };
                    if cst != 0 {
                        unsafe {
                            let _ = FwpmTransactionAbort0(self.engine);
                        }
                        return Err(format!("FwpmTransactionCommit0 failed: 0x{cst:08X}"));
                    }
                    Ok(val)
                }
                Err(err) => {
                    unsafe {
                        let _ = FwpmTransactionAbort0(self.engine);
                    }
                    Err(err)
                }
            }
        }

        fn setup_base_filters(&mut self, xray_bin: &Path) -> Result<(), String> {
            self.with_transaction(|this| this.setup_base_filters_inner(xray_bin))
        }

        fn setup_base_filters_inner(&mut self, xray_bin: &Path) -> Result<(), String> {
            let mut prov_name = to_wide("Noctis VPN");
            let mut provider: FWPM_PROVIDER0 = unsafe { std::mem::zeroed() };
            provider.providerKey = NOCTIS_WFP_PROVIDER;
            provider.displayData.name = prov_name.as_mut_ptr();
            let st = unsafe { FwpmProviderAdd0(self.engine, &provider, null_mut()) };
            if st != 0 {
                return Err(format!("FwpmProviderAdd0 failed: 0x{st:08X}"));
            }

            let mut sub_name = to_wide("Noctis Kill Switch SubLayer");
            let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
            sublayer.subLayerKey = NOCTIS_WFP_SUBLAYER;
            sublayer.displayData.name = sub_name.as_mut_ptr();
            let mut prov_key = NOCTIS_WFP_PROVIDER;
            sublayer.providerKey = &mut prov_key;
            sublayer.weight = 0xFFFF;
            let st = unsafe { FwpmSubLayerAdd0(self.engine, &sublayer, null_mut()) };
            if st != 0 {
                return Err(format!("FwpmSubLayerAdd0 failed: 0x{st:08X}"));
            }

            // 1. Permit all outbound & inbound traffic for elevated xray.exe.
            self.xray_filter_ids = self.add_xray_app_permit(xray_bin)?;

            // 2. Permit loopback on IPv4 & IPv6 (outbound + inbound).
            for layer in [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            ] {
                let mut cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                cond.fieldKey = FWPM_CONDITION_FLAGS;
                cond.matchType = FWP_MATCH_FLAGS_ALL_SET;
                cond.conditionValue.r#type = FWP_UINT32;
                cond.conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
                self.add_filter(
                    layer,
                    "Noctis Permit Loopback",
                    FWP_ACTION_PERMIT,
                    14,
                    &[cond],
                )?;
            }

            // 3. Block outbound DNS (53), DoT (853), mDNS (5353), and LLMNR (5355) outside Xray/Wintun/loopback.
            // Weight 13 sits below xray.exe (15) and Wintun/loopback (14), and above LAN permits (12),
            // preventing DNS/mDNS/LLMNR leaks on the physical LAN when xray.exe crashes.
            for layer in [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ] {
                for port in [53u16, 853u16, 5353u16, 5355u16] {
                    let mut cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                    cond.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
                    cond.matchType = FWP_MATCH_EQUAL;
                    cond.conditionValue.r#type = FWP_UINT16;
                    cond.conditionValue.Anonymous.uint16 = port;
                    self.add_filter(
                        layer,
                        "Noctis Block DNS Leak",
                        FWP_ACTION_BLOCK,
                        13,
                        &[cond],
                    )?;
                }
            }

            // 4. Permit private LAN, link-local, and broadcast IPv4 ranges (outbound + inbound, below DNS block).
            for (ip, mask) in [
                (Ipv4Addr::new(127, 0, 0, 0), Ipv4Addr::new(255, 0, 0, 0)),
                (Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(255, 0, 0, 0)),
                (Ipv4Addr::new(172, 16, 0, 0), Ipv4Addr::new(255, 240, 0, 0)),
                (Ipv4Addr::new(192, 168, 0, 0), Ipv4Addr::new(255, 255, 0, 0)),
                (Ipv4Addr::new(169, 254, 0, 0), Ipv4Addr::new(255, 255, 0, 0)),
                (Ipv4Addr::new(224, 0, 0, 0), Ipv4Addr::new(240, 0, 0, 0)),
                (
                    Ipv4Addr::new(255, 255, 255, 255),
                    Ipv4Addr::new(255, 255, 255, 255),
                ),
            ] {
                for layer in [
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                ] {
                    let mut v4 = FWP_V4_ADDR_AND_MASK {
                        addr: u32::from(ip),
                        mask: u32::from(mask),
                    };
                    let mut cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                    cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                    cond.matchType = FWP_MATCH_EQUAL;
                    cond.conditionValue.r#type = FWP_V4_ADDR_MASK;
                    cond.conditionValue.Anonymous.v4AddrMask = &mut v4;
                    self.add_filter(
                        layer,
                        "Noctis Permit LAN v4",
                        FWP_ACTION_PERMIT,
                        12,
                        &[cond],
                    )?;
                }
            }

            // 5. Permit loopback, ULA, link-local, and multicast IPv6 ranges (outbound + inbound, below DNS block).
            for (ip6, prefix) in [
                (Ipv6Addr::LOCALHOST, 128u8),
                (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
                (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
                (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
            ] {
                for layer in [
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                ] {
                    let mut v6 = FWP_V6_ADDR_AND_MASK {
                        addr: ip6.octets(),
                        prefixLength: prefix,
                    };
                    let mut cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                    cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                    cond.matchType = FWP_MATCH_EQUAL;
                    cond.conditionValue.r#type = FWP_V6_ADDR_MASK;
                    cond.conditionValue.Anonymous.v6AddrMask = &mut v6;
                    self.add_filter(
                        layer,
                        "Noctis Permit LAN v6",
                        FWP_ACTION_PERMIT,
                        12,
                        &[cond],
                    )?;
                }
            }

            // 5b. Explicitly permit DHCPv4 (UDP 68 <-> 67) ONLY for Windows' `svchost.exe`
            // running as `NT AUTHORITY\LOCAL SERVICE` (hosting the `Dhcp` client service) so ISPs
            // with public/CGNAT DHCP servers never lose lease renewals while Kill Switch is active,
            // without allowing user processes or other accounts to leak UDP packets to public IP:67.
            // DHCPv6 uses ff02::1:2 and fe80::/10 which are already covered by IPv6 permits above.
            let svchost_path = crate::system::windows_system_dir().join("svchost.exe");
            let svchost_w = to_wide(&svchost_path.to_string_lossy());
            let mut svchost_blob: *mut FWP_BYTE_BLOB = null_mut();
            let svchost_st =
                unsafe { FwpmGetAppIdFromFileName0(svchost_w.as_ptr(), &mut svchost_blob) };
            let ls_sddl_w = to_wide(DHCP_LOCAL_SERVICE_SDDL);
            let mut ls_sd_ptr: *mut c_void = null_mut();
            let mut ls_sd_len: u32 = 0;
            let ls_sd_ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    ls_sddl_w.as_ptr(),
                    SDDL_REVISION_1,
                    &mut ls_sd_ptr,
                    &mut ls_sd_len,
                )
            };
            if svchost_st == 0
                && !svchost_blob.is_null()
                && ls_sd_ok != 0
                && !ls_sd_ptr.is_null()
                && ls_sd_len > 0
            {
                let mut ls_sd_blob = FWP_BYTE_BLOB {
                    size: ls_sd_len,
                    data: ls_sd_ptr.cast::<u8>(),
                };
                let dhcp_res: Result<(), String> = (|| {
                    for (layer, label) in [
                        (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "Noctis Permit DHCPv4 Out"),
                        (
                            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                            "Noctis Permit DHCPv4 In",
                        ),
                    ] {
                        let mut app_cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                        app_cond.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                        app_cond.matchType = FWP_MATCH_EQUAL;
                        app_cond.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                        app_cond.conditionValue.Anonymous.byteBlob = svchost_blob;

                        let mut user_cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                        user_cond.fieldKey = FWPM_CONDITION_ALE_USER_ID;
                        user_cond.matchType = FWP_MATCH_EQUAL;
                        user_cond.conditionValue.r#type = FWP_SECURITY_DESCRIPTOR_TYPE;
                        user_cond.conditionValue.Anonymous.sd = &mut ls_sd_blob;

                        let mut proto_cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                        proto_cond.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
                        proto_cond.matchType = FWP_MATCH_EQUAL;
                        proto_cond.conditionValue.r#type = FWP_UINT8;
                        proto_cond.conditionValue.Anonymous.uint8 = 17; // IPPROTO_UDP

                        let mut local_cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                        local_cond.fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
                        local_cond.matchType = FWP_MATCH_EQUAL;
                        local_cond.conditionValue.r#type = FWP_UINT16;
                        local_cond.conditionValue.Anonymous.uint16 = 68;

                        let mut remote_cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                        remote_cond.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
                        remote_cond.matchType = FWP_MATCH_EQUAL;
                        remote_cond.conditionValue.r#type = FWP_UINT16;
                        remote_cond.conditionValue.Anonymous.uint16 = 67;

                        self.add_filter(
                            layer,
                            label,
                            FWP_ACTION_PERMIT,
                            12,
                            &[app_cond, user_cond, proto_cond, local_cond, remote_cond],
                        )?;
                    }
                    Ok(())
                })();
                unsafe {
                    FwpmFreeMemory0((&raw mut svchost_blob).cast::<*mut c_void>());
                    LocalFree(ls_sd_ptr);
                }
                dhcp_res?;
            } else {
                if !svchost_blob.is_null() {
                    unsafe { FwpmFreeMemory0((&raw mut svchost_blob).cast::<*mut c_void>()) };
                }
                if !ls_sd_ptr.is_null() {
                    unsafe { LocalFree(ls_sd_ptr) };
                }
                crate::system::logfile::append_log_line(
                    crate::system::now_unix_secs(),
                    "WARN",
                    &format!(
                        "WFP Kill Switch: не удалось добавить разрешение DHCPv4 для svchost.exe (AppID=0x{svchost_st:08X}, SDDL_ok={ls_sd_ok})."
                    ),
                );
            }

            // 6. Block all remaining outbound AND inbound IPv4 & IPv6 traffic outside Xray and Wintun.
            for layer in [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            ] {
                self.add_filter(layer, "Noctis Kill Switch Block", FWP_ACTION_BLOCK, 1, &[])?;
            }

            Ok(())
        }

        fn add_xray_app_permit(&mut self, xray_bin: &Path) -> Result<Vec<u64>, String> {
            let path_w = to_wide(&xray_bin.to_string_lossy());
            let mut app_blob: *mut FWP_BYTE_BLOB = null_mut();
            let st = unsafe { FwpmGetAppIdFromFileName0(path_w.as_ptr(), &mut app_blob) };
            if st != 0 || app_blob.is_null() {
                return Err(format!(
                    "FwpmGetAppIdFromFileName0 failed for {}: 0x{st:08X}",
                    xray_bin.display()
                ));
            }

            let sddl_w = to_wide(ELEVATED_XRAY_SDDL);
            let mut sd_ptr: *mut c_void = null_mut();
            let mut sd_len: u32 = 0;
            let sd_ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl_w.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd_ptr,
                    &mut sd_len,
                )
            };
            if sd_ok == 0 || sd_ptr.is_null() || sd_len == 0 {
                unsafe { FwpmFreeMemory0((&raw mut app_blob).cast::<*mut c_void>()) };
                return Err(format!(
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut sd_blob = FWP_BYTE_BLOB {
                size: sd_len,
                data: sd_ptr.cast::<u8>(),
            };

            let mut added = Vec::with_capacity(4);
            let res = (|| {
                for layer in [
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                ] {
                    let mut app_cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                    app_cond.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                    app_cond.matchType = FWP_MATCH_EQUAL;
                    app_cond.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                    app_cond.conditionValue.Anonymous.byteBlob = app_blob;

                    let mut user_cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                    user_cond.fieldKey = FWPM_CONDITION_ALE_USER_ID;
                    user_cond.matchType = FWP_MATCH_EQUAL;
                    user_cond.conditionValue.r#type = FWP_SECURITY_DESCRIPTOR_TYPE;
                    user_cond.conditionValue.Anonymous.sd = &mut sd_blob;

                    let id = self.add_filter(
                        layer,
                        "Noctis Permit Xray Core",
                        FWP_ACTION_PERMIT,
                        15,
                        &[app_cond, user_cond],
                    )?;
                    added.push(id);
                }
                Ok(())
            })();

            unsafe {
                LocalFree(sd_ptr);
                FwpmFreeMemory0((&raw mut app_blob).cast::<*mut c_void>());
            }
            match res {
                Ok(()) => Ok(added),
                Err(err) => {
                    for id in added {
                        unsafe {
                            let _ = FwpmFilterDeleteById0(self.engine, id);
                        }
                    }
                    Err(err)
                }
            }
        }

        /// Refreshes both `ALE_APP_ID` (when Xray core binary path changed after update/reset)
        /// and the live Wintun interface LUID filter atomically inside a WFP transaction.
        /// In-memory filter IDs and `xray_bin` are updated ONLY after `FwpmTransactionCommit0` succeeds.
        pub fn refresh_for(&mut self, xray_bin: &Path, tun_name: &str) -> Result<(), String> {
            let luid_value = Self::resolve_verified_wintun_luid(tun_name)?;
            let mut next_xray: Option<(Vec<u64>, PathBuf)> = None;
            let mut next_tun_ids: Vec<u64> = Vec::new();
            self.with_transaction(|this| {
                if this.xray_bin != xray_bin {
                    let new_ids = this.add_xray_app_permit(xray_bin)?;
                    for &id in &this.xray_filter_ids {
                        unsafe {
                            let _ = FwpmFilterDeleteById0(this.engine, id);
                        }
                    }
                    next_xray = Some((new_ids, xray_bin.to_path_buf()));
                }
                next_tun_ids = this.replace_tun_interface_filters_inner(luid_value)?;
                Ok(())
            })?;
            if let Some((ids, bin)) = next_xray {
                self.xray_filter_ids = ids;
                self.xray_bin = bin;
            }
            self.tun_filter_ids = next_tun_ids;
            Ok(())
        }

        fn resolve_verified_wintun_luid(tun_name: &str) -> Result<u64, String> {
            let alias_w = to_wide(tun_name);
            let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
            let deadline = Instant::now() + Duration::from_millis(2000);
            let mut resolved = false;
            while Instant::now() < deadline {
                let st = unsafe { ConvertInterfaceAliasToLuid(alias_w.as_ptr(), &mut luid) };
                if st == 0 {
                    resolved = true;
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            if !resolved {
                return Err(format!(
                    "Не найден сетевой интерфейс Wintun «{tun_name}» для Kill Switch."
                ));
            }
            let luid_value: u64 = unsafe { luid.Value };
            if !crate::system::netwatch::is_wintun_interface_luid(luid_value) {
                return Err(format!(
                    "Интерфейс «{tun_name}» не является виртуальным адаптером Wintun — Kill Switch заблокировал разрешение."
                ));
            }
            Ok(luid_value)
        }

        fn replace_tun_interface_filters_inner(
            &mut self,
            mut luid_value: u64,
        ) -> Result<Vec<u64>, String> {
            for &id in &self.tun_filter_ids {
                unsafe {
                    let _ = FwpmFilterDeleteById0(self.engine, id);
                }
            }
            let mut new_ids = Vec::with_capacity(4);
            for layer in [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            ] {
                let mut cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                cond.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
                cond.matchType = FWP_MATCH_EQUAL;
                cond.conditionValue.r#type = FWP_UINT64;
                cond.conditionValue.Anonymous.uint64 = &mut luid_value;
                let id = self.add_filter(
                    layer,
                    "Noctis Permit Wintun Interface",
                    FWP_ACTION_PERMIT,
                    14,
                    &[cond],
                )?;
                new_ids.push(id);
            }
            Ok(new_ids)
        }

        /// Permits traffic routed through the live Wintun interface (`tun_name`).
        /// Retries briefly if Wintun alias registration is still settling right after Xray startup.
        pub fn refresh_tun_interface(&mut self, tun_name: &str) -> Result<(), String> {
            let luid_value = Self::resolve_verified_wintun_luid(tun_name)?;
            let new_ids =
                self.with_transaction(|this| this.replace_tun_interface_filters_inner(luid_value))?;
            self.tun_filter_ids = new_ids;
            Ok(())
        }

        fn add_filter(
            &self,
            layer: GUID,
            name: &str,
            action_type: FWP_ACTION_TYPE,
            weight: u8,
            conditions: &[FWPM_FILTER_CONDITION0],
        ) -> Result<u64, String> {
            let mut name_w = to_wide(name);
            let mut prov_key = NOCTIS_WFP_PROVIDER;
            let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
            filter.displayData.name = name_w.as_mut_ptr();
            filter.providerKey = &mut prov_key;
            filter.layerKey = layer;
            filter.subLayerKey = NOCTIS_WFP_SUBLAYER;
            filter.weight.r#type = FWP_UINT8;
            filter.weight.Anonymous.uint8 = weight;
            filter.action.r#type = action_type;
            if !conditions.is_empty() {
                filter.numFilterConditions = conditions.len() as u32;
                filter.filterCondition = conditions.as_ptr() as *mut FWPM_FILTER_CONDITION0;
            }

            let mut filter_id = 0u64;
            let st = unsafe { FwpmFilterAdd0(self.engine, &filter, null_mut(), &mut filter_id) };
            if st != 0 {
                return Err(format!("FwpmFilterAdd0 ({name}) failed: 0x{st:08X}"));
            }
            Ok(filter_id)
        }
    }

    impl Drop for WfpKillSwitch {
        fn drop(&mut self) {
            if !self.engine.is_null() {
                // Closing the dynamic session handle instantaneously removes all filters/sublayer/provider.
                unsafe {
                    let _ = FwpmEngineClose0(self.engine);
                }
                self.engine = null_mut();
            }
        }
    }
}

#[cfg(not(windows))]
mod win {
    use super::*;

    pub struct WfpKillSwitch;

    impl WfpKillSwitch {
        pub fn activate(_xray_bin: &Path, _tun_name: &str) -> Result<Self, String> {
            Ok(Self)
        }
        pub fn refresh_for(&mut self, _xray_bin: &Path, _tun_name: &str) -> Result<(), String> {
            Ok(())
        }
    }
}

pub use win::WfpKillSwitch;
