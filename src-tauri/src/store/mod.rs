use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub const CURRENT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ServerProfile {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub security: String,
    pub address: String,
    pub port: u16,
    pub meta: String,
    pub ping_ms: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RoutingRule {
    pub id: String,
    pub name: String,
    pub action: String,
    pub enabled: bool,
    pub domains: Vec<String>,
    pub ips: Vec<String>,
    pub processes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RoutingPreset {
    pub id: String,
    pub name: String,
    pub description: String,
    pub builtin: bool,
    pub domain_strategy: String,
    pub default_outbound: String,
    pub rules: Vec<RoutingRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DnsSettings {
    pub remote_dns: String,
    pub direct_dns: String,
    pub fake_ip: bool,
}

impl Default for DnsSettings {
    fn default() -> Self {
        Self {
            remote_dns: "https://1.1.1.1/dns-query".to_string(),
            direct_dns: "77.88.8.8".to_string(),
            fake_ip: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct NoctisSettings {
    pub schema_version: u32,
    pub theme: String,
    pub proxy_mode: String,
    pub socks_port: u16,
    pub http_port: u16,
    pub allow_lan: bool,
    pub mux_enabled: bool,
    pub tls_fragment: bool,
    pub tun_mtu: u32,
    pub tun_name: String,
    pub tun_wfp_block_leak: bool,
    pub tun_auto_elevate: bool,
    pub kill_switch: bool,
    pub autostart: bool,
    pub minimize_to_tray: bool,
    pub auto_check_updates: bool,
    pub debug_mode: bool,
    pub geo_source: String,
    pub active_server_id: Option<String>,
    pub active_preset_id: String,
    pub dns: DnsSettings,
    pub servers: Vec<ServerProfile>,
    pub presets: Vec<RoutingPreset>,
}

impl Default for NoctisSettings {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            theme: "dark".to_string(),
            proxy_mode: "system".to_string(),
            socks_port: 10808,
            http_port: 10809,
            allow_lan: false,
            mux_enabled: false,
            tls_fragment: false,
            tun_mtu: 1500,
            tun_name: "noctis0".to_string(),
            tun_wfp_block_leak: true,
            tun_auto_elevate: false,
            kill_switch: false,
            autostart: false,
            minimize_to_tray: true,
            auto_check_updates: true,
            debug_mode: false,
            geo_source: "v2fly".to_string(),
            active_server_id: None,
            active_preset_id: "bypass-ru".to_string(),
            dns: DnsSettings::default(),
            servers: Vec::new(),
            presets: default_presets(),
        }
    }
}

fn default_presets() -> Vec<RoutingPreset> {
    vec![
        RoutingPreset {
            id: "bypass-ru".to_string(),
            name: "Обход локальных и RU".to_string(),
            description: "Локальная сеть и .ru напрямую, остальное через VPN.".to_string(),
            builtin: true,
            domain_strategy: "IPIfNonMatch".to_string(),
            default_outbound: "proxy".to_string(),
            rules: vec![
                RoutingRule {
                    id: "r-ads".to_string(),
                    name: "Блокировка рекламы".to_string(),
                    action: "block".to_string(),
                    enabled: true,
                    domains: vec!["geosite:category-ads-all".to_string()],
                    ips: vec![],
                    processes: vec![],
                },
                RoutingRule {
                    id: "r-lan".to_string(),
                    name: "Локальная сеть".to_string(),
                    action: "direct".to_string(),
                    enabled: true,
                    domains: vec!["geosite:private".to_string()],
                    ips: vec!["geoip:private".to_string()],
                    processes: vec![],
                },
                RoutingRule {
                    id: "r-ru".to_string(),
                    name: "Прямые RU-домены".to_string(),
                    action: "direct".to_string(),
                    enabled: true,
                    domains: vec!["geosite:category-ru".to_string()],
                    ips: vec!["geoip:ru".to_string()],
                    processes: vec![],
                },
            ],
        },
        RoutingPreset {
            id: "global".to_string(),
            name: "Весь трафик (Global)".to_string(),
            description: "Все подключения идут через выбранный сервер.".to_string(),
            builtin: true,
            domain_strategy: "AsIs".to_string(),
            default_outbound: "proxy".to_string(),
            rules: vec![RoutingRule {
                id: "g-lan".to_string(),
                name: "Локальные адреса LAN".to_string(),
                action: "direct".to_string(),
                enabled: true,
                domains: vec![],
                ips: vec!["geoip:private".to_string()],
                processes: vec![],
            }],
        },
    ]
}

#[derive(Debug, Clone)]
pub struct Store {
    data_dir: PathBuf,
    portable: bool,
}

impl Store {
    /// Detects Portable mode via a sibling `portable` marker next to the executable;
    /// otherwise resolves to `%APPDATA%\Noctis`.
    pub fn resolve() -> Result<Self, String> {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf));
        Self::resolve_with_exe_dir(exe_dir.as_deref())
    }

    pub fn resolve_with_exe_dir(exe_dir: Option<&Path>) -> Result<Self, String> {
        if let Some(dir) = exe_dir {
            if dir.join("portable").exists() {
                let data_dir = dir.join("data");
                fs::create_dir_all(&data_dir).map_err(|e| e.to_string())?;
                return Ok(Self {
                    data_dir,
                    portable: true,
                });
            }
        }

        let base = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .ok_or_else(|| "cannot resolve user config directory".to_string())?;
        let data_dir = base.join("Noctis");
        fs::create_dir_all(&data_dir).map_err(|e| e.to_string())?;
        Ok(Self {
            data_dir,
            portable: false,
        })
    }

    pub fn new_at(data_dir: PathBuf, portable: bool) -> Result<Self, String> {
        fs::create_dir_all(&data_dir).map_err(|e| e.to_string())?;
        Ok(Self { data_dir, portable })
    }

    pub fn is_portable(&self) -> bool {
        self.portable
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn settings_path(&self) -> PathBuf {
        self.data_dir.join("settings.json")
    }

    pub fn load(&self) -> Result<NoctisSettings, String> {
        let path = self.settings_path();
        if !path.exists() {
            let defaults = NoctisSettings::default();
            self.save(&defaults)?;
            return Ok(defaults);
        }
        let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
        let parsed: NoctisSettings = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        Ok(migrate(parsed))
    }

    /// Atomic write: write to temp file, then replace target so crashes never corrupt settings.json.
    pub fn save(&self, settings: &NoctisSettings) -> Result<(), String> {
        let mut normalized = settings.clone();
        normalized.schema_version = CURRENT_SCHEMA_VERSION;
        let payload = serde_json::to_string_pretty(&normalized).map_err(|e| e.to_string())?;
        let target = self.settings_path();
        let tmp = self.data_dir.join("settings.json.tmp");
        fs::write(&tmp, payload).map_err(|e| e.to_string())?;
        // On Windows fs::rename fails if target already exists; remove old file right before rename.
        if target.exists() {
            fs::remove_file(&target).map_err(|e| e.to_string())?;
        }
        fs::rename(&tmp, &target).map_err(|e| e.to_string())
    }
}

fn migrate(mut settings: NoctisSettings) -> NoctisSettings {
    if settings.schema_version == 0 {
        settings.schema_version = CURRENT_SCHEMA_VERSION;
    }
    if settings.presets.is_empty() {
        settings.presets = default_presets();
    }
    settings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("noctis_store_test_{}_{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn saves_and_loads_settings_atomically() {
        let dir = temp_test_dir("roundtrip");
        let store = Store::new_at(dir.clone(), false).unwrap();

        let mut s = store.load().unwrap();
        assert_eq!(s.schema_version, CURRENT_SCHEMA_VERSION);
        assert!(!s.tls_fragment);
        assert_eq!(s.tun_mtu, 1500);

        s.socks_port = 20808;
        s.debug_mode = true;
        store.save(&s).unwrap();

        assert!(!dir.join("settings.json.tmp").exists());
        let reloaded = store.load().unwrap();
        assert_eq!(reloaded.socks_port, 20808);
        assert!(reloaded.debug_mode);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_portable_marker_next_to_exe() {
        let dir = temp_test_dir("portable");
        fs::write(dir.join("portable"), "").unwrap();

        let store = Store::resolve_with_exe_dir(Some(&dir)).unwrap();
        assert!(store.is_portable());
        assert_eq!(store.data_dir(), dir.join("data"));

        let _ = fs::remove_dir_all(&dir);
    }
}
