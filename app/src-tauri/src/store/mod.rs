use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

pub const CURRENT_SCHEMA_VERSION: u32 = 5;

/// Stored server. `outbound` and `raw_uri` hold credentials and stay on the Rust side during
/// normal UI rendering (the WebView receives [`ServerView`]); `raw_uri` / reconstructed URI is
/// returned to the WebView only on explicit user action (Copy link / QR-code export).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct ServerProfile {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub security: String,
    pub transport: String,
    pub address: String,
    pub port: u16,
    /// Last Real Delay in ms (session-only, never persisted to avoid DPAPI re-encryption on ping).
    #[serde(default, skip_serializing)]
    pub ping_ms: Option<i32>,
    pub subscription_id: Option<String>,
    pub allow_insecure: bool,
    /// Original imported URI (`vless://`, `vmess://`, `trojan://`, `ss://`) for lossless export;
    /// encrypted with DPAPI in Installer mode alongside `outbound`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_uri: Option<String>,
    pub outbound: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ServerView {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub security: String,
    pub transport: String,
    pub address: String,
    pub port: u16,
    pub ping_ms: Option<i32>,
    pub subscription_id: Option<String>,
    pub allow_insecure: bool,
}

impl From<&ServerProfile> for ServerView {
    fn from(s: &ServerProfile) -> Self {
        let insecure = s.allow_insecure
            || s.outbound
                .pointer("/streamSettings/tlsSettings/allowInsecure")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        Self {
            id: s.id.clone(),
            name: s.name.clone(),
            protocol: s.protocol.clone(),
            security: s.security.clone(),
            transport: s.transport.clone(),
            address: s.address.clone(),
            port: s.port,
            ping_ms: s.ping_ms,
            subscription_id: s.subscription_id.clone(),
            allow_insecure: insecure,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    /// Contains the access token, so it stays on the Rust side (see [`SubscriptionView`]).
    pub url: String,
    pub via_tunnel: bool,
    /// Optional custom HTTP User-Agent for fetching this subscription (empty = default `Noctis/<version>`).
    #[serde(default)]
    pub user_agent: String,
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    pub expire: Option<u64>,
    pub update_interval_hours: Option<u32>,
    pub updated_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionView {
    pub id: String,
    pub name: String,
    pub host: String,
    pub via_tunnel: bool,
    pub user_agent: String,
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    pub expire: Option<u64>,
    pub update_interval_hours: Option<u32>,
    pub updated_at: Option<u64>,
}

impl From<&Subscription> for SubscriptionView {
    fn from(s: &Subscription) -> Self {
        let host = url::Url::parse(&s.url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_default();
        Self {
            id: s.id.clone(),
            name: s.name.clone(),
            host,
            via_tunnel: s.via_tunnel,
            user_agent: s.user_agent.clone(),
            upload: s.upload,
            download: s.download,
            total: s.total,
            expire: s.expire,
            update_interval_hours: s.update_interval_hours,
            updated_at: s.updated_at,
        }
    }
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
            remote_dns: "1.1.1.1".to_string(),
            direct_dns: "77.88.8.8".to_string(),
            fake_ip: true,
        }
    }
}

/// Everything the UI may edit directly. Servers and subscriptions are changed only
/// through dedicated backend commands so a stale UI copy can never overwrite them.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Preferences {
    pub theme: String,
    pub proxy_mode: String,
    pub socks_port: u16,
    pub http_port: u16,
    pub allow_lan: bool,
    pub lan_user: String,
    pub lan_pass: String,
    pub mux_enabled: bool,
    pub tls_fragment: bool,
    pub tun_mtu: u32,
    pub tun_name: String,
    pub tun_wfp_block_leak: bool,
    pub tun_auto_elevate: bool,
    pub kill_switch: bool,
    pub autostart: bool,
    pub auto_connect_on_start: bool,
    pub auto_reconnect_network: bool,
    pub auto_failover: bool,
    pub auto_update_subscriptions: bool,
    pub auto_update_geo: bool,
    pub minimize_to_tray: bool,
    pub auto_check_updates: bool,
    pub debug_mode: bool,
    pub geo_source: String,
    pub active_preset_id: String,
    pub dns: DnsSettings,
    pub presets: Vec<RoutingPreset>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct NoctisSettings {
    pub schema_version: u32,
    #[serde(flatten)]
    pub prefs: Preferences,
    pub active_server_id: Option<String>,
    pub servers: Vec<ServerProfile>,
    pub subscriptions: Vec<Subscription>,
}

impl Default for NoctisSettings {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            prefs: Preferences::default(),
            active_server_id: None,
            servers: Vec::new(),
            subscriptions: Vec::new(),
        }
    }
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            theme: "dark".to_string(),
            proxy_mode: "system".to_string(),
            socks_port: 10808,
            http_port: 10809,
            allow_lan: false,
            lan_user: String::new(),
            lan_pass: String::new(),
            mux_enabled: false,
            tls_fragment: false,
            tun_mtu: 1500,
            tun_name: "noctis0".to_string(),
            tun_wfp_block_leak: true,
            tun_auto_elevate: false,
            kill_switch: false,
            autostart: false,
            auto_connect_on_start: false,
            auto_reconnect_network: true,
            auto_failover: false,
            auto_update_subscriptions: true,
            auto_update_geo: true,
            minimize_to_tray: true,
            auto_check_updates: true,
            debug_mode: false,
            geo_source: "v2fly".to_string(),
            active_preset_id: "bypass-ru".to_string(),
            dns: DnsSettings::default(),
            presets: default_presets(),
        }
    }
}

impl Preferences {
    pub fn active_preset(&self) -> Option<&RoutingPreset> {
        self.presets
            .iter()
            .find(|p| p.id == self.active_preset_id)
            .or_else(|| self.presets.first())
    }

    pub fn has_lan_auth(&self) -> bool {
        self.allow_lan && !self.lan_user.trim().is_empty() && !self.lan_pass.is_empty()
    }

    pub fn local_socks5_proxy_url(&self) -> String {
        let auth = self
            .has_lan_auth()
            .then_some((self.lan_user.trim(), self.lan_pass.as_str()));
        crate::system::format_local_socks5_url(self.socks_port, auth)
    }

    pub fn local_http_proxy_url(&self) -> String {
        let auth = self
            .has_lan_auth()
            .then_some((self.lan_user.trim(), self.lan_pass.as_str()));
        crate::system::format_local_http_url(self.http_port, auth)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.socks_port == 0 {
            return Err("SOCKS5 порт должен быть в диапазоне 1–65535.".to_string());
        }
        if self.http_port == 0 {
            return Err("HTTP порт должен быть в диапазоне 1–65535.".to_string());
        }
        if self.socks_port == self.http_port {
            return Err("SOCKS5 и HTTP порты не могут совпадать.".to_string());
        }
        if !(576..=65535).contains(&self.tun_mtu) {
            return Err("MTU должен быть в диапазоне 576–65535.".to_string());
        }
        let name = self.tun_name.trim();
        if name.is_empty()
            || name.len() > 32
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(
                "Имя адаптера TUN должно содержать 1–32 символа (латиница, цифры, '-' или '_')."
                    .to_string(),
            );
        }
        if !matches!(self.theme.as_str(), "dark" | "light" | "system") {
            return Err("Некорректное значение темы.".to_string());
        }
        if !matches!(self.proxy_mode.as_str(), "system" | "tun" | "manual") {
            return Err("Некорректный режим прокси.".to_string());
        }
        if !matches!(self.geo_source.as_str(), "v2fly" | "ru-blocked") {
            return Err("Некорректный источник geo-баз.".to_string());
        }
        if self.presets.is_empty() {
            return Err("Список пресетов маршрутизации не может быть пустым.".to_string());
        }
        let has_user = !self.lan_user.trim().is_empty();
        let has_pass = !self.lan_pass.is_empty();
        if has_user != has_pass {
            return Err(
                "Для авторизации LAN заполните оба поля (логин и пароль) либо оставьте оба пустыми."
                    .to_string(),
            );
        }
        if self.lan_user.trim().len() > 255 || self.lan_pass.len() > 255 {
            return Err(
                "Логин и пароль LAN не должны превышать 255 байт (ограничение SOCKS5 RFC 1929)."
                    .to_string(),
            );
        }
        if self.presets.len() > 64 {
            return Err("Слишком много пресетов маршрутизации (максимум 64).".to_string());
        }
        if self.presets.iter().any(|p| p.rules.len() > 2000) {
            return Err("Слишком много правил в одном пресете (максимум 2000).".to_string());
        }
        if self.lan_pass.starts_with("dpapi:") {
            return Err(
                "Пароль LAN не может начинаться со служебного префикса «dpapi:».".to_string(),
            );
        }
        for (label, value) in [
            ("Remote DNS", &self.dns.remote_dns),
            ("Direct DNS", &self.dns.direct_dns),
        ] {
            if crate::xray::config::dns_host(value).is_none() {
                return Err(format!("{label}: укажите IP, хост или https://-адрес DoH."));
            }
        }
        for preset in &self.presets {
            if !matches!(
                preset.domain_strategy.as_str(),
                "AsIs" | "IPIfNonMatch" | "IPOnDemand"
            ) || !matches!(preset.default_outbound.as_str(), "proxy" | "direct")
            {
                return Err(format!("Некорректные параметры пресета «{}».", preset.name));
            }
            if preset
                .rules
                .iter()
                .any(|r| !matches!(r.action.as_str(), "proxy" | "direct" | "block"))
            {
                return Err(format!(
                    "Некорректное действие в пресете «{}».",
                    preset.name
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct LoadOutcome {
    pub settings: NoctisSettings,
    pub warning: Option<String>,
    pub read_only: bool,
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
    /// In-memory `SHA-256(plaintext) -> dpapi:v1:...` ciphertext cache so saving unchanged
    /// secrets across large subscriptions avoids hundreds of `CryptProtectData` Win32 calls.
    dpapi_cache: Arc<Mutex<HashMap<[u8; 32], String>>>,
}

/// Resolves the standard per-user roaming data directory (`%APPDATA%\Noctis`).
pub fn default_roaming_data_dir() -> Result<PathBuf, String> {
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .ok_or_else(|| "cannot resolve user config directory".to_string())?;
    Ok(base.join("Noctis"))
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
        // Do NOT create `data_dir` here: elevated startup checks NTFS reparse points first.
        if let Some(dir) = exe_dir {
            if dir.join("portable").exists() {
                return Ok(Self {
                    data_dir: dir.join("data"),
                    portable: true,
                    dpapi_cache: Arc::new(Mutex::new(HashMap::new())),
                });
            }
        }

        Ok(Self {
            data_dir: default_roaming_data_dir()?,
            portable: false,
            dpapi_cache: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub fn ensure_data_dir(&self) -> Result<(), String> {
        fs::create_dir_all(&self.data_dir).map_err(|e| e.to_string())
    }

    pub fn new_at(data_dir: PathBuf, portable: bool) -> Result<Self, String> {
        fs::create_dir_all(&data_dir).map_err(|e| e.to_string())?;
        Ok(Self {
            data_dir,
            portable,
            dpapi_cache: Arc::new(Mutex::new(HashMap::new())),
        })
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

    #[cfg(test)]
    pub fn load_with_recovery(&self) -> LoadOutcome {
        self.load_with_recovery_opts(false)
    }

    /// Loads settings; when `force_read_only` is `true` (e.g. elevated launch with an NTFS
    /// junction in `data_dir`), never creates, writes, migrates, or renames any file on disk.
    pub fn load_with_recovery_opts(&self, force_read_only: bool) -> LoadOutcome {
        let path = self.settings_path();
        if !path.exists() {
            let defaults = NoctisSettings::default();
            if force_read_only {
                return LoadOutcome {
                    settings: defaults,
                    warning: None,
                    read_only: true,
                };
            }
            let warning = self
                .save(&defaults)
                .err()
                .map(|e| format!("Не удалось создать settings.json: {e}"));
            return LoadOutcome {
                settings: defaults,
                warning,
                read_only: false,
            };
        }

        let raw = match fs::read_to_string(&path) {
            Ok(content) => content,
            Err(err) => {
                return LoadOutcome {
                    settings: NoctisSettings::default(),
                    warning: Some(format!(
                        "Не удалось прочитать settings.json ({err}). Сохранение заблокировано, чтобы не перезаписать исходный файл."
                    )),
                    read_only: true,
                };
            }
        };

        // Strip UTF-8 BOM (e.g. after editing in older Windows Notepad).
        let text = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);

        // Check schemaVersion before typed parse so downgrades never lose newer fields.
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(text) {
            if let Some(ver) = value.get("schemaVersion").and_then(|v| v.as_u64()) {
                if ver > u64::from(CURRENT_SCHEMA_VERSION) {
                    let mut settings =
                        serde_json::from_value::<NoctisSettings>(value).unwrap_or_default();
                    let warning = match decrypt_settings_secrets(&mut settings, None) {
                        Ok(()) => {
                            sanitize_loaded_settings(&mut settings);
                            format!(
                                "Файл settings.json создан более новой версией Noctis (schema v{ver}). Сохранение заблокировано, чтобы не потерять новые настройки — обновите приложение."
                            )
                        }
                        Err(dpapi_err) => {
                            settings = NoctisSettings::default();
                            format!(
                                "Файл settings.json создан более новой версией Noctis (schema v{ver}), и не удалось расшифровать секреты ({dpapi_err}). Сохранение заблокировано — обновите приложение."
                            )
                        }
                    };
                    return LoadOutcome {
                        settings,
                        warning: Some(warning),
                        read_only: true,
                    };
                }
            }
        }

        match serde_json::from_str::<NoctisSettings>(text) {
            Ok(mut parsed) => {
                let needs_dpapi_migration = !self.portable
                    && (parsed.schema_version < CURRENT_SCHEMA_VERSION
                        || has_unencrypted_secrets(&parsed));
                if let Err(dpapi_err) =
                    decrypt_settings_secrets(&mut parsed, Some(&self.dpapi_cache))
                {
                    return LoadOutcome {
                        settings: NoctisSettings::default(),
                        warning: Some(format!(
                            "{dpapi_err} Сохранение заблокировано, чтобы не перезаписать исходный файл."
                        )),
                        read_only: true,
                    };
                }
                let migrated = migrate(parsed);
                let mut warning = None;
                if needs_dpapi_migration && !force_read_only {
                    if let Err(save_err) = self.save(&migrated) {
                        warning = Some(format!(
                            "Не удалось автоматически зашифровать settings.json (DPAPI): {save_err}"
                        ));
                    }
                }
                LoadOutcome {
                    settings: migrated,
                    warning,
                    read_only: force_read_only,
                }
            }
            Err(err) => {
                if force_read_only {
                    return LoadOutcome {
                        settings: NoctisSettings::default(),
                        warning: Some(format!(
                            "Ошибка чтения settings.json ({err}). Загружены настройки по умолчанию (режим только для чтения)."
                        )),
                        read_only: true,
                    };
                }
                let ts = crate::system::now_unix_secs();
                let backup_name = format!("settings.json.corrupt-{ts}");
                let backup_path = self.data_dir.join(&backup_name);
                let (backup_note, read_only) = match fs::rename(&path, &backup_path) {
                    Ok(()) => (
                        format!("Повреждённый файл сохранён как {backup_name}."),
                        false,
                    ),
                    Err(rename_err) => (
                        format!(
                            "Не удалось сохранить копию повреждённого файла ({rename_err}); сохранение заблокировано."
                        ),
                        true,
                    ),
                };
                LoadOutcome {
                    settings: NoctisSettings::default(),
                    warning: Some(format!(
                        "Ошибка чтения settings.json ({err}). {backup_note} Загружены настройки по умолчанию."
                    )),
                    read_only,
                }
            }
        }
    }

    /// Truly atomic write: write + flush/sync_all to `.tmp`, then replace via `fs::rename`
    /// (which uses MoveFileExW + MOVEFILE_REPLACE_EXISTING on Windows).
    /// In Installer mode (`!portable`), encrypts sensitive fields (`outbound`, `lan_pass`,
    /// subscription `url`) with Windows DPAPI (current-user scope). Portable keeps plaintext
    /// so the folder remains movable across PCs.
    pub fn save(&self, settings: &NoctisSettings) -> Result<(), String> {
        if crate::system::is_elevated()
            && crate::system::autostart::has_reparse_point_in_data_dir(&self.data_dir)
        {
            return Err(
                "Сохранение настроек заблокировано: обнаружена символьная ссылка/junction при запуске от администратора."
                    .to_string(),
            );
        }
        settings.prefs.validate()?;
        fs::create_dir_all(&self.data_dir).map_err(|e| e.to_string())?;
        let mut normalized = settings.clone();
        normalized.schema_version = CURRENT_SCHEMA_VERSION;
        normalized.prefs.tun_name = normalized.prefs.tun_name.trim().to_string();
        normalized.prefs.lan_user = normalized.prefs.lan_user.trim().to_string();

        if !self.portable {
            encrypt_settings_secrets(&mut normalized, &self.dpapi_cache)?;
        }

        let payload = serde_json::to_string_pretty(&normalized).map_err(|e| e.to_string())?;
        crate::system::write_file_atomic_checked(
            &self.data_dir,
            "settings.json",
            payload.as_bytes(),
        )?;
        Ok(())
    }
}

/// Tracks a Portable -> Installer (`%APPDATA%\Noctis`) migration so cancelling UAC can cleanly
/// restore any pre-existing roaming settings and remove newly written files.
pub struct PortableMigrationGuard {
    roaming_dir: PathBuf,
    backup_path: Option<PathBuf>,
    copied_geo_files: Vec<PathBuf>,
}

impl PortableMigrationGuard {
    pub fn backup_file(&self) -> Option<&Path> {
        self.backup_path.as_deref()
    }

    /// Reverts the migration when UAC is cancelled or the installer fails to launch.
    pub fn rollback(self) {
        if crate::system::autostart::has_reparse_point_in_data_dir(&self.roaming_dir) {
            return;
        }
        let settings_dst = self.roaming_dir.join("settings.json");
        if let Some(bak) = self.backup_path {
            let _ = fs::rename(&bak, &settings_dst);
        } else {
            let _ = fs::remove_file(&settings_dst);
        }
        for p in self.copied_geo_files {
            let _ = fs::remove_file(p);
        }
    }
}

/// Copies current Portable settings into `roaming_dir` (`%APPDATA%\Noctis`) with Windows DPAPI
/// encryption, backing up any pre-existing `settings.json` first, and migrates custom geo files
/// if the destination doesn't already have them.
pub fn migrate_portable_data_to_roaming(
    settings: &NoctisSettings,
    portable_data_dir: &Path,
    roaming_dir: &Path,
) -> Result<PortableMigrationGuard, String> {
    if crate::system::autostart::has_reparse_point_in_data_dir(roaming_dir) {
        return Err(
            "Перенос настроек заблокирован: в папке %APPDATA%\\Noctis обнаружена символьная ссылка или NTFS junction."
                .to_string(),
        );
    }
    fs::create_dir_all(roaming_dir)
        .map_err(|e| format!("Не удалось создать папку %APPDATA%\\Noctis: {e}"))?;

    let existing_settings = roaming_dir.join("settings.json");
    let backup_path = if existing_settings.exists() {
        let raw = fs::read(&existing_settings)
            .map_err(|e| format!("Не удалось прочитать существующий settings.json: {e}"))?;
        let ts = crate::system::now_unix_secs();
        let bak_name = format!("settings.json.pre-migrate-{ts}.bak");
        let bak_path = crate::system::write_file_atomic_checked(roaming_dir, &bak_name, &raw)?;
        Some(bak_path)
    } else {
        None
    };

    let target_store = Store::new_at(roaming_dir.to_path_buf(), false)?;
    if let Err(err) = target_store.save(settings) {
        if let Some(ref bak) = backup_path {
            let _ = fs::remove_file(bak);
        }
        return Err(format!(
            "Не удалось сохранить настройки в %APPDATA%\\Noctis: {err}"
        ));
    }

    let mut copied_geo_files = Vec::new();
    let src_geo = portable_data_dir.join("geo");
    let dst_geo = roaming_dir.join("geo");
    if src_geo.exists()
        && !crate::system::autostart::has_reparse_point_in_ancestors(&src_geo)
        && !crate::system::autostart::has_reparse_point_in_ancestors(&dst_geo)
        && fs::create_dir_all(&dst_geo).is_ok()
    {
        for name in ["geoip.dat", "geosite.dat", ".geo-meta.json"] {
            let src = src_geo.join(name);
            let dst = dst_geo.join(name);
            if src.exists()
                && !dst.exists()
                && !crate::system::autostart::has_reparse_point_in_ancestors(&src)
            {
                if let Ok(bytes) = fs::read(&src) {
                    if let Ok(written) =
                        crate::system::write_file_atomic_checked(&dst_geo, name, &bytes)
                    {
                        copied_geo_files.push(written);
                    }
                }
            }
        }
    }

    Ok(PortableMigrationGuard {
        roaming_dir: roaming_dir.to_path_buf(),
        backup_path,
        copied_geo_files,
    })
}

fn has_unencrypted_secrets(settings: &NoctisSettings) -> bool {
    use crate::system::dpapi::is_encrypted;

    if !settings.prefs.lan_pass.is_empty() && !is_encrypted(&settings.prefs.lan_pass) {
        return true;
    }
    if settings
        .subscriptions
        .iter()
        .any(|sub| !sub.url.is_empty() && !is_encrypted(&sub.url))
    {
        return true;
    }
    settings.servers.iter().any(|srv| {
        (!srv.outbound.is_null() && !srv.outbound.as_str().is_some_and(is_encrypted))
            || srv
                .raw_uri
                .as_deref()
                .is_some_and(|u| !u.is_empty() && !is_encrypted(u))
    })
}

const MAX_DPAPI_CACHE_ENTRIES: usize = 8192;

fn sha256_key(plain: &str) -> [u8; 32] {
    let digest = Sha256::digest(plain.as_bytes());
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    key
}

fn encrypt_cached(
    plain: &str,
    cache: &Mutex<HashMap<[u8; 32], String>>,
    used_keys: &mut HashSet<[u8; 32]>,
    cap: usize,
) -> Result<String, String> {
    use crate::system::dpapi::encrypt_string;
    let key = sha256_key(plain);
    used_keys.insert(key);
    if let Some(hit) = cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
        .cloned()
    {
        return Ok(hit);
    }
    let encrypted = encrypt_string(plain)?;
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= cap {
        guard.clear();
    }
    guard.insert(key, encrypted.clone());
    Ok(encrypted)
}

fn encrypt_settings_secrets(
    settings: &mut NoctisSettings,
    cache: &Mutex<HashMap<[u8; 32], String>>,
) -> Result<(), String> {
    use crate::system::dpapi::is_encrypted;
    let mut used_keys = HashSet::new();
    let needed = settings.servers.len() * 2 + settings.subscriptions.len() + 2;
    let cap = MAX_DPAPI_CACHE_ENTRIES.max(needed.saturating_mul(2));

    if !settings.prefs.lan_pass.is_empty() && !is_encrypted(&settings.prefs.lan_pass) {
        settings.prefs.lan_pass =
            encrypt_cached(&settings.prefs.lan_pass, cache, &mut used_keys, cap)?;
    }
    for sub in &mut settings.subscriptions {
        if !sub.url.is_empty() && !is_encrypted(&sub.url) {
            sub.url = encrypt_cached(&sub.url, cache, &mut used_keys, cap)?;
        }
    }
    for srv in &mut settings.servers {
        if let Some(ref mut uri) = srv.raw_uri {
            if !uri.is_empty() && !is_encrypted(uri) {
                *uri = encrypt_cached(uri, cache, &mut used_keys, cap)?;
            }
        }
        if srv.outbound.is_null() {
            continue;
        }
        if srv.outbound.as_str().is_some_and(is_encrypted) {
            continue;
        }
        let raw = zeroize::Zeroizing::new(
            serde_json::to_string(&srv.outbound).map_err(|e| e.to_string())?,
        );
        srv.outbound = serde_json::Value::String(encrypt_cached(&raw, cache, &mut used_keys, cap)?);
    }
    cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|k, _| used_keys.contains(k));
    Ok(())
}

fn decrypt_and_cache(
    enc: &str,
    cache: Option<&Mutex<HashMap<[u8; 32], String>>>,
    cap: usize,
) -> Result<zeroize::Zeroizing<String>, String> {
    let plain = crate::system::dpapi::decrypt_string(enc)?;
    if let Some(c) = cache {
        let mut guard = c.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= cap {
            guard.clear();
        }
        guard.insert(sha256_key(&plain), enc.to_string());
    }
    Ok(plain)
}

fn decrypt_settings_secrets(
    settings: &mut NoctisSettings,
    cache: Option<&Mutex<HashMap<[u8; 32], String>>>,
) -> Result<(), String> {
    use crate::system::dpapi::is_encrypted;
    let needed = settings.servers.len() * 2 + settings.subscriptions.len() + 2;
    let cap = MAX_DPAPI_CACHE_ENTRIES.max(needed.saturating_mul(2));

    if is_encrypted(&settings.prefs.lan_pass) {
        settings.prefs.lan_pass =
            decrypt_and_cache(&settings.prefs.lan_pass, cache, cap)?.to_string();
    }
    for sub in &mut settings.subscriptions {
        if is_encrypted(&sub.url) {
            sub.url = decrypt_and_cache(&sub.url, cache, cap)?.to_string();
        }
    }
    for srv in &mut settings.servers {
        if let Some(ref mut uri) = srv.raw_uri {
            if is_encrypted(uri) {
                *uri = decrypt_and_cache(uri, cache, cap)?.to_string();
            }
        }
        if let Some(enc) = srv.outbound.as_str().filter(|s| is_encrypted(s)) {
            let plain = decrypt_and_cache(enc, cache, cap)?;
            srv.outbound = serde_json::from_str(&plain)
                .map_err(|e| format!("Повреждённый JSON в расшифрованном профиле сервера: {e}"))?;
        }
    }
    Ok(())
}

fn sanitize_legacy_prefs(prefs: &mut Preferences) {
    let defaults = Preferences::default();

    if prefs.socks_port == 0 {
        prefs.socks_port = defaults.socks_port;
    }
    if prefs.http_port == 0 {
        prefs.http_port = defaults.http_port;
    }
    if prefs.socks_port == prefs.http_port {
        prefs.http_port = if prefs.socks_port == defaults.http_port {
            defaults.socks_port
        } else {
            defaults.http_port
        };
    }
    if !(576..=65535).contains(&prefs.tun_mtu) {
        prefs.tun_mtu = defaults.tun_mtu;
    }
    let tun_name = prefs.tun_name.trim();
    if tun_name.is_empty()
        || tun_name.len() > 32
        || !tun_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        prefs.tun_name = defaults.tun_name;
    }
    if !matches!(prefs.theme.as_str(), "dark" | "light" | "system") {
        prefs.theme = defaults.theme;
    }
    if !matches!(prefs.proxy_mode.as_str(), "system" | "tun" | "manual") {
        prefs.proxy_mode = defaults.proxy_mode;
    }
    if !matches!(prefs.geo_source.as_str(), "v2fly" | "ru-blocked") {
        prefs.geo_source = defaults.geo_source;
    }
    if prefs.lan_user.trim().is_empty() != prefs.lan_pass.is_empty()
        || prefs.lan_pass.starts_with("dpapi:")
    {
        prefs.lan_user.clear();
        prefs.lan_pass.clear();
    }
    if crate::xray::config::dns_host(&prefs.dns.remote_dns).is_none() {
        prefs.dns.remote_dns = defaults.dns.remote_dns;
    }
    if crate::xray::config::dns_host(&prefs.dns.direct_dns).is_none() {
        prefs.dns.direct_dns = defaults.dns.direct_dns;
    }
    if prefs.presets.is_empty() {
        prefs.presets = default_presets();
    }
    for preset in &mut prefs.presets {
        if !matches!(
            preset.domain_strategy.as_str(),
            "AsIs" | "IPIfNonMatch" | "IPOnDemand"
        ) {
            preset.domain_strategy = "IPIfNonMatch".to_string();
        }
        if !matches!(preset.default_outbound.as_str(), "proxy" | "direct") {
            preset.default_outbound = "proxy".to_string();
        }
        for rule in &mut preset.rules {
            if !matches!(rule.action.as_str(), "proxy" | "direct" | "block") {
                rule.action = "proxy".to_string();
            }
        }
    }
}

pub(crate) fn sanitize_loaded_settings(settings: &mut NoctisSettings) {
    sanitize_legacy_prefs(&mut settings.prefs);
    if settings
        .active_server_id
        .as_ref()
        .is_some_and(|id| !settings.servers.iter().any(|s| &s.id == id))
    {
        settings.active_server_id = settings.servers.first().map(|s| s.id.clone());
    }
}

fn migrate(mut settings: NoctisSettings) -> NoctisSettings {
    // v1 servers were UI placeholders without an Xray outbound, so they cannot connect.
    if settings.schema_version < 2 {
        settings.servers.retain(|s| !s.outbound.is_null());
    }
    // v5 replaced the legacy DoH Remote DNS default (which stalled over HTTP/2 inside VLESS/TUN
    // with `context canceled`) with plain `1.1.1.1` routed inside the encrypted proxy tunnel.
    if settings.schema_version < 5
        && settings
            .prefs
            .dns
            .remote_dns
            .trim()
            .eq_ignore_ascii_case("https://1.1.1.1/dns-query")
    {
        settings.prefs.dns.remote_dns = "1.1.1.1".to_string();
    }
    settings.schema_version = CURRENT_SCHEMA_VERSION;
    sanitize_loaded_settings(&mut settings);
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

        let outcome = store.load_with_recovery();
        assert!(outcome.warning.is_none());
        let mut s = outcome.settings;
        assert_eq!(s.schema_version, CURRENT_SCHEMA_VERSION);
        assert!(!s.prefs.tls_fragment);
        assert_eq!(s.prefs.tun_mtu, 1500);

        s.prefs.socks_port = 20808;
        s.prefs.debug_mode = true;
        store.save(&s).unwrap();

        assert!(!dir.join("settings.json.tmp").exists());
        let raw = fs::read_to_string(store.settings_path()).unwrap();
        assert!(
            raw.contains("\"socksPort\": 20808"),
            "prefs stay flat in JSON"
        );
        let reloaded = store.load_with_recovery();
        assert!(reloaded.warning.is_none());
        assert_eq!(reloaded.settings.prefs.socks_port, 20808);
        assert!(reloaded.settings.prefs.debug_mode);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn backs_up_corrupt_settings_without_silent_overwrite() {
        let dir = temp_test_dir("corrupt");
        let store = Store::new_at(dir.clone(), false).unwrap();
        fs::write(store.settings_path(), "{ invalid json").unwrap();

        let outcome = store.load_with_recovery();
        assert!(outcome.warning.is_some());
        assert!(!outcome.read_only);
        let backups: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("settings.json.corrupt-")
            })
            .collect();
        assert_eq!(backups.len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn flags_newer_schema_as_read_only() {
        let dir = temp_test_dir("newer_schema");
        let store = Store::new_at(dir.clone(), false).unwrap();
        fs::write(
            store.settings_path(),
            r#"{"schemaVersion": 99, "futureField": true}"#,
        )
        .unwrap();

        let outcome = store.load_with_recovery();
        assert!(outcome.read_only);
        assert!(outcome.warning.is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn handles_utf8_bom_and_locks_unreadable_non_utf8() {
        let dir = temp_test_dir("bom_and_non_utf8");
        let store = Store::new_at(dir.clone(), false).unwrap();

        let with_bom = format!(
            "\u{FEFF}{}",
            serde_json::to_string(&NoctisSettings::default()).unwrap()
        );
        fs::write(store.settings_path(), with_bom).unwrap();
        let ok = store.load_with_recovery();
        assert!(ok.warning.is_none());
        assert!(!ok.read_only);

        // Non-UTF-8 bytes cause read_to_string to fail -> must lock read_only instead of overwriting.
        fs::write(store.settings_path(), [0xFF, 0xFE, 0x00, 0x01]).unwrap();
        let locked = store.load_with_recovery();
        assert!(locked.read_only);
        assert!(locked.warning.is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrates_v1_and_drops_placeholder_servers() {
        let dir = temp_test_dir("migrate_v1");
        let store = Store::new_at(dir.clone(), false).unwrap();
        fs::write(
            store.settings_path(),
            r#"{"schemaVersion":1,"socksPort":11000,"activeServerId":"a","servers":[{"id":"a","name":"x","protocol":"VLESS","security":"TLS","address":"h","port":1,"meta":"","pingMs":null}]}"#,
        )
        .unwrap();
        let out = store.load_with_recovery();
        assert!(out.warning.is_none());
        assert_eq!(out.settings.schema_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(out.settings.prefs.socks_port, 11000);
        assert!(out.settings.servers.is_empty());
        assert!(out.settings.active_server_id.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_invalid_ports_mtu_and_adapter_name() {
        let mut s = Preferences {
            socks_port: 0,
            ..Default::default()
        };
        assert!(s.validate().is_err());

        s.socks_port = 10809;
        assert!(s.validate().is_err()); // equals http_port

        s.socks_port = 10808;
        s.tun_mtu = 100;
        assert!(s.validate().is_err());

        s.tun_mtu = 1500;
        s.tun_name = "bad name!".to_string();
        assert!(s.validate().is_err());

        s.tun_name = "noctis0".to_string();
        s.dns.remote_dns = "   ".to_string();
        assert!(s.validate().is_err());

        s.dns.remote_dns = "http://1.1.1.1/dns-query".to_string();
        assert!(s.validate().is_err());

        s.dns.remote_dns = "https://1.1.1.1/dns-query".to_string();
        s.geo_source = "unknown-source".to_string();
        assert!(s.validate().is_err());

        s.geo_source = "v2fly".to_string();
        s.presets.clear();
        assert!(s.validate().is_err());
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

    #[cfg(windows)]
    #[test]
    fn encrypts_secrets_with_dpapi_in_installer_mode_and_keeps_portable_plain() {
        let dir_inst = temp_test_dir("dpapi_installer");
        let dir_port = temp_test_dir("dpapi_portable");
        let inst = Store::new_at(dir_inst.clone(), false).unwrap();
        let port = Store::new_at(dir_port.clone(), true).unwrap();

        let mut s = NoctisSettings::default();
        s.prefs.lan_user = "lanUser".to_string();
        s.prefs.lan_pass = "SuperSecretLanPass!".to_string();
        s.subscriptions.push(Subscription {
            id: "sub-1".to_string(),
            name: "Sub".to_string(),
            url: "https://panel.example.com/sub/secret-token-xyz".to_string(),
            ..Default::default()
        });
        s.servers.push(ServerProfile {
            id: "srv-1".to_string(),
            name: "DE".to_string(),
            protocol: "VLESS".to_string(),
            security: "REALITY".to_string(),
            transport: "TCP".to_string(),
            address: "node.example.com".to_string(),
            port: 443,
            outbound: serde_json::json!({
                "protocol": "vless",
                "settings": { "vnext": [{ "users": [{ "id": "11111111-2222-3333-4444-555555555555" }] }] }
            }),
            ..Default::default()
        });

        inst.save(&s).unwrap();
        let raw_inst = fs::read_to_string(inst.settings_path()).unwrap();
        assert!(raw_inst.contains("dpapi:v1:"));
        assert!(!raw_inst.contains("SuperSecretLanPass!"));
        assert!(!raw_inst.contains("secret-token-xyz"));
        assert!(!raw_inst.contains("11111111-2222-3333-4444-555555555555"));

        let loaded = inst.load_with_recovery();
        assert!(loaded.warning.is_none());
        assert!(!loaded.read_only);
        assert_eq!(loaded.settings.prefs.lan_pass, "SuperSecretLanPass!");
        assert_eq!(
            loaded.settings.subscriptions[0].url,
            "https://panel.example.com/sub/secret-token-xyz"
        );
        assert_eq!(
            loaded.settings.servers[0]
                .outbound
                .pointer("/settings/vnext/0/users/0/id"),
            Some(&serde_json::json!("11111111-2222-3333-4444-555555555555"))
        );

        // Portable mode keeps plaintext on disk so moving across PCs keeps working.
        port.save(&s).unwrap();
        let raw_port = fs::read_to_string(port.settings_path()).unwrap();
        assert!(!raw_port.contains("dpapi:v1:"));
        assert!(raw_port.contains("SuperSecretLanPass!"));

        // Undecryptable DPAPI blob locks read_only instead of silently wiping settings.
        let mut corrupt = s.clone();
        corrupt.prefs.lan_pass = "dpapi:v1:corrupted-blob!!!".to_string();
        fs::write(
            inst.settings_path(),
            serde_json::to_string_pretty(&corrupt).unwrap(),
        )
        .unwrap();
        let locked = inst.load_with_recovery();
        assert!(locked.read_only);
        assert!(locked.warning.is_some());

        let _ = fs::remove_dir_all(&dir_inst);
        let _ = fs::remove_dir_all(&dir_port);
    }

    #[cfg(windows)]
    #[test]
    fn encrypts_legacy_plaintext_v3_file_immediately_on_load() {
        let dir_inst = temp_test_dir("dpapi_migrate_v3_inst");
        let dir_port = temp_test_dir("dpapi_migrate_v3_port");
        let inst = Store::new_at(dir_inst.clone(), false).unwrap();
        let port = Store::new_at(dir_port.clone(), true).unwrap();

        let mut legacy = NoctisSettings {
            schema_version: 3,
            ..Default::default()
        };
        // Include legacy values that fail current strict validation so we verify migrate()
        // resets them to defaults and does not block automatic DPAPI re-encryption on load.
        legacy.prefs.dns.remote_dns = "http://1.1.1.1/dns-query".to_string();
        legacy.prefs.geo_source = "legacy-invalid-source".to_string();
        legacy.prefs.lan_user = "lanUser".to_string();
        legacy.prefs.lan_pass = "LegacyPlainLanPass!".to_string();
        legacy.subscriptions.push(Subscription {
            id: "sub-legacy".to_string(),
            name: "LegacySub".to_string(),
            url: "https://panel.example.com/sub/legacy-plain-token".to_string(),
            ..Default::default()
        });
        legacy.servers.push(ServerProfile {
            id: "srv-legacy".to_string(),
            name: "NL".to_string(),
            protocol: "VLESS".to_string(),
            security: "REALITY".to_string(),
            transport: "TCP".to_string(),
            address: "legacy.example.com".to_string(),
            port: 443,
            outbound: serde_json::json!({
                "protocol": "vless",
                "settings": { "vnext": [{ "users": [{ "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" }] }] }
            }),
            ..Default::default()
        });

        let plain_json = serde_json::to_string_pretty(&legacy).unwrap();
        fs::write(inst.settings_path(), &plain_json).unwrap();
        fs::write(port.settings_path(), &plain_json).unwrap();

        // Installer mode must automatically re-save encrypted secrets on disk during first load.
        let out_inst = inst.load_with_recovery();
        assert!(out_inst.warning.is_none());
        assert!(!out_inst.read_only);
        assert_eq!(out_inst.settings.schema_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(
            out_inst.settings.prefs.dns.remote_dns,
            Preferences::default().dns.remote_dns
        );
        assert_eq!(out_inst.settings.prefs.geo_source, "v2fly");
        assert_eq!(out_inst.settings.prefs.lan_pass, "LegacyPlainLanPass!");
        assert_eq!(
            out_inst.settings.subscriptions[0].url,
            "https://panel.example.com/sub/legacy-plain-token"
        );
        let disk_inst = fs::read_to_string(inst.settings_path()).unwrap();
        assert!(disk_inst.contains("dpapi:v1:"));
        assert!(disk_inst.contains(&format!("\"schemaVersion\": {}", CURRENT_SCHEMA_VERSION)));
        assert!(!disk_inst.contains("LegacyPlainLanPass!"));
        assert!(!disk_inst.contains("legacy-plain-token"));
        assert!(!disk_inst.contains("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"));

        // Portable mode must NOT encrypt secrets on load.
        let out_port = port.load_with_recovery();
        assert!(out_port.warning.is_none());
        assert!(!out_port.read_only);
        let disk_port = fs::read_to_string(port.settings_path()).unwrap();
        assert!(!disk_port.contains("dpapi:v1:"));
        assert!(disk_port.contains("LegacyPlainLanPass!"));

        let _ = fs::remove_dir_all(&dir_inst);
        let _ = fs::remove_dir_all(&dir_port);
    }

    #[test]
    fn migrates_v4_default_doh_remote_dns_to_plain_ip_once() {
        let mut v4_default = NoctisSettings {
            schema_version: 4,
            ..Default::default()
        };
        v4_default.prefs.dns.remote_dns = "https://1.1.1.1/dns-query".to_string();
        let migrated = migrate(v4_default);
        assert_eq!(migrated.schema_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(migrated.prefs.dns.remote_dns, "1.1.1.1");

        // Custom DoH chosen by the user on v4 must NOT be overwritten.
        let mut v4_custom = NoctisSettings {
            schema_version: 4,
            ..Default::default()
        };
        v4_custom.prefs.dns.remote_dns = "https://dns.google/dns-query".to_string();
        assert_eq!(
            migrate(v4_custom).prefs.dns.remote_dns,
            "https://dns.google/dns-query"
        );

        // Explicit Cloudflare DoH set on v5+ must stay untouched.
        let mut v5_explicit = NoctisSettings {
            schema_version: CURRENT_SCHEMA_VERSION,
            ..Default::default()
        };
        v5_explicit.prefs.dns.remote_dns = "https://1.1.1.1/dns-query".to_string();
        assert_eq!(
            migrate(v5_explicit).prefs.dns.remote_dns,
            "https://1.1.1.1/dns-query"
        );
    }

    #[cfg(windows)]
    #[test]
    fn decrypts_newer_schema_secrets_in_memory_while_staying_read_only() {
        let dir = temp_test_dir("newer_schema_dpapi");
        let store = Store::new_at(dir.clone(), false).unwrap();

        let mut s = NoctisSettings::default();
        s.prefs.lan_user = "lanUser".to_string();
        s.prefs.lan_pass = "FutureSecretPass!".to_string();
        s.subscriptions.push(Subscription {
            id: "sub-fut".to_string(),
            name: "FutureSub".to_string(),
            url: "https://panel.example.com/sub/future-token".to_string(),
            ..Default::default()
        });
        s.servers.push(ServerProfile {
            id: "srv-fut".to_string(),
            name: "DE".to_string(),
            protocol: "VLESS".to_string(),
            security: "REALITY".to_string(),
            transport: "TCP".to_string(),
            address: "future.example.com".to_string(),
            port: 443,
            outbound: serde_json::json!({
                "protocol": "vless",
                "settings": { "vnext": [{ "users": [{ "id": "99999999-8888-7777-6666-555555555555" }] }] }
            }),
            ..Default::default()
        });

        store.save(&s).unwrap();
        let mut raw_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(store.settings_path()).unwrap()).unwrap();
        raw_val["schemaVersion"] = serde_json::json!(CURRENT_SCHEMA_VERSION + 5);
        raw_val["futureOnlyFlag"] = serde_json::json!(true);
        let future_disk_before = serde_json::to_string_pretty(&raw_val).unwrap();
        fs::write(store.settings_path(), &future_disk_before).unwrap();

        let outcome = store.load_with_recovery();
        assert!(outcome.read_only);
        assert!(outcome.warning.is_some());
        assert_eq!(outcome.settings.prefs.lan_pass, "FutureSecretPass!");
        assert_eq!(
            outcome.settings.subscriptions[0].url,
            "https://panel.example.com/sub/future-token"
        );
        assert_eq!(
            outcome.settings.servers[0]
                .outbound
                .pointer("/settings/vnext/0/users/0/id"),
            Some(&serde_json::json!("99999999-8888-7777-6666-555555555555"))
        );
        // Disk file must remain untouched so future fields are never lost.
        assert_eq!(
            fs::read_to_string(store.settings_path()).unwrap(),
            future_disk_before
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_dpapi_prefix_in_lan_pass_and_sanitizes_legacy() {
        let mut prefs = Preferences {
            lan_user: "alice".to_string(),
            lan_pass: "dpapi:v1:not-really-encrypted".to_string(),
            ..Default::default()
        };
        assert!(prefs.validate().is_err());

        sanitize_legacy_prefs(&mut prefs);
        assert!(prefs.lan_user.is_empty());
        assert!(prefs.lan_pass.is_empty());
        assert!(prefs.validate().is_ok());
    }

    #[test]
    fn migrates_portable_settings_to_roaming_with_dpapi_backup_and_rollback() {
        let base = std::env::temp_dir().join(format!(
            "noctis_migrate_test_{}_{}",
            std::process::id(),
            crate::system::random_hex_128()
        ));
        let portable_dir = base.join("portable_data");
        let roaming_dir = base.join("roaming");
        fs::create_dir_all(portable_dir.join("geo")).unwrap();
        fs::create_dir_all(&roaming_dir).unwrap();
        fs::write(portable_dir.join("geo").join("geoip.dat"), b"geo-bytes").unwrap();
        fs::write(roaming_dir.join("settings.json"), r#"{"old":"config"}"#).unwrap();

        let mut s = NoctisSettings::default();
        s.prefs.lan_user = "migrated".to_string();
        s.prefs.lan_pass = "SuperSecret123!".to_string();
        s.subscriptions.push(Subscription {
            id: "sub-1".to_string(),
            name: "Sub".to_string(),
            url: "https://panel.example.com/sub/secret-token".to_string(),
            ..Default::default()
        });

        let guard = migrate_portable_data_to_roaming(&s, &portable_dir, &roaming_dir).unwrap();
        assert!(guard.backup_file().is_some());
        let raw_on_disk = fs::read_to_string(roaming_dir.join("settings.json")).unwrap();
        assert!(
            !raw_on_disk.contains("SuperSecret123!"),
            "migrated roaming settings must be DPAPI-encrypted"
        );
        assert!(
            !raw_on_disk.contains("secret-token"),
            "migrated subscription URL must be DPAPI-encrypted"
        );
        assert_eq!(
            fs::read(roaming_dir.join("geo").join("geoip.dat")).unwrap(),
            b"geo-bytes"
        );

        let loaded = Store::new_at(roaming_dir.clone(), false)
            .unwrap()
            .load_with_recovery();
        assert_eq!(loaded.settings.prefs.lan_pass, "SuperSecret123!");
        assert_eq!(
            loaded.settings.subscriptions[0].url,
            "https://panel.example.com/sub/secret-token"
        );

        // Simulate UAC cancel -> rollback restores original roaming settings and removes copied geo.
        guard.rollback();
        assert_eq!(
            fs::read_to_string(roaming_dir.join("settings.json")).unwrap(),
            r#"{"old":"config"}"#
        );
        assert!(!roaming_dir.join("geo").join("geoip.dat").exists());

        let _ = fs::remove_dir_all(&base);
    }
}
