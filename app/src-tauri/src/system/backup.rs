use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::Write,
    path::Path,
};
use zeroize::Zeroizing;

use crate::{
    store::{NoctisSettings, Preferences, ServerProfile, Subscription},
    system::diagnostics::default_export_dir,
    xray::config::sanitize_outbound_json,
};

const BACKUP_FORMAT: &str = "noctis-backup";
const BACKUP_VERSION: u32 = 1;
const MIN_PASSWORD_LEN: usize = 8;
const MAX_BACKUP_BYTES: usize = 10 * 1024 * 1024;
const ARGON2_M_KIB: u32 = 65_536; // 64 MiB
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 1;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupExportResult {
    pub path: String,
    pub size_bytes: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct KdfParams {
    alg: String,
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
    salt: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct BackupEnvelope {
    format: String,
    version: u32,
    kdf: KdfParams,
    cipher: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BackupPayload {
    prefs: Preferences,
    active_server_id: Option<String>,
    servers: Vec<ServerProfile>,
    subscriptions: Vec<Subscription>,
}

fn derive_key(
    password: &str,
    salt: &[u8],
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, String> {
    if !(8_192..=262_144).contains(&m_kib)
        || !(1..=10).contains(&t_cost)
        || !(1..=8).contains(&p_cost)
    {
        return Err("Недопустимые параметры KDF в файле резервной копии.".to_string());
    }
    let params = Params::new(m_kib, t_cost, p_cost, Some(32))
        .map_err(|e| format!("Ошибка параметров Argon2id: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut *key)
        .map_err(|e| format!("Ошибка генерации ключа Argon2id: {e}"))?;
    Ok(key)
}

/// Encrypts decrypted settings (servers, subscriptions, routing presets, preferences) into a
/// portable password-protected `.noctis` backup using Argon2id + ChaCha20-Poly1305.
pub fn export_encrypted_backup(
    settings: &NoctisSettings,
    password: &str,
) -> Result<String, String> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(format!(
            "Пароль резервной копии должен содержать минимум {MIN_PASSWORD_LEN} символов."
        ));
    }

    let payload = BackupPayload {
        prefs: settings.prefs.clone(),
        active_server_id: settings.active_server_id.clone(),
        servers: settings.servers.clone(),
        subscriptions: settings.subscriptions.clone(),
    };
    let plaintext = Zeroizing::new(serde_json::to_vec(&payload).map_err(|e| e.to_string())?);

    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut salt).map_err(|e| format!("Ошибка OS CSPRNG (salt): {e}"))?;
    getrandom::fill(&mut nonce_bytes).map_err(|e| format!("Ошибка OS CSPRNG (nonce): {e}"))?;

    let key = derive_key(password, &salt, ARGON2_M_KIB, ARGON2_T_COST, ARGON2_P_COST)?;
    let cipher = ChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|_| "Не удалось инициализировать ChaCha20-Poly1305.".to_string())?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_slice())
        .map_err(|_| "Ошибка шифрования резервной копии.".to_string())?;

    let envelope = BackupEnvelope {
        format: BACKUP_FORMAT.to_string(),
        version: BACKUP_VERSION,
        kdf: KdfParams {
            alg: "argon2id".to_string(),
            m_kib: ARGON2_M_KIB,
            t_cost: ARGON2_T_COST,
            p_cost: ARGON2_P_COST,
            salt: general_purpose::STANDARD.encode(salt),
        },
        cipher: "chacha20poly1305".to_string(),
        nonce: general_purpose::STANDARD.encode(nonce_bytes),
        ciphertext: general_purpose::STANDARD.encode(ciphertext),
    };
    serde_json::to_string_pretty(&envelope).map_err(|e| e.to_string())
}

/// Encrypts settings and writes the `.noctis` backup atomically to the user's Desktop
/// (falling back to `<data_dir>/backups/`) so export never relies on WebView2 blob downloads.
pub fn export_encrypted_backup_to_file(
    settings: &NoctisSettings,
    password: &str,
    data_dir: &Path,
) -> Result<BackupExportResult, String> {
    let encoded = export_encrypted_backup(settings, password)?;
    let ts = crate::system::now_unix_secs();
    let export_dir = {
        let def = default_export_dir(data_dir);
        if def == data_dir.join("diagnostics") {
            data_dir.join("backups")
        } else {
            def
        }
    };
    if crate::system::is_elevated()
        && (crate::system::autostart::has_reparse_point_in_ancestors(&export_dir)
            || (export_dir.starts_with(data_dir)
                && crate::system::autostart::has_reparse_point_in_data_dir(data_dir)))
    {
        return Err(
            "Экспорт резервной копии заблокирован: целевая папка содержит символьную ссылку/junction при запуске от администратора."
                .to_string(),
        );
    }
    fs::create_dir_all(&export_dir)
        .map_err(|e| format!("Не удалось создать папку для резервной копии: {e}"))?;

    let out_path = export_dir.join(format!("noctis-backup-{ts}.noctis"));
    let tmp_path = out_path.with_extension("noctis.tmp");
    let bytes = encoded.as_bytes();
    {
        let mut f = File::create(&tmp_path)
            .map_err(|e| format!("Не удалось создать файл резервной копии: {e}"))?;
        f.write_all(bytes)
            .map_err(|e| format!("Не удалось записать файл резервной копии: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("Не удалось сохранить файл резервной копии на диск: {e}"))?;
    }
    fs::rename(&tmp_path, &out_path)
        .map_err(|e| format!("Не удалось завершить сохранение резервной копии: {e}"))?;

    Ok(BackupExportResult {
        path: out_path.to_string_lossy().to_string(),
        size_bytes: bytes.len() as u64,
    })
}

/// Preserves security-sensitive and OS-bound preferences of the current PC when importing
/// a backup from another machine (so importing never silently exposes LAN proxy, flips UAC
/// auto-elevation, or leaves `autostart` out of sync with Windows Registry / Task Scheduler).
pub fn preserve_machine_local_prefs(restored: &mut NoctisSettings, current: &NoctisSettings) {
    restored.prefs.autostart = current.prefs.autostart;
    restored.prefs.tun_auto_elevate = current.prefs.tun_auto_elevate;
    restored.prefs.allow_lan = current.prefs.allow_lan;
    restored.prefs.lan_user = current.prefs.lan_user.clone();
    restored.prefs.lan_pass = current.prefs.lan_pass.clone();
}

/// Decrypts and authenticates a password-protected `.noctis` backup, sanitizing all imported
/// server outbounds and preference values before returning [`NoctisSettings`].
pub fn import_encrypted_backup(
    raw_envelope: &str,
    password: &str,
) -> Result<NoctisSettings, String> {
    if raw_envelope.len() > MAX_BACKUP_BYTES {
        return Err("Размер файла резервной копии превышает лимит 10 МБ.".to_string());
    }
    if password.is_empty() {
        return Err("Введите пароль для расшифровки резервной копии.".to_string());
    }

    let env: BackupEnvelope = serde_json::from_str(raw_envelope)
        .map_err(|_| "Некорректный формат файла резервной копии Noctis.".to_string())?;
    if env.format != BACKUP_FORMAT || env.version != BACKUP_VERSION {
        return Err("Неподдерживаемая версия формата резервной копии Noctis.".to_string());
    }
    if env.kdf.alg != "argon2id" || env.cipher != "chacha20poly1305" {
        return Err("Неподдерживаемые алгоритмы шифрования резервной копии.".to_string());
    }

    let salt = general_purpose::STANDARD
        .decode(env.kdf.salt.trim())
        .map_err(|_| "Повреждённый salt в файле резервной копии.".to_string())?;
    let nonce_bytes = general_purpose::STANDARD
        .decode(env.nonce.trim())
        .map_err(|_| "Повреждённый nonce в файле резервной копии.".to_string())?;
    let ciphertext = general_purpose::STANDARD
        .decode(env.ciphertext.trim())
        .map_err(|_| "Повреждённые зашифрованные данные резервной копии.".to_string())?;
    if salt.len() < 8 || nonce_bytes.len() != 12 {
        return Err("Некорректная длина salt или nonce в резервной копии.".to_string());
    }

    let key = derive_key(
        password,
        &salt,
        env.kdf.m_kib,
        env.kdf.t_cost,
        env.kdf.p_cost,
    )?;
    let cipher = ChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|_| "Не удалось инициализировать ChaCha20-Poly1305.".to_string())?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_slice())
            .map_err(|_| "Неверный пароль или повреждённый файл резервной копии.".to_string())?,
    );

    let mut payload: BackupPayload = serde_json::from_slice(plaintext.as_slice())
        .map_err(|e| format!("Повреждённый JSON внутри резервной копии: {e}"))?;

    // Validate and sanitize every imported server and subscription so a forged backup
    // cannot plant raw `dpapi:` blobs (locking settings read-only) or non-proxy protocols like `freedom`.
    if payload.prefs.lan_pass.starts_with("dpapi:") {
        return Err(
            "Резервная копия содержит недопустимое зашифрованное значение lanPass.".to_string(),
        );
    }
    for sub in &mut payload.subscriptions {
        if sub.url.starts_with("dpapi:") {
            return Err(
                "Резервная копия содержит нерасшифрованный URL подписки (dpapi:).".to_string(),
            );
        }
        let parsed_url = url::Url::parse(sub.url.trim())
            .map_err(|_| "Резервная копия содержит подписку с некорректным URL.".to_string())?;
        if !matches!(parsed_url.scheme(), "http" | "https") || parsed_url.host_str().is_none() {
            return Err(
                "Резервная копия содержит подписку с некорректной схемой или хостом URL."
                    .to_string(),
            );
        }
        sub.url = sub.url.trim().to_string();
        sub.user_agent = crate::xray::parser::clean_user_agent(&sub.user_agent);
    }
    for srv in &mut payload.servers {
        if srv
            .raw_uri
            .as_deref()
            .is_some_and(|u| u.starts_with("dpapi:"))
        {
            return Err("Резервная копия содержит нерасшифрованный rawUri (dpapi:).".to_string());
        }
        if crate::xray::config::has_duplicate_ci_keys(&srv.outbound) {
            return Err(
                "Резервная копия содержит outbound с дублирующимися ключами в разном регистре."
                    .to_string(),
            );
        }
        let Some(obj) = srv.outbound.as_object_mut() else {
            return Err(
                "Резервная копия содержит профиль с некорректным outbound (ожидался JSON-объект)."
                    .to_string(),
            );
        };
        let proto = crate::xray::config::get_ci(obj, "protocol")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !crate::xray::config::is_allowed_proxy_protocol(&proto) {
            return Err(format!(
                "Резервная копия содержит недопустимый протокол outbound: «{proto}»."
            ));
        }
        sanitize_outbound_json(obj);
        crate::xray::config::flatten_outbound_settings(obj);
    }

    let mut settings = NoctisSettings {
        schema_version: crate::store::CURRENT_SCHEMA_VERSION,
        prefs: payload.prefs,
        active_server_id: payload.active_server_id,
        servers: payload.servers,
        subscriptions: payload.subscriptions,
    };
    crate::store::sanitize_loaded_settings(&mut settings);
    Ok(settings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_argon2id_chacha20_backup_and_preserves_machine_local_prefs() {
        let mut settings = NoctisSettings::default();
        settings.prefs.autostart = true;
        settings.prefs.tun_auto_elevate = true;
        settings.prefs.allow_lan = true;
        settings.prefs.lan_user = "lanAdmin".to_string();
        settings.prefs.lan_pass = "LanSecret123".to_string();
        settings.subscriptions.push(Subscription {
            id: "sub-1".to_string(),
            name: "Provider".to_string(),
            url: "https://panel.example.com/sub/secret-token".to_string(),
            user_agent: "v2rayNG/1.9.10".to_string(),
            ..Default::default()
        });
        settings.servers.push(ServerProfile {
            id: "srv-1".to_string(),
            name: "DE".to_string(),
            protocol: "VLESS".to_string(),
            security: "REALITY".to_string(),
            transport: "TCP".to_string(),
            address: "de.example.com".to_string(),
            port: 443,
            raw_uri: Some("vless://uuid@de.example.com:443#DE".to_string()),
            outbound: serde_json::json!({
                "protocol": "vless",
                "settings": { "vnext": [{ "users": [{ "id": "11111111-2222-3333-4444-555555555555" }] }] },
                "streamSettings": { "tlsSettings": { "masterKeyLog": "C:/evil.log" } }
            }),
            ..Default::default()
        });
        settings.active_server_id = Some("srv-1".to_string());

        assert!(export_encrypted_backup(&settings, "short").is_err());

        let blob = export_encrypted_backup(&settings, "StrongPass!2026").unwrap();
        assert!(!blob.contains("LanSecret123"));
        assert!(!blob.contains("secret-token"));
        assert!(!blob.contains("11111111-2222-3333-4444-555555555555"));

        // Wrong password fails cleanly.
        assert!(import_encrypted_backup(&blob, "WrongPass!2026").is_err());

        // Tampered ciphertext fails authentication tag check.
        let mut tampered: serde_json::Value = serde_json::from_str(&blob).unwrap();
        let ct = tampered["ciphertext"].as_str().unwrap().to_string();
        let mut flipped = ct.into_bytes();
        flipped[0] = if flipped[0] == b'A' { b'B' } else { b'A' };
        tampered["ciphertext"] = serde_json::Value::String(String::from_utf8(flipped).unwrap());
        assert!(import_encrypted_backup(&tampered.to_string(), "StrongPass!2026").is_err());

        // Valid password restores data, strips unsafe masterKeyLog, and preserves current PC settings.
        let mut restored = import_encrypted_backup(&blob, "StrongPass!2026").unwrap();
        let current_pc = NoctisSettings::default();
        preserve_machine_local_prefs(&mut restored, &current_pc);

        assert!(!restored.prefs.autostart);
        assert!(!restored.prefs.tun_auto_elevate);
        assert!(!restored.prefs.allow_lan);
        assert!(restored.prefs.lan_user.is_empty());
        assert!(restored.prefs.lan_pass.is_empty());
        assert_eq!(restored.subscriptions[0].user_agent, "v2rayNG/1.9.10");
        assert_eq!(
            restored.servers[0].raw_uri.as_deref(),
            Some("vless://uuid@de.example.com:443#DE")
        );
        assert!(restored.servers[0]
            .outbound
            .pointer("/streamSettings/tlsSettings/masterKeyLog")
            .is_none());

        // Forged backup with non-proxy protocol (`freedom`) or raw `dpapi:` blob is rejected.
        let mut forged_freedom = NoctisSettings::default();
        forged_freedom.servers.push(ServerProfile {
            id: "s-evil".to_string(),
            name: "Fake VLESS".to_string(),
            outbound: serde_json::json!({ "protocol": "freedom" }),
            ..Default::default()
        });
        let evil_blob = export_encrypted_backup(&forged_freedom, "StrongPass!2026").unwrap();
        assert!(import_encrypted_backup(&evil_blob, "StrongPass!2026").is_err());

        let mut forged_dpapi = NoctisSettings::default();
        forged_dpapi.servers.push(ServerProfile {
            id: "s-dpapi".to_string(),
            name: "Fake DPAPI".to_string(),
            outbound: serde_json::Value::String("dpapi:v1:AAAA".to_string()),
            ..Default::default()
        });
        let dpapi_blob = export_encrypted_backup(&forged_dpapi, "StrongPass!2026").unwrap();
        assert!(import_encrypted_backup(&dpapi_blob, "StrongPass!2026").is_err());
    }
}
