use base64::{engine::general_purpose, Engine as _};
use percent_encoding::{percent_decode_str, utf8_percent_encode, NON_ALPHANUMERIC};
use serde_json::{json, Map, Value};
use std::{
    collections::{HashMap, HashSet},
    io::Read,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use ureq::ResponseExt;
use url::Url;

use crate::store::ServerProfile;
use crate::xray::config::sanitize_outbound_json;

const MAX_IMPORT_BYTES: usize = 5 * 1024 * 1024;
const MAX_IMPORT_SERVERS: usize = 2000;
const MAX_SUBSCRIPTION_BYTES: usize = 5 * 1024 * 1024;
pub const MAX_IMPORT_SUBSCRIPTIONS: usize = 10;
const MAX_SUBSCRIPTION_REDIRECTS: usize = 5;
const SUBSCRIPTION_TIMEOUT_SECS: u64 = 15;

static ID_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn next_id(prefix: &str) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{ts:x}-{seq:x}")
}

#[derive(Debug, Default)]
pub struct ParseBatchResult {
    pub servers: Vec<ServerProfile>,
    pub errors: Vec<String>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct SplitImportInput {
    pub subscription_urls: Vec<String>,
    pub remaining_text: String,
}

/// Separates explicit plaintext `http://` / `https://` subscription URLs from proxy URIs
/// in quick-import input. Raw JSON and opaque base64 blobs are left untouched so untrusted
/// encoded payloads can never trigger unexpected second-order HTTP fetches.
pub fn split_import_input(raw: &str) -> Result<SplitImportInput, String> {
    if raw.len() > MAX_IMPORT_BYTES {
        return Err("Размер импортируемых данных превышает лимит 5 МБ.".to_string());
    }
    let trimmed = raw
        .trim()
        .strip_prefix('\u{FEFF}')
        .unwrap_or(raw.trim())
        .trim();
    if trimmed.is_empty() {
        return Err(
            "Пустой ввод — вставьте ссылку vless://, vmess://, trojan://, ss://, URL подписки (https://...) или Xray JSON."
                .to_string(),
        );
    }

    if trimmed.starts_with('{') || trimmed.starts_with('[') || !trimmed.contains("://") {
        return Ok(SplitImportInput {
            subscription_urls: Vec::new(),
            remaining_text: trimmed.to_string(),
        });
    }

    let mut subscription_urls: Vec<String> = Vec::new();
    let mut seen_urls: HashSet<String> = HashSet::new();
    let mut remaining_lines: Vec<&str> = Vec::new();
    for line in trimmed.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let is_http = line
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
            || line
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
        if is_http {
            if seen_urls.insert(line.to_string()) {
                subscription_urls.push(line.to_string());
            }
        } else {
            remaining_lines.push(line);
        }
    }

    Ok(SplitImportInput {
        subscription_urls,
        remaining_text: remaining_lines.join("\n"),
    })
}

/// Safe display label (host only, never path/query tokens) for subscription error messages.
pub fn subscription_display_host(raw_url: &str) -> String {
    Url::parse(raw_url.trim())
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "подписка".to_string())
}

/// Resolves a human-friendly subscription name from response headers, URL `#fragment`, or host.
pub fn subscription_name_from_url(raw_url: &str, name_hint: Option<String>) -> String {
    if let Some(hint) = name_hint.filter(|s| !s.trim().is_empty()) {
        return hint;
    }
    Url::parse(raw_url.trim())
        .ok()
        .and_then(|u| {
            u.fragment()
                .filter(|f| !f.trim().is_empty())
                .map(|f| decode_percent(f).trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| u.host_str().map(str::to_string))
        })
        .unwrap_or_else(|| "Подписка".to_string())
}

#[derive(Debug, Default)]
pub struct SubscriptionFetchResult {
    pub name_hint: Option<String>,
    pub servers: Vec<ServerProfile>,
    pub errors: Vec<String>,
    pub warning: Option<String>,
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    pub expire: Option<u64>,
    pub update_interval_hours: Option<u32>,
}

/// Parses one or more proxy URIs, a base64-encoded URI list, or raw Xray JSON.
pub fn parse_import_text(raw: &str) -> ParseBatchResult {
    if raw.len() > MAX_IMPORT_BYTES {
        return ParseBatchResult {
            servers: Vec::new(),
            errors: vec!["Размер импортируемых данных превышает лимит 5 МБ.".to_string()],
        };
    }
    let trimmed = raw
        .trim()
        .strip_prefix('\u{FEFF}')
        .unwrap_or(raw.trim())
        .trim();
    if trimmed.is_empty() {
        return ParseBatchResult {
            servers: Vec::new(),
            errors: vec![
                "Пустой ввод — вставьте ссылку vless://, vmess://, trojan://, ss:// или Xray JSON."
                    .to_string(),
            ],
        };
    }

    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return parse_xray_json(trimmed);
    }

    // If there are no scheme separators, try decoding the whole payload as base64 (subscription format).
    let decoded_storage: String;
    let source = if !trimmed.contains("://") {
        if let Some(decoded) = decode_base64_utf8(trimmed) {
            let d = decoded.trim_start_matches('\u{FEFF}').trim();
            if d.starts_with('{') || d.starts_with('[') {
                return parse_xray_json(d);
            }
            if d.contains("://") {
                decoded_storage = d.to_string();
                decoded_storage.as_str()
            } else {
                trimmed
            }
        } else {
            trimmed
        }
    } else {
        trimmed
    };

    const MAX_PARSE_ERRORS: usize = 50;
    let mut out = ParseBatchResult::default();
    let has_clash_proxies_key = source
        .lines()
        .any(|l| l.starts_with("proxies:") || l.trim() == "proxies:");
    let has_standalone_proxy_uri = source.lines().any(|l| {
        let lt = l.trim_start();
        lt.len() >= 5
            && (lt
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("vless://"))
                || lt
                    .get(..8)
                    .is_some_and(|p| p.eq_ignore_ascii_case("vmess://"))
                || lt
                    .get(..9)
                    .is_some_and(|p| p.eq_ignore_ascii_case("trojan://"))
                || lt.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("ss://")))
    });
    if has_clash_proxies_key && !has_standalone_proxy_uri {
        out.errors.push(
            "Формат Clash YAML не поддерживается — вставьте ссылки vless:// / vmess:// / trojan:// / ss://, URL подписки или Xray JSON."
                .to_string(),
        );
        return out;
    }
    let mut suppressed_errors: usize = 0;
    let mut truncated_servers = false;
    for (idx, line) in source.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        match parse_single_uri(line) {
            Ok(server) => {
                if out.servers.len() < MAX_IMPORT_SERVERS {
                    out.servers.push(server);
                } else {
                    truncated_servers = true;
                    break;
                }
            }
            Err(err) => {
                if out.errors.len() < MAX_PARSE_ERRORS {
                    out.errors.push(format!("Строка {}: {err}", idx + 1));
                } else {
                    suppressed_errors += 1;
                }
            }
        }
    }
    if truncated_servers {
        out.errors.push(format!(
            "Превышен лимит импорта ({MAX_IMPORT_SERVERS} серверов) — остальные строки пропущены."
        ));
    }
    if suppressed_errors > 0 {
        out.errors
            .push(format!("…и ещё {suppressed_errors} ошибок разбора скрыто."));
    }

    if out.servers.is_empty() && out.errors.is_empty() {
        out.errors
            .push("Не найдено поддерживаемых ссылок или конфигов.".to_string());
    }
    out
}

pub fn parse_single_uri(uri: &str) -> Result<ServerProfile, String> {
    let uri = uri.trim();
    let Some((scheme_raw, _)) = uri.split_once("://") else {
        return Err(
            "Ожидалась ссылка вида vless://, vmess://, trojan://, ss:// или JSON.".to_string(),
        );
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    let mut profile = match scheme.as_str() {
        "vless" => parse_vless(uri),
        "vmess" => parse_vmess(uri),
        "trojan" => parse_trojan(uri),
        "ss" => parse_shadowsocks(uri),
        "hy2" | "hysteria2" | "hysteria" | "tuic" | "wireguard" | "wg" => Err(format!(
            "Протокол {scheme}:// не поддерживается ядром Xray-core."
        )),
        other => Err(format!("Неподдерживаемая схема «{other}://».")),
    }?;
    profile.raw_uri = Some(uri.to_string());
    Ok(profile)
}

fn encode_percent(s: &str) -> String {
    utf8_percent_encode(s, NON_ALPHANUMERIC).to_string()
}

fn format_uri_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

fn append_stream_query_params(stream: &Value, params: &mut Vec<(String, String)>) {
    let network_raw = ci_field(stream, "network")
        .and_then(Value::as_str)
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    let network = if network_raw == "raw" {
        "tcp".to_string()
    } else {
        network_raw
    };
    let security = ci_field(stream, "security")
        .and_then(Value::as_str)
        .unwrap_or("none")
        .to_ascii_lowercase();

    params.push(("type".to_string(), network.clone()));
    params.push(("security".to_string(), security.clone()));

    match security.as_str() {
        "tls" => {
            if let Some(tls) = ci_field(stream, "tlsSettings") {
                if let Some(sni) = ci_field(tls, "serverName")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("sni".to_string(), sni.to_string()));
                }
                if let Some(fp) = ci_field(tls, "fingerprint")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("fp".to_string(), fp.to_string()));
                }
                if let Some(alpn) = ci_field(tls, "alpn").and_then(Value::as_array) {
                    let vals: Vec<&str> = alpn.iter().filter_map(Value::as_str).collect();
                    if !vals.is_empty() {
                        params.push(("alpn".to_string(), vals.join(",")));
                    }
                }
                if let Some(pcs) = ci_field(tls, "pinnedPeerCertSha256")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("pcs".to_string(), pcs.to_string()));
                }
                if let Some(vcn) = ci_field(tls, "verifyPeerCertByName")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("vcn".to_string(), vcn.to_string()));
                }
            }
        }
        "reality" => {
            if let Some(r) = ci_field(stream, "realitySettings") {
                if let Some(sni) = ci_field(r, "serverName")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("sni".to_string(), sni.to_string()));
                }
                if let Some(fp) = ci_field(r, "fingerprint")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("fp".to_string(), fp.to_string()));
                }
                if let Some(pbk) = ci_field(r, "publicKey")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("pbk".to_string(), pbk.to_string()));
                }
                if let Some(sid) = ci_field(r, "shortId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("sid".to_string(), sid.to_string()));
                }
                if let Some(spx) = ci_field(r, "spiderX")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("spx".to_string(), spx.to_string()));
                }
                if let Some(pqv) = ci_field(r, "mldsa65Verify")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("pqv".to_string(), pqv.to_string()));
                }
            }
        }
        _ => {}
    }

    match network.as_str() {
        "ws" => {
            if let Some(ws) = ci_field(stream, "wsSettings") {
                if let Some(path) = ci_field(ws, "path")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("path".to_string(), path.to_string()));
                }
                if let Some(host) = ci_field(ws, "headers")
                    .and_then(|h| ci_field(h, "host"))
                    .or_else(|| ci_field(ws, "host"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("host".to_string(), host.to_string()));
                }
            }
        }
        "grpc" => {
            if let Some(grpc) = ci_field(stream, "grpcSettings") {
                if let Some(sn) = ci_field(grpc, "serviceName")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("serviceName".to_string(), sn.to_string()));
                }
                if let Some(auth) = ci_field(grpc, "authority")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("authority".to_string(), auth.to_string()));
                }
                if ci_field(grpc, "multiMode").and_then(Value::as_bool) == Some(true) {
                    params.push(("mode".to_string(), "multi".to_string()));
                }
            }
        }
        "xhttp" => {
            if let Some(xh) = ci_field(stream, "xhttpSettings") {
                if let Some(path) = ci_field(xh, "path")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("path".to_string(), path.to_string()));
                }
                if let Some(host) = ci_field(xh, "host")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("host".to_string(), host.to_string()));
                }
                if let Some(mode) = ci_field(xh, "mode")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("mode".to_string(), mode.to_string()));
                }
            }
        }
        "httpupgrade" => {
            if let Some(hu) = ci_field(stream, "httpupgradeSettings") {
                if let Some(path) = ci_field(hu, "path")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("path".to_string(), path.to_string()));
                }
                if let Some(host) = ci_field(hu, "host")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("host".to_string(), host.to_string()));
                }
            }
        }
        _ => {}
    }
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportedServerUri {
    pub uri: String,
    pub warning: Option<String>,
}

/// Returns the original imported URI when available (lossless), or reconstructs a shareable
/// proxy URI (`vless://`, `vmess://`, `trojan://`, `ss://`) from `outbound` with a warning
/// that custom JSON-only fields may not be represented in the URI.
pub fn export_server_uri(profile: &ServerProfile) -> Result<ExportedServerUri, String> {
    if let Some(orig) = profile
        .raw_uri
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(ExportedServerUri {
            uri: orig.to_string(),
            warning: None,
        });
    }
    let uri = reconstruct_server_uri(profile)?;
    Ok(ExportedServerUri {
        uri,
        warning: Some(
            "Профиль был импортирован из Xray JSON (или старой версии) — в ссылку вошли основные параметры; нестандартные поля (xhttpSettings.extra, ECH, встроенные сертификаты, кастомные заголовки) могли не сохраниться."
                .to_string(),
        ),
    })
}

fn ci_field<'a>(val: &'a Value, name: &str) -> Option<&'a Value> {
    val.as_object()
        .and_then(|obj| crate::xray::config::get_ci(obj, name))
}

fn reconstruct_server_uri(profile: &ServerProfile) -> Result<String, String> {
    let outbound = &profile.outbound;
    let proto = ci_field(outbound, "protocol")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let stream = ci_field(outbound, "streamSettings")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let frag = encode_percent(&profile.name);

    match proto.as_str() {
        "vless" => {
            let settings = ci_field(outbound, "settings").ok_or("missing settings")?;
            let (host_obj, user_obj) = if let Some(vnext) = ci_field(settings, "vnext")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
            {
                let u = ci_field(vnext, "users")
                    .and_then(Value::as_array)
                    .and_then(|a| a.first())
                    .ok_or("missing user")?;
                (vnext, u)
            } else {
                (settings, settings)
            };
            let id = ci_field(user_obj, "id")
                .and_then(Value::as_str)
                .unwrap_or("");
            let addr = ci_field(host_obj, "address")
                .and_then(Value::as_str)
                .unwrap_or(&profile.address);
            let port = ci_field(host_obj, "port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
                .unwrap_or(profile.port);
            let mut params = Vec::new();
            let enc = ci_field(user_obj, "encryption")
                .and_then(Value::as_str)
                .unwrap_or("none");
            params.push(("encryption".to_string(), enc.to_string()));
            if let Some(flow) = ci_field(user_obj, "flow")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                params.push(("flow".to_string(), flow.to_string()));
            }
            append_stream_query_params(&stream, &mut params);
            let query: String = params
                .iter()
                .map(|(k, v)| format!("{k}={}", encode_percent(v)))
                .collect::<Vec<_>>()
                .join("&");
            Ok(format!(
                "vless://{}@{}:{port}?{query}#{frag}",
                encode_percent(id),
                format_uri_host(addr)
            ))
        }
        "trojan" => {
            let settings = ci_field(outbound, "settings").ok_or("missing settings")?;
            let srv = ci_field(settings, "servers")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .unwrap_or(settings);
            let pass = ci_field(srv, "password")
                .and_then(Value::as_str)
                .unwrap_or("");
            let addr = ci_field(srv, "address")
                .and_then(Value::as_str)
                .unwrap_or(&profile.address);
            let port = ci_field(srv, "port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
                .unwrap_or(profile.port);
            let mut params = Vec::new();
            append_stream_query_params(&stream, &mut params);
            let query: String = params
                .iter()
                .map(|(k, v)| format!("{k}={}", encode_percent(v)))
                .collect::<Vec<_>>()
                .join("&");
            Ok(format!(
                "trojan://{}@{}:{port}?{query}#{frag}",
                encode_percent(pass),
                format_uri_host(addr)
            ))
        }
        "vmess" => {
            let settings = ci_field(outbound, "settings").ok_or("missing settings")?;
            let (host_obj, user) = if let Some(vnext) = ci_field(settings, "vnext")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
            {
                let u = ci_field(vnext, "users")
                    .and_then(Value::as_array)
                    .and_then(|a| a.first())
                    .ok_or("missing user")?;
                (vnext, u)
            } else {
                (settings, settings)
            };
            let addr = ci_field(host_obj, "address")
                .and_then(Value::as_str)
                .unwrap_or(&profile.address);
            let port = ci_field(host_obj, "port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
                .unwrap_or(profile.port);
            let net_raw = ci_field(&stream, "network")
                .and_then(Value::as_str)
                .unwrap_or("tcp")
                .to_ascii_lowercase();
            let net = if net_raw == "raw" {
                "tcp"
            } else {
                net_raw.as_str()
            };
            let tls = ci_field(&stream, "security")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let tls_obj = ci_field(&stream, "tlsSettings");
            let sni = tls_obj
                .and_then(|t| ci_field(t, "serverName"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let fp = tls_obj
                .and_then(|t| ci_field(t, "fingerprint"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let (host, path) = match net_raw.as_str() {
                "ws" => {
                    let ws = ci_field(&stream, "wsSettings");
                    (
                        ws.and_then(|w| {
                            ci_field(w, "headers")
                                .and_then(|h| ci_field(h, "host"))
                                .or_else(|| ci_field(w, "host"))
                        })
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                        ws.and_then(|w| ci_field(w, "path"))
                            .and_then(Value::as_str)
                            .unwrap_or(""),
                    )
                }
                "grpc" => {
                    let g = ci_field(&stream, "grpcSettings");
                    (
                        g.and_then(|o| ci_field(o, "authority"))
                            .and_then(Value::as_str)
                            .unwrap_or(""),
                        g.and_then(|o| ci_field(o, "serviceName"))
                            .and_then(Value::as_str)
                            .unwrap_or(""),
                    )
                }
                "httpupgrade" => {
                    let hu = ci_field(&stream, "httpupgradeSettings");
                    (
                        hu.and_then(|o| ci_field(o, "host"))
                            .and_then(Value::as_str)
                            .unwrap_or(""),
                        hu.and_then(|o| ci_field(o, "path"))
                            .and_then(Value::as_str)
                            .unwrap_or(""),
                    )
                }
                "xhttp" => {
                    let xh = ci_field(&stream, "xhttpSettings");
                    (
                        xh.and_then(|o| ci_field(o, "host"))
                            .and_then(Value::as_str)
                            .unwrap_or(""),
                        xh.and_then(|o| ci_field(o, "path"))
                            .and_then(Value::as_str)
                            .unwrap_or(""),
                    )
                }
                _ => ("", ""),
            };
            let vmess_obj = json!({
                "v": "2",
                "ps": profile.name,
                "add": addr,
                "port": port.to_string(),
                "id": ci_field(user, "id").and_then(Value::as_str).unwrap_or(""),
                "aid": ci_field(user, "alterId").and_then(Value::as_u64).unwrap_or(0).to_string(),
                "scy": ci_field(user, "security").and_then(Value::as_str).unwrap_or("auto"),
                "net": net,
                "type": "none",
                "host": host,
                "path": path,
                "tls": if tls == "tls" { "tls" } else { "" },
                "sni": sni,
                "fp": fp,
            });
            let encoded = general_purpose::STANDARD.encode(vmess_obj.to_string().as_bytes());
            Ok(format!("vmess://{encoded}"))
        }
        "shadowsocks" => {
            let settings = ci_field(outbound, "settings").ok_or("missing settings")?;
            let srv = ci_field(settings, "servers")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .unwrap_or(settings);
            let method = ci_field(srv, "method")
                .and_then(Value::as_str)
                .unwrap_or("");
            let pass = ci_field(srv, "password")
                .and_then(Value::as_str)
                .unwrap_or("");
            let addr = ci_field(srv, "address")
                .and_then(Value::as_str)
                .unwrap_or(&profile.address);
            let port = ci_field(srv, "port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
                .unwrap_or(profile.port);
            let userinfo = if method.to_ascii_lowercase().starts_with("2022-") {
                format!("{}:{}", encode_percent(method), encode_percent(pass))
            } else {
                general_purpose::URL_SAFE_NO_PAD.encode(format!("{method}:{pass}").as_bytes())
            };
            Ok(format!(
                "ss://{userinfo}@{}:{port}#{frag}",
                format_uri_host(addr)
            ))
        }
        _ => serde_json::to_string_pretty(outbound).map_err(|e| e.to_string()),
    }
}

fn decode_percent(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

fn decode_base64_bytes(input: &str) -> Option<Vec<u8>> {
    let clean: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty() {
        return None;
    }
    let normalized = clean.replace('-', "+").replace('_', "/");
    let padded = match normalized.len() % 4 {
        0 => normalized,
        2 => format!("{normalized}=="),
        3 => format!("{normalized}="),
        _ => return None,
    };
    general_purpose::STANDARD.decode(padded.as_bytes()).ok()
}

fn decode_base64_utf8(input: &str) -> Option<String> {
    decode_base64_bytes(input).and_then(|b| String::from_utf8(b).ok())
}

fn query_map(url: &Url) -> HashMap<String, String> {
    // Parse raw query with RFC 3986 percent-decoding instead of `url.query_pairs()` so literal `+`
    // in paths or base64 keys (`pbk`, `encryption`, `path`) is preserved rather than turned into space.
    let mut map = HashMap::new();
    let Some(raw) = url.query() else {
        return map;
    };
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(decode_percent(k).to_ascii_lowercase(), decode_percent(v));
    }
    map
}

fn parse_bool_flag(v: Option<&String>) -> bool {
    matches!(
        v.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes")
    )
}

fn clean_host(url: &Url) -> Result<String, String> {
    let host = url
        .host_str()
        .ok_or_else(|| "Не указан адрес сервера.".to_string())?;
    Ok(host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
        .to_string())
}

fn require_port(url: &Url) -> Result<u16, String> {
    url.port()
        .filter(|&p| p > 0)
        .ok_or_else(|| "Не указан порт сервера.".to_string())
}

fn build_stream_settings(
    net_raw: &str,
    sec_raw: &str,
    host_fallback: &str,
    q: &HashMap<String, String>,
) -> Result<(Value, String, String, bool), String> {
    let net_lower = net_raw.trim().to_ascii_lowercase();
    let (network, transport_label) = match net_lower.as_str() {
        "" | "tcp" | "raw" => ("raw", "TCP"),
        "ws" | "websocket" => ("ws", "WS"),
        "grpc" => ("grpc", "gRPC"),
        "xhttp" | "splithttp" => ("xhttp", "XHTTP"),
        "httpupgrade" => ("httpupgrade", "HTTPUpgrade"),
        other => {
            return Err(format!("Неподдерживаемый транспорт «{other}»."));
        }
    };

    let sec_lower = sec_raw.trim().to_ascii_lowercase();
    let (security, security_label) = match sec_lower.as_str() {
        "" | "none" => ("none", "NONE"),
        "tls" => ("tls", "TLS"),
        "reality" => ("reality", "REALITY"),
        other => {
            return Err(format!("Неподдерживаемый тип безопасности «{other}»."));
        }
    };

    let mut stream = Map::new();
    stream.insert("network".to_string(), Value::String(network.to_string()));
    stream.insert("security".to_string(), Value::String(security.to_string()));
    let mut allow_insecure = false;

    match security {
        "tls" => {
            let sni = q
                .get("sni")
                .or_else(|| q.get("servername"))
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|| host_fallback.to_string());
            let mut tls = Map::new();
            tls.insert("serverName".to_string(), Value::String(sni));
            if let Some(fp) = q.get("fp").filter(|s| !s.trim().is_empty()) {
                tls.insert(
                    "fingerprint".to_string(),
                    Value::String(fp.trim().to_string()),
                );
            }
            if let Some(alpn) = q.get("alpn").filter(|s| !s.trim().is_empty()) {
                let list: Vec<Value> = alpn
                    .split(',')
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .map(|s| Value::String(s.to_string()))
                    .collect();
                if !list.is_empty() {
                    tls.insert("alpn".to_string(), Value::Array(list));
                }
            }
            // Xray-core v26.11+ removed `allowInsecure` (exit 23) in favor of `pcs` and `vcn`.
            // Record the flag on ServerProfile for UI visibility without emitting the removed field.
            if parse_bool_flag(q.get("allowinsecure").or_else(|| q.get("insecure"))) {
                allow_insecure = true;
            }
            if let Some(pcs) = q
                .get("pcs")
                .or_else(|| q.get("pinnedpeercertsha256"))
                .filter(|s| !s.trim().is_empty())
            {
                tls.insert(
                    "pinnedPeerCertSha256".to_string(),
                    Value::String(pcs.trim().to_string()),
                );
            }
            if let Some(vcn) = q
                .get("vcn")
                .or_else(|| q.get("verifypeercertbyname"))
                .filter(|s| !s.trim().is_empty())
            {
                tls.insert(
                    "verifyPeerCertByName".to_string(),
                    Value::String(vcn.trim().to_string()),
                );
            }
            if let Some(ech) = q
                .get("ech")
                .or_else(|| q.get("echconfiglist"))
                .filter(|s| !s.trim().is_empty())
            {
                let ech_trimmed = ech.trim();
                if !crate::xray::config::is_safe_ech_config_list(ech_trimmed) {
                    return Err(
                        "Параметр ech (echConfigList) должен содержать только статический base64 без URL/DoH."
                            .to_string(),
                    );
                }
                tls.insert(
                    "echConfigList".to_string(),
                    Value::String(ech_trimmed.to_string()),
                );
            }
            stream.insert("tlsSettings".to_string(), Value::Object(tls));
        }
        "reality" => {
            let pbk = q
                .get("pbk")
                .or_else(|| q.get("publickey"))
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Reality требует параметр pbk (publicKey).".to_string())?;
            let sni = q
                .get("sni")
                .or_else(|| q.get("servername"))
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or(host_fallback);
            let fp = q
                .get("fp")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("chrome");
            let mut reality = Map::new();
            reality.insert("publicKey".to_string(), Value::String(pbk.to_string()));
            reality.insert("serverName".to_string(), Value::String(sni.to_string()));
            reality.insert("fingerprint".to_string(), Value::String(fp.to_string()));
            if let Some(sid) = q.get("sid").or_else(|| q.get("shortid")) {
                reality.insert("shortId".to_string(), Value::String(sid.trim().to_string()));
            }
            if let Some(spx) = q
                .get("spx")
                .or_else(|| q.get("spiderx"))
                .filter(|s| !s.trim().is_empty())
            {
                reality.insert("spiderX".to_string(), Value::String(spx.trim().to_string()));
            }
            if let Some(pqv) = q
                .get("pqv")
                .or_else(|| q.get("mldsa65verify"))
                .filter(|s| !s.trim().is_empty())
            {
                reality.insert(
                    "mldsa65Verify".to_string(),
                    Value::String(pqv.trim().to_string()),
                );
            }
            stream.insert("realitySettings".to_string(), Value::Object(reality));
        }
        _ => {}
    }

    match network {
        "ws" => {
            let mut ws = Map::new();
            let path = q
                .get("path")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| "/".to_string());
            ws.insert("path".to_string(), Value::String(path));
            if let Some(host) = q.get("host").filter(|s| !s.trim().is_empty()) {
                ws.insert("host".to_string(), Value::String(host.trim().to_string()));
            }
            stream.insert("wsSettings".to_string(), Value::Object(ws));
        }
        "grpc" => {
            let mut grpc = Map::new();
            let service = q
                .get("servicename")
                .or_else(|| q.get("path"))
                .cloned()
                .unwrap_or_default();
            grpc.insert("serviceName".to_string(), Value::String(service));
            if let Some(auth) = q.get("authority").filter(|s| !s.trim().is_empty()) {
                grpc.insert(
                    "authority".to_string(),
                    Value::String(auth.trim().to_string()),
                );
            }
            if q.get("mode")
                .is_some_and(|m| m.eq_ignore_ascii_case("multi"))
            {
                grpc.insert("multiMode".to_string(), Value::Bool(true));
            }
            stream.insert("grpcSettings".to_string(), Value::Object(grpc));
        }
        "xhttp" => {
            let mut xhttp = Map::new();
            let path = q
                .get("path")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| "/".to_string());
            xhttp.insert("path".to_string(), Value::String(path));
            if let Some(host) = q.get("host").filter(|s| !s.trim().is_empty()) {
                xhttp.insert("host".to_string(), Value::String(host.trim().to_string()));
            }
            if let Some(mode) = q.get("mode").filter(|s| !s.trim().is_empty()) {
                xhttp.insert("mode".to_string(), Value::String(mode.trim().to_string()));
            }
            if let Some(extra_raw) = q.get("extra").filter(|s| !s.trim().is_empty()) {
                let extra_val: Value = serde_json::from_str(extra_raw.trim())
                    .map_err(|e| format!("Некорректный JSON в параметре XHTTP extra=: {e}"))?;
                if !extra_val.is_object() {
                    return Err("Параметр XHTTP extra= должен быть JSON-объектом.".to_string());
                }
                if crate::xray::config::has_duplicate_ci_keys(&extra_val) {
                    return Err(
                        "Параметр XHTTP extra= содержит дублирующиеся ключи в разном регистре."
                            .to_string(),
                    );
                }
                crate::xray::config::validate_outbound_safety(&extra_val)?;
                xhttp.insert("extra".to_string(), extra_val);
            }
            stream.insert("xhttpSettings".to_string(), Value::Object(xhttp));
        }
        "raw" => {
            if q.get("headertype")
                .is_some_and(|h| h.trim().eq_ignore_ascii_case("http"))
            {
                let mut req = Map::new();
                if let Some(path) = q.get("path").filter(|s| !s.trim().is_empty()) {
                    let paths: Vec<Value> = path
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| Value::String(s.to_string()))
                        .collect();
                    if !paths.is_empty() {
                        req.insert("path".to_string(), Value::Array(paths));
                    }
                }
                if let Some(host) = q.get("host").filter(|s| !s.trim().is_empty()) {
                    let hosts: Vec<Value> = host
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| Value::String(s.to_string()))
                        .collect();
                    if !hosts.is_empty() {
                        req.insert("headers".to_string(), json!({ "Host": hosts }));
                    }
                }
                let mut header = Map::new();
                header.insert("type".to_string(), Value::String("http".to_string()));
                if !req.is_empty() {
                    header.insert("request".to_string(), Value::Object(req));
                }
                stream.insert("rawSettings".to_string(), json!({ "header": header }));
            }
        }
        "httpupgrade" => {
            let mut hu = Map::new();
            let path = q
                .get("path")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| "/".to_string());
            hu.insert("path".to_string(), Value::String(path));
            if let Some(host) = q.get("host").filter(|s| !s.trim().is_empty()) {
                hu.insert("host".to_string(), Value::String(host.trim().to_string()));
            }
            stream.insert("httpupgradeSettings".to_string(), Value::Object(hu));
        }
        _ => {}
    }

    Ok((
        Value::Object(stream),
        security_label.to_string(),
        transport_label.to_string(),
        allow_insecure,
    ))
}

fn first_host_fallback<'a>(q: &'a HashMap<String, String>, address: &'a str) -> &'a str {
    q.get("host")
        .and_then(|raw| raw.split(',').map(str::trim).find(|h| !h.is_empty()))
        .unwrap_or(address)
}

pub(crate) fn is_private_or_local_target_host(host: &str) -> bool {
    let bare = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if bare.is_empty() {
        return false;
    }
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                !v4.is_unspecified() && (v4.is_private() || v4.is_loopback() || v4.is_link_local())
            }
            IpAddr::V6(v6) => {
                !v6.is_unspecified()
                    && (v6.is_loopback()
                        || (v6.segments()[0] & 0xfe00) == 0xfc00
                        || (v6.segments()[0] & 0xffc0) == 0xfe80
                        || v6.to_ipv4_mapped().is_some_and(|v4| {
                            !v4.is_unspecified()
                                && (v4.is_private() || v4.is_loopback() || v4.is_link_local())
                        }))
            }
        };
    }
    let lower = bare.to_ascii_lowercase();
    !lower.contains('.')
        || lower == "localhost"
        || lower == "home.arpa"
        || lower.ends_with(".localhost")
        || lower.ends_with(".localdomain")
        || lower.ends_with(".lan")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa")
        || lower.ends_with(".test")
        || lower.ends_with(".example")
        || lower.ends_with(".invalid")
}

/// Validates VLESS `encryption` format, matching Xray-core's strict parser:
/// exact `"none"` or `mlkem768x25519plus.<mode>.<0rtt|1rtt>[.<padding>...].<key>...` (no outer whitespace).
/// Padding blocks follow Xray's `ParsePadding`: >= 3 non-negative u64 fields separated by `-`;
/// first block requires `v0 >= 100 && v1 >= 35 && v2 >= 35`, subsequent blocks allow any u64,
/// and the sum of `max(v1, v2)` across even-indexed blocks must be `<= 65553`.
pub(crate) fn is_valid_vless_encryption(raw: &str) -> bool {
    if raw.is_empty() || raw == "none" {
        return true;
    }
    if raw != raw.trim() {
        return false;
    }
    let parts: Vec<&str> = raw.split('.').collect();
    if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
        return false;
    }
    if !matches!(parts[1], "native" | "xorpub" | "random") {
        return false;
    }
    if !matches!(parts[2], "0rtt" | "1rtt") {
        return false;
    }
    let mut key_start = 3usize;
    let mut pad_idx = 0usize;
    let mut even_max_sum: u64 = 0;
    while key_start < parts.len() {
        let seg = parts[key_start];
        let nums: Vec<&str> = seg.split('-').collect();
        if nums.len() >= 3
            && nums
                .iter()
                .all(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
        {
            let Ok(v0) = nums[0].parse::<u64>() else {
                return false;
            };
            let Ok(v1) = nums[1].parse::<u64>() else {
                return false;
            };
            let Ok(v2) = nums[2].parse::<u64>() else {
                return false;
            };
            if pad_idx == 0 && (v0 < 100 || v1 < 35 || v2 < 35) {
                return false;
            }
            if pad_idx.is_multiple_of(2) {
                even_max_sum = even_max_sum.saturating_add(v1.max(v2));
                if even_max_sum > 65553 {
                    return false;
                }
            }
            pad_idx += 1;
            key_start += 1;
        } else {
            break;
        }
    }
    let keys = &parts[key_start..];
    // Xray accepts raw base64url X25519 (32B -> 43 chars) and ML-KEM-768 encapsulation keys (1184B -> 1579 chars).
    !keys.is_empty()
        && keys.iter().all(|seg| {
            matches!(seg.len(), 43 | 1579)
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

/// Unified protocol crypto & TLS validator invoked from URI import, JSON import, backup restore,
/// and config generation (`validate_outbound_safety`).
pub(crate) fn validate_outbound_crypto_and_tls(outbound: &Value) -> Result<(), String> {
    let Some(obj) = outbound.as_object() else {
        return Ok(());
    };
    let Some(proto) = crate::xray::config::get_ci(obj, "protocol").and_then(Value::as_str) else {
        return Ok(());
    };
    let proto_lower = proto.trim().to_ascii_lowercase();
    let mut normalized = outbound.clone();
    if let Some(norm_obj) = normalized.as_object_mut() {
        crate::xray::config::flatten_outbound_settings(norm_obj);
    }
    let Some(settings) = ci_field(&normalized, "settings") else {
        return Ok(());
    };
    let stream_sec = ci_field(&normalized, "streamSettings")
        .and_then(|s| ci_field(s, "security"))
        .and_then(Value::as_str)
        .map(str::trim);
    let normalized_sec = match stream_sec {
        Some("") | None => "none",
        Some(s) => s,
    };

    match proto_lower.as_str() {
        "vless" => {
            let enc = ci_field(settings, "encryption")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("none");
            if !is_valid_vless_encryption(enc) {
                return Err(format!(
                    "Некорректное значение VLESS encryption «{enc}» (отклонено для защиты ядра)."
                ));
            }
            if let Some(addr) = ci_field(settings, "address").and_then(Value::as_str) {
                if normalized_sec.eq_ignore_ascii_case("none")
                    && enc == "none"
                    && !is_private_or_local_target_host(addr)
                {
                    return Err(
                        "VLESS без TLS/REALITY и шифрования (security=none, encryption=none) запрещён Xray-core для публичных адресов."
                            .to_string(),
                    );
                }
            }
        }
        "trojan" => {
            if let Some(addr) = ci_field(settings, "address").and_then(Value::as_str) {
                if normalized_sec.eq_ignore_ascii_case("none")
                    && !is_private_or_local_target_host(addr)
                {
                    return Err(
                        "Trojan без TLS (security=none) не поддерживается Xray-core для публичных адресов."
                            .to_string(),
                    );
                }
            }
        }
        "shadowsocks" => {
            if let Some(method) = ci_field(settings, "method")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if !is_supported_ss_cipher(method) {
                    return Err(format!(
                        "Метод шифрования Shadowsocks «{method}» не поддерживается ядром Xray-core."
                    ));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn parse_vless(uri: &str) -> Result<ServerProfile, String> {
    let url = Url::parse(uri).map_err(|e| format!("Некорректная VLESS-ссылка: {e}"))?;
    let uuid = decode_percent(url.username());
    if uuid.trim().is_empty() {
        return Err("В VLESS-ссылке отсутствует UUID.".to_string());
    }
    let address = clean_host(&url)?;
    let port = require_port(&url)?;
    let q = query_map(&url);

    let net = q.get("type").map(String::as_str).unwrap_or("tcp");
    let sec = match q.get("security").map(|s| s.trim()) {
        Some("") | None => "none",
        Some(s) => s,
    };
    let encryption = q
        .get("encryption")
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "none".to_string());
    if !is_valid_vless_encryption(&encryption) {
        return Err(format!(
            "Некорректное значение VLESS encryption «{encryption}» (отклонено для защиты ядра)."
        ));
    }
    if sec.eq_ignore_ascii_case("none")
        && encryption.eq_ignore_ascii_case("none")
        && !is_private_or_local_target_host(&address)
    {
        return Err(
            "VLESS без TLS/REALITY и шифрования (security=none, encryption=none) запрещён Xray-core для публичных адресов."
                .to_string(),
        );
    }
    let sni_fallback = first_host_fallback(&q, &address);
    let (stream_settings, sec_label, transport_label, allow_insecure) =
        build_stream_settings(net, sec, sni_fallback, &q)?;

    let mut settings = json!({
        "address": address,
        "port": port,
        "id": uuid,
        "encryption": encryption,
    });
    if let Some(flow) = q.get("flow").filter(|s| !s.trim().is_empty()) {
        settings["flow"] = Value::String(flow.trim().to_string());
    }

    let outbound = json!({
        "protocol": "vless",
        "settings": settings,
        "streamSettings": stream_settings
    });

    let name = clean_display_name(
        &url.fragment()
            .map(decode_percent)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("{address}:{port}")),
    );

    Ok(ServerProfile {
        id: next_id("srv"),
        name,
        protocol: "VLESS".to_string(),
        security: sec_label,
        transport: transport_label,
        address,
        port,
        ping_ms: None,
        subscription_id: None,
        allow_insecure,
        raw_uri: None,
        outbound,
    })
}

fn parse_trojan(uri: &str) -> Result<ServerProfile, String> {
    let url = Url::parse(uri).map_err(|e| format!("Некорректная Trojan-ссылка: {e}"))?;
    let password = match url.password() {
        Some(pass) => format!(
            "{}:{}",
            decode_percent(url.username()),
            decode_percent(pass)
        ),
        None => decode_percent(url.username()),
    };
    if password.is_empty() {
        return Err("В Trojan-ссылке отсутствует пароль.".to_string());
    }
    let address = clean_host(&url)?;
    let port = require_port(&url)?;
    let q = query_map(&url);

    let net = q.get("type").map(String::as_str).unwrap_or("tcp");
    let sec = match q.get("security").map(|s| s.trim()) {
        Some("") => "none",
        Some(s) => s,
        None => "tls",
    };
    if sec.eq_ignore_ascii_case("none") && !is_private_or_local_target_host(&address) {
        return Err(
            "Trojan без TLS (security=none) не поддерживается Xray-core для публичных адресов."
                .to_string(),
        );
    }
    let sni_fallback = first_host_fallback(&q, &address);
    let (stream_settings, sec_label, transport_label, allow_insecure) =
        build_stream_settings(net, sec, sni_fallback, &q)?;

    let outbound = json!({
        "protocol": "trojan",
        "settings": {
            "address": address,
            "port": port,
            "password": password
        },
        "streamSettings": stream_settings
    });

    let name = clean_display_name(
        &url.fragment()
            .map(decode_percent)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("{address}:{port}")),
    );

    Ok(ServerProfile {
        id: next_id("srv"),
        name,
        protocol: "Trojan".to_string(),
        security: sec_label,
        transport: transport_label,
        address,
        port,
        ping_ms: None,
        subscription_id: None,
        allow_insecure,
        raw_uri: None,
        outbound,
    })
}

fn parse_vmess(uri: &str) -> Result<ServerProfile, String> {
    let rest = uri
        .split_once("://")
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("vmess"))
        .map(|(_, r)| r)
        .ok_or_else(|| "Некорректная VMess-ссылка.".to_string())?;

    // Format 1: standard base64-encoded JSON (`vmess://<base64-json>`).
    if !rest.contains('@') {
        let json_str = decode_base64_utf8(rest)
            .ok_or_else(|| "Не удалось декодировать base64 в VMess-ссылке.".to_string())?;
        let obj: Value = serde_json::from_str(&json_str)
            .map_err(|e| format!("Некорректный JSON внутри VMess-ссылки: {e}"))?;
        let address = obj
            .get("add")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "В VMess отсутствует поле add (адрес).".to_string())?
            .to_string();
        let port: u16 = match obj.get("port") {
            Some(Value::Number(n)) => n
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .filter(|&p| p > 0),
            Some(Value::String(s)) => s.trim().parse::<u16>().ok().filter(|&p| p > 0),
            _ => None,
        }
        .ok_or_else(|| "В VMess указан некорректный порт.".to_string())?;
        let uuid = obj
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "В VMess отсутствует поле id (UUID).".to_string())?
            .to_string();
        let security_cipher = obj
            .get("scy")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("auto")
            .to_string();
        let net = obj.get("net").and_then(Value::as_str).unwrap_or("tcp");
        let tls = obj.get("tls").and_then(Value::as_str).unwrap_or("none");

        let mut q = HashMap::new();
        for (src, dst) in [
            ("host", "host"),
            ("path", "path"),
            ("sni", "sni"),
            ("alpn", "alpn"),
            ("fp", "fp"),
            ("mode", "mode"),
            ("authority", "authority"),
            ("serviceName", "servicename"),
        ] {
            if let Some(val) = obj.get(src).and_then(Value::as_str) {
                if !val.trim().is_empty() {
                    q.insert(dst.to_string(), val.trim().to_string());
                }
            }
        }
        if let Some(ht) = obj
            .get("type")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
        {
            if net.eq_ignore_ascii_case("grpc")
                || net.eq_ignore_ascii_case("xhttp")
                || net.eq_ignore_ascii_case("splithttp")
            {
                q.entry("mode".to_string())
                    .or_insert_with(|| ht.to_string());
            } else {
                q.insert("headertype".to_string(), ht.to_string());
            }
        }
        if obj
            .get("skip-cert-verify")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            q.insert("allowinsecure".to_string(), "1".to_string());
        }

        let host_fallback = first_host_fallback(&q, &address);
        let (stream_settings, sec_label, transport_label, allow_insecure) =
            build_stream_settings(net, tls, host_fallback, &q)?;

        let outbound = json!({
            "protocol": "vmess",
            "settings": {
                "address": address,
                "port": port,
                "id": uuid,
                "security": security_cipher
            },
            "streamSettings": stream_settings
        });

        let name = clean_display_name(
            obj.get("ps")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&format!("{address}:{port}")),
        );

        // Show transport in second badge when no TLS (e.g. VMess WS) or TLS when TLS is used.
        let badge_sec = if sec_label == "NONE" {
            transport_label.clone()
        } else {
            sec_label
        };

        return Ok(ServerProfile {
            id: next_id("srv"),
            name,
            protocol: "VMess".to_string(),
            security: badge_sec,
            transport: transport_label,
            address,
            port,
            ping_ms: None,
            subscription_id: None,
            allow_insecure,
            raw_uri: None,
            outbound,
        });
    }

    // Format 2: URI query form (`vmess://uuid@host:port?type=ws&security=tls#name`).
    let url = Url::parse(uri).map_err(|e| format!("Некорректная VMess-ссылка: {e}"))?;
    let uuid = decode_percent(url.username());
    if uuid.trim().is_empty() {
        return Err("В VMess-ссылке отсутствует UUID.".to_string());
    }
    let address = clean_host(&url)?;
    let port = require_port(&url)?;
    let q = query_map(&url);
    let net = q.get("type").map(String::as_str).unwrap_or("tcp");
    let sec = q.get("security").map(String::as_str).unwrap_or("none");
    let sni_fallback = first_host_fallback(&q, &address);
    let (stream_settings, sec_label, transport_label, allow_insecure) =
        build_stream_settings(net, sec, sni_fallback, &q)?;
    let cipher = q
        .get("encryption")
        .or_else(|| q.get("scy"))
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| "auto".to_string());

    let outbound = json!({
        "protocol": "vmess",
        "settings": {
            "address": address,
            "port": port,
            "id": uuid,
            "security": cipher
        },
        "streamSettings": stream_settings
    });

    let name = clean_display_name(
        &url.fragment()
            .map(decode_percent)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("{address}:{port}")),
    );
    let badge_sec = if sec_label == "NONE" {
        transport_label.clone()
    } else {
        sec_label
    };

    Ok(ServerProfile {
        id: next_id("srv"),
        name,
        protocol: "VMess".to_string(),
        security: badge_sec,
        transport: transport_label,
        address,
        port,
        ping_ms: None,
        subscription_id: None,
        allow_insecure,
        raw_uri: None,
        outbound,
    })
}

fn parse_shadowsocks(uri: &str) -> Result<ServerProfile, String> {
    let rest = uri
        .split_once("://")
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("ss"))
        .map(|(_, r)| r)
        .ok_or_else(|| "Некорректная Shadowsocks-ссылка.".to_string())?;

    let (without_frag, frag) = match rest.split_once('#') {
        Some((l, r)) => (l, Some(decode_percent(r))),
        None => (rest, None),
    };
    let (body, query) = match without_frag.split_once('?') {
        Some((l, r)) => (l, Some(r)),
        None => (without_frag, None),
    };

    if let Some(q) = query {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k.trim().eq_ignore_ascii_case("plugin") && !v.trim().is_empty() {
                    return Err(
                        "Плагины Shadowsocks (SIP003, параметр plugin=) не поддерживаются ядром Xray-core."
                            .to_string(),
                    );
                }
            }
        }
    }

    let (method, password, address, port) =
        if let Some((userinfo, hostport)) = body.rsplit_once('@') {
            // SIP002: userinfo may be plain `method:password` (percent-encoded) or base64(method:password).
            let (method, password) = if let Some((m, p)) = userinfo.split_once(':') {
                (decode_percent(m), decode_percent(p))
            } else {
                let unescaped = decode_percent(userinfo);
                let decoded = decode_base64_utf8(&unescaped)
                    .ok_or_else(|| "Не удалось декодировать userinfo в ss://.".to_string())?;
                let (m, p) = decoded
                    .split_once(':')
                    .ok_or_else(|| "Некорректный формат method:password в ss://.".to_string())?;
                (m.to_string(), p.to_string())
            };
            let (addr, port) = split_host_port(hostport)?;
            (method, password, addr, port)
        } else {
            // Legacy full base64: `ss://base64(method:password@host:port)#name`.
            let decoded = decode_base64_utf8(body)
                .ok_or_else(|| "Не удалось декодировать legacy ss:// ссылку.".to_string())?;
            let (creds, hostport) = decoded
                .rsplit_once('@')
                .ok_or_else(|| "В legacy ss:// отсутствует разделитель '@'.".to_string())?;
            let (m, p) = creds
                .split_once(':')
                .ok_or_else(|| "В legacy ss:// отсутствует разделитель ':'.".to_string())?;
            let (addr, port) = split_host_port(hostport)?;
            (m.to_string(), p.to_string(), addr, port)
        };

    if method.trim().is_empty() || password.is_empty() {
        return Err("В ss:// не указан метод шифрования или пароль.".to_string());
    }
    if !is_supported_ss_cipher(&method) {
        return Err(format!(
            "Метод шифрования Shadowsocks «{method}» не поддерживается ядром Xray-core (используйте AEAD или SS2022)."
        ));
    }

    let sec_badge = if method.to_ascii_lowercase().starts_with("2022-") {
        "SS2022"
    } else {
        "AEAD"
    };

    let outbound = json!({
        "protocol": "shadowsocks",
        "settings": {
            "address": address,
            "port": port,
            "method": method,
            "password": password
        }
    });

    let name = clean_display_name(
        &frag
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("{address}:{port}")),
    );

    Ok(ServerProfile {
        id: next_id("srv"),
        name,
        protocol: "Shadowsocks".to_string(),
        security: sec_badge.to_string(),
        transport: "TCP".to_string(),
        address,
        port,
        ping_ms: None,
        subscription_id: None,
        allow_insecure: false,
        raw_uri: None,
        outbound,
    })
}

fn is_supported_ss_cipher(method: &str) -> bool {
    matches!(
        method.trim().to_ascii_lowercase().as_str(),
        "2022-blake3-aes-128-gcm"
            | "2022-blake3-aes-256-gcm"
            | "2022-blake3-chacha20-poly1305"
            | "aes-128-gcm"
            | "aes-256-gcm"
            | "aead_aes_128_gcm"
            | "aead_aes_256_gcm"
            | "chacha20-poly1305"
            | "chacha20-ietf-poly1305"
            | "aead_chacha20_poly1305"
            | "xchacha20-poly1305"
            | "xchacha20-ietf-poly1305"
            | "aead_xchacha20_poly1305"
    )
}

fn split_host_port(hostport: &str) -> Result<(String, u16), String> {
    let trimmed = hostport.trim().trim_end_matches('/');
    // Use a non-special scheme (`ss://`) so `url::Url` never strips default port `:80`/`:443`.
    let dummy = format!("ss://{trimmed}");
    let parsed = Url::parse(&dummy).map_err(|_| format!("Некорректный адрес:порт «{trimmed}»."))?;
    let host = clean_host(&parsed)?;
    let port = require_port(&parsed)?;
    Ok((host, port))
}

fn parse_xray_json(raw: &str) -> ParseBatchResult {
    let mut res = ParseBatchResult::default();
    let value: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(err) => {
            res.errors.push(format!("Ошибка разбора JSON: {err}"));
            return res;
        }
    };

    let mut candidates: Vec<(&Value, Option<&str>)> = Vec::new();
    let root_remarks = ci_field(&value, "remarks")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(arr) = ci_field(&value, "outbounds").and_then(Value::as_array) {
        candidates.extend(arr.iter().map(|v| (v, root_remarks)));
    } else if let Some(arr) = value.as_array() {
        for elem in arr {
            let elem_remarks = ci_field(elem, "remarks")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(nested) = ci_field(elem, "outbounds").and_then(Value::as_array) {
                candidates.extend(nested.iter().map(|v| (v, elem_remarks)));
            } else {
                candidates.push((elem, elem_remarks));
            }
        }
    } else {
        candidates.push((&value, root_remarks));
    }

    let mut looks_like_singbox = false;
    let mut truncated_servers = false;
    for (item, remarks_hint) in candidates {
        let Some(proto) = ci_field(item, "protocol").and_then(Value::as_str) else {
            if ci_field(item, "type").and_then(Value::as_str).is_some() {
                looks_like_singbox = true;
            }
            continue;
        };
        let proto_lower = proto.to_ascii_lowercase();
        if matches!(
            proto_lower.as_str(),
            "freedom" | "blackhole" | "dns" | "loopback"
        ) {
            continue;
        }
        if res.servers.len() >= MAX_IMPORT_SERVERS {
            truncated_servers = true;
            break;
        }
        match server_from_outbound_json(item, &proto_lower, remarks_hint) {
            Ok(srv) => res.servers.push(srv),
            Err(err) => {
                if res.errors.len() < 50 {
                    res.errors.push(err);
                }
            }
        }
    }
    if truncated_servers {
        res.errors.push(format!(
            "Превышен лимит импорта ({MAX_IMPORT_SERVERS} серверов) — остальные outbounds пропущены."
        ));
    }

    if res.servers.is_empty() && res.errors.is_empty() {
        if looks_like_singbox {
            res.errors.push(
                "Формат sing-box JSON не поддерживается — используйте Xray JSON или ссылки vless:// / vmess:// / trojan:// / ss://."
                    .to_string(),
            );
        } else {
            res.errors.push(
                "В JSON не найдено прокси-outbounds (vless, vmess, trojan, shadowsocks)."
                    .to_string(),
            );
        }
    }
    res
}

fn server_from_outbound_json(
    item: &Value,
    proto_lower: &str,
    remarks_hint: Option<&str>,
) -> Result<ServerProfile, String> {
    if crate::xray::config::has_duplicate_ci_keys(item) {
        return Err(
            "JSON outbound содержит дублирующиеся ключи в разном регистре и отклонён.".to_string(),
        );
    }
    crate::xray::config::validate_outbound_safety(item)?;

    // Sanitize and flatten FIRST so every extracted/validated field (address, port, cipher,
    // encryption) matches the exact payload that Xray-core will execute.
    let mut cleaned_outbound = item.clone();
    if let Some(obj) = cleaned_outbound.as_object_mut() {
        sanitize_outbound_json(obj);
        crate::xray::config::flatten_outbound_settings(obj);
    }
    let settings = ci_field(&cleaned_outbound, "settings")
        .filter(|v| v.is_object())
        .ok_or_else(|| format!("В JSON outbound {proto_lower} отсутствует объект settings."))?;

    let (protocol_label, address, port, default_sec) = match proto_lower {
        "vless" | "vmess" => {
            let addr = ci_field(settings, "address")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("В JSON outbound {proto_lower} отсутствует address."))?
                .to_string();
            let port = ci_field(settings, "port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
                .ok_or_else(|| format!("В JSON outbound {proto_lower} некорректный port."))?;
            let has_user_id = ci_field(settings, "id")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            if !has_user_id {
                return Err(format!("В JSON outbound {proto_lower} отсутствует id."));
            }
            let label = if proto_lower == "vless" {
                "VLESS"
            } else {
                "VMess"
            };
            (label, addr, port, "NONE")
        }
        "trojan" | "shadowsocks" => {
            let addr = ci_field(settings, "address")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("В JSON outbound {proto_lower} отсутствует address."))?
                .to_string();
            let port = ci_field(settings, "port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
                .ok_or_else(|| format!("В JSON outbound {proto_lower} некорректный port."))?;
            let has_password = ci_field(settings, "password")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty());
            if !has_password {
                return Err(format!(
                    "В JSON outbound {proto_lower} отсутствует password."
                ));
            }
            let (label, sec) = if proto_lower == "trojan" {
                ("Trojan", "TLS")
            } else {
                let method = ci_field(settings, "method")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "В JSON outbound shadowsocks отсутствует method.".to_string())?;
                let badge = if method.to_ascii_lowercase().starts_with("2022-") {
                    "SS2022"
                } else {
                    "AEAD"
                };
                ("Shadowsocks", badge)
            };
            (label, addr, port, sec)
        }
        other => {
            return Err(format!(
                "Протокол JSON outbound «{other}» не поддерживается."
            ));
        }
    };

    let stream = ci_field(&cleaned_outbound, "streamSettings");
    let sec = stream
        .and_then(|s| ci_field(s, "security"))
        .and_then(Value::as_str)
        .map(|s| match s.to_ascii_lowercase().as_str() {
            "reality" => "REALITY",
            "tls" => "TLS",
            _ => default_sec,
        })
        .unwrap_or(default_sec);

    let transport = stream
        .and_then(|s| ci_field(s, "network"))
        .and_then(Value::as_str)
        .map(|n| match n.to_ascii_lowercase().as_str() {
            "ws" | "websocket" => "WS",
            "grpc" => "gRPC",
            "xhttp" | "splithttp" => "XHTTP",
            "httpupgrade" => "HTTPUpgrade",
            _ => "TCP",
        })
        .unwrap_or("TCP");

    let tag_name = ci_field(item, "tag")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("proxy"));
    let name = clean_display_name(
        tag_name
            .or(remarks_hint)
            .unwrap_or(&format!("{address}:{port}")),
    );

    let allow_insecure = ci_field(item, "streamSettings")
        .and_then(|s| ci_field(s, "tlsSettings"))
        .and_then(|t| ci_field(t, "allowInsecure"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    Ok(ServerProfile {
        id: next_id("srv"),
        name,
        protocol: protocol_label.to_string(),
        security: sec.to_string(),
        transport: transport.to_string(),
        address,
        port,
        ping_ms: None,
        subscription_id: None,
        allow_insecure,
        raw_uri: None,
        outbound: cleaned_outbound,
    })
}

pub fn subscription_url_warning(raw_url: &str) -> Result<Option<String>, String> {
    let url = Url::parse(raw_url.trim()).map_err(|e| format!("Некорректный URL подписки: {e}"))?;
    let scheme = url.scheme();
    if !matches!(scheme, "http" | "https") {
        return Err("Подписка должна использовать http:// или https://.".to_string());
    }
    let mut notes = Vec::new();
    if scheme == "http" {
        notes.push("используется незашифрованный HTTP");
    }
    if let Some(host) = url.host_str() {
        if is_local_or_private_host(host) {
            notes.push("указан локальный/частный адрес");
        }
    }
    if notes.is_empty() {
        Ok(None)
    } else {
        Ok(Some(format!(
            "Предупреждение для подписки: {}.",
            notes.join(", ")
        )))
    }
}

fn is_fakeip_v4(v4: Ipv4Addr) -> bool {
    let oct = v4.octets();
    oct[0] == 198 && (oct[1] & 0xfe) == 18 // 198.18.0.0/15 (RFC 2544 / Xray FakeIP)
}

fn is_local_or_private_ipv4(v4: Ipv4Addr) -> bool {
    let oct = v4.octets();
    let is_this_network = oct[0] == 0; // 0.0.0.0/8
    let is_cgnat = oct[0] == 100 && (64..=127).contains(&oct[1]); // 100.64.0.0/10
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || is_this_network
        || is_cgnat
        || is_fakeip_v4(v4)
}

fn is_fakeip_v6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    // Xray fakedns IPv6 pools: fc00::/18 (v26.11 and earlier) and 2001:2::/48 (v26.12.22+).
    let is_legacy_fc00 = segs[0] == 0xfc00 && (segs[1] & 0xc000) == 0;
    let is_v26_12_pool = segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000;
    is_legacy_fc00 || is_v26_12_pool
}

/// Checks whether a DNS-resolved IP must be rejected by SSRF protection.
/// When Noctis itself is running TUN with FakeIP, system DNS legitimately returns `198.18.0.0/15`
/// (A) and `fc00::/18` or `2001:2::/48` (AAAA) for non-Direct domains (which Xray restores via
/// sniffing), while all real loopback/LAN/CGNAT/link-local/fd00:: ULA ranges remain blocked.
fn is_disallowed_resolved_ip(ip: IpAddr, allow_fakeip: bool) -> bool {
    if allow_fakeip {
        match ip {
            IpAddr::V4(v4) if is_fakeip_v4(v4) => return false,
            IpAddr::V6(v6) if is_fakeip_v6(v6) => return false,
            _ => {}
        }
    }
    is_local_or_private_ip(ip)
}

fn is_local_or_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_local_or_private_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
                return is_local_or_private_ipv4(mapped);
            }
            let segs = v6.segments();
            let seg0 = segs[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00; // fc00::/7
            let is_link_local = (seg0 & 0xffc0) == 0xfe80; // fe80::/10
            let is_site_local = (seg0 & 0xffc0) == 0xfec0; // fec0::/10
            let is_nat64 = segs[0] == 0x0064
                && segs[1] == 0xff9b
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0; // 64:ff9b::/96
            let is_6to4 = seg0 == 0x2002; // 2002::/16
            let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000; // 2001::/32
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_ula
                || is_link_local
                || is_site_local
                || is_nat64
                || is_6to4
                || is_teredo
                || is_fakeip_v6(v6)
        }
    }
}

fn is_local_or_private_host(host: &str) -> bool {
    let h = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".lan")
        || h.ends_with(".internal")
    {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return is_local_or_private_ip(ip);
    }
    false
}

pub fn parse_subscription_userinfo(
    header: &str,
) -> (Option<u64>, Option<u64>, Option<u64>, Option<u64>) {
    let mut upload = None;
    let mut download = None;
    let mut total = None;
    let mut expire = None;
    for part in header.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            let val = v.trim().parse::<u64>().ok();
            match k.trim().to_ascii_lowercase().as_str() {
                "upload" => upload = val,
                "download" => download = val,
                "total" => total = val,
                "expire" => expire = val,
                _ => {}
            }
        }
    }
    (upload, download, total, expire)
}

/// Validates a redirect hop BEFORE issuing the HTTP request:
/// blocks non-HTTP(S) schemes, HTTPS->HTTP downgrades, and redirects from public hosts to loopback/LAN.
fn validate_redirect_target(from: &Url, raw_location: &str) -> Result<Url, String> {
    let next = from
        .join(raw_location.trim())
        .map_err(|e| format!("Некорректный адрес редиректа подписки: {e}"))?;
    if !matches!(next.scheme(), "http" | "https") {
        return Err(format!(
            "Редирект подписки на неподдерживаемую схему «{}://» заблокирован.",
            next.scheme()
        ));
    }
    if from.scheme() == "https" && next.scheme() == "http" {
        return Err("Редирект подписки с HTTPS на незашифрованный HTTP заблокирован.".to_string());
    }
    let from_local = from.host_str().is_some_and(is_local_or_private_host);
    let next_local = next.host_str().is_some_and(is_local_or_private_host);
    if !from_local && next_local {
        return Err(
            "Редирект подписки на локальный или частный IP-адрес заблокирован (защита от SSRF)."
                .to_string(),
        );
    }
    Ok(next)
}

/// Strips control characters (CRLF, ANSI ESC) and Unicode BiDi override/isolate characters,
/// and truncates a display name to 128 chars so remote subscription titles and server `#fragment`
/// labels cannot forge log entries or spoof tray/UI text direction.
pub(crate) fn clean_display_name(raw: &str) -> String {
    raw.chars()
        .filter(|&c| {
            !matches!(
                c,
                '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
        })
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(128)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Strips control characters and truncates a custom subscription User-Agent to 128 chars.
pub(crate) fn clean_user_agent(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect::<String>()
        .trim()
        .to_string()
}

fn sanitize_user_agent(raw: Option<&str>) -> String {
    let cleaned = clean_user_agent(raw.unwrap_or(""));
    if cleaned.is_empty() {
        concat!("Noctis/", env!("CARGO_PKG_VERSION")).to_string()
    } else {
        cleaned
    }
}

#[derive(Debug)]
struct SsrfSafeResolver {
    inner: ureq::unversioned::resolver::DefaultResolver,
    allow_private: bool,
    allowed_proxy_host: Option<String>,
    allow_fakeip: bool,
}

impl ureq::unversioned::resolver::Resolver for SsrfSafeResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let resolved = self.inner.resolve(uri, config, timeout)?;
        let is_local_proxy_hop = self
            .allowed_proxy_host
            .as_deref()
            .is_some_and(|ph| uri.host().is_some_and(|h| h.eq_ignore_ascii_case(ph)));
        if self.allow_private || is_local_proxy_hop {
            return Ok(resolved);
        }
        let mut filtered = self.empty();
        for &addr in &resolved {
            if is_disallowed_resolved_ip(addr.ip(), self.allow_fakeip) {
                return Err(ureq::Error::Other(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "SSRF: домен подписки разрешается в локальный/частный IP-адрес",
                ))));
            }
            filtered.push(addr);
        }
        if filtered.is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(filtered)
    }
}

pub fn fetch_subscription(
    raw_url: &str,
    socks_proxy_url: Option<&str>,
    user_agent: Option<&str>,
    allow_fakeip: bool,
) -> Result<SubscriptionFetchResult, String> {
    let initial_warning = subscription_url_warning(raw_url)?;
    let mut current_url =
        Url::parse(raw_url.trim()).map_err(|e| format!("Некорректный URL подписки: {e}"))?;
    let ua_header = sanitize_user_agent(user_agent);
    let initial_is_local = current_url.host_str().is_some_and(is_local_or_private_host);

    let mut cfg = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(SUBSCRIPTION_TIMEOUT_SECS)))
        .max_redirects(0)
        .http_status_as_error(false);

    // If the user explicitly configured a local/LAN subscription URL directly, bypass the
    // SSRF-blocked `sub-direct` hop so intentional LAN subscription panels keep working in TUN+FakeIP.
    let effective_proxy =
        socks_proxy_url.filter(|u| !(initial_is_local && u.starts_with("socks5h://sub-direct:")));

    if let Some(proxy_url) = effective_proxy {
        let proxy = ureq::Proxy::new(proxy_url)
            .map_err(|e| format!("Не удалось настроить SOCKS5 для подписки: {e}"))?;
        cfg = cfg.proxy(Some(proxy));
    } else {
        cfg = cfg.proxy(None);
    }

    let allowed_proxy_host = effective_proxy
        .and_then(|u| Url::parse(u).ok())
        .and_then(|u| u.host_str().map(str::to_string));

    // Validate resolved IPs right at connection time (blocks DNS rebinding and private ranges;
    // permits 198.18.0.0/15 only when Noctis's own TUN+FakeIP session is active, and permits
    // loopback ONLY for the local SOCKS5 proxy host itself).
    let agent = ureq::Agent::with_parts(
        cfg.build(),
        ureq::unversioned::transport::DefaultConnector::default(),
        SsrfSafeResolver {
            inner: ureq::unversioned::resolver::DefaultResolver::default(),
            allow_private: initial_is_local,
            allowed_proxy_host,
            allow_fakeip,
        },
    );
    let mut hops = 0usize;
    let mut response = loop {
        let resp = agent
            .get(current_url.as_str())
            .header("User-Agent", &ua_header)
            .call()
            .map_err(|e| format!("Ошибка загрузки подписки: {e}"))?;
        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hops >= MAX_SUBSCRIPTION_REDIRECTS {
                return Err("Превышено допустимое число редиректов подписки (5).".to_string());
            }
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    "Сервер подписки вернул редирект без заголовка Location.".to_string()
                })?;
            let next_url = validate_redirect_target(&current_url, loc)?;
            current_url = next_url;
            hops += 1;
            continue;
        }
        if !(200..300).contains(&status) {
            return Err(format!("Сервер подписки вернул HTTP {status}."));
        }
        break resp;
    };

    let final_url = response.get_uri().to_string();
    let final_warning = subscription_url_warning(&final_url).ok().flatten();
    let warning = match (initial_warning, final_warning) {
        (Some(a), Some(b)) if a != b => Some(format!("{a} После редиректа: {b}")),
        (Some(a), _) => Some(a),
        (None, Some(b)) => Some(format!("После редиректа подписки: {b}")),
        (None, None) => None,
    };

    let (upload, download, total, expire) = response
        .headers()
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .map(parse_subscription_userinfo)
        .unwrap_or((None, None, None, None));

    let update_interval_hours = response
        .headers()
        .get("profile-update-interval")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u32>().ok());

    let name_hint = response
        .headers()
        .get("profile-title")
        .and_then(|v| v.to_str().ok())
        .map(|raw_title| {
            let t = raw_title.trim();
            if let Some(b64) = t.strip_prefix("base64:") {
                decode_base64_utf8(b64).unwrap_or_else(|| t.to_string())
            } else {
                t.to_string()
            }
        })
        .filter(|s| !s.trim().is_empty());

    let mut buf = Vec::new();
    let mut reader = response
        .body_mut()
        .as_reader()
        .take((MAX_SUBSCRIPTION_BYTES + 1) as u64);
    reader
        .read_to_end(&mut buf)
        .map_err(|e| format!("Ошибка чтения ответа подписки: {e}"))?;
    if buf.len() > MAX_SUBSCRIPTION_BYTES {
        return Err("Ответ подписки превышает лимит 5 МБ.".to_string());
    }
    let body = String::from_utf8(buf)
        .map_err(|_| "Ответ подписки не является корректным UTF-8 текстом.".to_string())?;

    let parsed = parse_import_text(&body);
    if parsed.servers.is_empty() {
        return Err(parsed
            .errors
            .first()
            .cloned()
            .unwrap_or_else(|| "Подписка не содержит поддерживаемых серверов.".to_string()));
    }

    Ok(SubscriptionFetchResult {
        name_hint,
        servers: parsed.servers,
        errors: parsed.errors,
        warning,
        upload,
        download,
        total,
        expire,
        update_interval_hours,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vless_reality_vision_and_xhttp() {
        let uri = "vless://11111111-1111-1111-1111-111111111111@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01ab&spx=%2F&type=tcp#DE%20Frankfurt";
        let srv = parse_single_uri(uri).unwrap();
        assert_eq!(srv.name, "DE Frankfurt");
        assert_eq!(srv.protocol, "VLESS");
        assert_eq!(srv.security, "REALITY");
        assert_eq!(srv.transport, "TCP");
        assert_eq!(
            srv.outbound.pointer("/settings/flow"),
            Some(&Value::String("xtls-rprx-vision".to_string()))
        );
        assert_eq!(
            srv.outbound
                .pointer("/streamSettings/realitySettings/publicKey"),
            Some(&Value::String(
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string()
            ))
        );

        let xhttp = "vless://11111111-1111-1111-1111-111111111111@cdn.example.com:443?type=xhttp&security=tls&path=%2Fx&host=cdn.example.com&mode=auto#XHTTP";
        let srv2 = parse_single_uri(xhttp).unwrap();
        assert_eq!(srv2.transport, "XHTTP");
        assert_eq!(srv2.security, "TLS");
        assert_eq!(
            srv2.outbound.pointer("/streamSettings/xhttpSettings/path"),
            Some(&Value::String("/x".to_string()))
        );
    }

    #[test]
    fn parses_vmess_base64_and_uri_formats() {
        let vmess_json = r#"{"v":"2","ps":"NL WS","add":"1.2.3.4","port":"443","id":"22222222-2222-2222-2222-222222222222","aid":"0","scy":"auto","net":"ws","type":"none","host":"ws.example.com","path":"/ws","tls":"tls","sni":"ws.example.com"}"#;
        let uri = format!(
            "vmess://{}",
            general_purpose::STANDARD.encode(vmess_json.as_bytes())
        );
        let srv = parse_single_uri(&uri).unwrap();
        assert_eq!(srv.name, "NL WS");
        assert_eq!(srv.protocol, "VMess");
        assert_eq!(srv.security, "TLS");
        assert_eq!(srv.transport, "WS");
        assert_eq!(srv.port, 443);

        let uri2 = "vmess://22222222-2222-2222-2222-222222222222@5.6.7.8:8080?type=httpupgrade&path=%2Fup#VMessQuery";
        let srv2 = parse_single_uri(uri2).unwrap();
        assert_eq!(srv2.transport, "HTTPUpgrade");
        assert_eq!(srv2.security, "HTTPUpgrade");
    }

    #[test]
    fn parses_trojan_grpc_and_shadowsocks_variants() {
        let tr = "trojan://secretpass@tr.example.com:443?type=grpc&serviceName=mygrpc&security=tls&sni=tr.example.com#TrojanGRPC";
        let s1 = parse_single_uri(tr).unwrap();
        assert_eq!(s1.protocol, "Trojan");
        assert_eq!(s1.security, "TLS");
        assert_eq!(s1.transport, "gRPC");

        let sip002_ss2022 = format!(
            "ss://{}@ss.example.com:8388#SS2022Node",
            general_purpose::URL_SAFE_NO_PAD
                .encode("2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA==")
        );
        let s2 = parse_single_uri(&sip002_ss2022).unwrap();
        assert_eq!(s2.protocol, "Shadowsocks");
        assert_eq!(s2.security, "SS2022");

        let legacy = format!(
            "ss://{}#LegacySS",
            general_purpose::STANDARD.encode("aes-256-gcm:pass123@9.8.7.6:9000")
        );
        let s3 = parse_single_uri(&legacy).unwrap();
        assert_eq!(s3.protocol, "Shadowsocks");
        assert_eq!(s3.security, "AEAD");
        assert_eq!(s3.address, "9.8.7.6");
        assert_eq!(s3.port, 9000);

        let with_plugin = format!(
            "ss://{}@ss.example.com:8388/?plugin=obfs-local%3Bobfs%3Dtls#PluginNode",
            general_purpose::URL_SAFE_NO_PAD.encode("aes-256-gcm:pass123")
        );
        let plugin_err = parse_single_uri(&with_plugin).unwrap_err();
        assert!(plugin_err.contains("SIP003") || plugin_err.contains("plugin="));
    }

    #[test]
    fn reports_unsupported_schemes_explicitly_and_parses_base64_bundle() {
        let bundle = "vless://11111111-1111-1111-1111-111111111111@a.example.com:443?security=tls#OK\nhy2://pass@b.example.com:443#No\ntuic://u:p@c.example.com:443#No2";
        let encoded = general_purpose::STANDARD.encode(bundle.as_bytes());
        let res = parse_import_text(&encoded);
        assert_eq!(res.servers.len(), 1);
        assert_eq!(res.errors.len(), 2);
        assert!(res.errors[0].contains("hy2://"));
        assert!(res.errors[1].contains("tuic://"));
    }

    #[test]
    fn parses_raw_xray_json_and_subscription_headers() {
        let raw = r#"{"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"MyNode","protocol":"vless","settings":{"vnext":[{"address":"1.1.1.1","port":443,"users":[{"id":"11111111-1111-1111-1111-111111111111","encryption":"none"}]}]},"streamSettings":{"network":"ws","security":"tls"}}]}"#;
        let res = parse_import_text(raw);
        assert_eq!(res.servers.len(), 1);
        assert_eq!(res.servers[0].name, "MyNode");
        assert_eq!(res.servers[0].transport, "WS");

        let (u, d, t, e) =
            parse_subscription_userinfo("upload=100; download=200; total=1000; expire=1799999999");
        assert_eq!(
            (u, d, t, e),
            (Some(100), Some(200), Some(1000), Some(1799999999))
        );

        assert!(subscription_url_warning("http://192.168.1.5/sub")
            .unwrap()
            .is_some());
        assert!(subscription_url_warning("https://sub.example.com/v1")
            .unwrap()
            .is_none());

        // Redirect safety checks: block HTTPS->HTTP downgrade and SSRF into localhost/LAN/CGNAT/IPv4-mapped IPv6.
        let origin = Url::parse("https://sub.example.com/v1").unwrap();
        assert!(validate_redirect_target(&origin, "http://sub.example.com/v2").is_err());
        assert!(validate_redirect_target(&origin, "https://127.0.0.1:8080/debug/vars").is_err());
        assert!(validate_redirect_target(&origin, "https://[::ffff:127.0.0.1]/").is_err());
        assert!(validate_redirect_target(&origin, "https://100.64.0.1/sub").is_err());
        assert!(validate_redirect_target(&origin, "https://0.1.2.3/sub").is_err());
        assert!(validate_redirect_target(&origin, "https://[fe80::1]/sub").is_err());
        assert!(validate_redirect_target(&origin, "https://192.168.1.1/admin").is_err());
        assert!(validate_redirect_target(&origin, "https://cdn.example.com/list").is_ok());

        // Raw JSON import must strip unsafe local-file/interface/masterKeyLog fields (incl. nested) while keeping inline PEM.
        let risky = r#"{"protocol":"vless","sendThrough":"0.0.0.0","settings":{"vnext":[{"address":"1.1.1.1","port":443,"users":[{"id":"11111111-1111-1111-1111-111111111111","encryption":"none"}]}]},"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"allowInsecure":true,"masterKeyLog":"C:/evil.log","certificates":[{"usage":"verify","certificate":["-----BEGIN CERTIFICATE-----"],"certificateFile":"C:/Windows/win.ini","keyFile":"C:/Windows/win.ini"}]},"xhttpSettings":{"extra":{"downloadSettings":{"realitySettings":{"MasterKeyLog":"C:/evil2.log"}}}}}}"#;
        let parsed_risky = parse_import_text(risky);
        assert_eq!(parsed_risky.servers.len(), 1);
        assert!(parsed_risky.servers[0].allow_insecure);
        assert!(parsed_risky.servers[0]
            .outbound
            .pointer("/sendThrough")
            .is_none());
        assert!(parsed_risky.servers[0]
            .outbound
            .pointer("/streamSettings/tlsSettings/masterKeyLog")
            .is_none());
        assert!(parsed_risky.servers[0]
            .outbound
            .pointer("/streamSettings/tlsSettings/certificates/0/certificateFile")
            .is_none());
        assert!(parsed_risky.servers[0]
            .outbound
            .pointer("/streamSettings/tlsSettings/certificates/0/keyFile")
            .is_none());
        assert!(parsed_risky.servers[0]
            .outbound
            .pointer("/streamSettings/tlsSettings/certificates/0/certificate")
            .is_some());
        assert!(parsed_risky.servers[0]
            .outbound
            .pointer(
                "/streamSettings/xhttpSettings/extra/downloadSettings/realitySettings/MasterKeyLog"
            )
            .is_none());
    }

    #[test]
    fn splits_subscription_urls_from_proxy_uris_without_touching_json_or_base64() {
        let mixed = "\
# comment
vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443#Node1
https://panel.example.com/sub/secret-token#My%20VPN
https://panel.example.com/sub/secret-token#My%20VPN
HTTP://sub2.example.org/list
trojan://pass@5.6.7.8:443#Node2
";
        let split = split_import_input(mixed).unwrap();
        assert_eq!(
            split.subscription_urls,
            vec![
                "https://panel.example.com/sub/secret-token#My%20VPN",
                "HTTP://sub2.example.org/list",
            ]
        );
        assert!(split.remaining_text.contains("vless://"));
        assert!(split.remaining_text.contains("trojan://"));
        assert!(!split.remaining_text.contains("panel.example.com"));

        // Raw JSON containing https:// URLs must stay untouched in remaining_text.
        let json_raw = r#"{"protocol":"vless","remark":"https://example.com"}"#;
        let split_json = split_import_input(json_raw).unwrap();
        assert!(split_json.subscription_urls.is_empty());
        assert_eq!(split_json.remaining_text, json_raw);

        // Base64-encoded http(s) URL must NOT be auto-extracted into subscription_urls.
        let b64_url = general_purpose::STANDARD.encode("https://evil.example.com/sub");
        let split_b64 = split_import_input(&b64_url).unwrap();
        assert!(split_b64.subscription_urls.is_empty());

        // Name & safe display host helpers.
        assert_eq!(
            subscription_name_from_url("https://panel.example.com/sub/secret-token#My%20VPN", None),
            "My VPN"
        );
        assert_eq!(
            subscription_name_from_url(
                "https://panel.example.com/sub/secret-token",
                Some("Provider Header".to_string())
            ),
            "Provider Header"
        );
        assert_eq!(
            subscription_display_host("https://panel.example.com/sub/secret-token?k=1"),
            "panel.example.com"
        );
    }

    #[test]
    fn roundtrips_exported_uris_for_vless_vmess_trojan_and_ss() {
        let samples = [
            "vless://11111111-2222-3333-4444-555555555555@node.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=PublicKey123&sid=ab12&type=tcp#DE%20Reality",
            "trojan://superpass@tr.example.com:443?security=tls&sni=tr.example.com&type=grpc&serviceName=grpcSvc#NL%20Trojan",
            "ss://YWVzLTI1Ni1nY206cGFzczEyMw@ss.example.com:8388#SS%20Node",
        ];
        for sample in samples {
            let mut parsed = parse_single_uri(sample).unwrap();
            // 1. Original URI is preserved losslessly when imported from URI.
            let direct = export_server_uri(&parsed).unwrap();
            assert_eq!(direct.uri, sample);
            assert!(direct.warning.is_none());

            // 2. Fallback reconstruction from outbound (for raw JSON / legacy profiles) warns and still parses.
            parsed.raw_uri = None;
            let reconstructed = export_server_uri(&parsed).unwrap();
            assert!(reconstructed.warning.is_some());
            let reparsed = parse_single_uri(&reconstructed.uri).unwrap();
            assert_eq!(reparsed.name, parsed.name);
            assert_eq!(reparsed.protocol, parsed.protocol);
            assert_eq!(reparsed.security, parsed.security);
            assert_eq!(reparsed.transport, parsed.transport);
            assert_eq!(reparsed.address, parsed.address);
            assert_eq!(reparsed.port, parsed.port);
        }
    }

    #[test]
    fn ssrf_ip_filter_allows_fakeip_only_when_tun_fakeip_is_active() {
        let always_blocked = [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.10",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "::ffff:127.0.0.1",
            "fd00::1",
            "fc00:4000::1",
            "fe80::1",
        ];
        for raw in always_blocked {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                is_disallowed_resolved_ip(ip, false),
                "{raw} must be blocked"
            );
            assert!(
                is_disallowed_resolved_ip(ip, true),
                "{raw} must stay blocked even with FakeIP active"
            );
        }

        for raw in ["198.18.0.5", "fc00::1", "fc00:3fff::42"] {
            let fakeip: IpAddr = raw.parse().unwrap();
            assert!(is_disallowed_resolved_ip(fakeip, false));
            assert!(!is_disallowed_resolved_ip(fakeip, true));
            // Literal FakeIP hosts in URL/redirect are always blocked.
            assert!(is_local_or_private_host(raw));
        }

        let public: IpAddr = "1.1.1.1".parse().unwrap();
        assert!(!is_disallowed_resolved_ip(public, false));
        assert!(!is_disallowed_resolved_ip(public, true));
    }

    #[test]
    fn parses_edge_cases_trojan_colon_ss_percent_plus_bom_pcs_vcn_and_vmess_export() {
        // Trojan password containing `:` must not be truncated.
        let tr = parse_single_uri("trojan://user:p%3Ass@edge.example.com:443?security=tls&sni=edge.example.com&pcs=deadbeef&vcn=edge.example.com&allowInsecure=1#TrColon").unwrap();
        assert_eq!(
            tr.outbound.pointer("/settings/password"),
            Some(&json!("user:p:ss"))
        );
        assert!(tr.allow_insecure);
        assert!(tr
            .outbound
            .pointer("/streamSettings/tlsSettings/allowInsecure")
            .is_none());
        assert_eq!(
            tr.outbound
                .pointer("/streamSettings/tlsSettings/pinnedPeerCertSha256"),
            Some(&json!("deadbeef"))
        );
        assert_eq!(
            tr.outbound
                .pointer("/streamSettings/tlsSettings/verifyPeerCertByName"),
            Some(&json!("edge.example.com"))
        );

        // Literal `+` in query parameter must remain `+`, never space.
        let vl = parse_single_uri("vless://11111111-1111-1111-1111-111111111111@v.example.com:443?type=ws&path=/ws+v2&security=tls#PlusPath").unwrap();
        assert_eq!(
            vl.outbound.pointer("/streamSettings/wsSettings/path"),
            Some(&json!("/ws+v2"))
        );

        // SIP002 SS with percent-encoded base64 padding `%3D` and mixed-case `Ss://`.
        let ss = parse_single_uri("Ss://YWVzLTI1Ni1nY206cGFzcw%3D%3D@ss.example.com:8388#SSPad")
            .unwrap();
        assert_eq!(
            ss.outbound.pointer("/settings/method"),
            Some(&json!("aes-256-gcm"))
        );
        assert_eq!(
            ss.outbound.pointer("/settings/password"),
            Some(&json!("pass"))
        );

        // Base64 subscription with leading UTF-8 BOM must parse cleanly.
        let bom_bundle = general_purpose::STANDARD
            .encode("\u{FEFF}trojan://secret@bom.example.com:443#BomNode\n");
        let batch = parse_import_text(&bom_bundle);
        assert!(batch.errors.is_empty(), "errors: {:?}", batch.errors);
        assert_eq!(batch.servers.len(), 1);
        assert_eq!(batch.servers[0].name, "BomNode");

        // VMess fallback export (raw_uri = None) preserves wsSettings.host and maps raw -> tcp.
        let vm_b64 = general_purpose::STANDARD.encode(
            r#"{"v":"2","ps":"VM-WS","add":"vm.example.com","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","scy":"auto","net":"ws","host":"cdn.example.com","path":"/vm","tls":"tls","sni":"cdn.example.com"}"#,
        );
        let mut vm = parse_single_uri(&format!("Vmess://{vm_b64}")).unwrap();
        vm.raw_uri = None;
        let exported = export_server_uri(&vm).unwrap();
        let reparsed = parse_single_uri(&exported.uri).unwrap();
        assert_eq!(
            reparsed.outbound.pointer("/streamSettings/wsSettings/host"),
            Some(&json!("cdn.example.com"))
        );
        assert_eq!(
            reparsed.outbound.pointer("/streamSettings/wsSettings/path"),
            Some(&json!("/vm"))
        );

        let mut vm_tcp = parse_single_uri(
            "vmess://11111111-1111-1111-1111-111111111111@tcp.example.com:443?type=tcp&security=tls#VM-TCP",
        )
        .unwrap();
        vm_tcp.raw_uri = None;
        let exp_tcp = export_server_uri(&vm_tcp).unwrap();
        let dec_tcp = decode_base64_utf8(exp_tcp.uri.strip_prefix("vmess://").unwrap()).unwrap();
        assert!(dec_tcp.contains("\"net\":\"tcp\""), "got: {dec_tcp}");

        // Shadowsocks URI on port 80 must not lose its port due to `http://` default-port stripping.
        let ss80 = parse_single_uri("ss://YWVzLTI1Ni1nY206cGFzcw@ss80.example.com:80#SS80")
            .expect("ss:// on port 80 must parse");
        assert_eq!(ss80.port, 80);

        // VMess JSON with empty `sni` and CDN `host` must use `host` (not IP `add`) as TLS serverName.
        let vm_cdn_b64 = general_purpose::STANDARD.encode(
            r#"{"v":"2","ps":"CDN","add":"104.21.1.2","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","scy":"auto","net":"ws","host":"ws.example.com","path":"/ws","tls":"tls","sni":""}"#,
        );
        let vm_cdn = parse_single_uri(&format!("vmess://{vm_cdn_b64}")).unwrap();
        assert_eq!(
            vm_cdn
                .outbound
                .pointer("/streamSettings/tlsSettings/serverName"),
            Some(&json!("ws.example.com"))
        );

        // Error cap protects memory on malicious subscriptions with thousands of invalid lines.
        let noisy = "invalid-line\n".repeat(200);
        let batch_noisy = parse_import_text(&noisy);
        assert!(batch_noisy.servers.is_empty());
        assert_eq!(batch_noisy.errors.len(), 51);
        assert!(batch_noisy.errors.last().unwrap().contains("150"));
    }

    #[test]
    fn imports_and_exports_both_flat_and_legacy_nested_outbounds() {
        let mixed_json = r#"{
            "outbounds": [
                { "tag": "FlatVLESS", "protocol": "vless", "settings": { "address": "v1.example.com", "port": 443, "id": "11111111-1111-1111-1111-111111111111", "encryption": "none", "flow": "xtls-rprx-vision" }, "streamSettings": { "network": "tcp", "security": "tls" } },
                { "tag": "FlatVMess", "protocol": "vmess", "settings": { "address": "v2.example.com", "port": 443, "id": "22222222-2222-2222-2222-222222222222", "security": "auto" }, "streamSettings": { "network": "ws", "security": "tls", "wsSettings": { "path": "/ws", "host": "v2.example.com" } } },
                { "tag": "FlatTrojan", "protocol": "trojan", "settings": { "address": "t1.example.com", "port": 443, "password": "pw1" }, "streamSettings": { "network": "tcp", "security": "tls" } },
                { "tag": "FlatSS", "protocol": "shadowsocks", "settings": { "address": "s1.example.com", "port": 8388, "method": "aes-256-gcm", "password": "pw2" } },
                { "tag": "LegacyVLESS", "protocol": "vless", "settings": { "vnext": [{ "address": "old.example.com", "port": 443, "users": [{ "id": "33333333-3333-3333-3333-333333333333", "encryption": "none" }] }] }, "streamSettings": { "network": "tcp", "security": "tls" } }
            ]
        }"#;
        let batch = parse_import_text(mixed_json);
        assert!(batch.errors.is_empty(), "errors: {:?}", batch.errors);
        assert_eq!(batch.servers.len(), 5);
        for srv in &batch.servers {
            assert!(srv.outbound.pointer("/settings/vnext").is_none());
            assert!(srv.outbound.pointer("/settings/servers").is_none());
            let exported = export_server_uri(srv).expect("export flat server URI");
            assert!(!exported.uri.is_empty());
        }

        // Legacy pre-0.4.7 ServerProfile stored in settings.json still exports cleanly.
        let legacy_stored = ServerProfile {
            id: "old".into(),
            name: "Old Stored".into(),
            protocol: "Trojan".into(),
            security: "TLS".into(),
            transport: "TCP".into(),
            address: "legacy.example.com".into(),
            port: 443,
            ping_ms: None,
            subscription_id: None,
            allow_insecure: false,
            raw_uri: None,
            outbound: json!({
                "protocol": "trojan",
                "settings": { "servers": [{ "address": "legacy.example.com", "port": 443, "password": "oldpw" }] },
                "streamSettings": { "network": "tcp", "security": "tls" }
            }),
        };
        let exp = export_server_uri(&legacy_stored).unwrap();
        assert!(exp
            .uri
            .starts_with("trojan://oldpw@legacy.example.com:443?"));

        // Mixed-case raw JSON keys (`Settings`, `Address`, `Id`, `AllowInsecure`) and Reality `pqv`.
        let mixed_case = r#"{"Protocol":"vless","Tag":"MixedCase","Settings":{"Vnext":[{"Address":"mc.example.com","Port":443,"Users":[{"Id":"44444444-4444-4444-4444-444444444444"}]}]},"StreamSettings":{"Network":"tcp","Security":"tls","TlsSettings":{"AllowInsecure":true}}}"#;
        let mc_batch = parse_import_text(mixed_case);
        assert!(mc_batch.errors.is_empty(), "errors: {:?}", mc_batch.errors);
        assert_eq!(mc_batch.servers.len(), 1);
        assert!(mc_batch.servers[0].allow_insecure);
        let mc_exp = export_server_uri(&mc_batch.servers[0]).unwrap();
        let mc_reparsed = parse_single_uri(&mc_exp.uri).expect("mixed-case export must reparse");
        assert_eq!(mc_reparsed.address, "mc.example.com");
        assert_eq!(mc_reparsed.port, 443);
        assert_eq!(mc_reparsed.security, "TLS");
        assert_eq!(
            mc_reparsed.outbound.pointer("/settings/id"),
            Some(&json!("44444444-4444-4444-4444-444444444444"))
        );

        let pq_uri = "vless://11111111-1111-1111-1111-111111111111@pq.example.com:443?encryption=none&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&pqv=BBBBBBBBBBBB&type=tcp#PQ";
        let mut pq_srv = parse_single_uri(pq_uri).unwrap();
        assert_eq!(
            pq_srv
                .outbound
                .pointer("/streamSettings/realitySettings/mldsa65Verify"),
            Some(&json!("BBBBBBBBBBBB"))
        );
        pq_srv.raw_uri = None;
        let pq_exp = export_server_uri(&pq_srv).unwrap();
        assert!(pq_exp.uri.contains("pqv=BBBBBBBBBBBB"));

        // Clash YAML containing URLs (url-test / DoH) must still be detected as Clash YAML.
        let clash_yaml = "port: 7890\nproxies:\n  - name: Node1\n    type: vless\nproxy-groups:\n  - name: Auto\n    type: url-test\n    url: https://www.gstatic.com/generate_204\n";
        let clash_res = parse_import_text(clash_yaml);
        assert!(clash_res.servers.is_empty());
        assert!(clash_res.errors.iter().any(|e| e.contains("Clash YAML")));

        // Non-object XHTTP extra= and unsupported SS cipher (`none`/`plain`) must be rejected.
        assert!(parse_single_uri(
            "vless://11111111-1111-1111-1111-111111111111@x.example.com:443?type=xhttp&extra=123#BadExtra"
        )
        .is_err());
        assert!(parse_single_uri("ss://none:pass@x.example.com:8388#BadSS").is_err());
        assert!(parse_single_uri("ss://plain:pass@x.example.com:8388#BadSS2").is_err());

        // Array of full Xray configs (`[{ "outbounds": [...] }]`, e.g. Marzban/3x-ui JSON subs).
        let multi_cfg = r#"[
            {"outbounds": [{"protocol": "vless", "tag": "NodeA", "settings": {"address": "a.example.com", "port": 443, "id": "11111111-1111-1111-1111-111111111111"}, "streamSettings": {"network": "tcp", "security": "tls"}}]},
            {"outbounds": [{"protocol": "trojan", "tag": "NodeB", "settings": {"address": "b.example.com", "port": 443, "password": "pw"}, "streamSettings": {"network": "tcp", "security": "tls"}}]}
        ]"#;
        let multi_res = parse_import_text(multi_cfg);
        assert!(
            multi_res.errors.is_empty(),
            "errors: {:?}",
            multi_res.errors
        );
        assert_eq!(multi_res.servers.len(), 2);
        assert_eq!(multi_res.servers[0].name, "NodeA");
        assert_eq!(multi_res.servers[1].name, "NodeB");
    }

    #[test]
    fn validates_vless_encryption_rejects_public_cleartext_and_preserves_remarks_and_vmess_mode() {
        // Malformed mlkem768x25519plus encryption strings must be rejected (prevents Xray panic).
        assert!(parse_single_uri(
            "vless://11111111-1111-1111-1111-111111111111@ex.com:443?encryption=mlkem768x25519plus.bad&security=tls#BadPQ"
        )
        .is_err());
        assert!(parse_single_uri(
            "vless://11111111-1111-1111-1111-111111111111@ex.com:443?encryption=mlkem768x25519plus.native.0rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&security=none#GoodPQ"
        )
        .is_ok());
        // Valid mlkem768x25519plus with Xray padding blocks (including subsequent blocks with <35, 0-0-0, extra dash fields, and u64).
        for good_enc in [
            "mlkem768x25519plus.native.0rtt.100-111-1111.75-0-111.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "mlkem768x25519plus.native.0rtt.100-111-1111.10-0-111.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "mlkem768x25519plus.native.0rtt.100-111-1111.0-0-0.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "mlkem768x25519plus.native.0rtt.100-111-1111-5.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "mlkem768x25519plus.native.0rtt.4294967296-111-1111.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert!(
                parse_single_uri(&format!(
                    "vless://11111111-1111-1111-1111-111111111111@ex.com:443?encryption={good_enc}&security=none#GoodPQPad"
                ))
                .is_ok(),
                "expected valid VLESS encryption `{good_enc}` to be accepted"
            );
        }
        // Strict Xray encryption checks: reject uppercase NONE, invalid rtt, invalid first block, >65553 sum, wrong key len, or whitespace.
        for bad_enc in [
            "NONE",
            " none ",
            "mlkem768x25519plus.native.5rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "mlkem768x25519plus.native.0rtt.100.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "mlkem768x25519plus.native.0rtt.100-111.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "mlkem768x25519plus.native.0rtt.0-0-0.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "mlkem768x25519plus.native.0rtt.35-35-35.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "mlkem768x25519plus.native.0rtt.99-111-1111.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "mlkem768x25519plus.native.0rtt.100-0-0.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "mlkem768x25519plus.native.0rtt.100-111-70000.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "mlkem768x25519plus.native.0rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert!(
                !is_valid_vless_encryption(bad_enc),
                "expected invalid VLESS encryption `{bad_enc}` to be rejected"
            );
        }

        // Public unencrypted VLESS (`security=none` or empty `security=` + `encryption=none`) and Trojan (`security=none`) must be rejected.
        assert!(parse_single_uri(
            "vless://11111111-1111-1111-1111-111111111111@public.example.com:80?security=none&encryption=none#PlainVless"
        )
        .is_err());
        assert!(parse_single_uri(
            "vless://11111111-1111-1111-1111-111111111111@public.example.com:80?security=&encryption=none#EmptySec"
        )
        .is_err());
        assert!(
            parse_single_uri("trojan://pw@public.example.com:443?security=none#PlainTr").is_err()
        );
        assert!(parse_single_uri(
            "vless://11111111-1111-1111-1111-111111111111@0.0.0.0:10086?security=none&encryption=none#Unspec"
        )
        .is_err());
        // Local/LAN/reserved test endpoints matching Xray-core's allowlist remain allowed.
        for local_host in [
            "127.0.0.1",
            "localhost",
            "home.arpa",
            "node.lan",
            "router",
            "a.example",
            "b.invalid",
            "c.localdomain",
        ] {
            assert!(
                parse_single_uri(&format!(
                    "vless://11111111-1111-1111-1111-111111111111@{local_host}:10086?security=none&encryption=none#Local"
                ))
                .is_ok(),
                "expected local/LAN host `{local_host}` to allow plaintext test VLESS"
            );
        }
        // Raw JSON cleartext public VLESS must be rejected just like URI imports.
        let plain_json = r#"{"protocol":"vless","settings":{"address":"public.example.com","port":80,"id":"11111111-1111-1111-1111-111111111111","encryption":"none"},"streamSettings":{"network":"tcp","security":"none"}}"#;
        let plain_json_res = parse_import_text(plain_json);
        assert!(plain_json_res.servers.is_empty());
        assert!(!plain_json_res.errors.is_empty());

        // Top-level `remarks` in JSON config arrays must be used as profile name when tag is generic `proxy`.
        let remarked = r#"[{"remarks": "NL Amsterdam", "outbounds": [{"protocol": "vless", "tag": "proxy", "settings": {"address": "nl.example.com", "port": 443, "id": "11111111-1111-1111-1111-111111111111"}, "streamSettings": {"network": "tcp", "security": "tls"}}]}]"#;
        let r_batch = parse_import_text(remarked);
        assert!(r_batch.errors.is_empty(), "errors: {:?}", r_batch.errors);
        assert_eq!(r_batch.servers[0].name, "NL Amsterdam");

        // Control characters and bidi overrides in URI fragment must be stripped.
        let bidi = "vless://11111111-1111-1111-1111-111111111111@ex.com:443?security=tls#DE%0A%0D%E2%80%AEAttack";
        let bidi_srv = parse_single_uri(bidi).unwrap();
        assert!(!bidi_srv.name.contains('\n') && !bidi_srv.name.contains('\u{202E}'));

        // VMess base64 `type` must map to `grpcSettings.multiMode` / `xhttpSettings.mode`.
        let vmess_grpc = r#"{"v":"2","ps":"VMess gRPC","add":"1.2.3.4","port":"443","id":"22222222-2222-2222-2222-222222222222","net":"grpc","type":"multi","path":"svc","tls":"tls"}"#;
        let v_uri = format!(
            "vmess://{}",
            general_purpose::STANDARD.encode(vmess_grpc.as_bytes())
        );
        let v_srv = parse_single_uri(&v_uri).unwrap();
        assert_eq!(
            v_srv
                .outbound
                .pointer("/streamSettings/grpcSettings/multiMode"),
            Some(&Value::Bool(true))
        );

        // Mixed flat + nested JSON outbound must be rejected on import.
        let mixed = r#"{"protocol":"vless","settings":{"address":"a.com","port":443,"id":"11111111-1111-1111-1111-111111111111","vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":"11111111-1111-1111-1111-111111111111"}]}]}}"#;
        let mixed_res = parse_import_text(mixed);
        assert!(mixed_res.servers.is_empty());
        assert!(!mixed_res.errors.is_empty());
    }
}
