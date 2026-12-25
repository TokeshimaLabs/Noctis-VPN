use base64::{engine::general_purpose, Engine as _};
use percent_encoding::{percent_decode_str, utf8_percent_encode, NON_ALPHANUMERIC};
use serde_json::{json, Map, Value};
use std::{
    collections::HashMap,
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
            if !subscription_urls.iter().any(|u| u == line) {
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

    const MAX_IMPORT_SERVERS: usize = 2000;
    const MAX_PARSE_ERRORS: usize = 50;
    let mut out = ParseBatchResult::default();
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
    let network = stream
        .get("network")
        .and_then(Value::as_str)
        .unwrap_or("tcp");
    let security = stream
        .get("security")
        .and_then(Value::as_str)
        .unwrap_or("none");

    params.push(("type".to_string(), network.to_string()));
    params.push(("security".to_string(), security.to_string()));

    match security {
        "tls" => {
            if let Some(tls) = stream.get("tlsSettings") {
                if let Some(sni) = tls
                    .get("serverName")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("sni".to_string(), sni.to_string()));
                }
                if let Some(fp) = tls
                    .get("fingerprint")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("fp".to_string(), fp.to_string()));
                }
                if let Some(alpn) = tls.get("alpn").and_then(Value::as_array) {
                    let vals: Vec<&str> = alpn.iter().filter_map(Value::as_str).collect();
                    if !vals.is_empty() {
                        params.push(("alpn".to_string(), vals.join(",")));
                    }
                }
                if let Some(pcs) = tls
                    .get("pinnedPeerCertSha256")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("pcs".to_string(), pcs.to_string()));
                }
                if let Some(vcn) = tls
                    .get("verifyPeerCertByName")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("vcn".to_string(), vcn.to_string()));
                }
            }
        }
        "reality" => {
            if let Some(r) = stream.get("realitySettings") {
                if let Some(sni) = r
                    .get("serverName")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("sni".to_string(), sni.to_string()));
                }
                if let Some(fp) = r
                    .get("fingerprint")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("fp".to_string(), fp.to_string()));
                }
                if let Some(pbk) = r
                    .get("publicKey")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("pbk".to_string(), pbk.to_string()));
                }
                if let Some(sid) = r
                    .get("shortId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("sid".to_string(), sid.to_string()));
                }
                if let Some(spx) = r
                    .get("spiderX")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("spx".to_string(), spx.to_string()));
                }
            }
        }
        _ => {}
    }

    match network {
        "ws" => {
            if let Some(ws) = stream.get("wsSettings") {
                if let Some(path) = ws
                    .get("path")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("path".to_string(), path.to_string()));
                }
                if let Some(host) = ws
                    .pointer("/headers/Host")
                    .or_else(|| ws.get("host"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("host".to_string(), host.to_string()));
                }
            }
        }
        "grpc" => {
            if let Some(grpc) = stream.get("grpcSettings") {
                if let Some(sn) = grpc
                    .get("serviceName")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("serviceName".to_string(), sn.to_string()));
                }
                if let Some(auth) = grpc
                    .get("authority")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("authority".to_string(), auth.to_string()));
                }
                if grpc.get("multiMode").and_then(Value::as_bool) == Some(true) {
                    params.push(("mode".to_string(), "multi".to_string()));
                }
            }
        }
        "xhttp" => {
            if let Some(xh) = stream.get("xhttpSettings") {
                if let Some(path) = xh
                    .get("path")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("path".to_string(), path.to_string()));
                }
                if let Some(host) = xh
                    .get("host")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("host".to_string(), host.to_string()));
                }
                if let Some(mode) = xh
                    .get("mode")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("mode".to_string(), mode.to_string()));
                }
            }
        }
        "httpupgrade" => {
            if let Some(hu) = stream.get("httpupgradeSettings") {
                if let Some(path) = hu
                    .get("path")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    params.push(("path".to_string(), path.to_string()));
                }
                if let Some(host) = hu
                    .get("host")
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

fn reconstruct_server_uri(profile: &ServerProfile) -> Result<String, String> {
    let outbound = &profile.outbound;
    let proto = outbound
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let stream = outbound
        .get("streamSettings")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let frag = encode_percent(&profile.name);

    match proto.as_str() {
        "vless" => {
            let vnext = outbound
                .pointer("/settings/vnext/0")
                .ok_or("missing vnext")?;
            let user = vnext.pointer("/users/0").ok_or("missing user")?;
            let id = user.get("id").and_then(Value::as_str).unwrap_or("");
            let addr = vnext
                .get("address")
                .and_then(Value::as_str)
                .unwrap_or(&profile.address);
            let port = vnext
                .get("port")
                .and_then(Value::as_u64)
                .map(|p| p as u16)
                .unwrap_or(profile.port);
            let mut params = Vec::new();
            let enc = user
                .get("encryption")
                .and_then(Value::as_str)
                .unwrap_or("none");
            params.push(("encryption".to_string(), enc.to_string()));
            if let Some(flow) = user
                .get("flow")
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
            let srv = outbound
                .pointer("/settings/servers/0")
                .ok_or("missing server")?;
            let pass = srv.get("password").and_then(Value::as_str).unwrap_or("");
            let addr = srv
                .get("address")
                .and_then(Value::as_str)
                .unwrap_or(&profile.address);
            let port = srv
                .get("port")
                .and_then(Value::as_u64)
                .map(|p| p as u16)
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
            let vnext = outbound
                .pointer("/settings/vnext/0")
                .ok_or("missing vnext")?;
            let user = vnext.pointer("/users/0").ok_or("missing user")?;
            let addr = vnext
                .get("address")
                .and_then(Value::as_str)
                .unwrap_or(&profile.address);
            let port = vnext
                .get("port")
                .and_then(Value::as_u64)
                .map(|p| p as u16)
                .unwrap_or(profile.port);
            let net_raw = stream
                .get("network")
                .and_then(Value::as_str)
                .unwrap_or("tcp");
            let net = if net_raw == "raw" { "tcp" } else { net_raw };
            let tls = stream.get("security").and_then(Value::as_str).unwrap_or("");
            let sni = stream
                .pointer("/tlsSettings/serverName")
                .and_then(Value::as_str)
                .unwrap_or("");
            let fp = stream
                .pointer("/tlsSettings/fingerprint")
                .and_then(Value::as_str)
                .unwrap_or("");
            let (host, path) = match net_raw {
                "ws" => (
                    stream
                        .pointer("/wsSettings/headers/Host")
                        .or_else(|| stream.pointer("/wsSettings/host"))
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                    stream
                        .pointer("/wsSettings/path")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                ),
                "grpc" => (
                    stream
                        .pointer("/grpcSettings/authority")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                    stream
                        .pointer("/grpcSettings/serviceName")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                ),
                "httpupgrade" => (
                    stream
                        .pointer("/httpupgradeSettings/host")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                    stream
                        .pointer("/httpupgradeSettings/path")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                ),
                "xhttp" => (
                    stream
                        .pointer("/xhttpSettings/host")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                    stream
                        .pointer("/xhttpSettings/path")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                ),
                _ => ("", ""),
            };
            let vmess_obj = json!({
                "v": "2",
                "ps": profile.name,
                "add": addr,
                "port": port.to_string(),
                "id": user.get("id").and_then(Value::as_str).unwrap_or(""),
                "aid": user.get("alterId").and_then(Value::as_u64).unwrap_or(0).to_string(),
                "scy": user.get("security").and_then(Value::as_str).unwrap_or("auto"),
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
            let srv = outbound
                .pointer("/settings/servers/0")
                .ok_or("missing server")?;
            let method = srv.get("method").and_then(Value::as_str).unwrap_or("");
            let pass = srv.get("password").and_then(Value::as_str).unwrap_or("");
            let addr = srv
                .get("address")
                .and_then(Value::as_str)
                .unwrap_or(&profile.address);
            let port = srv
                .get("port")
                .and_then(Value::as_u64)
                .map(|p| p as u16)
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
            stream.insert("xhttpSettings".to_string(), Value::Object(xhttp));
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
    let sec = q.get("security").map(String::as_str).unwrap_or("none");
    let (stream_settings, sec_label, transport_label, allow_insecure) =
        build_stream_settings(net, sec, &address, &q)?;

    let encryption = q
        .get("encryption")
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| "none".to_string());
    let mut user = json!({
        "id": uuid,
        "encryption": encryption,
    });
    if let Some(flow) = q.get("flow").filter(|s| !s.trim().is_empty()) {
        user["flow"] = Value::String(flow.trim().to_string());
    }

    let outbound = json!({
        "protocol": "vless",
        "settings": {
            "vnext": [{
                "address": address,
                "port": port,
                "users": [user]
            }]
        },
        "streamSettings": stream_settings
    });

    let name = url
        .fragment()
        .map(decode_percent)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{address}:{port}"));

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
    let sec = q.get("security").map(String::as_str).unwrap_or("tls");
    let (stream_settings, sec_label, transport_label, allow_insecure) =
        build_stream_settings(net, sec, &address, &q)?;

    let outbound = json!({
        "protocol": "trojan",
        "settings": {
            "servers": [{
                "address": address,
                "port": port,
                "password": password
            }]
        },
        "streamSettings": stream_settings
    });

    let name = url
        .fragment()
        .map(decode_percent)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{address}:{port}"));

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
        if obj
            .get("skip-cert-verify")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            q.insert("allowinsecure".to_string(), "1".to_string());
        }

        let host_fallback = q.get("host").map(String::as_str).unwrap_or(&address);
        let (stream_settings, sec_label, transport_label, allow_insecure) =
            build_stream_settings(net, tls, host_fallback, &q)?;

        let outbound = json!({
            "protocol": "vmess",
            "settings": {
                "vnext": [{
                    "address": address,
                    "port": port,
                    "users": [{
                        "id": uuid,
                        "security": security_cipher
                    }]
                }]
            },
            "streamSettings": stream_settings
        });

        let name = obj
            .get("ps")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("{address}:{port}"));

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
    let (stream_settings, sec_label, transport_label, allow_insecure) =
        build_stream_settings(net, sec, &address, &q)?;
    let cipher = q
        .get("encryption")
        .or_else(|| q.get("scy"))
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| "auto".to_string());

    let outbound = json!({
        "protocol": "vmess",
        "settings": {
            "vnext": [{
                "address": address,
                "port": port,
                "users": [{
                    "id": uuid,
                    "security": cipher
                }]
            }]
        },
        "streamSettings": stream_settings
    });

    let name = url
        .fragment()
        .map(decode_percent)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{address}:{port}"));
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

    let sec_badge = if method.to_ascii_lowercase().starts_with("2022-") {
        "SS2022"
    } else {
        "AEAD"
    };

    let outbound = json!({
        "protocol": "shadowsocks",
        "settings": {
            "servers": [{
                "address": address,
                "port": port,
                "method": method,
                "password": password
            }]
        }
    });

    let name = frag
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{address}:{port}"));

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

    let candidates: Vec<&Value> =
        if let Some(arr) = value.get("outbounds").and_then(Value::as_array) {
            arr.iter().collect()
        } else if let Some(arr) = value.as_array() {
            arr.iter().collect()
        } else {
            vec![&value]
        };

    for item in candidates {
        let Some(proto) = item.get("protocol").and_then(Value::as_str) else {
            continue;
        };
        let proto_lower = proto.to_ascii_lowercase();
        if matches!(
            proto_lower.as_str(),
            "freedom" | "blackhole" | "dns" | "loopback"
        ) {
            continue;
        }
        match server_from_outbound_json(item, &proto_lower) {
            Ok(srv) => res.servers.push(srv),
            Err(err) => res.errors.push(err),
        }
    }

    if res.servers.is_empty() && res.errors.is_empty() {
        res.errors.push(
            "В JSON не найдено прокси-outbounds (vless, vmess, trojan, shadowsocks).".to_string(),
        );
    }
    res
}

fn server_from_outbound_json(item: &Value, proto_lower: &str) -> Result<ServerProfile, String> {
    let (protocol_label, address, port, default_sec) = match proto_lower {
        "vless" | "vmess" => {
            let vnext = item.pointer("/settings/vnext/0").ok_or_else(|| {
                format!("В JSON outbound {proto_lower} отсутствует settings.vnext[0].")
            })?;
            let addr = vnext
                .get("address")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Отсутствует address в settings.vnext[0].".to_string())?
                .to_string();
            let port = vnext
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
                .ok_or_else(|| "Некорректный port в settings.vnext[0].".to_string())?;
            let has_user_id = vnext
                .pointer("/users/0/id")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            if !has_user_id {
                return Err(format!(
                    "В JSON outbound {proto_lower} отсутствует settings.vnext[0].users[0].id."
                ));
            }
            let label = if proto_lower == "vless" {
                "VLESS"
            } else {
                "VMess"
            };
            (label, addr, port, "NONE")
        }
        "trojan" | "shadowsocks" => {
            let srv = item.pointer("/settings/servers/0").ok_or_else(|| {
                format!("В JSON outbound {proto_lower} отсутствует settings.servers[0].")
            })?;
            let addr = srv
                .get("address")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Отсутствует address в settings.servers[0].".to_string())?
                .to_string();
            let port = srv
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
                .ok_or_else(|| "Некорректный port в settings.servers[0].".to_string())?;
            let has_password = srv
                .get("password")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty());
            if !has_password {
                return Err(format!(
                    "В JSON outbound {proto_lower} отсутствует password в settings.servers[0]."
                ));
            }
            let (label, sec) = if proto_lower == "trojan" {
                ("Trojan", "TLS")
            } else {
                let method = srv
                    .get("method")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        "В JSON outbound shadowsocks отсутствует method в settings.servers[0]."
                            .to_string()
                    })?;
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

    let sec = item
        .pointer("/streamSettings/security")
        .and_then(Value::as_str)
        .map(|s| match s.to_ascii_lowercase().as_str() {
            "reality" => "REALITY",
            "tls" => "TLS",
            _ => default_sec,
        })
        .unwrap_or(default_sec);

    let transport = item
        .pointer("/streamSettings/network")
        .and_then(Value::as_str)
        .map(|n| match n.to_ascii_lowercase().as_str() {
            "ws" | "websocket" => "WS",
            "grpc" => "gRPC",
            "xhttp" | "splithttp" => "XHTTP",
            "httpupgrade" => "HTTPUpgrade",
            _ => "TCP",
        })
        .unwrap_or("TCP");

    let name = item
        .get("tag")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty() && !s.eq_ignore_ascii_case("proxy"))
        .map(str::to_string)
        .unwrap_or_else(|| format!("{address}:{port}"));

    let allow_insecure = item
        .pointer("/streamSettings/tlsSettings/allowInsecure")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut cleaned_outbound = item.clone();
    if let Some(obj) = cleaned_outbound.as_object_mut() {
        sanitize_outbound_json(obj);
    }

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
    // Xray fakedns IPv6 pool: fc00::/18 (strictly disjoint from fd00::/8 ULA LANs).
    segs[0] == 0xfc00 && (segs[1] & 0xc000) == 0
}

/// Checks whether a DNS-resolved IP must be rejected by SSRF protection.
/// When Noctis itself is running TUN with FakeIP, system DNS legitimately returns `198.18.0.0/15`
/// (A) and `fc00::/18` (AAAA) for non-Direct domains (which Xray restores via sniffing and routes
/// via `process: self/`), while all real loopback/LAN/CGNAT/link-local/fd00:: ULA ranges remain blocked.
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
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00; // fc00::/7
            let is_link_local = (seg0 & 0xffc0) == 0xfe80; // fe80::/10
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || is_ula || is_link_local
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
        if self.allow_private {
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

    if let Some(proxy_url) = socks_proxy_url {
        let proxy = ureq::Proxy::new(proxy_url)
            .map_err(|e| format!("Не удалось настроить SOCKS5 для подписки: {e}"))?;
        cfg = cfg.proxy(Some(proxy));
    }

    // Validate resolved IPs right at connection time (blocks DNS rebinding and private ranges;
    // permits 198.18.0.0/15 only when Noctis's own TUN+FakeIP session is active).
    let agent = ureq::Agent::with_parts(
        cfg.build(),
        ureq::unversioned::transport::DefaultConnector::default(),
        SsrfSafeResolver {
            inner: ureq::unversioned::resolver::DefaultResolver::default(),
            allow_private: socks_proxy_url.is_some() || initial_is_local,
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
            srv.outbound.pointer("/settings/vnext/0/users/0/flow"),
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
            tr.outbound.pointer("/settings/servers/0/password"),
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
            ss.outbound.pointer("/settings/servers/0/method"),
            Some(&json!("aes-256-gcm"))
        );
        assert_eq!(
            ss.outbound.pointer("/settings/servers/0/password"),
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
}
