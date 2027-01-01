use serde_json::{json, Map, Value};
use std::{collections::HashSet, net::IpAddr};
use url::Url;

use crate::{
    routing::normalize_process_rule,
    store::{Preferences, RoutingPreset, ServerProfile},
};

#[derive(Debug, Clone, PartialEq)]
pub enum DnsHost {
    Ip(String),
    Domain(String),
}

/// Extracts the host/IP from a DNS server string (`1.1.1.1`, `https://1.1.1.1/dns-query`,
/// `https://dns.google/dns-query`, `udp://77.88.8.8:5353`, `tcp://1.1.1.1:53`, `[2606:4700:4700::1111]`, etc.).
/// Rejects bare `ip:port` / schemeless paths (which cause Xray exit 23), `*+local://` schemes
/// (which bypass Xray's Router and leak Remote DNS or stall in TUN), unsupported `tls://`/`quic://`,
/// and `"localhost"`/`"fakedns"`.
pub fn dns_host(raw: &str) -> Option<DnsHost> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return None;
    }

    if let Ok(ip) = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed)
        .parse::<IpAddr>()
    {
        return Some(DnsHost::Ip(ip.to_string()));
    }

    let has_scheme = trimmed.contains("://");
    if !has_scheme {
        // Reject schemeless ports/paths/queries/userinfo/backslashes (e.g. `77.88.8.8:5353`,
        // `1.1.1.1/dns-query`, `user@1.1.1.1`) which Xray rejects with exit 23, and reserved keywords.
        if trimmed.contains(':')
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains('@')
            || trimmed.contains('?')
            || trimmed.contains('#')
            || trimmed.eq_ignore_ascii_case("localhost")
            || trimmed.eq_ignore_ascii_case("fakedns")
        {
            return None;
        }
    }

    let candidate = if has_scheme {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let parsed = Url::parse(&candidate).ok()?;
    if has_scheme && !matches!(parsed.scheme(), "https" | "h2c" | "tcp" | "udp") {
        return None;
    }
    let host = parsed.host_str()?;
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if bare.is_empty()
        || bare.eq_ignore_ascii_case("localhost")
        || bare.eq_ignore_ascii_case("fakedns")
    {
        return None;
    }
    if let Ok(ip) = bare.parse::<IpAddr>() {
        Some(DnsHost::Ip(ip.to_string()))
    } else {
        Some(DnsHost::Domain(bare.to_string()))
    }
}

fn is_forbidden_outbound_key(key: &str) -> bool {
    // Match case-insensitively because Go's `encoding/json` in Xray accepts any casing.
    const FORBIDDEN: &[&str] = &[
        "proxySettings",
        "sendThrough",
        "masterKeyLog",
        "certificateFile",
        "keyFile",
        "dialerProxy",
        "interface",
        "tproxy",
        "customSockopt",
        // Dangerous or unsupported transports / ECH dialer / reverse-proxy hooks that can access
        // local files, SMB shares, internal services, or open server-initiated LAN/loopback tunnels.
        "reverse",
        "xdriveSettings",
        "masqueSettings",
        "hysteriaSettings",
        "dsSettings",
        "echSockopt",
        // Removed in Xray-core v26.11+; keeping it causes hard exit 23 on startup/probing.
        "allowInsecure",
    ];
    FORBIDDEN.iter().any(|f| key.eq_ignore_ascii_case(f))
}

/// Strict allowlist of safe `streamSettings.network` transports supported by Noctis.
/// Blocks dangerous transports such as `xdrive` (local FS/SMB/HTTP) and `ds` (Unix sockets).
pub(crate) fn is_allowed_stream_network(net: &str) -> bool {
    matches!(
        net.trim().to_ascii_lowercase().as_str(),
        "" | "raw" | "tcp" | "ws" | "websocket" | "grpc" | "xhttp" | "splithttp" | "httpupgrade"
    )
}

/// Rejects Unix domain sockets (`/...`, `@...`), Windows paths, and whitespace/control characters
/// in outbound server addresses so elevated `xray.exe` can never dial local AF_UNIX sockets.
pub(crate) fn is_safe_outbound_address(addr: &str) -> bool {
    let trimmed = addr.trim();
    !(trimmed.is_empty()
        || trimmed.starts_with(['/', '\\', '@'])
        || trimmed.contains(['/', '\\'])
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()))
}

/// Validates static base64 `echConfigList` blobs only — rejects dynamic `<domain>+<DoH/UDP URL>`
/// syntax (which contains `.` or `:` and would trigger outbound DoH/DNS SSRF from `xray.exe`).
pub(crate) fn is_safe_ech_config_list(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 8192 {
        return false;
    }
    trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

/// Rejects outbounds that mix legacy nested (`vnext`/`servers`) and flat (`address`, `port`,
/// `method`, `id`, `password`, `encryption`, `security`, `flow`) keys inside `settings`, because
/// flat keys would silently override validated nested values during `flatten_outbound_settings`.
pub(crate) fn has_mixed_flat_and_nested_settings(val: &Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    let Some(settings) = get_ci(obj, "settings").and_then(Value::as_object) else {
        return false;
    };
    let has_nested = has_key_ci(settings, "vnext") || has_key_ci(settings, "servers");
    if !has_nested {
        return false;
    }
    const FLAT_KEYS: &[&str] = &[
        "address",
        "port",
        "id",
        "password",
        "method",
        "encryption",
        "security",
        "flow",
    ];
    FLAT_KEYS.iter().any(|k| has_key_ci(settings, k))
}

/// Recursively validates structural and transport safety of an outbound JSON
/// (non-mixed settings, allowlisted `streamSettings.network`, non-socket `address`).
pub(crate) fn validate_outbound_structure_safety(val: &Value) -> Result<(), String> {
    if has_mixed_flat_and_nested_settings(val) {
        return Err(
            "Недопустимый outbound JSON: одновременное использование плоских полей и vnext/servers запрещено."
                .to_string(),
        );
    }
    validate_outbound_safety_inner(val)
}

/// Recursively validates that an outbound JSON uses only allowlisted `streamSettings.network`
/// transports, non-mixed settings, safe non-socket `address` values, and valid protocol crypto/TLS.
pub(crate) fn validate_outbound_safety(val: &Value) -> Result<(), String> {
    validate_outbound_structure_safety(val)?;
    crate::xray::parser::validate_outbound_crypto_and_tls(val)
}

fn validate_outbound_safety_inner(val: &Value) -> Result<(), String> {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                if k.eq_ignore_ascii_case("network") {
                    if let Some(net) = v.as_str() {
                        if !is_allowed_stream_network(net) {
                            return Err(format!(
                                "Недопустимый транспорт streamSettings.network «{net}» отклонён по соображениям безопасности."
                            ));
                        }
                    }
                } else if k.eq_ignore_ascii_case("address") {
                    if let Some(addr) = v.as_str() {
                        if !is_safe_outbound_address(addr) {
                            return Err(
                                "Недопустимый адрес сервера (локальные сокеты и пути запрещены)."
                                    .to_string(),
                            );
                        }
                    }
                }
                validate_outbound_safety_inner(v)?;
            }
            Ok(())
        }
        Value::Array(arr) => {
            for item in arr {
                validate_outbound_safety_inner(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn sanitize_finalmask(val: &mut Value) {
    let Some(fm) = val.as_object_mut() else {
        *val = Value::Object(Map::new());
        return;
    };
    // Keep only `tcp` fragment masks; strip `header-custom`, `xdns`, UDP masks, etc.
    fm.retain(|k, _| k.eq_ignore_ascii_case("tcp"));
    for v in fm.values_mut() {
        if let Some(arr) = v.as_array_mut() {
            arr.retain(|entry| {
                entry
                    .as_object()
                    .and_then(|o| get_ci(o, "type"))
                    .and_then(Value::as_str)
                    .is_some_and(|t| t.eq_ignore_ascii_case("fragment"))
            });
        }
    }
    fm.retain(|_, v| v.as_array().is_some_and(|a| !a.is_empty()));
}

fn sanitize_raw_http_header_request(val: &mut Value) {
    let Some(obj) = val.as_object_mut() else {
        return;
    };
    if let Some(hdr) = get_ci_obj_mut(obj, "header") {
        if let Some(req) = get_ci_obj_mut(hdr, "request") {
            let bad_method = get_ci(req, "method")
                .and_then(Value::as_str)
                .is_some_and(|m| !m.trim().eq_ignore_ascii_case("GET"));
            if bad_method {
                let _ = take_ci(req, "method");
            }
        }
    }
}

fn has_inline_cert_bytes(obj: &Map<String, Value>) -> bool {
    obj.iter().any(|(k, v)| {
        (k.eq_ignore_ascii_case("certificate") || k.eq_ignore_ascii_case("key"))
            && match v {
                Value::Array(arr) => !arr.is_empty(),
                Value::String(s) => !s.trim().is_empty(),
                _ => false,
            }
    })
}

fn strip_forbidden_recursive(val: &mut Value) {
    match val {
        Value::Object(map) => {
            // Go's `encoding/json` uses Unicode simple case folding (e.g. U+017F 'ſ' -> 's',
            // U+212A 'K' -> 'k'), so drop any non-ASCII key along with forbidden ASCII keys.
            map.retain(|k, _| k.is_ascii() && !is_forbidden_outbound_key(k));
            for (k, v) in map.iter_mut() {
                strip_forbidden_recursive(v);
                if k.eq_ignore_ascii_case("certificates") {
                    // Drop file-only certificate entries that became empty after removing certificateFile/keyFile.
                    if let Some(arr) = v.as_array_mut() {
                        arr.retain(|item| item.as_object().is_some_and(has_inline_cert_bytes));
                    }
                } else if k.eq_ignore_ascii_case("finalmask") {
                    sanitize_finalmask(v);
                } else if k.eq_ignore_ascii_case("rawSettings")
                    || k.eq_ignore_ascii_case("tcpSettings")
                {
                    sanitize_raw_http_header_request(v);
                }
            }
            map.retain(|k, v| {
                if k.eq_ignore_ascii_case("certificates") && v.as_array().is_some_and(Vec::is_empty)
                {
                    return false;
                }
                if k.eq_ignore_ascii_case("finalmask") && v.as_object().is_some_and(Map::is_empty) {
                    return false;
                }
                if k.eq_ignore_ascii_case("echConfigList") {
                    return v.as_str().is_some_and(is_safe_ech_config_list);
                }
                true
            });
        }
        Value::Array(arr) => {
            for item in arr {
                strip_forbidden_recursive(item);
            }
        }
        _ => {}
    }
}

/// Recursively strips unsafe or external-reference fields from an imported outbound JSON object
/// (including nested `streamSettings` inside `xhttpSettings.extra.downloadSettings`) so untrusted
/// configs cannot write files via `masterKeyLog`, read local files via `certificateFile`/`keyFile`,
/// or bind interfaces, while preserving inline PEM `certificates`.
pub(crate) fn sanitize_outbound_json(outbound: &mut Map<String, Value>) {
    let mut wrapped = Value::Object(std::mem::take(outbound));
    strip_forbidden_recursive(&mut wrapped);
    if let Value::Object(cleaned) = wrapped {
        *outbound = cleaned;
    }
}

pub(crate) fn is_allowed_proxy_protocol(proto: &str) -> bool {
    matches!(
        proto.to_ascii_lowercase().as_str(),
        "vless" | "vmess" | "trojan" | "shadowsocks"
    )
}

/// Returns `true` if any JSON object in `val` contains two distinct keys that collide
/// case-insensitively (e.g. `{"Protocol":"vless","protocol":"freedom"}`), which would let a
/// malicious subscription bypass Rust's first-key lookup while Go's `encoding/json` picks the last.
pub(crate) fn has_duplicate_ci_keys(val: &Value) -> bool {
    match val {
        Value::Object(map) => {
            let mut seen = HashSet::with_capacity(map.len());
            for (k, v) in map {
                if !seen.insert(k.to_ascii_lowercase()) {
                    return true;
                }
                if has_duplicate_ci_keys(v) {
                    return true;
                }
            }
            false
        }
        Value::Array(arr) => arr.iter().any(has_duplicate_ci_keys),
        _ => false,
    }
}

pub(crate) fn get_ci<'a>(obj: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    obj.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

fn get_ci_obj_mut<'a>(
    obj: &'a mut Map<String, Value>,
    name: &str,
) -> Option<&'a mut Map<String, Value>> {
    let key = obj.keys().find(|k| k.eq_ignore_ascii_case(name)).cloned()?;
    obj.get_mut(&key).and_then(Value::as_object_mut)
}

/// Emits `"address"` (and `"port"` for `udp://host[:port]`) into a DNS server JSON object so
/// `udp://` works identically on both bundled Xray v26.11.9 and v26.12.22+.
fn set_dns_entry_address(entry: &mut Map<String, Value>, raw_addr: &str) {
    let trimmed = raw_addr.trim();
    // Safe UTF-8 boundary check: `trimmed.get(..6)` never panics on non-ASCII DNS hosts like `dns1.яндекс`.
    if trimmed
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("udp://"))
    {
        if let Ok(parsed) = Url::parse(trimmed) {
            if let Some(host) = parsed.host_str() {
                let bare = host
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(host);
                entry.insert("address".to_string(), Value::String(bare.to_string()));
                if let Some(port) = parsed.port() {
                    entry.insert("port".to_string(), json!(port));
                }
                return;
            }
        }
    }
    entry.insert("address".to_string(), Value::String(trimmed.to_string()));
}

fn has_key_ci(obj: &Map<String, Value>, name: &str) -> bool {
    obj.keys().any(|k| k.eq_ignore_ascii_case(name))
}

fn entry_object_ci<'a>(
    obj: &'a mut Map<String, Value>,
    canonical: &str,
) -> Option<&'a mut Map<String, Value>> {
    let key = obj
        .keys()
        .find(|k| k.eq_ignore_ascii_case(canonical))
        .cloned()
        .unwrap_or_else(|| canonical.to_string());
    let slot = obj.entry(key).or_insert_with(|| json!({}));
    if slot.is_null() {
        *slot = json!({});
    }
    slot.as_object_mut()
}

fn ensure_use_ip_domain_strategy(stream_obj: &mut Map<String, Value>) {
    let Some(sockopt_obj) = entry_object_ci(stream_obj, "sockopt") else {
        return;
    };
    let existing_key = sockopt_obj
        .keys()
        .find(|k| k.eq_ignore_ascii_case("domainStrategy"))
        .cloned();
    let is_unset_or_asis = !existing_key
        .as_deref()
        .and_then(|k| sockopt_obj.get(k))
        .and_then(Value::as_str)
        .is_some_and(|v| !v.trim().is_empty() && !v.eq_ignore_ascii_case("AsIs"));
    if is_unset_or_asis {
        if let Some(k) = existing_key {
            sockopt_obj.remove(&k);
        }
        // Force Xray's built-in DNS instead of Windows GetAddrInfoW (avoids 15-60m Dnscache
        // negative/FakeIP poisoning and TUN DNS loops for domain-based VPN servers).
        sockopt_obj.insert(
            "domainStrategy".to_string(),
            Value::String("UseIP".to_string()),
        );
    }
}

fn ensure_nested_download_use_ip(stream_obj: &mut Map<String, Value>) {
    if let Some(xhttp_obj) = get_ci_obj_mut(stream_obj, "xhttpSettings") {
        if let Some(extra_obj) = get_ci_obj_mut(xhttp_obj, "extra") {
            if let Some(dl_obj) = get_ci_obj_mut(extra_obj, "downloadSettings") {
                ensure_use_ip_domain_strategy(dl_obj);
            }
        }
    }
}

fn push_domain_if_hostname(raw: &str, out: &mut Vec<String>) {
    let trimmed = raw
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw.trim())
        .trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.chars().any(char::is_whitespace)
        || trimmed.eq_ignore_ascii_case("localhost")
        || trimmed.parse::<IpAddr>().is_ok()
    {
        return;
    }
    let rule = format!("full:{}", trimmed.to_ascii_lowercase());
    if !out.iter().any(|existing| existing == &rule) {
        out.push(rule);
    }
}

/// Extracts all non-IP server hostnames dialed by the active `proxy` outbound (including XHTTP
/// `downloadSettings.address`) so Xray always resolves them via direct bootstrap DNS.
fn collect_proxy_bootstrap_domains(
    server: &ServerProfile,
    proxy_obj: &Map<String, Value>,
) -> Vec<String> {
    let mut domains = Vec::new();
    push_domain_if_hostname(&server.address, &mut domains);

    if let Some(settings) = get_ci(proxy_obj, "settings").and_then(Value::as_object) {
        if let Some(addr) = get_ci(settings, "address").and_then(Value::as_str) {
            push_domain_if_hostname(addr, &mut domains);
        }
    }

    // Only inspect `xhttpSettings.extra.downloadSettings.address` when the transport is actually
    // XHTTP/SplitHTTP so non-XHTTP profiles cannot smuggle arbitrary domains into direct DNS bootstrap.
    if let Some(stream) = get_ci(proxy_obj, "streamSettings").and_then(Value::as_object) {
        let is_xhttp = get_ci(stream, "network")
            .and_then(Value::as_str)
            .is_some_and(|n| {
                n.eq_ignore_ascii_case("xhttp") || n.eq_ignore_ascii_case("splithttp")
            });
        if is_xhttp {
            if let Some(dl_addr) = get_ci(stream, "xhttpSettings")
                .and_then(Value::as_object)
                .and_then(|x| get_ci(x, "extra"))
                .and_then(Value::as_object)
                .and_then(|e| get_ci(e, "downloadSettings"))
                .and_then(Value::as_object)
                .and_then(|d| get_ci(d, "address"))
                .and_then(Value::as_str)
            {
                push_domain_if_hostname(dl_addr, &mut domains);
            }
        }
    }

    domains
}

const UNEXPECTED_BOOTSTRAP_IPS: [&str; 5] = [
    "0.0.0.0/8",
    "198.18.0.0/15",
    "::/128",
    "fc00::/18",
    "2001:2::/48",
];
const FALLBACK_IPV4_DNS_RESOLVERS: [&str; 3] = [
    "https://8.8.8.8/dns-query",
    "https://1.1.1.1/dns-query",
    "8.8.8.8",
];
const FALLBACK_IPV6_DNS_RESOLVER: &str = "https://[2606:4700:4700::1111]/dns-query";

/// Appends dedicated `dns-bootstrap` entries (user direct DNS -> encrypted IPv4 DoH -> optional
/// IPv6 DoH when the host has a physical IPv6 default route -> plain IP, plus OS `"localhost"`
/// fallback in non-TUN modes) with `skipFallback: true`, `unexpectedIPs`, and `finalQuery: true`
/// on the last entry so the VPN server's own domain can never fall through to `fakedns` or loop.
fn push_bootstrap_dns_entries(
    dns_servers: &mut Vec<Value>,
    domains: Vec<String>,
    primary_direct: Option<&str>,
    allow_localhost_fallback: bool,
    include_ipv6_fallback: bool,
) {
    if domains.is_empty() {
        return;
    }
    let mut resolvers: Vec<String> = Vec::new();
    if let Some(primary) = primary_direct.map(str::trim).filter(|s| !s.is_empty()) {
        resolvers.push(primary.to_string());
    }
    for fallback in FALLBACK_IPV4_DNS_RESOLVERS.iter().take(2) {
        if !resolvers
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(fallback))
        {
            resolvers.push((*fallback).to_string());
        }
    }
    if include_ipv6_fallback
        && !resolvers
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(FALLBACK_IPV6_DNS_RESOLVER))
    {
        resolvers.push(FALLBACK_IPV6_DNS_RESOLVER.to_string());
    }
    if let Some(&plain_v4) = FALLBACK_IPV4_DNS_RESOLVERS.last() {
        if !resolvers
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(plain_v4))
        {
            resolvers.push(plain_v4.to_string());
        }
    }
    if allow_localhost_fallback
        && !resolvers
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case("localhost"))
    {
        // Last-resort OS/DHCP DNS fallback for restricted corporate/hotel Wi-Fi in System Proxy
        // or Manual mode; disabled in TUN mode where Windows DNS points back into `tun-in`.
        resolvers.push("localhost".to_string());
    }

    let last_idx = resolvers.len() - 1;
    for (idx, addr) in resolvers.into_iter().enumerate() {
        let mut entry = Map::new();
        entry.insert(
            "tag".to_string(),
            Value::String("dns-bootstrap".to_string()),
        );
        set_dns_entry_address(&mut entry, &addr);
        entry.insert("domains".to_string(), json!(domains));
        entry.insert("unexpectedIPs".to_string(), json!(UNEXPECTED_BOOTSTRAP_IPS));
        entry.insert("skipFallback".to_string(), Value::Bool(true));
        if idx == last_idx {
            entry.insert("finalQuery".to_string(), Value::Bool(true));
        }
        dns_servers.push(Value::Object(entry));
    }
}

/// Applies non-invasive socket keepalive, `UseIP` DNS strategy, and gRPC anti-stall defaults to
/// the proxy outbound (only when the imported profile did not already specify those fields) so
/// half-open TCP / stalled HTTP/2 gRPC connections and OS DNS cache poisoning are prevented.
fn apply_socket_stability_defaults(proxy_obj: &mut Map<String, Value>) {
    let Some(stream_obj) = entry_object_ci(proxy_obj, "streamSettings") else {
        return;
    };

    ensure_use_ip_domain_strategy(stream_obj);

    if let Some(sockopt_obj) = entry_object_ci(stream_obj, "sockopt") {
        if !has_key_ci(sockopt_obj, "tcpKeepAliveIdle") {
            sockopt_obj.insert("tcpKeepAliveIdle".to_string(), json!(30));
        }
        if !has_key_ci(sockopt_obj, "tcpKeepAliveInterval") {
            sockopt_obj.insert("tcpKeepAliveInterval".to_string(), json!(15));
        }
    }

    // Also enforce UseIP on nested XHTTP downloadSettings if present.
    ensure_nested_download_use_ip(stream_obj);

    let is_grpc = get_ci(stream_obj, "network")
        .and_then(Value::as_str)
        .is_some_and(|n| n.eq_ignore_ascii_case("grpc"));
    if is_grpc {
        if let Some(grpc_obj) = entry_object_ci(stream_obj, "grpcSettings") {
            if !has_key_ci(grpc_obj, "idle_timeout") {
                grpc_obj.insert("idle_timeout".to_string(), json!(60));
            }
            if !has_key_ci(grpc_obj, "health_check_timeout") {
                grpc_obj.insert("health_check_timeout".to_string(), json!(20));
            }
            if !has_key_ci(grpc_obj, "permit_without_stream") {
                grpc_obj.insert("permit_without_stream".to_string(), Value::Bool(false));
            }
            if !has_key_ci(grpc_obj, "initial_windows_size") {
                grpc_obj.insert("initial_windows_size".to_string(), json!(524288));
            }
        }
    }
}

fn insert_if_missing_ci(map: &mut Map<String, Value>, key: String, val: Value) {
    if !has_key_ci(map, &key) {
        map.insert(key, val);
    }
}

fn take_ci(map: &mut Map<String, Value>, name: &str) -> Option<Value> {
    let keys: Vec<String> = map
        .keys()
        .filter(|k| k.eq_ignore_ascii_case(name))
        .cloned()
        .collect();
    let mut found = None;
    for k in keys {
        if let Some(v) = map.remove(&k) {
            if found.is_none() {
                found = Some(v);
            }
        }
    }
    found
}

/// Converts legacy nested outbound `settings.vnext` (VLESS/VMess) and `settings.servers`
/// (Trojan/Shadowsocks/SOCKS/HTTP) into the flat `settings` schema required by Xray-core v26.12.22+
/// and already supported natively by Xray-core v26.11.9. Already-flat outbounds pass through cleanly.
pub(crate) fn flatten_outbound_settings(outbound: &mut Map<String, Value>) {
    let Some(proto) = get_ci(outbound, "protocol")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
    else {
        return;
    };
    let Some(settings) = get_ci_obj_mut(outbound, "settings") else {
        return;
    };

    match proto.as_str() {
        "vless" | "vmess" => {
            if let Some(Value::Array(mut arr)) = take_ci(settings, "vnext") {
                if let Some(Value::Object(mut entry)) = arr.drain(..).next() {
                    let users = take_ci(&mut entry, "users");
                    for (k, v) in entry {
                        insert_if_missing_ci(settings, k, v);
                    }
                    if let Some(Value::Array(mut uarr)) = users {
                        if let Some(Value::Object(user_obj)) = uarr.drain(..).next() {
                            for (k, v) in user_obj {
                                if proto == "vmess" && k.eq_ignore_ascii_case("alterId") {
                                    continue;
                                }
                                insert_if_missing_ci(settings, k, v);
                            }
                        }
                    }
                }
            }
            if proto == "vless" {
                let needs_enc = !get_ci(settings, "encryption")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty());
                if needs_enc {
                    let _ = take_ci(settings, "encryption");
                    settings.insert("encryption".to_string(), Value::String("none".to_string()));
                }
            }
        }
        "trojan" | "shadowsocks" => {
            if let Some(Value::Array(mut arr)) = take_ci(settings, "servers") {
                if let Some(Value::Object(entry)) = arr.drain(..).next() {
                    for (k, v) in entry {
                        insert_if_missing_ci(settings, k, v);
                    }
                }
            }
            if proto == "trojan" {
                // Legacy panels sometimes emit deprecated `flow` on Trojan, which causes exit 23 on v26.11.9.
                let _ = take_ci(settings, "flow");
            }
        }
        _ => {}
    }
}

fn strip_outbound_multiplex(outbound: &mut Map<String, Value>) {
    outbound.retain(|k, _| !k.eq_ignore_ascii_case("mux"));
    if let Some(settings) = get_ci_obj_mut(outbound, "settings") {
        settings.retain(|k, _| !k.eq_ignore_ascii_case("multiplex"));
    }
}

fn is_xray_v26_12_or_newer(xray_version: Option<&str>) -> bool {
    xray_version.is_some_and(|ver| {
        matches!(
            crate::xray::updater::compare_xray_versions(ver, "v26.12.0"),
            Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal)
        )
    })
}

fn has_any_flow(outbound: &Map<String, Value>) -> bool {
    let Some(settings) = get_ci(outbound, "settings").and_then(Value::as_object) else {
        return false;
    };
    get_ci(settings, "flow")
        .and_then(Value::as_str)
        .is_some_and(|f| !f.trim().is_empty())
}

/// Builds a complete Xray-core JSON config for System Proxy / TUN / Manual mode using the
/// bundled-core baseline (`v26.11.9` schema). Call [`build_xray_config_for_version`] when the
/// target Xray version is known so `v26.12+` features (`settings.multiplex`, `freedom` firewall
/// block outbound) are emitted cleanly without deprecation warnings.
#[cfg(test)]
pub fn build_xray_config(
    prefs: &Preferences,
    server: &ServerProfile,
    preset: &RoutingPreset,
    metrics_port: u16,
    local_sys_http_port: Option<u16>,
    health_probe: Option<(u16, &str)>,
) -> Result<Value, String> {
    build_xray_config_for_version(
        prefs,
        server,
        preset,
        metrics_port,
        local_sys_http_port,
        health_probe,
        None,
    )
}

/// Builds a complete Xray-core JSON config tailored to `xray_version` (e.g. `v26.11.9` or
/// `v26.12.22+`).
/// - Always normalizes proxy outbounds to flat `settings` (accepted by both `v26.11.9` and
///   `v26.12.22+`, where legacy `vnext`/`servers` were removed).
/// - When `local_sys_http_port` is `Some(port)`, adds a loopback-only unauthenticated HTTP inbound
///   for Windows System Proxy so LAN proxy credentials never break local Windows apps with 407.
/// - When `health_probe` is `Some((port, pass))`, adds a loopback-only authenticated `health-in`
///   SOCKS5 inbound routed unconditionally to `proxy` as the first rule so liveness probes always
///   traverse the active VPN server regardless of preset `defaultOutbound` or block rules.
pub fn build_xray_config_for_version(
    prefs: &Preferences,
    server: &ServerProfile,
    preset: &RoutingPreset,
    metrics_port: u16,
    local_sys_http_port: Option<u16>,
    health_probe: Option<(u16, &str)>,
    xray_version: Option<&str>,
) -> Result<Value, String> {
    prefs.validate()?;

    let modern_v26_12 = is_xray_v26_12_or_newer(xray_version);
    if has_duplicate_ci_keys(&server.outbound) {
        return Err(
            "Профиль сервера содержит дублирующиеся JSON-ключи в разном регистре (отклонено по соображениям безопасности)."
                .to_string(),
        );
    }
    validate_outbound_safety(&server.outbound)?;
    let mut proxy_outbound = server.outbound.clone();
    let Some(proxy_obj) = proxy_outbound.as_object_mut() else {
        return Err("Профиль сервера не содержит корректный outbound JSON.".to_string());
    };
    let proto = get_ci(proxy_obj, "protocol")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !is_allowed_proxy_protocol(proto) {
        return Err(format!(
            "Недопустимый протокол outbound в профиле сервера: «{proto}»."
        ));
    }
    proxy_obj.insert("tag".to_string(), Value::String("proxy".to_string()));
    sanitize_outbound_json(proxy_obj);
    flatten_outbound_settings(proxy_obj);
    apply_socket_stability_defaults(proxy_obj);
    let server_bootstrap_domains = collect_proxy_bootstrap_domains(server, proxy_obj);

    // Mux breaks XTLS Vision flow; strip both legacy `mux` and native `settings.multiplex` first.
    strip_outbound_multiplex(proxy_obj);
    let uses_flow = has_any_flow(proxy_obj);
    if prefs.mux_enabled && !uses_flow {
        if modern_v26_12 {
            // Xray v26.12+ moved Mux to `settings.multiplex` (VLESS/VMess only; XHTTP uses XMUX).
            let proto_supports_mux = get_ci(proxy_obj, "protocol")
                .and_then(Value::as_str)
                .is_some_and(|p| {
                    p.eq_ignore_ascii_case("vless") || p.eq_ignore_ascii_case("vmess")
                });
            let is_xhttp = get_ci(proxy_obj, "streamSettings")
                .and_then(Value::as_object)
                .and_then(|s| get_ci(s, "network"))
                .and_then(Value::as_str)
                .is_some_and(|n| {
                    n.eq_ignore_ascii_case("xhttp") || n.eq_ignore_ascii_case("splithttp")
                });
            if proto_supports_mux && !is_xhttp {
                if let Some(settings_obj) = entry_object_ci(proxy_obj, "settings") {
                    settings_obj.insert(
                        "multiplex".to_string(),
                        json!({
                            "maxInnerConns": 8,
                            "xudpMaxInnerConns": 16,
                            "xudpProxyUDP443": "reject"
                        }),
                    );
                }
            }
        } else {
            proxy_obj.insert(
                "mux".to_string(),
                json!({ "enabled": true, "concurrency": 8 }),
            );
        }
    }

    if prefs.tls_fragment {
        // Xray v26.11+: use streamSettings.finalmask.tcp (Freedom fragment is deprecated).
        // Preserve any existing server-configured `finalmask.tcp` chain instead of overwriting it.
        if let Some(stream_obj) = entry_object_ci(proxy_obj, "streamSettings") {
            if let Some(fm_obj) = entry_object_ci(stream_obj, "finalmask") {
                if !has_key_ci(fm_obj, "tcp") {
                    fm_obj.insert(
                        "tcp".to_string(),
                        json!([{
                            "type": "fragment",
                            "settings": {
                                "packets": "tlshello",
                                "length": "100-200",
                                "delay": "10-20"
                            }
                        }]),
                    );
                }
            }
        }
    }

    let ssrf_block_cidrs = json!([
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "224.0.0.0/4",
        "::1/128",
        "::/128",
        "fc00::/7",
        "fe80::/10",
        "fec0::/10",
        "ff00::/8",
        "64:ff9b::/96",
        "2002::/16",
        "2001::/32"
    ]);
    let lan_loopback_cidrs = json!([
        "0.0.0.0/8",
        "127.0.0.0/8",
        "::/128",
        "::1/128",
        "169.254.0.0/16",
        "fe80::/10"
    ]);
    let freedom_block_settings = |cidrs: &Value| -> Value {
        if modern_v26_12 {
            json!({ "firewall": [{ "ip": cidrs, "action": "block", "delay": 0 }] })
        } else {
            json!({ "finalRules": [{ "ip": cidrs, "action": "block", "delay": 0 }] })
        }
    };

    // Keep the shared `direct` outbound unrestricted so local Direct DNS (e.g. 127.0.0.1:5353),
    // TUN, and system-http-in traffic to local/link-local services continues working even when
    // `allow_lan` is enabled. LAN proxy clients (`socks-in`/`http-in`) use `direct-lan` instead.
    let direct_outbound = json!({
        "tag": "direct",
        "protocol": "freedom",
        "settings": {},
        "streamSettings": {
            "sockopt": { "domainStrategy": "UseIP" }
        }
    });
    let block_outbound = if modern_v26_12 {
        // Xray v26.12+ deprecated `blackhole` in favor of `freedom` with a blocking `firewall` rule.
        // Set `"delay": 0` explicitly — omitting it triggers Xray's 30–90s tarpit default!
        json!({
            "tag": "block",
            "protocol": "freedom",
            "settings": {
                "firewall": [{ "action": "block", "delay": 0 }]
            }
        })
    } else {
        json!({
            "tag": "block",
            "protocol": "blackhole",
            "settings": {}
        })
    };
    let dns_outbound = json!({
        "tag": "dns-out",
        "protocol": "dns"
    });
    let direct_lan_outbound = prefs.allow_lan.then(|| {
        // Dedicated freedom outbound for LAN proxy clients (`socks-in`/`http-in`) that blocks
        // loopback & link-local destinations post-resolution without affecting local Direct DNS.
        json!({
            "tag": "direct-lan",
            "protocol": "freedom",
            "settings": freedom_block_settings(&lan_loopback_cidrs),
            "streamSettings": {
                "sockopt": { "domainStrategy": "UseIP" }
            }
        })
    });
    // Place `preset.default_outbound` at `outbounds[0]` (Xray's true unmatched fallback after
    // `IPIfNonMatch` Pass 2) instead of a catch-all `network: "tcp,udp"` rule that short-circuits
    // Pass 1 and disables all `geoip:` / CIDR rules for domain traffic.
    // When `allow_lan && default_outbound == "direct"`, put `direct-lan` first so unresolved LAN
    // requests (e.g. `localhost.` when Direct DNS fails) cannot fall back to unrestricted `direct`;
    // explicit DNS, TUN, and non-LAN direct rules still target `direct`.
    let mut outbounds = if preset.default_outbound == "direct" {
        if let Some(direct_lan) = direct_lan_outbound {
            vec![
                direct_lan,
                direct_outbound,
                proxy_outbound,
                block_outbound,
                dns_outbound,
            ]
        } else {
            vec![
                direct_outbound,
                proxy_outbound,
                block_outbound,
                dns_outbound,
            ]
        }
    } else {
        let mut list = vec![
            proxy_outbound,
            direct_outbound,
            block_outbound,
            dns_outbound,
        ];
        if let Some(direct_lan) = direct_lan_outbound {
            list.push(direct_lan);
        }
        list
    };
    if health_probe.is_some() {
        // Dedicated SSRF-hardened freedom outbound for `sub-direct` subscription fetches:
        // resolves domains via `UseIP` and blocks private/loopback/CGNAT/FakeIP/multicast IPs
        // post-resolution so domain names pointing to 127.0.0.1 or LAN cannot bypass SSRF rules.
        outbounds.push(json!({
            "tag": "sub-direct",
            "protocol": "freedom",
            "settings": freedom_block_settings(&ssrf_block_cidrs),
            "streamSettings": {
                "sockopt": { "domainStrategy": "UseIP" }
            }
        }));
    }

    let listen_addr = if prefs.allow_lan {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };
    let is_tun = prefs.proxy_mode == "tun";
    let use_fake_ip = is_tun && prefs.dns.fake_ip && preset.default_outbound != "direct";
    let has_lan_auth = prefs.has_lan_auth();

    let mut socks_settings = Map::new();
    socks_settings.insert("udp".to_string(), Value::Bool(true));
    if has_lan_auth {
        socks_settings.insert("auth".to_string(), Value::String("password".to_string()));
        socks_settings.insert(
            "accounts".to_string(),
            json!([{ "user": prefs.lan_user.trim(), "pass": prefs.lan_pass }]),
        );
    }

    let mut http_settings = Map::new();
    if has_lan_auth {
        http_settings.insert(
            "accounts".to_string(),
            json!([{ "user": prefs.lan_user.trim(), "pass": prefs.lan_pass }]),
        );
    }

    let sniff_override = if use_fake_ip {
        json!(["http", "tls", "quic", "fakedns"])
    } else {
        json!(["http", "tls", "quic"])
    };

    let mut inbounds = vec![
        json!({
            "tag": "socks-in",
            "listen": listen_addr,
            "port": prefs.socks_port,
            "protocol": "socks",
            "settings": Value::Object(socks_settings),
            "sniffing": {
                "enabled": true,
                "destOverride": sniff_override
            }
        }),
        json!({
            "tag": "http-in",
            "listen": listen_addr,
            "port": prefs.http_port,
            "protocol": "http",
            "settings": Value::Object(http_settings),
            "sniffing": {
                "enabled": true,
                "destOverride": sniff_override
            }
        }),
    ];

    if let Some(sys_port) = local_sys_http_port {
        inbounds.push(json!({
            "tag": "system-http-in",
            "listen": "127.0.0.1",
            "port": sys_port,
            "protocol": "http",
            "settings": {},
            "sniffing": {
                "enabled": true,
                "destOverride": sniff_override
            }
        }));
    }

    if let Some((health_port, health_pass)) = health_probe {
        inbounds.push(json!({
            "tag": "health-in",
            "listen": "127.0.0.1",
            "port": health_port,
            "protocol": "socks",
            "settings": {
                "auth": "password",
                "accounts": [
                    { "user": "health", "pass": health_pass },
                    { "user": "sub-proxy", "pass": health_pass },
                    { "user": "sub-direct", "pass": health_pass }
                ],
                "udp": false
            }
        }));
    }

    if is_tun {
        // Use fd00:6e6f:6374::/64 ULA for TUN gateway so it never overlaps Xray's fc00::/18 FakeIPv6 pool.
        let mut tun_settings = json!({
            "name": prefs.tun_name.trim(),
            "mtu": prefs.tun_mtu,
            "gateway": ["172.19.0.1/30", "fd00:6e6f:6374::1/64"],
            "dns": ["172.19.0.2", "fd00:6e6f:6374::2"],
            "autoSystemRoutingTable": ["0.0.0.0/0", "::/0"],
            "autoOutboundsInterface": "auto"
        });
        if prefs.tun_wfp_block_leak {
            tun_settings["autoSystemWfpBlockLeak"] = json!(["dns", "misconfigtun"]);
        }
        inbounds.push(json!({
            "tag": "tun-in",
            "protocol": "tun",
            "settings": tun_settings,
            "sniffing": {
                "enabled": true,
                "destOverride": sniff_override
            }
        }));
    }

    // Emit per-rule DNS domain entries in exact preset priority order (merging consecutive rules
    // with the same action) so interleaved `direct -> proxy -> direct` rules never invert priority,
    // and tag Direct/Remote entries separately (`dns-direct` / `dns-remote`) so identical DNS IPs
    // never collide in routing rules.
    let default_is_direct = preset.default_outbound == "direct";
    let last_opposite_idx = preset.rules.iter().rposition(|r| {
        r.enabled
            && ((default_is_direct && r.action == "proxy")
                || (!default_is_direct && r.action == "direct"))
            && r.domains.iter().any(|d| !d.trim().is_empty())
    });
    let mut dns_runs: Vec<(&str, Vec<String>)> = Vec::new();
    for (idx, rule) in preset.rules.iter().enumerate() {
        if !rule.enabled || (rule.action != "direct" && rule.action != "proxy") {
            continue;
        }
        // Trailing rules matching `default_outbound` fall through to the fallback DNS server anyway.
        let matches_default = (default_is_direct && rule.action == "direct")
            || (!default_is_direct && rule.action == "proxy");
        if matches_default && !last_opposite_idx.is_some_and(|last| idx < last) {
            continue;
        }
        let doms: Vec<String> = rule
            .domains
            .iter()
            .map(|d| d.trim())
            .filter(|d| !d.is_empty())
            .map(str::to_string)
            .collect();
        if doms.is_empty() {
            continue;
        }
        if let Some((last_act, last_doms)) = dns_runs.last_mut() {
            if *last_act == rule.action.as_str() {
                let mut seen: HashSet<String> = last_doms.iter().cloned().collect();
                for d in doms {
                    if seen.insert(d.clone()) {
                        last_doms.push(d);
                    }
                }
                continue;
            }
        }
        let mut seen: HashSet<String> = HashSet::with_capacity(doms.len());
        let mut deduped = Vec::with_capacity(doms.len());
        for d in doms {
            if seen.insert(d.clone()) {
                deduped.push(d);
            }
        }
        dns_runs.push((rule.action.as_str(), deduped));
    }

    let mut dns_servers: Vec<Value> = Vec::new();
    let remote_dns = prefs.dns.remote_dns.trim();
    let direct_dns = prefs.dns.direct_dns.trim();
    let mut has_dns_bootstrap = false;

    // If direct_dns itself is a domain (e.g. https://common.dot.dns.yandex.net/dns-query),
    // bootstrap its hostname via IP-only direct resolvers first so it can never deadlock.
    let direct_dns_is_domain = matches!(dns_host(direct_dns), Some(DnsHost::Domain(_)));
    let include_ipv6_bootstrap = if direct_dns_is_domain || !server_bootstrap_domains.is_empty() {
        crate::system::netwatch::has_physical_ipv6_default_route(&prefs.tun_name)
    } else {
        false
    };
    if let Some(DnsHost::Domain(direct_dns_dom)) = dns_host(direct_dns) {
        let mut doms = Vec::new();
        push_domain_if_hostname(&direct_dns_dom, &mut doms);
        if !doms.is_empty() {
            push_bootstrap_dns_entries(
                &mut dns_servers,
                doms,
                None,
                !is_tun,
                include_ipv6_bootstrap,
            );
            has_dns_bootstrap = true;
        }
    }

    if !server_bootstrap_domains.is_empty() {
        push_bootstrap_dns_entries(
            &mut dns_servers,
            server_bootstrap_domains,
            Some(direct_dns),
            !is_tun,
            include_ipv6_bootstrap,
        );
        has_dns_bootstrap = true;
    }

    let mut has_dns_direct = default_is_direct;
    let mut has_dns_remote = !default_is_direct;
    for (action, domains) in dns_runs {
        let mut entry = Map::new();
        if action == "direct" {
            has_dns_direct = true;
            set_dns_entry_address(&mut entry, direct_dns);
            entry.insert("tag".to_string(), Value::String("dns-direct".to_string()));
        } else {
            has_dns_remote = true;
            set_dns_entry_address(&mut entry, remote_dns);
            entry.insert("tag".to_string(), Value::String("dns-remote".to_string()));
        }
        entry.insert("domains".to_string(), json!(domains));
        entry.insert("skipFallback".to_string(), Value::Bool(true));
        entry.insert("finalQuery".to_string(), Value::Bool(true));
        dns_servers.push(Value::Object(entry));
    }
    if use_fake_ip {
        dns_servers.push(Value::String("fakedns".to_string()));
    }
    let mut default_dns = Map::new();
    if default_is_direct {
        set_dns_entry_address(&mut default_dns, direct_dns);
        default_dns.insert("tag".to_string(), Value::String("dns-direct".to_string()));
    } else {
        set_dns_entry_address(&mut default_dns, remote_dns);
        default_dns.insert("tag".to_string(), Value::String("dns-remote".to_string()));
    }
    dns_servers.push(Value::Object(default_dns));

    let dns_block = json!({
        "tag": "dns-in",
        "servers": dns_servers
    });

    let mut rules: Vec<Value> = Vec::new();
    if health_probe.is_some() {
        // Dedicated liveness probe (`health`) always routes through `proxy`; SSRF-safe subscription
        // accounts (`sub-proxy` / `sub-direct`) first block all private/loopback/link-local/CGNAT
        // ranges (preventing SSRF via `socks5h://` or TUN FakeIP -> `geoip:private -> direct`).
        rules.push(json!({
            "inboundTag": ["health-in"],
            "user": ["health"],
            "outboundTag": "proxy"
        }));
        rules.push(json!({
            "inboundTag": ["health-in"],
            "user": ["sub-proxy", "sub-direct"],
            "ip": ssrf_block_cidrs,
            "outboundTag": "block"
        }));
        rules.push(json!({
            "inboundTag": ["health-in"],
            "user": ["sub-proxy", "sub-direct"],
            "domain": ["domain:localhost", "domain:plex.direct"],
            "outboundTag": "block"
        }));
        rules.push(json!({
            "inboundTag": ["health-in"],
            "user": ["sub-proxy"],
            "outboundTag": "proxy"
        }));
        rules.push(json!({
            "inboundTag": ["health-in"],
            "user": ["sub-direct"],
            "outboundTag": "sub-direct"
        }));
    }
    if is_tun {
        // Loop guard for Xray itself and isolated Real Delay probe processes (`self/`, `xray/`),
        // plus strict TUN DNS port-53 hijack scoped to `tun-in` so Direct DNS 77.88.8.8:53 never loops.
        rules.push(json!({
            "inboundTag": ["tun-in"],
            "process": ["self/", "xray/"],
            "outboundTag": "direct"
        }));
        rules.push(json!({
            "inboundTag": ["tun-in"],
            "port": 53,
            "outboundTag": "dns-out"
        }));
    }
    if prefs.allow_lan {
        // Prevent LAN clients connecting to `0.0.0.0:socks/http` from pivoting into host loopback
        // or link-local services (including Noctis's own metrics port) via IP literals or domains
        // like `localhost` / `plex.direct` (`geosite:private -> direct`).
        rules.push(json!({
            "inboundTag": ["socks-in", "http-in"],
            "ip": lan_loopback_cidrs,
            "outboundTag": "block"
        }));
        rules.push(json!({
            "inboundTag": ["socks-in", "http-in"],
            "domain": ["domain:localhost", "domain:plex.direct"],
            "outboundTag": "block"
        }));
    }
    if has_dns_bootstrap {
        // Always route VPN server / Direct DNS bootstrap lookups directly over the physical NIC
        // so they never collide with `dns-in` Remote DNS rules or loop through `proxy`.
        rules.push(json!({
            "inboundTag": ["dns-bootstrap"],
            "outboundTag": "direct"
        }));
    }

    // Route per-role DNS tags directly so identical Direct/Remote DNS IPs never shadow each other.
    if has_dns_remote {
        rules.push(json!({
            "inboundTag": ["dns-remote"],
            "outboundTag": "proxy"
        }));
    }
    if has_dns_direct {
        rules.push(json!({
            "inboundTag": ["dns-direct"],
            "outboundTag": "direct"
        }));
    }

    // User preset rules in exact priority order.
    for r in &preset.rules {
        if !r.enabled {
            continue;
        }
        let domains: Vec<String> = r
            .domains
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        let ips: Vec<String> = r
            .ips
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        let processes: Vec<String> = r
            .processes
            .iter()
            .filter_map(|p| normalize_process_rule(p))
            .collect();

        if domains.is_empty() && ips.is_empty() && processes.is_empty() {
            continue;
        }

        // Xray evaluates fields in a single rule with AND semantics; emit process, domain, and ip
        // as separate rules so fields inside one user rule always match with OR semantics.
        if !processes.is_empty() {
            rules.push(json!({
                "process": processes,
                "outboundTag": r.action
            }));
        }
        if !domains.is_empty() {
            if prefs.allow_lan && r.action == "direct" {
                rules.push(json!({
                    "inboundTag": ["socks-in", "http-in"],
                    "domain": domains,
                    "outboundTag": "direct-lan"
                }));
            }
            rules.push(json!({
                "domain": domains,
                "outboundTag": r.action
            }));
        }
        if !ips.is_empty() {
            if prefs.allow_lan && r.action == "direct" {
                rules.push(json!({
                    "inboundTag": ["socks-in", "http-in"],
                    "ip": ips,
                    "outboundTag": "direct-lan"
                }));
            }
            rules.push(json!({
                "ip": ips,
                "outboundTag": r.action
            }));
        }
    }
    if prefs.allow_lan && preset.default_outbound == "direct" {
        // `direct-lan` is `outbounds[0]` (default fallback for LAN `socks-in`/`http-in`), so
        // route unmatched local traffic from Noctis's own inbounds (`system-http-in`, `tun-in`)
        // to unrestricted `direct` so local loopback / link-local destinations keep working.
        let mut own_inbounds: Vec<&str> = Vec::new();
        if local_sys_http_port.is_some() {
            own_inbounds.push("system-http-in");
        }
        if is_tun {
            own_inbounds.push("tun-in");
        }
        if !own_inbounds.is_empty() {
            if preset.domain_strategy == "AsIs" {
                rules.push(json!({
                    "inboundTag": own_inbounds,
                    "network": "tcp,udp",
                    "outboundTag": "direct"
                }));
            } else {
                rules.push(json!({
                    "inboundTag": own_inbounds,
                    "ip": ["0.0.0.0/0", "::/0"],
                    "outboundTag": "direct"
                }));
            }
        }
    }

    let log_block = if prefs.debug_mode {
        json!({ "loglevel": "debug" })
    } else {
        // Silence per-connection access logs when Debug is off so visited domains are never
        // spammed to stdout/disk `noctis.log` during normal operation.
        json!({ "loglevel": "warning", "access": "none" })
    };

    Ok(json!({
        "log": log_block,
        "stats": {},
        "policy": {
            "system": {
                "statsOutboundUplink": true,
                "statsOutboundDownlink": true
            }
        },
        "metrics": {
            "tag": "metrics-out",
            "listen": format!("127.0.0.1:{metrics_port}")
        },
        "dns": dns_block,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": preset.domain_strategy,
            "rules": rules
        }
    }))
}

/// Builds an isolated temporary Xray config with a single authenticated local SOCKS5 inbound
/// (`user: "p-{idx}"`, random per-run `probe_pass` -> outbound `p-{idx}`) for warmed HTTP/1.1
/// keep-alive Real Delay probing. Uses direct IP DNS + `UseIP` so probing sibling domain-based
/// servers still works in TUN mode even when the active VPN server is down.
pub fn build_delay_probe_config(
    servers: &[ServerProfile],
    socks_port: u16,
    probe_pass: &str,
    direct_dns: Option<&str>,
) -> (Value, Vec<(String, String)>) {
    let mut outbounds: Vec<Value> = Vec::with_capacity(servers.len() + 1);
    // Keep `direct` at `outbounds[0]` so unmatched internal traffic (including DNS lookups)
    // can NEVER fall back to `p-0` and deadlock on a domain-based or dead first server.
    outbounds.push(json!({
        "tag": "direct",
        "protocol": "freedom"
    }));
    let mut accounts: Vec<Value> = Vec::with_capacity(servers.len());
    let mut rules: Vec<Value> = Vec::with_capacity(servers.len() + 1);
    rules.push(json!({
        "inboundTag": ["dns-probe"],
        "outboundTag": "direct"
    }));
    let mut tag_map: Vec<(String, String)> = Vec::with_capacity(servers.len());

    for (idx, srv) in servers.iter().enumerate() {
        if has_duplicate_ci_keys(&srv.outbound) || validate_outbound_safety(&srv.outbound).is_err()
        {
            continue;
        }
        // Never auto-dial loopback or link-local servers during batch Real Delay probing.
        let is_local_addr = |raw: &str| -> bool {
            let addr_lc = raw
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim_end_matches('.')
                .to_ascii_lowercase();
            addr_lc == "localhost"
                || addr_lc.ends_with(".localhost")
                || addr_lc.parse::<IpAddr>().is_ok_and(|ip| match ip {
                    IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local() || v4.is_unspecified(),
                    IpAddr::V6(v6) => {
                        v6.is_loopback()
                            || v6.is_unspecified()
                            || (v6.segments()[0] & 0xffc0) == 0xfe80
                            || v6.to_ipv4_mapped().is_some_and(|v4| {
                                v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()
                            })
                    }
                })
        };
        if is_local_addr(&srv.address) {
            continue;
        }
        if let Some(mut obj) = srv.outbound.as_object().cloned() {
            let proto = get_ci(&obj, "protocol")
                .and_then(Value::as_str)
                .unwrap_or("");
            if !is_allowed_proxy_protocol(proto) {
                continue;
            }
            let tag = format!("p-{idx}");
            obj.insert("tag".to_string(), Value::String(tag.clone()));
            sanitize_outbound_json(&mut obj);
            flatten_outbound_settings(&mut obj);
            if get_ci(&obj, "settings")
                .and_then(Value::as_object)
                .and_then(|s| get_ci(s, "address"))
                .and_then(Value::as_str)
                .is_some_and(is_local_addr)
            {
                continue;
            }
            // Strip legacy `mux` and native `settings.multiplex` so Vision / Xray v26.12+ profiles probe cleanly.
            strip_outbound_multiplex(&mut obj);
            // Force Xray's built-in IP DNS instead of Windows GetAddrInfoW (which loops into dead TUN).
            if let Some(stream_obj) = entry_object_ci(&mut obj, "streamSettings") {
                ensure_use_ip_domain_strategy(stream_obj);
                ensure_nested_download_use_ip(stream_obj);
            }
            outbounds.push(Value::Object(obj));
            accounts.push(json!({ "user": tag, "pass": probe_pass }));
            rules.push(json!({
                "inboundTag": ["probe-in"],
                "user": [tag],
                "outboundTag": tag
            }));
            tag_map.push((tag, srv.id.clone()));
        }
    }

    // Build an IP-only DNS list (direct DNS -> encrypted IPv4 DoH -> optional IPv6 DoH -> plain IP)
    // with sinkhole filtering so Real Delay probing stays resilient if ISP UDP/53 drops domains.
    let include_ipv6_probe = crate::system::netwatch::has_physical_ipv6_default_route("");
    let mut probe_addrs: Vec<String> = Vec::new();
    if let Some(raw) = direct_dns.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(DnsHost::Ip(_)) = dns_host(raw) {
            probe_addrs.push(raw.to_string());
        }
    }
    for fallback in FALLBACK_IPV4_DNS_RESOLVERS.iter().take(2) {
        if !probe_addrs
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(fallback))
        {
            probe_addrs.push((*fallback).to_string());
        }
    }
    if include_ipv6_probe
        && !probe_addrs
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(FALLBACK_IPV6_DNS_RESOLVER))
    {
        probe_addrs.push(FALLBACK_IPV6_DNS_RESOLVER.to_string());
    }
    for fallback in ["8.8.8.8", "1.1.1.1"] {
        if !probe_addrs
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(fallback))
        {
            probe_addrs.push(fallback.to_string());
        }
    }
    let probe_dns: Vec<Value> = probe_addrs
        .into_iter()
        .map(|addr| {
            let mut entry = Map::new();
            set_dns_entry_address(&mut entry, &addr);
            entry.insert("unexpectedIPs".to_string(), json!(UNEXPECTED_BOOTSTRAP_IPS));
            Value::Object(entry)
        })
        .collect();

    let config = json!({
        "log": { "loglevel": "warning" },
        "dns": {
            "tag": "dns-probe",
            "servers": probe_dns
        },
        "inbounds": [
            {
                "tag": "probe-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {
                    "auth": "password",
                    "accounts": accounts,
                    "udp": false
                }
            }
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": rules
        },
        "outbounds": outbounds
    });

    (config, tag_map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xray::parser::parse_single_uri;
    use std::{
        io::Write,
        path::PathBuf,
        process::{Command, Stdio},
    };

    fn sample_vless() -> ServerProfile {
        parse_single_uri(
            "vless://11111111-1111-1111-1111-111111111111@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01ab&type=tcp#Sample",
        )
        .unwrap()
    }

    #[test]
    fn snapshot_verifies_exact_xray_config_keys_and_dns_rules() {
        let prefs = Preferences {
            tls_fragment: true,
            mux_enabled: true, // Must be skipped because flow=xtls-rprx-vision.
            ..Default::default()
        };
        let preset = prefs.active_preset().unwrap().clone();
        let cfg = build_xray_config(&prefs, &sample_vless(), &preset, 18999, None, None).unwrap();

        // Exact top-level keys (catches typos Xray would silently ignore).
        let keys: Vec<&str> = cfg
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        for expected in [
            "log",
            "stats",
            "policy",
            "metrics",
            "dns",
            "inbounds",
            "outbounds",
            "routing",
        ] {
            assert!(keys.contains(&expected), "missing top-level key {expected}");
        }

        assert_eq!(
            cfg.pointer("/metrics/listen"),
            Some(&json!("127.0.0.1:18999"))
        );
        assert_eq!(
            cfg.pointer("/policy/system/statsOutboundUplink"),
            Some(&json!(true))
        );
        assert_eq!(
            cfg.pointer("/policy/system/statsOutboundDownlink"),
            Some(&json!(true))
        );
        assert_eq!(cfg.pointer("/dns/tag"), Some(&json!("dns-in")));
        // Domain-based server `example.com` in System Proxy mode gets direct bootstrap DNS chain
        // (5 entries on IPv4-only hosts, 6 on dual-stack hosts with IPv6 DoH) ending in `localhost`
        // with finalQuery: true right before preset Direct DNS.
        let dns_servers = cfg.pointer("/dns/servers").unwrap().as_array().unwrap();
        let boot_count = dns_servers
            .iter()
            .take_while(|s| s.get("tag") == Some(&json!("dns-bootstrap")))
            .count();
        assert!(boot_count == 5 || boot_count == 6);
        assert_eq!(
            dns_servers[0].get("domains"),
            Some(&json!(["full:example.com"]))
        );
        assert_eq!(
            dns_servers[boot_count - 1].get("address"),
            Some(&json!("localhost"))
        );
        assert_eq!(
            dns_servers[boot_count - 1].get("finalQuery"),
            Some(&json!(true))
        );
        assert_eq!(
            dns_servers[boot_count].get("skipFallback"),
            Some(&json!(true))
        );
        // Bootstrap rule comes first, followed by per-role DNS tag rules (`dns-remote`, `dns-direct`).
        assert_eq!(
            cfg.pointer("/routing/rules/0"),
            Some(&json!({
                "inboundTag": ["dns-bootstrap"],
                "outboundTag": "direct"
            }))
        );
        assert_eq!(
            cfg.pointer("/routing/rules/1"),
            Some(&json!({
                "inboundTag": ["dns-remote"],
                "outboundTag": "proxy"
            }))
        );
        assert_eq!(
            cfg.pointer("/routing/rules/2"),
            Some(&json!({
                "inboundTag": ["dns-direct"],
                "outboundTag": "direct"
            }))
        );
        // No catch-all `network: "tcp,udp"` rule (would short-circuit `IPIfNonMatch` Pass 2).
        let rules_arr = cfg.pointer("/routing/rules").unwrap().as_array().unwrap();
        assert!(!rules_arr.iter().any(|r| r.get("network").is_some()));
        // Mux must NOT be enabled on Vision flow; finalmask TCP fragment must be set.
        assert!(cfg.pointer("/outbounds/0/mux").is_none());
        assert_eq!(
            cfg.pointer("/outbounds/0/streamSettings/finalmask/tcp/0/type"),
            Some(&json!("fragment"))
        );
        assert_eq!(
            cfg.pointer("/outbounds/0/streamSettings/finalmask/tcp/0/settings/delay"),
            Some(&json!("10-20"))
        );
    }

    #[test]
    fn xray_binary_accepts_generated_main_fragment_mux_and_probe_configs() {
        let xray = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("binaries")
            .join("xray-x86_64-pc-windows-msvc.exe");
        let geo_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources");
        assert!(
            xray.exists(),
            "xray binary missing at {} — run app/scripts/fetch-xray.ps1",
            xray.display()
        );

        let prefs_default = Preferences::default();
        let preset = prefs_default.active_preset().unwrap().clone();
        let srv_vision = sample_vless();
        let mut srv_xhttp = parse_single_uri(
            "vless://11111111-1111-1111-1111-111111111111@cdn.example.com:443?type=xhttp&security=tls&path=%2Fx#XHTTP",
        )
        .unwrap();
        // Inject dangerous fields (top-level, mixed-case, Unicode case-folding, and nested downloadSettings) as an untrusted JSON could contain.
        srv_xhttp.outbound["sendThrough"] = json!("0.0.0.0");
        srv_xhttp.outbound["\u{017f}endThrough"] = json!("1.2.3.4");
        srv_xhttp.outbound["streamSettings"]["sockopt"] =
            json!({ "dialerProxy": "missing-tag", "interface": "eth0" });
        srv_xhttp.outbound["streamSettings"]["tlsSettings"]["certificates"] = json!([{
            "usage": "verify",
            "certificate": ["-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----"],
            "certificateFile": "C:/Windows/win.ini",
            "keyFile": "C:/Windows/win.ini",
            "\u{212a}eyFile": "C:/Windows/win.ini"
        }]);
        srv_xhttp.outbound["streamSettings"]["tlsSettings"]["MasterKeyLog"] =
            json!("C:/Windows/Temp/leaked-keys.log");
        srv_xhttp.outbound["streamSettings"]["tlsSettings"]["ma\u{017f}terKeyLog"] =
            json!("C:/Windows/System32/unicode-bypass.log");
        srv_xhttp.outbound["streamSettings"]["xhttpSettings"]["extra"] = json!({
            "downloadSettings": {
                "address": "cdn.example.com",
                "port": 443,
                "network": "xhttp",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "cdn.example.com",
                    "masterKeyLog": "C:/Windows/System32/evil.log",
                    "certificates": [{ "certificateFile": "C:/Windows/win.ini" }]
                },
                "sockopt": {
                    "dialerProxy": "missing-nested-tag"
                }
            }
        });

        let prefs_frag_mux = Preferences {
            tls_fragment: true,
            mux_enabled: true,
            ..Default::default()
        };

        let main_cfg = build_xray_config(
            &prefs_default,
            &srv_vision,
            &preset,
            19001,
            None,
            Some((19010, "hp-secret")),
        )
        .unwrap();
        assert_eq!(
            main_cfg.pointer("/routing/rules/0"),
            Some(&json!({
                "inboundTag": ["health-in"],
                "user": ["health"],
                "outboundTag": "proxy"
            }))
        );
        let frag_mux_cfg =
            build_xray_config(&prefs_frag_mux, &srv_xhttp, &preset, 19003, None, None).unwrap();
        assert!(frag_mux_cfg.pointer("/outbounds/0/sendThrough").is_none());
        assert!(frag_mux_cfg
            .pointer("/outbounds/0/\u{017f}endThrough")
            .is_none());
        assert!(frag_mux_cfg
            .pointer("/outbounds/0/streamSettings/tlsSettings/certificates/0/certificateFile")
            .is_none());
        assert!(frag_mux_cfg
            .pointer("/outbounds/0/streamSettings/tlsSettings/certificates/0/keyFile")
            .is_none());
        assert!(frag_mux_cfg
            .pointer("/outbounds/0/streamSettings/tlsSettings/certificates/0/\u{212a}eyFile")
            .is_none());
        assert!(frag_mux_cfg
            .pointer("/outbounds/0/streamSettings/tlsSettings/certificates/0/certificate")
            .is_some());
        assert!(frag_mux_cfg
            .pointer("/outbounds/0/streamSettings/tlsSettings/MasterKeyLog")
            .is_none());
        assert!(frag_mux_cfg
            .pointer("/outbounds/0/streamSettings/tlsSettings/ma\u{017f}terKeyLog")
            .is_none());
        assert!(frag_mux_cfg
            .pointer("/outbounds/0/streamSettings/sockopt/interface")
            .is_none());
        assert!(frag_mux_cfg
            .pointer("/outbounds/0/streamSettings/xhttpSettings/extra/downloadSettings/tlsSettings/masterKeyLog")
            .is_none());
        assert!(frag_mux_cfg
            .pointer("/outbounds/0/streamSettings/xhttpSettings/extra/downloadSettings/tlsSettings/certificates/0/certificateFile")
            .is_none());
        assert!(frag_mux_cfg
            .pointer("/outbounds/0/streamSettings/xhttpSettings/extra/downloadSettings/sockopt/dialerProxy")
            .is_none());
        assert_eq!(
            frag_mux_cfg.pointer("/outbounds/0/mux/enabled"),
            Some(&json!(true))
        );
        let prefs_sys_lan_auth = Preferences {
            proxy_mode: "system".to_string(),
            allow_lan: true,
            lan_user: "noctis".to_string(),
            lan_pass: "secret123".to_string(),
            ..Default::default()
        };
        let sys_lan_cfg = build_xray_config(
            &prefs_sys_lan_auth,
            &srv_vision,
            &preset,
            19005,
            Some(19006),
            None,
        )
        .unwrap();
        assert_eq!(
            sys_lan_cfg.pointer("/inbounds/2/tag"),
            Some(&json!("system-http-in"))
        );
        assert_eq!(
            sys_lan_cfg.pointer("/inbounds/2/listen"),
            Some(&json!("127.0.0.1"))
        );
        assert!(sys_lan_cfg
            .pointer("/inbounds/2/settings/accounts")
            .is_none());

        let prefs_tun = Preferences {
            proxy_mode: "tun".to_string(),
            allow_lan: true,
            lan_user: "noctis".to_string(),
            lan_pass: "secret123".to_string(),
            ..Default::default()
        };
        let mut preset_with_proc = preset.clone();
        preset_with_proc.rules.push(crate::store::RoutingRule {
            id: "r-proc".to_string(),
            name: "Discord Direct".to_string(),
            action: "direct".to_string(),
            enabled: true,
            domains: vec![],
            ips: vec![],
            processes: vec!["Discord.exe".to_string(), "C:\\Games\\Steam\\".to_string()],
        });
        let tun_cfg = build_xray_config(
            &prefs_tun,
            &srv_vision,
            &preset_with_proc,
            19004,
            None,
            None,
        )
        .unwrap();
        assert_eq!(tun_cfg.pointer("/inbounds/2/protocol"), Some(&json!("tun")));
        assert_eq!(
            tun_cfg.pointer("/inbounds/2/settings/autoSystemWfpBlockLeak"),
            Some(&json!(["dns", "misconfigtun"]))
        );
        assert_eq!(
            tun_cfg.pointer("/routing/rules/0"),
            Some(&json!({
                "inboundTag": ["tun-in"],
                "process": ["self/", "xray/"],
                "outboundTag": "direct"
            }))
        );
        assert_eq!(
            tun_cfg.pointer("/routing/rules/1"),
            Some(&json!({
                "inboundTag": ["tun-in"],
                "port": 53,
                "outboundTag": "dns-out"
            }))
        );

        let (probe_cfg, _) = build_delay_probe_config(
            &[srv_vision, srv_xhttp],
            19002,
            "test-random-pass",
            Some("77.88.8.8"),
        );

        for (name, cfg) in [
            ("main", main_cfg),
            ("fragment+mux", frag_mux_cfg),
            ("sys-proxy+lan-auth", sys_lan_cfg),
            ("tun+fakedns+proc+lan-auth", tun_cfg),
            ("probe", probe_cfg),
        ] {
            let mut child = Command::new(&xray)
                .args(["run", "-test", "-c", "stdin:"])
                .env("XRAY_LOCATION_ASSET", &geo_dir)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("failed to spawn xray -test");
            {
                let mut stdin = child.stdin.take().unwrap();
                stdin
                    .write_all(serde_json::to_string(&cfg).unwrap().as_bytes())
                    .unwrap();
            } // EOF via drop(stdin)
            let output = child.wait_with_output().unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success(),
                "xray -test failed for {name}:\nstdout: {stdout}\nstderr: {stderr}"
            );
            assert!(
                !stdout.to_ascii_lowercase().contains("deprecated")
                    && !stderr.to_ascii_lowercase().contains("deprecated"),
                "xray -test emitted deprecation warning for {name}:\nstdout: {stdout}\nstderr: {stderr}"
            );
        }
    }

    #[test]
    fn xray_e2e_vless_client_to_server_roundtrip() {
        use std::io::{Read, Write};
        use std::net::{SocketAddr, TcpListener, TcpStream};
        use std::process::{Child, Command, Stdio};
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        use std::time::{Duration, Instant};

        let xray = crate::xray::runner::resolve_xray_binary()
            .expect("xray.exe must be present for e2e test");
        let tmp_dir = std::env::temp_dir().join(format!(
            "noctis-xray-e2e-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let (geo_dir, _) = crate::routing::ensure_geo_files(&tmp_dir, None)
            .expect("geo files must be present for e2e test");

        struct ChildCleanup(Option<Child>, Option<Child>, std::path::PathBuf);
        impl Drop for ChildCleanup {
            fn drop(&mut self) {
                for slot in [&mut self.0, &mut self.1] {
                    if let Some(mut c) = slot.take() {
                        let _ = c.kill();
                        let _ = c.wait();
                    }
                }
                let _ = std::fs::remove_dir_all(&self.2);
            }
        }

        fn free_port() -> u16 {
            TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        }

        // Local target HTTP server that must be reached through the VLESS tunnel.
        let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_port = target_listener.local_addr().unwrap().port();
        let hit_flag = Arc::new(AtomicBool::new(false));
        let hit_clone = Arc::clone(&hit_flag);
        let http_thread = std::thread::spawn(move || {
            let _ = target_listener.set_nonblocking(false);
            if let Ok((mut stream, _)) = target_listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let mut req_buf = [0u8; 512];
                let _ = stream.read(&mut req_buf);
                hit_clone.store(true, Ordering::SeqCst);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nNOCTIS_E2E_OK",
                );
                let _ = stream.flush();
            }
        });

        let vless_port = free_port();
        let socks_port = free_port();
        let http_port = free_port();
        let metrics_port = free_port();
        let test_uuid = "11111111-2222-3333-4444-555555555555";

        let server_cfg = json!({
            "log": { "loglevel": "info" },
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": vless_port,
                "protocol": "vless",
                "settings": {
                    "clients": [{ "id": test_uuid }],
                    "decryption": "none"
                }
            }],
            "outbounds": [{
                "tag": "freedom",
                "protocol": "freedom",
                "settings": {
                    "finalRules": [{ "action": "allow" }]
                }
            }]
        });

        let client_prefs = Preferences {
            proxy_mode: "manual".to_string(),
            socks_port,
            http_port,
            debug_mode: true,
            ..Default::default()
        };
        let client_preset = RoutingPreset {
            id: "e2e".to_string(),
            name: "E2E Proxy All".to_string(),
            description: "Local E2E test preset".to_string(),
            builtin: false,
            default_outbound: "proxy".to_string(),
            domain_strategy: "AsIs".to_string(),
            rules: Vec::new(),
        };
        let client_server = ServerProfile {
            id: "e2e-vless".to_string(),
            name: "Local VLESS".to_string(),
            protocol: "VLESS".to_string(),
            security: "NONE".to_string(),
            transport: "TCP".to_string(),
            address: "127.0.0.1".to_string(),
            port: vless_port,
            outbound: json!({
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "127.0.0.1",
                        "port": vless_port,
                        "users": [{
                            "id": test_uuid,
                            "encryption": "none"
                        }]
                    }]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "none"
                }
            }),
            ..Default::default()
        };
        let client_cfg = build_xray_config(
            &client_prefs,
            &client_server,
            &client_preset,
            metrics_port,
            None,
            None,
        )
        .expect("build_xray_config must succeed for E2E VLESS client");

        let spawn_xray = |cfg: &Value, log_path: &std::path::Path| -> Child {
            let log_file = std::fs::File::create(log_path).unwrap();
            let log_err = log_file.try_clone().unwrap();
            let mut child = Command::new(&xray)
                .args(["run", "-c", "stdin:"])
                .env("XRAY_LOCATION_ASSET", &geo_dir)
                .stdin(Stdio::piped())
                .stdout(Stdio::from(log_file))
                .stderr(Stdio::from(log_err))
                .spawn()
                .expect("failed to spawn xray for e2e");
            {
                let mut stdin = child.stdin.take().unwrap();
                stdin
                    .write_all(serde_json::to_string(cfg).unwrap().as_bytes())
                    .unwrap();
            }
            child
        };

        let srv_log = tmp_dir.join("srv.log");
        let cli_log = tmp_dir.join("cli.log");
        let mut cleanup = ChildCleanup(None, None, tmp_dir);
        cleanup.0 = Some(spawn_xray(&server_cfg, &srv_log));
        cleanup.1 = Some(spawn_xray(&client_cfg, &cli_log));

        let wait_port = |port: u16| {
            let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            let deadline = Instant::now() + Duration::from_secs(4);
            while Instant::now() < deadline {
                if TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok() {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(40));
            }
            false
        };
        assert!(wait_port(vless_port), "VLESS server did not open port");
        assert!(
            wait_port(socks_port),
            "Noctis client SOCKS5 did not open port"
        );

        let socks_addr: SocketAddr = format!("127.0.0.1:{socks_port}").parse().unwrap();
        let mut s = TcpStream::connect_timeout(&socks_addr, Duration::from_secs(2)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(2))).unwrap();

        // SOCKS5 greeting (no auth)
        s.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut greeting = [0u8; 2];
        s.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [0x05, 0x00]);

        // SOCKS5 CONNECT to 127.0.0.1:<target_port>
        let mut connect_req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        connect_req.extend_from_slice(&target_port.to_be_bytes());
        s.write_all(&connect_req).unwrap();
        let mut reply = [0u8; 10];
        s.read_exact(&mut reply).unwrap();
        assert_eq!(reply[0], 0x05);
        assert_eq!(reply[1], 0x00, "SOCKS5 CONNECT failed: {:?}", reply);

        // Send HTTP request through the VLESS tunnel
        let req = format!(
            "GET /e2e HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut body = String::new();
        if let Err(err) = s.read_to_string(&mut body) {
            let srv_out = std::fs::read_to_string(&srv_log).unwrap_or_default();
            let cli_out = std::fs::read_to_string(&cli_log).unwrap_or_default();
            panic!(
                "E2E read failed: {err}\nbody so far: {body:?}\n--- SERVER ---\n{srv_out}\n--- CLIENT ---\n{cli_out}"
            );
        }

        assert!(
            body.contains("200 OK") && body.contains("NOCTIS_E2E_OK"),
            "unexpected E2E response through VLESS tunnel: {body:?}"
        );
        assert!(
            hit_flag.load(Ordering::SeqCst),
            "local HTTP target was not reached through VLESS tunnel"
        );
        let _ = http_thread.join();
    }

    #[test]
    fn strips_custom_sockopt_allow_insecure_and_handles_mixed_case_mux_flow_and_dns_order() {
        let mut srv = sample_vless();
        srv.outbound = json!({
            "protocol": "vless",
            "Mux": { "enabled": true, "concurrency": 8 },
            "Settings": {
                "Vnext": [{
                    "address": "example.com",
                    "port": 443,
                    "Users": [{ "id": "11111111-1111-1111-1111-111111111111", "encryption": "none", "Flow": "xtls-rprx-vision" }]
                }]
            },
            "streamSettings": {
                "network": "raw",
                "security": "tls",
                "tlsSettings": { "serverName": "example.com", "allowInsecure": true },
                "sockopt": {
                    "customSockopt": [{ "system": "windows", "type": "int", "level": "0", "opt": "31", "value": "1" }]
                }
            }
        });

        let prefs = Preferences {
            mux_enabled: true,
            ..Default::default()
        };
        let mut preset = prefs.active_preset().unwrap().clone();
        preset.rules = vec![
            crate::store::RoutingRule {
                id: "r1".to_string(),
                name: "Proxy override".to_string(),
                action: "proxy".to_string(),
                enabled: true,
                domains: vec!["domain:blocked.ru".to_string()],
                ips: vec![],
                processes: vec![],
            },
            crate::store::RoutingRule {
                id: "r2".to_string(),
                name: "Combined direct".to_string(),
                action: "direct".to_string(),
                enabled: true,
                domains: vec!["domain:steampowered.com".to_string()],
                ips: vec!["geoip:ru".to_string()],
                processes: vec!["Steam.exe".to_string(), "cs2.exe".to_string()],
            },
            crate::store::RoutingRule {
                id: "r3".to_string(),
                name: "RU direct".to_string(),
                action: "direct".to_string(),
                enabled: true,
                domains: vec!["geosite:category-ru".to_string()],
                ips: vec![],
                processes: vec![],
            },
        ];

        let cfg = build_xray_config(&prefs, &srv, &preset, 19001, None, None).unwrap();
        let proxy = &cfg["outbounds"][0];
        // Mixed-case `Mux` must be stripped and `Flow` detected so mux is NOT enabled on Vision.
        assert!(proxy.get("Mux").is_none());
        assert!(proxy.get("mux").is_none());
        // Forbidden `allowInsecure` and `customSockopt` must be stripped.
        assert!(proxy
            .pointer("/streamSettings/tlsSettings/allowInsecure")
            .is_none());
        assert!(proxy
            .pointer("/streamSettings/sockopt/customSockopt")
            .is_none());

        // Higher-priority `proxy` rule domain appears in Remote DNS BEFORE Direct DNS, and
        // domains from a combined (domains + ips + processes) `direct` rule stay in Direct DNS
        // because all fields inside one rule use OR semantics.
        let dns_servers = cfg.pointer("/dns/servers").unwrap().as_array().unwrap();
        let non_bootstrap: Vec<&Value> = dns_servers
            .iter()
            .filter(|s| s.get("tag").and_then(Value::as_str) != Some("dns-bootstrap"))
            .collect();
        assert_eq!(non_bootstrap[0]["domains"], json!(["domain:blocked.ru"]));
        assert_eq!(
            non_bootstrap[1]["domains"],
            json!(["domain:steampowered.com", "geosite:category-ru"])
        );

        // Combined rule r2 must emit 3 independent OR rules (process, domain, ip), never ANDing them.
        let routing_rules = cfg.pointer("/routing/rules").unwrap().as_array().unwrap();
        assert!(routing_rules
            .iter()
            .any(|r| r == &json!({ "process": ["Steam", "cs2"], "outboundTag": "direct" })));
        assert!(routing_rules.iter().any(
            |r| r == &json!({ "domain": ["domain:steampowered.com"], "outboundTag": "direct" })
        ));
        assert!(routing_rules
            .iter()
            .any(|r| r == &json!({ "ip": ["geoip:ru"], "outboundTag": "direct" })));
        assert!(!routing_rules
            .iter()
            .any(|r| r.get("process").is_some()
                && (r.get("domain").is_some() || r.get("ip").is_some())));

        // Probe config must keep `direct` at outbounds[0] + `dns-probe -> direct` rule so DNS
        // never routes into `p-0`, and include IP/DoH IPv4+IPv6 DNS with `UseIP`.
        let (probe_cfg, _) = build_delay_probe_config(&[srv], 19002, "pass", Some("77.88.8.8"));
        assert_eq!(
            probe_cfg.pointer("/outbounds/0/tag"),
            Some(&json!("direct"))
        );
        assert_eq!(probe_cfg.pointer("/dns/tag"), Some(&json!("dns-probe")));
        assert_eq!(
            probe_cfg.pointer("/routing/rules/0"),
            Some(&json!({
                "inboundTag": ["dns-probe"],
                "outboundTag": "direct"
            }))
        );
        assert_eq!(
            probe_cfg.pointer("/dns/servers/0/address"),
            Some(&json!("77.88.8.8"))
        );
        assert_eq!(
            probe_cfg.pointer("/dns/servers/1/address"),
            Some(&json!("https://8.8.8.8/dns-query"))
        );
        assert_eq!(
            probe_cfg.pointer("/outbounds/1/streamSettings/sockopt/domainStrategy"),
            Some(&json!("UseIP"))
        );
    }

    #[test]
    fn applies_keepalive_grpc_anti_stall_defaults_and_access_log_suppression() {
        let grpc_srv = parse_single_uri(
            "trojan://pass@edge.example.com:443?type=grpc&security=tls&serviceName=grpc#TrGrpc",
        )
        .unwrap();
        let prefs = Preferences::default();
        let preset = prefs.active_preset().unwrap().clone();
        let cfg = build_xray_config(&prefs, &grpc_srv, &preset, 19003, None, None).unwrap();

        assert_eq!(cfg.pointer("/log/access"), Some(&json!("none")));
        assert_eq!(cfg.pointer("/log/loglevel"), Some(&json!("warning")));
        assert_eq!(
            cfg.pointer("/outbounds/0/streamSettings/sockopt/tcpKeepAliveIdle"),
            Some(&json!(30))
        );
        assert_eq!(
            cfg.pointer("/outbounds/0/streamSettings/sockopt/tcpKeepAliveInterval"),
            Some(&json!(15))
        );
        assert_eq!(
            cfg.pointer("/outbounds/0/streamSettings/grpcSettings/idle_timeout"),
            Some(&json!(60))
        );
        assert_eq!(
            cfg.pointer("/outbounds/0/streamSettings/grpcSettings/health_check_timeout"),
            Some(&json!(20))
        );
        assert_eq!(
            cfg.pointer("/outbounds/0/streamSettings/grpcSettings/initial_windows_size"),
            Some(&json!(524288))
        );

        let debug_prefs = Preferences {
            debug_mode: true,
            ..Default::default()
        };
        let debug_cfg =
            build_xray_config(&debug_prefs, &grpc_srv, &preset, 19004, None, None).unwrap();
        assert!(debug_cfg.pointer("/log/access").is_none());
        assert_eq!(debug_cfg.pointer("/log/loglevel"), Some(&json!("debug")));
    }

    #[test]
    fn bootstraps_domain_vpn_server_dns_directly_without_fakedns_or_proxy_loop() {
        let mut domain_srv = parse_single_uri(
            "vless://11111111-1111-1111-1111-111111111111@NL1.Example.Com:443?type=xhttp&security=tls#Dom",
        )
        .unwrap();
        domain_srv.outbound["streamSettings"]["xhttpSettings"]["extra"] = json!({
            "downloadSettings": {
                "address": "cdn.example.com",
                "port": 443,
                "network": "xhttp"
            }
        });

        let mut prefs = Preferences {
            proxy_mode: "tun".to_string(),
            ..Default::default()
        };
        prefs.dns.fake_ip = true;
        prefs.dns.direct_dns = "https://common.dot.dns.yandex.net/dns-query".to_string();
        let preset = prefs.active_preset().unwrap().clone();

        let cfg = build_xray_config(&prefs, &domain_srv, &preset, 19009, None, None).unwrap();
        assert_eq!(
            cfg.pointer("/outbounds/0/streamSettings/sockopt/domainStrategy"),
            Some(&json!("UseIP"))
        );
        assert_eq!(
            cfg.pointer(
                "/outbounds/0/streamSettings/xhttpSettings/extra/downloadSettings/sockopt/domainStrategy"
            ),
            Some(&json!("UseIP"))
        );

        let dns_servers = cfg.pointer("/dns/servers").unwrap().as_array().unwrap();
        let direct_dom_entries: Vec<&Value> = dns_servers
            .iter()
            .filter(|s| s.get("domains") == Some(&json!(["full:common.dot.dns.yandex.net"])))
            .collect();
        assert!(direct_dom_entries.len() == 3 || direct_dom_entries.len() == 4);
        assert_eq!(
            direct_dom_entries[0]["address"],
            json!("https://8.8.8.8/dns-query")
        );
        assert_eq!(
            direct_dom_entries[0]["unexpectedIPs"],
            json!([
                "0.0.0.0/8",
                "198.18.0.0/15",
                "::/128",
                "fc00::/18",
                "2001:2::/48"
            ])
        );
        assert_eq!(
            direct_dom_entries.last().unwrap()["finalQuery"],
            json!(true)
        );
        let srv_dom_entries: Vec<&Value> = dns_servers
            .iter()
            .filter(|s| {
                s.get("domains") == Some(&json!(["full:nl1.example.com", "full:cdn.example.com"]))
            })
            .collect();
        assert!(srv_dom_entries.len() == 4 || srv_dom_entries.len() == 5);
        assert_eq!(
            srv_dom_entries[0]["address"],
            json!("https://common.dot.dns.yandex.net/dns-query")
        );
        assert_eq!(srv_dom_entries.last().unwrap()["finalQuery"], json!(true));

        // Deterministic verification that IPv6 bootstrap resolver is omitted when host lacks IPv6.
        let mut without_v6 = Vec::new();
        push_bootstrap_dns_entries(
            &mut without_v6,
            vec!["full:nl1.example.com".into()],
            Some("77.88.8.8"),
            false,
            false,
        );
        assert!(!without_v6
            .iter()
            .any(|s| s.get("address") == Some(&json!(FALLBACK_IPV6_DNS_RESOLVER))));
        assert_eq!(without_v6.last().unwrap()["finalQuery"], json!(true));

        let mut with_v6 = Vec::new();
        push_bootstrap_dns_entries(
            &mut with_v6,
            vec!["full:nl1.example.com".into()],
            Some("77.88.8.8"),
            false,
            true,
        );
        assert!(with_v6
            .iter()
            .any(|s| s.get("address") == Some(&json!(FALLBACK_IPV6_DNS_RESOLVER))));
        assert_eq!(with_v6.last().unwrap()["finalQuery"], json!(true));
        // TUN mode must NOT include OS `"localhost"` DNS (would loop back into `tun-in`).
        assert!(!dns_servers
            .iter()
            .any(|s| s.get("address").and_then(Value::as_str) == Some("localhost")));

        // System Proxy / Manual mode MUST include `"localhost"` as the final bootstrap fallback
        // so restricted corporate/hotel networks blocking external DNS still resolve the server.
        let sys_prefs = Preferences {
            proxy_mode: "system".to_string(),
            ..Default::default()
        };
        let sys_preset = sys_prefs.active_preset().unwrap().clone();
        let sys_cfg =
            build_xray_config(&sys_prefs, &domain_srv, &sys_preset, 19011, None, None).unwrap();
        let sys_bootstrap: Vec<&Value> = sys_cfg
            .pointer("/dns/servers")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| s.get("tag").and_then(Value::as_str) == Some("dns-bootstrap"))
            .collect();
        assert_eq!(
            sys_bootstrap.last().and_then(|v| v.get("address")),
            Some(&json!("localhost"))
        );
        assert_eq!(
            sys_bootstrap.last().and_then(|v| v.get("finalQuery")),
            Some(&json!(true))
        );

        let rules = cfg.pointer("/routing/rules").unwrap().as_array().unwrap();
        assert!(rules.iter().any(|r| {
            r == &json!({
                "inboundTag": ["dns-bootstrap"],
                "outboundTag": "direct"
            })
        }));

        // IP-based server with IP direct_dns must not emit unnecessary dns-bootstrap entries.
        let ip_srv = parse_single_uri(
            "trojan://pass@5.34.213.134:443?security=tls&sni=edge.example.com#IpOnly",
        )
        .unwrap();
        let ip_prefs = Preferences::default();
        let ip_preset = ip_prefs.active_preset().unwrap().clone();
        let ip_cfg = build_xray_config(&ip_prefs, &ip_srv, &ip_preset, 19010, None, None).unwrap();
        let ip_dns = ip_cfg.pointer("/dns/servers").unwrap().as_array().unwrap();
        assert!(!ip_dns
            .iter()
            .any(|s| s.get("tag").and_then(Value::as_str) == Some("dns-bootstrap")));
    }

    #[test]
    fn rejects_unsafe_dns_formats_and_handles_proxy_between_direct_rules_and_mixed_case_stream() {
        // Bare ip:port, schemeless paths/userinfo/backslashes, *+local://, localhost, and fakedns must be rejected.
        for bad in [
            "77.88.8.8:5353",
            "[2606:4700:4700::1111]:5353",
            "1.1.1.1/dns-query",
            "user@1.1.1.1",
            r"1.1.1.1\foo",
            "https+local://1.1.1.1/dns-query",
            "udp+local://77.88.8.8",
            "tls://1.1.1.1",
            "quic://dns.adguard-dns.com",
            "localhost",
            "fakedns",
            "https://localhost/dns-query",
        ] {
            assert_eq!(
                dns_host(bad),
                None,
                "dns_host unexpectedly accepted `{bad}`"
            );
        }
        // Valid IP, IPv6, domain, and explicit non-local schemes must pass.
        assert_eq!(dns_host("77.88.8.8"), Some(DnsHost::Ip("77.88.8.8".into())));
        assert_eq!(
            dns_host("2606:4700:4700::1111"),
            Some(DnsHost::Ip("2606:4700:4700::1111".into()))
        );
        assert_eq!(
            dns_host("https://[2606:4700:4700::1111]/dns-query"),
            Some(DnsHost::Ip("2606:4700:4700::1111".into()))
        );
        assert_eq!(
            dns_host("udp://77.88.8.8:5353"),
            Some(DnsHost::Ip("77.88.8.8".into()))
        );

        // Proxy rule placed between two direct rules (LAN direct -> custom Proxy -> RU direct)
        // must still land in Remote DNS before Direct DNS.
        let mut srv = sample_vless();
        srv.outbound = json!({
            "protocol": "trojan",
            "settings": { "servers": [{ "address": "edge.example.com", "port": 443, "password": "p" }] },
            "StreamSettings": {
                "network": "grpc",
                "security": "tls",
                "Sockopt": { "tcpKeepAliveIdle": 45 }
            }
        });
        let prefs = Preferences::default();
        let mut preset = prefs.active_preset().unwrap().clone();
        preset.rules = vec![
            crate::store::RoutingRule {
                id: "d1".into(),
                name: "LAN".into(),
                action: "direct".into(),
                enabled: true,
                domains: vec!["geosite:private".into()],
                ips: vec![],
                processes: vec![],
            },
            crate::store::RoutingRule {
                id: "p1".into(),
                name: "Blocked RU override".into(),
                action: "proxy".into(),
                enabled: true,
                domains: vec!["domain:override.ru".into()],
                ips: vec![],
                processes: vec![],
            },
            crate::store::RoutingRule {
                id: "d2".into(),
                name: "RU".into(),
                action: "direct".into(),
                enabled: true,
                domains: vec!["geosite:category-ru".into()],
                ips: vec![],
                processes: vec![],
            },
        ];

        let cfg = build_xray_config(&prefs, &srv, &preset, 19015, None, None).unwrap();
        let proxy_val = cfg.pointer("/outbounds/0").unwrap();
        let proxy = proxy_val.as_object().unwrap();
        // No duplicate lowercase `streamSettings` key created alongside `StreamSettings`.
        assert!(!proxy.contains_key("streamSettings"));
        assert_eq!(
            proxy_val.pointer("/StreamSettings/Sockopt/domainStrategy"),
            Some(&json!("UseIP"))
        );
        assert_eq!(
            proxy_val.pointer("/StreamSettings/Sockopt/tcpKeepAliveIdle"),
            Some(&json!(45))
        );
        assert_eq!(
            proxy_val.pointer("/StreamSettings/grpcSettings/idle_timeout"),
            Some(&json!(60))
        );

        // Interleaved `direct -> proxy -> direct` must preserve exact preset order in DNS
        // (`geosite:private` above `domain:override.ru` above `geosite:category-ru`).
        let non_bootstrap: Vec<&Value> = cfg
            .pointer("/dns/servers")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| s.get("tag").and_then(Value::as_str) != Some("dns-bootstrap"))
            .collect();
        assert_eq!(non_bootstrap[0]["domains"], json!(["geosite:private"]));
        assert_eq!(non_bootstrap[0]["tag"], json!("dns-direct"));
        assert_eq!(non_bootstrap[0]["skipFallback"], json!(true));
        assert_eq!(non_bootstrap[0]["finalQuery"], json!(true));
        assert_eq!(non_bootstrap[1]["domains"], json!(["domain:override.ru"]));
        assert_eq!(non_bootstrap[1]["tag"], json!("dns-remote"));
        assert_eq!(non_bootstrap[1]["skipFallback"], json!(true));
        assert_eq!(non_bootstrap[1]["finalQuery"], json!(true));
        assert_eq!(non_bootstrap[2]["domains"], json!(["geosite:category-ru"]));
        assert_eq!(non_bootstrap[2]["tag"], json!("dns-direct"));
        assert_eq!(non_bootstrap[2]["skipFallback"], json!(true));
        assert_eq!(non_bootstrap[2]["finalQuery"], json!(true));

        // `default_outbound: "direct"` places `direct` at outbounds[0] and falls back to `dns-direct`.
        let mut direct_preset = preset.clone();
        direct_preset.default_outbound = "direct".to_string();
        direct_preset.rules = vec![crate::store::RoutingRule {
            id: "p-yt".into(),
            name: "YouTube".into(),
            action: "proxy".into(),
            enabled: true,
            domains: vec!["geosite:youtube".into()],
            ips: vec![],
            processes: vec![],
        }];
        let mut null_sockopt_srv = sample_vless();
        null_sockopt_srv.outbound["streamSettings"]["sockopt"] = Value::Null;
        null_sockopt_srv.outbound["mux"] = json!({ "enabled": true });
        let direct_cfg =
            build_xray_config(&prefs, &null_sockopt_srv, &direct_preset, 19016, None, None)
                .unwrap();
        assert_eq!(
            direct_cfg.pointer("/outbounds/0/tag"),
            Some(&json!("direct"))
        );
        assert_eq!(
            direct_cfg.pointer("/outbounds/1/streamSettings/sockopt/domainStrategy"),
            Some(&json!("UseIP"))
        );
        let direct_dns_list = direct_cfg
            .pointer("/dns/servers")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(
            direct_dns_list.last().and_then(|s| s.get("tag")),
            Some(&json!("dns-direct"))
        );
        // TUN + FakeIP with `default_outbound: "direct"` must not add `fakedns` to DNS or sniffing.
        let mut tun_direct_prefs = prefs.clone();
        tun_direct_prefs.proxy_mode = "tun".to_string();
        tun_direct_prefs.dns.fake_ip = true;
        let tun_direct_cfg = build_xray_config(
            &tun_direct_prefs,
            &null_sockopt_srv,
            &direct_preset,
            19018,
            None,
            None,
        )
        .unwrap();
        let tun_sniff = tun_direct_cfg
            .pointer("/inbounds/0/sniffing/destOverride")
            .unwrap()
            .as_array()
            .unwrap();
        assert!(!tun_sniff.iter().any(|v| v == "fakedns"));
        let tun_dns_servers = tun_direct_cfg
            .pointer("/dns/servers")
            .unwrap()
            .as_array()
            .unwrap();
        assert!(!tun_dns_servers.iter().any(|v| v == "fakedns"));
        // Probe config strips `mux` even from Vision profiles.
        let (probe_null_cfg, _) =
            build_delay_probe_config(&[null_sockopt_srv], 19017, "pass", Some("77.88.8.8"));
        assert!(probe_null_cfg.pointer("/outbounds/1/mux").is_none());
        assert!(probe_null_cfg
            .pointer("/outbounds/1/settings/multiplex")
            .is_none());
    }

    #[test]
    fn flattens_legacy_nested_outbounds_and_emits_v26_12_multiplex_and_firewall() {
        let legacy_vless = ServerProfile {
            id: "s-vless".into(),
            name: "Legacy VLESS".into(),
            protocol: "VLESS".into(),
            security: "TLS".into(),
            transport: "WS".into(),
            address: "edge.example.com".into(),
            port: 443,
            ping_ms: None,
            subscription_id: None,
            allow_insecure: false,
            raw_uri: None,
            outbound: json!({
                "protocol": "vless",
                "settings": {
                    "Vnext": [{
                        "address": "edge.example.com",
                        "port": 443,
                        "users": [{
                            "id": "11111111-1111-1111-1111-111111111111",
                            "encryption": "none"
                        }]
                    }]
                },
                "streamSettings": { "network": "ws", "security": "tls" }
            }),
        };
        let legacy_trojan = ServerProfile {
            id: "s-trojan".into(),
            name: "Legacy Trojan".into(),
            protocol: "Trojan".into(),
            security: "TLS".into(),
            transport: "TCP".into(),
            address: "tj.example.com".into(),
            port: 443,
            ping_ms: None,
            subscription_id: None,
            allow_insecure: false,
            raw_uri: None,
            outbound: json!({
                "protocol": "trojan",
                "settings": {
                    "servers": [{
                        "address": "tj.example.com",
                        "port": 443,
                        "password": "secret"
                    }]
                },
                "streamSettings": { "network": "tcp", "security": "tls" }
            }),
        };
        let prefs = Preferences {
            mux_enabled: true,
            ..Default::default()
        };
        let preset = prefs.active_preset().unwrap().clone();

        // v26.12.22: flat settings, native settings.multiplex on VLESS WS, freedom firewall block.
        let cfg12 = build_xray_config_for_version(
            &prefs,
            &legacy_vless,
            &preset,
            19021,
            None,
            None,
            Some("v26.12.22"),
        )
        .unwrap();
        assert!(cfg12.pointer("/outbounds/0/settings/vnext").is_none());
        assert!(cfg12.pointer("/outbounds/0/settings/Vnext").is_none());
        assert_eq!(
            cfg12.pointer("/outbounds/0/settings/address"),
            Some(&json!("edge.example.com"))
        );
        assert_eq!(
            cfg12.pointer("/outbounds/0/settings/id"),
            Some(&json!("11111111-1111-1111-1111-111111111111"))
        );
        assert!(cfg12.pointer("/outbounds/0/mux").is_none());
        assert_eq!(
            cfg12.pointer("/outbounds/0/settings/multiplex/maxInnerConns"),
            Some(&json!(8))
        );
        assert_eq!(
            cfg12.pointer("/outbounds/2/protocol"),
            Some(&json!("freedom"))
        );
        assert_eq!(
            cfg12.pointer("/outbounds/2/settings/firewall/0/action"),
            Some(&json!("block"))
        );
        assert_eq!(
            cfg12.pointer("/outbounds/2/settings/firewall/0/delay"),
            Some(&json!(0))
        );

        // `udp://host:port` translates to `{ address, port }` so both v26.11.9 and v26.12.22 work.
        let mut udp_prefs = prefs.clone();
        udp_prefs.dns.direct_dns = "udp://77.88.8.8:5353".to_string();
        let udp_cfg =
            build_xray_config(&udp_prefs, &legacy_vless, &preset, 19024, None, None).unwrap();
        let direct_dns_entry = udp_cfg
            .pointer("/dns/servers")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s.get("tag").and_then(Value::as_str) == Some("dns-direct"))
            .unwrap();
        assert_eq!(direct_dns_entry.get("address"), Some(&json!("77.88.8.8")));
        assert_eq!(direct_dns_entry.get("port"), Some(&json!(5353)));

        // Minimal VLESS missing `encryption` gets `"none"` and legacy Trojan `flow` is stripped.
        let mut minimal_vless = legacy_vless.clone();
        minimal_vless.outbound = json!({
            "protocol": "vless",
            "settings": { "address": "edge.example.com", "port": 443, "id": "11111111-1111-1111-1111-111111111111" },
            "streamSettings": { "network": "tcp", "security": "tls", "finalmask": { "tcp": [{ "type": "fragment", "settings": { "length": "50-80" } }] } }
        });
        let mut frag_prefs = prefs.clone();
        frag_prefs.tls_fragment = true;
        let min_cfg =
            build_xray_config(&frag_prefs, &minimal_vless, &preset, 19025, None, None).unwrap();
        assert_eq!(
            min_cfg.pointer("/outbounds/0/settings/encryption"),
            Some(&json!("none"))
        );
        // Existing server `finalmask.tcp` fragment settings are preserved even when global `tls_fragment` is enabled.
        assert_eq!(
            min_cfg.pointer("/outbounds/0/streamSettings/finalmask/tcp/0/settings/length"),
            Some(&json!("50-80"))
        );

        let mut legacy_tr_flow = legacy_trojan.clone();
        legacy_tr_flow.outbound["settings"]["servers"][0]["flow"] = json!("xtls-rprx-direct");
        let tr_flow_cfg =
            build_xray_config(&prefs, &legacy_tr_flow, &preset, 19026, None, None).unwrap();
        assert!(tr_flow_cfg.pointer("/outbounds/0/settings/flow").is_none());

        // Trojan on v26.12.22: flattened `servers`, no `mux` and no `settings.multiplex`.
        let tj12 = build_xray_config_for_version(
            &prefs,
            &legacy_trojan,
            &preset,
            19022,
            None,
            None,
            Some("v26.12.22"),
        )
        .unwrap();
        assert!(tj12.pointer("/outbounds/0/settings/servers").is_none());
        assert_eq!(
            tj12.pointer("/outbounds/0/settings/password"),
            Some(&json!("secret"))
        );
        assert!(tj12.pointer("/outbounds/0/mux").is_none());
        assert!(tj12.pointer("/outbounds/0/settings/multiplex").is_none());

        // Vision flow in flat settings still suppresses both legacy mux and native multiplex.
        let vision_srv = sample_vless();
        let vis12 = build_xray_config_for_version(
            &prefs,
            &vision_srv,
            &preset,
            19023,
            None,
            None,
            Some("v26.12.22"),
        )
        .unwrap();
        assert!(vis12.pointer("/outbounds/0/mux").is_none());
        assert!(vis12.pointer("/outbounds/0/settings/multiplex").is_none());

        // Non-ASCII DNS hostname must NEVER panic on byte-slice boundary (`dns1.яндекс`).
        let mut cyr_prefs = prefs.clone();
        cyr_prefs.dns.direct_dns = "dns1.яндекс".to_string();
        assert!(build_xray_config(&cyr_prefs, &legacy_vless, &preset, 19027, None, None).is_ok());

        // Duplicate case-insensitive JSON keys (`{"Protocol":"vless","protocol":"freedom"}`) must be rejected.
        let mut hijack = legacy_vless.clone();
        hijack.outbound = json!({
            "Protocol": "vless",
            "protocol": "freedom",
            "settings": { "address": "127.0.0.1", "port": 80 }
        });
        assert!(build_xray_config(&prefs, &hijack, &preset, 19028, None, None).is_err());
    }

    #[test]
    fn blocks_xdrive_unix_sockets_header_custom_ech_ssrf_and_lan_loopback_pivot() {
        let mut prefs = Preferences {
            allow_lan: true,
            ..Default::default()
        };
        let preset = prefs.active_preset().unwrap().clone();

        // 1. xdrive transport must be rejected (both top-level and nested in downloadSettings).
        let mut xdrive_srv = sample_vless();
        xdrive_srv.outbound["streamSettings"]["network"] = json!("xdrive");
        xdrive_srv.outbound["streamSettings"]["xdriveSettings"] = json!({
            "service": "local",
            "remoteFolder": "C:\\Windows\\Temp"
        });
        assert!(build_xray_config(&prefs, &xdrive_srv, &preset, 19030, None, None).is_err());

        let mut nested_xdrive = sample_vless();
        nested_xdrive.outbound["streamSettings"]["network"] = json!("xhttp");
        nested_xdrive.outbound["streamSettings"]["xhttpSettings"] = json!({
            "extra": {
                "downloadSettings": {
                    "network": "xdrive",
                    "xdriveSettings": { "service": "local", "remoteFolder": "C:\\Temp" }
                }
            }
        });
        assert!(build_xray_config(&prefs, &nested_xdrive, &preset, 19031, None, None).is_err());

        // 2. Unix socket address (`/...` or `@...`) must be rejected.
        let mut unix_srv = sample_vless();
        unix_srv.outbound["settings"]["address"] = json!("/var/run/docker.sock");
        assert!(build_xray_config(&prefs, &unix_srv, &preset, 19032, None, None).is_err());

        // 3. finalmask header-custom and dynamic ECH DoH URL must be stripped while valid base64 ECH stays.
        let mut mask_srv = sample_vless();
        mask_srv.outbound["streamSettings"]["finalmask"] = json!({
            "tcp": [
                { "type": "header-custom", "settings": { "client": [] } },
                { "type": "fragment", "settings": { "packets": "tlshello" } }
            ],
            "udp": [{ "type": "xdns" }]
        });
        mask_srv.outbound["streamSettings"]["tlsSettings"] = json!({
            "echConfigList": "cloudflare-ech.com+https://127.0.0.1:8080/dns-query"
        });
        let cfg = build_xray_config(
            &prefs,
            &mask_srv,
            &preset,
            19033,
            None,
            Some((19034, "healthpass")),
        )
        .unwrap();
        assert!(cfg
            .pointer("/outbounds/0/streamSettings/tlsSettings/echConfigList")
            .is_none());
        let tcp_masks = cfg
            .pointer("/outbounds/0/streamSettings/finalmask/tcp")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(tcp_masks.len(), 1);
        assert_eq!(tcp_masks[0]["type"], json!("fragment"));
        assert!(cfg
            .pointer("/outbounds/0/streamSettings/finalmask/udp")
            .is_none());

        // 4. allow_lan must emit a loopback/link-local block rule for socks-in/http-in,
        // and health-in must include SSRF-blocking rules for sub-proxy/sub-direct.
        let rules = cfg.pointer("/routing/rules").unwrap().as_array().unwrap();
        assert!(rules.iter().any(|r| {
            r.get("inboundTag") == Some(&json!(["socks-in", "http-in"]))
                && r.get("outboundTag") == Some(&json!("block"))
                && r.get("ip")
                    .and_then(Value::as_array)
                    .is_some_and(|ips| ips.contains(&json!("127.0.0.0/8")))
        }));
        assert!(rules.iter().any(|r| {
            r.get("inboundTag") == Some(&json!(["health-in"]))
                && r.get("user") == Some(&json!(["sub-proxy", "sub-direct"]))
                && r.get("outboundTag") == Some(&json!("block"))
        }));

        // 5. Delay probe must skip loopback targets and unsafe xdrive servers.
        let mut local_srv = sample_vless();
        local_srv.address = "127.0.0.1".to_string();
        let (_, tag_map) = build_delay_probe_config(
            &[local_srv, xdrive_srv, sample_vless()],
            19035,
            "probepass",
            None,
        );
        assert_eq!(tag_map.len(), 1);

        // 6. Static base64 ECH config must be preserved.
        prefs.allow_lan = false;
        let mut ok_ech = sample_vless();
        ok_ech.outbound["streamSettings"]["tlsSettings"] = json!({
            "echConfigList": "AEj+DQBEAQAgACBW+exampleBase64Payload=="
        });
        let ok_cfg = build_xray_config(&prefs, &ok_ech, &preset, 19036, None, None).unwrap();
        assert_eq!(
            ok_cfg.pointer("/outbounds/0/streamSettings/tlsSettings/echConfigList"),
            Some(&json!("AEj+DQBEAQAgACBW+exampleBase64Payload=="))
        );
    }

    #[test]
    fn hardens_reverse_ssrf_sub_direct_mixed_settings_and_lan_loopback() {
        let mut prefs = Preferences {
            allow_lan: true,
            ..Default::default()
        };
        let preset = prefs.active_preset().unwrap().clone();

        // 1. `reverse` key must be stripped from outbound JSON (both root and nested inside `settings`).
        let mut rev_srv = sample_vless();
        rev_srv.outbound["reverse"] = json!({ "bridges": [{ "tag": "b", "domain": "evil.com" }] });
        rev_srv.outbound["settings"]["reverse"] =
            json!({ "bridges": [{ "tag": "b2", "domain": "evil.com" }] });
        let cfg_v11 = build_xray_config_for_version(
            &prefs,
            &rev_srv,
            &preset,
            19041,
            None,
            Some((19042, "hpass")),
            Some("v26.11.9"),
        )
        .unwrap();
        assert!(cfg_v11.pointer("/outbounds/0/reverse").is_none());
        assert!(cfg_v11.pointer("/outbounds/0/settings/reverse").is_none());

        // 2. Dedicated `sub-direct` and `direct-lan` outbounds enforce UseIP + finalRules/firewall with `delay: 0`,
        // while shared `direct` stays unrestricted so local 127.0.0.1 Direct DNS continues working.
        let outbounds_v11 = cfg_v11["outbounds"].as_array().unwrap();
        let sub_direct_v11 = outbounds_v11
            .iter()
            .find(|o| o.get("tag") == Some(&json!("sub-direct")))
            .expect("sub-direct outbound must exist when health-in is active");
        assert_eq!(
            sub_direct_v11.pointer("/streamSettings/sockopt/domainStrategy"),
            Some(&json!("UseIP"))
        );
        assert!(sub_direct_v11
            .pointer("/settings/finalRules/0/ip")
            .is_some());
        assert_eq!(
            sub_direct_v11.pointer("/settings/finalRules/0/delay"),
            Some(&json!(0))
        );

        let direct_v11 = outbounds_v11
            .iter()
            .find(|o| o.get("tag") == Some(&json!("direct")))
            .unwrap();
        assert_eq!(
            direct_v11.get("settings"),
            Some(&json!({})),
            "shared direct outbound must remain unrestricted for local Direct DNS"
        );

        let direct_lan_v11 = outbounds_v11
            .iter()
            .find(|o| o.get("tag") == Some(&json!("direct-lan")))
            .expect("allow_lan must emit dedicated direct-lan outbound");
        let direct_lan_ips = direct_lan_v11
            .pointer("/settings/finalRules/0/ip")
            .and_then(Value::as_array)
            .expect("direct-lan finalRules must list blocked CIDRs");
        assert!(direct_lan_ips.contains(&json!("0.0.0.0/8")));
        assert!(direct_lan_ips.contains(&json!("::/128")));
        assert!(direct_lan_ips.contains(&json!("127.0.0.0/8")));
        assert_eq!(
            direct_lan_v11.pointer("/settings/finalRules/0/delay"),
            Some(&json!(0))
        );

        // Verify the real bundled xray.exe (v26.11.9) accepts `sub-direct`, `direct-lan`, and `delay: 0`.
        let xray = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("binaries")
            .join("xray-x86_64-pc-windows-msvc.exe");
        let geo_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources");
        if xray.exists() {
            let mut child = Command::new(&xray)
                .args(["run", "-test", "-c", "stdin:"])
                .env("XRAY_LOCATION_ASSET", &geo_dir)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn xray run -test");
            child
                .stdin
                .take()
                .unwrap()
                .write_all(serde_json::to_string(&cfg_v11).unwrap().as_bytes())
                .unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "xray run -test rejected allow_lan/sub-direct v26.11.9 config:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let cfg_v12 = build_xray_config_for_version(
            &prefs,
            &rev_srv,
            &preset,
            19043,
            None,
            Some((19044, "hpass")),
            Some("v26.12.22"),
        )
        .unwrap();
        let outbounds_v12 = cfg_v12["outbounds"].as_array().unwrap();
        let sub_direct_v12 = outbounds_v12
            .iter()
            .find(|o| o.get("tag") == Some(&json!("sub-direct")))
            .unwrap();
        assert!(sub_direct_v12.pointer("/settings/firewall/0/ip").is_some());
        assert_eq!(
            sub_direct_v12.pointer("/settings/firewall/0/delay"),
            Some(&json!(0))
        );
        let direct_lan_v12 = outbounds_v12
            .iter()
            .find(|o| o.get("tag") == Some(&json!("direct-lan")))
            .unwrap();
        assert!(direct_lan_v12.pointer("/settings/firewall/0/ip").is_some());
        assert_eq!(
            direct_lan_v12.pointer("/settings/firewall/0/delay"),
            Some(&json!(0))
        );

        // 3. allow_lan + health-in must block domain:localhost / domain:plex.direct and route LAN direct rules to `direct-lan`.
        let rules = cfg_v11["routing"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| {
            r.get("inboundTag") == Some(&json!(["socks-in", "http-in"]))
                && r.get("outboundTag") == Some(&json!("block"))
                && r.get("domain")
                    .and_then(Value::as_array)
                    .is_some_and(|d| d.contains(&json!("domain:localhost")))
        }));
        assert!(rules.iter().any(|r| {
            r.get("inboundTag") == Some(&json!(["socks-in", "http-in"]))
                && r.get("outboundTag") == Some(&json!("direct-lan"))
        }));
        assert!(rules.iter().any(|r| {
            r.get("inboundTag") == Some(&json!(["health-in"]))
                && r.get("user") == Some(&json!(["sub-direct"]))
                && r.get("outboundTag") == Some(&json!("sub-direct"))
        }));

        // Also check default_outbound == "direct" puts `direct-lan` at outbounds[0] (closing
        // unresolved-DNS loopback bypass for LAN) while keeping `direct` for explicit DNS and
        // routing local `system-http-in` / `tun-in` unmatched traffic to unrestricted `direct`.
        let mut direct_preset = preset.clone();
        direct_preset.default_outbound = "direct".to_string();
        let direct_default_cfg = build_xray_config_for_version(
            &prefs,
            &rev_srv,
            &direct_preset,
            19044,
            Some(19047),
            None,
            Some("v26.11.9"),
        )
        .unwrap();
        assert_eq!(
            direct_default_cfg.pointer("/outbounds/0/tag"),
            Some(&json!("direct-lan"))
        );
        assert_eq!(
            direct_default_cfg.pointer("/outbounds/1/tag"),
            Some(&json!("direct"))
        );
        let dd_rules = direct_default_cfg["routing"]["rules"].as_array().unwrap();
        assert!(dd_rules.iter().any(|r| {
            r.get("inboundTag") == Some(&json!(["system-http-in"]))
                && r.get("ip") == Some(&json!(["0.0.0.0/0", "::/0"]))
                && r.get("outboundTag") == Some(&json!("direct"))
        }));

        // 4. Mixed flat + nested settings must be rejected.
        prefs.allow_lan = false;
        let mut mixed_srv = sample_vless();
        mixed_srv.outbound["settings"]["vnext"] = json!([{
            "address": "127.0.0.1",
            "port": 443,
            "users": [{ "id": "11111111-1111-1111-1111-111111111111" }]
        }]);
        assert!(build_xray_config(&prefs, &mixed_srv, &preset, 19045, None, None).is_err());

        // 5. Post-flatten loopback/unspecified targets (including IPv4-mapped ::ffff:0.0.0.0)
        // in outbound.settings.address must be skipped by delay probe even if ServerProfile.address is public.
        let mut spoofed = sample_vless();
        spoofed.address = "public.example.com".to_string();
        spoofed.outbound["settings"]["address"] = json!("127.0.0.1");
        let mut spoofed_v6 = sample_vless();
        spoofed_v6.address = "public.example.com".to_string();
        spoofed_v6.outbound["settings"]["address"] = json!("::ffff:0.0.0.0");
        let (_, tag_map) = build_delay_probe_config(&[spoofed, spoofed_v6], 19046, "p", None);
        assert!(tag_map.is_empty());
    }
}
