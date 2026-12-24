use serde_json::{json, Map, Value};
use std::net::IpAddr;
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
/// `https://dns.google/dns-query`, `tls://1.1.1.1`, `[2606:4700:4700::1111]`, etc.).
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
    let candidate = if has_scheme {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let parsed = Url::parse(&candidate).ok()?;
    if has_scheme
        && !matches!(
            parsed.scheme(),
            "https"
                | "tls"
                | "quic"
                | "udp"
                | "tcp"
                | "h2c"
                | "https+local"
                | "tls+local"
                | "quic+local"
                | "udp+local"
                | "tcp+local"
        )
    {
        return None;
    }
    let host = parsed.host_str()?;
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if bare.is_empty() {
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
        // Removed in Xray-core v26.11+; keeping it causes hard exit 23 on startup/probing.
        "allowInsecure",
    ];
    FORBIDDEN.iter().any(|f| key.eq_ignore_ascii_case(f))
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
                }
            }
            map.retain(|k, v| {
                !(k.eq_ignore_ascii_case("certificates") && v.as_array().is_some_and(Vec::is_empty))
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

fn get_ci<'a>(obj: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    obj.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

fn has_key_ci(obj: &Map<String, Value>, name: &str) -> bool {
    obj.keys().any(|k| k.eq_ignore_ascii_case(name))
}

/// Applies non-invasive socket keepalive and gRPC anti-stall defaults to the proxy outbound
/// (only when the imported profile did not already specify those fields) so half-open TCP or
/// stalled HTTP/2 gRPC connections after NAT drops or packet loss are detected and replaced.
fn apply_socket_stability_defaults(proxy_obj: &mut Map<String, Value>) {
    let stream = proxy_obj
        .entry("streamSettings".to_string())
        .or_insert_with(|| json!({}));
    let Some(stream_obj) = stream.as_object_mut() else {
        return;
    };

    let sockopt = stream_obj
        .entry("sockopt".to_string())
        .or_insert_with(|| json!({}));
    if let Some(sockopt_obj) = sockopt.as_object_mut() {
        if !has_key_ci(sockopt_obj, "tcpKeepAliveIdle") {
            sockopt_obj.insert("tcpKeepAliveIdle".to_string(), json!(30));
        }
        if !has_key_ci(sockopt_obj, "tcpKeepAliveInterval") {
            sockopt_obj.insert("tcpKeepAliveInterval".to_string(), json!(15));
        }
    }

    let is_grpc = get_ci(stream_obj, "network")
        .and_then(Value::as_str)
        .is_some_and(|n| n.eq_ignore_ascii_case("grpc"));
    if is_grpc {
        let grpc_key = stream_obj
            .keys()
            .find(|k| k.eq_ignore_ascii_case("grpcSettings"))
            .cloned()
            .unwrap_or_else(|| "grpcSettings".to_string());
        let grpc = stream_obj.entry(grpc_key).or_insert_with(|| json!({}));
        if let Some(grpc_obj) = grpc.as_object_mut() {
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

fn has_any_flow(outbound: &Map<String, Value>) -> bool {
    get_ci(outbound, "settings")
        .and_then(Value::as_object)
        .and_then(|s| get_ci(s, "vnext"))
        .and_then(Value::as_array)
        .is_some_and(|vnext| {
            vnext.iter().any(|entry| {
                entry
                    .as_object()
                    .and_then(|e| get_ci(e, "users"))
                    .and_then(Value::as_array)
                    .is_some_and(|users| {
                        users.iter().any(|u| {
                            u.as_object()
                                .and_then(|uo| get_ci(uo, "flow"))
                                .and_then(Value::as_str)
                                .is_some_and(|f| !f.trim().is_empty())
                        })
                    })
            })
        })
}

/// Builds a complete Xray-core v26.11.9 JSON config for System Proxy / TUN / Manual mode.
/// - When `local_sys_http_port` is `Some(port)`, adds a loopback-only unauthenticated HTTP inbound
///   for Windows System Proxy so LAN proxy credentials never break local Windows apps with 407.
/// - When `health_probe` is `Some((port, pass))`, adds a loopback-only authenticated `health-in`
///   SOCKS5 inbound routed unconditionally to `proxy` as the first rule so liveness probes always
///   traverse the active VPN server regardless of preset `defaultOutbound` or block rules.
pub fn build_xray_config(
    prefs: &Preferences,
    server: &ServerProfile,
    preset: &RoutingPreset,
    metrics_port: u16,
    local_sys_http_port: Option<u16>,
    health_probe: Option<(u16, &str)>,
) -> Result<Value, String> {
    prefs.validate()?;

    let mut proxy_outbound = server.outbound.clone();
    let Some(proxy_obj) = proxy_outbound.as_object_mut() else {
        return Err("Профиль сервера не содержит корректный outbound JSON.".to_string());
    };
    proxy_obj.insert("tag".to_string(), Value::String("proxy".to_string()));
    sanitize_outbound_json(proxy_obj);
    apply_socket_stability_defaults(proxy_obj);

    // Mux breaks XTLS Vision flow; strip any casing of `mux` first (Go JSON is case-insensitive).
    proxy_obj.retain(|k, _| !k.eq_ignore_ascii_case("mux"));
    let uses_flow = has_any_flow(proxy_obj);
    if prefs.mux_enabled && !uses_flow {
        proxy_obj.insert(
            "mux".to_string(),
            json!({ "enabled": true, "concurrency": 8 }),
        );
    }

    if prefs.tls_fragment {
        // Xray v26.11+: use streamSettings.finalmask.tcp (Freedom fragment is deprecated).
        let stream = proxy_obj
            .entry("streamSettings".to_string())
            .or_insert_with(|| json!({}));
        if let Some(stream_obj) = stream.as_object_mut() {
            let finalmask = stream_obj
                .entry("finalmask".to_string())
                .or_insert_with(|| json!({}));
            if let Some(fm_obj) = finalmask.as_object_mut() {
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

    let outbounds = vec![
        proxy_outbound,
        json!({
            "tag": "direct",
            "protocol": "freedom",
            "settings": {},
            "streamSettings": {
                "sockopt": { "domainStrategy": "UseIP" }
            }
        }),
        json!({
            "tag": "block",
            "protocol": "blackhole",
            "settings": {}
        }),
        json!({
            "tag": "dns-out",
            "protocol": "dns"
        }),
    ];

    let listen_addr = if prefs.allow_lan {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };
    let is_tun = prefs.proxy_mode == "tun";
    let use_fake_ip = is_tun && prefs.dns.fake_ip;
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
                "accounts": [{ "user": "health", "pass": health_pass }],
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

    // Collect direct domains from non-process-scoped enabled rules for Direct DNS with skipFallback.
    // Track any higher-priority non-process `proxy` domains that appear BEFORE a `direct` rule so
    // they resolve via Remote DNS instead of leaking to Direct DNS.
    let mut direct_domains: Vec<String> = Vec::new();
    let mut proxy_before_direct: Vec<String> = Vec::new();
    let mut saw_direct_rule = false;
    for rule in &preset.rules {
        if !rule.enabled || !rule.processes.is_empty() {
            continue;
        }
        if rule.action == "direct" {
            saw_direct_rule = true;
            for d in &rule.domains {
                let d = d.trim();
                if !d.is_empty() && !direct_domains.iter().any(|x| x == d) {
                    direct_domains.push(d.to_string());
                }
            }
        } else if rule.action == "proxy" && !saw_direct_rule {
            for d in &rule.domains {
                let d = d.trim();
                if !d.is_empty() && !proxy_before_direct.iter().any(|x| x == d) {
                    proxy_before_direct.push(d.to_string());
                }
            }
        }
    }

    let mut dns_servers: Vec<Value> = Vec::new();
    let remote_dns = prefs.dns.remote_dns.trim();
    let direct_dns = prefs.dns.direct_dns.trim();

    if !direct_domains.is_empty() && !proxy_before_direct.is_empty() {
        dns_servers.push(json!({
            "address": remote_dns,
            "domains": proxy_before_direct
        }));
    }
    if !direct_domains.is_empty() {
        dns_servers.push(json!({
            "address": direct_dns,
            "domains": direct_domains,
            "skipFallback": true
        }));
    }
    if use_fake_ip {
        dns_servers.push(Value::String("fakedns".to_string()));
    }
    dns_servers.push(Value::String(remote_dns.to_string()));

    let dns_block = json!({
        "tag": "dns-in",
        "servers": dns_servers
    });

    let mut rules: Vec<Value> = Vec::new();
    if health_probe.is_some() {
        // Dedicated liveness probe inbound must always route through the active VPN server,
        // bypassing preset `defaultOutbound: "direct"`, Cloudflare exceptions, or block rules.
        rules.push(json!({
            "inboundTag": ["health-in"],
            "outboundTag": "proxy"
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

    // Priority DNS routing rules bound strictly to inboundTag: ["dns-in"].
    if let Some(rule) = build_dns_routing_rule(remote_dns, "proxy") {
        rules.push(rule);
    }
    if let Some(rule) = build_dns_routing_rule(direct_dns, "direct") {
        rules.push(rule);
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

        // Xray evaluates fields in a single rule with AND semantics; split domain vs ip
        // into separate rules (preserving any process filter on both) so "domains OR ips" works.
        if !domains.is_empty() && !ips.is_empty() {
            let mut dom_rule = Map::new();
            dom_rule.insert("domain".to_string(), json!(domains));
            if !processes.is_empty() {
                dom_rule.insert("process".to_string(), json!(processes));
            }
            dom_rule.insert("outboundTag".to_string(), Value::String(r.action.clone()));
            rules.push(Value::Object(dom_rule));

            let mut ip_rule = Map::new();
            ip_rule.insert("ip".to_string(), json!(ips));
            if !processes.is_empty() {
                ip_rule.insert("process".to_string(), json!(processes));
            }
            ip_rule.insert("outboundTag".to_string(), Value::String(r.action.clone()));
            rules.push(Value::Object(ip_rule));
            continue;
        }

        let mut obj = Map::new();
        obj.insert("outboundTag".to_string(), Value::String(r.action.clone()));
        if !domains.is_empty() {
            obj.insert("domain".to_string(), json!(domains));
        }
        if !ips.is_empty() {
            obj.insert("ip".to_string(), json!(ips));
        }
        if !processes.is_empty() {
            obj.insert("process".to_string(), json!(processes));
        }
        rules.push(Value::Object(obj));
    }

    // Catch-all fallback matching the preset's chosen defaultOutbound.
    rules.push(json!({
        "network": "tcp,udp",
        "outboundTag": preset.default_outbound
    }));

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

fn build_dns_routing_rule(dns_addr: &str, outbound_tag: &str) -> Option<Value> {
    match dns_host(dns_addr)? {
        DnsHost::Ip(ip) => Some(json!({
            "inboundTag": ["dns-in"],
            "ip": [ip],
            "outboundTag": outbound_tag
        })),
        DnsHost::Domain(domain) => Some(json!({
            "inboundTag": ["dns-in"],
            "domain": [format!("full:{domain}")],
            "outboundTag": outbound_tag
        })),
    }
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
    let mut accounts: Vec<Value> = Vec::with_capacity(servers.len());
    let mut rules: Vec<Value> = Vec::with_capacity(servers.len());
    let mut tag_map: Vec<(String, String)> = Vec::with_capacity(servers.len());

    for (idx, srv) in servers.iter().enumerate() {
        if let Some(mut obj) = srv.outbound.as_object().cloned() {
            let tag = format!("p-{idx}");
            obj.insert("tag".to_string(), Value::String(tag.clone()));
            sanitize_outbound_json(&mut obj);
            // Force Xray's built-in IP DNS instead of Windows GetAddrInfoW (which loops into dead TUN).
            let stream = obj
                .entry("streamSettings".to_string())
                .or_insert_with(|| json!({}));
            if let Some(stream_obj) = stream.as_object_mut() {
                let sockopt = stream_obj
                    .entry("sockopt".to_string())
                    .or_insert_with(|| json!({}));
                if let Some(sockopt_obj) = sockopt.as_object_mut() {
                    sockopt_obj.insert(
                        "domainStrategy".to_string(),
                        Value::String("UseIP".to_string()),
                    );
                }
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
    outbounds.push(json!({
        "tag": "direct",
        "protocol": "freedom"
    }));

    // Build an IP-only DNS list so the probe never needs external DNS to bootstrap itself.
    let mut probe_dns: Vec<Value> = Vec::new();
    if let Some(raw) = direct_dns.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(DnsHost::Ip(ip)) = dns_host(raw) {
            probe_dns.push(Value::String(ip));
        }
    }
    for fallback in ["1.1.1.1", "8.8.8.8"] {
        if !probe_dns.iter().any(|v| v.as_str() == Some(fallback)) {
            probe_dns.push(Value::String(fallback.to_string()));
        }
    }

    let config = json!({
        "log": { "loglevel": "warning" },
        "dns": {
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
        assert_eq!(
            cfg.pointer("/dns/servers/0/skipFallback"),
            Some(&json!(true))
        );
        // Priority DNS rules must be strictly bound to inboundTag: ["dns-in"].
        assert_eq!(
            cfg.pointer("/routing/rules/0"),
            Some(&json!({
                "inboundTag": ["dns-in"],
                "ip": ["1.1.1.1"],
                "outboundTag": "proxy"
            }))
        );
        assert_eq!(
            cfg.pointer("/routing/rules/1"),
            Some(&json!({
                "inboundTag": ["dns-in"],
                "ip": ["77.88.8.8"],
                "outboundTag": "direct"
            }))
        );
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
                name: "Proc direct".to_string(),
                action: "direct".to_string(),
                enabled: true,
                domains: vec!["domain:steampowered.com".to_string()],
                ips: vec![],
                processes: vec!["Steam".to_string()],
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

        // Higher-priority `proxy` rule domain appears in `dns.servers[0]` (Remote DNS) BEFORE Direct DNS,
        // and process-scoped `steampowered.com` must NOT leak into Direct DNS.
        let dns_servers = cfg.pointer("/dns/servers").unwrap().as_array().unwrap();
        assert_eq!(dns_servers[0]["domains"], json!(["domain:blocked.ru"]));
        assert_eq!(dns_servers[1]["domains"], json!(["geosite:category-ru"]));

        // Probe config must include IP DNS and `sockopt.domainStrategy: "UseIP"` for TUN resilience.
        let (probe_cfg, _) = build_delay_probe_config(&[srv], 19002, "pass", Some("77.88.8.8"));
        assert_eq!(
            probe_cfg.pointer("/dns/servers/0"),
            Some(&json!("77.88.8.8"))
        );
        assert_eq!(
            probe_cfg.pointer("/outbounds/0/streamSettings/sockopt/domainStrategy"),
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
}
