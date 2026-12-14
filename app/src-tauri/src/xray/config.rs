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
            map.retain(|k, _| !is_forbidden_outbound_key(k));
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

fn has_any_flow(outbound: &Map<String, Value>) -> bool {
    outbound
        .get("settings")
        .and_then(|s| s.get("vnext"))
        .and_then(Value::as_array)
        .is_some_and(|vnext| {
            vnext.iter().any(|entry| {
                entry
                    .get("users")
                    .and_then(Value::as_array)
                    .is_some_and(|users| {
                        users.iter().any(|u| {
                            u.get("flow")
                                .and_then(Value::as_str)
                                .is_some_and(|f| !f.trim().is_empty())
                        })
                    })
            })
        })
}

/// Builds a complete Xray-core v26.11.9 JSON config for System Proxy / TUN / Manual mode.
/// When `local_sys_http_port` is `Some(port)`, adds a loopback-only unauthenticated HTTP inbound
/// for Windows System Proxy so LAN proxy credentials never break local Windows apps with 407.
pub fn build_xray_config(
    prefs: &Preferences,
    server: &ServerProfile,
    preset: &RoutingPreset,
    metrics_port: u16,
    local_sys_http_port: Option<u16>,
) -> Result<Value, String> {
    prefs.validate()?;

    let mut proxy_outbound = server.outbound.clone();
    let Some(proxy_obj) = proxy_outbound.as_object_mut() else {
        return Err("Профиль сервера не содержит корректный outbound JSON.".to_string());
    };
    proxy_obj.insert("tag".to_string(), Value::String("proxy".to_string()));
    sanitize_outbound_json(proxy_obj);

    // Mux breaks XTLS Vision flow; enable only when no user entry specifies a flow.
    let uses_flow = has_any_flow(proxy_obj);
    if prefs.mux_enabled && !uses_flow {
        proxy_obj.insert(
            "mux".to_string(),
            json!({ "enabled": true, "concurrency": 8 }),
        );
    } else {
        proxy_obj.remove("mux");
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

    // Collect direct domains from enabled preset rules for Direct DNS with skipFallback: true.
    let mut direct_domains: Vec<String> = Vec::new();
    for rule in &preset.rules {
        if rule.enabled && rule.action == "direct" {
            for d in &rule.domains {
                let d = d.trim();
                if !d.is_empty() && !direct_domains.iter().any(|x| x == d) {
                    direct_domains.push(d.to_string());
                }
            }
        }
    }

    let mut dns_servers: Vec<Value> = Vec::new();
    let remote_dns = prefs.dns.remote_dns.trim();
    let direct_dns = prefs.dns.direct_dns.trim();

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

    Ok(json!({
        "log": {
            "loglevel": if prefs.debug_mode { "debug" } else { "warning" }
        },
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
/// keep-alive Real Delay probing.
pub fn build_delay_probe_config(
    servers: &[ServerProfile],
    socks_port: u16,
    probe_pass: &str,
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

    let config = json!({
        "log": { "loglevel": "warning" },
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
        let cfg = build_xray_config(&prefs, &sample_vless(), &preset, 18999, None).unwrap();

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
        // Inject dangerous fields (top-level, mixed-case, and nested downloadSettings) as an untrusted JSON could contain.
        srv_xhttp.outbound["sendThrough"] = json!("0.0.0.0");
        srv_xhttp.outbound["streamSettings"]["sockopt"] =
            json!({ "dialerProxy": "missing-tag", "interface": "eth0" });
        srv_xhttp.outbound["streamSettings"]["tlsSettings"]["certificates"] = json!([{
            "usage": "verify",
            "certificate": ["-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----"],
            "certificateFile": "C:/Windows/win.ini",
            "keyFile": "C:/Windows/win.ini"
        }]);
        srv_xhttp.outbound["streamSettings"]["tlsSettings"]["MasterKeyLog"] =
            json!("C:/Windows/Temp/leaked-keys.log");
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

        let main_cfg =
            build_xray_config(&prefs_default, &srv_vision, &preset, 19001, None).unwrap();
        let frag_mux_cfg =
            build_xray_config(&prefs_frag_mux, &srv_xhttp, &preset, 19003, None).unwrap();
        assert!(frag_mux_cfg.pointer("/outbounds/0/sendThrough").is_none());
        assert!(frag_mux_cfg
            .pointer("/outbounds/0/streamSettings/tlsSettings/certificates/0/certificateFile")
            .is_none());
        assert!(frag_mux_cfg
            .pointer("/outbounds/0/streamSettings/tlsSettings/certificates/0/keyFile")
            .is_none());
        assert!(frag_mux_cfg
            .pointer("/outbounds/0/streamSettings/tlsSettings/certificates/0/certificate")
            .is_some());
        assert!(frag_mux_cfg
            .pointer("/outbounds/0/streamSettings/tlsSettings/MasterKeyLog")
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
        let tun_cfg =
            build_xray_config(&prefs_tun, &srv_vision, &preset_with_proc, 19004, None).unwrap();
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

        let (probe_cfg, _) =
            build_delay_probe_config(&[srv_vision, srv_xhttp], 19002, "test-random-pass");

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
}
