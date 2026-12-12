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

    let candidate = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let parsed = Url::parse(&candidate).ok()?;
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

/// Builds a complete Xray-core v26.11.9 JSON config for System Proxy / Manual mode.
pub fn build_xray_config(
    prefs: &Preferences,
    server: &ServerProfile,
    preset: &RoutingPreset,
    metrics_port: u16,
) -> Result<Value, String> {
    prefs.validate()?;

    let mut proxy_outbound = server.outbound.clone();
    let Some(proxy_obj) = proxy_outbound.as_object_mut() else {
        return Err("Профиль сервера не содержит корректный outbound JSON.".to_string());
    };
    proxy_obj.insert("tag".to_string(), Value::String("proxy".to_string()));

    // Mux breaks XTLS Vision flow; enable only when safe.
    let uses_vision = proxy_obj
        .get("settings")
        .and_then(|s| s.pointer("/vnext/0/users/0/flow"))
        .and_then(Value::as_str)
        .is_some_and(|f| !f.trim().is_empty());
    if prefs.mux_enabled && !uses_vision {
        proxy_obj.insert(
            "mux".to_string(),
            json!({ "enabled": true, "concurrency": 8 }),
        );
    } else {
        proxy_obj.remove("mux");
    }

    if prefs.tls_fragment {
        let stream = proxy_obj
            .entry("streamSettings".to_string())
            .or_insert_with(|| json!({}));
        if let Some(stream_obj) = stream.as_object_mut() {
            let sockopt = stream_obj
                .entry("sockopt".to_string())
                .or_insert_with(|| json!({}));
            if let Some(sockopt_obj) = sockopt.as_object_mut() {
                sockopt_obj.insert(
                    "dialerProxy".to_string(),
                    Value::String("fragment".to_string()),
                );
            }
        }
    }

    let mut outbounds = vec![
        proxy_outbound,
        json!({
            "tag": "direct",
            "protocol": "freedom",
            "settings": { "domainStrategy": "UseIP" }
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

    if prefs.tls_fragment {
        outbounds.push(json!({
            "tag": "fragment",
            "protocol": "freedom",
            "settings": {
                "fragment": {
                    "packets": "tlshello",
                    "length": "100-200",
                    "interval": "10-20"
                }
            }
        }));
    }

    let listen_addr = if prefs.allow_lan {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };

    let inbounds = vec![
        json!({
            "tag": "socks-in",
            "listen": listen_addr,
            "port": prefs.socks_port,
            "protocol": "socks",
            "settings": { "udp": true },
            "sniffing": {
                "enabled": true,
                "destOverride": ["http", "tls", "quic"]
            }
        }),
        json!({
            "tag": "http-in",
            "listen": listen_addr,
            "port": prefs.http_port,
            "protocol": "http",
            "sniffing": {
                "enabled": true,
                "destOverride": ["http", "tls", "quic"]
            }
        }),
    ];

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
    dns_servers.push(Value::String(remote_dns.to_string()));

    let dns_block = json!({
        "tag": "dns-in",
        "servers": dns_servers
    });

    // Priority DNS routing rules bound strictly to inboundTag: ["dns-in"].
    let mut rules: Vec<Value> = Vec::new();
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
        // into separate rules when both are specified so a single UI rule ("domains OR ips") works intuitively.
        if !domains.is_empty() && !ips.is_empty() && processes.is_empty() {
            rules.push(json!({
                "domain": domains,
                "outboundTag": r.action
            }));
            rules.push(json!({
                "ip": ips,
                "outboundTag": r.action
            }));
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

/// Builds an isolated temporary Xray config using `burstObservatory` + `/debug/vars`
/// to measure Real Delay across all servers without disturbing the primary Xray instance.
pub fn build_delay_probe_config(
    servers: &[ServerProfile],
    metrics_port: u16,
) -> (Value, Vec<(String, String)>) {
    let mut outbounds: Vec<Value> = Vec::with_capacity(servers.len() + 1);
    let mut tag_map: Vec<(String, String)> = Vec::with_capacity(servers.len());

    for (idx, srv) in servers.iter().enumerate() {
        if let Some(mut obj) = srv.outbound.as_object().cloned() {
            let tag = format!("p-{idx}");
            obj.insert("tag".to_string(), Value::String(tag.clone()));
            outbounds.push(Value::Object(obj));
            tag_map.push((tag, srv.id.clone()));
        }
    }
    outbounds.push(json!({
        "tag": "direct",
        "protocol": "freedom"
    }));

    let config = json!({
        "log": { "loglevel": "warning" },
        "stats": {},
        "metrics": {
            "tag": "metrics-out",
            "listen": format!("127.0.0.1:{metrics_port}")
        },
        "burstObservatory": {
            "subjectSelector": ["p-"],
            "pingConfig": {
                "destination": "https://connectivitycheck.gstatic.com/generate_204",
                "interval": "10s",
                "sampling": 1,
                "timeout": "5s"
            }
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
        let cfg = build_xray_config(&prefs, &sample_vless(), &preset, 18999).unwrap();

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
        // Mux must NOT be enabled on Vision flow; fragment dialerProxy must be set.
        assert!(cfg.pointer("/outbounds/0/mux").is_none());
        assert_eq!(
            cfg.pointer("/outbounds/0/streamSettings/sockopt/dialerProxy"),
            Some(&json!("fragment"))
        );
    }

    #[test]
    fn xray_binary_accepts_generated_main_and_probe_configs() {
        let xray = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("binaries")
            .join("xray-x86_64-pc-windows-msvc.exe");
        let geo_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources");
        assert!(
            xray.exists(),
            "xray binary missing at {} — run app/scripts/fetch-xray.ps1",
            xray.display()
        );

        let prefs = Preferences::default();
        let preset = prefs.active_preset().unwrap().clone();
        let srv = sample_vless();
        let main_cfg = build_xray_config(&prefs, &srv, &preset, 19001).unwrap();
        let (probe_cfg, _) = build_delay_probe_config(&[srv], 19002);

        for (name, cfg) in [("main", main_cfg), ("probe", probe_cfg)] {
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
            assert!(
                output.status.success(),
                "xray -test failed for {name}:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}
