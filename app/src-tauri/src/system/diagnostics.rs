use serde::Serialize;
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};

use crate::{
    store::NoctisSettings,
    xray::{
        config::build_xray_config_for_version,
        runner::{ConnectionStatus, LogEntry},
    },
    XRAY_PINNED_VERSION,
};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticsFileEntry {
    pub name: String,
    pub description: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticsPreview {
    pub files: Vec<DiagnosticsFileEntry>,
    pub total_size_bytes: u64,
    pub debug_enabled: bool,
    pub warning: String,
    pub suggested_path: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticsExportResult {
    pub path: String,
    pub size_bytes: u64,
    pub file_count: usize,
}

pub struct DiagnosticsContext<'a> {
    pub settings: &'a NoctisSettings,
    pub connection: &'a ConnectionStatus,
    pub logs: &'a [LogEntry],
    pub is_portable: bool,
    pub is_elevated: bool,
    pub data_dir: &'a Path,
}

struct ArchivePart {
    name: String,
    description: String,
    bytes: Vec<u8>,
}

const SENSITIVE_JSON_KEYS: &[&str] = &[
    "password",
    "pass",
    "user",
    "lanUser",
    "lanPass",
    "publicKey",
    "privateKey",
    "key",
    "certificate",
    "shortId",
    "shortIds",
    "serverName",
    "serverNames",
    "verifyPeerCertByName",
    "pinnedPeerCertSha256",
    "mldsa65Verify",
    "echConfigList",
    "ech",
    "echServerKeys",
    "echSockopt",
    "customTable",
    "customTables",
    "seed",
    "sni",
    "pbk",
    "sid",
    "uuid",
    "email",
    "url",
    "rawUri",
    "address",
    "host",
    "authority",
    "serviceName",
    "path",
    "spiderX",
    "token",
    "encryption",
    "authorization",
    "cookie",
];

fn is_sensitive_key(key: &str) -> bool {
    SENSITIVE_JSON_KEYS
        .iter()
        .any(|k| k.eq_ignore_ascii_case(key))
}

fn is_json_only_sensitive_key(key: &str) -> bool {
    // Mask transport paths/serviceName/cert blobs in JSON, but avoid global text replacement in logs.
    key.eq_ignore_ascii_case("serviceName")
        || key.eq_ignore_ascii_case("path")
        || key.eq_ignore_ascii_case("certificate")
        || key.eq_ignore_ascii_case("key")
        || key.eq_ignore_ascii_case("seed")
}

fn collect_secrets_from_value(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let sensitive = (is_sensitive_key(k) && !is_json_only_sensitive_key(k))
                    || k.eq_ignore_ascii_case("id");
                if sensitive {
                    if let Some(s) = v.as_str() {
                        let trimmed = s.trim();
                        if trimmed.len() >= 3 && !is_safe_literal(trimmed) {
                            out.push(trimmed.to_string());
                        }
                    } else if let Some(arr) = v.as_array() {
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                let trimmed = s.trim();
                                if trimmed.len() >= 3 && !is_safe_literal(trimmed) {
                                    out.push(trimmed.to_string());
                                }
                            }
                        }
                    }
                }
                if k.eq_ignore_ascii_case("headers") {
                    if let Some(hdrs) = v.as_object() {
                        for hv in hdrs.values() {
                            if let Some(s) = hv.as_str() {
                                let trimmed = s.trim();
                                if trimmed.len() >= 6 && !is_safe_literal(trimmed) {
                                    out.push(trimmed.to_string());
                                }
                            } else if let Some(arr) = hv.as_array() {
                                for item in arr {
                                    if let Some(s) = item.as_str() {
                                        let trimmed = s.trim();
                                        if trimmed.len() >= 6 && !is_safe_literal(trimmed) {
                                            out.push(trimmed.to_string());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                collect_secrets_from_value(v, out);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_secrets_from_value(item, out);
            }
        }
        _ => {}
    }
}

fn is_safe_literal(s: &str) -> bool {
    matches!(
        s,
        "127.0.0.1"
            | "0.0.0.0"
            | "::1"
            | "localhost"
            | "proxy"
            | "direct"
            | "block"
            | "bypass-ru"
            | "global"
            | "none"
            | "auto"
    )
}

fn collect_url_secret_parts(raw_url: &str, out: &mut Vec<String>) {
    let Ok(parsed) = url::Url::parse(raw_url.trim()) else {
        return;
    };
    if parsed.username().len() >= 3 {
        out.push(parsed.username().to_string());
    }
    if let Some(pw) = parsed.password().filter(|p| p.len() >= 3) {
        out.push(pw.to_string());
    }
    let path = parsed.path();
    let is_standard_path =
        path.is_empty() || path == "/" || path.eq_ignore_ascii_case("/dns-query");
    if !is_standard_path && path.len() >= 6 {
        out.push(path.to_string());
        for seg in path.split('/').filter(|s| s.len() >= 6) {
            if !seg.eq_ignore_ascii_case("dns-query") {
                out.push(seg.to_string());
            }
        }
    }
    if let Some(q) = parsed.query().filter(|q| q.len() >= 6) {
        out.push(q.to_string());
    }
}

fn collect_known_secrets(settings: &NoctisSettings) -> Vec<String> {
    let mut secrets = Vec::new();
    for srv in &settings.servers {
        if srv.address.trim().len() >= 3 && !is_safe_literal(srv.address.trim()) {
            secrets.push(srv.address.trim().to_string());
        }
        collect_secrets_from_value(&srv.outbound, &mut secrets);
    }
    for sub in &settings.subscriptions {
        if sub.url.trim().len() >= 4 {
            secrets.push(sub.url.trim().to_string());
        }
        if let Ok(parsed) = url::Url::parse(&sub.url) {
            if let Some(host) = parsed.host_str() {
                if host.len() >= 3 && !is_safe_literal(host) {
                    secrets.push(host.to_string());
                }
            }
        }
        collect_url_secret_parts(&sub.url, &mut secrets);
    }
    collect_url_secret_parts(&settings.prefs.dns.remote_dns, &mut secrets);
    collect_url_secret_parts(&settings.prefs.dns.direct_dns, &mut secrets);
    if settings.prefs.lan_user.trim().len() >= 2 {
        secrets.push(settings.prefs.lan_user.trim().to_string());
    }
    if settings.prefs.lan_pass.len() >= 2 {
        secrets.push(settings.prefs.lan_pass.clone());
    }

    // Deduplicate and replace longest literals first so partial substrings don't break longer matches.
    secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    secrets.dedup();
    secrets
}

fn is_hex_chunk(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn redact_uuids(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 36 <= bytes.len()
            && bytes[i + 8] == b'-'
            && bytes[i + 13] == b'-'
            && bytes[i + 18] == b'-'
            && bytes[i + 23] == b'-'
            && input.is_char_boundary(i)
            && input.is_char_boundary(i + 36)
        {
            let slice = &input[i..i + 36];
            if is_hex_chunk(&slice[0..8])
                && is_hex_chunk(&slice[9..13])
                && is_hex_chunk(&slice[14..18])
                && is_hex_chunk(&slice[19..23])
                && is_hex_chunk(&slice[24..36])
            {
                out.push_str("[REDACTED_UUID]");
                i += 36;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_macs(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 17 <= bytes.len() && input.is_char_boundary(i) && input.is_char_boundary(i + 17) {
            let sep = bytes[i + 2];
            if (sep == b':' || sep == b'-')
                && bytes[i + 5] == sep
                && bytes[i + 8] == sep
                && bytes[i + 11] == sep
                && bytes[i + 14] == sep
            {
                let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
                let next_ok = i + 17 == bytes.len() || !bytes[i + 17].is_ascii_alphanumeric();
                let s = &input[i..i + 17];
                if prev_ok
                    && next_ok
                    && is_hex_chunk(&s[0..2])
                    && is_hex_chunk(&s[3..5])
                    && is_hex_chunk(&s[6..8])
                    && is_hex_chunk(&s[9..11])
                    && is_hex_chunk(&s[12..14])
                    && is_hex_chunk(&s[15..17])
                {
                    out.push_str("[REDACTED_MAC]");
                    i += 17;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_local_ipv4(a: u8, b: u8) -> bool {
    a == 10
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 169 && b == 254)
}

fn redact_local_ipv4(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            let mut end = i;
            while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
                end += 1;
            }
            let token = &input[i..end];
            let (addr_part, trailing) = if let Some(stripped) = token.strip_suffix('.') {
                (stripped, ".")
            } else {
                (token, "")
            };
            if let Ok(ip) = addr_part.parse::<std::net::Ipv4Addr>() {
                let oct = ip.octets();
                if is_local_ipv4(oct[0], oct[1]) {
                    out.push_str("[REDACTED_LOCAL_IP]");
                    out.push_str(trailing);
                    i = end;
                    continue;
                }
            }
            out.push_str(token);
            i = end;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_local_ipv6(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_hexdigit() && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            let mut end = i;
            while end < bytes.len() && (bytes[end].is_ascii_hexdigit() || bytes[end] == b':') {
                end += 1;
            }
            let token = &input[i..end];
            let (addr_part, trailing) = if token.ends_with(':') && !token.ends_with("::") {
                (&token[..token.len() - 1], ":")
            } else {
                (token, "")
            };
            if addr_part.contains(':') {
                if let Ok(ip) = addr_part.parse::<std::net::Ipv6Addr>() {
                    let seg0 = ip.segments()[0];
                    let is_local = (seg0 & 0xffc0) == 0xfe80 || (seg0 & 0xfe00) == 0xfc00;
                    if is_local {
                        out.push_str("[REDACTED_LOCAL_IP]");
                        out.push_str(trailing);
                        i = end;
                        continue;
                    }
                }
            }
            out.push_str(token);
            i = end;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Linear-time O(n) redactor for `key=value` secret markers (used by both diagnostics and live logs).
pub(crate) fn redact_kv_markers_with(input: &str, markers: &[&str], replacement: &str) -> String {
    if !input.contains('=') {
        return input.to_string();
    }
    let lower = input.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut last_copy = 0;
    while i < bytes.len() {
        let mut matched_len = 0;
        for marker in markers {
            let mlen = marker.len();
            if i + mlen <= bytes.len() && &bytes[i..i + mlen] == marker.as_bytes() {
                matched_len = mlen;
                break;
            }
        }
        if matched_len > 0 {
            let val_start = i + matched_len;
            let val_end = input[val_start..]
                .find(['&', ' ', '"', '\'', ',', ';', '\r', '\n'])
                .map(|idx| val_start + idx)
                .unwrap_or(input.len());
            out.push_str(&input[last_copy..val_start]);
            out.push_str(replacement);
            last_copy = val_end;
            i = val_end;
            continue;
        }
        i += 1;
    }
    out.push_str(&input[last_copy..]);
    out
}

pub(crate) fn redact_kv_markers(input: &str) -> String {
    const MARKERS: &[&str] = &[
        "password=",
        "pass=",
        "pbk=",
        "sid=",
        "spx=",
        "pqv=",
        "pcs=",
        "vcn=",
        "ech=",
        "echconfiglist=",
        "encryption=",
        "privatekey=",
        "uuid=",
        "publickey=",
        "sni=",
        "host=",
        "token=",
        "secret=",
        "auth=",
        "key=",
    ];
    redact_kv_markers_with(input, MARKERS, "[REDACTED]")
}

/// Masks personal DoH/DNS profile IDs and embedded userinfo in DNS URLs across all supported
/// schemes (`https`, `h2c`, `tcp`, `udp`) while keeping standard `/dns-query`.
fn redact_personal_doh_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let Ok(mut parsed) = url::Url::parse(trimmed) else {
        return raw.to_string();
    };
    if !matches!(parsed.scheme(), "https" | "h2c" | "tcp" | "udp") {
        return raw.to_string();
    }
    let mut modified = false;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
        modified = true;
    }
    let path = parsed.path();
    let is_standard_path =
        path.is_empty() || path == "/" || path.eq_ignore_ascii_case("/dns-query");
    if !is_standard_path || parsed.query().is_some() {
        parsed.set_path("/[REDACTED]");
        parsed.set_query(None);
        modified = true;
    }
    if modified {
        parsed.to_string()
    } else {
        raw.to_string()
    }
}

fn replace_case_insensitive(input: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return input.to_string();
    }
    let needle_chars: Vec<char> = needle.chars().flat_map(char::to_lowercase).collect();
    if needle_chars.is_empty() {
        return input.to_string();
    }
    // Map every char boundary in `input` to its lowercase char sequence so Cyrillic/Unicode paths match reliably.
    let mut flat_chars: Vec<(usize, char)> = Vec::with_capacity(input.len());
    for (byte_idx, ch) in input.char_indices() {
        for lc in ch.to_lowercase() {
            flat_chars.push((byte_idx, lc));
        }
    }
    let mut out = String::with_capacity(input.len());
    let mut last_byte = 0usize;
    let mut i = 0usize;
    let nlen = needle_chars.len();
    while i + nlen <= flat_chars.len() {
        let start_byte = flat_chars[i].0;
        if start_byte >= last_byte && (0..nlen).all(|k| flat_chars[i + k].1 == needle_chars[k]) {
            let end_byte = if i + nlen < flat_chars.len() {
                flat_chars[i + nlen].0
            } else {
                input.len()
            };
            // Ensure match spans whole characters (never slices inside a multi-char lowercase expansion).
            if end_byte > start_byte {
                out.push_str(&input[last_byte..start_byte]);
                out.push_str(replacement);
                last_byte = end_byte;
                i += nlen;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&input[last_byte..]);
    out
}

fn collect_path_replacements(data_dir: &Path) -> Vec<(String, &'static str)> {
    let mut pairs: Vec<(String, &'static str)> = Vec::new();
    let mut push_path = |p: &Path, placeholder: &'static str| {
        let raw = p.to_string_lossy();
        let trimmed = raw.trim_end_matches(['\\', '/']);
        if trimmed.len() < 3 {
            return;
        }
        let back = trimmed.replace('/', "\\");
        let fwd = trimmed.replace('\\', "/");
        pairs.push((back, placeholder));
        if fwd != trimmed.replace('/', "\\") {
            pairs.push((fwd, placeholder));
        }
    };

    push_path(data_dir, "%NOCTIS_DATA%");
    if let Some(desktop) = known_desktop_dir() {
        push_path(&desktop, "%DESKTOP%");
    }
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        push_path(Path::new(&profile), "%USERPROFILE%");
    }
    // Longest paths first so nested Desktop/data_dir match before %USERPROFILE%.
    pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
    pairs.dedup_by(|a, b| a.0.eq_ignore_ascii_case(&b.0));
    pairs
}

struct PreparedRedactor {
    paths: Vec<(String, Option<String>, &'static str)>,
    secrets: Vec<(String, Option<String>)>,
}

impl PreparedRedactor {
    fn new(known_secrets: &[String], path_replacements: &[(String, &'static str)]) -> Self {
        let paths = path_replacements
            .iter()
            .filter(|(p, _)| !p.is_empty())
            .map(|(p, ph)| {
                let ascii = p.is_ascii().then(|| p.to_ascii_lowercase());
                (p.clone(), ascii, *ph)
            })
            .collect();
        let secrets = known_secrets
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| {
                let ascii = s.is_ascii().then(|| s.to_ascii_lowercase());
                (s.clone(), ascii)
            })
            .collect();
        Self { paths, secrets }
    }

    fn redact(&self, input: &str) -> String {
        let mut out = input.to_string();
        let mut lower_ascii =
            (!self.paths.is_empty() || !self.secrets.is_empty()).then(|| out.to_ascii_lowercase());
        for (prefix, prefix_lower, placeholder) in &self.paths {
            if let (Some(needle), Some(hay)) = (prefix_lower.as_deref(), lower_ascii.as_deref()) {
                if !hay.contains(needle) {
                    continue;
                }
            }
            let replaced = replace_case_insensitive(&out, prefix, placeholder);
            if replaced != out {
                out = replaced;
                lower_ascii = Some(out.to_ascii_lowercase());
            }
        }
        for (secret, secret_lower) in &self.secrets {
            if let (Some(needle), Some(hay)) = (secret_lower.as_deref(), lower_ascii.as_deref()) {
                if !hay.contains(needle) {
                    continue;
                }
            }
            let replaced = replace_case_insensitive(&out, secret, "[REDACTED]");
            if replaced != out {
                out = replaced;
                lower_ascii = Some(out.to_ascii_lowercase());
            }
        }
        out = redact_kv_markers(&out);
        out = redact_uuids(&out);
        out = redact_macs(&out);
        out = redact_local_ipv4(&out);
        out = redact_local_ipv6(&out);
        out
    }
}

#[cfg(test)]
pub fn redact_text_with_paths(
    input: &str,
    known_secrets: &[String],
    path_replacements: &[(String, &'static str)],
) -> String {
    PreparedRedactor::new(known_secrets, path_replacements).redact(input)
}

fn redact_json_value(val: &mut Value, redactor: &PreparedRedactor, inside_users: bool) {
    match val {
        Value::Object(map) => {
            let is_dns_bootstrap = map
                .get("tag")
                .and_then(Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case("dns-bootstrap"));
            for (k, v) in map.iter_mut() {
                if k.eq_ignore_ascii_case("remoteDns") || k.eq_ignore_ascii_case("directDns") {
                    if let Value::String(s) = v {
                        let doh_cleaned = redact_personal_doh_url(s);
                        *s = redactor.redact(&doh_cleaned);
                    }
                    continue;
                }
                if is_dns_bootstrap && k.eq_ignore_ascii_case("domains") {
                    *v = Value::String("[REDACTED]".to_string());
                    continue;
                }
                if k.eq_ignore_ascii_case("accounts") {
                    *v = Value::String("[REDACTED]".to_string());
                    continue;
                }
                if k.eq_ignore_ascii_case("headers") {
                    if let Some(hdrs) = v.as_object_mut() {
                        for hv in hdrs.values_mut() {
                            *hv = Value::String("[REDACTED]".to_string());
                        }
                        continue;
                    }
                }
                let redact_leaf =
                    is_sensitive_key(k) || (inside_users && k.eq_ignore_ascii_case("id"));
                if redact_leaf {
                    match v {
                        Value::String(s) if !s.is_empty() && !is_safe_literal(s) => {
                            *s = "[REDACTED]".to_string();
                        }
                        Value::Array(arr) => {
                            for item in arr.iter_mut() {
                                match item {
                                    Value::String(s) if !s.is_empty() && !is_safe_literal(s) => {
                                        *s = "[REDACTED]".to_string();
                                    }
                                    Value::Object(_) | Value::Array(_) => {
                                        *item = Value::String("[REDACTED]".to_string());
                                    }
                                    _ => {}
                                }
                            }
                        }
                        Value::Object(_) => {
                            *v = Value::String("[REDACTED]".to_string());
                        }
                        _ => {}
                    }
                } else {
                    redact_json_value(
                        v,
                        redactor,
                        k.eq_ignore_ascii_case("users") || k.eq_ignore_ascii_case("settings"),
                    );
                }
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact_json_value(item, redactor, inside_users);
            }
        }
        Value::String(s) => {
            *s = redactor.redact(s);
        }
        _ => {}
    }
}

#[cfg(windows)]
fn collect_hardware_info() -> Value {
    use std::mem::size_of;
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let (os_name, display_ver, build) = hklm
        .open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
        .map(|k| {
            let name: String = k.get_value("ProductName").unwrap_or_default();
            let ver: String = k.get_value("DisplayVersion").unwrap_or_default();
            let bld: String = k.get_value("CurrentBuild").unwrap_or_default();
            (name, ver, bld)
        })
        .unwrap_or_default();

    let cpu_brand: String = hklm
        .open_subkey(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0")
        .and_then(|k| k.get_value("ProcessorNameString"))
        .unwrap_or_else(|_| "Unknown".to_string());

    let mut mem: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    mem.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
    let (total_ram_mb, avail_ram_mb) = if unsafe { GlobalMemoryStatusEx(&mut mem) } != 0 {
        (
            mem.ullTotalPhys / (1024 * 1024),
            mem.ullAvailPhys / (1024 * 1024),
        )
    } else {
        (0, 0)
    };

    let logical_cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(0);

    json!({
        "os": os_name.trim(),
        "displayVersion": display_ver.trim(),
        "build": build.trim(),
        "arch": std::env::consts::ARCH,
        "cpu": cpu_brand.trim(),
        "logicalCores": logical_cpus,
        "totalRamMb": total_ram_mb,
        "availableRamMb": avail_ram_mb,
    })
}

#[cfg(not(windows))]
fn collect_hardware_info() -> Value {
    json!({
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "logicalCores": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
    })
}

fn build_archive_parts(ctx: &DiagnosticsContext<'_>) -> Vec<ArchivePart> {
    let secrets = collect_known_secrets(ctx.settings);
    let path_replacements = collect_path_replacements(ctx.data_dir);
    let redactor = PreparedRedactor::new(&secrets, &path_replacements);
    let mut parts = Vec::new();

    // 1. system-info.json (strictly excludes username, hostname, local IPs, MACs)
    let (active_xray_ver, xray_is_custom) = crate::xray::updater::resolve_active_xray(ctx.data_dir)
        .map(|r| (r.version, r.is_custom))
        .unwrap_or_else(|_| (XRAY_PINNED_VERSION.to_string(), false));
    let sys_info = json!({
        "appVersion": env!("CARGO_PKG_VERSION"),
        "xrayVersion": active_xray_ver,
        "xrayIsCustom": xray_is_custom,
        "xrayPinnedVersion": XRAY_PINNED_VERSION,
        "isPortable": ctx.is_portable,
        "isElevated": ctx.is_elevated,
        "debugMode": ctx.settings.prefs.debug_mode,
        "proxyMode": ctx.settings.prefs.proxy_mode,
        "connected": ctx.connection.connected,
        "killSwitchActive": ctx.connection.kill_switch_active,
        "serverCount": ctx.settings.servers.len(),
        "subscriptionCount": ctx.settings.subscriptions.len(),
        "presetCount": ctx.settings.prefs.presets.len(),
        "hardware": collect_hardware_info(),
    });
    parts.push(ArchivePart {
        name: "system-info.json".to_string(),
        description: "Параметры ОС, CPU/ОЗУ, версия Noctis и Xray-core (без имени ПК, IP и MAC)"
            .to_string(),
        bytes: serde_json::to_string_pretty(&sys_info)
            .unwrap_or_default()
            .into_bytes(),
    });

    // 2. settings-redacted.json
    let mut settings_val = serde_json::to_value(ctx.settings).unwrap_or(Value::Null);
    if let Some(servers) = settings_val
        .get_mut("servers")
        .and_then(Value::as_array_mut)
    {
        for srv in servers.iter_mut() {
            if let Some(obj) = srv.as_object_mut() {
                obj.insert(
                    "outbound".to_string(),
                    Value::String("[REDACTED]".to_string()),
                );
            }
        }
    }
    redact_json_value(&mut settings_val, &redactor, false);
    parts.push(ArchivePart {
        name: "settings-redacted.json".to_string(),
        description: "Настройки, DNS и пресеты маршрутизации (ключи, адреса, SNI и URL скрыты)"
            .to_string(),
        bytes: serde_json::to_string_pretty(&settings_val)
            .unwrap_or_default()
            .into_bytes(),
    });

    // 3. xray-config-redacted.json (if active server + preset exist)
    let active_srv = ctx
        .settings
        .active_server_id
        .as_deref()
        .and_then(|id| ctx.settings.servers.iter().find(|s| s.id == id))
        .or_else(|| ctx.settings.servers.first());
    if let (Some(srv), Some(preset)) = (active_srv, ctx.settings.prefs.active_preset()) {
        if let Ok(mut cfg) = build_xray_config_for_version(
            &ctx.settings.prefs,
            srv,
            preset,
            10888,
            None,
            None,
            Some(active_xray_ver.as_str()),
        ) {
            redact_json_value(&mut cfg, &redactor, false);
            parts.push(ArchivePart {
                name: "xray-config-redacted.json".to_string(),
                description:
                    "Сгенерированный конфиг Xray для активного профиля (секреты и хосты скрыты)"
                        .to_string(),
                bytes: serde_json::to_string_pretty(&cfg)
                    .unwrap_or_default()
                    .into_bytes(),
            });
        }
    }

    // 4. noctis.log
    let mut log_buf = String::new();
    for entry in ctx.logs {
        let clean_msg = redactor.redact(&entry.message);
        log_buf.push_str(&format!("{} [{}] {}\n", entry.ts, entry.level, clean_msg));
    }
    if log_buf.is_empty() {
        log_buf.push_str("(лог пуст)\n");
    }
    parts.push(ArchivePart {
        name: "noctis.log".to_string(),
        description:
            "Журнал текущей сессии Noctis и Xray-core (секреты, локальные IP и MAC скрыты)"
                .to_string(),
        bytes: log_buf.into_bytes(),
    });

    // 5. noctis-history.log (persisted rotating disk logs across crashes/restarts, redacted)
    let persisted = crate::system::logfile::read_persisted_logs(ctx.data_dir);
    if !persisted.trim().is_empty() {
        let scrubbed = mask_historical_server_endpoints(&persisted);
        let clean_persisted = redactor.redact(&scrubbed);
        parts.push(ArchivePart {
            name: "noctis-history.log".to_string(),
            description: "Сохранённый журнал прошлых запусков с диска (включая отчёты о сбоях)"
                .to_string(),
            bytes: clean_persisted.into_bytes(),
        });
    }

    parts
}

/// Masks legacy `(<host>:<port>, режим:` fragments and historical `tcp:<host>:<port>` /
/// `udp:<host>:<port>` endpoints in persisted disk logs so addresses of deleted servers or
/// visited hosts from prior Debug sessions never leak into `noctis-history.log`.
fn mask_historical_server_endpoints(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for line in input.split_inclusive('\n') {
        let mut working =
            if let (Some(open), Some(mode_pos)) = (line.find("» ("), line.find(", режим:")) {
                if open + "» (".len() < mode_pos {
                    format!(
                        "{}[REDACTED_HOST]{}",
                        &line[..open + "» (".len()],
                        &line[mode_pos..]
                    )
                } else {
                    line.to_string()
                }
            } else {
                line.to_string()
            };
        if working.contains("tcp:")
            || working.contains("udp:")
            || working.contains("dial tcp ")
            || working.contains("dial udp ")
        {
            working = mask_proto_endpoints(&working);
        }
        out.push_str(&working);
    }
    out
}

fn find_endpoint_end(rest: &str) -> usize {
    if rest.starts_with('[') {
        if let Some(close_bracket) = rest.find(']') {
            let after = &rest[close_bracket + 1..];
            let tail = after
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | ')' | ']')
                })
                .unwrap_or(after.len());
            return close_bracket + 1 + tail;
        }
    }
    rest.find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | ')' | ']'))
        .unwrap_or(rest.len())
}

fn mask_proto_endpoints(line: &str) -> String {
    const PREFIXES: &[&[u8]] = &[b"dial tcp ", b"dial udp ", b"tcp:", b"udp:"];
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    let mut last = 0;
    while i + 4 < bytes.len() {
        let mut matched_len = 0usize;
        if i == 0 || !bytes[i - 1].is_ascii_alphanumeric() {
            for pfx in PREFIXES {
                if i + pfx.len() < bytes.len() && &bytes[i..i + pfx.len()] == *pfx {
                    matched_len = pfx.len();
                    break;
                }
            }
        }
        if matched_len > 0 {
            let val_start = i + matched_len;
            let val_end = val_start + find_endpoint_end(&line[val_start..]);
            let endpoint = &line[val_start..val_end];
            let is_loopback = endpoint.starts_with("127.0.0.1:")
                || endpoint.starts_with("[::1]:")
                || endpoint.starts_with("localhost:");
            if !is_loopback && endpoint.contains(':') {
                out.push_str(&line[last..val_start]);
                out.push_str("[REDACTED_ENDPOINT]");
                last = val_end;
                i = val_end;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&line[last..]);
    out
}

#[cfg(windows)]
fn known_desktop_dir() -> Option<PathBuf> {
    use std::{ffi::c_void, ptr::null_mut};
    use windows_sys::{
        core::PWSTR,
        Win32::{
            System::Com::CoTaskMemFree,
            UI::Shell::{FOLDERID_Desktop, SHGetKnownFolderPath},
        },
    };
    let mut ptr: PWSTR = null_mut();
    // SAFETY: SHGetKnownFolderPath handles OneDrive-redirected Desktops; memory freed below.
    let hr = unsafe { SHGetKnownFolderPath(&FOLDERID_Desktop, 0, null_mut(), &mut ptr) };
    if hr != 0 || ptr.is_null() {
        return None;
    }
    let s = unsafe { crate::system::pwstr_to_string(ptr) };
    unsafe { CoTaskMemFree(ptr.cast::<c_void>()) };
    let p = PathBuf::from(s);
    p.is_dir().then_some(p)
}

#[cfg(not(windows))]
fn known_desktop_dir() -> Option<PathBuf> {
    None
}

pub fn default_export_dir(data_dir: &Path) -> PathBuf {
    if let Some(desktop) = known_desktop_dir() {
        if !crate::system::is_elevated()
            || !crate::system::autostart::has_reparse_point_in_ancestors(&desktop)
        {
            return desktop;
        }
    }
    data_dir.join("diagnostics")
}

pub fn suggested_archive_path(data_dir: &Path) -> PathBuf {
    let ts = crate::system::now_unix_secs();
    default_export_dir(data_dir).join(format!("noctis-diagnostics-{ts}.zip"))
}

pub fn preview_diagnostics(ctx: &DiagnosticsContext<'_>) -> DiagnosticsPreview {
    let parts = build_archive_parts(ctx);
    let files: Vec<DiagnosticsFileEntry> = parts
        .iter()
        .map(|p| DiagnosticsFileEntry {
            name: p.name.clone(),
            description: p.description.clone(),
            size_bytes: p.bytes.len() as u64,
        })
        .collect();
    let total_size_bytes = files.iter().map(|f| f.size_bytes).sum();
    let suggested_path = suggested_archive_path(ctx.data_dir)
        .to_string_lossy()
        .to_string();

    DiagnosticsPreview {
        files,
        total_size_bytes,
        debug_enabled: ctx.settings.prefs.debug_mode,
        warning: "Секреты (UUID, пароли, pbk, sid, SNI, адреса серверов, URL подписок, локальные IP, MAC и путь профиля Windows) маскируются автоматически. Внимание: при включённом режиме Debug файл noctis.log может содержать посещённые домены и разрешённые IP серверов, а в именах профилей подписок иногда встречаются логин или остаток трафика — проверьте архив перед отправкой.".to_string(),
        suggested_path,
    }
}

pub fn export_diagnostics_zip(
    ctx: &DiagnosticsContext<'_>,
    target_path: Option<&Path>,
) -> Result<DiagnosticsExportResult, String> {
    let parts = build_archive_parts(ctx);
    let zip_bytes = build_zip_stored(&parts);
    let out_path = target_path
        .map(PathBuf::from)
        .unwrap_or_else(|| suggested_archive_path(ctx.data_dir));
    let parent = out_path
        .parent()
        .ok_or_else(|| "Некорректный путь сохранения архива диагностики.".to_string())?;
    let file_name = out_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "Некорректное имя файла архива диагностики.".to_string())?;
    if crate::system::is_elevated()
        && parent.starts_with(ctx.data_dir)
        && crate::system::autostart::has_reparse_point_in_data_dir(ctx.data_dir)
    {
        return Err(
            "Экспорт диагностики заблокирован: целевая папка содержит символьную ссылку/junction при запуске от администратора."
                .to_string(),
        );
    }
    let final_path = crate::system::write_file_atomic_checked(parent, file_name, &zip_bytes)?;

    Ok(DiagnosticsExportResult {
        path: final_path.to_string_lossy().to_string(),
        size_bytes: zip_bytes.len() as u64,
        file_count: parts.len(),
    })
}

/// Reveals an exported diagnostics `.zip` or encrypted `.noctis` backup in Windows Explorer,
/// restricted strictly to direct children of allowed export directories with numeric timestamps.
pub fn reveal_diagnostics_file(path: &Path, data_dir: &Path) -> Result<(), String> {
    let canon =
        fs::canonicalize(path).map_err(|_| "Экспортированный файл не найден.".to_string())?;
    if !canon.is_file() {
        return Err("Указанный путь не является файлом.".to_string());
    }
    let allowed_name = canon.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
        let ts_part = n
            .strip_prefix("noctis-diagnostics-")
            .and_then(|s| s.strip_suffix(".zip"))
            .or_else(|| {
                n.strip_prefix("noctis-backup-")
                    .and_then(|s| s.strip_suffix(".noctis"))
            });
        ts_part.is_some_and(|ts| {
            !ts.is_empty() && ts.len() <= 20 && ts.bytes().all(|b| b.is_ascii_digit())
        })
    });
    if !allowed_name {
        return Err(
            "Разрешено открывать только архивы диагностики и резервные копии Noctis.".to_string(),
        );
    }

    let mut allowed = vec![data_dir.join("diagnostics"), data_dir.join("backups")];
    let def = default_export_dir(data_dir);
    if !allowed.contains(&def) {
        allowed.push(def);
    }
    let in_allowed = allowed
        .iter()
        .filter_map(|d| fs::canonicalize(d).ok())
        .any(|dir| canon.parent() == Some(dir.as_path()));
    if !in_allowed {
        return Err("Путь архива находится вне разрешённой папки экспорта.".to_string());
    }

    #[cfg(windows)]
    {
        let explorer = crate::system::windows_dir().join("explorer.exe");
        let display = format_explorer_select_path(&canon);
        if display.contains(',') {
            return Err("Не удалось открыть Проводник: путь содержит запятую.".to_string());
        }
        std::process::Command::new(explorer)
            .arg(format!("/select,{display}"))
            .spawn()
            .map_err(|e| format!("Не удалось открыть Проводник: {e}"))?;
    }
    Ok(())
}

/// Converts Windows extended-length canonical paths (`\\?\C:\...` and `\\?\UNC\server\share\...`)
/// into normal Win32 paths accepted by `explorer.exe /select,`.
fn format_explorer_select_path(canon: &Path) -> String {
    let display = canon.to_string_lossy();
    if let Some(unc) = display.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{unc}");
    }
    display
        .strip_prefix(r"\\?\")
        .unwrap_or(&display)
        .to_string()
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(data);
    crc.sum()
}

/// Minimal standard PKZIP writer (Store method 0, UTF-8 names, IEEE CRC-32) with zero external crates.
fn build_zip_stored(parts: &[ArchivePart]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    let count = parts.len() as u16;

    for part in parts {
        let name_bytes = part.name.as_bytes();
        let crc = crc32_ieee(&part.bytes);
        let size = part.bytes.len() as u32;
        let offset = out.len() as u32;

        // Local file header
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed: 2.0
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 filename flag
        out.extend_from_slice(&0u16.to_le_bytes()); // method: store
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&part.bytes);

        // Central directory header
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        central.extend_from_slice(&0u16.to_le_bytes()); // method: store
        central.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central.extend_from_slice(&0u16.to_le_bytes()); // mod date
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central.extend_from_slice(&0u16.to_le_bytes()); // disk number
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);

    // End of central directory record
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{ServerProfile, Subscription};

    #[test]
    fn redacts_all_secrets_local_ips_and_macs_in_diagnostics_zip() {
        let mut settings = NoctisSettings::default();
        settings.prefs.lan_user = "lanAdmin42".to_string();
        settings.prefs.lan_pass = "SuperSecretLanPass!".to_string();
        settings.servers.push(ServerProfile {
            id: "srv-1".to_string(),
            name: "Frankfurt".to_string(),
            protocol: "VLESS".to_string(),
            security: "REALITY".to_string(),
            transport: "TCP".to_string(),
            address: "Secret-Node.Example.Net".to_string(),
            port: 443,
            ping_ms: Some(42),
            subscription_id: Some("sub-1".to_string()),
            allow_insecure: false,
            raw_uri: Some("vless://11111111-2222-3333-4444-555555555555@Secret-Node.Example.Net:443?pbk=MyRealityPubKeyValue123456".to_string()),
            outbound: json!({
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "Secret-Node.Example.Net",
                        "port": 443,
                        "users": [{ "id": "11111111-2222-3333-4444-555555555555", "encryption": "none" }]
                    }]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "serverName": "hidden-sni.example.org",
                        "publicKey": "MyRealityPubKeyValue123456",
                        "shortId": "deadbeef01"
                    }
                }
            }),
        });
        settings.active_server_id = Some("srv-1".to_string());
        settings.subscriptions.push(Subscription {
            id: "sub-1".to_string(),
            name: "Provider".to_string(),
            url: "https://panel.secret-sub.io/api/v1/token-99999".to_string(),
            ..Default::default()
        });

        let fake_data_dir = PathBuf::from(r"C:\Users\SecretWinUser\AppData\Roaming\Noctis");
        let user_profile = std::env::var("USERPROFILE").unwrap_or_default();
        let logs = vec![
            LogEntry {
                id: 1,
                ts: 1700000000,
                level: "DEBUG".to_string(),
                message: "dial secret-node.example.net sni=hidden-sni.example.org from 192.168.1.45 fe80::1a2b:3c4d:5e6f:7788 mac aa:bb:cc:dd:ee:ff uuid 11111111-2222-3333-4444-555555555555".to_string(),
            },
            LogEntry {
                id: 2,
                ts: 1700000001,
                level: "INFO".to_string(),
                message: format!(
                    "Noctis · хранилище {} · архив {}\\Desktop\\noctis-diagnostics-1.zip",
                    fake_data_dir.display(),
                    user_profile
                ),
            },
        ];

        let tmp = std::env::temp_dir().join(format!(
            "noctis-diag-test-{}.zip",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let conn = ConnectionStatus::default();
        let ctx = DiagnosticsContext {
            settings: &settings,
            connection: &conn,
            logs: &logs,
            is_portable: true,
            is_elevated: false,
            data_dir: &fake_data_dir,
        };

        let res = export_diagnostics_zip(&ctx, Some(&tmp)).unwrap();
        assert_eq!(res.file_count, 4);
        let raw = fs::read(&tmp).unwrap();
        let _ = fs::remove_file(&tmp);

        // Stored ZIP starts with PK\x03\x04 and ends with EOCD PK\x05\x06.
        assert_eq!(&raw[0..4], b"PK\x03\x04");
        assert!(raw.windows(4).any(|w| w == b"PK\x05\x06"));

        let text = String::from_utf8_lossy(&raw);
        let text_lower = text.to_ascii_lowercase();
        for forbidden in [
            "secret-node.example.net",
            "Secret-Node.Example.Net",
            "11111111-2222-3333-4444-555555555555",
            "hidden-sni.example.org",
            "MyRealityPubKeyValue123456",
            "deadbeef01",
            "panel.secret-sub.io",
            "token-99999",
            "lanAdmin42",
            "SuperSecretLanPass!",
            "192.168.1.45",
            "fe80::1a2b:3c4d:5e6f:7788",
            "aa:bb:cc:dd:ee:ff",
            "SecretWinUser",
        ] {
            assert!(
                !text.contains(forbidden) && !text_lower.contains(&forbidden.to_ascii_lowercase()),
                "leaked sensitive token `{forbidden}` in diagnostics archive"
            );
        }
        if !user_profile.is_empty() {
            assert!(
                !text.contains(&user_profile),
                "leaked USERPROFILE path in diagnostics archive"
            );
        }
        assert!(text.contains("%NOCTIS_DATA%"));
        assert!(text.contains("system-info.json"));
        assert!(text.contains("settings-redacted.json"));
        assert!(text.contains("xray-config-redacted.json"));
        assert!(text.contains("noctis.log"));
    }

    #[test]
    fn redacts_cyrillic_paths_case_insensitively_and_custom_headers() {
        let fake_data = PathBuf::from(r"C:\Users\Иван\AppData\Roaming\Noctis");
        let pairs = collect_path_replacements(&fake_data);
        let cleaned = redact_text_with_paths(
            r"log from c:\users\иван\appdata\roaming\noctis\geo",
            &[],
            &pairs,
        );
        assert!(!cleaned.to_lowercase().contains("иван"));
        assert!(cleaned.contains("%NOCTIS_DATA%"));

        let mut cfg = json!({
            "streamSettings": {
                "wsSettings": {
                    "headers": {
                        "Authorization": "Bearer secret-jwt",
                        "X-Custom": "private-val"
                    }
                }
            },
            "encryption": "mlkem768x25519plus.native.0rtt.secretkey"
        });
        let empty_redactor = PreparedRedactor::new(&[], &[]);
        redact_json_value(&mut cfg, &empty_redactor, false);
        let serialized = cfg.to_string();
        assert!(!serialized.contains("secret-jwt"));
        assert!(!serialized.contains("private-val"));
        assert!(!serialized.contains("secretkey"));
    }

    #[cfg(windows)]
    #[test]
    fn resolves_known_desktop_folder_via_shell_api() {
        let dir = known_desktop_dir().expect("Windows Shell must resolve FOLDERID_Desktop");
        assert!(dir.is_dir());
    }

    #[test]
    fn redacts_case_insensitive_kv_trailing_colon_ipv6_and_formats_unc_explorer_path() {
        let line = "Password=TopSecret123 secret=MySec auth=Tok123 fe80::1a2b:3c4d:5e6f:7788: connection refused via 192.168.1.1.";
        let cleaned = redact_text_with_paths(line, &[], &[]);
        assert!(!cleaned.contains("TopSecret123"));
        assert!(!cleaned.contains("MySec"));
        assert!(!cleaned.contains("Tok123"));
        assert!(!cleaned.contains("fe80::1a2b"));
        assert!(!cleaned.contains("192.168.1.1"));
        assert!(
            cleaned.contains("[REDACTED_LOCAL_IP]: connection refused via [REDACTED_LOCAL_IP].")
        );

        let mut obj = json!({
            "Users": [{ "ID": "non-uuid-secret-token" }],
            "settings": { "id": "flat-non-uuid-id", "email": "alice@example.com", "address": "edge.example.com" },
            "Accounts": [{ "user": "u", "pass": "p" }],
            "tlsSettings": {
                "verifyPeerCertByName": "internal.corp.local",
                "certificates": [{ "key": ["-----BEGIN PRIVATE KEY-----"], "certificate": ["-----BEGIN CERTIFICATE-----"] }]
            },
            "kcpSettings": { "seed": "mkcp-secret-seed" }
        });
        let empty_redactor = PreparedRedactor::new(&[], &[]);
        redact_json_value(&mut obj, &empty_redactor, false);
        let dump = obj.to_string();
        assert!(!dump.contains("non-uuid-secret-token"));
        assert!(!dump.contains("flat-non-uuid-id"));
        assert!(!dump.contains("alice@example.com"));
        assert!(!dump.contains("edge.example.com"));
        assert!(!dump.contains("\"pass\""));
        assert!(!dump.contains("internal.corp.local"));
        assert!(!dump.contains("BEGIN PRIVATE KEY"));
        assert!(!dump.contains("mkcp-secret-seed"));

        assert_eq!(
            format_explorer_select_path(Path::new(r"\\?\C:\Users\Alice\Desktop\a.zip")),
            r"C:\Users\Alice\Desktop\a.zip"
        );
        assert_eq!(
            format_explorer_select_path(Path::new(r"\\?\UNC\fileserver\share\Desktop\a.zip")),
            r"\\fileserver\share\Desktop\a.zip"
        );
    }

    #[test]
    fn redacts_local_dns_ips_personal_doh_paths_and_doh_userinfo() {
        let mut obj = json!({
            "dns": {
                "directDns": "192.168.1.1",
                "remoteDns": "https://user:secretpass@10.0.0.53/dns-query"
            }
        });
        let empty_redactor = PreparedRedactor::new(&[], &[]);
        redact_json_value(&mut obj, &empty_redactor, false);
        assert_eq!(obj["dns"]["directDns"], "[REDACTED_LOCAL_IP]");
        assert_eq!(
            obj["dns"]["remoteDns"],
            "https://[REDACTED_LOCAL_IP]/dns-query"
        );

        let mut doh = json!({
            "dns": {
                "directDns": "https://1.1.1.1/dns-query",
                "remoteDns": "https://alice:pw@dns.nextdns.io/ab12cd"
            }
        });
        let empty_redactor = PreparedRedactor::new(&[], &[]);
        redact_json_value(&mut doh, &empty_redactor, false);
        assert_eq!(doh["dns"]["directDns"], "https://1.1.1.1/dns-query");
        assert_eq!(doh["dns"]["remoteDns"], "https://dns.nextdns.io/[REDACTED]");

        let mut extra = json!({
            "dns": {
                "directDns": "tcp://alice:topsecret@1.1.1.1:53/myprofile",
                "remoteDns": "udp://bob:pass123@8.8.8.8:5353"
            },
            "tlsSettings": {
                "echConfigList": "AEj+SecretEchBlob==",
                "echSockopt": "secret"
            }
        });
        let empty_redactor = PreparedRedactor::new(&[], &[]);
        redact_json_value(&mut extra, &empty_redactor, false);
        assert!(!extra.to_string().contains("topsecret"));
        assert!(!extra.to_string().contains("pass123"));
        assert!(!extra.to_string().contains("myprofile"));
        assert_eq!(extra["tlsSettings"]["echConfigList"], "[REDACTED]");
    }

    #[test]
    fn masks_historical_proto_endpoints_while_keeping_loopback() {
        let log = "[1700] [INFO] accepted tcp:secret.example.com:443 [tun-in -> proxy]\n\
                   [1701] [INFO] accepted udp:8.8.4.4:53 via tcp:127.0.0.1:10808\n\
                   [1702] [WARN] dial tcp 1.2.3.4:443 failed; tcp:[2001:db8::1]:443 vs tcp:[::1]:10808\n";
        let scrubbed = mask_historical_server_endpoints(log);
        assert!(!scrubbed.contains("secret.example.com"));
        assert!(!scrubbed.contains("8.8.4.4:53"));
        assert!(!scrubbed.contains("1.2.3.4:443"));
        assert!(!scrubbed.contains("2001:db8::1"));
        assert!(scrubbed.contains("tcp:[REDACTED_ENDPOINT]"));
        assert!(scrubbed.contains("udp:[REDACTED_ENDPOINT]"));
        assert!(scrubbed.contains("dial tcp [REDACTED_ENDPOINT]"));
        assert!(scrubbed.contains("tcp:127.0.0.1:10808"));
        assert!(scrubbed.contains("tcp:[::1]:10808"));
    }
}
