//! 把配置里的线路编回分享链接（HY2 / Naive / SS / WireGuard / 2Simple 与公共编码辅助）。
//!
//! 管：按协议类型把 `Raw` 编成标准分享链接，保证 `encode_link` 再 `decode_link` 不丢字段
//! （含 HY2 的 `ports`/`mport`/`hop-interval`、IPv6 方括号、特殊字符百分号编码）。
//! 不管：Trojan / VLESS / VMess 的编码细节（见 `encode_v.rs`）。

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde_json::{Map, Value};

use crate::hide::{must_stay, to_link};
use crate::keys::LINE;
use crate::line_other::parse_wg_reserved_str;
use crate::own::raw::val_as_object;
use crate::share::Raw;
use crate::share::decode::decode_link;
use crate::share::encode_v::{encode_trojan, encode_vless, encode_vmess};
use crate::share::inspect::json_map_to_val;
use crate::share::plain::encode_plain;
use crate::text::{encode_base64url_nopad, normalize_hy2_ports};
use crate::yaml::read_switch;

/// 一条线路换成分享链接；没有通用链接写法的协议返回 `None`。
/// 要隐藏网站名、链接里又写不下的也是：对方拿去用，网站名就明着发了。
pub(crate) fn encode_link(line: &Raw) -> Option<String> {
    let tidied = LINE.tidy(&json_map_to_val(line, 0)?).ok()?;
    let tidied = tidied.as_ref().and_then(val_as_object);
    let line = tidied.as_ref().unwrap_or(line);
    let link = encode(line)?;
    let whole = || decode_link(&link).first().is_some_and(|l| l.contains_key("ech-opts"));
    (!must_stay(line).ok()? || whole()).then_some(link)
}

fn encode(line: &Raw) -> Option<String> {
    let proto = get_str(line, "type")?.trim().to_ascii_lowercase();
    match proto.as_str() {
        "hysteria2" | "hy2" => encode_hy2(line),
        "naive" => encode_naive(line),
        "ss" | "shadowsocks" => encode_ss(line),
        "trojan" => encode_trojan(line),
        "vless" => encode_vless(line),
        "vmess" => encode_vmess(line),
        "wireguard" | "wg" => encode_wg(line),
        "2simple" => encode_two_simple(line),
        "http" => encode_plain(line, false),
        "socks5" => encode_plain(line, true),
        _ => None,
    }
}

/// 按 RFC 3986 第 2.3 节保留非保留字符，其余字节全部百分号编码，保证 `#`/`%`/空格/表情无损来回。
pub(crate) fn pct_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// 拼主机名：IPv6 地址（含冒号且没带括号）自动包上方括号。
pub(crate) fn format_host(server: &str) -> String {
    let s = server.trim();
    if s.contains(':') && !(s.starts_with('[') && s.ends_with(']')) {
        format!("[{s}]")
    } else {
        s.to_string()
    }
}

/// 把有序查询参数和 `#名字` 拼到链接末尾。
pub(crate) fn finish_uri(
    mut base: String,
    params: &BTreeMap<&str, String>,
    name: Option<&str>,
) -> String {
    if !params.is_empty() {
        base.push('?');
        for (idx, (k, v)) in params.iter().enumerate() {
            if idx > 0 {
                base.push('&');
            }
            base.push_str(k);
            base.push('=');
            base.push_str(&pct_encode(v));
        }
    }
    if let Some(n) = name.filter(|s| !s.is_empty()) {
        base.push('#');
        base.push_str(&pct_encode(n));
    }
    base
}

pub(crate) fn get_str(map: &Map<String, Value>, key: &str) -> Option<String> {
    match map.get(key)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_string()),
        _ => None,
    }
}

pub(crate) fn get_non_empty(map: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(s) = get_str(map, key)
            && !s.trim().is_empty()
        {
            return Some(s);
        }
    }
    None
}

pub(crate) fn get_bool(map: &Map<String, Value>, key: &str) -> Option<bool> {
    match map.get(key)? {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => read_switch(&n.to_string()),
        Value::String(s) => read_switch(s),
        _ => None,
    }
}

pub(crate) fn get_str_list(map: &Map<String, Value>, key: &str) -> Vec<String> {
    match map.get(key) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|v| match v {
                Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .collect(),
        Some(Value::String(s)) => {
            s.split(',').map(str::trim).filter(|p| !p.is_empty()).map(ToString::to_string).collect()
        }
        _ => Vec::new(),
    }
}

fn encode_hy2(line: &Raw) -> Option<String> {
    let server = get_non_empty(line, &["server"])?;
    let password = get_non_empty(line, &["password", "auth"])?;
    let port = get_str(line, "port").unwrap_or_default();
    let port_trim = port.trim();
    let ports = get_non_empty(line, &["ports"]);

    let mut params: BTreeMap<&str, String> = BTreeMap::new();
    let authority_port = match &ports {
        Some(ps) => {
            let normalized = normalize_hy2_ports(ps);
            let clean_ports =
                normalized.as_ref().map_or_else(|| ps.trim().to_string(), |(n, _)| n.clone());
            let norm_first = normalized.map(|(_, f)| f.to_string());
            // 主端口和跳端口段首端口一致时直接放在权威段里；不一致时用 `mport`，确保两边都不丢。
            if port_trim.is_empty() || norm_first.as_deref() == Some(port_trim) {
                clean_ports
            } else {
                params.insert("mport", clean_ports);
                port_trim.to_string()
            }
        }
        None => port_trim.to_string(),
    };

    if let Some(hop) = get_non_empty(line, &["hop-interval"]) {
        params.insert("hop-interval", hop.trim().to_string());
    }
    if let Some(obfs) = get_non_empty(line, &["obfs"]) {
        params.insert("obfs", obfs);
    }
    if let Some(obfs_pw) = get_non_empty(line, &["obfs-password"]) {
        params.insert("obfs-password", obfs_pw);
    }
    if let Some(sni) = get_non_empty(line, &["sni", "servername"]) {
        params.insert("sni", sni);
    }
    // 这种线路还做不到，可是要带上：丢掉的话，收到的人会明着连。
    if let Some(ech) = to_link(line) {
        params.insert("ech", ech);
    }
    if get_bool(line, "skip-cert-verify") == Some(true) {
        params.insert("insecure", "1".to_string());
    }
    if let Some(fp) = get_non_empty(line, &["fingerprint"]) {
        params.insert("pinSHA256", fp);
    }
    if let Some(up) = get_non_empty(line, &["up"]) {
        params.insert("up", up);
    }
    if let Some(down) = get_non_empty(line, &["down"]) {
        params.insert("down", down);
    }
    let alpn = get_str_list(line, "alpn");
    if !alpn.is_empty() {
        params.insert("alpn", alpn.join(","));
    }

    let host = format_host(&server);
    let port_part =
        if authority_port.is_empty() { String::new() } else { format!(":{authority_port}") };
    let base = format!("hysteria2://{}@{host}{port_part}", pct_encode(&password));
    let name = get_str(line, "name");
    Some(finish_uri(base, &params, name.as_deref()))
}

fn encode_naive(line: &Raw) -> Option<String> {
    let server = get_non_empty(line, &["server"])?;
    let username = get_non_empty(line, &["username"])?;
    let password = get_non_empty(line, &["password"])?;
    let port = get_str(line, "port").unwrap_or_default();
    let is_quic = get_bool(line, "quic") == Some(true)
        || get_non_empty(line, &["proto", "protocol"])
            .is_some_and(|p| p.trim().eq_ignore_ascii_case("quic"));
    let scheme = if is_quic { "naive+quic" } else { "naive+https" };

    let mut params = BTreeMap::new();
    if let Some(sni) = get_non_empty(line, &["sni", "servername"]) {
        params.insert("sni", sni);
    }
    // 这种线路还做不到，可是要带上：丢掉的话，收到的人会明着连。
    if let Some(ech) = to_link(line) {
        params.insert("ech", ech);
    }
    if get_bool(line, "skip-cert-verify") == Some(true) {
        params.insert("insecure", "1".to_string());
    }

    let host = format_host(&server);
    let port_part =
        if port.trim().is_empty() { String::new() } else { format!(":{}", port.trim()) };
    let base =
        format!("{scheme}://{}:{}@{host}{port_part}", pct_encode(&username), pct_encode(&password));
    let name = get_str(line, "name");
    Some(finish_uri(base, &params, name.as_deref()))
}

fn encode_ss(line: &Raw) -> Option<String> {
    let server = get_non_empty(line, &["server"])?;
    let port = get_non_empty(line, &["port"])?;
    let cipher = get_non_empty(line, &["cipher", "method"])?;
    let password = get_str(line, "password").unwrap_or_default();

    // Shadowsocks 2022（SIP022）用明文 `method:password`，其余按 SIP002 用 base64url 编码。
    let userinfo = if cipher.to_ascii_lowercase().starts_with("2022-") {
        format!("{}:{}", pct_encode(&cipher), pct_encode(&password))
    } else {
        encode_base64url_nopad(format!("{cipher}:{password}").as_bytes())
    };

    let mut params = BTreeMap::new();
    if let Some(plugin_str) = encode_ss_plugin(line) {
        params.insert("plugin", plugin_str);
    }

    let host = format_host(&server);
    let base = format!("ss://{userinfo}@{host}:{}", port.trim());
    let name = get_str(line, "name");
    Some(finish_uri(base, &params, name.as_deref()))
}

fn encode_ss_plugin(line: &Raw) -> Option<String> {
    let plugin_raw = get_non_empty(line, &["plugin"])?;
    let opts = line.get("plugin-opts").and_then(Value::as_object);
    let mut parts: Vec<String> = Vec::new();
    match plugin_raw.trim().to_ascii_lowercase().as_str() {
        "obfs" | "obfs-local" | "simple-obfs" => {
            parts.push("obfs-local".to_string());
            if let Some(o) = opts {
                if let Some(m) = get_non_empty(o, &["mode"]) {
                    parts.push(format!("obfs={}", escape_sip003(&m)));
                }
                if let Some(h) = get_non_empty(o, &["host"]) {
                    parts.push(format!("obfs-host={}", escape_sip003(&h)));
                }
            }
        }
        "v2ray-plugin" => {
            parts.push("v2ray-plugin".to_string());
            if let Some(o) = opts {
                if let Some(m) = get_str(o, "mode") {
                    parts.push(format!("mode={}", escape_sip003(&m)));
                }
                if let Some(h) = get_non_empty(o, &["host"]) {
                    parts.push(format!("host={}", escape_sip003(&h)));
                }
                if let Some(p) = get_non_empty(o, &["path"]) {
                    parts.push(format!("path={}", escape_sip003(&p)));
                }
                if get_bool(o, "tls") == Some(true) {
                    parts.push("tls".to_string());
                }
                if let Some(m) = get_bool(o, "mux") {
                    parts.push(format!("mux={m}"));
                }
                if get_bool(o, "skip-cert-verify") == Some(true) {
                    parts.push("skip-cert-verify=true".to_string());
                }
                if let Some(fp) = get_non_empty(o, &["fingerprint"]) {
                    parts.push(format!("fingerprint={}", escape_sip003(&fp)));
                }
            }
        }
        other => {
            parts.push(escape_sip003(other));
            if let Some(o) = opts {
                let mut sorted: BTreeMap<&str, String> = BTreeMap::new();
                for (k, _) in o {
                    if let Some(v) = get_str(o, k) {
                        sorted.insert(k.as_str(), v);
                    }
                }
                for (k, v) in sorted {
                    parts.push(format!("{}={}", escape_sip003(k), escape_sip003(&v)));
                }
            }
        }
    }
    Some(parts.join(";"))
}

fn escape_sip003(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '\\' | ';') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn encode_wg(line: &Raw) -> Option<String> {
    let first_peer = line
        .get("peers")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_object);
    let private_key = get_non_empty(line, &["private-key"])?;
    let server = get_non_empty(line, &["server"])
        .or_else(|| first_peer.and_then(|p| get_non_empty(p, &["server"])))?;
    let port = get_non_empty(line, &["port"])
        .or_else(|| first_peer.and_then(|p| get_non_empty(p, &["port"])))?;
    let public_key = get_non_empty(line, &["public-key"])
        .or_else(|| first_peer.and_then(|p| get_non_empty(p, &["public-key"])))?;

    let mut addrs = Vec::new();
    for key in ["ip", "ipv6", "address", "addresses"] {
        addrs.extend(get_str_list(line, key));
    }
    if addrs.is_empty() {
        return None;
    }

    let mut params = BTreeMap::new();
    params.insert("address", addrs.join(","));
    params.insert("publickey", public_key);
    let psk = get_non_empty(line, &["pre-shared-key", "preshared-key", "psk"]).or_else(|| {
        first_peer.and_then(|p| get_non_empty(p, &["pre-shared-key", "preshared-key", "psk"]))
    });
    if let Some(k) = psk {
        params.insert("presharedkey", k);
    }
    if let Some(mtu) = get_non_empty(line, &["mtu"]) {
        params.insert("mtu", mtu);
    }
    if let Some(res) = format_wg_reserved(line.get("reserved")) {
        params.insert("reserved", res);
    }
    let allowed = {
        let top = get_str_list(line, "allowed-ips");
        if !top.is_empty() {
            top
        } else {
            first_peer.map(|p| get_str_list(p, "allowed-ips")).unwrap_or_default()
        }
    };
    if !allowed.is_empty() {
        params.insert("allowed", allowed.join(","));
    }
    let ka = get_non_empty(line, &["persistent-keepalive", "keepalive"]).or_else(|| {
        first_peer.and_then(|p| get_non_empty(p, &["persistent-keepalive", "keepalive"]))
    });
    if let Some(k) = ka {
        params.insert("keepalive", k);
    }

    let host = format_host(&server);
    let base = format!("wireguard://{}@{host}:{}", pct_encode(&private_key), port.trim());
    let name = get_str(line, "name");
    Some(finish_uri(base, &params, name.as_deref()))
}

fn format_wg_reserved(val: Option<&Value>) -> Option<String> {
    match val? {
        Value::Array(items) => {
            let nums: Option<Vec<u8>> =
                items.iter().map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok())).collect();
            let [a, b, c]: [u8; 3] = nums?.try_into().ok()?;
            Some(format!("{a},{b},{c}"))
        }
        Value::String(s) => {
            let [a, b, c] = parse_wg_reserved_str(s).ok()?;
            Some(format!("{a},{b},{c}"))
        }
        _ => None,
    }
}

fn encode_two_simple(line: &Raw) -> Option<String> {
    let server = get_non_empty(line, &["server"])?;
    let password = get_non_empty(line, &["password"])?;
    let port = get_str(line, "port").unwrap_or_default();
    let mut params = BTreeMap::new();
    if let Some(sni) = get_non_empty(line, &["sni", "servername"]) {
        params.insert("sni", sni);
    }
    // 这种线路还做不到，可是要带上：丢掉的话，收到的人会明着连。
    if let Some(ech) = to_link(line) {
        params.insert("ech", ech);
    }
    let host = format_host(&server);
    let port_part =
        if port.trim().is_empty() { String::new() } else { format!(":{}", port.trim()) };
    let base = format!("2simple://{}@{host}{port_part}", pct_encode(&password));
    let name = get_str(line, "name");
    Some(finish_uri(base, &params, name.as_deref()))
}
