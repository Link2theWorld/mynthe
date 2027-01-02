//! 分享链接解码入口与 HY2 / Naive / SS / WireGuard / 2Simple 实现。
//!
//! 管：按协议头分发分享链接并转换成 Clash 配置里的字段写法（端口用文字、保留 `skip-cert-verify`），
//! 以及单个 base64 块里嵌套的一条或多条链接。
//! 不管：VMess / VLESS / Trojan 的解码细节（见 `decode_v.rs`）、编码回链接（见 `encode.rs`）。

use serde_json::{Map, Value};

use crate::hide::{link_asks, to_opts};
use crate::line_other::parse_wg_reserved_str;
use crate::share::Raw;
use crate::share::decode_v::{decode_trojan, decode_vless, decode_vmess};
use crate::share::plain::decode_plain;
use crate::text::{
    decode_base64, normalize_cidr, normalize_host, normalize_hy2_ports, normalize_key32_std,
    parse_query, percent_decode, split_host_port, split_host_port_raw, strip_bom,
};
use crate::uri::{MAX_LINK_BYTES, query_bool, query_get, special_params};

/// 一条分享链接换成配置写法；认不出的返回空列表。
pub(crate) fn decode_link(text: &str) -> Vec<Raw> {
    if text.len() > MAX_LINK_BYTES {
        return Vec::new();
    }
    let trimmed = strip_bom(text).trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if trimmed.contains("://") {
        return decode_single(trimmed).into_iter().collect();
    }
    // 兼容把一条或多条链接整体做了 base64 包装的写法。
    let Some(decoded) = decode_base64(trimmed, MAX_LINK_BYTES) else {
        return Vec::new();
    };
    let Ok(inner) = String::from_utf8(decoded) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for raw_line in strip_bom(&inner).lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || !line.contains("://") {
            continue;
        }
        if let Some(item) = decode_single(line) {
            out.push(item);
        }
    }
    out
}

fn decode_single(trimmed: &str) -> Option<Raw> {
    let mut raw = decode_any(trimmed)?;
    let (_, body) = trimmed.split_once("://")?;
    // 用不上的也原样带着，导入时会说明。
    for (key, value) in special_params(body) {
        if !link_asks(&key, &value) {
            raw.insert(key, value.into());
        } else if !raw.contains_key("ech-opts") {
            to_opts(&mut raw, Some(&value));
        }
    }
    Some(raw)
}

fn decode_any(trimmed: &str) -> Option<Raw> {
    let (scheme_raw, body) = trimmed.split_once("://")?;
    // `2simple://` 以数字开头，不能用 RFC 3986 仅字母开头的检查，直接按白名单分发。
    match scheme_raw.to_ascii_lowercase().as_str() {
        "hy2" | "hysteria2" => decode_hy2(body),
        "naive+https" => decode_naive(body, false),
        "naive+quic" => decode_naive(body, true),
        "ss" => decode_ss(body),
        "trojan" | "trojan-go" => decode_trojan(body),
        "vless" => decode_vless(body),
        "vmess" => decode_vmess(body),
        "wireguard" | "wg" => decode_wg(body),
        "2simple" => decode_two_simple(body),
        scheme @ ("http" | "https" | "socks" | "socks5" | "socks5h") => decode_plain(scheme, body),
        _ => None,
    }
}

/// 拆出主体、查询参数和 `#` 后的显示名。保留名字里的空格、表情、`#`、`%`，仅剔除控制字符。
pub(crate) fn split_raw_uri(body: &str) -> (&str, Vec<(String, String)>, Option<String>) {
    let (before_frag, frag) = body.split_once('#').map_or((body, None), |(a, b)| (a, Some(b)));
    let name = frag.map(|f| strip_controls(&percent_decode(f))).filter(|s| !s.trim().is_empty());
    let (main, query) = before_frag.split_once('?').map_or((before_frag, ""), |(a, b)| (a, b));
    (main, parse_query(query), name)
}

pub(crate) fn strip_controls(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).collect()
}

/// 没写名字时用 `服务器:端口`（无端口时只用服务器）兜底，保证界面展示和来回换算稳定。
pub(crate) fn fallback_name(frag: Option<String>, server: &str, port: &str) -> String {
    match frag {
        Some(name) => name,
        None if !port.is_empty() => format!("{server}:{port}"),
        None => server.to_string(),
    }
}

/// 拆分 `主机[:端口]`，允许省略端口或写成 `主机:`（返回空字符串），非法端口直接拒掉。
pub(crate) fn split_host_port_opt(authority: &str) -> Option<(&str, String)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        if after.is_empty() || after == ":" {
            return Some((host, String::new()));
        }
        let port = after.strip_prefix(':')?.parse::<u16>().ok().filter(|p| *p > 0)?;
        return Some((host, port.to_string()));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
    {
        if port_str.is_empty() {
            return Some((host, String::new()));
        }
        let port = port_str.parse::<u16>().ok().filter(|p| *p > 0)?;
        return Some((host, port.to_string()));
    }
    Some((trimmed, String::new()))
}

pub(crate) fn put_str(map: &mut Raw, key: &str, val: impl Into<String>) {
    map.insert(key.to_string(), Value::String(val.into()));
}

pub(crate) fn put_bool(map: &mut Raw, key: &str, val: bool) {
    map.insert(key.to_string(), Value::Bool(val));
}

pub(crate) fn split_csv_values(raw: Option<&str>) -> Vec<Value> {
    let Some(s) = raw else { return Vec::new() };
    s.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| Value::String(p.to_string()))
        .collect()
}

/// 解码 `hy2://` 和 `hysteria2://`，字段名与默认值对照样例，并保留 `mport` 与 `hop-interval`。
fn decode_hy2(body: &str) -> Option<Raw> {
    let (main, params, frag) = split_raw_uri(body);
    let (auth_raw, hostport) = main.trim_end_matches('/').rsplit_once('@')?;
    let password = percent_decode(auth_raw);
    if password.is_empty() {
        return None;
    }
    let (h, raw_port) = split_host_port_raw(hostport)?;
    let server = normalize_host(h)?;

    let (port, mut ports) = match raw_port {
        None | Some("") => ("443".to_string(), None),
        Some(p) if p.contains(',') || p.contains('-') || p.contains('/') => {
            let (norm, first) = normalize_hy2_ports(p)?;
            (first.to_string(), Some(norm))
        }
        Some(p) => (p.parse::<u16>().ok().filter(|n| *n > 0)?.to_string(), None),
    };
    if ports.is_none()
        && let Some(mport) = query_get(&params, &["mport", "ports"])
    {
        let (norm, _) = normalize_hy2_ports(mport)?;
        ports = Some(norm);
    }

    let mut raw = Raw::new();
    put_str(&mut raw, "name", fallback_name(frag, &server, &port));
    put_str(&mut raw, "type", "hysteria2");
    put_str(&mut raw, "server", &server);
    put_str(&mut raw, "port", &port);
    if let Some(ps) = ports {
        put_str(&mut raw, "ports", ps);
    }
    if let Some(hop_raw) = query_get(&params, &["hop-interval"]) {
        if let Ok(n) = hop_raw.parse::<u32>()
            && n > 0
        {
            raw.insert("hop-interval".to_string(), Value::Number(n.into()));
        } else {
            put_str(&mut raw, "hop-interval", hop_raw);
        }
    }
    put_str(&mut raw, "obfs", query_get(&params, &["obfs"]).unwrap_or(""));
    put_str(&mut raw, "obfs-password", query_get(&params, &["obfs-password"]).unwrap_or(""));
    put_str(&mut raw, "sni", query_get(&params, &["sni", "servername"]).unwrap_or(""));
    put_bool(&mut raw, "skip-cert-verify", query_bool(&params, &["insecure", "allowInsecure"]));
    put_str(
        &mut raw,
        "fingerprint",
        query_get(&params, &["pinSHA256", "fingerprint"]).unwrap_or(""),
    );
    to_opts(&mut raw, query_get(&params, &["ech"]));
    put_str(&mut raw, "down", query_get(&params, &["down", "downmbps"]).unwrap_or(""));
    put_str(&mut raw, "up", query_get(&params, &["up", "upmbps"]).unwrap_or(""));
    put_str(&mut raw, "password", password);
    let alpn = split_csv_values(query_get(&params, &["alpn"]));
    if !alpn.is_empty() {
        raw.insert("alpn".to_string(), Value::Array(alpn));
    }
    Some(raw)
}

/// 解码 `naive+https://` 与 `naive+quic://`。保留 `sni`/`servername` 以及 `insecure=1`。
fn decode_naive(body: &str, quic: bool) -> Option<Raw> {
    let (main, params, frag) = split_raw_uri(body);
    let (cred, hostport) = main.trim_end_matches('/').rsplit_once('@')?;
    let (u_raw, p_raw) = cred.split_once(':')?;
    let username = percent_decode(u_raw);
    let password = percent_decode(p_raw);
    if username.is_empty() || password.is_empty() {
        return None;
    }
    let (h, p_str) = split_host_port_opt(hostport)?;
    let server = normalize_host(h)?;
    let port = if p_str.is_empty() { "443".to_string() } else { p_str };

    let mut raw = Raw::new();
    put_str(&mut raw, "name", fallback_name(frag, &server, &port));
    put_str(&mut raw, "type", "naive");
    put_str(&mut raw, "server", &server);
    put_str(&mut raw, "port", &port);
    put_str(&mut raw, "username", username);
    put_str(&mut raw, "password", password);
    put_bool(&mut raw, "quic", quic);
    to_opts(&mut raw, query_get(&params, &["ech"]));
    if let Some(sni) = query_get(&params, &["sni", "servername"]) {
        put_str(&mut raw, "sni", sni);
    }
    if query_bool(&params, &["insecure", "allowInsecure"]) {
        put_bool(&mut raw, "skip-cert-verify", true);
    }
    Some(raw)
}

/// 解码 `ss://`（SIP002 base64 / AEAD-2022 明文 / 旧版整段 base64），不做加密方式过滤。
fn decode_ss(body: &str) -> Option<Raw> {
    let (main, mut params, frag) = split_raw_uri(body);
    let main_trimmed = main.trim_end_matches('/');
    let (cipher, password, server, port) =
        if let Some((userinfo, hostport)) = main_trimmed.rsplit_once('@') {
            let (c, pw) = parse_ss_userinfo_raw(userinfo)?;
            let (h, p) = split_host_port(hostport)?;
            (c, pw, normalize_host(h)?, p?.to_string())
        } else {
            let decoded = decode_base64(main_trimmed, MAX_LINK_BYTES)
                .and_then(|b| String::from_utf8(b).ok())?;
            let (inner_main, inner_query) =
                decoded.split_once('?').map_or((decoded.as_str(), ""), |(a, b)| (a, b));
            if params.is_empty() && !inner_query.is_empty() {
                params = parse_query(inner_query);
            }
            let (cred, hostport) = inner_main.trim_end_matches('/').rsplit_once('@')?;
            let (c, pw) = cred.split_once(':')?;
            let (h, p) = split_host_port(hostport)?;
            (c.to_string(), pw.to_string(), normalize_host(h)?, p?.to_string())
        };
    if !is_valid_cipher_token(&cipher) {
        return None;
    }

    let mut raw = Raw::new();
    put_str(&mut raw, "name", fallback_name(frag, &server, &port));
    put_str(&mut raw, "type", "ss");
    put_str(&mut raw, "server", &server);
    put_str(&mut raw, "port", &port);
    put_str(&mut raw, "cipher", cipher);
    put_str(&mut raw, "password", password);
    put_bool(&mut raw, "udp", true);
    if let Some(plugin_raw) = query_get(&params, &["plugin"])
        && let Some((plugin_name, opts)) = parse_ss_plugin_raw(plugin_raw)
    {
        put_str(&mut raw, "plugin", plugin_name);
        if !opts.is_empty() {
            raw.insert("plugin-opts".to_string(), Value::Object(opts));
        }
    }
    Some(raw)
}

fn parse_ss_userinfo_raw(raw: &str) -> Option<(String, String)> {
    let decoded_pct = percent_decode(raw);
    // 合法的 base64 不会包含冒号，所以带冒号的必定是明文 `cipher:password`。
    if let Some((c, pw)) = decoded_pct.split_once(':') {
        return Some((c.to_string(), pw.to_string()));
    }
    let b64 = decode_base64(&decoded_pct, 8192).or_else(|| decode_base64(raw, 8192))?;
    let text = String::from_utf8(b64).ok()?;
    let (c, pw) = text.split_once(':')?;
    Some((c.to_string(), pw.to_string()))
}

fn is_valid_cipher_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// 把 SIP003 插件串转成 Clash 的 `(plugin, plugin-opts)`，供 `ss://` 和 SIP008 共用。
pub(crate) fn parse_ss_plugin_raw(raw: &str) -> Option<(String, Map<String, Value>)> {
    let parts = split_sip003(raw);
    let plugin_name = parts.first()?.trim().to_ascii_lowercase();
    if plugin_name.is_empty() {
        return None;
    }
    let mut kvs: Vec<(String, String)> = Vec::new();
    for item in parts.iter().skip(1) {
        if let Some((k, v)) = item.split_once('=') {
            kvs.push((k.trim().to_ascii_lowercase(), v.to_string()));
        } else if !item.trim().is_empty() {
            kvs.push((item.trim().to_ascii_lowercase(), "true".to_string()));
        }
    }
    let get = |key: &str| kvs.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.as_str());
    let mut opts = Map::new();

    match plugin_name.as_str() {
        "obfs" | "obfs-local" | "simple-obfs" => {
            let mode = get("obfs").or_else(|| get("mode")).unwrap_or("http");
            put_str(&mut opts, "mode", mode);
            if let Some(h) = get("obfs-host").or_else(|| get("host")).filter(|s| !s.is_empty()) {
                put_str(&mut opts, "host", h);
            }
            Some(("obfs".to_string(), opts))
        }
        "v2ray-plugin" => {
            put_str(&mut opts, "mode", get("mode").unwrap_or(""));
            if let Some(h) = get("host").filter(|s| !s.is_empty()) {
                put_str(&mut opts, "host", h);
            }
            if let Some(p) = get("path").filter(|s| !s.is_empty()) {
                put_str(&mut opts, "path", p);
            }
            if get("tls").is_some_and(is_truthy) {
                put_bool(&mut opts, "tls", true);
            }
            if let Some(m) = get("mux") {
                put_bool(&mut opts, "mux", is_truthy(m));
            }
            if get("skip-cert-verify").or_else(|| get("insecure")).is_some_and(is_truthy) {
                put_bool(&mut opts, "skip-cert-verify", true);
            }
            if let Some(fp) =
                get("fingerprint").or_else(|| get("pinsha256")).filter(|s| !s.is_empty())
            {
                put_str(&mut opts, "fingerprint", fp);
            }
            Some(("v2ray-plugin".to_string(), opts))
        }
        other => {
            for (k, v) in kvs {
                put_str(&mut opts, &k, v);
            }
            Some((other.to_string(), opts))
        }
    }
}

fn is_truthy(s: &str) -> bool {
    matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on")
}

/// 按 SIP003 规矩用未转义的 `;` 拆开插件选项。
fn split_sip003(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    for ch in raw.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            ';' => out.push(std::mem::take(&mut cur)),
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// 解码 `wireguard://` 与 `wg://`，校验 32 字节密钥和隧道地址，避免把坏占位符误认成线路。
fn decode_wg(body: &str) -> Option<Raw> {
    let (main, params, frag) = split_raw_uri(body);
    let main_trimmed = main.trim_end_matches('/');
    let (priv_raw, hostport) = match main_trimmed.rsplit_once('@') {
        Some((u, hp)) => (percent_decode(u), hp),
        None => {
            let p = query_get(&params, &["privatekey", "private_key", "private-key"])?;
            (p.to_string(), main_trimmed)
        }
    };
    let private_key = normalize_key32_std(&priv_raw)?;
    let (h, p_opt) = split_host_port(hostport)?;
    let server = normalize_host(h)?;
    let port = p_opt?.to_string();
    let pub_raw = query_get(&params, &["publickey", "public_key", "pubkey", "public-key"])?;
    let public_key = normalize_key32_std(pub_raw)?;

    let (ip4, ip6) = parse_wg_addr_pair(query_get(&params, &["address", "addresses", "ip"])?)?;
    let mut raw = Raw::new();
    put_str(&mut raw, "name", fallback_name(frag, &server, &port));
    put_str(&mut raw, "type", "wireguard");
    put_str(&mut raw, "server", &server);
    put_str(&mut raw, "port", &port);
    put_str(&mut raw, "private-key", private_key);
    put_str(&mut raw, "public-key", public_key);
    if let Some(v4) = ip4 {
        put_str(&mut raw, "ip", v4);
    }
    if let Some(v6) = ip6 {
        put_str(&mut raw, "ipv6", v6);
    }
    fill_wg_extras(&mut raw, &params)?;
    put_bool(&mut raw, "udp", true);
    Some(raw)
}

fn parse_wg_addr_pair(addr_raw: &str) -> Option<(Option<String>, Option<String>)> {
    let mut ip4 = None;
    let mut ip6 = None;
    for part in addr_raw.split(',') {
        let t = part.trim();
        if t.is_empty() {
            continue;
        }
        let cidr = normalize_cidr(t)?;
        if cidr.contains(':') {
            if ip6.is_none() {
                ip6 = Some(cidr);
            }
        } else if ip4.is_none() {
            ip4 = Some(cidr);
        }
    }
    if ip4.is_none() && ip6.is_none() {
        return None;
    }
    Some((ip4, ip6))
}

fn fill_wg_extras(raw: &mut Raw, params: &[(String, String)]) -> Option<()> {
    if let Some(psk_raw) = query_get(params, &["presharedkey", "pre_shared_key", "psk"]) {
        put_str(raw, "pre-shared-key", normalize_key32_std(psk_raw)?);
    }
    if let Some(mtu) = query_get(params, &["mtu"])
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|m| *m >= 576 && *m <= 65535)
    {
        raw.insert("mtu".to_string(), Value::Number(mtu.into()));
    }
    if let Some(res_raw) = query_get(params, &["reserved"]) {
        let arr = parse_wg_reserved_str(res_raw).ok()?;
        let vals = arr.into_iter().map(|b| Value::Number(b.into())).collect();
        raw.insert("reserved".to_string(), Value::Array(vals));
    }
    if let Some(allowed_raw) = query_get(params, &["allowed", "allowed_ips", "allowed-ips"]) {
        let mut allowed = Vec::new();
        for part in allowed_raw.split(',') {
            let t = part.trim();
            if !t.is_empty() {
                allowed.push(Value::String(normalize_cidr(t)?));
            }
        }
        if !allowed.is_empty() {
            raw.insert("allowed-ips".to_string(), Value::Array(allowed));
        }
    }
    if let Some(ka) = query_get(params, &["keepalive", "persistent_keepalive"])
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|n| *n > 0)
    {
        raw.insert("persistent-keepalive".to_string(), Value::Number(ka.into()));
    }
    Some(())
}

/// 解码 `2simple://password@host[:port][?sni=...][#name]`，对齐 `2Simple.md` 的必填字段。
pub(super) fn decode_two_simple(body: &str) -> Option<Raw> {
    let (main, params, frag) = split_raw_uri(body);
    let (pw_raw, hostport) = main.trim_end_matches('/').rsplit_once('@')?;
    let password = percent_decode(pw_raw);
    if password.is_empty() {
        return None;
    }
    let (h, p_str) = split_host_port_opt(hostport)?;
    let server = normalize_host(h)?;
    let port = if p_str.is_empty() { "443".to_string() } else { p_str };

    let mut raw = Raw::new();
    put_str(&mut raw, "name", fallback_name(frag, &server, &port));
    put_str(&mut raw, "type", "2simple");
    put_str(&mut raw, "server", &server);
    put_str(&mut raw, "port", &port);
    put_str(&mut raw, "password", password);
    if let Some(sni) = query_get(&params, &["sni", "servername", "name"]) {
        put_str(&mut raw, "sni", sni);
    }
    Some(raw)
}
