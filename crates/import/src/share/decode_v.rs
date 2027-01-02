//! Trojan / VLESS / VMess 分享链接解码与公共传输层字段拼装。
//!
//! 管：`trojan://`、`trojan-go://`、`vless://`、`vmess://`（v2rayN base64 JSON 与标准 URI）
//! 转成 Clash 配置写法，字段名照样例与 Clash 公开说明。
//! 不管：协议校验与过滤（由 `check_line` / `subscription` 决定）、编码回链接（见 `encode_v.rs`）。

use serde_json::{Map, Value};

use crate::hide::to_opts;
use crate::share::Raw;
use crate::share::decode::{
    fallback_name, put_bool, put_str, split_csv_values, split_host_port_opt, split_raw_uri,
    strip_controls,
};
use crate::text::{decode_base64, normalize_host, percent_decode};
use crate::uri::{MAX_LINK_BYTES, query_bool, query_get};
use crate::yaml::{Val, parse_json};

/// 解码 `trojan://` 和 `trojan-go://`；省略端口时按样例留空文字，并保留 `peer` 和 `reality-opts`。
pub(crate) fn decode_trojan(body: &str) -> Option<Raw> {
    let (main, params, frag) = split_raw_uri(body);
    let (pw_raw, hostport) = main.trim_end_matches('/').rsplit_once('@')?;
    let password = percent_decode(pw_raw);
    if password.is_empty() {
        return None;
    }
    let (h, port) = split_host_port_opt(hostport)?;
    let server = normalize_host(h)?;

    let mut raw = Raw::new();
    put_str(&mut raw, "name", fallback_name(frag, &server, &port));
    put_str(&mut raw, "type", "trojan");
    put_str(&mut raw, "server", &server);
    put_str(&mut raw, "port", &port);
    put_str(&mut raw, "password", password);
    put_bool(&mut raw, "udp", true);
    put_bool(&mut raw, "skip-cert-verify", query_bool(&params, &["allowInsecure", "insecure"]));
    if let Some(sni) = query_get(&params, &["sni", "peer", "servername"]) {
        put_str(&mut raw, "sni", sni);
    }
    let alpn = split_csv_values(query_get(&params, &["alpn"]));
    if !alpn.is_empty() {
        raw.insert("alpn".to_string(), Value::Array(alpn));
    }
    put_str(&mut raw, "client-fingerprint", query_get(&params, &["fp"]).unwrap_or("chrome"));
    if let Some(fp) = query_get(&params, &["pinSHA256", "pcs", "fingerprint"]) {
        put_str(&mut raw, "fingerprint", fp);
    }
    to_opts(&mut raw, query_get(&params, &["ech"]));
    let sec = query_get(&params, &["security"]).unwrap_or("").to_ascii_lowercase();
    if sec == "reality" || query_get(&params, &["pbk"]).is_some() {
        insert_reality_opts(&mut raw, &params);
    }
    if let Some(enc) = query_get(&params, &["encryption"])
        && let Some(rest) = enc.strip_prefix("ss;")
        && let Some((method, ss_pw)) = rest.split_once(';')
    {
        let mut ss_opts = Map::new();
        put_bool(&mut ss_opts, "enabled", true);
        put_str(&mut ss_opts, "method", method);
        put_str(&mut ss_opts, "password", ss_pw);
        raw.insert("ss-opts".to_string(), Value::Object(ss_opts));
    }
    insert_transport_from_params(&mut raw, &params, false);
    Some(raw)
}

/// 解码 `vless://`；照样例输出 `servername`/`xudp`/`reality-opts` 等字段，并保留 `allowInsecure=1`。
pub(crate) fn decode_vless(body: &str) -> Option<Raw> {
    let (main, params, frag) = split_raw_uri(body);
    let (u_raw, hostport) = main.trim_end_matches('/').rsplit_once('@')?;
    let uuid = percent_decode(u_raw);
    if uuid.is_empty() || uuid.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let (h, port) = split_host_port_opt(hostport)?;
    let server = normalize_host(h)?;
    let sec = query_get(&params, &["security"]).unwrap_or("none").to_ascii_lowercase();

    let mut raw = Raw::new();
    put_str(&mut raw, "name", fallback_name(frag, &server, &port));
    put_str(&mut raw, "type", "vless");
    put_str(&mut raw, "server", &server);
    put_str(&mut raw, "port", &port);
    put_str(&mut raw, "uuid", uuid);
    put_bool(&mut raw, "udp", true);
    if matches!(sec.as_str(), "tls" | "reality" | "xtls") {
        put_bool(&mut raw, "tls", true);
        put_str(&mut raw, "client-fingerprint", query_get(&params, &["fp"]).unwrap_or("chrome"));
        if let Some(sni) = query_get(&params, &["sni", "servername", "peer"]) {
            put_str(&mut raw, "servername", sni);
        }
        let alpn = split_csv_values(query_get(&params, &["alpn"]));
        if !alpn.is_empty() {
            raw.insert("alpn".to_string(), Value::Array(alpn));
        }
        if query_bool(&params, &["allowInsecure", "insecure"]) {
            put_bool(&mut raw, "skip-cert-verify", true);
        }
        if let Some(fp) = query_get(&params, &["pinSHA256", "pcs", "fingerprint"]) {
            put_str(&mut raw, "fingerprint", fp);
        }
        to_opts(&mut raw, query_get(&params, &["ech"]));
        if sec == "reality" {
            insert_reality_opts(&mut raw, &params);
        }
    }
    put_bool(&mut raw, "xudp", true);
    insert_transport_from_params(&mut raw, &params, true);
    if let Some(flow) = query_get(&params, &["flow"]) {
        put_str(&mut raw, "flow", flow);
    }
    if let Some(enc) = query_get(&params, &["encryption"]) {
        put_str(&mut raw, "encryption", enc);
    }
    Some(raw)
}

/// 解码 `vmess://`：优先识别 v2rayN base64 JSON，其次识别标准 URI 写法。
pub(crate) fn decode_vmess(body: &str) -> Option<Raw> {
    let (before_frag, frag) = body.split_once('#').map_or((body, None), |(a, b)| (a, Some(b)));
    if let Some(decoded) = decode_base64(before_frag.trim(), MAX_LINK_BYTES)
        && let Ok(json_text) = String::from_utf8(decoded)
        && json_text.trim_start().starts_with('{')
    {
        return decode_vmess_json(&json_text, frag);
    }
    if before_frag.contains('@') {
        return decode_vmess_std_uri(body);
    }
    None
}

fn decode_vmess_json(json_text: &str, frag: Option<&str>) -> Option<Raw> {
    let val = parse_json(json_text).ok()?;
    let raw_server = val.get("add").and_then(Val::as_non_empty)?;
    let server = normalize_host(&raw_server)?;
    let port = val.get("port").and_then(Val::as_u16).filter(|p| *p > 0)?.to_string();
    let uuid = val.get("id").and_then(Val::as_non_empty)?.trim().to_string();
    let aid = val.get("aid").and_then(Val::as_u64).unwrap_or(0);
    let cipher = val
        .get("scy")
        .and_then(Val::as_non_empty)
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "auto".to_string());
    let name = val
        .get("ps")
        .and_then(Val::as_non_empty)
        .map(|s| strip_controls(&s))
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            frag.map(|f| strip_controls(&percent_decode(f))).filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| format!("{server}:{port}"));

    let mut raw = Raw::new();
    put_str(&mut raw, "name", name);
    put_str(&mut raw, "type", "vmess");
    put_str(&mut raw, "server", &server);
    put_str(&mut raw, "port", &port);
    put_str(&mut raw, "uuid", uuid);
    raw.insert("alterId".to_string(), Value::Number(aid.into()));
    put_str(&mut raw, "cipher", cipher);
    put_bool(&mut raw, "udp", true);

    let tls_str = val.get("tls").and_then(Val::as_str).unwrap_or_default().to_ascii_lowercase();
    if matches!(tls_str.as_str(), "tls" | "true" | "1") {
        put_bool(&mut raw, "tls", true);
        if let Some(sni) = val.get("sni").and_then(Val::as_non_empty) {
            put_str(&mut raw, "servername", sni.trim());
        }
        let alpn = split_csv_values(val.get("alpn").and_then(Val::as_str).as_deref());
        if !alpn.is_empty() {
            raw.insert("alpn".to_string(), Value::Array(alpn));
        }
        if let Some(fp) = val.get("fp").and_then(Val::as_non_empty) {
            put_str(&mut raw, "client-fingerprint", fp.trim());
        }
        if val.get_any(&["skip-cert-verify", "allowInsecure", "insecure"]).and_then(Val::as_bool)
            == Some(true)
        {
            put_bool(&mut raw, "skip-cert-verify", true);
        }
        if let Some(pin) = val.get_any(&["pinSHA256", "pcs"]).and_then(Val::as_non_empty) {
            put_str(&mut raw, "fingerprint", pin.trim());
        }
        to_opts(&mut raw, val.get("ech").and_then(Val::as_str).as_deref());
    }

    let net = val.get("net").and_then(Val::as_str).unwrap_or_default().to_ascii_lowercase();
    let hdr = val.get("type").and_then(Val::as_str).unwrap_or_default().to_ascii_lowercase();
    let host = val.get("host").and_then(Val::as_non_empty).map(|s| s.into_owned());
    let path = val.get("path").and_then(Val::as_non_empty).map(|s| s.into_owned());
    insert_transport(
        &mut raw,
        TransportIn {
            net: &net,
            hdr: &hdr,
            host: host.as_deref(),
            path: path.as_deref(),
            service: path.as_deref(),
            mode: None,
            always_network: false,
        },
    );
    Some(raw)
}

fn decode_vmess_std_uri(body: &str) -> Option<Raw> {
    let (main, params, frag) = split_raw_uri(body);
    let (u_raw, hostport) = main.trim_end_matches('/').rsplit_once('@')?;
    let uuid = percent_decode(u_raw);
    if uuid.is_empty() || uuid.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let (h, port) = split_host_port_opt(hostport)?;
    let server = normalize_host(h)?;
    let cipher = query_get(&params, &["encryption", "scy"]).unwrap_or("auto");

    let mut raw = Raw::new();
    put_str(&mut raw, "name", fallback_name(frag, &server, &port));
    put_str(&mut raw, "type", "vmess");
    put_str(&mut raw, "server", &server);
    put_str(&mut raw, "port", &port);
    put_str(&mut raw, "uuid", uuid);
    raw.insert("alterId".to_string(), Value::Number(0u64.into()));
    put_str(&mut raw, "cipher", cipher);
    put_bool(&mut raw, "udp", true);

    let sec = query_get(&params, &["security"]).unwrap_or("none").to_ascii_lowercase();
    if matches!(sec.as_str(), "tls" | "xtls") {
        put_bool(&mut raw, "tls", true);
        if let Some(sni) = query_get(&params, &["sni", "servername", "peer"]) {
            put_str(&mut raw, "servername", sni);
        }
        let alpn = split_csv_values(query_get(&params, &["alpn"]));
        if !alpn.is_empty() {
            raw.insert("alpn".to_string(), Value::Array(alpn));
        }
        if let Some(fp) = query_get(&params, &["fp"]) {
            put_str(&mut raw, "client-fingerprint", fp);
        }
        if query_bool(&params, &["allowInsecure", "insecure"]) {
            put_bool(&mut raw, "skip-cert-verify", true);
        }
        if let Some(pin) = query_get(&params, &["pinSHA256", "pcs", "fingerprint"]) {
            put_str(&mut raw, "fingerprint", pin);
        }
        to_opts(&mut raw, query_get(&params, &["ech"]));
    }
    insert_transport_from_params(&mut raw, &params, false);
    Some(raw)
}

fn insert_reality_opts(raw: &mut Raw, params: &[(String, String)]) {
    let mut opts = Map::new();
    put_str(&mut opts, "public-key", query_get(params, &["pbk"]).unwrap_or(""));
    put_str(&mut opts, "short-id", query_get(params, &["sid"]).unwrap_or(""));
    raw.insert("reality-opts".to_string(), Value::Object(opts));
}

struct TransportIn<'a> {
    net: &'a str,
    hdr: &'a str,
    host: Option<&'a str>,
    path: Option<&'a str>,
    service: Option<&'a str>,
    mode: Option<&'a str>,
    always_network: bool,
}

fn insert_transport_from_params(raw: &mut Raw, params: &[(String, String)], always_network: bool) {
    let net = query_get(params, &["type"]).unwrap_or("tcp").to_ascii_lowercase();
    let hdr = query_get(params, &["headerType"]).unwrap_or("").to_ascii_lowercase();
    let host = query_get(params, &["host"]);
    let path = query_get(params, &["path"]);
    let service = query_get(params, &["serviceName", "service"]);
    let mode = query_get(params, &["mode"]);
    insert_transport(
        raw,
        TransportIn { net: &net, hdr: &hdr, host, path, service, mode, always_network },
    );
}

fn insert_transport(raw: &mut Raw, t: TransportIn<'_>) {
    match t.net {
        "" | "tcp" | "raw" | "original" => {
            if t.hdr == "http" {
                put_str(raw, "network", "http");
                let mut opts = Map::new();
                let paths = split_csv_values(t.path);
                if !paths.is_empty() {
                    opts.insert("path".to_string(), Value::Array(paths));
                }
                let hosts = split_csv_values(t.host);
                if !hosts.is_empty() {
                    let mut headers = Map::new();
                    headers.insert("Host".to_string(), Value::Array(hosts));
                    opts.insert("headers".to_string(), Value::Object(headers));
                }
                if !opts.is_empty() {
                    raw.insert("http-opts".to_string(), Value::Object(opts));
                }
            } else if t.always_network {
                put_str(raw, "network", "tcp");
            }
        }
        "ws" | "httpupgrade" | "http-upgrade" => {
            put_str(raw, "network", "ws");
            let mut opts = Map::new();
            if let Some(p) = t.path.map(str::trim).filter(|s| !s.is_empty()) {
                put_str(&mut opts, "path", p);
            }
            if let Some(h) = t.host.map(str::trim).filter(|s| !s.is_empty()) {
                let mut headers = Map::new();
                put_str(&mut headers, "Host", h);
                opts.insert("headers".to_string(), Value::Object(headers));
            }
            if t.net != "ws" {
                put_bool(&mut opts, "v2ray-http-upgrade", true);
            }
            if !opts.is_empty() {
                raw.insert("ws-opts".to_string(), Value::Object(opts));
            }
        }
        "grpc" => {
            put_str(raw, "network", "grpc");
            let mut opts = Map::new();
            put_str(&mut opts, "grpc-service-name", t.service.unwrap_or(""));
            raw.insert("grpc-opts".to_string(), Value::Object(opts));
        }
        "h2" | "http" => {
            put_str(raw, "network", "h2");
            let mut opts = Map::new();
            if let Some(p) = t.path.map(str::trim).filter(|s| !s.is_empty()) {
                put_str(&mut opts, "path", p);
            }
            let hosts = split_csv_values(t.host);
            if !hosts.is_empty() {
                opts.insert("host".to_string(), Value::Array(hosts));
            }
            if !opts.is_empty() {
                raw.insert("h2-opts".to_string(), Value::Object(opts));
            }
        }
        "xhttp" | "splithttp" => {
            put_str(raw, "network", "xhttp");
            let mut opts = Map::new();
            if let Some(p) = t.path.map(str::trim).filter(|s| !s.is_empty()) {
                put_str(&mut opts, "path", p);
            }
            if let Some(h) = t.host.map(str::trim).filter(|s| !s.is_empty()) {
                put_str(&mut opts, "host", h);
            }
            if let Some(m) = t.mode.map(str::trim).filter(|s| !s.is_empty()) {
                put_str(&mut opts, "mode", m);
            }
            if !opts.is_empty() {
                raw.insert("xhttp-opts".to_string(), Value::Object(opts));
            }
        }
        other => put_str(raw, "network", other),
    }
}
