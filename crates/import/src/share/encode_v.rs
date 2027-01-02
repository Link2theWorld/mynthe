//! Trojan / VLESS / VMess 线路编回分享链接。
//!
//! 管：把 Clash 写法的 `trojan`、`vless`、`vmess` 编回 `trojan://`、`vless://`、`vmess://`
//! （v2rayN base64 JSON），完整保留 REALITY、TLS、跳检标记和各种传输层选项。
//! 不管：其他协议（见 `encode.rs`）、链接解码（见 `decode_v.rs`）。

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::hide::to_link;
use crate::share::Raw;
use crate::share::encode::{
    finish_uri, format_host, get_bool, get_non_empty, get_str, get_str_list, pct_encode,
};
use crate::text::encode_base64_std;

pub(crate) fn encode_trojan(line: &Raw) -> Option<String> {
    let server = get_non_empty(line, &["server"])?;
    let password = get_non_empty(line, &["password"])?;
    let port = get_str(line, "port").unwrap_or_default();

    let mut params = BTreeMap::new();
    if let Some(sni) = get_non_empty(line, &["sni", "servername"]) {
        params.insert("sni", sni);
    }
    let alpn = get_str_list(line, "alpn");
    if !alpn.is_empty() {
        params.insert("alpn", alpn.join(","));
    }
    if let Some(fp) = get_non_empty(line, &["client-fingerprint"]) {
        params.insert("fp", fp);
    }
    if get_bool(line, "skip-cert-verify") == Some(true) {
        params.insert("allowInsecure", "1".to_string());
    }
    if let Some(pin) = get_non_empty(line, &["fingerprint"]) {
        params.insert("pinSHA256", pin);
    }
    if let Some(ech) = to_link(line) {
        params.insert("ech", ech);
    }
    if let Some(ro) = line.get("reality-opts").and_then(Value::as_object) {
        params.insert("security", "reality".to_string());
        if let Some(pbk) = get_non_empty(ro, &["public-key"]) {
            params.insert("pbk", pbk);
        }
        if let Some(sid) = get_non_empty(ro, &["short-id"]) {
            params.insert("sid", sid);
        }
    }
    if let Some(ss) = line.get("ss-opts").and_then(Value::as_object)
        && get_bool(ss, "enabled") == Some(true)
        && let Some(m) = get_non_empty(ss, &["method"])
    {
        let pw = get_str(ss, "password").unwrap_or_default();
        params.insert("encryption", format!("ss;{m};{pw}"));
    }
    fill_transport_params(line, &mut params);

    let host = format_host(&server);
    let port_part =
        if port.trim().is_empty() { String::new() } else { format!(":{}", port.trim()) };
    let base = format!("trojan://{}@{host}{port_part}", pct_encode(&password));
    let name = get_str(line, "name");
    Some(finish_uri(base, &params, name.as_deref()))
}

pub(crate) fn encode_vless(line: &Raw) -> Option<String> {
    let server = get_non_empty(line, &["server"])?;
    let uuid = get_non_empty(line, &["uuid"])?;
    let port = get_str(line, "port").unwrap_or_default();

    let mut params = BTreeMap::new();
    let reality = line.get("reality-opts").and_then(Value::as_object);
    let tls_on = reality.is_some() || get_bool(line, "tls") == Some(true);
    if let Some(ro) = reality {
        params.insert("security", "reality".to_string());
        if let Some(pbk) = get_non_empty(ro, &["public-key"]) {
            params.insert("pbk", pbk);
        }
        if let Some(sid) = get_non_empty(ro, &["short-id"]) {
            params.insert("sid", sid);
        }
    } else if tls_on {
        params.insert("security", "tls".to_string());
    }
    if tls_on {
        if let Some(sni) = get_non_empty(line, &["servername", "sni"]) {
            params.insert("sni", sni);
        }
        if let Some(fp) = get_non_empty(line, &["client-fingerprint"]) {
            params.insert("fp", fp);
        }
        let alpn = get_str_list(line, "alpn");
        if !alpn.is_empty() {
            params.insert("alpn", alpn.join(","));
        }
        if get_bool(line, "skip-cert-verify") == Some(true) {
            params.insert("allowInsecure", "1".to_string());
        }
        if let Some(pin) = get_non_empty(line, &["fingerprint"]) {
            params.insert("pinSHA256", pin);
        }
        if let Some(ech) = to_link(line) {
            params.insert("ech", ech);
        }
    }
    if let Some(flow) = get_non_empty(line, &["flow"]) {
        params.insert("flow", flow);
    }
    if let Some(enc) = get_non_empty(line, &["encryption"]) {
        params.insert("encryption", enc);
    }
    fill_transport_params(line, &mut params);

    let host = format_host(&server);
    let port_part =
        if port.trim().is_empty() { String::new() } else { format!(":{}", port.trim()) };
    let base = format!("vless://{}@{host}{port_part}", pct_encode(&uuid));
    let name = get_str(line, "name");
    Some(finish_uri(base, &params, name.as_deref()))
}

pub(crate) fn encode_vmess(line: &Raw) -> Option<String> {
    let server = get_non_empty(line, &["server"])?;
    let port = get_non_empty(line, &["port"])?;
    let uuid = get_non_empty(line, &["uuid"])?;

    let mut obj = Map::new();
    let put = |m: &mut Map<String, Value>, k: &str, v: String| {
        m.insert(k.to_string(), Value::String(v));
    };
    put(&mut obj, "v", "2".to_string());
    put(&mut obj, "ps", get_str(line, "name").unwrap_or_default());
    put(&mut obj, "add", server);
    put(&mut obj, "port", port.trim().to_string());
    put(&mut obj, "id", uuid);
    let aid = get_non_empty(line, &["alterId", "alter-id", "aid"]).unwrap_or_else(|| "0".into());
    put(&mut obj, "aid", aid);
    let scy = get_non_empty(line, &["cipher", "security"]).unwrap_or_else(|| "auto".into());
    put(&mut obj, "scy", scy);

    let (net, hdr, host, path) = extract_vmess_transport(line);
    put(&mut obj, "net", net);
    put(&mut obj, "type", hdr);
    put(&mut obj, "host", host);
    put(&mut obj, "path", path);

    let tls_on = get_bool(line, "tls") == Some(true);
    put(&mut obj, "tls", if tls_on { "tls" } else { "" }.to_string());
    if tls_on {
        if let Some(sni) = get_non_empty(line, &["servername", "sni"]) {
            put(&mut obj, "sni", sni);
        }
        let alpn = get_str_list(line, "alpn");
        if !alpn.is_empty() {
            put(&mut obj, "alpn", alpn.join(","));
        }
        if let Some(fp) = get_non_empty(line, &["client-fingerprint"]) {
            put(&mut obj, "fp", fp);
        }
        if get_bool(line, "skip-cert-verify") == Some(true) {
            obj.insert("skip-cert-verify".to_string(), Value::Bool(true));
        }
        if let Some(pin) = get_non_empty(line, &["fingerprint"]) {
            put(&mut obj, "pinSHA256", pin);
        }
        if let Some(ech) = to_link(line) {
            put(&mut obj, "ech", ech);
        }
    }

    let json = serde_json::to_string(&Value::Object(obj)).ok()?;
    Some(format!("vmess://{}", encode_base64_std(json.as_bytes())))
}

fn fill_transport_params(line: &Raw, params: &mut BTreeMap<&'static str, String>) {
    let net = get_str(line, "network").unwrap_or_default().trim().to_ascii_lowercase();
    match net.as_str() {
        "" | "tcp" => {}
        "ws" => fill_ws_params(line, params),
        "httpupgrade" | "http-upgrade" => {
            params.insert("type", "httpupgrade".to_string());
            let opts = line
                .get("httpupgrade-opts")
                .or_else(|| line.get("ws-opts"))
                .and_then(Value::as_object);
            if let Some(o) = opts {
                if let Some(p) = get_non_empty(o, &["path"]) {
                    params.insert("path", p);
                }
                if let Some(h) = header_host(o).or_else(|| get_non_empty(o, &["host"])) {
                    params.insert("host", h);
                }
            }
        }
        "grpc" => {
            params.insert("type", "grpc".to_string());
            if let Some(o) = line.get("grpc-opts").and_then(Value::as_object)
                && let Some(svc) =
                    get_non_empty(o, &["grpc-service-name", "service-name", "serviceName"])
            {
                params.insert("serviceName", svc);
            }
        }
        "xhttp" | "splithttp" => {
            params.insert("type", "xhttp".to_string());
            let opts = line
                .get("xhttp-opts")
                .or_else(|| line.get("splithttp-opts"))
                .and_then(Value::as_object);
            if let Some(o) = opts {
                if let Some(p) = get_non_empty(o, &["path"]) {
                    params.insert("path", p);
                }
                if let Some(h) = get_non_empty(o, &["host"]).or_else(|| header_host(o)) {
                    params.insert("host", h);
                }
                if let Some(m) = get_non_empty(o, &["mode"]) {
                    params.insert("mode", m);
                }
            }
        }
        "h2" => {
            params.insert("type", "h2".to_string());
            if let Some(o) = line.get("h2-opts").and_then(Value::as_object) {
                if let Some(p) = get_non_empty(o, &["path"]) {
                    params.insert("path", p);
                }
                let hosts = get_str_list(o, "host");
                if !hosts.is_empty() {
                    params.insert("host", hosts.join(","));
                }
            }
        }
        "http" => {
            params.insert("type", "tcp".to_string());
            params.insert("headerType", "http".to_string());
            if let Some(o) = line.get("http-opts").and_then(Value::as_object) {
                let paths = get_str_list(o, "path");
                if !paths.is_empty() {
                    params.insert("path", paths.join(","));
                }
                if let Some(hdrs) = o.get("headers").and_then(Value::as_object) {
                    let hosts = find_header_list(hdrs, "host");
                    if !hosts.is_empty() {
                        params.insert("host", hosts.join(","));
                    }
                }
            }
        }
        _ => {
            params.insert("type", net);
        }
    }
}

fn fill_ws_params(line: &Raw, params: &mut BTreeMap<&'static str, String>) {
    let opts = line.get("ws-opts").and_then(Value::as_object);
    let is_upgrade = opts.and_then(|o| get_bool(o, "v2ray-http-upgrade")) == Some(true);
    params.insert("type", if is_upgrade { "httpupgrade" } else { "ws" }.to_string());
    let mut path = opts
        .and_then(|o| get_non_empty(o, &["path"]))
        .or_else(|| get_non_empty(line, &["ws-path"]));
    if !is_upgrade
        && let Some(ed) = opts.and_then(|o| o.get("max-early-data")).and_then(Value::as_u64)
        && ed > 0
    {
        let cur = path.unwrap_or_else(|| "/".to_string());
        if !cur.contains("?ed=") && !cur.contains("&ed=") {
            let sep = if cur.contains('?') { '&' } else { '?' };
            path = Some(format!("{cur}{sep}ed={ed}"));
        } else {
            path = Some(cur);
        }
    }
    if let Some(p) = path {
        params.insert("path", p);
    }
    let host = opts.and_then(header_host).or_else(|| {
        line.get("ws-headers").and_then(Value::as_object).and_then(|h| find_header_str(h, "host"))
    });
    if let Some(h) = host {
        params.insert("host", h);
    }
}

fn extract_vmess_transport(line: &Raw) -> (String, String, String, String) {
    let mut params = BTreeMap::new();
    fill_transport_params(line, &mut params);
    let net = params.get("type").cloned().unwrap_or_else(|| "tcp".to_string());
    let hdr = params.get("headerType").cloned().unwrap_or_else(|| "none".to_string());
    let host = params.get("host").cloned().unwrap_or_default();
    let path = if net == "grpc" {
        params.get("serviceName").cloned().unwrap_or_default()
    } else {
        params.get("path").cloned().unwrap_or_default()
    };
    (net, hdr, host, path)
}

fn header_host(opts: &Map<String, Value>) -> Option<String> {
    let headers = opts.get("headers").and_then(Value::as_object)?;
    find_header_str(headers, "host")
}

fn find_header_str(headers: &Map<String, Value>, target: &str) -> Option<String> {
    for (k, v) in headers {
        if k.eq_ignore_ascii_case(target) {
            if let Value::String(s) = v
                && !s.trim().is_empty()
            {
                return Some(s.clone());
            }
            if let Value::Array(arr) = v {
                let list: Vec<&str> = arr.iter().filter_map(Value::as_str).collect();
                if !list.is_empty() {
                    return Some(list.join(","));
                }
            }
        }
    }
    None
}

fn find_header_list(headers: &Map<String, Value>, target: &str) -> Vec<String> {
    for (k, v) in headers {
        if k.eq_ignore_ascii_case(target) {
            return match v {
                Value::Array(arr) => {
                    arr.iter().filter_map(Value::as_str).map(ToString::to_string).collect()
                }
                Value::String(s) if !s.trim().is_empty() => vec![s.clone()],
                _ => Vec::new(),
            };
        }
    }
    Vec::new()
}
