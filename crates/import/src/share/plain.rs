//! 普通代理（HTTP、SOCKS5）的分享链接。
//!
//! 管：`http://`、`https://`、`socks5://`、`socks://` 和配置写法互相换。
//! 不管：别的协议（见 `decode.rs`、`encode.rs`）。
//!
//! 普通网址也是 `http` 开头。写明端口、后面又没有路径的才当作线路，免得把订阅里夹着的
//! 说明网页认成线路。

use std::collections::BTreeMap;

use crate::hide::{to_link, to_opts};
use crate::share::Raw;
use crate::share::decode::{fallback_name, put_bool, put_str, split_raw_uri};
use crate::share::encode::{finish_uri, format_host, get_bool, get_non_empty, get_str, pct_encode};
use crate::text::{decode_base64, normalize_host, percent_decode, split_host_port};
use crate::uri::{MAX_LINK_BYTES, query_bool, query_get};

pub(crate) fn decode_plain(scheme: &str, body: &str) -> Option<Raw> {
    let (main, params, name) = split_raw_uri(body);
    let main = main.strip_suffix('/').unwrap_or(main);
    // 有的软件把 `名字:密码@主机:端口` 整段做了 base64。
    let inner = (!main.contains([':', '@'])).then(|| unwrap(main)).flatten();
    let main = inner.as_deref().unwrap_or(main);
    if main.contains('/') {
        return None;
    }
    let (login, place) = main.rsplit_once('@').map_or((None, main), |(l, p)| (Some(l), p));
    let (host, port) = split_host_port(place)?;
    let (server, port) = (normalize_host(host)?, port?.to_string());

    let (kind, tls) = match scheme {
        "http" => ("http", false),
        "https" => ("http", true),
        _ => ("socks5", false),
    };
    let tls = tls || query_bool(&params, &["tls"]);
    let mut raw = Raw::new();
    put_str(&mut raw, "name", fallback_name(name, &server, &port));
    put_str(&mut raw, "type", kind);
    put_str(&mut raw, "server", server);
    put_str(&mut raw, "port", port);
    if let Some((user, password)) = login.map(read_login) {
        put_str(&mut raw, "username", user);
        put_str(&mut raw, "password", password);
    }
    if kind == "socks5" {
        put_bool(&mut raw, "udp", true);
    }
    if tls {
        put_bool(&mut raw, "tls", true);
        if let Some(sni) = query_get(&params, &["sni", "servername"]) {
            put_str(&mut raw, "sni", sni);
        }
        if let Some(pin) = query_get(&params, &["pinSHA256", "fingerprint"]) {
            put_str(&mut raw, "fingerprint", pin);
        }
        put_bool(&mut raw, "skip-cert-verify", query_bool(&params, &["insecure", "allowInsecure"]));
        to_opts(&mut raw, query_get(&params, &["ech"]));
    }
    Some(raw)
}

/// 名字和密码。有的软件把这两样合起来做了 base64，那样里面就没有冒号。
fn read_login(text: &str) -> (String, String) {
    let inner = (!text.contains(':')).then(|| unwrap(&percent_decode(text))).flatten();
    if let Some((user, password)) = inner.as_deref().and_then(|t| t.split_once(':')) {
        return (user.into(), password.into());
    }
    let (user, password) = text.split_once(':').unwrap_or((text, ""));
    (percent_decode(user), percent_decode(password))
}

fn unwrap(text: &str) -> Option<String> {
    let inner = String::from_utf8(decode_base64(text, MAX_LINK_BYTES)?).ok()?;
    (inner.contains(':') && !inner.contains(char::is_control)).then_some(inner)
}

pub(crate) fn encode_plain(line: &Raw, socks: bool) -> Option<String> {
    let (server, port) = (get_non_empty(line, &["server"])?, get_non_empty(line, &["port"])?);
    let tls = get_bool(line, "tls") == Some(true);
    let scheme = match (socks, tls) {
        (true, _) => "socks5",
        (false, true) => "https",
        (false, false) => "http",
    };
    let mut params = BTreeMap::new();
    if tls {
        if socks {
            params.insert("tls", "1".to_string());
        }
        if let Some(sni) = get_non_empty(line, &["sni", "servername"]) {
            params.insert("sni", sni);
        }
        if let Some(pin) = get_non_empty(line, &["fingerprint"]) {
            params.insert("pinSHA256", pin);
        }
        if get_bool(line, "skip-cert-verify") == Some(true) {
            params.insert("insecure", "1".to_string());
        }
        if let Some(ech) = to_link(line) {
            params.insert("ech", ech);
        }
    }
    let (user, password) = (get_str(line, "username"), get_str(line, "password"));
    let login = match (user.unwrap_or_default(), password.unwrap_or_default()) {
        (user, password) if user.is_empty() && password.is_empty() => String::new(),
        (user, password) => format!("{}:{}@", pct_encode(&user), pct_encode(&password)),
    };
    let base = format!("{scheme}://{login}{}:{}", format_host(&server), port.trim());
    Some(finish_uri(base, &params, get_str(line, "name").as_deref()))
}
