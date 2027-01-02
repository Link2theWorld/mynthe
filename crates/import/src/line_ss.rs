//! Shadowsocks 线路和它的插件怎么读。
//!
//! 管：Clash 写法里的 `ss`。
//! 不管：别的线路（在 `line_other`），链接写法（在 `uri_ss`）。

use model::LineDraft;
use toml::Table;

use crate::Note;
use crate::carry::{TlsVerifyInput, resolve_tls_verify};
use crate::hide::HideSpec;
use crate::line::read_server_port;
use crate::uri_ss::{strip_host_port, valid_header_token, valid_header_value, valid_ws_path};
use crate::yaml::Val;

/// 校验并规整 Shadowsocks 加密方式，只收说明里列出的几种。
pub(crate) fn normalize_ss_method(
    raw: &str,
    has_tls_plugin: bool,
) -> Result<&'static str, &'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "2022-blake3-aes-128-gcm" => Ok("2022-blake3-aes-128-gcm"),
        "2022-blake3-aes-256-gcm" => Ok("2022-blake3-aes-256-gcm"),
        "2022-blake3-chacha20-poly1305" => Ok("2022-blake3-chacha20-poly1305"),
        "aes-128-gcm" => Ok("aes-128-gcm"),
        "aes-256-gcm" => Ok("aes-256-gcm"),
        "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok("chacha20-ietf-poly1305"),
        "none" if has_tls_plugin => Ok("none"),
        "plain" if has_tls_plugin => Ok("plain"),
        "none" | "plain" => Err("Shadowsocks 不允许在没有外层 TLS 插件时关闭加密"),
        _ => Err("不支持已淘汰或不安全的 Shadowsocks 加密方式"),
    }
}

pub(crate) fn parse_ss_yaml(
    name: &str,
    val: &Val,
    no_udp: bool,
    notes: &mut Vec<Note>,
) -> Result<LineDraft, &'static str> {
    let (server, port) = read_server_port(val)?;
    let raw_cipher =
        val.get_any(&["cipher", "method"]).and_then(Val::as_non_empty).ok_or("SS 缺少加密方式")?;
    let password = val.get("password").and_then(Val::as_str).unwrap_or_default().into_owned();
    let (plugin_table, has_tls_plugin) = parse_ss_plugin_yaml(name, val, &server, notes)?;
    let method = normalize_ss_method(&raw_cipher, has_tls_plugin)?;
    if password.is_empty() && !matches!(method, "none" | "plain") {
        return Err("SS 缺少密码");
    }

    let mut settings = Table::new();
    settings.insert("method".into(), toml::Value::String(method.into()));
    settings.insert("password".into(), toml::Value::String(password));
    if let Some(p) = plugin_table {
        settings.insert("plugin".into(), toml::Value::Table(p));
    }
    Ok(LineDraft {
        name: name.into(),
        kind: "ss".into(),
        server: server.into(),
        port,
        via: None,
        udp_via: None,
        no_udp,
        settings,
    })
}

fn parse_ss_plugin_yaml(
    name: &str,
    val: &Val,
    server: &str,
    notes: &mut Vec<Note>,
) -> Result<(Option<Table>, bool), &'static str> {
    let plugin = val.text("plugin").map_err(|()| "不支持这种 Shadowsocks 插件")?;
    let Some(plugin_raw) = plugin else {
        return Ok((None, false));
    };
    let opts = val.get("plugin-opts");
    match plugin_raw.trim().to_ascii_lowercase().as_str() {
        "obfs" | "obfs-local" | "simple-obfs" => {
            let mode = opts
                .and_then(|o| o.get("mode"))
                .and_then(Val::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_else(|| "http".into());
            if !matches!(mode.as_str(), "http" | "tls") {
                return Err("obfs 插件只支持 http 或 tls 模式");
            }
            let mut inner = Table::new();
            inner.insert("mode".into(), toml::Value::String(mode));
            if let Some(h) = opts.and_then(|o| o.get("host")).and_then(Val::as_non_empty) {
                inner.insert("host".into(), toml::Value::String(h.into_owned()));
            }
            let mut outer = Table::new();
            outer.insert("obfs".into(), toml::Value::Table(inner));
            Ok((Some(outer), false))
        }
        "v2ray-plugin" => parse_v2ray_plugin_yaml(name, opts, server, notes),
        _ => Err("不支持这种 Shadowsocks 插件"),
    }
}

fn parse_v2ray_plugin_yaml(
    name: &str,
    opts: Option<&Val>,
    server: &str,
    notes: &mut Vec<Note>,
) -> Result<(Option<Table>, bool), &'static str> {
    if let Some(o) = opts
        && !matches!(o, Val::Null)
        && o.as_map().is_none()
    {
        return Err("v2ray-plugin 的 plugin-opts 必须是键值表");
    }
    let mode = match opts.and_then(|o| o.get("mode")) {
        None | Some(Val::Null) => "websocket".to_string(),
        Some(v) => {
            v.as_str().ok_or("v2ray-plugin 只支持 websocket 模式")?.trim().to_ascii_lowercase()
        }
    };
    if !matches!(mode.as_str(), "" | "websocket" | "ws") {
        return Err("v2ray-plugin 只支持 websocket 模式");
    }
    let tls = opt_bool_yaml(opts, "tls", "v2ray-plugin 的 tls 必须是布尔值")?.unwrap_or(false);
    let V2rayHeaders { host: header_host, headers } =
        read_v2ray_headers(opts.and_then(|o| o.get("headers")))?;
    let host = read_v2ray_host(opts, header_host)?;
    let path = read_v2ray_path(opts)?;
    let mux = match opts.and_then(|o| o.get("mux")) {
        None | Some(Val::Null) => true,
        Some(v) => v
            .as_bool()
            .or_else(|| v.as_u64().map(|n| n > 0))
            .ok_or("v2ray-plugin 的 mux 参数不对")?,
    };
    let upgrade = opt_bool_yaml(opts, "v2ray-http-upgrade", "v2ray-plugin 的升级开关必须是布尔值")?
        .unwrap_or(false)
        || opt_bool_yaml(
            opts,
            "v2ray-http-upgrade-fast-open",
            "v2ray-plugin 的升级开关必须是布尔值",
        )?
        .unwrap_or(false);

    let mut inner = Table::new();
    if let Some(h) = &host {
        inner.insert("host".into(), toml::Value::String(h.clone()));
    }
    if let Some(p) = path {
        inner.insert("path".into(), toml::Value::String(p));
    }
    if tls {
        let tls_tbl = build_v2ray_tls_yaml(name, opts, host.as_deref(), server, notes)?;
        inner.insert("tls".into(), toml::Value::Table(tls_tbl));
    }
    if !headers.is_empty() {
        let mut h = Table::new();
        for (k, v) in headers {
            h.insert(k, toml::Value::String(v));
        }
        inner.insert("headers".into(), toml::Value::Table(h));
    }
    inner.insert("mux".into(), toml::Value::Boolean(mux));
    if upgrade {
        inner.insert("upgrade".into(), toml::Value::Boolean(true));
    }
    let mut outer = Table::new();
    outer.insert("v2ray".into(), toml::Value::Table(inner));
    Ok((Some(outer), tls))
}

fn read_v2ray_host(
    opts: Option<&Val>,
    header_host: Option<String>,
) -> Result<Option<String>, &'static str> {
    let host = match opts.and_then(|o| o.get("host")) {
        None | Some(Val::Null) => header_host,
        Some(v) => {
            let s = v.as_str().ok_or("v2ray-plugin 的 host 格式不对")?;
            let t = s.trim();
            if t.is_empty() { header_host } else { Some(t.to_string()) }
        }
    };
    if let Some(h) = &host
        && !valid_header_value(h)
    {
        return Err("v2ray-plugin 的 host 格式不对");
    }
    Ok(host)
}

fn read_v2ray_path(opts: Option<&Val>) -> Result<Option<String>, &'static str> {
    match opts.and_then(|o| o.get("path")) {
        None | Some(Val::Null) => Ok(None),
        Some(v) => {
            let s = v.as_str().ok_or("v2ray-plugin 的 path 格式不对")?;
            let t = s.trim();
            if t.is_empty() {
                Ok(None)
            } else if valid_ws_path(t) {
                Ok(Some(t.to_string()))
            } else {
                Err("v2ray-plugin 的 path 格式不对")
            }
        }
    }
}

fn build_v2ray_tls_yaml(
    name: &str,
    opts: Option<&Val>,
    host: Option<&str>,
    server: &str,
    notes: &mut Vec<Note>,
) -> Result<Table, &'static str> {
    let skip =
        opt_bool_yaml(opts, "skip-cert-verify", "v2ray-plugin 的 skip-cert-verify 必须是布尔值")?
            .unwrap_or(false);
    let fp = match opts.and_then(|o| o.get("fingerprint")) {
        None | Some(Val::Null) => None,
        Some(v) => Some(v.as_str().ok_or("证书指纹格式不对")?),
    };
    let (sni, pin) = resolve_tls_verify(
        TlsVerifyInput {
            name,
            explicit_sni: host.map(strip_host_port),
            carry_host: None,
            server,
            skip_verify: skip,
            raw_fingerprint: fp.as_deref(),
        },
        notes,
    )?;
    let mut tls_tbl = Table::new();
    tls_tbl.insert("sni".into(), toml::Value::String(sni.clone()));
    if let Some(p) = pin {
        tls_tbl.insert("pin_sha256".into(), toml::Value::String(p));
    }
    if let Some(ech) = opts.map(|o| HideSpec::from_yaml(o, &sni)).transpose()?.flatten() {
        ech.insert(&mut tls_tbl);
    }
    Ok(tls_tbl)
}

fn opt_bool_yaml(
    opts: Option<&Val>,
    key: &str,
    err: &'static str,
) -> Result<Option<bool>, &'static str> {
    match opts.and_then(|o| o.get(key)) {
        None | Some(Val::Null) => Ok(None),
        Some(v) => v.as_bool().map(Some).ok_or(err),
    }
}

struct V2rayHeaders {
    host: Option<String>,
    headers: Vec<(String, String)>,
}

fn read_v2ray_headers(raw: Option<&Val>) -> Result<V2rayHeaders, &'static str> {
    let Some(val) = raw.filter(|v| !matches!(v, Val::Null)) else {
        return Ok(V2rayHeaders { host: None, headers: Vec::new() });
    };
    let entries = val.as_map().ok_or("v2ray-plugin 的 headers 格式不对")?;
    let mut host = None;
    let mut headers = Vec::new();
    for (k, v) in entries {
        if matches!(v, Val::Null) {
            continue;
        }
        let s = v.as_str().ok_or("v2ray-plugin 的 headers 格式不对")?;
        let trimmed = s.trim();
        if trimmed.is_empty() {
            continue;
        }
        if k.eq_ignore_ascii_case("host") {
            host = Some(trimmed.to_string());
        } else {
            if !valid_header_token(k) || !valid_header_value(trimmed) {
                return Err("v2ray-plugin 的 headers 格式不对");
            }
            headers.push((k.to_string(), trimmed.to_string()));
        }
    }
    Ok(V2rayHeaders { host, headers })
}
