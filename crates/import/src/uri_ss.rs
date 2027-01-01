//! Shadowsocks `ss://` 分享链接与 SIP003 插件参数解析。
//!
//! 管：SIP002、旧版整段 base64、AEAD-2022 明文 userinfo，以及 SIP003 插件选项转《线路设置》。
//! 不管：SIP008 JSON（见 `uri_other.rs`）和 Clash YAML（见 `line_ss.rs`）。

use model::LineDraft;
use toml::Table;

use crate::carry::{TlsVerifyInput, resolve_tls_verify};
use crate::line_ss::normalize_ss_method;
use crate::text::{decode_base64, normalize_host, percent_decode, split_host_port};
use crate::uri::{MAX_LINK_BYTES, query_get, split_uri_parts};
use crate::{ImportError, Note};

/// 解析 SIP002 和旧版整段 base64 两种 `ss://` 链接。
pub(crate) fn parse_ss_uri(body: &str, notes: &mut Vec<Note>) -> Result<LineDraft, ImportError> {
    let (main, params, name) = split_uri_parts(body, "ss");
    let main_trimmed = main.trim_end_matches('/');
    let (raw_method, password, server, port) = if let Some((userinfo, hostport)) =
        main_trimmed.rsplit_once('@')
    {
        let (method, pw) = parse_ss_userinfo(userinfo).ok_or(ImportError::Syntax { line: 1 })?;
        let (h, p) = split_host_port(hostport).ok_or(ImportError::Syntax { line: 1 })?;
        let server = normalize_host(h).ok_or(ImportError::Syntax { line: 1 })?;
        let port = p.ok_or(ImportError::Syntax { line: 1 })?;
        (method, pw, server, port)
    } else {
        let decoded = decode_base64(main_trimmed, MAX_LINK_BYTES)
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or(ImportError::Syntax { line: 1 })?;
        let (cred, hostport) = decoded.rsplit_once('@').ok_or(ImportError::Syntax { line: 1 })?;
        let (m, pw) = cred.split_once(':').ok_or(ImportError::Syntax { line: 1 })?;
        let (h, p) = split_host_port(hostport).ok_or(ImportError::Syntax { line: 1 })?;
        let server = normalize_host(h).ok_or(ImportError::Syntax { line: 1 })?;
        let port = p.ok_or(ImportError::Syntax { line: 1 })?;
        (m.to_string(), pw.to_string(), server, port)
    };

    let plugin_raw = query_get(&params, &["plugin"]);
    let (plugin_table, has_tls_plugin) = match plugin_raw {
        Some(raw) => parse_sip003_plugin(&name, raw, &server, notes)?,
        None => (None, false),
    };
    let method =
        normalize_ss_method(&raw_method, has_tls_plugin).map_err(ImportError::Unsupported)?;
    if password.is_empty() && !matches!(method, "none" | "plain") {
        return Err(ImportError::Syntax { line: 1 });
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
        no_udp: false,
        settings,
    })
}

fn parse_ss_userinfo(raw: &str) -> Option<(String, String)> {
    let decoded_pct = percent_decode(raw);
    if let Some((m, pw)) = decoded_pct.split_once(':') {
        let ml = m.trim().to_ascii_lowercase();
        let looks_like_cipher = ml.starts_with("2022-")
            || ml.starts_with("aes-")
            || ml.starts_with("chacha20")
            || ml.starts_with("xchacha20")
            || ml.starts_with("rc4")
            || matches!(ml.as_str(), "none" | "plain");
        if looks_like_cipher {
            return Some((m.to_string(), pw.to_string()));
        }
    }
    let b64 = decode_base64(&decoded_pct, 8192).or_else(|| decode_base64(raw, 8192))?;
    let text = String::from_utf8(b64).ok()?;
    let (m, pw) = text.split_once(':')?;
    Some((m.to_string(), pw.to_string()))
}

/// 解析 SIP003 格式的 `plugin` 字符串，供 `ss://` 和 SIP008 JSON 共用。
pub(crate) fn parse_sip003_plugin(
    name: &str,
    raw: &str,
    server: &str,
    notes: &mut Vec<Note>,
) -> Result<(Option<Table>, bool), ImportError> {
    let parts = split_sip003(raw);
    let Some(plugin_name) = parts.first().map(|s| s.trim().to_ascii_lowercase()) else {
        return Ok((None, false));
    };
    if plugin_name.is_empty() {
        return Ok((None, false));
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

    match plugin_name.as_str() {
        "obfs" | "obfs-local" | "simple-obfs" => {
            let mode = get("obfs").or_else(|| get("mode")).unwrap_or("http").to_ascii_lowercase();
            if !matches!(mode.as_str(), "http" | "tls") {
                return Err(ImportError::Unsupported("obfs 插件只支持 http 或 tls 模式"));
            }
            let mut inner = Table::new();
            inner.insert("mode".into(), toml::Value::String(mode));
            if let Some(h) = get("obfs-host").or_else(|| get("host")).filter(|s| !s.is_empty()) {
                inner.insert("host".into(), toml::Value::String(h.to_string()));
            }
            let mut outer = Table::new();
            outer.insert("obfs".into(), toml::Value::Table(inner));
            Ok((Some(outer), false))
        }
        "v2ray-plugin" => parse_sip003_v2ray(name, &kvs, server, notes),
        _ => Err(ImportError::Unsupported("不支持这种 Shadowsocks 插件")),
    }
}

fn parse_sip003_v2ray(
    name: &str,
    kvs: &[(String, String)],
    server: &str,
    notes: &mut Vec<Note>,
) -> Result<(Option<Table>, bool), ImportError> {
    let get = |key: &str| kvs.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.as_str());
    let mode = get("mode").unwrap_or("websocket").trim().to_ascii_lowercase();
    if !matches!(mode.as_str(), "" | "websocket" | "ws") {
        return Err(ImportError::Unsupported("v2ray-plugin 只支持 websocket 模式"));
    }
    let tls = match get("tls") {
        None => false,
        Some(v) => {
            parse_sip003_bool(v).ok_or(ImportError::Unsupported("v2ray-plugin 的 tls 参数不对"))?
        }
    };
    let host = get("host").map(str::trim).filter(|s| !s.is_empty());
    if let Some(h) = host
        && !valid_header_value(h)
    {
        return Err(ImportError::Unsupported("v2ray-plugin 的 host 格式不对"));
    }
    let path = get("path").map(str::trim).filter(|s| !s.is_empty());
    if let Some(p) = path
        && !valid_ws_path(p)
    {
        return Err(ImportError::Unsupported("v2ray-plugin 的 path 格式不对"));
    }
    let mux = match get("mux") {
        None => true,
        Some(v) => {
            parse_sip003_mux(v).ok_or(ImportError::Unsupported("v2ray-plugin 的 mux 参数不对"))?
        }
    };
    let upgrade = opt_sip003_bool(get("v2ray-http-upgrade"), "v2ray-plugin 的升级开关参数不对")?
        || opt_sip003_bool(get("v2ray-http-upgrade-fast-open"), "v2ray-plugin 的升级开关参数不对")?;

    let mut inner = Table::new();
    if let Some(h) = host {
        inner.insert("host".into(), toml::Value::String(h.to_string()));
    }
    if let Some(p) = path {
        inner.insert("path".into(), toml::Value::String(p.to_string()));
    }
    if tls {
        let tls_tbl = build_sip003_v2ray_tls(name, kvs, host, server, notes)?;
        inner.insert("tls".into(), toml::Value::Table(tls_tbl));
    }
    inner.insert("mux".into(), toml::Value::Boolean(mux));
    if upgrade {
        inner.insert("upgrade".into(), toml::Value::Boolean(true));
    }
    let mut outer = Table::new();
    outer.insert("v2ray".into(), toml::Value::Table(inner));
    Ok((Some(outer), tls))
}

fn build_sip003_v2ray_tls(
    name: &str,
    kvs: &[(String, String)],
    host: Option<&str>,
    server: &str,
    notes: &mut Vec<Note>,
) -> Result<Table, ImportError> {
    let get = |key: &str| kvs.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.as_str());
    let skip = opt_sip003_bool(
        get("skip-cert-verify").or_else(|| get("insecure")),
        "v2ray-plugin 的 skip-cert-verify 参数不对",
    )?;
    let fp = get("fingerprint").or_else(|| get("pinsha256"));
    let (sni, pin) = resolve_tls_verify(
        TlsVerifyInput {
            name,
            explicit_sni: host.map(strip_host_port),
            carry_host: None,
            server,
            skip_verify: skip,
            raw_fingerprint: fp,
        },
        notes,
    )
    .map_err(ImportError::Unsupported)?;
    let mut tls_tbl = Table::new();
    tls_tbl.insert("sni".into(), toml::Value::String(sni));
    if let Some(p) = pin {
        tls_tbl.insert("pin_sha256".into(), toml::Value::String(p));
    }
    Ok(tls_tbl)
}

/// 校验 HTTP 请求头名（RFC 9110 第 5.6.2 节 tchar）。
pub(crate) fn valid_header_token(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// 校验 HTTP 请求头值：不许带换行或控制字符。
pub(crate) fn valid_header_value(text: &str) -> bool {
    text.bytes().all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
}

/// 校验 WebSocket/HTTPUpgrade 路径：必须以 `/` 开头，不许带空白或控制字符。
pub(crate) fn valid_ws_path(text: &str) -> bool {
    text.starts_with('/') && text.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// `Host` 头可能带 `:端口`，拿去做 TLS SNI 核对前剥掉端口。
pub(crate) fn strip_host_port(host: &str) -> &str {
    split_host_port(host).map_or(host, |(h, _)| h)
}

fn parse_sip003_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn opt_sip003_bool(raw: Option<&str>, err: &'static str) -> Result<bool, ImportError> {
    match raw {
        None => Ok(false),
        Some(v) => parse_sip003_bool(v).ok_or(ImportError::Unsupported(err)),
    }
}

fn parse_sip003_mux(raw: &str) -> Option<bool> {
    parse_sip003_bool(raw).or_else(|| raw.trim().parse::<u64>().ok().map(|n| n > 0))
}

/// 按 SIP003 转义规矩用未转义的 `;` 分割插件参数。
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
