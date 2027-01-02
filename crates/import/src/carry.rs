//! 线路加密层（`secure`）、传输层（`carry`）与证书核对策略。
//!
//! 管：`skip-cert-verify` 改写为严格核对或指纹固定、`client-fingerprint` 忽略提示、
//! `secure` 和 `carry` 表结构拼装，以及从 Clash YAML 提取加密/传输配置。
//! 不管：具体协议的外层解析（见 `line.rs`、`line_other.rs`、`uri.rs`）。

use std::borrow::Cow;

use toml::Table;

use crate::hide::HideSpec;
use crate::keys::is_written;
use crate::text::{
    is_domain_host, is_utls_name, normalize_host, normalize_key32_url, normalize_short_id,
    parse_pin_sha256,
};
use crate::yaml::Val;
use crate::{Level, Note, Place};

/// 加密层中间结构，供 YAML 和分享链接共用。
pub(crate) enum SecureSpec {
    Tls { sni: String, alpn: Vec<String>, pin_sha256: Option<String>, ech: Option<HideSpec> },
    Reality { sni: String, public_key: String, short_id: String },
}

/// 传输层中间结构，供 YAML 和分享链接共用。
pub(crate) enum CarrySpec {
    Ws {
        path: Option<String>,
        host: Option<String>,
        headers: Vec<(String, String)>,
        early: Option<u32>,
        early_header: Option<String>,
    },
    HttpUpgrade {
        path: Option<String>,
        host: Option<String>,
        headers: Vec<(String, String)>,
    },
    Grpc {
        service: String,
    },
    H2 {
        path: Option<String>,
        host: Vec<String>,
    },
    Http {
        method: Option<String>,
        path: Vec<String>,
        host: Vec<String>,
        headers: Vec<(String, String)>,
    },
    Xhttp {
        path: Option<String>,
        host: Option<String>,
        mode: Option<String>,
        headers: Vec<(String, String)>,
    },
}

/// 证书核对的输入参数。
pub(crate) struct TlsVerifyInput<'a> {
    pub name: &'a str,
    pub explicit_sni: Option<&'a str>,
    pub carry_host: Option<&'a str>,
    pub server: &'a str,
    pub skip_verify: bool,
    pub raw_fingerprint: Option<&'a str>,
}

/// 把 `SecureSpec` 写进 `settings` 的 `secure` 字段，完全对齐《线路设置》。
pub(crate) fn insert_secure(settings: &mut Table, spec: SecureSpec) {
    let mut outer = Table::new();
    match spec {
        SecureSpec::Tls { sni, alpn, pin_sha256, ech } => {
            let mut t = Table::new();
            t.insert("sni".into(), toml::Value::String(sni));
            insert_str_list(&mut t, "alpn", alpn);
            insert_opt_str(&mut t, "pin_sha256", pin_sha256);
            if let Some(ech) = ech {
                ech.insert(&mut t);
            }
            outer.insert("tls".into(), toml::Value::Table(t));
        }
        SecureSpec::Reality { sni, public_key, short_id } => {
            let mut t = Table::new();
            t.insert("sni".into(), toml::Value::String(sni));
            t.insert("public_key".into(), toml::Value::String(public_key));
            if !short_id.is_empty() {
                t.insert("short_id".into(), toml::Value::String(short_id));
            }
            outer.insert("reality".into(), toml::Value::Table(t));
        }
    }
    settings.insert("secure".into(), toml::Value::Table(outer));
}

/// 把 `CarrySpec` 写进 `settings` 的 `carry` 字段，完全对齐《线路设置》。
pub(crate) fn insert_carry(settings: &mut Table, spec: CarrySpec) {
    let mut outer = Table::new();
    let (key, table) = match spec {
        CarrySpec::Ws { path, host, headers, early, early_header } => {
            let mut t = Table::new();
            insert_opt_str(&mut t, "path", path);
            insert_opt_str(&mut t, "host", host);
            insert_headers(&mut t, headers);
            if let Some(e) = early.filter(|n| *n > 0) {
                t.insert("early".into(), toml::Value::Integer(i64::from(e)));
                insert_opt_str(&mut t, "early_header", early_header.filter(|s| !s.is_empty()));
            }
            ("ws", t)
        }
        CarrySpec::HttpUpgrade { path, host, headers } => {
            let mut t = Table::new();
            insert_opt_str(&mut t, "path", path);
            insert_opt_str(&mut t, "host", host);
            insert_headers(&mut t, headers);
            ("http_upgrade", t)
        }
        CarrySpec::Grpc { service } => {
            let mut t = Table::new();
            t.insert("service".into(), toml::Value::String(service));
            ("grpc", t)
        }
        CarrySpec::H2 { path, host } => {
            let mut t = Table::new();
            insert_opt_str(&mut t, "path", path);
            insert_str_list(&mut t, "host", host);
            ("h2", t)
        }
        CarrySpec::Http { method, path, host, headers } => {
            let mut t = Table::new();
            insert_opt_str(&mut t, "method", method);
            insert_str_list(&mut t, "path", path);
            insert_str_list(&mut t, "host", host);
            insert_headers(&mut t, headers);
            ("http", t)
        }
        CarrySpec::Xhttp { path, host, mode, headers } => {
            let mut t = Table::new();
            insert_opt_str(&mut t, "path", path);
            insert_opt_str(&mut t, "host", host);
            insert_opt_str(&mut t, "mode", mode);
            insert_headers(&mut t, headers);
            ("xhttp", t)
        }
    };
    outer.insert(key.into(), toml::Value::Table(table));
    settings.insert("carry".into(), toml::Value::Table(outer));
}

fn insert_opt_str(table: &mut Table, key: &str, value: Option<String>) {
    if let Some(v) = value {
        table.insert(key.into(), toml::Value::String(v));
    }
}

fn insert_str_list(table: &mut Table, key: &str, list: Vec<String>) {
    if !list.is_empty() {
        table.insert(
            key.into(),
            toml::Value::Array(list.into_iter().map(toml::Value::String).collect()),
        );
    }
}

fn insert_headers(table: &mut Table, headers: Vec<(String, String)>) {
    if headers.is_empty() {
        return;
    }
    let mut h = Table::new();
    for (k, v) in headers {
        h.insert(k, toml::Value::String(v));
    }
    table.insert("headers".into(), toml::Value::Table(h));
}

/// 检查 `client-fingerprint`，不是 `chrome` 时记一条 `Ignored`。
pub(crate) fn note_client_fp(name: &str, fp: Option<&str>, notes: &mut Vec<Note>) {
    let Some(raw) = fp.map(str::trim).filter(|s| !s.is_empty()) else { return };
    if !raw.eq_ignore_ascii_case("chrome") {
        notes.push(Note {
            place: Place::Line,
            name: name.into(),
            level: Level::Ignored,
            why: "握手固定模拟 Chrome，已忽略订阅指定的浏览器指纹".into(),
        });
    }
}

/// 统一处理证书核对与 `skip-cert-verify` 策略，绝不放行不核对证书的配置。
pub(crate) fn resolve_tls_verify(
    input: TlsVerifyInput<'_>,
    notes: &mut Vec<Note>,
) -> Result<(String, Option<String>), &'static str> {
    let mut pin = None;
    if let Some(fp) = input.raw_fingerprint.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(hex64) = parse_pin_sha256(fp) {
            pin = Some(hex64);
        } else if is_utls_name(fp) {
            note_client_fp(input.name, Some(fp), notes);
        } else {
            return Err("证书指纹格式不对");
        }
    }

    let chosen = pick_sni(input.explicit_sni, input.carry_host, input.server)?;

    // 照样核对，这里不提醒：很多订阅都写着“不核对”，证书其实是好的。真连不上时会说是证书的事。
    if input.skip_verify && pin.is_none() && !is_domain_host(&chosen) {
        return Err("订阅要求不核对证书，又没有提供可核对的域名或证书指纹，已跳过");
    }
    Ok((chosen, pin))
}

/// 握手时写哪个网站名。写了又读不懂的不用别的代替：换成服务器自己的名字，就露出来了。
pub(crate) fn pick_sni(
    explicit: Option<&str>,
    carry_host: Option<&str>,
    server: &str,
) -> Result<String, &'static str> {
    if let Some(s) = explicit.filter(|s| !s.trim().is_empty()) {
        return normalize_host(s).ok_or("网站名（sni）写得不对，已跳过");
    }
    if !is_domain_host(server)
        && let Some(h) = carry_host.filter(|h| is_domain_host(h)).and_then(normalize_host)
    {
        return Ok(h);
    }
    normalize_host(server).ok_or("缺少可核对的服务器域名")
}

/// 配置里写的网站名。两个键都认，用写了东西的那个。
pub(crate) fn read_sni<'a>(
    val: &'a Val,
    keys: [&str; 2],
) -> Result<Option<Cow<'a, str>>, &'static str> {
    for key in keys {
        if let Some(name) = val.text(key).map_err(|()| "网站名（sni）写得不对，已跳过")?
        {
            return Ok(Some(name));
        }
    }
    Ok(None)
}

/// 从 WebSocket 路径里剥离 Xray/v2rayN 风格的 `?ed=2048`。
pub(crate) fn extract_ws_early_data(
    raw_path: &str,
    explicit_early: Option<u32>,
    explicit_header: Option<String>,
) -> (String, Option<u32>, Option<String>) {
    if explicit_early.is_some() {
        return (raw_path.to_string(), explicit_early, explicit_header);
    }
    let Some((base, query)) = raw_path.split_once('?') else {
        return (raw_path.to_string(), None, explicit_header);
    };
    let mut kept = Vec::new();
    let mut found_ed = None;
    for part in query.split('&') {
        if let Some(v) = part.strip_prefix("ed=")
            && let Ok(n) = v.parse::<u32>()
            && n > 0
        {
            found_ed = Some(n);
            continue;
        }
        if !part.is_empty() {
            kept.push(part);
        }
    }
    if let Some(n) = found_ed {
        let clean_path =
            if kept.is_empty() { base.to_string() } else { format!("{base}?{}", kept.join("&")) };
        let header = explicit_header.or_else(|| Some("Sec-WebSocket-Protocol".to_string()));
        (clean_path, Some(n), header)
    } else {
        (raw_path.to_string(), None, explicit_header)
    }
}

/// 读取 YAML 里的 `tls` / `reality-opts` 配置。`always_tls` 为真时（Trojan）默认启用 TLS。
pub(crate) fn parse_secure_yaml(
    name: &str,
    val: &Val,
    server: &str,
    carry_host: Option<&str>,
    always_tls: bool,
    notes: &mut Vec<Note>,
) -> Result<Option<SecureSpec>, &'static str> {
    let explicit_sni = read_sni(val, ["servername", "sni"])?;
    if let Some(ro) = val.get("reality-opts").filter(|v| is_written(v)) {
        if ro.as_map().is_none() {
            return Err("reality-opts 写得读不懂，已跳过");
        }
        let raw_pk =
            ro.get("public-key").and_then(Val::as_non_empty).ok_or("REALITY 缺少 public-key")?;
        let public_key = normalize_key32_url(&raw_pk).ok_or("REALITY 的 public-key 格式不对")?;
        let raw_sid = ro.get("short-id").and_then(Val::as_str).unwrap_or_default();
        let short_id = normalize_short_id(&raw_sid).ok_or("REALITY 的 short-id 格式不对")?;
        let sni = pick_sni(explicit_sni.as_deref(), carry_host, server)?;
        return Ok(Some(SecureSpec::Reality { sni, public_key, short_id }));
    }

    // 读不懂的当成没开，就整条不加密了。
    let tls_on = always_tls || val.switch("tls").map_err(|()| "tls 写得读不懂，已跳过")?;
    if !tls_on {
        return Ok(None);
    }
    let skip_verify = val.get("skip-cert-verify").and_then(Val::as_bool) == Some(true);
    let raw_fp = val.get("fingerprint").and_then(Val::as_str);
    let (sni, pin_sha256) = resolve_tls_verify(
        TlsVerifyInput {
            name,
            explicit_sni: explicit_sni.as_deref(),
            carry_host,
            server,
            skip_verify,
            raw_fingerprint: raw_fp.as_deref(),
        },
        notes,
    )?;
    let alpn = val.get("alpn").and_then(Val::as_str_list).unwrap_or_default();
    let ech = HideSpec::from_yaml(val, &sni)?;
    Ok(Some(SecureSpec::Tls { sni, alpn, pin_sha256, ech }))
}

/// 读取 Clash YAML 里的传输层配置，并顺带返回提取出的 `host` 方便无 SNI 时兜底。
pub(crate) fn parse_carry_yaml(
    val: &Val,
) -> Result<(Option<CarrySpec>, Option<String>), &'static str> {
    let net = val
        .get("network")
        .and_then(Val::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    match net.as_str() {
        "" | "tcp" => Ok((None, None)),
        "ws" => parse_ws_yaml(val),
        "httpupgrade" | "http-upgrade" => parse_http_upgrade_yaml(val),
        "grpc" => parse_grpc_yaml(val),
        "h2" => parse_h2_yaml(val),
        "http" => parse_http_yaml(val),
        "xhttp" | "splithttp" => parse_xhttp_yaml(val),
        _ => Err("不支持这种传输方式"),
    }
}

fn parse_ws_yaml(val: &Val) -> Result<(Option<CarrySpec>, Option<String>), &'static str> {
    let opts = val.get("ws-opts");
    let raw_path = opts
        .and_then(|o| o.get("path"))
        .or_else(|| val.get("ws-path"))
        .and_then(Val::as_non_empty)
        .map(|s| s.into_owned());
    let raw_headers = opts.and_then(|o| o.get("headers")).or_else(|| val.get("ws-headers"));
    let (host, headers) = split_headers_host(raw_headers);

    if opts.and_then(|o| o.get("v2ray-http-upgrade")).and_then(Val::as_bool) == Some(true) {
        return Ok((
            Some(CarrySpec::HttpUpgrade { path: raw_path, host: host.clone(), headers }),
            host,
        ));
    }

    let explicit_early = opts.and_then(|o| o.get("max-early-data")).and_then(Val::as_u32);
    let explicit_header = opts
        .and_then(|o| o.get("early-data-header-name"))
        .and_then(Val::as_non_empty)
        .map(|s| s.into_owned());
    let (path, early, early_header) = match raw_path {
        Some(p) => {
            let (cp, e, eh) = extract_ws_early_data(&p, explicit_early, explicit_header);
            (Some(cp), e, eh)
        }
        None => (None, explicit_early, explicit_header),
    };
    Ok((Some(CarrySpec::Ws { path, host: host.clone(), headers, early, early_header }), host))
}

fn parse_http_upgrade_yaml(val: &Val) -> Result<(Option<CarrySpec>, Option<String>), &'static str> {
    let opts = val.get_any(&["httpupgrade-opts", "ws-opts"]);
    let path = opts.and_then(|o| o.get("path")).and_then(Val::as_non_empty).map(|s| s.into_owned());
    let (mut host, headers) = split_headers_host(opts.and_then(|o| o.get("headers")));
    if host.is_none() {
        host = opts.and_then(|o| o.get("host")).and_then(Val::as_non_empty).map(|s| s.into_owned());
    }
    Ok((Some(CarrySpec::HttpUpgrade { path, host: host.clone(), headers }), host))
}

fn parse_grpc_yaml(val: &Val) -> Result<(Option<CarrySpec>, Option<String>), &'static str> {
    let opts = val.get("grpc-opts");
    let service = opts
        .and_then(|o| o.get_any(&["grpc-service-name", "service-name", "serviceName"]))
        .and_then(Val::as_str)
        .map(|s| s.into_owned())
        .unwrap_or_default();
    Ok((Some(CarrySpec::Grpc { service }), None))
}

fn parse_h2_yaml(val: &Val) -> Result<(Option<CarrySpec>, Option<String>), &'static str> {
    let opts = val.get("h2-opts");
    let path = opts.and_then(|o| o.get("path")).and_then(Val::as_non_empty).map(|s| s.into_owned());
    let host = opts.and_then(|o| o.get("host")).and_then(Val::as_str_list).unwrap_or_default();
    let first = host.first().cloned();
    Ok((Some(CarrySpec::H2 { path, host }), first))
}

fn parse_http_yaml(val: &Val) -> Result<(Option<CarrySpec>, Option<String>), &'static str> {
    let opts = val.get("http-opts");
    let method =
        opts.and_then(|o| o.get("method")).and_then(Val::as_non_empty).map(|s| s.into_owned());
    let path = opts.and_then(|o| o.get("path")).and_then(Val::as_str_list).unwrap_or_default();
    let mut host = Vec::new();
    let mut headers = Vec::new();
    if let Some(entries) = opts.and_then(|o| o.get("headers")).and_then(Val::as_map) {
        for (k, v) in entries {
            if k.eq_ignore_ascii_case("host") {
                if let Some(list) = v.as_str_list() {
                    host.extend(list);
                }
            } else if let Some(list) = v.as_str_list()
                && !list.is_empty()
            {
                headers.push((k.to_string(), list.join(", ")));
            }
        }
    }
    let first = host.first().cloned();
    Ok((Some(CarrySpec::Http { method, path, host, headers }), first))
}

fn parse_xhttp_yaml(val: &Val) -> Result<(Option<CarrySpec>, Option<String>), &'static str> {
    let opts = val.get_any(&["xhttp-opts", "splithttp-opts"]);
    let path = opts.and_then(|o| o.get("path")).and_then(Val::as_non_empty).map(|s| s.into_owned());
    let mode = opts.and_then(|o| o.get("mode")).and_then(Val::as_non_empty).map(|s| s.into_owned());
    let (mut host, headers) = split_headers_host(opts.and_then(|o| o.get("headers")));
    if host.is_none() {
        host = opts.and_then(|o| o.get("host")).and_then(Val::as_non_empty).map(|s| s.into_owned());
    }
    Ok((Some(CarrySpec::Xhttp { path, host: host.clone(), mode, headers }), host))
}

fn split_headers_host(raw: Option<&Val>) -> (Option<String>, Vec<(String, String)>) {
    let mut host = None;
    let mut headers = Vec::new();
    let Some(entries) = raw.and_then(Val::as_map) else { return (host, headers) };
    for (k, v) in entries {
        let Some(val_str) = v.as_non_empty() else { continue };
        if k.eq_ignore_ascii_case("host") {
            host = Some(val_str.into_owned());
        } else {
            headers.push((k.to_string(), val_str.into_owned()));
        }
    }
    (host, headers)
}
