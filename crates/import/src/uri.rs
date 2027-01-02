//! 分享链接解析入口，以及 `vmess://`、`vless://`、`trojan://` 实现。
//!
//! 管：按协议头分发单条分享链接，解析 VMess / VLESS / Trojan 链接及其加密与传输参数。
//! 不管：`ss://`（见 `uri_ss.rs`）、Hysteria2 / Naive / WireGuard / SIP008（见 `uri_other.rs`）。

use model::LineDraft;
use toml::Table;

use crate::carry::{
    CarrySpec, SecureSpec, TlsVerifyInput, extract_ws_early_data, insert_carry, insert_secure,
    note_client_fp, pick_sni, resolve_tls_verify,
};
use crate::hide::{HideSpec, UNUSED, is_done, link_asks};
use crate::keys::{is_written, looks_like_a_way};
use crate::line::{normalize_vmess_cipher, parse_vless_flow};
use crate::text::{
    clean_name, decode_base64, normalize_host, normalize_key32_url, normalize_short_id,
    parse_query, parse_uuid, percent_decode, split_host_port, strip_bom,
};
use crate::uri_other::{parse_hy2_uri, parse_naive_uri, parse_wg_uri};
use crate::uri_ss::parse_ss_uri;
use crate::yaml::{Val, parse_json, read_switch};
use crate::{ImportError, Note};

/// 单条分享链接的最大字节数，防止超长输入占过多内存。
pub(crate) const MAX_LINK_BYTES: usize = 1 << 20;

/// 读一条分享链接，按协议头分发。
pub(crate) fn parse_link(text: &str) -> Result<(LineDraft, Vec<Note>), ImportError> {
    if text.len() > MAX_LINK_BYTES {
        return Err(ImportError::TooBig);
    }
    let trimmed = strip_bom(text).trim();
    if trimmed.is_empty() {
        return Err(ImportError::Unknown);
    }
    let (scheme_raw, body) = trimmed.split_once("://").ok_or(ImportError::Unknown)?;
    let mut notes = Vec::new();
    if scheme_raw.eq_ignore_ascii_case("2simple") {
        let line = crate::share::two_simple(body, &mut notes);
        return line.map(|line| (line, notes)).ok_or(ImportError::Syntax { line: 1 });
    }
    if !is_valid_scheme(scheme_raw) {
        return Err(ImportError::Unknown);
    }
    let scheme = scheme_raw.to_ascii_lowercase();
    let line = match scheme.as_str() {
        "ss" => parse_ss_uri(body, &mut notes)?,
        "vmess" => parse_vmess_uri(body, &mut notes)?,
        "vless" => parse_vless_uri(body, &mut notes)?,
        "trojan" | "trojan-go" => parse_trojan_uri(body, &mut notes)?,
        "hysteria2" | "hy2" => parse_hy2_uri(body, &mut notes)?,
        "naive+https" => parse_naive_uri(body, false, &mut notes)?,
        "naive+quic" => parse_naive_uri(body, true, &mut notes)?,
        "wireguard" | "wg" => parse_wg_uri(body, &mut notes)?,
        "ssr" => return Err(ImportError::Unsupported("不支持 ssr 协议")),
        "tuic" => return Err(ImportError::Unsupported("不支持 tuic 协议")),
        "hysteria" => return Err(ImportError::Unsupported("不支持旧版 hysteria 协议")),
        "anytls" => return Err(ImportError::Unsupported("不支持 anytls 协议")),
        "snell" => return Err(ImportError::Unsupported("不支持 snell 协议")),
        "socks" | "socks5" | "socks5h" | "http" | "https" => {
            crate::share::plain(&scheme, body, &mut notes)?
        }
        _ => return Err(ImportError::Unknown),
    };
    for (key, value) in special_params(body) {
        if !link_asks(&key, &value) {
            return Err(ImportError::Unsupported("链接里有一项像是要改走法，可是不认识，已跳过"));
        }
        if !is_done(&line) {
            return Err(ImportError::Unsupported(UNUSED));
        }
    }
    Ok((line, notes))
}

/// 链接里要隐藏网站名的，和不认识、又像是要改走法的那几项。写在问号后面、插件里、
/// 整段 base64 的 JSON 里的都算。
pub(crate) fn special_params(body: &str) -> Vec<(String, String)> {
    let mut all = split_uri_parts(body, "").1;
    let plugin = query_get(&all, &["plugin"]).unwrap_or_default().to_owned();
    all.extend(plugin.split(';').filter_map(|p| {
        p.split_once('=').map(|(key, value)| (key.trim().to_owned(), value.trim().to_owned()))
    }));
    let whole = body.split('#').next().and_then(|b| decode_base64(b.trim(), MAX_LINK_BYTES));
    let json = whole.and_then(|t| String::from_utf8(t).ok()).and_then(|t| parse_json(&t).ok());
    for (key, value) in json.as_ref().and_then(Val::as_map).unwrap_or_default() {
        all.extend(value.as_str().map(|value| (key.to_string(), value.into_owned())));
    }
    let way = |key: &str, value: &str| {
        let known = key.eq_ignore_ascii_case("sni");
        !known && looks_like_a_way(key) && is_written(&Val::Str(value.into()))
    };
    all.retain(|(key, value)| link_asks(key, value) || way(key, value));
    all
}

/// 合法的 RFC 3986 scheme 字符：首字符为字母，其余为字母、数字、`+`、`-`、`.`。
pub(crate) fn is_valid_scheme(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else { return false };
    first.is_ascii_alphabetic()
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// 拆出 `#` 后的名字，以及 `?` 后的查询参数。
pub(crate) fn split_uri_parts<'a>(
    body: &'a str,
    default_name: &str,
) -> (&'a str, Vec<(String, String)>, String) {
    let (before_frag, frag) = body.split_once('#').map_or((body, None), |(a, b)| (a, Some(b)));
    let name = frag
        .map(|f| clean_name(&percent_decode(f)))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_name.to_string());
    let (main, query) = before_frag.split_once('?').map_or((before_frag, ""), |(a, b)| (a, b));
    (main, parse_query(query), name)
}

pub(crate) fn query_get<'a>(params: &'a [(String, String)], keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some((_, v)) = params.iter().rev().find(|(k, _)| k.eq_ignore_ascii_case(key)) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

pub(crate) fn query_bool(params: &[(String, String)], keys: &[&str]) -> bool {
    query_get(params, keys)
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
}

fn parse_vmess_uri(body: &str, notes: &mut Vec<Note>) -> Result<LineDraft, ImportError> {
    let (before_frag, frag) = body.split_once('#').map_or((body, None), |(a, b)| (a, Some(b)));
    if let Some(decoded) = decode_base64(before_frag.trim(), MAX_LINK_BYTES)
        && let Ok(json_text) = String::from_utf8(decoded)
        && json_text.trim_start().starts_with('{')
    {
        return parse_vmess_v2rayn_json(&json_text, frag, notes);
    }
    if before_frag.contains('@') {
        return parse_vmess_std_uri(body, notes);
    }
    Err(ImportError::Syntax { line: 1 })
}

fn parse_vmess_v2rayn_json(
    json_text: &str,
    frag: Option<&str>,
    notes: &mut Vec<Note>,
) -> Result<LineDraft, ImportError> {
    let val = parse_json(json_text)?;
    let raw_name = val
        .get("ps")
        .and_then(Val::as_non_empty)
        .map(|s| clean_name(&s))
        .filter(|s| !s.is_empty())
        .or_else(|| frag.map(|f| clean_name(&percent_decode(f))).filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "vmess".to_string());

    let raw_server =
        val.get("add").and_then(Val::as_non_empty).ok_or(ImportError::Syntax { line: 1 })?;
    let server = normalize_host(&raw_server).ok_or(ImportError::Syntax { line: 1 })?;
    let port = val
        .get("port")
        .and_then(Val::as_u16)
        .filter(|p| *p > 0)
        .ok_or(ImportError::Syntax { line: 1 })?;
    let raw_uuid =
        val.get("id").and_then(Val::as_non_empty).ok_or(ImportError::Syntax { line: 1 })?;
    let uuid = parse_uuid(&raw_uuid).ok_or(ImportError::Syntax { line: 1 })?;

    let aid = val.get("aid").and_then(Val::as_u64).unwrap_or(0);
    if aid != 0 {
        return Err(ImportError::Unsupported(
            "VMess 的 alterId 不为 0，属于已经淘汰、不安全的旧写法",
        ));
    }
    let cipher = normalize_vmess_cipher(val.get("scy").and_then(Val::as_str).as_deref())
        .map_err(ImportError::Unsupported)?;
    note_client_fp(&raw_name, val.get("fp").and_then(Val::as_str).as_deref(), notes);

    let net = val.get("net").and_then(Val::as_str).unwrap_or_default().to_ascii_lowercase();
    let hdr_type = val.get("type").and_then(Val::as_str).unwrap_or_default().to_ascii_lowercase();
    let host_raw = val.get("host").and_then(Val::as_non_empty).map(|s| s.into_owned());
    let path_raw = val.get("path").and_then(Val::as_non_empty).map(|s| s.into_owned());
    let (carry, carry_host) = build_uri_carry(
        &net,
        &hdr_type,
        host_raw.as_deref(),
        path_raw.as_deref(),
        path_raw.as_deref(),
        None,
        None,
    )?;

    let secure = parse_vmess_json_tls(&raw_name, &val, &server, carry_host.as_deref(), notes)?;
    let mut settings = Table::new();
    settings.insert("uuid".into(), toml::Value::String(uuid));
    settings.insert("cipher".into(), toml::Value::String(cipher.into()));
    if let Some(s) = secure {
        insert_secure(&mut settings, s);
    }
    if let Some(c) = carry {
        insert_carry(&mut settings, c);
    }
    Ok(LineDraft {
        name: raw_name.into(),
        kind: "vmess".into(),
        server: server.into(),
        port,
        via: None,
        udp_via: None,
        no_udp: false,
        settings,
    })
}

fn parse_vmess_json_tls(
    name: &str,
    val: &Val,
    server: &str,
    carry_host: Option<&str>,
    notes: &mut Vec<Note>,
) -> Result<Option<SecureSpec>, ImportError> {
    let tls_str = val.get("tls").and_then(Val::as_str).unwrap_or_default();
    match tls_str.trim().to_ascii_lowercase().as_str() {
        "tls" => {}
        "" | "none" => return Ok(None),
        other => match read_switch(other) {
            Some(true) => {}
            Some(false) => return Ok(None),
            // 读不懂的当成没开，就整条不加密了。
            None => return Err(ImportError::Unsupported("不支持这种加密层类型")),
        },
    }
    let sni = val.get("sni").and_then(Val::as_non_empty);
    let skip =
        val.get_any(&["skip-cert-verify", "allowInsecure", "insecure"]).and_then(Val::as_bool)
            == Some(true);
    let fp = val.get_any(&["pinSHA256", "pcs"]).and_then(Val::as_str);
    let (sni_out, pin) = resolve_tls_verify(
        TlsVerifyInput {
            name,
            explicit_sni: sni.as_deref(),
            carry_host,
            server,
            skip_verify: skip,
            raw_fingerprint: fp.as_deref(),
        },
        notes,
    )
    .map_err(ImportError::Unsupported)?;
    let alpn = split_csv(val.get("alpn").and_then(Val::as_str).as_deref());
    let ech = val.get("ech").and_then(Val::as_str);
    let ech = HideSpec::from_link(ech.as_deref(), &sni_out).map_err(ImportError::Unsupported)?;
    Ok(Some(SecureSpec::Tls { sni: sni_out, alpn, pin_sha256: pin, ech }))
}

fn parse_vmess_std_uri(body: &str, notes: &mut Vec<Note>) -> Result<LineDraft, ImportError> {
    let (main, params, name) = split_uri_parts(body, "vmess");
    let (user, hostport) =
        main.trim_end_matches('/').rsplit_once('@').ok_or(ImportError::Syntax { line: 1 })?;
    let uuid = parse_uuid(&percent_decode(user)).ok_or(ImportError::Syntax { line: 1 })?;
    let (h, p) = split_host_port(hostport).ok_or(ImportError::Syntax { line: 1 })?;
    let server = normalize_host(h).ok_or(ImportError::Syntax { line: 1 })?;
    let port = p.ok_or(ImportError::Syntax { line: 1 })?;
    let cipher = normalize_vmess_cipher(query_get(&params, &["encryption", "scy"]))
        .map_err(ImportError::Unsupported)?;
    note_client_fp(&name, query_get(&params, &["fp"]), notes);
    let (carry, carry_host) = parse_uri_carry_from_params(&params)?;
    let secure = parse_uri_secure(&name, &params, &server, carry_host.as_deref(), false, notes)?;

    let mut settings = Table::new();
    settings.insert("uuid".into(), toml::Value::String(uuid));
    settings.insert("cipher".into(), toml::Value::String(cipher.into()));
    if let Some(s) = secure {
        insert_secure(&mut settings, s);
    }
    if let Some(c) = carry {
        insert_carry(&mut settings, c);
    }
    Ok(LineDraft {
        name: name.into(),
        kind: "vmess".into(),
        server: server.into(),
        port,
        via: None,
        udp_via: None,
        no_udp: false,
        settings,
    })
}

fn parse_vless_uri(body: &str, notes: &mut Vec<Note>) -> Result<LineDraft, ImportError> {
    let (main, params, name) = split_uri_parts(body, "vless");
    let (user, hostport) =
        main.trim_end_matches('/').rsplit_once('@').ok_or(ImportError::Syntax { line: 1 })?;
    let uuid = parse_uuid(&percent_decode(user)).ok_or(ImportError::Syntax { line: 1 })?;
    let (h, p) = split_host_port(hostport).ok_or(ImportError::Syntax { line: 1 })?;
    let server = normalize_host(h).ok_or(ImportError::Syntax { line: 1 })?;
    let port = p.ok_or(ImportError::Syntax { line: 1 })?;

    if let Some(enc) = query_get(&params, &["encryption"])
        && !enc.eq_ignore_ascii_case("none")
    {
        return Err(ImportError::Unsupported("不支持非空的 VLESS 加密参数"));
    }
    note_client_fp(&name, query_get(&params, &["fp"]), notes);
    let flow = parse_vless_flow(&name, query_get(&params, &["flow"]), notes)
        .map_err(ImportError::Unsupported)?;
    let (carry, carry_host) = parse_uri_carry_from_params(&params)?;
    if flow.is_some() && carry.is_some() {
        return Err(ImportError::Unsupported("xtls-rprx-vision 不能与额外的传输方式同时使用"));
    }
    let secure = parse_uri_secure(&name, &params, &server, carry_host.as_deref(), false, notes)?;

    let mut settings = Table::new();
    settings.insert("uuid".into(), toml::Value::String(uuid));
    if let Some(f) = flow {
        settings.insert("flow".into(), toml::Value::String(f));
    }
    if let Some(s) = secure {
        insert_secure(&mut settings, s);
    }
    if let Some(c) = carry {
        insert_carry(&mut settings, c);
    }
    Ok(LineDraft {
        name: name.into(),
        kind: "vless".into(),
        server: server.into(),
        port,
        via: None,
        udp_via: None,
        no_udp: false,
        settings,
    })
}

fn parse_trojan_uri(body: &str, notes: &mut Vec<Note>) -> Result<LineDraft, ImportError> {
    let (main, params, name) = split_uri_parts(body, "trojan");
    let (user, hostport) =
        main.trim_end_matches('/').rsplit_once('@').ok_or(ImportError::Syntax { line: 1 })?;
    let password = percent_decode(user);
    if password.is_empty() {
        return Err(ImportError::Syntax { line: 1 });
    }
    let (h, p) = split_host_port(hostport).ok_or(ImportError::Syntax { line: 1 })?;
    let server = normalize_host(h).ok_or(ImportError::Syntax { line: 1 })?;
    let port = p.unwrap_or(443);

    if let Some(enc) = query_get(&params, &["encryption"])
        && !enc.eq_ignore_ascii_case("none")
    {
        return Err(ImportError::Unsupported("暂不支持 Trojan-Go 内层 Shadowsocks 加密"));
    }
    note_client_fp(&name, query_get(&params, &["fp"]), notes);
    let (carry, carry_host) = parse_uri_carry_from_params(&params)?;
    let secure = parse_uri_secure(&name, &params, &server, carry_host.as_deref(), true, notes)?
        .ok_or(ImportError::Unsupported("Trojan 必须启用加密"))?;

    let mut settings = Table::new();
    settings.insert("password".into(), toml::Value::String(password));
    insert_secure(&mut settings, secure);
    if let Some(c) = carry {
        insert_carry(&mut settings, c);
    }
    Ok(LineDraft {
        name: name.into(),
        kind: "trojan".into(),
        server: server.into(),
        port,
        via: None,
        udp_via: None,
        no_udp: false,
        settings,
    })
}

fn parse_uri_secure(
    name: &str,
    params: &[(String, String)],
    server: &str,
    carry_host: Option<&str>,
    always_tls: bool,
    notes: &mut Vec<Note>,
) -> Result<Option<SecureSpec>, ImportError> {
    let sec = query_get(params, &["security"])
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| if always_tls { "tls".into() } else { "none".into() });
    let explicit_sni = query_get(params, &["sni", "peer", "servername"]);

    match sec.as_str() {
        "none" | "" => Ok(None),
        "reality" => {
            let raw_pk = query_get(params, &["pbk"]).ok_or(ImportError::Syntax { line: 1 })?;
            let public_key = normalize_key32_url(raw_pk).ok_or(ImportError::Syntax { line: 1 })?;
            let short_id = normalize_short_id(query_get(params, &["sid"]).unwrap_or(""))
                .ok_or(ImportError::Syntax { line: 1 })?;
            let sni =
                pick_sni(explicit_sni, carry_host, server).map_err(ImportError::Unsupported)?;
            Ok(Some(SecureSpec::Reality { sni, public_key, short_id }))
        }
        "tls" | "xtls" => {
            let skip = query_bool(params, &["allowInsecure", "insecure"]);
            let fp = query_get(params, &["pinSHA256", "pcs", "fingerprint"]);
            let (sni, pin_sha256) = resolve_tls_verify(
                TlsVerifyInput {
                    name,
                    explicit_sni,
                    carry_host,
                    server,
                    skip_verify: skip,
                    raw_fingerprint: fp,
                },
                notes,
            )
            .map_err(ImportError::Unsupported)?;
            let alpn = split_csv(query_get(params, &["alpn"]));
            let ech = HideSpec::from_link(query_get(params, &["ech"]), &sni)
                .map_err(ImportError::Unsupported)?;
            Ok(Some(SecureSpec::Tls { sni, alpn, pin_sha256, ech }))
        }
        _ => Err(ImportError::Unsupported("不支持这种加密层类型")),
    }
}

fn parse_uri_carry_from_params(
    params: &[(String, String)],
) -> Result<(Option<CarrySpec>, Option<String>), ImportError> {
    let net = query_get(params, &["type"]).unwrap_or("tcp").to_ascii_lowercase();
    let hdr_type = query_get(params, &["headerType"]).unwrap_or("").to_ascii_lowercase();
    let host = query_get(params, &["host"]);
    let path = query_get(params, &["path"]);
    let service = query_get(params, &["serviceName", "service"]);
    let mode = query_get(params, &["mode"]);
    let ed = query_get(params, &["ed"]).and_then(|s| s.parse::<u32>().ok());
    build_uri_carry(&net, &hdr_type, host, path, service, mode, ed)
}

fn build_uri_carry(
    net: &str,
    hdr_type: &str,
    host: Option<&str>,
    path: Option<&str>,
    service: Option<&str>,
    mode: Option<&str>,
    ed: Option<u32>,
) -> Result<(Option<CarrySpec>, Option<String>), ImportError> {
    let h_opt = host.map(str::trim).filter(|s| !s.is_empty()).map(ToString::to_string);
    let p_opt = path.map(str::trim).filter(|s| !s.is_empty()).map(ToString::to_string);
    match net {
        "" | "tcp" | "raw" | "original" => match hdr_type {
            "" | "none" => Ok((None, None)),
            "http" => {
                let hosts = split_csv(host);
                let paths = split_csv(path);
                let first = hosts.first().cloned();
                Ok((
                    Some(CarrySpec::Http {
                        method: None,
                        path: paths,
                        host: hosts,
                        headers: Vec::new(),
                    }),
                    first,
                ))
            }
            _ => Err(ImportError::Unsupported("不支持这种伪装头类型")),
        },
        "ws" => {
            let (clean_path, early, early_header) = match p_opt {
                Some(p) => {
                    let (cp, e, eh) = extract_ws_early_data(
                        &p,
                        ed,
                        ed.map(|_| "Sec-WebSocket-Protocol".to_string()),
                    );
                    (Some(cp), e, eh)
                }
                None => (None, ed, ed.map(|_| "Sec-WebSocket-Protocol".to_string())),
            };
            Ok((
                Some(CarrySpec::Ws {
                    path: clean_path,
                    host: h_opt.clone(),
                    headers: Vec::new(),
                    early,
                    early_header,
                }),
                h_opt,
            ))
        }
        "httpupgrade" | "http-upgrade" => Ok((
            Some(CarrySpec::HttpUpgrade { path: p_opt, host: h_opt.clone(), headers: Vec::new() }),
            h_opt,
        )),
        "grpc" => Ok((Some(CarrySpec::Grpc { service: service.unwrap_or("").to_string() }), None)),
        "h2" | "http" => {
            let hosts = split_csv(host);
            let first = hosts.first().cloned();
            Ok((Some(CarrySpec::H2 { path: p_opt, host: hosts }), first))
        }
        "xhttp" | "splithttp" => Ok((
            Some(CarrySpec::Xhttp {
                path: p_opt,
                host: h_opt.clone(),
                mode: mode.map(ToString::to_string),
                headers: Vec::new(),
            }),
            h_opt,
        )),
        _ => Err(ImportError::Unsupported("不支持这种传输方式")),
    }
}

fn split_csv(raw: Option<&str>) -> Vec<String> {
    let Some(s) = raw else { return Vec::new() };
    s.split(',').map(str::trim).filter(|p| !p.is_empty()).map(ToString::to_string).collect()
}
