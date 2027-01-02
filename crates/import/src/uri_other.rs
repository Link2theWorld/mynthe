//! Hysteria2 / Naive / WireGuard 分享链接、SIP008 JSON 与链接列表订阅构建。
//!
//! 管：`hysteria2://`/`hy2://`、`naive+https://`/`naive+quic://`、`wireguard://`/`wg://` 链接解析，
//! SIP008 JSON 订阅解析，以及把纯线路列表包装成带“线路”手选组和 `always` 规则的 `Draft`。
//! 不管：Clash YAML 全套结构（见 `clash.rs`）。

use model::{Aim, Draft, FORMAT, Group, How, LineDraft, Names, Rule, Send, When};
use toml::Table;

use crate::book::LineBook;
use crate::carry::{TlsVerifyInput, resolve_tls_verify};
use crate::line_other::parse_wg_reserved_str;
use crate::line_ss::normalize_ss_method;
use crate::text::{
    clean_name, normalize_cidr, normalize_host, normalize_hy2_ports, normalize_key32_std,
    parse_mbps, percent_decode, split_host_port, split_host_port_raw,
};
use crate::uri::{parse_link, query_bool, query_get, split_uri_parts};
use crate::uri_ss::parse_sip003_plugin;
use crate::yaml::Val;
use crate::{Fits, ImportError, Imported, Level, Note, Place};

/// 解析 `hysteria2://` 和 `hy2://` 链接（对齐官方文档 URI-Scheme）。
pub(crate) fn parse_hy2_uri(body: &str, notes: &mut Vec<Note>) -> Result<LineDraft, ImportError> {
    let (main, params, name) = split_uri_parts(body, "hy2");
    let main_trimmed = main.trim_end_matches('/');
    let (auth_raw, hostport) =
        main_trimmed.rsplit_once('@').ok_or(ImportError::Syntax { line: 1 })?;
    let password = percent_decode(auth_raw);
    if password.is_empty() {
        return Err(ImportError::Syntax { line: 1 });
    }
    let (h, raw_port) = split_host_port_raw(hostport).ok_or(ImportError::Syntax { line: 1 })?;
    let server = normalize_host(h).ok_or(ImportError::Syntax { line: 1 })?;

    let mut ports_setting = None;
    let port = match raw_port {
        None => 443,
        Some(p) if p.contains(',') || p.contains('-') || p.contains('/') => {
            let (norm, first) = normalize_hy2_ports(p).ok_or(ImportError::Syntax { line: 1 })?;
            ports_setting = Some(norm);
            first
        }
        Some(p) => {
            p.parse::<u16>().ok().filter(|n| *n > 0).ok_or(ImportError::Syntax { line: 1 })?
        }
    };
    if ports_setting.is_none()
        && let Some(mport) = query_get(&params, &["mport", "ports"])
    {
        let (norm, _) = normalize_hy2_ports(mport).ok_or(ImportError::Syntax { line: 1 })?;
        ports_setting = Some(norm);
    }

    if query_get(&params, &["ech"]).is_some_and(|ech| !ech.trim().is_empty()) {
        return Err(ImportError::Unsupported(crate::hide::UNUSED));
    }
    let skip = query_bool(&params, &["insecure", "allowInsecure"]);
    let explicit_sni = query_get(&params, &["sni"]);
    let pin_raw = query_get(&params, &["pinSHA256", "fingerprint"]);
    let (sni, pin_sha256) = resolve_tls_verify(
        TlsVerifyInput {
            name: &name,
            explicit_sni,
            carry_host: None,
            server: &server,
            skip_verify: skip,
            raw_fingerprint: pin_raw,
        },
        notes,
    )
    .map_err(ImportError::Unsupported)?;

    let mut settings = Table::new();
    settings.insert("password".into(), toml::Value::String(password));
    settings.insert("sni".into(), toml::Value::String(sni));
    fill_hy2_uri_extras(&mut settings, &params, ports_setting, pin_sha256)?;
    Ok(LineDraft {
        name: name.into(),
        kind: "hy2".into(),
        server: server.into(),
        port,
        via: None,
        udp_via: None,
        no_udp: false,
        settings,
    })
}

fn fill_hy2_uri_extras(
    settings: &mut Table,
    params: &[(String, String)],
    ports_setting: Option<String>,
    pin_sha256: Option<String>,
) -> Result<(), ImportError> {
    if let Some(obfs) = query_get(params, &["obfs"]) {
        if !obfs.eq_ignore_ascii_case("salamander") {
            return Err(ImportError::Unsupported("Hysteria2 只支持 salamander 混淆"));
        }
        let pw = query_get(params, &["obfs-password"]).ok_or(ImportError::Syntax { line: 1 })?;
        settings.insert("obfs_password".into(), toml::Value::String(pw.to_string()));
    }
    if let Some(ports_str) = ports_setting {
        settings.insert("ports".into(), toml::Value::String(ports_str));
    }
    if let Some(hop) =
        query_get(params, &["hop-interval"]).and_then(|s| s.parse::<u32>().ok()).filter(|n| *n > 0)
    {
        settings.insert("hop_seconds".into(), toml::Value::Integer(i64::from(hop)));
    }
    if let Some(up) = query_get(params, &["up", "upmbps"]).and_then(parse_mbps).filter(|n| *n > 0) {
        settings.insert("up_mbps".into(), toml::Value::Integer(i64::from(up)));
    }
    if let Some(down) =
        query_get(params, &["down", "downmbps"]).and_then(parse_mbps).filter(|n| *n > 0)
    {
        settings.insert("down_mbps".into(), toml::Value::Integer(i64::from(down)));
    }
    if let Some(pin) = pin_sha256 {
        settings.insert("pin_sha256".into(), toml::Value::String(pin));
    }
    Ok(())
}

/// 解析 `naive+https://username:password@host[:port]?sni=...#name`，和同样写法的 `naive+quic://`。
pub(crate) fn parse_naive_uri(
    body: &str,
    quic: bool,
    notes: &mut Vec<Note>,
) -> Result<LineDraft, ImportError> {
    let (main, params, name) = split_uri_parts(body, "naive");
    let main_trimmed = main.trim_end_matches('/');
    let (cred, hostport) = main_trimmed.rsplit_once('@').ok_or(ImportError::Syntax { line: 1 })?;
    let (u_raw, p_raw) = cred.split_once(':').ok_or(ImportError::Syntax { line: 1 })?;
    let username = percent_decode(u_raw);
    let password = percent_decode(p_raw);
    if username.is_empty() || password.is_empty() {
        return Err(ImportError::Syntax { line: 1 });
    }
    let (h, p) = split_host_port(hostport).ok_or(ImportError::Syntax { line: 1 })?;
    let server = normalize_host(h).ok_or(ImportError::Syntax { line: 1 })?;
    let port = p.unwrap_or(443);

    if query_get(&params, &["ech"]).is_some_and(|ech| !ech.trim().is_empty()) {
        return Err(ImportError::Unsupported(crate::hide::UNUSED));
    }
    let explicit_sni = query_get(&params, &["sni", "servername"]);
    let skip = query_bool(&params, &["insecure", "allowInsecure"]);
    let fp = query_get(&params, &["pinSHA256", "fingerprint"]);
    let (sni, pin_sha256) = resolve_tls_verify(
        TlsVerifyInput {
            name: &name,
            explicit_sni,
            carry_host: None,
            server: &server,
            skip_verify: skip,
            raw_fingerprint: fp,
        },
        notes,
    )
    .map_err(ImportError::Unsupported)?;

    let mut settings = Table::new();
    settings.insert("username".into(), toml::Value::String(username));
    settings.insert("password".into(), toml::Value::String(password));
    settings.insert("sni".into(), toml::Value::String(sni));
    if let Some(pin) = pin_sha256 {
        settings.insert("pin_sha256".into(), toml::Value::String(pin));
    }
    if quic {
        settings.insert("quic".into(), true.into());
    }
    Ok(LineDraft {
        name: name.into(),
        kind: "naive".into(),
        server: server.into(),
        port,
        via: None,
        udp_via: None,
        no_udp: false,
        settings,
    })
}

/// 解析 `wireguard://` 和 `wg://` 链接。
pub(crate) fn parse_wg_uri(body: &str, _notes: &mut Vec<Note>) -> Result<LineDraft, ImportError> {
    let (main, params, name) = split_uri_parts(body, "wireguard");
    let main_trimmed = main.trim_end_matches('/');
    let (priv_raw, hostport) = match main_trimmed.rsplit_once('@') {
        Some((u, hp)) => (percent_decode(u), hp),
        None => {
            let p = query_get(&params, &["privatekey", "private_key", "private-key"])
                .ok_or(ImportError::Syntax { line: 1 })?;
            (p.to_string(), main_trimmed)
        }
    };
    let private_key = normalize_key32_std(&priv_raw).ok_or(ImportError::Syntax { line: 1 })?;
    let (h, p) = split_host_port(hostport).ok_or(ImportError::Syntax { line: 1 })?;
    let server = normalize_host(h).ok_or(ImportError::Syntax { line: 1 })?;
    let port = p.ok_or(ImportError::Syntax { line: 1 })?;

    let addresses = parse_wg_uri_addresses(&params)?;
    let peer = build_wg_uri_peer(&params)?;
    let mut settings = Table::new();
    settings.insert("private_key".into(), toml::Value::String(private_key));
    settings.insert(
        "addresses".into(),
        toml::Value::Array(addresses.into_iter().map(toml::Value::String).collect()),
    );
    if let Some(mtu) = query_get(&params, &["mtu"])
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|m| *m >= 576 && *m <= 65535)
    {
        settings.insert("mtu".into(), toml::Value::Integer(i64::from(mtu)));
    }
    if let Some(res_raw) = query_get(&params, &["reserved"]) {
        let res = parse_wg_reserved_str(res_raw).map_err(|_| ImportError::Syntax { line: 1 })?;
        settings.insert(
            "reserved".into(),
            toml::Value::Array(
                res.into_iter().map(|b| toml::Value::Integer(i64::from(b))).collect(),
            ),
        );
    }
    settings.insert("peers".into(), toml::Value::Array(vec![toml::Value::Table(peer)]));

    Ok(LineDraft {
        name: name.into(),
        kind: "wireguard".into(),
        server: server.into(),
        port,
        via: None,
        udp_via: None,
        no_udp: false,
        settings,
    })
}

fn parse_wg_uri_addresses(params: &[(String, String)]) -> Result<Vec<String>, ImportError> {
    let addr_raw = query_get(params, &["address", "addresses", "ip"])
        .ok_or(ImportError::Syntax { line: 1 })?;
    let mut addresses = Vec::new();
    for part in addr_raw.split(',') {
        let t = part.trim();
        if !t.is_empty() {
            addresses.push(normalize_cidr(t).ok_or(ImportError::Syntax { line: 1 })?);
        }
    }
    if addresses.is_empty() {
        return Err(ImportError::Syntax { line: 1 });
    }
    Ok(addresses)
}

fn build_wg_uri_peer(params: &[(String, String)]) -> Result<Table, ImportError> {
    let pub_raw = query_get(params, &["publickey", "public_key", "pubkey", "public-key"])
        .ok_or(ImportError::Syntax { line: 1 })?;
    let public_key = normalize_key32_std(pub_raw).ok_or(ImportError::Syntax { line: 1 })?;
    let mut peer = Table::new();
    peer.insert("public_key".into(), toml::Value::String(public_key));
    if let Some(psk_raw) = query_get(params, &["presharedkey", "pre_shared_key", "psk"]) {
        let psk = normalize_key32_std(psk_raw).ok_or(ImportError::Syntax { line: 1 })?;
        peer.insert("shared_key".into(), toml::Value::String(psk));
    }
    let allowed = match query_get(params, &["allowed", "allowed_ips", "allowed-ips"]) {
        Some(raw) => {
            let mut out = Vec::new();
            for part in raw.split(',') {
                let t = part.trim();
                if !t.is_empty() {
                    out.push(normalize_cidr(t).ok_or(ImportError::Syntax { line: 1 })?);
                }
            }
            if out.is_empty() { vec!["0.0.0.0/0".into(), "::/0".into()] } else { out }
        }
        None => vec!["0.0.0.0/0".into(), "::/0".into()],
    };
    peer.insert(
        "allowed".into(),
        toml::Value::Array(allowed.into_iter().map(toml::Value::String).collect()),
    );
    if let Some(ka) = query_get(params, &["keepalive", "persistent_keepalive"])
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|n| *n > 0)
    {
        peer.insert("keepalive".into(), toml::Value::Integer(i64::from(ka)));
    }
    Ok(peer)
}

/// 逐行解析分享链接列表，读不懂的单条跳过并说明原因，不拖累整份订阅。
pub(crate) fn parse_link_list_into(
    text: &str,
    book: &mut LineBook,
    provider: Option<&str>,
    notes: &mut Vec<Note>,
) {
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_link(line) {
            Ok((draft, mut line_notes)) => {
                let raw_name = draft.name.to_string();
                let canonical = book.add(&raw_name, draft, provider);
                for n in &mut line_notes {
                    n.name = canonical.clone();
                }
                notes.extend(line_notes);
            }
            Err(err) => {
                let safe_name = extract_safe_frag_name(line);
                let why = match err {
                    ImportError::Unsupported(msg) => msg.to_string(),
                    ImportError::TooBig => "单条分享链接过长，已跳过".to_string(),
                    ImportError::Syntax { .. } => {
                        "分享链接格式不对或缺少必要字段，已跳过".to_string()
                    }
                    _ => "认不出这条分享链接的格式，已跳过".to_string(),
                };
                notes.push(Note {
                    place: Place::Line,
                    name: safe_name.into(),
                    level: Level::Dropped,
                    why: why.into(),
                });
            }
        }
    }
}

/// 仅取 `#` 后面的显示名用于错误说明，绝不带域名、地址或密码。
fn extract_safe_frag_name(line: &str) -> String {
    line.split_once('#')
        .map(|(_, frag)| clean_name(&percent_decode(frag)))
        .filter(|s| !s.is_empty())
        .unwrap_or_default()
}

/// 解析 SIP008 JSON 订阅里的 `servers` 数组。
pub(crate) fn parse_sip008_into(
    val: &Val,
    book: &mut LineBook,
    provider: Option<&str>,
    notes: &mut Vec<Note>,
) {
    let Some(servers) = val.get("servers").and_then(Val::as_seq) else { return };
    for entry in servers {
        let raw_name = entry
            .get("remarks")
            .and_then(Val::as_non_empty)
            .map(|s| clean_name(&s))
            .filter(|s| !s.is_empty())
            .or_else(|| entry.get("id").and_then(Val::as_non_empty).map(|s| clean_name(&s)))
            .unwrap_or_else(|| "ss".to_string());
        match parse_sip008_server(&raw_name, entry, notes) {
            Ok(draft) => {
                book.add(&raw_name, draft, provider);
            }
            Err(why) => {
                notes.push(Note {
                    place: Place::Line,
                    name: raw_name.into(),
                    level: Level::Dropped,
                    why: why.into(),
                });
            }
        }
    }
}

fn parse_sip008_server(
    name: &str,
    entry: &Val,
    notes: &mut Vec<Note>,
) -> Result<LineDraft, &'static str> {
    if entry.as_map().is_none() {
        return Err("SIP008 节点条目不是对象");
    }
    let raw_server = entry.get("server").and_then(Val::as_non_empty).ok_or("缺少服务器地址")?;
    let server = normalize_host(&raw_server).ok_or("服务器地址格式不对")?;
    let port = entry
        .get_any(&["server_port", "port"])
        .and_then(Val::as_u16)
        .filter(|p| *p > 0)
        .ok_or("端口不对")?;
    let raw_method =
        entry.get_any(&["method", "cipher"]).and_then(Val::as_non_empty).ok_or("缺少加密方式")?;
    let password = entry.get("password").and_then(Val::as_str).unwrap_or_default().into_owned();

    let (plugin_table, has_tls) = match entry.get("plugin").and_then(Val::as_non_empty) {
        Some(plugin) => {
            let opts = entry.get("plugin_opts").and_then(Val::as_str).unwrap_or_default();
            let combined = if opts.trim().is_empty() {
                plugin.into_owned()
            } else {
                format!("{plugin};{opts}")
            };
            parse_sip003_plugin(name, &combined, &server, notes).map_err(|e| match e {
                ImportError::Unsupported(m) => m,
                _ => "Shadowsocks 插件参数不对",
            })?
        }
        None => (None, false),
    };
    let method = normalize_ss_method(&raw_method, has_tls)?;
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
        no_udp: false,
        settings,
    })
}

/// 把纯链接列表或 SIP008 解析出来的线路打包成标准 `Imported`：
/// 建一个手选组“线路”装进全部线路，规则只有一条 `always` 指过去。
pub(crate) fn wrap_lines_as_imported(
    mut book: LineBook,
    fits: Option<&Fits>,
    mut notes: Vec<Note>,
) -> Result<Imported, ImportError> {
    book.sift(fits, &mut notes);
    if book.lines.is_empty() {
        return Err(ImportError::Empty);
    }
    if book.lines.len() > (1 << 16) {
        return Err(ImportError::TooBig);
    }
    book.link_naive_udp(&mut notes);
    let members: Vec<Aim> = book.lines.iter().map(|l| Aim::Line(l.name.clone())).collect();
    let picked = members.first().cloned();
    let group_name: Box<str> = "线路".into();
    let group = Group { name: group_name.clone(), how: How::Pick, picked, members, probe: None };
    let rule = Rule { when: When::Always, to: Aim::Group(group_name), look_up: false };
    let draft = Draft {
        format: FORMAT,
        send: Send::Rules,
        limits: Default::default(),
        geo: Default::default(),
        names: Names::empty(),
        listen: Vec::new(),
        take: Vec::new(),
        serve: Vec::new(),
        mesh: None,
        tun: None,
        peek: None,
        web: None,
        rule: vec![rule],
        set: Vec::new(),
        group: vec![group],
        line: book.lines,
    };
    Ok(Imported { draft, wanted: Vec::new(), files: Vec::new(), notes })
}
