//! Hysteria2 / Naive / 2Simple / WireGuard 的 Clash YAML 解析。
//!
//! 管：这四种协议在 Clash YAML 里的字段校验与《线路设置》转换。
//! 不管：Shadowsocks（见 `line_ss.rs`）、线路登记簿（见 `book.rs`）、分享链接（见 `uri.rs` / `uri_other.rs`）。

use model::LineDraft;
use toml::Table;

use crate::Note;
use crate::carry::{TlsVerifyInput, pick_sni, resolve_tls_verify};
use crate::line::read_server_port;
use crate::text::{
    decode_base64, is_domain_host, normalize_cidr, normalize_host, normalize_hy2_ports,
    normalize_key32_std, parse_mbps,
};
use crate::yaml::Val;

pub(crate) fn parse_hy2_yaml(
    name: &str,
    val: &Val,
    no_udp: bool,
    notes: &mut Vec<Note>,
) -> Result<LineDraft, &'static str> {
    let raw_server = val.get("server").and_then(Val::as_non_empty).ok_or("Hysteria2 缺少服务器")?;
    let server = normalize_host(&raw_server).ok_or("服务器地址格式不对")?;
    let ports_raw = val.get("ports").and_then(Val::as_non_empty);
    let parsed_ports = match ports_raw.as_deref() {
        Some(raw) => Some(normalize_hy2_ports(raw).ok_or("Hysteria2 的端口范围格式不对")?),
        None => None,
    };
    let port = match val.get("port").and_then(Val::as_u16).filter(|p| *p > 0) {
        Some(p) => p,
        None => parsed_ports.as_ref().map(|(_, first)| *first).ok_or("Hysteria2 缺少端口")?,
    };
    let password = val
        .get_any(&["password", "auth"])
        .and_then(Val::as_non_empty)
        .ok_or("Hysteria2 缺少密码")?;

    let skip = val.get("skip-cert-verify").and_then(Val::as_bool) == Some(true);
    let explicit_sni = val.get_any(&["sni", "servername"]).and_then(Val::as_non_empty);
    let raw_fp = val.get("fingerprint").and_then(Val::as_str);
    let (sni, pin_sha256) = resolve_tls_verify(
        TlsVerifyInput {
            name,
            explicit_sni: explicit_sni.as_deref(),
            carry_host: None,
            server: &server,
            skip_verify: skip,
            raw_fingerprint: raw_fp.as_deref(),
        },
        notes,
    )?;

    let mut settings = Table::new();
    settings.insert("password".into(), toml::Value::String(password.into_owned()));
    settings.insert("sni".into(), toml::Value::String(sni));
    if let Some(obfs) = val.get("obfs").and_then(Val::as_non_empty) {
        if !obfs.trim().eq_ignore_ascii_case("salamander") {
            return Err("Hysteria2 只支持 salamander 混淆");
        }
        let obfs_pw = val
            .get("obfs-password")
            .and_then(Val::as_non_empty)
            .ok_or("Hysteria2 启用了 salamander 混淆但缺少混淆密码")?;
        settings.insert("obfs_password".into(), toml::Value::String(obfs_pw.into_owned()));
    }
    if let Some((ports_str, _)) = parsed_ports {
        settings.insert("ports".into(), toml::Value::String(ports_str));
    }
    if let Some(hop) = parse_hop_seconds(val.get("hop-interval")) {
        settings.insert("hop_seconds".into(), toml::Value::Integer(i64::from(hop)));
    }
    if let Some(up) = val.get("up").and_then(Val::as_str).and_then(|s| parse_mbps(&s))
        && up > 0
    {
        settings.insert("up_mbps".into(), toml::Value::Integer(i64::from(up)));
    }
    if let Some(down) = val.get("down").and_then(Val::as_str).and_then(|s| parse_mbps(&s))
        && down > 0
    {
        settings.insert("down_mbps".into(), toml::Value::Integer(i64::from(down)));
    }
    if let Some(pin) = pin_sha256 {
        settings.insert("pin_sha256".into(), toml::Value::String(pin));
    }
    Ok(LineDraft {
        name: name.into(),
        kind: "hy2".into(),
        server: server.into(),
        port,
        via: None,
        udp_via: None,
        no_udp,
        settings,
    })
}

fn parse_hop_seconds(val: Option<&Val>) -> Option<u32> {
    let v = val?;
    if let Some(n) = v.as_u32() {
        return (n > 0).then_some(n);
    }
    let s = v.as_str()?;
    let first = s.split('-').next()?.trim();
    first.parse::<u32>().ok().filter(|n| *n > 0)
}

pub(crate) fn parse_naive_yaml(
    name: &str,
    val: &Val,
    no_udp: bool,
    notes: &mut Vec<Note>,
) -> Result<LineDraft, &'static str> {
    let (server, port) = read_server_port(val)?;
    let proto = val.get_any(&["proto", "protocol"]).and_then(Val::as_non_empty);
    let quic = proto.is_some_and(|p| p.trim().eq_ignore_ascii_case("quic"))
        || val.get("quic").and_then(Val::as_bool) == Some(true);
    let username = val.get("username").and_then(Val::as_non_empty).ok_or("Naive 缺少用户名")?;
    let password = val.get("password").and_then(Val::as_non_empty).ok_or("Naive 缺少密码")?;
    let explicit_sni = val.get_any(&["sni", "servername"]).and_then(Val::as_non_empty);
    let skip = val.get("skip-cert-verify").and_then(Val::as_bool) == Some(true);
    let fp = val.get("fingerprint").and_then(Val::as_str);
    let (sni, pin_sha256) = resolve_tls_verify(
        TlsVerifyInput {
            name,
            explicit_sni: explicit_sni.as_deref(),
            carry_host: None,
            server: &server,
            skip_verify: skip,
            raw_fingerprint: fp.as_deref(),
        },
        notes,
    )?;

    let mut settings = Table::new();
    settings.insert("username".into(), toml::Value::String(username.into_owned()));
    settings.insert("password".into(), toml::Value::String(password.into_owned()));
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
        no_udp,
        settings,
    })
}

/// 2Simple 只认正式证书：要求不核对证书、写证书指纹的都不收。
pub(crate) fn parse_two_simple_yaml(
    name: &str,
    val: &Val,
    no_udp: bool,
) -> Result<LineDraft, &'static str> {
    let (server, port) = read_server_port(val)?;
    let skip = val.get("skip-cert-verify").and_then(Val::as_bool) == Some(true);
    if skip || val.get("fingerprint").and_then(Val::as_non_empty).is_some() {
        return Err("2Simple 只能用正式证书，不能跳过核对，也不能写证书指纹");
    }
    let password = val.get("password").and_then(Val::as_non_empty).ok_or("2Simple 缺少密码")?;
    let sni = val.get_any(&["sni", "servername"]).and_then(Val::as_non_empty);
    let sni = pick_sni(sni.as_deref(), None, &server).filter(|s| is_domain_host(s));
    let sni = sni.ok_or("2Simple 需要写证书上的域名（sni）")?;
    let settings = Table::from_iter([
        ("password".to_owned(), toml::Value::String(password.into_owned())),
        ("name".to_owned(), toml::Value::String(sni)),
    ]);
    Ok(LineDraft {
        name: name.into(),
        kind: "2simple".into(),
        server: server.into(),
        port,
        via: None,
        udp_via: None,
        no_udp,
        settings,
    })
}

pub(crate) fn parse_wg_yaml(
    name: &str,
    val: &Val,
    no_udp: bool,
    _notes: &mut Vec<Note>,
) -> Result<LineDraft, &'static str> {
    let raw_priv =
        val.get("private-key").and_then(Val::as_non_empty).ok_or("WireGuard 缺少私钥")?;
    let private_key = normalize_key32_std(&raw_priv).ok_or("WireGuard 私钥格式不对")?;
    let addresses = read_wg_addresses(val)?;
    let peers = read_wg_peers(val)?;

    let (server, port) = match read_server_port(val) {
        Ok(sp) => sp,
        Err(_) => {
            let first = peers.first().ok_or("WireGuard 缺少对端信息")?;
            let s = first.get("server").and_then(toml::Value::as_str).ok_or("缺少服务器地址")?;
            let p = first
                .get("port")
                .and_then(toml::Value::as_integer)
                .and_then(|n| u16::try_from(n).ok())
                .filter(|n| *n > 0)
                .ok_or("端口不对")?;
            (s.to_string(), p)
        }
    };

    let mut settings = Table::new();
    settings.insert("private_key".into(), toml::Value::String(private_key));
    settings.insert(
        "addresses".into(),
        toml::Value::Array(addresses.into_iter().map(toml::Value::String).collect()),
    );
    if let Some(mtu) = val.get("mtu").and_then(Val::as_u32).filter(|m| *m >= 576 && *m <= 65535) {
        settings.insert("mtu".into(), toml::Value::Integer(i64::from(mtu)));
    }
    if let Some(res) = parse_wg_reserved(val.get("reserved"))? {
        settings.insert(
            "reserved".into(),
            toml::Value::Array(
                res.into_iter().map(|b| toml::Value::Integer(i64::from(b))).collect(),
            ),
        );
    }
    settings.insert(
        "peers".into(),
        toml::Value::Array(peers.into_iter().map(toml::Value::Table).collect()),
    );
    Ok(LineDraft {
        name: name.into(),
        kind: "wireguard".into(),
        server: server.into(),
        port,
        via: None,
        udp_via: None,
        no_udp,
        settings,
    })
}

fn read_wg_addresses(val: &Val) -> Result<Vec<String>, &'static str> {
    let mut out = Vec::new();
    for key in ["ip", "ipv6", "address", "addresses"] {
        if let Some(list) = val.get(key).and_then(Val::as_str_list) {
            for item in list {
                for piece in item.split(',') {
                    let p = piece.trim();
                    if !p.is_empty() {
                        out.push(normalize_cidr(p).ok_or("WireGuard 本机隧道地址格式不对")?);
                    }
                }
            }
        }
    }
    if out.is_empty() {
        return Err("WireGuard 缺少本机隧道地址");
    }
    Ok(out)
}

fn read_wg_peers(val: &Val) -> Result<Vec<Table>, &'static str> {
    if let Some(seq) = val.get("peers").and_then(Val::as_seq) {
        if seq.is_empty() {
            return Err("WireGuard 至少需要一个对端");
        }
        let mut out = Vec::with_capacity(seq.len());
        for p in seq {
            out.push(build_wg_peer(p, true)?);
        }
        return Ok(out);
    }
    Ok(vec![build_wg_peer(val, false)?])
}

fn build_wg_peer(val: &Val, include_endpoint: bool) -> Result<Table, &'static str> {
    let raw_pk =
        val.get("public-key").and_then(Val::as_non_empty).ok_or("WireGuard 缺少对端公钥")?;
    let public_key = normalize_key32_std(&raw_pk).ok_or("WireGuard 对端公钥格式不对")?;
    let mut peer = Table::new();
    peer.insert("public_key".into(), toml::Value::String(public_key));
    if let Some(raw_psk) =
        val.get_any(&["pre-shared-key", "preshared-key", "psk"]).and_then(Val::as_non_empty)
    {
        let psk = normalize_key32_std(&raw_psk).ok_or("WireGuard 预共享密钥格式不对")?;
        peer.insert("shared_key".into(), toml::Value::String(psk));
    }
    let allowed = match val.get_any(&["allowed-ips", "allowed"]).and_then(Val::as_str_list) {
        Some(list) if !list.is_empty() => {
            let mut cidrs = Vec::with_capacity(list.len());
            for item in list {
                for piece in item.split(',') {
                    let p = piece.trim();
                    if !p.is_empty() {
                        cidrs.push(normalize_cidr(p).ok_or("WireGuard allowed-ips 格式不对")?);
                    }
                }
            }
            if cidrs.is_empty() { vec!["0.0.0.0/0".into(), "::/0".into()] } else { cidrs }
        }
        _ => vec!["0.0.0.0/0".into(), "::/0".into()],
    };
    peer.insert(
        "allowed".into(),
        toml::Value::Array(allowed.into_iter().map(toml::Value::String).collect()),
    );
    if include_endpoint {
        if let Some(s) = val.get("server").and_then(Val::as_non_empty) {
            let host = normalize_host(&s).ok_or("WireGuard 对端地址格式不对")?;
            peer.insert("server".into(), toml::Value::String(host));
        }
        if let Some(p) = val.get("port").and_then(Val::as_u16).filter(|p| *p > 0) {
            peer.insert("port".into(), toml::Value::Integer(i64::from(p)));
        }
    }
    if let Some(ka) =
        val.get_any(&["persistent-keepalive", "keepalive"]).and_then(Val::as_u16).filter(|n| *n > 0)
    {
        peer.insert("keepalive".into(), toml::Value::Integer(i64::from(ka)));
    }
    Ok(peer)
}

pub(crate) fn parse_wg_reserved(val: Option<&Val>) -> Result<Option<[u8; 3]>, &'static str> {
    let Some(v) = val else { return Ok(None) };
    if let Some(seq) = v.as_seq() {
        let bytes: Option<Vec<u8>> =
            seq.iter().map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok())).collect();
        let bytes = bytes.ok_or("WireGuard reserved 数值不对")?;
        let arr: [u8; 3] = bytes.try_into().map_err(|_| "WireGuard reserved 必须是 3 个字节")?;
        return Ok(Some(arr));
    }
    if let Some(s) = v.as_non_empty() {
        return parse_wg_reserved_str(&s).map(Some);
    }
    Ok(None)
}

pub(crate) fn parse_wg_reserved_str(raw: &str) -> Result<[u8; 3], &'static str> {
    let t = raw.trim();
    if t.contains(',') {
        let bytes: Option<Vec<u8>> = t.split(',').map(|p| p.trim().parse::<u8>().ok()).collect();
        let bytes = bytes.ok_or("WireGuard reserved 数值不对")?;
        return bytes.try_into().map_err(|_| "WireGuard reserved 必须是 3 个字节");
    }
    let decoded = decode_base64(t, 16).ok_or("WireGuard reserved 编码不对")?;
    decoded.try_into().map_err(|_| "WireGuard reserved 必须是 3 个字节")
}
