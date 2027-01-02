//! Clash YAML 代理线路入口及 VLESS / VMess / Trojan 解析。
//!
//! 管：按协议类型分发 Clash YAML 里的线路，读公共字段（`dialer-proxy`、`udp`、名字），
//! 以及解析 `vless`、`vmess`、`trojan` 三种线路。
//! 不管：加密/传输拼装（见 `carry.rs`）、其余协议（见 `line_other.rs`）。

use model::{Aim, LineDraft};
use toml::Table;

use crate::book::DIRECT;
use crate::carry::{
    insert_carry, insert_secure, note_client_fp, parse_carry_yaml, parse_secure_yaml,
};
use crate::hide;
use crate::keys::{LINE, names_a_card, odd_note};
use crate::line_other::{parse_hy2_yaml, parse_naive_yaml, parse_two_simple_yaml, parse_wg_yaml};
use crate::line_proxy::{parse_direct_yaml, parse_http_yaml, parse_socks_yaml};
use crate::line_ss::parse_ss_yaml;
use crate::text::{clean_name, normalize_host, parse_uuid, safe_tag};
use crate::yaml::Val;
use crate::{Level, Note, Place};

/// 解析 Clash YAML 里的一条代理线路。返回 `None` 表示已跳过并在 `notes` 记了原因。
pub(crate) fn parse_proxy_yaml(val: &Val, notes: &mut Vec<Note>) -> Option<(String, LineDraft)> {
    parse_proxy_yaml_opts(val, false, notes)
}

/// 解析 Clash YAML 里的一条代理线路；`raw_note_name` 为真时在说明里写配置里的原名。
pub(crate) fn parse_proxy_yaml_opts(
    val: &Val,
    raw_note_name: bool,
    notes: &mut Vec<Note>,
) -> Option<(String, LineDraft)> {
    if val.as_map().is_none() {
        notes.push(drop_note("", "线路条目不是键值表，已跳过"));
        return None;
    }
    let raw_name = val.get("name").and_then(Val::as_str).unwrap_or_default().into_owned();
    let name = {
        let c = clean_name(&raw_name);
        if c.is_empty() { "未命名".to_string() } else { c }
    };
    let note_name = if raw_note_name { raw_name.as_str() } else { name.as_str() };
    let tidied = match LINE.tidy(val) {
        Ok(tidied) => tidied,
        Err(key) => {
            notes.push(odd_note(Place::Line, note_name, &key));
            return None;
        }
    };
    let val = tidied.as_ref().unwrap_or(val);
    let Some(proto_raw) = val.get("type").and_then(Val::as_non_empty) else {
        notes.push(drop_note(note_name, "线路缺少协议类型，已跳过"));
        return None;
    };
    let proto = proto_raw.trim().to_ascii_lowercase();
    let no_udp = val.get("udp").and_then(Val::as_bool) == Some(false);
    note_client_fp(
        note_name,
        val.get("client-fingerprint").and_then(Val::as_str).as_deref(),
        notes,
    );

    let res = match proto.as_str() {
        "vless" => parse_vless_yaml(note_name, val, no_udp, notes),
        "vmess" => parse_vmess_yaml(note_name, val, no_udp, notes),
        "trojan" => parse_trojan_yaml(note_name, val, no_udp, notes),
        "ss" | "shadowsocks" => parse_ss_yaml(note_name, val, no_udp, notes),
        "hysteria2" | "hy2" => parse_hy2_yaml(note_name, val, no_udp, notes),
        "naive" => parse_naive_yaml(note_name, val, no_udp, notes),
        "2simple" => parse_two_simple_yaml(note_name, val, no_udp),
        "wireguard" | "wg" => parse_wg_yaml(note_name, val, no_udp, notes),
        "http" => parse_http_yaml(note_name, val, notes),
        "socks5" => parse_socks_yaml(note_name, val, no_udp, notes),
        DIRECT => parse_direct_yaml(note_name, val, no_udp, notes),
        _ => {
            let msg = match safe_tag(&proto) {
                Some(tag) => format!("不支持 {tag} 协议"),
                None => "不支持该线路协议".to_string(),
            };
            notes.push(Note {
                place: Place::Line,
                name: note_name.into(),
                level: Level::Dropped,
                why: msg.into(),
            });
            return None;
        }
    };
    match res.and_then(|line| Ok((read_way(val, &line)?, hide::kept(val, line)?))) {
        Ok((via, mut line)) => {
            // `LineDraft.name` 始终用清洗后的名字，只有 `notes` 保留原名。
            line.name = name.into();
            // 先写原名，线路和组都认全了以后再对上号（`LineBook::settle_vias`）。
            line.via = via.map(Aim::Line);
            Some((raw_name, line))
        }
        Err(why) => {
            notes.push(drop_note(note_name, why));
            None
        }
    }
}

/// 要先走哪条线路。写了要从哪张网卡出去的做不到：不照办的话，就从别的网卡出去了。
/// 直连线路自己会说。
fn read_way(val: &Val, line: &LineDraft) -> Result<Option<Box<str>>, &'static str> {
    if &*line.kind != DIRECT && names_a_card(val) {
        return Err("线路指定了网卡（interface-name、routing-mark），暂不支持，已跳过");
    }
    let via =
        val.text("dialer-proxy").map_err(|()| "先走哪条线路（dialer-proxy）写得读不懂，已跳过")?;
    Ok(via.map(|raw| (*raw).into()))
}

fn drop_note(name: &str, why: &str) -> Note {
    Note { place: Place::Line, name: name.into(), level: Level::Dropped, why: why.into() }
}

pub(crate) fn read_server_port(val: &Val) -> Result<(String, u16), &'static str> {
    let raw_server = val.get("server").and_then(Val::as_non_empty).ok_or("缺少服务器地址")?;
    let server = normalize_host(&raw_server).ok_or("服务器地址格式不对")?;
    let port = val.get("port").and_then(Val::as_u16).filter(|p| *p > 0).ok_or("端口不对")?;
    Ok((server, port))
}

fn parse_vless_yaml(
    name: &str,
    val: &Val,
    no_udp: bool,
    notes: &mut Vec<Note>,
) -> Result<LineDraft, &'static str> {
    let (server, port) = read_server_port(val)?;
    let raw_uuid = val.get("uuid").and_then(Val::as_non_empty).ok_or("VLESS 缺少 uuid")?;
    let uuid = parse_uuid(&raw_uuid).ok_or("VLESS 的 uuid 格式不对")?;
    if let Some(enc) = val.get("encryption").and_then(Val::as_non_empty)
        && !enc.trim().eq_ignore_ascii_case("none")
    {
        return Err("不支持非空的 VLESS 加密参数");
    }
    let flow = parse_vless_flow(name, val.get("flow").and_then(Val::as_str).as_deref(), notes)?;
    let (carry, carry_host) = parse_carry_yaml(val)?;
    if flow.is_some() && carry.is_some() {
        return Err("xtls-rprx-vision 不能与额外的传输方式同时使用");
    }
    let secure = parse_secure_yaml(name, val, &server, carry_host.as_deref(), false, notes)?;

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
        no_udp,
        settings,
    })
}

pub(crate) fn parse_vless_flow(
    name: &str,
    raw: Option<&str>,
    notes: &mut Vec<Note>,
) -> Result<Option<String>, &'static str> {
    let Some(t) = raw.map(str::trim).filter(|s| !s.is_empty()) else { return Ok(None) };
    if t == "xtls-rprx-vision" {
        Ok(Some(t.to_string()))
    } else if t == "xtls-rprx-vision-udp443" {
        notes.push(Note {
            place: Place::Line,
            name: name.into(),
            level: Level::Changed,
            why: "flow 里的 -udp443 后缀已改写为标准 xtls-rprx-vision".into(),
        });
        Ok(Some("xtls-rprx-vision".to_string()))
    } else {
        Err("不支持该 VLESS 流控方式（只支持 xtls-rprx-vision）")
    }
}

fn parse_vmess_yaml(
    name: &str,
    val: &Val,
    no_udp: bool,
    notes: &mut Vec<Note>,
) -> Result<LineDraft, &'static str> {
    let (server, port) = read_server_port(val)?;
    let raw_uuid = val.get("uuid").and_then(Val::as_non_empty).ok_or("VMess 缺少 uuid")?;
    let uuid = parse_uuid(&raw_uuid).ok_or("VMess 的 uuid 格式不对")?;
    let aid = val.get_any(&["alterId", "alter-id", "aid"]).and_then(Val::as_u64).unwrap_or(0);
    if aid != 0 {
        return Err("VMess 的 alterId 不为 0，属于已经淘汰、不安全的旧写法");
    }
    let cipher = normalize_vmess_cipher(
        val.get_any(&["cipher", "security"]).and_then(Val::as_str).as_deref(),
    )?;
    let (carry, carry_host) = parse_carry_yaml(val)?;
    let secure = parse_secure_yaml(name, val, &server, carry_host.as_deref(), false, notes)?;

    let mut settings = Table::new();
    settings.insert("uuid".into(), toml::Value::String(uuid));
    settings.insert("cipher".into(), toml::Value::String(cipher.into()));
    if val.get("global-padding").and_then(Val::as_bool) == Some(true) {
        settings.insert("padding".into(), toml::Value::Boolean(true));
    }
    if val.get("authenticated-length").and_then(Val::as_bool) == Some(true) {
        settings.insert("authenticated_length".into(), toml::Value::Boolean(true));
    }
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
        no_udp,
        settings,
    })
}

pub(crate) fn normalize_vmess_cipher(raw: Option<&str>) -> Result<&'static str, &'static str> {
    match raw.map(str::trim).unwrap_or("auto").to_ascii_lowercase().as_str() {
        "" | "auto" => Ok("auto"),
        "aes-128-gcm" => Ok("aes-128-gcm"),
        "chacha20-poly1305" => Ok("chacha20-poly1305"),
        "none" => Ok("none"),
        "zero" => Ok("zero"),
        _ => Err("不支持该 VMess 加密方式"),
    }
}

fn parse_trojan_yaml(
    name: &str,
    val: &Val,
    no_udp: bool,
    notes: &mut Vec<Note>,
) -> Result<LineDraft, &'static str> {
    let (server, port) = read_server_port(val)?;
    let password = val.get("password").and_then(Val::as_non_empty).ok_or("Trojan 缺少密码")?;
    if val.get("ss-opts").and_then(|s| s.get("enabled")).and_then(Val::as_bool) == Some(true) {
        return Err("暂不支持 Trojan-Go 内层 Shadowsocks 加密");
    }
    let (carry, carry_host) = parse_carry_yaml(val)?;
    let secure = parse_secure_yaml(name, val, &server, carry_host.as_deref(), true, notes)?
        .ok_or("Trojan 必须启用加密")?;

    let mut settings = Table::new();
    settings.insert("password".into(), toml::Value::String(password.into_owned()));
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
        no_udp,
        settings,
    })
}
