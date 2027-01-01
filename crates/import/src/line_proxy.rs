//! 普通代理线路（`http`、`socks5`）和自己写的直连线路（`direct`）怎么读。

use model::LineDraft;
use toml::Table;

use crate::book::DIRECT;
use crate::carry::{insert_secure, parse_secure_yaml};
use crate::line::read_server_port;
use crate::yaml::Val;
use crate::{Level, Note, Place};

pub(crate) fn parse_http_yaml(
    name: &str,
    val: &Val,
    notes: &mut Vec<Note>,
) -> Result<LineDraft, &'static str> {
    let mut line = parse_proxy(name, "http", val, notes)?;
    let mut headers = Table::new();
    for (key, value) in val.get("headers").and_then(Val::as_map).unwrap_or_default() {
        let value = value.as_str().ok_or("请求头的内容读不懂")?;
        headers.insert(key.to_string(), toml::Value::String(value.into_owned()));
    }
    if !headers.is_empty() {
        line.settings.insert("headers".into(), toml::Value::Table(headers));
    }
    Ok(line)
}

pub(crate) fn parse_socks_yaml(
    name: &str,
    val: &Val,
    no_udp: bool,
    notes: &mut Vec<Note>,
) -> Result<LineDraft, &'static str> {
    let line = parse_proxy(name, "socks5", val, notes)?;
    Ok(LineDraft { no_udp, ..line })
}

fn parse_proxy(
    name: &str,
    kind: &str,
    val: &Val,
    notes: &mut Vec<Note>,
) -> Result<LineDraft, &'static str> {
    let (server, port) = read_server_port(val)?;
    let mut settings = Table::new();
    for key in ["username", "password"] {
        if let Some(text) = val.get(key).and_then(Val::as_non_empty) {
            settings.insert(key.into(), toml::Value::String(text.into_owned()));
        }
    }
    if let Some(secure) = parse_secure_yaml(name, val, &server, None, false, notes)? {
        insert_secure(&mut settings, secure);
    }
    Ok(LineDraft {
        name: name.into(),
        kind: kind.into(),
        server: server.into(),
        port,
        via: None,
        udp_via: None,
        no_udp: false,
        settings,
    })
}

/// 直连线路只是直连的另一个名字。写明要从哪张网卡出去的不收：不照办的话，
/// 本来要走那张网卡的会从别的地方出去。
pub(crate) fn parse_direct_yaml(
    name: &str,
    val: &Val,
    no_udp: bool,
    notes: &mut Vec<Note>,
) -> Result<LineDraft, &'static str> {
    let set = |key: &str| val.get(key).and_then(Val::as_non_empty).is_some_and(|v| *v != *"0");
    if set("interface-name") || set("routing-mark") {
        return Err("直连线路指定了网卡（interface-name、routing-mark），暂不支持");
    }
    if set("dialer-proxy") {
        return Err("直连线路不能再先走别的线路（dialer-proxy）");
    }
    if no_udp {
        notes.push(Note {
            place: Place::Line,
            name: name.into(),
            level: Level::Changed,
            why: "直连线路写的 udp: false 不起作用，和普通直连一样".into(),
        });
    }
    Ok(LineDraft {
        name: name.into(),
        kind: DIRECT.into(),
        server: "".into(),
        port: 0,
        via: None,
        udp_via: None,
        no_udp: false,
        settings: Table::new(),
    })
}
