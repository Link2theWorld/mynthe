//! 整份配置里的本机入口与域名嗅探。
//!
//! 管：`mixed-port`/`port`/`socks-port`/`bind-address`/`allow-lan`/`authentication`/
//! `skip-auth-prefixes`/`listeners`/`sniffer`。
//! 不管：虚拟网卡（见 `tun.rs`）、网页控制接口（见 `web.rs`）和线路/组/规则解析。

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use model::{Listen, PeekSpec, Ports, Secret, User};

use crate::text::safe_tag;
use crate::yaml::Val;
use crate::{Level, Note, Place};

/// 读顶层代理端口与 `listeners`，生成 `draft.listen`。
pub(crate) fn parse_listens(root: &Val, notes: &mut Vec<Note>) -> Vec<Listen> {
    if has_non_empty_content(root.get("skip-auth-prefixes")) {
        notes.push(other_note(
            "skip-auth-prefixes",
            Level::Changed,
            "不支持免口令网段（skip-auth-prefixes），所有连接照样需要口令",
        ));
    }

    let (users, auth_blocked) = parse_top_auth(root.get("authentication"), notes);
    let (bind_ip, open) = parse_bind(root, notes);

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for (key, door_name) in
        [("mixed-port", "DEFAULT-MIXED"), ("port", "DEFAULT-HTTP"), ("socks-port", "DEFAULT-SOCKS")]
    {
        let Some(val) = root.get(key) else { continue };
        if matches!(val, Val::Null) {
            continue;
        }
        let Some(port) = val.as_u16() else {
            notes.push(other_note(key, Level::Dropped, "端口写得不对，已跳过"));
            continue;
        };
        if port == 0 || auth_blocked {
            continue;
        }
        let addr = SocketAddr::new(bind_ip, port);
        if !seen.insert(addr) {
            notes.push(other_note(key, Level::Dropped, "和前面的本机口子地址重复，已跳过"));
            continue;
        }
        out.push(Listen { name: door_name.into(), address: addr, open, users: users.clone() });
    }

    parse_listeners(root, &mut seen, &mut out, notes);
    out
}

fn parse_bind(root: &Val, notes: &mut Vec<Note>) -> (IpAddr, bool) {
    let allow_lan = match root.get("allow-lan") {
        None | Some(Val::Null) => false,
        Some(v) => match v.as_bool() {
            Some(b) => b,
            None => {
                notes.push(other_note(
                    "allow-lan",
                    Level::Changed,
                    "allow-lan 写得不对，已按仅限本机处理",
                ));
                false
            }
        },
    };
    if !allow_lan {
        return (IpAddr::V4(Ipv4Addr::LOCALHOST), false);
    }
    match root.get("bind-address") {
        None | Some(Val::Null) => (IpAddr::V4(Ipv4Addr::UNSPECIFIED), true),
        Some(v) => match v.as_str() {
            Some(s) => {
                let t = s.trim();
                if t.is_empty() || t == "*" {
                    (IpAddr::V4(Ipv4Addr::UNSPECIFIED), true)
                } else if let Some(ip) = parse_ip_literal(t) {
                    (ip, true)
                } else {
                    notes.push(other_note(
                        "bind-address",
                        Level::Changed,
                        "bind-address 写得不对，已改回仅听本机地址",
                    ));
                    (IpAddr::V4(Ipv4Addr::LOCALHOST), false)
                }
            }
            None => {
                notes.push(other_note(
                    "bind-address",
                    Level::Changed,
                    "bind-address 写得不对，已改回仅听本机地址",
                ));
                (IpAddr::V4(Ipv4Addr::LOCALHOST), false)
            }
        },
    }
}

/// 解析 `authentication`；如果用户明确写了非空列表但全部不合法，阻止无口令开放端口。
fn parse_top_auth(val: Option<&Val>, notes: &mut Vec<Note>) -> (Vec<User>, bool) {
    let Some(v) = val else { return (Vec::new(), false) };
    if matches!(v, Val::Null) {
        return (Vec::new(), false);
    }
    let Some(items) = v.as_str_list() else {
        notes.push(other_note(
            "authentication",
            Level::Dropped,
            "authentication 格式不对，为避免无口令开放已跳过默认口子",
        ));
        return (Vec::new(), true);
    };
    if items.is_empty() {
        return (Vec::new(), false);
    }
    let users = parse_colon_users(&items, "authentication", notes);
    if users.is_empty() {
        notes.push(other_note(
            "authentication",
            Level::Dropped,
            "登录口令全部写得不对，为避免无口令开放已跳过默认口子",
        ));
        return (Vec::new(), true);
    }
    (users, false)
}

fn parse_colon_users(items: &[String], owner: &str, notes: &mut Vec<Note>) -> Vec<User> {
    let mut users = Vec::new();
    for entry in items {
        let Some((name, pass)) = entry.split_once(':') else {
            notes.push(other_note(
                owner,
                Level::Dropped,
                "登录口令格式不对（需要 名字:口令），已跳过",
            ));
            continue;
        };
        if name.is_empty() || pass.is_empty() {
            notes.push(other_note(owner, Level::Dropped, "登录口令的名字或密码为空，已跳过"));
            continue;
        }
        users.push(User { name: name.into(), password: Secret::new(pass.to_string()) });
    }
    users
}

fn parse_listeners(
    root: &Val,
    seen: &mut HashSet<SocketAddr>,
    out: &mut Vec<Listen>,
    notes: &mut Vec<Note>,
) {
    let Some(val) = root.get("listeners") else { return };
    if matches!(val, Val::Null) {
        return;
    }
    let Some(seq) = val.as_seq() else {
        notes.push(other_note("listeners", Level::Dropped, "listeners 不是列表，已跳过"));
        return;
    };
    for item in seq {
        parse_one_listener(item, seen, out, notes);
    }
}

fn parse_one_listener(
    item: &Val,
    seen: &mut HashSet<SocketAddr>,
    out: &mut Vec<Listen>,
    notes: &mut Vec<Note>,
) {
    if item.as_map().is_none() {
        notes.push(other_note("listeners", Level::Dropped, "额外入口条目不是键值表，已跳过"));
        return;
    }
    let name =
        item.get("name").and_then(Val::as_str).map(|s| s.trim().to_string()).unwrap_or_default();
    let owner = if name.is_empty() { "listeners" } else { name.as_str() };
    let kind = item
        .get("type")
        .and_then(Val::as_non_empty)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if !matches!(kind.as_str(), "mixed" | "http" | "socks") {
        let why = match safe_tag(&kind) {
            Some(tag) => format!("不支持 {tag} 类型的入口，已跳过"),
            None => "入口类型缺失或不支持，已跳过".to_string(),
        };
        notes.push(other_note(owner, Level::Dropped, &why));
        return;
    }
    let Some(port) = item.get("port").and_then(Val::as_u16).filter(|p| *p > 0) else {
        notes.push(other_note(owner, Level::Dropped, "入口端口缺失或不对，已跳过"));
        return;
    };
    let Some((ip, open)) = parse_listener_ip(item.get("listen")) else {
        notes.push(other_note(owner, Level::Dropped, "入口监听地址写得不对，已跳过"));
        return;
    };
    let Some(users) = parse_listener_users(item, owner, notes) else {
        return;
    };
    if item.get("proxy").and_then(Val::as_non_empty).is_some()
        || item.get("rule").and_then(Val::as_non_empty).is_some()
    {
        notes.push(other_note(
            owner,
            Level::Changed,
            "暂不支持为单个入口单独指定出口或子规则，将按总规则分流",
        ));
    }
    let addr = SocketAddr::new(ip, port);
    if !seen.insert(addr) {
        notes.push(other_note(owner, Level::Dropped, "和前面的本机口子地址重复，已跳过"));
        return;
    }
    out.push(Listen { name: name.into(), address: addr, open, users });
}

fn parse_listener_ip(val: Option<&Val>) -> Option<(IpAddr, bool)> {
    let Some(v) = val else {
        // 没写监听地址时只听本机，避免悄悄对外开放。
        return Some((IpAddr::V4(Ipv4Addr::LOCALHOST), false));
    };
    if matches!(v, Val::Null) {
        return Some((IpAddr::V4(Ipv4Addr::LOCALHOST), false));
    }
    let text = v.as_str()?;
    let t = text.trim();
    if t.is_empty() {
        return Some((IpAddr::V4(Ipv4Addr::LOCALHOST), false));
    }
    if t == "*" {
        return Some((IpAddr::V4(Ipv4Addr::UNSPECIFIED), true));
    }
    let ip = parse_ip_literal(t)?;
    Some((ip, !ip.is_loopback()))
}

/// 解析单个 `listeners` 条目的 `users` 或 `authentication`。返回 `None` 表示声明了口令但全部无效。
fn parse_listener_users(item: &Val, owner: &str, notes: &mut Vec<Note>) -> Option<Vec<User>> {
    let mut users = Vec::new();
    let mut declared = false;
    if let Some(val) = item.get("users")
        && !matches!(val, Val::Null)
    {
        let Some(seq) = val.as_seq() else {
            notes.push(other_note(owner, Level::Dropped, "入口 users 格式不对，已跳过该入口"));
            return None;
        };
        if !seq.is_empty() {
            declared = true;
            for entry in seq {
                let u = entry.get("username").and_then(Val::as_non_empty);
                let p = entry.get("password").and_then(Val::as_non_empty);
                match (u, p) {
                    (Some(name), Some(pass)) => users.push(User {
                        name: name.into_owned().into(),
                        password: Secret::new(pass.into_owned()),
                    }),
                    _ => notes.push(other_note(
                        owner,
                        Level::Dropped,
                        "入口 users 里有缺少用户名或口令的项，已跳过",
                    )),
                }
            }
        }
    }
    if let Some(val) = item.get("authentication")
        && !matches!(val, Val::Null)
    {
        let Some(list) = val.as_str_list() else {
            notes.push(other_note(owner, Level::Dropped, "入口口令格式不对，已跳过该入口"));
            return None;
        };
        if !list.is_empty() {
            declared = true;
            users.extend(parse_colon_users(&list, owner, notes));
        }
    }
    if declared && users.is_empty() {
        notes.push(other_note(
            owner,
            Level::Dropped,
            "入口声明了登录口令但全部无效，为避免无口令开放已跳过该入口",
        ));
        return None;
    }
    Some(users)
}

/// 读 `sniffer` 配置，合并 `sniff` 下各项的 `ports`，没写时用默认端口列表。
pub(crate) fn parse_sniffer(root: &Val, notes: &mut Vec<Note>) -> Option<PeekSpec> {
    let val = root.get("sniffer")?;
    if matches!(val, Val::Null) {
        return None;
    }
    if val.as_map().is_none() {
        notes.push(other_note("sniffer", Level::Dropped, "sniffer 配置不是键值表，已跳过"));
        return None;
    }
    if val.get("enable").and_then(Val::as_bool) != Some(true) {
        return None;
    }
    let mut ports = Vec::new();
    if let Some(sniff) = val.get("sniff")
        && !matches!(sniff, Val::Null)
    {
        let Some(entries) = sniff.as_map() else {
            notes.push(other_note("sniffer", Level::Changed, "sniff 不是键值表，已改用默认端口"));
            return Some(PeekSpec::default());
        };
        for (_, cfg) in entries {
            let Some(pv) = cfg.get("ports") else { continue };
            if matches!(pv, Val::Null) {
                continue;
            }
            let Some(list) = pv.as_str_list() else {
                notes.push(other_note("sniffer", Level::Dropped, "嗅探端口列表格式不对，已跳过"));
                continue;
            };
            for raw in list {
                let t = raw.trim();
                if t.is_empty() {
                    continue;
                }
                match Ports::parse(t).filter(|p| p.from > 0) {
                    Some(p) => {
                        if !ports.contains(&p) {
                            ports.push(p);
                        }
                    }
                    None => notes.push(other_note(
                        "sniffer",
                        Level::Dropped,
                        "嗅探端口格式不对，已跳过",
                    )),
                }
            }
        }
    }
    if ports.is_empty() { Some(PeekSpec::default()) } else { Some(PeekSpec { ports }) }
}

pub(crate) fn has_non_empty_content(val: Option<&Val>) -> bool {
    let Some(v) = val else { return false };
    match v {
        Val::Null => false,
        Val::Str(s) => !s.trim().is_empty(),
        Val::Seq(xs) => !xs.is_empty(),
        Val::Map(entries) => !entries.is_empty(),
        Val::Bool(_) | Val::Int(_) | Val::UInt(_) | Val::Float(_) => true,
    }
}

pub(crate) fn parse_ip_literal(raw: &str) -> Option<IpAddr> {
    let t = raw.trim();
    if t.eq_ignore_ascii_case("localhost") {
        return Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    let bare = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(t);
    bare.parse::<IpAddr>().ok()
}

pub(crate) fn other_note(name: &str, level: Level, why: &str) -> Note {
    Note { place: Place::Other, name: name.into(), level, why: why.into() }
}
