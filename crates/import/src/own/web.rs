//! 整份配置里的网页控制接口与不支持项检查。
//!
//! 管：`external-controller`、`secret`、`external-ui`、`external-controller-cors`、
//! 以及 `dns.listen`/`tunnels`/`mesh`/`mitm`/`ipv6` 提示。
//! 不管：本机代理口子和嗅探（见 `doors.rs`）与虚拟网卡（见 `tun.rs`）。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use model::{Host, Secret, WebSpec};

use crate::own::doors::{has_non_empty_content, other_note, parse_ip_literal};
use crate::set::sanitize_rel_path;
use crate::yaml::Val;
use crate::{Level, Note, Place};

/// 读 `external-controller` / `secret` / `external-ui` / `external-controller-cors`。
pub(crate) fn parse_web(root: &Val, folder: &Path, notes: &mut Vec<Note>) -> Option<WebSpec> {
    let ctrl_val = root.get("external-controller")?;
    if matches!(ctrl_val, Val::Null) {
        return None;
    }
    let Some(raw_ctrl) = ctrl_val.as_str() else {
        notes.push(other_note(
            "external-controller",
            Level::Dropped,
            "网页控制接口地址写得不对，已跳过",
        ));
        return None;
    };
    let ctrl_trimmed = raw_ctrl.trim();
    if ctrl_trimmed.is_empty() {
        return None;
    }
    let Some(address) = parse_controller_addr(ctrl_trimmed) else {
        notes.push(other_note(
            "external-controller",
            Level::Dropped,
            "网页控制接口地址写得不对，已跳过",
        ));
        return None;
    };
    let secret = root
        .get("secret")
        .and_then(Val::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.into_owned());
    let Some(token) = secret else {
        notes.push(other_note(
            "external-controller",
            Level::Dropped,
            "网页控制接口没有设置口令，出于安全已关闭",
        ));
        return None;
    };
    let open = !address.ip().is_loopback();
    let ui_folder = parse_external_ui(root.get("external-ui"), folder, notes);
    let pages = parse_cors_pages(root.get("external-controller-cors"), notes);
    Some(WebSpec { address, token: Secret::new(token), open, pages, folder: ui_folder })
}

fn parse_external_ui(val: Option<&Val>, folder: &Path, notes: &mut Vec<Note>) -> Option<PathBuf> {
    let v = val?;
    if matches!(v, Val::Null) {
        return None;
    }
    let Some(raw) = v.as_str() else {
        notes.push(other_note("external-ui", Level::Dropped, "控制面板路径格式不对，已跳过"));
        return None;
    };
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    match sanitize_rel_path(t) {
        Some(rel) => Some(folder.join(rel)),
        None => {
            notes.push(other_note(
                "external-ui",
                Level::Dropped,
                "控制面板路径不安全（只允许不含 .. 的相对路径），已跳过",
            ));
            None
        }
    }
}

fn parse_cors_pages(val: Option<&Val>, notes: &mut Vec<Note>) -> Vec<Box<str>> {
    let mut pages = Vec::new();
    let Some(v) = val else { return pages };
    if matches!(v, Val::Null) {
        return pages;
    }
    if v.as_map().is_none() {
        notes.push(other_note(
            "external-controller-cors",
            Level::Dropped,
            "跨域配置不是键值表，已跳过",
        ));
        return pages;
    }
    let Some(origins) = v.get("allow-origins") else { return pages };
    if matches!(origins, Val::Null) {
        return pages;
    }
    let Some(list) = origins.as_str_list() else {
        notes.push(other_note(
            "external-controller-cors",
            Level::Dropped,
            "allow-origins 格式不对，已跳过",
        ));
        return pages;
    };
    for raw in list {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        if t == "*" {
            notes.push(other_note(
                "external-controller-cors",
                Level::Changed,
                "出于安全不允许通配来源（*），已跳过；请填写具体网页地址",
            ));
            continue;
        }
        let cleaned = t.strip_suffix('/').unwrap_or(t);
        if is_valid_origin(cleaned) {
            pages.push(cleaned.into());
        } else {
            notes.push(other_note(
                "external-controller-cors",
                Level::Dropped,
                "跨域允许来源格式不对，已跳过",
            ));
        }
    }
    pages
}

fn is_valid_origin(raw: &str) -> bool {
    let Some((scheme, rest)) = raw.split_once("://") else { return false };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    if rest.is_empty() || rest.contains(['/', '?', '#', ' ', '\t', '\r', '\n']) {
        return false;
    }
    let (host, port) = if let Some(after) = rest.strip_prefix('[') {
        let Some((h, tail)) = after.split_once(']') else { return false };
        let port = match tail {
            "" => Some(443),
            t => t.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()).filter(|p| *p > 0),
        };
        (h, port)
    } else if let Some((h, p)) = rest.rsplit_once(':')
        && !h.contains(':')
    {
        (h, p.parse::<u16>().ok().filter(|n| *n > 0))
    } else {
        (rest, Some(443))
    };
    port.is_some() && Host::parse(host).is_ok()
}

/// 提示 `dns.listen`、`tunnels`、`mesh`、`mitm` 等整份配置里暂不支持的项，以及写错的 `ipv6`。
pub(crate) fn note_unsupported_own(root: &Val, notes: &mut Vec<Note>) {
    if let Some(dns) = root.get("dns")
        && let Some(listen) = dns.get("listen")
        && has_non_empty_content(Some(listen))
    {
        notes.push(Note {
            place: Place::Names,
            name: "listen".into(),
            level: Level::Ignored,
            why: "不支持单独开 DNS 监听端口（dns.listen），我们截下所有域名查询，不需要另开口子"
                .into(),
        });
    }
    for (key, why) in [
        ("tunnels", "暂不支持隧道转发（tunnels），已跳过"),
        ("mesh", "暂不支持这种写法的组网配置（mesh），已跳过"),
        ("mitm", "暂不支持中间人抓包（mitm），已跳过"),
    ] {
        if is_active_section(root.get(key)) {
            notes.push(other_note(key, Level::Dropped, why));
        }
    }
    if let Some(v) = root.get("ipv6")
        && !matches!(v, Val::Null)
        && v.as_bool().is_none()
    {
        notes.push(other_note("ipv6", Level::Changed, "ipv6 写得不对，已按关闭处理"));
    }
}

fn is_active_section(val: Option<&Val>) -> bool {
    let Some(v) = val else { return false };
    match v {
        Val::Null | Val::Bool(false) => false,
        Val::Bool(true) | Val::Int(_) | Val::UInt(_) | Val::Float(_) => true,
        Val::Str(s) => !s.trim().is_empty(),
        Val::Seq(xs) => !xs.is_empty(),
        Val::Map(entries) => {
            !entries.is_empty() && v.get("enable").and_then(Val::as_bool) != Some(false)
        }
    }
}

fn parse_controller_addr(raw: &str) -> Option<SocketAddr> {
    if let Some(port_str) = raw.strip_prefix(':') {
        let port = port_str.trim().parse::<u16>().ok().filter(|p| *p > 0)?;
        return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port));
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let (ip_part, tail) = rest.split_once(']')?;
        let port = tail.strip_prefix(':')?.trim().parse::<u16>().ok().filter(|p| *p > 0)?;
        let ip = ip_part.trim().parse::<IpAddr>().ok()?;
        return Some(SocketAddr::new(ip, port));
    }
    let (host, port_str) = raw.rsplit_once(':')?;
    if host.contains(':') {
        return None;
    }
    let port = port_str.trim().parse::<u16>().ok().filter(|p| *p > 0)?;
    let ip = if host.trim() == "*" {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        parse_ip_literal(host)?
    };
    Some(SocketAddr::new(ip, port))
}
