//! 整份配置里的虚拟网卡（`tun`）配置解析与假地址段避让。
//!
//! 管：`device`、`mtu`、`inet4-address`、`inet6-address`、`auto-route`、`route-address`、
//! `route-exclude-address`、`dns-hijack`、`include-*`/`exclude-*` 不支持说明，
//! 以及假地址段与网卡地址重叠时的避让。
//! 不管：本机代理端口、嗅探与网页控制接口（见 `doors.rs`）。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use model::{Fake, Net, Own, Routes, TunSpec};

use crate::own::doors::{has_non_empty_content, other_note, parse_ip_literal};
use crate::yaml::Val;
use crate::{Level, Note};

/// 虚拟网卡默认 IPv4 地址（未配置 `inet4-address` 时使用）。
const DEFAULT_TUN_V4: Own = Own { ip: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), bits: 30 };
/// 虚拟网卡默认 IPv6 地址（未配置 `inet6-address` 且启用了 `ipv6` 时使用）。
const DEFAULT_TUN_V6: Own =
    Own { ip: IpAddr::V6(Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1)), bits: 126 };

/// 假地址段与网卡地址重叠时的 IPv4 备选 `/30` 地址。
const ALT_TUN_V4: [Own; 6] = [
    Own { ip: IpAddr::V4(Ipv4Addr::new(198, 19, 0, 1)), bits: 30 },
    DEFAULT_TUN_V4,
    Own { ip: IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), bits: 30 },
    Own { ip: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), bits: 30 },
    Own { ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), bits: 30 },
    Own { ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), bits: 30 },
];

/// 假地址段与网卡地址重叠时的 IPv6 备选 `/126` 地址（ULA 区间）。
const ALT_TUN_V6: [Own; 4] = [
    Own { ip: IpAddr::V6(Ipv6Addr::new(0xfdfe, 0xdcba, 0x9877, 0, 0, 0, 0, 1)), bits: 126 },
    DEFAULT_TUN_V6,
    Own { ip: IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0198, 0x0018, 0, 0, 0, 0, 1)), bits: 126 },
    Own { ip: IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)), bits: 126 },
];

/// 读 `tun` 配置，并在假地址段与网卡地址冲突时挪开网卡地址，保证假地址能走虚拟网卡。
pub(crate) fn parse_tun(
    root: &Val,
    top_v6: bool,
    fake: Option<&Fake>,
    notes: &mut Vec<Note>,
) -> Option<TunSpec> {
    let val = root.get("tun")?;
    if matches!(val, Val::Null) {
        return None;
    }
    let Some(entries) = val.as_map() else {
        notes.push(other_note("tun", Level::Dropped, "tun 配置不是键值表，已跳过"));
        return None;
    };
    if val.get("enable").and_then(Val::as_bool) != Some(true) {
        return None;
    }

    for (k, v) in entries {
        if (k.starts_with("include-") || k.starts_with("exclude-"))
            && has_non_empty_content(Some(v))
        {
            notes.push(other_note(
                k,
                Level::Changed,
                "暂不支持虚拟网卡按程序或按网卡筛选（include-/exclude-），已忽略",
            ));
        }
    }

    let name = parse_tun_device(val.get("device"), notes);
    let mut address = parse_tun_addresses(val, top_v6, notes);
    if let Some(fake_spec) = fake {
        avoid_fake_ip_collision(&mut address, fake_spec, notes);
    }
    let has_v6 = address.iter().any(|a| a.ip.is_ipv6());
    let mtu = parse_tun_mtu(val.get("mtu"), has_v6, notes);
    let routes = parse_tun_routes(val, notes);
    let except = parse_tun_cidrs(
        val,
        &["route-exclude-address", "inet4-route-exclude-address", "inet6-route-exclude-address"],
        "虚拟网卡排除网段格式不对，已跳过",
        notes,
    )
    .unwrap_or_default();
    let take_names = parse_dns_hijack(val.get("dns-hijack"), notes);

    Some(TunSpec { name, address, mtu, routes, except, take_names })
}

fn parse_tun_device(val: Option<&Val>, notes: &mut Vec<Note>) -> Box<str> {
    let Some(v) = val else { return Box::default() };
    if matches!(v, Val::Null) {
        return Box::default();
    }
    let Some(raw) = v.as_str() else {
        notes.push(other_note("tun", Level::Changed, "虚拟网卡名字格式不对，已改由系统自动命名"));
        return Box::default();
    };
    let t = raw.trim();
    if t.is_empty() {
        return Box::default();
    }
    let valid =
        t.len() < 128 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_. ".contains(&b));
    if valid {
        t.into()
    } else {
        notes.push(other_note(
            "tun",
            Level::Changed,
            "虚拟网卡名字包含不支持的字符或过长，已改由系统自动命名",
        ));
        Box::default()
    }
}

fn parse_tun_addresses(val: &Val, top_v6: bool, notes: &mut Vec<Note>) -> Vec<Own> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    collect_own_addrs(val.get("inet4-address"), true, &mut v4, notes);
    collect_own_addrs(val.get("inet6-address"), false, &mut v6, notes);
    if v4.is_empty() {
        v4.push(DEFAULT_TUN_V4);
    }
    if v6.is_empty() && top_v6 {
        v6.push(DEFAULT_TUN_V6);
    }
    v4.extend(v6);
    v4
}

fn collect_own_addrs(val: Option<&Val>, want_v4: bool, out: &mut Vec<Own>, notes: &mut Vec<Note>) {
    let Some(v) = val else { return };
    if matches!(v, Val::Null) {
        return;
    }
    let Some(list) = v.as_str_list() else {
        notes.push(other_note("tun", Level::Dropped, "虚拟网卡地址列表格式不对，已跳过"));
        return;
    };
    for raw in list {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        match parse_own(t).filter(|o| o.ip.is_ipv4() == want_v4) {
            Some(own) => out.push(own),
            None => notes.push(other_note("tun", Level::Dropped, "虚拟网卡地址格式不对，已跳过")),
        }
    }
}

/// 假地址池从 `base + 1` 开始分配（例如 `198.18.0.1`），若与虚拟网卡自身网段重叠，
/// 发出的首个假地址会撞上本机网卡自身地址、被系统当成本机地址而非送进虚拟网卡。
/// 挪开网卡地址而非挪假地址段，既保住配置里的假地址段和路由规则，也不破坏热加载沿用假地址表。
fn avoid_fake_ip_collision(address: &mut Vec<Own>, fake: &Fake, notes: &mut Vec<Note>) {
    let fake_v4 = Net::parse(&fake.v4).ok().filter(|n| n.base.is_ipv4());
    let fake_v6 = fake.v6.as_deref().and_then(|s| Net::parse(s).ok()).filter(|n| n.base.is_ipv6());
    let mut moved = false;
    for own in address.iter_mut() {
        let Some(own_net) = own.net() else { continue };
        match own.ip {
            IpAddr::V4(_) => {
                if let Some(f4) = fake_v4
                    && nets_overlap(own_net, f4)
                    && let Some(alt) = ALT_TUN_V4
                        .iter()
                        .copied()
                        .find(|c| c.net().is_some_and(|n| !nets_overlap(n, f4)))
                {
                    *own = alt;
                    moved = true;
                }
            }
            IpAddr::V6(_) => {
                if let Some(f6) = fake_v6
                    && nets_overlap(own_net, f6)
                    && let Some(alt) = ALT_TUN_V6
                        .iter()
                        .copied()
                        .find(|c| c.net().is_some_and(|n| !nets_overlap(n, f6)))
                {
                    *own = alt;
                    moved = true;
                }
            }
        }
    }
    if moved {
        let mut dedup = Vec::with_capacity(address.len());
        for own in address.drain(..) {
            if !dedup.contains(&own) {
                dedup.push(own);
            }
        }
        *address = dedup;
        notes.push(other_note(
            "tun",
            Level::Changed,
            "虚拟网卡地址与假地址段重叠，已改用不重叠的网卡地址以免首条假地址撞上本机网卡地址",
        ));
    }
}

fn nets_overlap(a: Net, b: Net) -> bool {
    a.contains(b.base) || b.contains(a.base)
}

fn parse_tun_mtu(val: Option<&Val>, has_v6: bool, notes: &mut Vec<Note>) -> u16 {
    let default_mtu = TunSpec::default().mtu;
    let Some(v) = val else { return default_mtu };
    if matches!(v, Val::Null) {
        return default_mtu;
    }
    // RFC 791 第 3.1 节（IPv4 最小 576）、RFC 8200 第 5 节（IPv6 最小 1280）。
    let min_mtu = if has_v6 { 1280 } else { 576 };
    match v.as_u16() {
        Some(mtu) if mtu >= min_mtu => mtu,
        _ => {
            notes.push(other_note(
                "tun",
                Level::Changed,
                "虚拟网卡 MTU 不合规或过小，已改用默认值",
            ));
            default_mtu
        }
    }
}

fn parse_tun_routes(val: &Val, notes: &mut Vec<Note>) -> Routes {
    if let Some(ar) = val.get("auto-route")
        && !matches!(ar, Val::Null)
    {
        match ar.as_bool() {
            Some(false) => return Routes::Outside,
            Some(true) => {}
            None => notes.push(other_note(
                "tun",
                Level::Changed,
                "auto-route 写得不对，已按自动设路由处理",
            )),
        }
    }
    match parse_tun_cidrs(
        val,
        &["route-address", "inet4-route-address", "inet6-route-address"],
        "虚拟网卡接管网段格式不对，已跳过",
        notes,
    ) {
        Some(nets) => Routes::Only(nets),
        None => Routes::All,
    }
}

fn parse_tun_cidrs(
    val: &Val,
    keys: &[&str],
    bad_msg: &str,
    notes: &mut Vec<Note>,
) -> Option<Vec<Net>> {
    let mut configured = false;
    let mut nets = Vec::new();
    for key in keys {
        let Some(v) = val.get(key) else { continue };
        if matches!(v, Val::Null) {
            continue;
        }
        let Some(list) = v.as_str_list() else {
            configured = true;
            notes.push(other_note("tun", Level::Dropped, bad_msg));
            continue;
        };
        if list.is_empty() {
            continue;
        }
        configured = true;
        for raw in list {
            let t = raw.trim();
            if t.is_empty() {
                continue;
            }
            match Net::parse(t) {
                Ok(net) => nets.push(net),
                Err(_) => notes.push(other_note("tun", Level::Dropped, bad_msg)),
            }
        }
    }
    configured.then_some(nets)
}

fn parse_dns_hijack(val: Option<&Val>, notes: &mut Vec<Note>) -> bool {
    let Some(v) = val else { return false };
    if matches!(v, Val::Null) {
        return false;
    }
    let Some(list) = v.as_str_list() else {
        notes.push(other_note("tun", Level::Changed, "dns-hijack 格式不对，已关闭 53 端口劫持"));
        return false;
    };
    list.iter().any(|item| is_port_53_hijack(item))
}

fn is_port_53_hijack(raw: &str) -> bool {
    let t = raw.trim();
    let rest = match t.split_once("://") {
        Some((scheme, after))
            if scheme.eq_ignore_ascii_case("udp") || scheme.eq_ignore_ascii_case("tcp") =>
        {
            after.trim()
        }
        Some(_) => return false,
        None => t,
    };
    let port_str = if let Some(after_open) = rest.strip_prefix('[') {
        let Some((_, after_close)) = after_open.split_once(']') else { return false };
        let Some(p) = after_close.strip_prefix(':') else { return false };
        p
    } else if let Some((host, p)) = rest.rsplit_once(':')
        && !host.contains(':')
    {
        p
    } else {
        return false;
    };
    port_str.trim().parse::<u16>() == Ok(53)
}

fn parse_own(raw: &str) -> Option<Own> {
    let (ip_str, bits_str) = raw.split_once('/')?;
    let ip = parse_ip_literal(ip_str.trim())?;
    let bits: u8 = bits_str.trim().parse().ok()?;
    let own = Own { ip, bits };
    own.net().map(|_| own)
}
