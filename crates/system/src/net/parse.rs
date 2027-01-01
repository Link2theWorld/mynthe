//! 解析各系统的路由表、网络变化消息与 `/etc/resolv.conf`。
//!
//! 管：纯字节/文本解析和默认出口挑选（跨平台编译，供各系统代码与乱数据测试共用）。
//! 不管：系统调用（在 `net/{mac,linux,windows,unix}.rs`）和事件防抖（在 `net/watch.rs`）。
//!
//! 协议常量出处：
//! - Darwin `PF_ROUTE` / `NET_RT_DUMP`：XNU `bsd/net/route.h`、`bsd/sys/socket.h`
//! - Linux `rtnetlink`：`<linux/netlink.h>`、`<linux/rtnetlink.h>`（RFC 3549）

use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};

#[cfg(any(unix, test))]
use super::{Outlet, Outlets};

/// 解析上限，防止畸形或超大路由表拖慢解析。
const MAX_ROUTES: usize = 8192;

// ---------- Darwin PF_ROUTE / NET_RT_DUMP 常量（XNU `bsd/net/route.h`） ----------

/// `struct rt_msghdr` 固定长度（字节，macOS/iOS 均包含 56 字节 `rt_metrics`）。
pub(crate) const BSD_RTM_HDR_LEN: usize = 92;
pub(crate) const BSD_RTM_VERSION: u8 = 5;

const BSD_RTM_ADD: u8 = 0x01;
const BSD_RTM_DELETE: u8 = 0x02;
const BSD_RTM_CHANGE: u8 = 0x03;
const BSD_RTM_NEWADDR: u8 = 0x0c;
const BSD_RTM_DELADDR: u8 = 0x0d;
const BSD_RTM_IFINFO: u8 = 0x0e;
const BSD_RTM_IFINFO2: u8 = 0x12;

const BSD_RTF_UP: i32 = 0x1;
const BSD_RTF_HOST: i32 = 0x4;
const BSD_RTF_REJECT: i32 = 0x8;
const BSD_RTF_BLACKHOLE: i32 = 0x1000;
const BSD_RTF_WASCLONED: i32 = 0x20000;
const BSD_RTF_IFSCOPE: i32 = 0x0100_0000;
const BSD_RTF_CONDEMNED: i32 = 0x0200_0000;
const BSD_RTF_DEAD: i32 = 0x2000_0000;

const BSD_RTA_DST: i32 = 0x01;
const BSD_RTA_NETMASK: i32 = 0x04;
const BSD_RTA_IFP: i32 = 0x10;

/// Darwin `bsd/sys/socket.h` 协议族编号。
const DARWIN_AF_INET: u8 = 2;
const DARWIN_AF_LINK: u8 = 18;
const DARWIN_AF_INET6: u8 = 30;

// ---------- Linux rtnetlink 常量（`<linux/rtnetlink.h>`） ----------

pub(crate) const NLMSG_ERROR: u16 = 2;
pub(crate) const NLMSG_DONE: u16 = 3;
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) const NLM_F_REQUEST: u16 = 0x01;
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) const NLM_F_DUMP: u16 = 0x0100 | 0x0200;

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) const RTM_GETROUTE: u16 = 26;

const RTA_OIF: u16 = 4;
const RTA_PRIORITY: u16 = 6;
const RTA_MULTIPATH: u16 = 9;
const RTA_TABLE: u16 = 15;

const RTN_UNICAST: u8 = 1;
const RT_TABLE_MAIN: u32 = 254;
pub(crate) const LINUX_AF_INET: u8 = 2;
pub(crate) const LINUX_AF_INET6: u8 = 10;

/// 从 Darwin `NET_RT_DUMP` 解析出的一条默认路由（前缀长度 0）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BsdDefault {
    pub v6: bool,
    pub if_index: u32,
    pub scoped: bool,
}

/// 从 Linux `RTM_GETROUTE` 解析出的一条 main 表默认路由（前缀长度 0）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LinuxDefault {
    pub v6: bool,
    pub if_index: u32,
    pub metric: u32,
}

/// 一批 Linux `RTM_GETROUTE` 回包状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RtOutcome {
    More,
    Done,
    Error(i32),
}

// =========================================================================
// Darwin NET_RT_DUMP & PF_ROUTE 解析
// =========================================================================

/// 解析 `sysctl(NET_RT_DUMP)` 字节块，提取全部真正的默认路由（前缀长度 0）。
pub(crate) fn parse_bsd_routes(data: &[u8]) -> Vec<BsdDefault> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset + BSD_RTM_HDR_LEN <= data.len() && out.len() < MAX_ROUTES {
        let Some(msglen) = read_u16(data, offset).map(usize::from) else {
            break;
        };
        if msglen < BSD_RTM_HDR_LEN || msglen > data.len() - offset {
            break;
        }
        let Some(msg) = data.get(offset..offset + msglen) else {
            break;
        };
        offset = offset.saturating_add(msglen);
        if let Some(route) = parse_bsd_rtmsg(msg) {
            out.push(route);
        }
    }
    out
}

fn parse_bsd_rtmsg(msg: &[u8]) -> Option<BsdDefault> {
    if *msg.get(2)? != BSD_RTM_VERSION {
        return None;
    }
    let flags = read_i32(msg, 8)?;
    let bad = BSD_RTF_HOST
        | BSD_RTF_REJECT
        | BSD_RTF_BLACKHOLE
        | BSD_RTF_WASCLONED
        | BSD_RTF_CONDEMNED
        | BSD_RTF_DEAD;
    if (flags & BSD_RTF_UP) == 0 || (flags & bad) != 0 {
        return None;
    }
    let addrs = read_i32(msg, 12)?;
    if (addrs & BSD_RTA_DST) == 0 || (addrs & BSD_RTA_NETMASK) == 0 {
        return None;
    }
    let mut if_index = u32::from(read_u16(msg, 4)?);
    let mut cursor = BSD_RTM_HDR_LEN;
    let mut dst_v6 = None;
    let mut zero_mask = false;

    for bit in 0..8 {
        let flag = 1i32 << bit;
        if (addrs & flag) == 0 {
            continue;
        }
        let (sa, next) = take_bsd_sockaddr(msg, cursor)?;
        cursor = next;
        match flag {
            BSD_RTA_DST => dst_v6 = parse_bsd_zero_dst(sa),
            BSD_RTA_NETMASK => {
                if let Some(v6) = dst_v6 {
                    zero_mask = is_bsd_zero_mask(sa, v6);
                }
            }
            BSD_RTA_IFP if if_index == 0 => {
                if let Some(idx) = parse_bsd_ifp_index(sa) {
                    if_index = idx;
                }
            }
            _ => {}
        }
    }

    let v6 = dst_v6?;
    if !zero_mask || if_index == 0 {
        return None;
    }
    Some(BsdDefault { v6, if_index, scoped: (flags & BSD_RTF_IFSCOPE) != 0 })
}

/// 按 XNU `rtsock.c` 的 `ROUNDUP32`（4 字节对齐）读取一条 `sockaddr`。
fn take_bsd_sockaddr(msg: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let sa_len = usize::from(*msg.get(at)?);
    let step = if sa_len == 0 { 4 } else { (sa_len + 3) & !3 };
    let end = at.checked_add(step)?;
    if end > msg.len() {
        return None;
    }
    let used = sa_len.min(step);
    Some((msg.get(at..at + used)?, end))
}

fn parse_bsd_zero_dst(sa: &[u8]) -> Option<bool> {
    let family = *sa.get(1)?;
    match family {
        DARWIN_AF_INET => {
            let addr = sa.get(4..8.min(sa.len())).unwrap_or(&[]);
            addr.iter().all(|&b| b == 0).then_some(false)
        }
        DARWIN_AF_INET6 => {
            let addr = sa.get(8..24.min(sa.len())).unwrap_or(&[]);
            addr.iter().all(|&b| b == 0).then_some(true)
        }
        _ => None,
    }
}

/// 检查 BSD 压缩掩码是否为前缀长度 0（拒绝 `0/1`、`128/1` 这类非零掩码）。
fn is_bsd_zero_mask(sa: &[u8], v6: bool) -> bool {
    if sa.is_empty() {
        return true;
    }
    let start = if v6 { 8 } else { 4 };
    let end = if v6 { 24 } else { 8 };
    let tail = sa.get(start..end.min(sa.len())).unwrap_or(&[]);
    tail.iter().all(|&b| b == 0)
}

fn parse_bsd_ifp_index(sa: &[u8]) -> Option<u32> {
    if *sa.get(1)? != DARWIN_AF_LINK {
        return None;
    }
    let idx = read_u16(sa, 2)?;
    (idx > 0).then(|| u32::from(idx))
}

/// 按系统顺序挑选默认出口：跳过 `except`，未带 `RTF_IFSCOPE` 的优先于带它的。
/// 只有在未带 `RTF_IFSCOPE` 的默认路由恰好被 `except` 排除时，才退回带 `RTF_IFSCOPE` 的，
/// 免得本机根本没有 IPv6 默认路由时误选系统内部 `utun0` 的局部路由。
#[cfg(any(target_os = "macos", target_os = "ios", test))]
pub(crate) fn select_bsd_outlets(
    routes: &[BsdDefault],
    except: Option<&str>,
    mut name_of: impl FnMut(u32) -> Option<Box<str>>,
) -> Outlets {
    let (mut v4_main, mut v4_scoped, mut v4_except_main) = (None, None, false);
    let (mut v6_main, mut v6_scoped, mut v6_except_main) = (None, None, false);

    for &r in routes {
        let Some(name) = name_of(r.if_index) else {
            continue;
        };
        if except.is_some_and(|ex| ex == &*name) {
            if !r.scoped {
                if r.v6 {
                    v6_except_main = true;
                } else {
                    v4_except_main = true;
                }
            }
            continue;
        }
        let target = match (r.v6, r.scoped) {
            (false, false) => &mut v4_main,
            (false, true) => &mut v4_scoped,
            (true, false) => &mut v6_main,
            (true, true) => &mut v6_scoped,
        };
        if target.is_none() {
            *target = Some(Outlet { index: r.if_index, name });
        }
    }
    Outlets {
        v4: v4_main.or_else(|| v4_except_main.then_some(v4_scoped).flatten()),
        v6: v6_main.or_else(|| v6_except_main.then_some(v6_scoped).flatten()),
    }
}

/// 解析 `PF_ROUTE` 套接字收到的数据报，判断其中是否含路由/地址/网卡变化。
pub(crate) fn parse_bsd_event(data: &[u8]) -> bool {
    let mut offset = 0usize;
    while offset + 4 <= data.len() {
        let Some(msglen) = read_u16(data, offset).map(usize::from) else {
            break;
        };
        if msglen < 4 || msglen > data.len() - offset {
            break;
        }
        let version = data.get(offset + 2).copied().unwrap_or(0);
        let kind = data.get(offset + 3).copied().unwrap_or(0);
        offset = offset.saturating_add(msglen);
        if version == BSD_RTM_VERSION
            && matches!(
                kind,
                BSD_RTM_ADD
                    | BSD_RTM_DELETE
                    | BSD_RTM_CHANGE
                    | BSD_RTM_NEWADDR
                    | BSD_RTM_DELADDR
                    | BSD_RTM_IFINFO
                    | BSD_RTM_IFINFO2
            )
        {
            return true;
        }
    }
    false
}

// =========================================================================
// Linux rtnetlink 解析与拼包
// =========================================================================

/// 拼一条 `RTM_GETROUTE` dump 请求（`nlmsghdr` 16B + `rtmsg` 12B = 28B）。
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) fn build_rtm_getroute(family: u8, seq: u32) -> [u8; 28] {
    let mut buf = [0u8; 28];
    put_bytes(&mut buf, 0, &28u32.to_ne_bytes());
    put_bytes(&mut buf, 4, &RTM_GETROUTE.to_ne_bytes());
    put_bytes(&mut buf, 6, &(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    put_bytes(&mut buf, 8, &seq.to_ne_bytes());
    if let Some(slot) = buf.get_mut(16) {
        *slot = family;
    }
    buf
}

/// 解析一帧 `RTM_GETROUTE` 回复，提取 main 表中前缀长度 0 的单播默认路由。
pub(crate) fn parse_linux_routes(data: &[u8], out: &mut Vec<LinuxDefault>) -> RtOutcome {
    let mut offset = 0usize;
    while offset + 16 <= data.len() {
        let Some(nl_len) = read_u32(data, offset).map(|v| v as usize) else {
            break;
        };
        let Some(nl_type) = read_u16(data, offset + 4) else {
            break;
        };
        if nl_len < 16 || nl_len > data.len() - offset {
            break;
        }
        let payload = data.get(offset + 16..offset + nl_len).unwrap_or(&[]);
        if nl_type == NLMSG_DONE {
            return RtOutcome::Done;
        }
        if nl_type == NLMSG_ERROR {
            let err = read_i32(payload, 0).unwrap_or(-22);
            return if err == 0 { RtOutcome::Done } else { RtOutcome::Error(err) };
        }
        if nl_type == RTM_NEWROUTE
            && out.len() < MAX_ROUTES
            && let Some(route) = parse_linux_rtmsg(payload)
        {
            out.push(route);
        }
        let step = align4(nl_len);
        if step == 0 {
            break;
        }
        offset = offset.saturating_add(step);
    }
    RtOutcome::More
}

fn parse_linux_rtmsg(payload: &[u8]) -> Option<LinuxDefault> {
    if payload.len() < 12 {
        return None;
    }
    let v6 = match *payload.first()? {
        LINUX_AF_INET => false,
        LINUX_AF_INET6 => true,
        _ => return None,
    };
    let dst_len = *payload.get(1)?;
    let src_len = *payload.get(2)?;
    let mut table = u32::from(*payload.get(4)?);
    let rtm_type = *payload.get(7)?;
    if dst_len != 0 || src_len != 0 || rtm_type != RTN_UNICAST {
        return None;
    }

    let mut oif = 0u32;
    let mut metric = 0u32;
    let mut at = 12usize;
    while at + 4 <= payload.len() {
        let rta_len = usize::from(read_u16(payload, at)?);
        let rta_type = read_u16(payload, at + 2)?;
        if rta_len < 4 || rta_len > payload.len() - at {
            break;
        }
        let val = payload.get(at + 4..at + rta_len).unwrap_or(&[]);
        match rta_type {
            RTA_TABLE => {
                if let Some(t) = read_u32(val, 0) {
                    table = t;
                }
            }
            RTA_OIF => {
                if let Some(idx) = read_u32(val, 0) {
                    oif = idx;
                }
            }
            RTA_PRIORITY => {
                if let Some(m) = read_u32(val, 0) {
                    metric = m;
                }
            }
            RTA_MULTIPATH if oif == 0 => {
                // `struct rtnexthop` 偏移 4..8 为 `rtnh_ifindex(i32)`。
                if let Some(idx) = read_i32(val, 4).and_then(|v| u32::try_from(v).ok()) {
                    oif = idx;
                }
            }
            _ => {}
        }
        let step = align4(rta_len);
        if step == 0 {
            break;
        }
        at = at.saturating_add(step);
    }

    if table != RT_TABLE_MAIN || oif == 0 {
        return None;
    }
    Some(LinuxDefault { v6, if_index: oif, metric })
}

/// 从 Linux 默认路由中按跃点数最小挑选 v4 / v6 默认出口，跳过 `except`。
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) fn select_linux_outlets(
    routes: &[LinuxDefault],
    except: Option<&str>,
    mut name_of: impl FnMut(u32) -> Option<Box<str>>,
) -> Outlets {
    let mut best_v4: Option<(u32, Outlet)> = None;
    let mut best_v6: Option<(u32, Outlet)> = None;
    for &r in routes {
        let slot = if r.v6 { &mut best_v6 } else { &mut best_v4 };
        if slot.as_ref().is_some_and(|(m, _)| r.metric >= *m) {
            continue;
        }
        let Some(name) = name_of(r.if_index) else {
            continue;
        };
        if except.is_some_and(|ex| ex == &*name) {
            continue;
        }
        *slot = Some((r.metric, Outlet { index: r.if_index, name }));
    }
    Outlets { v4: best_v4.map(|(_, o)| o), v6: best_v6.map(|(_, o)| o) }
}

/// 解析 `NETLINK_ROUTE` 广播帧，判断是否包含路由、地址或网卡变化。
pub(crate) fn parse_linux_event(data: &[u8]) -> bool {
    let mut offset = 0usize;
    while offset + 16 <= data.len() {
        let Some(nl_len) = read_u32(data, offset).map(|v| v as usize) else {
            break;
        };
        let Some(nl_type) = read_u16(data, offset + 4) else {
            break;
        };
        if nl_len < 16 || nl_len > data.len() - offset {
            break;
        }
        let step = align4(nl_len);
        if step == 0 {
            break;
        }
        offset = offset.saturating_add(step);
        if matches!(
            nl_type,
            RTM_NEWLINK | RTM_DELLINK | RTM_NEWADDR | RTM_DELADDR | RTM_NEWROUTE | RTM_DELROUTE
        ) {
            return true;
        }
    }
    false
}

// =========================================================================
// `/etc/resolv.conf` 解析
// =========================================================================

/// 解析 `/etc/resolv.conf` 文本：保留顺序、去重、为链路本地 IPv6 带上范围编号、跳过 `except`。
pub(crate) fn parse_resolv_conf(
    text: &str,
    except_name: Option<&str>,
    except_index: Option<u32>,
    zone_to_index: impl Fn(&str) -> Option<u32>,
    skip_ip: impl Fn(IpAddr) -> bool,
) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        if parts.next() != Some("nameserver") {
            continue;
        }
        let Some(token) = parts.next() else {
            continue;
        };
        let Some(addr) =
            parse_nameserver_token(token, except_name, except_index, &zone_to_index, &skip_ip)
        else {
            continue;
        };
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    out
}

fn parse_nameserver_token(
    token: &str,
    except_name: Option<&str>,
    except_index: Option<u32>,
    zone_to_index: &impl Fn(&str) -> Option<u32>,
    skip_ip: &impl Fn(IpAddr) -> bool,
) -> Option<SocketAddr> {
    if let Some((ip_part, zone)) = token.split_once('%') {
        let v6: Ipv6Addr = ip_part.parse().ok()?;
        if except_name.is_some_and(|ex| ex == zone) {
            return None;
        }
        let scope = zone.parse::<u32>().ok().or_else(|| zone_to_index(zone))?;
        if except_index.is_some_and(|idx| idx == scope) || skip_ip(IpAddr::V6(v6)) {
            return None;
        }
        return Some(SocketAddr::V6(SocketAddrV6::new(v6, 53, 0, scope)));
    }
    let ip: IpAddr = token.parse().ok()?;
    if skip_ip(ip) {
        return None;
    }
    Some(SocketAddr::new(ip, 53))
}

fn align4(n: usize) -> usize {
    n.saturating_add(3) & !3
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn put_bytes(buf: &mut [u8], at: usize, src: &[u8]) {
    if let Some(dst) = buf.get_mut(at..at + src.len()) {
        dst.copy_from_slice(src);
    }
}

fn read_u16(buf: &[u8], at: usize) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(at..at + 2)?.try_into().ok()?;
    Some(u16::from_ne_bytes(bytes))
}

fn read_u32(buf: &[u8], at: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(at..at + 4)?.try_into().ok()?;
    Some(u32::from_ne_bytes(bytes))
}

fn read_i32(buf: &[u8], at: usize) -> Option<i32> {
    let bytes: [u8; 4] = buf.get(at..at + 4)?.try_into().ok()?;
    Some(i32::from_ne_bytes(bytes))
}

/// 乱数据测试入口：BSD 路由表与路由事件。
pub(crate) fn fuzz_bsd(data: &[u8]) {
    let _ = parse_bsd_routes(data);
    let _ = parse_bsd_event(data);
}

/// 乱数据测试入口：Linux rtnetlink 路由表与广播事件。
pub(crate) fn fuzz_linux(data: &[u8]) {
    let mut out = Vec::new();
    let _ = parse_linux_routes(data, &mut out);
    let _ = parse_linux_event(data);
}

/// 乱数据测试入口：`/etc/resolv.conf`。
pub(crate) fn fuzz_resolv(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_resolv_conf(text, Some("utun0"), Some(9), |_| Some(1), |_| false);
    }
}
