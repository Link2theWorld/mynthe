//! Linux `NETLINK_ROUTE`（rtnetlink）路由、策略规则与接口地址报文编解码。
//!
//! 管：按 RFC 3549、`man 7 netlink`、`man 7 rtnetlink` 拼装和解析路由、策略规则与地址消息。
//! 不管：创建或读写操作系统 Netlink 套接字（在 `linux.rs` 中完成）。

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// 头部固定字节数（Linux `include/uapi/linux/netlink.h`、`rtnetlink.h`、`fib_rules.h`）。
pub(crate) const NLMSG_HDRLEN: usize = 16;
pub(crate) const RTMSG_LEN: usize = 12;
pub(crate) const FIB_RULE_HDR_LEN: usize = 12;
pub(crate) const IFADDRMSG_LEN: usize = 8;
pub(crate) const RTA_HDRLEN: usize = 4;

/// Netlink 控制消息类型（RFC 3549 第 2.3.2 节）。
pub(crate) const NLMSG_NOOP: u16 = 1;
pub(crate) const NLMSG_ERROR: u16 = 2;
pub(crate) const NLMSG_DONE: u16 = 3;

/// RTNETLINK 消息类型（Linux `include/uapi/linux/rtnetlink.h`）。
pub(crate) const RTM_NEWADDR: u16 = 20;
pub(crate) const RTM_DELADDR: u16 = 21;
pub(crate) const RTM_GETADDR: u16 = 22;
pub(crate) const RTM_NEWROUTE: u16 = 24;
pub(crate) const RTM_DELROUTE: u16 = 25;
pub(crate) const RTM_GETROUTE: u16 = 26;
pub(crate) const RTM_NEWRULE: u16 = 32;
pub(crate) const RTM_DELRULE: u16 = 33;
pub(crate) const RTM_GETRULE: u16 = 34;

/// Netlink 消息标志（`man 7 netlink`）。
pub(crate) const NLM_F_REQUEST: u16 = 0x0001;
pub(crate) const NLM_F_ACK: u16 = 0x0004;
pub(crate) const NLM_F_DUMP: u16 = 0x0300;
pub(crate) const NLM_F_EXCL: u16 = 0x0200;
pub(crate) const NLM_F_CREATE: u16 = 0x0400;

/// Linux 地址族编号（跨平台编译测试时使用固定值，在 Linux 上静态断言与 libc 一致）。
pub(crate) const LINUX_AF_INET: u8 = 2;
pub(crate) const LINUX_AF_INET6: u8 = 10;

/// 路由类型、协议、作用域与表编号（Linux `rtnetlink.h`）。
pub(crate) const RTN_UNICAST: u8 = 1;
pub(crate) const RTN_UNREACHABLE: u8 = 7;
pub(crate) const RTPROT_STATIC: u8 = 4;
pub(crate) const RT_SCOPE_UNIVERSE: u8 = 0;
pub(crate) const RT_SCOPE_HOST: u8 = 254;
pub(crate) const RT_TABLE_UNSPEC: u8 = 0;
pub(crate) const RT_TABLE_MAIN: u32 = 254;

/// 路由属性类型（`RTA_*`，Linux `rtnetlink.h`）。
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_TABLE: u16 = 15;

/// 策略规则动作与属性（Linux `include/uapi/linux/fib_rules.h`）。
pub(crate) const FR_ACT_TO_TBL: u8 = 1;
const FRA_DST: u16 = 1;
const FRA_SRC: u16 = 2;
const FRA_PRIORITY: u16 = 6;
const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const FRA_TABLE: u16 = 15;
const FRA_UID_RANGE: u16 = 20;
const FRA_DPORT_RANGE: u16 = 24;

/// 接口地址属性（Linux `include/uapi/linux/if_addr.h`）。
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

#[cfg(target_os = "linux")]
const _: () = {
    assert!(libc::AF_INET as u8 == LINUX_AF_INET);
    assert!(libc::AF_INET6 as u8 == LINUX_AF_INET6);
    assert!(libc::NLMSG_NOOP as u16 == NLMSG_NOOP);
    assert!(libc::NLMSG_ERROR as u16 == NLMSG_ERROR);
    assert!(libc::NLMSG_DONE as u16 == NLMSG_DONE);
    assert!(libc::RTM_NEWADDR == RTM_NEWADDR);
    assert!(libc::RTM_GETADDR == RTM_GETADDR);
    assert!(libc::RTM_NEWROUTE == RTM_NEWROUTE);
    assert!(libc::RTM_DELROUTE == RTM_DELROUTE);
    assert!(libc::RTM_GETROUTE == RTM_GETROUTE);
    assert!(libc::RTM_NEWRULE == RTM_NEWRULE);
    assert!(libc::RTM_DELRULE == RTM_DELRULE);
    assert!(libc::RTM_GETRULE == RTM_GETRULE);
    assert!(libc::RTN_UNICAST == RTN_UNICAST);
    assert!(libc::RTN_UNREACHABLE == RTN_UNREACHABLE);
};

/// 待添加或删除的一条 Linux 路由。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct RouteSpec {
    pub(crate) dst: IpAddr,
    pub(crate) prefix_len: u8,
    pub(crate) table: u32,
    pub(crate) oif: u32,
    pub(crate) rtm_type: u8,
    pub(crate) metric: Option<u32>,
}

/// 待添加或删除的一条 Linux 策略路由规则（`ip rule`）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(crate) struct RuleSpec {
    pub(crate) v6: bool,
    pub(crate) priority: u32,
    pub(crate) table: u32,
    pub(crate) src: Option<(IpAddr, u8)>,
    pub(crate) dst: Option<(IpAddr, u8)>,
    pub(crate) suppress_prefixlen: Option<u32>,
    /// 只管这个用户开的连接。
    pub(crate) uid: Option<u32>,
    /// 只管发往这个端口的。
    pub(crate) dport: Option<u16>,
}

/// 从内核 Netlink 响应解出的一条路由记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedRoute {
    pub(crate) v6: bool,
    pub(crate) dst_len: u8,
    pub(crate) table: u32,
    pub(crate) rtm_type: u8,
    pub(crate) dst: Option<IpAddr>,
    pub(crate) gateway: Option<IpAddr>,
    pub(crate) oif: Option<u32>,
    pub(crate) metric: Option<u32>,
}

/// 从内核 Netlink 响应解出的一条接口地址记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedAddr {
    pub(crate) v6: bool,
    pub(crate) prefix_len: u8,
    pub(crate) scope: u8,
    pub(crate) if_index: u32,
    pub(crate) local: Option<IpAddr>,
    pub(crate) address: Option<IpAddr>,
}

/// 从内核 Netlink 响应解出的一条策略规则记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedRule {
    pub(crate) v6: bool,
    pub(crate) table: u32,
    pub(crate) priority: Option<u32>,
    pub(crate) src: Option<(IpAddr, u8)>,
    pub(crate) dst: Option<(IpAddr, u8)>,
    pub(crate) suppress_prefixlen: Option<u32>,
}

/// 解码后的一条 Netlink 消息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NetlinkMsg {
    Error { seq: u32, errno: i32 },
    Done { seq: u32 },
    Route(ParsedRoute),
    Addr(ParsedAddr),
    Rule(ParsedRule),
    Other { msg_type: u16, seq: u32 },
}

/// Netlink 4 字节对齐（`NLMSG_ALIGN` / `RTA_ALIGN`，RFC 3549 第 2.3.1 节）。
pub(crate) fn align4(len: usize) -> usize {
    (len.saturating_add(3)) & !3
}

/// 拼装添加或删除路由的 RTNETLINK 请求。
pub(crate) fn encode_route_op(add: bool, spec: &RouteSpec, seq: u32) -> Vec<u8> {
    let msg_type = if add { RTM_NEWROUTE } else { RTM_DELROUTE };
    let flags = NLM_F_REQUEST | NLM_F_ACK | if add { NLM_F_CREATE | NLM_F_EXCL } else { 0 };
    let family = if spec.dst.is_ipv6() { LINUX_AF_INET6 } else { LINUX_AF_INET };
    let small_table = if spec.table <= 255 { spec.table as u8 } else { RT_TABLE_UNSPEC };

    let mut buf = Vec::with_capacity(96);
    push_nlmsghdr(&mut buf, msg_type, flags, seq);
    buf.extend_from_slice(&[
        family,
        spec.prefix_len,
        0, // rtm_src_len
        0, // rtm_tos
        small_table,
        RTPROT_STATIC,
        RT_SCOPE_UNIVERSE,
        spec.rtm_type,
        0,
        0,
        0,
        0, // rtm_flags (u32)
    ]);
    push_rta_u32(&mut buf, RTA_TABLE, spec.table);
    if spec.prefix_len > 0 {
        push_rta_ip(&mut buf, RTA_DST, spec.dst);
    }
    if spec.oif != 0 {
        push_rta_u32(&mut buf, RTA_OIF, spec.oif);
    }
    if let Some(metric) = spec.metric {
        push_rta_u32(&mut buf, RTA_PRIORITY, metric);
    }
    finish_nlmsg(&mut buf);
    buf
}

/// 拼装添加或删除策略路由规则的 RTNETLINK 请求。
pub(crate) fn encode_rule_op(add: bool, spec: &RuleSpec, seq: u32) -> Vec<u8> {
    let msg_type = if add { RTM_NEWRULE } else { RTM_DELRULE };
    let flags = NLM_F_REQUEST | NLM_F_ACK | if add { NLM_F_CREATE | NLM_F_EXCL } else { 0 };
    let family = if spec.v6 { LINUX_AF_INET6 } else { LINUX_AF_INET };
    let small_table = if spec.table <= 255 { spec.table as u8 } else { RT_TABLE_UNSPEC };
    let dst_len = spec.dst.map_or(0, |(_, bits)| bits);
    let src_len = spec.src.map_or(0, |(_, bits)| bits);

    let mut buf = Vec::with_capacity(96);
    push_nlmsghdr(&mut buf, msg_type, flags, seq);
    buf.extend_from_slice(&[
        family,
        dst_len,
        src_len,
        0, // tos
        small_table,
        0, // res1
        0, // res2
        FR_ACT_TO_TBL,
        0,
        0,
        0,
        0, // flags (u32)
    ]);
    push_rta_u32(&mut buf, FRA_PRIORITY, spec.priority);
    push_rta_u32(&mut buf, FRA_TABLE, spec.table);
    if let Some((ip, _)) = spec.src {
        push_rta_ip(&mut buf, FRA_SRC, ip);
    }
    if let Some((ip, _)) = spec.dst {
        push_rta_ip(&mut buf, FRA_DST, ip);
    }
    if let Some(pref) = spec.suppress_prefixlen {
        push_rta_u32(&mut buf, FRA_SUPPRESS_PREFIXLEN, pref);
    }
    // 两种范围都是一头一尾（`struct fib_rule_uid_range`、`fib_rule_port_range`）。
    if let Some(uid) = spec.uid {
        push_rta(&mut buf, FRA_UID_RANGE, &[uid.to_ne_bytes(), uid.to_ne_bytes()].concat());
    }
    if let Some(port) = spec.dport {
        push_rta(&mut buf, FRA_DPORT_RANGE, &[port.to_ne_bytes(), port.to_ne_bytes()].concat());
    }
    finish_nlmsg(&mut buf);
    buf
}

/// 拼装为网卡新增一个 IPv4/IPv6 地址的 `RTM_NEWADDR` 请求（用于多地址配置）。
pub(crate) fn encode_addr_add(if_index: u32, ip: IpAddr, prefix_len: u8, seq: u32) -> Vec<u8> {
    let family = if ip.is_ipv6() { LINUX_AF_INET6 } else { LINUX_AF_INET };
    let mut buf = Vec::with_capacity(64);
    push_nlmsghdr(
        &mut buf,
        RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        seq,
    );
    buf.extend_from_slice(&[family, prefix_len, 0, RT_SCOPE_UNIVERSE]);
    buf.extend_from_slice(&if_index.to_ne_bytes());
    push_rta_ip(&mut buf, IFA_LOCAL, ip);
    push_rta_ip(&mut buf, IFA_ADDRESS, ip);
    finish_nlmsg(&mut buf);
    buf
}

/// 拼装查询全部接口地址的 `RTM_GETADDR` 请求。
pub(crate) fn encode_addr_dump(v6: bool, seq: u32) -> Vec<u8> {
    let family = if v6 { LINUX_AF_INET6 } else { LINUX_AF_INET };
    let mut buf = Vec::with_capacity(32);
    push_nlmsghdr(&mut buf, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, seq);
    buf.extend_from_slice(&[family, 0, 0, 0, 0, 0, 0, 0]);
    finish_nlmsg(&mut buf);
    buf
}

/// 拼装查询全部路由的 `RTM_GETROUTE` 请求。
#[allow(dead_code)]
pub(crate) fn encode_route_dump(v6: bool, seq: u32) -> Vec<u8> {
    let family = if v6 { LINUX_AF_INET6 } else { LINUX_AF_INET };
    let mut buf = Vec::with_capacity(32);
    push_nlmsghdr(&mut buf, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, seq);
    buf.extend_from_slice(&[family, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    finish_nlmsg(&mut buf);
    buf
}

/// 拼装查询全部策略规则的 `RTM_GETRULE` 请求。
#[allow(dead_code)]
pub(crate) fn encode_rule_dump(v6: bool, seq: u32) -> Vec<u8> {
    let family = if v6 { LINUX_AF_INET6 } else { LINUX_AF_INET };
    let mut buf = Vec::with_capacity(32);
    push_nlmsghdr(&mut buf, RTM_GETRULE, NLM_F_REQUEST | NLM_F_DUMP, seq);
    buf.extend_from_slice(&[family, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    finish_nlmsg(&mut buf);
    buf
}

/// 解码一块缓冲区中的全部 Netlink 消息；任意截断或畸形字节都不崩溃、不死循环。
pub(crate) fn decode_messages(raw: &[u8]) -> Vec<NetlinkMsg> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off.saturating_add(NLMSG_HDRLEN) <= raw.len() {
        let Some(hdr) = raw.get(off..off + NLMSG_HDRLEN) else {
            break;
        };
        let Some(msg_len_u32) = read_ne_u32(hdr, 0) else {
            break;
        };
        let msg_len = msg_len_u32 as usize;
        if msg_len < NLMSG_HDRLEN || off.saturating_add(msg_len) > raw.len() {
            break;
        }
        let Some(msg_type) = read_ne_u16(hdr, 4) else {
            break;
        };
        let Some(seq) = read_ne_u32(hdr, 8) else {
            break;
        };
        let payload = raw.get(off + NLMSG_HDRLEN..off + msg_len).unwrap_or(&[]);
        if let Some(msg) = decode_one(msg_type, seq, payload) {
            out.push(msg);
        }
        let step = align4(msg_len);
        if step == 0 {
            break;
        }
        off = off.saturating_add(step);
    }
    out
}

fn decode_one(msg_type: u16, seq: u32, payload: &[u8]) -> Option<NetlinkMsg> {
    match msg_type {
        NLMSG_NOOP => None,
        NLMSG_DONE => Some(NetlinkMsg::Done { seq }),
        NLMSG_ERROR => {
            let err = read_ne_i32(payload, 0)?;
            // Netlink 约定错误码为负 errno（0 表示成功 ACK），取反转为正 errno。
            Some(NetlinkMsg::Error { seq, errno: err.saturating_neg() })
        }
        RTM_NEWROUTE | RTM_DELROUTE => decode_route(payload).map(NetlinkMsg::Route),
        RTM_NEWADDR | RTM_DELADDR => decode_addr(payload).map(NetlinkMsg::Addr),
        RTM_NEWRULE | RTM_DELRULE => decode_rule(payload).map(NetlinkMsg::Rule),
        _ => Some(NetlinkMsg::Other { msg_type, seq }),
    }
}

fn decode_route(payload: &[u8]) -> Option<ParsedRoute> {
    let hdr = payload.get(..RTMSG_LEN)?;
    let family = *hdr.first()?;
    let v6 = match family {
        LINUX_AF_INET => false,
        LINUX_AF_INET6 => true,
        _ => return None,
    };
    let mut route = ParsedRoute {
        v6,
        dst_len: *hdr.get(1)?,
        table: u32::from(*hdr.get(4)?),
        rtm_type: *hdr.get(7)?,
        dst: None,
        gateway: None,
        oif: None,
        metric: None,
    };
    let attrs = payload.get(RTMSG_LEN..).unwrap_or(&[]);
    for_each_rta(attrs, |rta_type, data| match rta_type {
        RTA_DST => route.dst = decode_ip(data, v6),
        RTA_GATEWAY => route.gateway = decode_ip(data, v6),
        RTA_OIF => route.oif = read_ne_u32(data, 0),
        RTA_PRIORITY => route.metric = read_ne_u32(data, 0),
        RTA_TABLE => {
            if let Some(t) = read_ne_u32(data, 0) {
                route.table = t;
            }
        }
        _ => {}
    });
    Some(route)
}

fn decode_addr(payload: &[u8]) -> Option<ParsedAddr> {
    let hdr = payload.get(..IFADDRMSG_LEN)?;
    let family = *hdr.first()?;
    let v6 = match family {
        LINUX_AF_INET => false,
        LINUX_AF_INET6 => true,
        _ => return None,
    };
    let mut addr = ParsedAddr {
        v6,
        prefix_len: *hdr.get(1)?,
        scope: *hdr.get(3)?,
        if_index: read_ne_u32(hdr, 4)?,
        local: None,
        address: None,
    };
    let attrs = payload.get(IFADDRMSG_LEN..).unwrap_or(&[]);
    for_each_rta(attrs, |rta_type, data| match rta_type {
        IFA_LOCAL => addr.local = decode_ip(data, v6),
        IFA_ADDRESS => addr.address = decode_ip(data, v6),
        _ => {}
    });
    Some(addr)
}

fn decode_rule(payload: &[u8]) -> Option<ParsedRule> {
    let hdr = payload.get(..FIB_RULE_HDR_LEN)?;
    let family = *hdr.first()?;
    let v6 = match family {
        LINUX_AF_INET => false,
        LINUX_AF_INET6 => true,
        _ => return None,
    };
    let dst_len = *hdr.get(1)?;
    let src_len = *hdr.get(2)?;
    let mut rule = ParsedRule {
        v6,
        table: u32::from(*hdr.get(4)?),
        priority: None,
        src: None,
        dst: None,
        suppress_prefixlen: None,
    };
    let attrs = payload.get(FIB_RULE_HDR_LEN..).unwrap_or(&[]);
    for_each_rta(attrs, |rta_type, data| match rta_type {
        FRA_PRIORITY => rule.priority = read_ne_u32(data, 0),
        FRA_TABLE => {
            if let Some(t) = read_ne_u32(data, 0) {
                rule.table = t;
            }
        }
        FRA_SRC => {
            if let Some(ip) = decode_ip(data, v6) {
                rule.src = Some((ip, src_len));
            }
        }
        FRA_DST => {
            if let Some(ip) = decode_ip(data, v6) {
                rule.dst = Some((ip, dst_len));
            }
        }
        FRA_SUPPRESS_PREFIXLEN => rule.suppress_prefixlen = read_ne_u32(data, 0),
        _ => {}
    });
    Some(rule)
}

fn for_each_rta(buf: &[u8], mut f: impl FnMut(u16, &[u8])) {
    let mut off = 0usize;
    while off.saturating_add(RTA_HDRLEN) <= buf.len() {
        let Some(hdr) = buf.get(off..off + RTA_HDRLEN) else {
            break;
        };
        let Some(len_u16) = read_ne_u16(hdr, 0) else {
            break;
        };
        let len = usize::from(len_u16);
        if len < RTA_HDRLEN || off.saturating_add(len) > buf.len() {
            break;
        }
        let Some(rta_type) = read_ne_u16(hdr, 2) else {
            break;
        };
        let data = buf.get(off + RTA_HDRLEN..off + len).unwrap_or(&[]);
        // 去掉高位标志位（NLA_F_NESTED / NLA_F_NET_BYTEORDER）再分发属性编号。
        f(rta_type & 0x3FFF, data);
        let step = align4(len);
        if step == 0 {
            break;
        }
        off = off.saturating_add(step);
    }
}

fn push_nlmsghdr(buf: &mut Vec<u8>, msg_type: u16, flags: u16, seq: u32) {
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len，结束时回填
    buf.extend_from_slice(&msg_type.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid = 0 由内核填
}

fn finish_nlmsg(buf: &mut Vec<u8>) {
    let aligned = align4(buf.len());
    buf.resize(aligned, 0);
    let len = buf.len() as u32;
    if let Some(slot) = buf.get_mut(..4) {
        slot.copy_from_slice(&len.to_ne_bytes());
    }
}

fn push_rta(buf: &mut Vec<u8>, rta_type: u16, value: &[u8]) {
    let len = (RTA_HDRLEN + value.len()) as u16;
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&rta_type.to_ne_bytes());
    buf.extend_from_slice(value);
    let pad = align4(buf.len()) - buf.len();
    buf.resize(buf.len() + pad, 0);
}

fn push_rta_u32(buf: &mut Vec<u8>, rta_type: u16, value: u32) {
    push_rta(buf, rta_type, &value.to_ne_bytes());
}

fn push_rta_ip(buf: &mut Vec<u8>, rta_type: u16, ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => push_rta(buf, rta_type, &v4.octets()),
        IpAddr::V6(v6) => push_rta(buf, rta_type, &v6.octets()),
    }
}

fn decode_ip(data: &[u8], v6: bool) -> Option<IpAddr> {
    if v6 {
        let bytes: [u8; 16] = data.get(..16)?.try_into().ok()?;
        Some(IpAddr::V6(Ipv6Addr::from(bytes)))
    } else {
        let bytes: [u8; 4] = data.get(..4)?.try_into().ok()?;
        Some(IpAddr::V4(Ipv4Addr::from(bytes)))
    }
}

fn read_ne_u16(buf: &[u8], at: usize) -> Option<u16> {
    let slice: [u8; 2] = at.checked_add(2).and_then(|e| buf.get(at..e))?.try_into().ok()?;
    Some(u16::from_ne_bytes(slice))
}

fn read_ne_u32(buf: &[u8], at: usize) -> Option<u32> {
    let slice: [u8; 4] = at.checked_add(4).and_then(|e| buf.get(at..e))?.try_into().ok()?;
    Some(u32::from_ne_bytes(slice))
}

fn read_ne_i32(buf: &[u8], at: usize) -> Option<i32> {
    let slice: [u8; 4] = at.checked_add(4).and_then(|e| buf.get(at..e))?.try_into().ok()?;
    Some(i32::from_ne_bytes(slice))
}

/// 乱数据测试入口：把任意字节作为内核发来的 Netlink 路由消息解析，保证不崩溃。
pub(crate) fn fuzz(data: &[u8]) {
    let _ = decode_messages(data);
}
