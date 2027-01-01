//! macOS（Darwin）`PF_ROUTE` 路由套接字报文编解码。
//!
//! 管：按 `man 4 route` 与 Darwin `<net/route.h>` 拼装 `RTM_ADD`/`RTM_DELETE`/`RTM_GET` 报文，
//! 以及安全解析内核发回的路由报文（含压缩掩码 `sockaddr` 与 `sockaddr_dl`）。
//! 不管：创建或读写操作系统套接字（在 `macos.rs` 中完成）。

#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::tun::plan::{V4Prefix, V6Prefix};

/// Darwin `struct rt_msghdr` 固定字节数（含 `rt_metrics` 56 字节，共 92 字节，见 `<net/route.h>`）。
pub(crate) const RT_MSGHDR_LEN: usize = 92;
/// Darwin `RTM_VERSION`（见 `man 4 route` 与 `<net/route.h>`）。
pub(crate) const RTM_VERSION: u8 = 5;

/// 路由消息类型（Darwin `<net/route.h>`）。
pub(crate) const RTM_ADD: u8 = 0x1;
pub(crate) const RTM_DELETE: u8 = 0x2;
pub(crate) const RTM_GET: u8 = 0x4;

/// 路由标志位（Darwin `<net/route.h>`）。
pub(crate) const RTF_UP: i32 = 0x1;
pub(crate) const RTF_HOST: i32 = 0x4;
pub(crate) const RTF_REJECT: i32 = 0x8;
pub(crate) const RTF_STATIC: i32 = 0x800;

/// 地址位图（Darwin `<net/route.h>`，报文尾部的 `sockaddr` 必须按位号升序排列）。
pub(crate) const RTA_DST: i32 = 0x1;
pub(crate) const RTA_GATEWAY: i32 = 0x2;
pub(crate) const RTA_NETMASK: i32 = 0x4;
pub(crate) const RTA_IFP: i32 = 0x10;
const RTAX_MAX: u32 = 8;

/// Darwin 地址族编号（`<sys/socket.h>`：macOS 上 `AF_INET6 = 30`、`AF_LINK = 18`）。
const DARWIN_AF_INET: u8 = 2;
const DARWIN_AF_LINK: u8 = 18;
const DARWIN_AF_INET6: u8 = 30;

const SOCKADDR_IN_LEN: usize = 16;
const SOCKADDR_IN6_LEN: usize = 28;
const SOCKADDR_DL_MIN_LEN: usize = 20;

#[cfg(target_os = "macos")]
const _: () = {
    assert!(std::mem::size_of::<libc::rt_msghdr>() == RT_MSGHDR_LEN);
    assert!(libc::RTM_VERSION as u8 == RTM_VERSION);
    assert!(libc::RTM_ADD as u8 == RTM_ADD);
    assert!(libc::RTM_DELETE as u8 == RTM_DELETE);
    assert!(libc::RTM_GET as u8 == RTM_GET);
    assert!(libc::RTF_UP == RTF_UP);
    assert!(libc::RTF_HOST == RTF_HOST);
    assert!(libc::RTF_REJECT == RTF_REJECT);
    assert!(libc::RTF_STATIC == RTF_STATIC);
    assert!(libc::RTA_DST == RTA_DST);
    assert!(libc::RTA_GATEWAY == RTA_GATEWAY);
    assert!(libc::RTA_NETMASK == RTA_NETMASK);
    assert!(libc::RTA_IFP == RTA_IFP);
    assert!(libc::AF_INET as u8 == DARWIN_AF_INET);
    assert!(libc::AF_INET6 as u8 == DARWIN_AF_INET6);
    assert!(libc::AF_LINK as u8 == DARWIN_AF_LINK);
};

/// 路由目的前缀。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RouteTarget {
    V4(V4Prefix),
    V6(V6Prefix),
}

impl RouteTarget {
    fn is_host(self) -> bool {
        match self {
            Self::V4(p) => p.bits == 32,
            Self::V6(p) => p.bits == 128,
        }
    }
}

/// 路由报文里解码出的单个地址项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RouteAddr {
    Ip(IpAddr),
    Link { index: u16, name: String },
}

/// 从 `PF_ROUTE` 套接字解码出的路由消息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RouteMessage {
    pub(crate) msg_type: u8,
    pub(crate) index: u16,
    pub(crate) flags: i32,
    pub(crate) pid: i32,
    pub(crate) seq: i32,
    pub(crate) errno: i32,
    pub(crate) dst: Option<RouteAddr>,
    pub(crate) gateway: Option<RouteAddr>,
    pub(crate) netmask: Option<RouteAddr>,
    pub(crate) ifp: Option<RouteAddr>,
}

/// Darwin `ROUNDUP(a)`：按 `sizeof(uint32_t) = 4` 向上取整，长度 0 也占 4 字节（`<net/route.h>`）。
pub(crate) fn roundup_sa(len: usize) -> usize {
    if len == 0 { 4 } else { (len + 3) & !3 }
}

/// 拼装一条指向指定接口（`sockaddr_dl`）的添加/删除路由报文。
///
/// 无论单播路由还是 IPv6 `RTF_REJECT` 路由都绑定到虚拟网卡的 `AF_LINK` 网关，
/// 这样进程被强杀、内核回收 `utun` 时会自动清掉所有关联路由。
pub(crate) fn encode_interface_route(
    msg_type: u8,
    target: RouteTarget,
    if_index: u16,
    if_name: &str,
    reject: bool,
    seq: i32,
    pid: i32,
) -> Vec<u8> {
    let host = target.is_host();
    let mut flags = RTF_UP | RTF_STATIC;
    if host {
        flags |= RTF_HOST;
    }
    if reject {
        flags |= RTF_REJECT;
    }
    let mut addrs = RTA_DST | RTA_GATEWAY;
    if !host {
        addrs |= RTA_NETMASK;
    }

    let mut buf = vec![0u8; RT_MSGHDR_LEN];
    append_target_dst(&mut buf, target);
    append_sockaddr_dl(&mut buf, if_index, if_name);
    if !host {
        append_target_mask(&mut buf, target);
    }
    write_rt_header(&mut buf, msg_type, if_index, flags, addrs, pid, seq);
    buf
}

/// 拼装一条 `RTM_GET` 查询报文，用于在需要时核对某前缀是否仍在路由表里。
#[allow(dead_code)]
pub(crate) fn encode_get_route(target: RouteTarget, seq: i32, pid: i32) -> Vec<u8> {
    let host = target.is_host();
    let flags = RTF_UP | if host { RTF_HOST } else { 0 };
    let addrs = RTA_DST | if host { 0 } else { RTA_NETMASK };
    let mut buf = vec![0u8; RT_MSGHDR_LEN];
    append_target_dst(&mut buf, target);
    if !host {
        append_target_mask(&mut buf, target);
    }
    write_rt_header(&mut buf, RTM_GET, 0, flags, addrs, pid, seq);
    buf
}

fn write_rt_header(
    buf: &mut [u8],
    msg_type: u8,
    index: u16,
    flags: i32,
    addrs: i32,
    pid: i32,
    seq: i32,
) {
    let msg_len = buf.len() as u16;
    put_bytes(buf, 0, &msg_len.to_ne_bytes());
    put_bytes(buf, 2, &[RTM_VERSION, msg_type]);
    put_bytes(buf, 4, &index.to_ne_bytes());
    // 字节 6..8 为 C 结构体对齐填充（保持 0）。
    put_bytes(buf, 8, &flags.to_ne_bytes());
    put_bytes(buf, 12, &addrs.to_ne_bytes());
    put_bytes(buf, 16, &pid.to_ne_bytes());
    put_bytes(buf, 20, &seq.to_ne_bytes());
}

fn append_target_dst(buf: &mut Vec<u8>, target: RouteTarget) {
    match target {
        RouteTarget::V4(p) => append_sockaddr_in(buf, p.addr),
        RouteTarget::V6(p) => append_sockaddr_in6(buf, p.addr),
    }
}

fn append_target_mask(buf: &mut Vec<u8>, target: RouteTarget) {
    match target {
        RouteTarget::V4(p) => {
            let shift = 32u32.saturating_sub(u32::from(p.bits));
            let mask = if shift == 32 { 0 } else { u32::MAX << shift };
            append_sockaddr_in(buf, Ipv4Addr::from(mask));
        }
        RouteTarget::V6(p) => {
            let shift = 128u32.saturating_sub(u32::from(p.bits));
            let mask = if shift == 128 { 0 } else { u128::MAX << shift };
            append_sockaddr_in6(buf, Ipv6Addr::from(mask));
        }
    }
}

fn append_sockaddr_in(buf: &mut Vec<u8>, ip: Ipv4Addr) {
    let mut sa = [0u8; SOCKADDR_IN_LEN];
    put_bytes(&mut sa, 0, &[SOCKADDR_IN_LEN as u8, DARWIN_AF_INET, 0, 0]);
    put_bytes(&mut sa, 4, &ip.octets());
    buf.extend_from_slice(&sa);
}

fn append_sockaddr_in6(buf: &mut Vec<u8>, ip: Ipv6Addr) {
    let mut sa = [0u8; SOCKADDR_IN6_LEN];
    put_bytes(&mut sa, 0, &[SOCKADDR_IN6_LEN as u8, DARWIN_AF_INET6, 0, 0]);
    put_bytes(&mut sa, 8, &ip.octets());
    buf.extend_from_slice(&sa);
}

fn append_sockaddr_dl(buf: &mut Vec<u8>, if_index: u16, if_name: &str) {
    let name_bytes = if_name.as_bytes();
    let nlen = name_bytes.len().min(15);
    let raw_len = (8 + nlen).max(SOCKADDR_DL_MIN_LEN);
    let padded_len = roundup_sa(raw_len);
    let start = buf.len();
    buf.resize(start + padded_len, 0);
    if let Some(sa) = buf.get_mut(start..start + padded_len) {
        put_bytes(sa, 0, &[raw_len as u8, DARWIN_AF_LINK]);
        put_bytes(sa, 2, &if_index.to_ne_bytes());
        put_bytes(sa, 5, &[nlen as u8]);
        if let Some(src) = name_bytes.get(..nlen) {
            put_bytes(sa, 8, src);
        }
    }
}

/// 解码内核通过 `PF_ROUTE` 返回的一条路由报文；对任意字节输入保证不越界、不崩溃。
pub(crate) fn decode_reply(raw: &[u8]) -> io::Result<RouteMessage> {
    if raw.len() < RT_MSGHDR_LEN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "路由报文头部长度不足"));
    }
    let msg_len = usize::from(read_ne_u16(raw, 0)?);
    if msg_len < RT_MSGHDR_LEN || msg_len > raw.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "路由报文长度字段不合规"));
    }
    let version = read_u8(raw, 2)?;
    if version != RTM_VERSION {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "路由报文版本号不匹配"));
    }

    let mut msg = RouteMessage {
        msg_type: read_u8(raw, 3)?,
        index: read_ne_u16(raw, 4)?,
        flags: read_ne_i32(raw, 8)?,
        pid: read_ne_i32(raw, 16)?,
        seq: read_ne_i32(raw, 20)?,
        errno: read_ne_i32(raw, 24)?,
        dst: None,
        gateway: None,
        netmask: None,
        ifp: None,
    };
    let addrs_mask = read_ne_i32(raw, 12)?;
    let mut off = RT_MSGHDR_LEN;
    for bit in 0..RTAX_MAX {
        let flag = 1i32 << bit;
        if addrs_mask & flag == 0 {
            continue;
        }
        if off >= msg_len {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "路由地址列表被截断"));
        }
        let sa_len = usize::from(read_u8(raw, off)?);
        let step = roundup_sa(sa_len);
        let next_off = off
            .checked_add(step)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "路由地址偏移溢出"))?;
        if next_off > msg_len {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "路由地址长度越界"));
        }
        let slice = raw
            .get(off..off + sa_len.min(step))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "路由地址切片越界"))?;
        let parsed = decode_sockaddr(slice, flag == RTA_NETMASK, &msg.dst);
        match flag {
            RTA_DST => msg.dst = parsed,
            RTA_GATEWAY => msg.gateway = parsed,
            RTA_NETMASK => msg.netmask = parsed,
            RTA_IFP => msg.ifp = parsed,
            _ => {}
        }
        off = next_off;
    }
    Ok(msg)
}

fn decode_sockaddr(sa: &[u8], is_netmask: bool, dst_hint: &Option<RouteAddr>) -> Option<RouteAddr> {
    // BSD 路由表里 0.0.0.0/0 或 ::/0 的掩码经常被内核压缩成 sa_len == 0。
    if sa.is_empty() {
        if is_netmask {
            return match dst_hint {
                Some(RouteAddr::Ip(IpAddr::V6(_))) => {
                    Some(RouteAddr::Ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)))
                }
                _ => Some(RouteAddr::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED))),
            };
        }
        return None;
    }
    let family = sa.get(1).copied()?;
    match family {
        DARWIN_AF_INET => {
            let mut octets = [0u8; 4];
            if let Some(src) = sa.get(4..) {
                let copy_len = src.len().min(4);
                if let (Some(dst), Some(s)) = (octets.get_mut(..copy_len), src.get(..copy_len)) {
                    dst.copy_from_slice(s);
                }
            }
            Some(RouteAddr::Ip(IpAddr::V4(Ipv4Addr::from(octets))))
        }
        DARWIN_AF_INET6 => {
            let mut octets = [0u8; 16];
            if let Some(src) = sa.get(8..) {
                let copy_len = src.len().min(16);
                if let (Some(dst), Some(s)) = (octets.get_mut(..copy_len), src.get(..copy_len)) {
                    dst.copy_from_slice(s);
                }
            }
            Some(RouteAddr::Ip(IpAddr::V6(Ipv6Addr::from(octets))))
        }
        DARWIN_AF_LINK => {
            let index = read_ne_u16(sa, 2).ok()?;
            let nlen = usize::from(sa.get(5).copied().unwrap_or(0));
            let name = sa
                .get(8..8usize.saturating_add(nlen))
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_default();
            Some(RouteAddr::Link { index, name })
        }
        // BSD 内核有时对压缩的网段掩码不填 family（为 0），借目的地址族还原。
        0 if is_netmask => decode_compressed_mask(sa, dst_hint),
        _ => None,
    }
}

fn decode_compressed_mask(sa: &[u8], dst_hint: &Option<RouteAddr>) -> Option<RouteAddr> {
    match dst_hint {
        Some(RouteAddr::Ip(IpAddr::V6(_))) => {
            let mut octets = [0u8; 16];
            if let Some(src) = sa.get(8..) {
                let n = src.len().min(16);
                if let (Some(d), Some(s)) = (octets.get_mut(..n), src.get(..n)) {
                    d.copy_from_slice(s);
                }
            }
            Some(RouteAddr::Ip(IpAddr::V6(Ipv6Addr::from(octets))))
        }
        _ => {
            let mut octets = [0u8; 4];
            if let Some(src) = sa.get(4..) {
                let n = src.len().min(4);
                if let (Some(d), Some(s)) = (octets.get_mut(..n), src.get(..n)) {
                    d.copy_from_slice(s);
                }
            }
            Some(RouteAddr::Ip(IpAddr::V4(Ipv4Addr::from(octets))))
        }
    }
}

fn put_bytes(buf: &mut [u8], at: usize, src: &[u8]) {
    if let Some(dst) = buf.get_mut(at..at.saturating_add(src.len())) {
        dst.copy_from_slice(src);
    }
}

fn read_u8(buf: &[u8], at: usize) -> io::Result<u8> {
    buf.get(at).copied().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "读取字节越界"))
}

fn read_ne_u16(buf: &[u8], at: usize) -> io::Result<u16> {
    let b = at
        .checked_add(2)
        .and_then(|end| buf.get(at..end))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "读取 u16 越界"))?;
    Ok(u16::from_ne_bytes([read_u8(b, 0)?, read_u8(b, 1)?]))
}

fn read_ne_i32(buf: &[u8], at: usize) -> io::Result<i32> {
    let b = at
        .checked_add(4)
        .and_then(|end| buf.get(at..end))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "读取 i32 越界"))?;
    Ok(i32::from_ne_bytes([read_u8(b, 0)?, read_u8(b, 1)?, read_u8(b, 2)?, read_u8(b, 3)?]))
}

/// 乱数据测试入口：把任意字节作为内核发来的 BSD 路由报文解析，保证不崩溃。
pub(crate) fn fuzz(data: &[u8]) {
    let _ = decode_reply(data);
}
