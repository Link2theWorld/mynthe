//! 会合协议报文编解码与内层 IP+UDP 拆装。
//!
//! 管：`MEET_PORT` 常量、IPv4/IPv6 内层 UDP 报文构造与提取、
//!     `Report`/`Roster`/`Ack` 的二进制读写（版本号校验）以及局域网地址过滤。
//! 不管：会合点名单状态机与客户端重传定时（在 `meet`）。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use hello::wire::{Put, Reader};

use crate::config::{MAX_PEERS, MeshConfig};

/// 会合协议在组网隧道内使用的固定 UDP 端口。
pub const MEET_PORT: u16 = 53791;
/// 会合协议版本号；遇到不认识的版本直接忽略。
pub const MEET_VERSION: u8 = 1;
/// 每台设备最多上报的局域网地址个数。
pub const MAX_LOCAL_ADDRS: usize = 8;

const KIND_REPORT: u8 = 1;
const KIND_ROSTER: u8 = 2;
const KIND_ACK: u8 = 3;
const PROTO_UDP: u8 = 17;

/// 设备发给会合点的报到消息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub client_epoch: u32,
    pub report_seq: u32,
    pub acked_host_epoch: u32,
    pub acked_roster_seq: u32,
    pub local_port: u16,
    pub locals: Vec<IpAddr>,
}

/// 名单里的一台在线设备信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterEntry {
    pub public: [u8; 32],
    pub relay_id: u32,
    pub observed: Option<SocketAddr>,
    pub local_port: u16,
    pub locals: Vec<IpAddr>,
}

/// 会合点发给设备的在线名单消息（支持分片以容纳多设备）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Roster {
    pub host_epoch: u32,
    pub roster_seq: u32,
    pub chunk_idx: u8,
    pub chunk_total: u8,
    pub your_relay_id: u32,
    pub your_observed: Option<SocketAddr>,
    pub entries: Vec<RosterEntry>,
}

/// 双向确认消息：客户端确认收到某版名单，会合点确认收到空闲报到。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ack {
    pub epoch: u32,
    pub seq: u32,
    pub chunk_idx: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeetMsg {
    Report(Report),
    Roster(Roster),
    Ack(Ack),
}

pub fn encode_msg(msg: &MeetMsg) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.u8(MEET_VERSION);
    match msg {
        MeetMsg::Report(r) => {
            out.u8(KIND_REPORT);
            put_u32(&mut out, r.client_epoch);
            put_u32(&mut out, r.report_seq);
            put_u32(&mut out, r.acked_host_epoch);
            put_u32(&mut out, r.acked_roster_seq);
            out.u16(r.local_port);
            put_ips(&mut out, &r.locals);
        }
        MeetMsg::Roster(r) => {
            out.u8(KIND_ROSTER);
            put_u32(&mut out, r.host_epoch);
            put_u32(&mut out, r.roster_seq);
            out.u8(r.chunk_idx);
            out.u8(r.chunk_total);
            put_u24(&mut out, r.your_relay_id);
            put_opt_addr(&mut out, r.your_observed);
            let count = r.entries.len().min(MAX_PEERS) as u16;
            out.u16(count);
            for e in r.entries.iter().take(usize::from(count)) {
                out.bytes(&e.public);
                put_u24(&mut out, e.relay_id);
                put_opt_addr(&mut out, e.observed);
                out.u16(e.local_port);
                put_ips(&mut out, &e.locals);
            }
        }
        MeetMsg::Ack(a) => {
            out.u8(KIND_ACK);
            put_u32(&mut out, a.epoch);
            put_u32(&mut out, a.seq);
            out.u8(a.chunk_idx);
        }
    }
    out
}

pub fn decode_msg(data: &[u8]) -> Option<MeetMsg> {
    let mut r = Reader::new(data);
    if r.u8()? != MEET_VERSION {
        return None;
    }
    match r.u8()? {
        KIND_REPORT => Some(MeetMsg::Report(Report {
            client_epoch: read_u32(&mut r)?,
            report_seq: read_u32(&mut r)?,
            acked_host_epoch: read_u32(&mut r)?,
            acked_roster_seq: read_u32(&mut r)?,
            local_port: r.u16()?,
            locals: read_ips(&mut r)?,
        })),
        KIND_ROSTER => decode_roster(&mut r).map(MeetMsg::Roster),
        KIND_ACK => Some(MeetMsg::Ack(Ack {
            epoch: read_u32(&mut r)?,
            seq: read_u32(&mut r)?,
            chunk_idx: r.u8()?,
        })),
        _ => None,
    }
}

fn decode_roster(r: &mut Reader<'_>) -> Option<Roster> {
    let host_epoch = read_u32(r)?;
    let roster_seq = read_u32(r)?;
    let chunk_idx = r.u8()?;
    let chunk_total = r.u8()?;
    if chunk_total == 0 || chunk_idx >= chunk_total || chunk_total > 32 {
        return None;
    }
    let your_relay_id = u32::try_from(r.u24()?).ok()?;
    let your_observed = read_opt_addr(r)?;
    let count = usize::from(r.u16()?);
    if count > MAX_PEERS {
        return None;
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let public = r.array::<32>()?;
        let relay_id = u32::try_from(r.u24()?).ok()?;
        let observed = read_opt_addr(r)?;
        let local_port = r.u16()?;
        let locals = read_ips(r)?;
        if relay_id != 0 {
            entries.push(RosterEntry { public, relay_id, observed, local_port, locals });
        }
    }
    Some(Roster {
        host_epoch,
        roster_seq,
        chunk_idx,
        chunk_total,
        your_relay_id,
        your_observed,
        entries,
    })
}

/// 过滤并去重本机局域网地址：去掉未指定、组播、广播、链路本地及本机虚拟组网地址。
pub fn filter_locals(raw: Vec<IpAddr>, config: &MeshConfig) -> Vec<IpAddr> {
    let mut out = Vec::with_capacity(raw.len().min(MAX_LOCAL_ADDRS));
    for ip in raw {
        if out.len() >= MAX_LOCAL_ADDRS {
            break;
        }
        if config.is_own(ip) || !usable_local(ip) || out.contains(&ip) {
            continue;
        }
        out.push(ip);
    }
    out
}

fn usable_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() || v4.is_link_local())
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments().first().copied().unwrap_or(0);
            !(v6.is_unspecified() || v6.is_multicast() || (seg0 & 0xffc0) == 0xfe80)
        }
    }
}

/// 构造发往会合端口的内层 IPv4/IPv6 + UDP 报文。
pub fn build_udp_ip(src: IpAddr, dst: IpAddr, payload: &[u8]) -> Option<Vec<u8>> {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => build_ipv4_udp(s, d, payload),
        (IpAddr::V6(s), IpAddr::V6(d)) => build_ipv6_udp(s, d, payload),
        _ => None,
    }
}

fn build_ipv4_udp(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Option<Vec<u8>> {
    let udp_len = u16::try_from(8usize.checked_add(payload.len())?).ok()?;
    let total_len = u16::try_from(20usize.checked_add(usize::from(udp_len))?).ok()?;
    let mut pkt = vec![0u8; usize::from(total_len)];
    *pkt.first_mut()? = 0x45;
    pkt.get_mut(2..4)?.copy_from_slice(&total_len.to_be_bytes());
    *pkt.get_mut(8)? = 64;
    *pkt.get_mut(9)? = PROTO_UDP;
    pkt.get_mut(12..16)?.copy_from_slice(&src.octets());
    pkt.get_mut(16..20)?.copy_from_slice(&dst.octets());
    let ip_csum = ones_complement(sum_words(pkt.get(..20)?));
    pkt.get_mut(10..12)?.copy_from_slice(&ip_csum.to_be_bytes());

    pkt.get_mut(20..22)?.copy_from_slice(&MEET_PORT.to_be_bytes());
    pkt.get_mut(22..24)?.copy_from_slice(&MEET_PORT.to_be_bytes());
    pkt.get_mut(24..26)?.copy_from_slice(&udp_len.to_be_bytes());
    pkt.get_mut(28..)?.copy_from_slice(payload);

    let mut sum = sum_words(&src.octets()) + sum_words(&dst.octets());
    sum += u32::from(PROTO_UDP) + u32::from(udp_len) + sum_words(pkt.get(20..)?);
    let mut udp_csum = ones_complement(sum);
    if udp_csum == 0 {
        udp_csum = 0xffff;
    }
    pkt.get_mut(26..28)?.copy_from_slice(&udp_csum.to_be_bytes());
    Some(pkt)
}

fn build_ipv6_udp(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Option<Vec<u8>> {
    let udp_len = u16::try_from(8usize.checked_add(payload.len())?).ok()?;
    let total_len = 40usize.checked_add(usize::from(udp_len))?;
    let mut pkt = vec![0u8; total_len];
    *pkt.first_mut()? = 0x60;
    pkt.get_mut(4..6)?.copy_from_slice(&udp_len.to_be_bytes());
    *pkt.get_mut(6)? = PROTO_UDP;
    *pkt.get_mut(7)? = 64;
    pkt.get_mut(8..24)?.copy_from_slice(&src.octets());
    pkt.get_mut(24..40)?.copy_from_slice(&dst.octets());

    pkt.get_mut(40..42)?.copy_from_slice(&MEET_PORT.to_be_bytes());
    pkt.get_mut(42..44)?.copy_from_slice(&MEET_PORT.to_be_bytes());
    pkt.get_mut(44..46)?.copy_from_slice(&udp_len.to_be_bytes());
    pkt.get_mut(48..)?.copy_from_slice(payload);

    let mut sum = sum_words(&src.octets()) + sum_words(&dst.octets());
    sum += u32::from(udp_len) + u32::from(PROTO_UDP) + sum_words(pkt.get(40..)?);
    let mut udp_csum = ones_complement(sum);
    if udp_csum == 0 {
        udp_csum = 0xffff;
    }
    pkt.get_mut(46..48)?.copy_from_slice(&udp_csum.to_be_bytes());
    Some(pkt)
}

/// 若内层 IP 包是发给本机 `MEET_PORT` 的会合控制报，返回其 UDP 载荷。
pub fn parse_meet_udp<'a>(pkt: &'a [u8], own_ips: &[IpAddr]) -> Option<&'a [u8]> {
    let ver = pkt.first()? >> 4;
    let (dst, udp) = match ver {
        4 => {
            let ihl = usize::from(pkt.first().copied()? & 0x0f) * 4;
            if ihl < 20 || pkt.len() < ihl + 8 || pkt.get(9).copied()? != PROTO_UDP {
                return None;
            }
            let dst = IpAddr::V4(Ipv4Addr::from(*pkt.get(16..20)?.first_chunk::<4>()?));
            (dst, pkt.get(ihl..)?)
        }
        6 => {
            if pkt.len() < 48 || pkt.get(6).copied()? != PROTO_UDP {
                return None;
            }
            let dst = IpAddr::V6(Ipv6Addr::from(*pkt.get(24..40)?.first_chunk::<16>()?));
            (dst, pkt.get(40..)?)
        }
        _ => return None,
    };
    if !own_ips.contains(&dst) {
        return None;
    }
    let sport = u16::from_be_bytes(*udp.get(0..2)?.first_chunk::<2>()?);
    let dport = u16::from_be_bytes(*udp.get(2..4)?.first_chunk::<2>()?);
    let len = usize::from(u16::from_be_bytes(*udp.get(4..6)?.first_chunk::<2>()?));
    if sport != MEET_PORT || dport != MEET_PORT || len < 8 || len > udp.len() {
        return None;
    }
    udp.get(8..len)
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.bytes(&v.to_be_bytes());
}

fn put_u24(out: &mut Vec<u8>, v: u32) {
    let b = v.to_be_bytes();
    out.bytes(b.get(1..4).unwrap_or(&[0, 0, 0]));
}

fn put_ips(out: &mut Vec<u8>, ips: &[IpAddr]) {
    let count = ips.len().min(MAX_LOCAL_ADDRS) as u8;
    out.u8(count);
    for ip in ips.iter().take(usize::from(count)) {
        match ip {
            IpAddr::V4(v4) => {
                out.u8(4);
                out.bytes(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.u8(6);
                out.bytes(&v6.octets());
            }
        }
    }
}

fn put_opt_addr(out: &mut Vec<u8>, addr: Option<SocketAddr>) {
    match addr {
        None => out.u8(0),
        Some(SocketAddr::V4(v4)) => {
            out.u8(4);
            out.bytes(&v4.ip().octets());
            out.u16(v4.port());
        }
        Some(SocketAddr::V6(v6)) => {
            out.u8(6);
            out.bytes(&v6.ip().octets());
            out.u16(v6.port());
        }
    }
}

fn read_u32(r: &mut Reader<'_>) -> Option<u32> {
    r.array::<4>().map(u32::from_be_bytes)
}

fn read_ips(r: &mut Reader<'_>) -> Option<Vec<IpAddr>> {
    let count = usize::from(r.u8()?);
    if count > MAX_LOCAL_ADDRS {
        return None;
    }
    let mut ips = Vec::with_capacity(count);
    for _ in 0..count {
        match r.u8()? {
            4 => ips.push(IpAddr::V4(Ipv4Addr::from(r.array::<4>()?))),
            6 => ips.push(IpAddr::V6(Ipv6Addr::from(r.array::<16>()?))),
            _ => return None,
        }
    }
    Some(ips)
}

fn read_opt_addr(r: &mut Reader<'_>) -> Option<Option<SocketAddr>> {
    match r.u8()? {
        0 => Some(None),
        4 => Some(Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(r.array::<4>()?)), r.u16()?))),
        6 => Some(Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(r.array::<16>()?)), r.u16()?))),
        _ => None,
    }
}

fn sum_words(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        let hi = u32::from(data.get(i).copied().unwrap_or(0));
        let lo = u32::from(data.get(i + 1).copied().unwrap_or(0));
        sum += (hi << 8) | lo;
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(data.get(i).copied().unwrap_or(0)) << 8;
    }
    sum
}

fn ones_complement(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// 乱数据入口：任意字节交给会合协议解码器与内层 UDP 提取器。
pub fn fuzz_meet(data: &[u8]) {
    let _ = decode_msg(data);
    let own = [IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)), IpAddr::V6(Ipv6Addr::LOCALHOST)];
    if let Some(payload) = parse_meet_udp(data, &own) {
        let _ = decode_msg(payload);
    }
}
