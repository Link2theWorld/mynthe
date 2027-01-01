//! IPv4/IPv6、UDP 和 ICMP 报文的拆装、校验和与 IPv4 分片发出。
//!
//! 管：IP 头校验、反码校验和、UDP 拆装、ICMPv4/ICMPv6 回显应答、
//!     以及超出 MTU 时的 IPv4 分片发出。
//! 不管：TCP 头的拆和拼（在 `tcp_wire`）、IPv4 分片重组（在 `reassemble`）。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::BytesMut;

/// IPv4 最小头长（RFC 791 第 3.1 节）。
pub const IPV4_MIN_HDR: usize = 20;
/// IPv6 固定头长（RFC 8200 第 3 节）。
pub const IPV6_HDR: usize = 40;
/// UDP 头长（RFC 768）。
pub const UDP_HDR: usize = 8;
/// ICMPv4 / ICMPv6 回显头长（RFC 792 / RFC 4443 第 4.1 节）。
pub const ICMP_HDR: usize = 8;
/// IPv4 报文最大总长（RFC 791 第 3.1 节：Total Length 为 16 位）。
pub const IPV4_MAX_LEN: usize = 65_535;
/// IPv4 承载 UDP 的最大载荷长度（65535 - 20 - 8）。
pub const IPV4_MAX_UDP_PAYLOAD: usize = IPV4_MAX_LEN - IPV4_MIN_HDR - UDP_HDR;
/// 协议号（IANA 分配，RFC 791 / RFC 8200）。
pub const PROTO_ICMPV4: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMPV6: u8 = 58;
/// IPv6 扩展头编号（RFC 8200 第 4 节）。
const IPV6_EXT_HOP_BY_HOP: u8 = 0;
const IPV6_EXT_ROUTING: u8 = 43;
const IPV6_EXT_FRAGMENT: u8 = 44;
const IPV6_EXT_DEST_OPTS: u8 = 60;
/// 最多跳过几层 IPv6 扩展头，防恶意长链耗 CPU。
const MAX_IPV6_EXTS: usize = 4;
/// IPv4/IPv6 默认跳数（IANA 建议值）。
const DEFAULT_TTL: u8 = 64;

/// 拆出来的 IP 头信息。
#[derive(Debug, Clone, Copy)]
pub struct IpHead {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub header_len: usize,
    pub total_len: usize,
}

/// IPv4 分片信息。
#[derive(Debug, Clone, Copy)]
pub struct V4Frag {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub proto: u8,
    pub ident: u16,
    pub offset: usize,
    pub more: bool,
    pub header_len: usize,
    pub total_len: usize,
}

/// 解析 IP 报文的结果。
pub enum ParsedIp {
    Complete(IpHead),
    V4Fragment(V4Frag),
}

/// 地址是不是合法单播（未指定、广播、组播都不算）。
pub fn is_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !(v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast()),
        IpAddr::V6(v6) => !(v6.is_unspecified() || v6.is_multicast()),
    }
}

/// 往反码校验和累加器里加入一段字节（RFC 1071 第 4.1 节）。
pub fn checksum_add(mut acc: u32, data: &[u8]) -> u32 {
    let (pairs, rem) = data.as_chunks::<2>();
    for &[a, b] in pairs {
        acc += u32::from(u16::from_be_bytes([a, b]));
    }
    if let Some(&last) = rem.first() {
        acc += u32::from(last) << 8;
    }
    acc
}

/// 折叠进位并取反，得到最终 16 位反码校验和。
pub fn checksum_finish(mut acc: u32) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

/// 计算 IPv4 或 IPv6 伪首部对校验和的贡献（RFC 768 / RFC 8200 第 8.1 节）。
pub fn pseudo_sum(src: IpAddr, dst: IpAddr, proto: u8, len: usize) -> Option<u32> {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let len16 = u16::try_from(len).ok()?;
            let mut acc = checksum_add(0, &s.octets());
            acc = checksum_add(acc, &d.octets());
            acc += u32::from(proto) + u32::from(len16);
            Some(acc)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let len32 = u32::try_from(len).ok()?;
            let mut acc = checksum_add(0, &s.octets());
            acc = checksum_add(acc, &d.octets());
            acc = checksum_add(acc, &len32.to_be_bytes());
            acc += u32::from(proto);
            Some(acc)
        }
        _ => None,
    }
}

/// 验证传输层（TCP/UDP/ICMPv6）校验和。
pub fn verify_transport_checksum(src: IpAddr, dst: IpAddr, proto: u8, payload: &[u8]) -> bool {
    let Some(pseudo) = pseudo_sum(src, dst, proto, payload.len()) else {
        return false;
    };
    checksum_finish(checksum_add(pseudo, payload)) == 0
}

/// 校验并拆出 IP 报文头。不合规矩或 IPv6 分片一律返回 `None`。
pub fn parse_ip(pkt: &[u8]) -> Option<ParsedIp> {
    match pkt.first()? >> 4 {
        4 => parse_ipv4(pkt),
        6 => parse_ipv6(pkt).map(ParsedIp::Complete),
        _ => None,
    }
}

fn parse_ipv4(pkt: &[u8]) -> Option<ParsedIp> {
    let fixed = pkt.get(..IPV4_MIN_HDR)?;
    let ihl = usize::from(fixed.first()? & 0x0f) * 4;
    if ihl < IPV4_MIN_HDR || ihl > pkt.len() {
        return None;
    }
    let total_len = usize::from(read_u16(fixed, 2)?);
    if total_len < ihl || total_len > pkt.len() {
        return None;
    }
    if checksum_finish(checksum_add(0, pkt.get(..ihl)?)) != 0 {
        return None;
    }
    let ident = read_u16(fixed, 4)?;
    let flags_frag = read_u16(fixed, 6)?;
    let proto = *fixed.get(9)?;
    let src = Ipv4Addr::from(read_arr4(fixed, 12)?);
    let dst = Ipv4Addr::from(read_arr4(fixed, 16)?);
    let more = (flags_frag & 0x2000) != 0;
    let offset = usize::from(flags_frag & 0x1fff) * 8;
    if more || offset != 0 {
        return Some(ParsedIp::V4Fragment(V4Frag {
            src,
            dst,
            proto,
            ident,
            offset,
            more,
            header_len: ihl,
            total_len,
        }));
    }
    Some(ParsedIp::Complete(IpHead {
        src: IpAddr::V4(src),
        dst: IpAddr::V4(dst),
        proto,
        header_len: ihl,
        total_len,
    }))
}

fn parse_ipv6(pkt: &[u8]) -> Option<IpHead> {
    let fixed = pkt.get(..IPV6_HDR)?;
    let total_len = IPV6_HDR.checked_add(usize::from(read_u16(fixed, 4)?))?;
    if total_len > pkt.len() {
        return None;
    }
    let src = Ipv6Addr::from(read_arr16(fixed, 8)?);
    let dst = Ipv6Addr::from(read_arr16(fixed, 24)?);
    let mut proto = *fixed.get(6)?;
    let mut pos = IPV6_HDR;
    for _ in 0..MAX_IPV6_EXTS {
        match proto {
            IPV6_EXT_FRAGMENT => return None,
            IPV6_EXT_HOP_BY_HOP | IPV6_EXT_ROUTING | IPV6_EXT_DEST_OPTS => {
                let ext = pkt.get(pos..total_len)?;
                let next = *ext.first()?;
                let ext_len = (usize::from(*ext.get(1)?) + 1) * 8;
                if ext_len > ext.len() {
                    return None;
                }
                proto = next;
                pos += ext_len;
            }
            _ => break,
        }
    }
    if proto == IPV6_EXT_FRAGMENT {
        return None;
    }
    Some(IpHead { src: IpAddr::V6(src), dst: IpAddr::V6(dst), proto, header_len: pos, total_len })
}

/// 拆出并验证 UDP 报文，返回 `(源端口, 目的端口, 载荷切片)`。
pub fn parse_udp(src: IpAddr, dst: IpAddr, segment: &[u8]) -> Option<(u16, u16, &[u8])> {
    if segment.len() < UDP_HDR {
        return None;
    }
    let src_port = read_u16(segment, 0)?;
    let dst_port = read_u16(segment, 2)?;
    let udp_len = usize::from(read_u16(segment, 4)?);
    let csum = read_u16(segment, 6)?;
    if src_port == 0 || dst_port == 0 || udp_len < UDP_HDR || udp_len > segment.len() {
        return None;
    }
    let udp = segment.get(..udp_len)?;
    if csum == 0 {
        // RFC 8200 第 8.1 节：IPv6 下 UDP 校验和为 0 必须丢弃；IPv4 下允许省去校验和。
        if src.is_ipv6() {
            return None;
        }
    } else if !verify_transport_checksum(src, dst, PROTO_UDP, udp) {
        return None;
    }
    Some((src_port, dst_port, udp.get(UDP_HDR..)?))
}

/// 验证 ICMPv4/ICMPv6 回显请求，并拼好回显应答的 IP 报文（IPv4 超 MTU 自动分片）。
pub fn build_icmp_echo_reply(
    head: IpHead,
    icmp: &[u8],
    mtu: usize,
    next_v4_id: &mut u16,
    out: &mut Vec<BytesMut>,
) -> bool {
    if icmp.len() < ICMP_HDR || !is_unicast(head.src) || !is_unicast(head.dst) {
        return false;
    }
    let Some((&kind, &code)) = icmp.first().zip(icmp.get(1)) else {
        return false;
    };
    match (head.src, head.dst, head.proto) {
        (IpAddr::V4(src), IpAddr::V4(dst), PROTO_ICMPV4) if kind == 8 && code == 0 => {
            if checksum_finish(checksum_add(0, icmp)) != 0 {
                return false;
            }
            let mut reply = icmp.to_vec();
            if let Some(first) = reply.first_mut() {
                *first = 0; // Echo Reply (RFC 792)
            }
            write_u16(&mut reply, 2, 0);
            let csum = checksum_finish(checksum_add(0, &reply));
            write_u16(&mut reply, 2, csum);
            emit_ipv4_payload(dst, src, PROTO_ICMPV4, &reply, mtu, next_v4_id, out)
        }
        (IpAddr::V6(src), IpAddr::V6(dst), PROTO_ICMPV6) if kind == 128 && code == 0 => {
            if !verify_transport_checksum(head.src, head.dst, PROTO_ICMPV6, icmp)
                || IPV6_HDR + icmp.len() > mtu
            {
                return false;
            }
            let mut pkt = BytesMut::with_capacity(IPV6_HDR + icmp.len());
            push_ipv6_header(&mut pkt, dst, src, PROTO_ICMPV6, icmp.len());
            pkt.extend_from_slice(icmp);
            if let Some(body) = pkt.get_mut(IPV6_HDR..) {
                if let Some(first) = body.first_mut() {
                    *first = 129; // Echo Reply (RFC 4443 第 4.2 节)
                }
                write_u16(body, 2, 0);
                if let Some(pseudo) = pseudo_sum(head.dst, head.src, PROTO_ICMPV6, body.len()) {
                    let csum = checksum_finish(checksum_add(pseudo, body));
                    write_u16(body, 2, csum);
                    out.push(pkt);
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

/// 拼装 UDP IP 报文（IPv4 超过 MTU 时自动分片；IPv6 超过 MTU 返回 false）。
pub fn build_udp_packets(
    from: SocketAddr,
    to: SocketAddr,
    payload: &[u8],
    mtu: usize,
    next_v4_id: &mut u16,
    out: &mut Vec<BytesMut>,
) -> bool {
    if from.port() == 0 || to.port() == 0 || !is_unicast(from.ip()) || !is_unicast(to.ip()) {
        return false;
    }
    match (from.ip(), to.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            if payload.len() > IPV4_MAX_UDP_PAYLOAD {
                return false;
            }
            let mut udp = vec![0u8; UDP_HDR + payload.len()];
            write_udp_segment(from, to, payload, &mut udp);
            emit_ipv4_payload(src, dst, PROTO_UDP, &udp, mtu, next_v4_id, out)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let udp_len = UDP_HDR + payload.len();
            if IPV6_HDR + udp_len > mtu || udp_len > usize::from(u16::MAX) {
                return false;
            }
            let mut pkt = BytesMut::with_capacity(IPV6_HDR + udp_len);
            push_ipv6_header(&mut pkt, src, dst, PROTO_UDP, udp_len);
            pkt.resize(IPV6_HDR + udp_len, 0);
            if let Some(udp) = pkt.get_mut(IPV6_HDR..) {
                write_udp_segment(from, to, payload, udp);
                out.push(pkt);
                return true;
            }
            false
        }
        _ => false,
    }
}

fn write_udp_segment(from: SocketAddr, to: SocketAddr, payload: &[u8], udp: &mut [u8]) {
    write_u16(udp, 0, from.port());
    write_u16(udp, 2, to.port());
    write_u16(udp, 4, udp.len() as u16);
    write_u16(udp, 6, 0);
    if let Some(dst) = udp.get_mut(UDP_HDR..) {
        dst.copy_from_slice(payload);
    }
    if let Some(pseudo) = pseudo_sum(from.ip(), to.ip(), PROTO_UDP, udp.len()) {
        let csum = checksum_finish(checksum_add(pseudo, udp));
        // RFC 768 / RFC 8200 第 8.1 节：算出的校验和为 0 时写 0xFFFF。
        write_u16(udp, 6, if csum == 0 { 0xffff } else { csum });
    }
}

/// 把任意 IPv4 载荷装进一个或多个 IPv4 报文（按 MTU 和 8 字节边界分片，RFC 791 第 3.2 节）。
pub fn emit_ipv4_payload(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: u8,
    payload: &[u8],
    mtu: usize,
    next_id: &mut u16,
    out: &mut Vec<BytesMut>,
) -> bool {
    if IPV4_MIN_HDR + payload.len() > IPV4_MAX_LEN || mtu < IPV4_MIN_HDR + 8 {
        return false;
    }
    let id = *next_id;
    *next_id = next_id.wrapping_add(1);
    if IPV4_MIN_HDR + payload.len() <= mtu {
        let mut pkt = BytesMut::with_capacity(IPV4_MIN_HDR + payload.len());
        push_ipv4_header(&mut pkt, src, dst, proto, payload.len(), id, 0x4000);
        pkt.extend_from_slice(payload);
        out.push(pkt);
        return true;
    }
    let max_frag = ((mtu - IPV4_MIN_HDR) / 8) * 8;
    let mut offset = 0usize;
    while offset < payload.len() {
        let end = (offset + max_frag).min(payload.len());
        let more = end < payload.len();
        let flags_frag = (if more { 0x2000 } else { 0 }) | ((offset / 8) as u16);
        let Some(chunk) = payload.get(offset..end) else {
            return false;
        };
        let mut pkt = BytesMut::with_capacity(IPV4_MIN_HDR + chunk.len());
        push_ipv4_header(&mut pkt, src, dst, proto, chunk.len(), id, flags_frag);
        pkt.extend_from_slice(chunk);
        out.push(pkt);
        offset = end;
    }
    true
}

/// 拼一个没分片的 IP 报文。
pub fn build_ip_packet(src: IpAddr, dst: IpAddr, proto: u8, payload: &[u8]) -> Option<BytesMut> {
    let mut packet = start_ip_packet(src, dst, proto, payload.len())?;
    packet.extend_from_slice(payload);
    Some(packet)
}

/// 只写好 IP 头，后面给 `len` 这么多内容留好地方。
pub fn start_ip_packet(src: IpAddr, dst: IpAddr, proto: u8, len: usize) -> Option<BytesMut> {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) if IPV4_MIN_HDR + len <= IPV4_MAX_LEN => {
            let mut packet = BytesMut::with_capacity(IPV4_MIN_HDR + len);
            push_ipv4_header(&mut packet, s, d, proto, len, 0, 0x4000);
            Some(packet)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) if len <= usize::from(u16::MAX) => {
            let mut packet = BytesMut::with_capacity(IPV6_HDR + len);
            push_ipv6_header(&mut packet, s, d, proto, len);
            Some(packet)
        }
        _ => None,
    }
}

fn push_ipv4_header(
    out: &mut BytesMut,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: u8,
    payload_len: usize,
    ident: u16,
    flags_frag: u16,
) {
    let mut hdr = [0u8; IPV4_MIN_HDR];
    if let Some(b) = hdr.first_mut() {
        *b = 0x45;
    }
    write_u16(&mut hdr, 2, (IPV4_MIN_HDR + payload_len) as u16);
    write_u16(&mut hdr, 4, ident);
    write_u16(&mut hdr, 6, flags_frag);
    if let Some(b) = hdr.get_mut(8) {
        *b = DEFAULT_TTL;
    }
    if let Some(b) = hdr.get_mut(9) {
        *b = proto;
    }
    if let Some(s) = hdr.get_mut(12..16) {
        s.copy_from_slice(&src.octets());
    }
    if let Some(d) = hdr.get_mut(16..20) {
        d.copy_from_slice(&dst.octets());
    }
    let csum = checksum_finish(checksum_add(0, &hdr));
    write_u16(&mut hdr, 10, csum);
    out.extend_from_slice(&hdr);
}

fn push_ipv6_header(
    out: &mut BytesMut,
    src: Ipv6Addr,
    dst: Ipv6Addr,
    next_header: u8,
    payload_len: usize,
) {
    let mut hdr = [0u8; IPV6_HDR];
    if let Some(b) = hdr.first_mut() {
        *b = 0x60;
    }
    write_u16(&mut hdr, 4, payload_len as u16);
    if let Some(b) = hdr.get_mut(6) {
        *b = next_header;
    }
    if let Some(b) = hdr.get_mut(7) {
        *b = DEFAULT_TTL;
    }
    if let Some(s) = hdr.get_mut(8..24) {
        s.copy_from_slice(&src.octets());
    }
    if let Some(d) = hdr.get_mut(24..40) {
        d.copy_from_slice(&dst.octets());
    }
    out.extend_from_slice(&hdr);
}

pub fn read_u16(buf: &[u8], at: usize) -> Option<u16> {
    buf.get(at..at + 2)?.first_chunk::<2>().map(|&b| u16::from_be_bytes(b))
}

pub fn read_u32(buf: &[u8], at: usize) -> Option<u32> {
    buf.get(at..at + 4)?.first_chunk::<4>().map(|&b| u32::from_be_bytes(b))
}

fn read_arr4(buf: &[u8], at: usize) -> Option<[u8; 4]> {
    buf.get(at..at + 4)?.first_chunk::<4>().copied()
}

fn read_arr16(buf: &[u8], at: usize) -> Option<[u8; 16]> {
    buf.get(at..at + 16)?.first_chunk::<16>().copied()
}

pub fn write_u16(buf: &mut [u8], at: usize, v: u16) {
    if let Some(slot) = buf.get_mut(at..at + 2) {
        slot.copy_from_slice(&v.to_be_bytes());
    }
}

pub fn write_u32(buf: &mut [u8], at: usize, v: u32) {
    if let Some(slot) = buf.get_mut(at..at + 4) {
        slot.copy_from_slice(&v.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_udp_65507_fragments_cleanly() {
        let from: SocketAddr = "10.0.0.1:40000".parse().unwrap();
        let to: SocketAddr = "10.0.0.2:50000".parse().unwrap();
        let payload: Vec<u8> = (0..IPV4_MAX_UDP_PAYLOAD).map(|i| (i * 13) as u8).collect();
        let mut id = 1;
        let mut out = Vec::new();
        assert!(build_udp_packets(from, to, &payload, 1500, &mut id, &mut out));
        assert!(out.len() > 40);
        assert!(out.iter().all(|p| p.len() <= 1500));
    }
}
