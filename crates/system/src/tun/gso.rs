//! Linux 虚拟网卡 GSO 拆包、校验和补全与 IPv6 拒绝回包构造。
//!
//! 管：解析 `virtio_net_hdr`，按 MTU 把 GSO 大段拆成一个个完整 IPv4/IPv6 TCP/UDP 报文并补齐校验和，
//! 以及为未启用 IPv6 时误入网卡的报文构造 ICMPv6 拒绝回包。
//! 不管：从内核收发文件描述符，也不管发包方向的 GRO 合并（发包直接用 `tun-rs` 的 `GROTable`）。

use std::io;

use bytes::BytesMut;

/// `struct virtio_net_hdr` 长度（OASIS Virtio 1.2 第 5.1.6 节，Linux `IFF_VNET_HDR` 默认 10 字节）。
pub(crate) const VIRTIO_NET_HDR_LEN: usize = 10;

/// 需要软件补算校验和标志（Virtio 1.2 第 5.1.6 节 `VIRTIO_NET_HDR_F_NEEDS_CSUM`）。
pub(crate) const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;

/// GSO 类型常量（Linux `include/uapi/linux/virtio_net.h`）。
pub(crate) const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
pub(crate) const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
pub(crate) const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;
pub(crate) const VIRTIO_NET_HDR_GSO_UDP_L4: u8 = 5;
/// TCP ECN 修饰位，需先掩去再判断基础 GSO 类型。
pub(crate) const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;

/// 协议号（IANA Assigned Internet Protocol Numbers）。
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_ICMPV6: u8 = 58;

/// TCP 标志位（RFC 9293 第 3.1 节）。
const TCP_FIN: u8 = 0x01;
const TCP_PSH: u8 = 0x08;
const TCP_CWR: u8 = 0x80;

/// 单个 GSO 帧允许拆出的最大段数上限，防止恶意 `gso_size = 1` 触发放大攻击。
const MAX_GSO_SEGMENTS: usize = 256;

/// `virtio_net_hdr`（主机字节序，与 Linux `drivers/net/tun.c` 默认行为一致）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct VirtioNetHdr {
    pub(crate) flags: u8,
    pub(crate) gso_type: u8,
    pub(crate) hdr_len: u16,
    pub(crate) gso_size: u16,
    pub(crate) csum_start: u16,
    pub(crate) csum_offset: u16,
}

impl VirtioNetHdr {
    pub(crate) fn decode(raw: &[u8]) -> io::Result<Self> {
        let Some(h) = raw.get(..VIRTIO_NET_HDR_LEN) else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "virtio 头长度不足"));
        };
        Ok(Self {
            flags: read_u8(h, 0)?,
            gso_type: read_u8(h, 1)?,
            hdr_len: read_ne_u16(h, 2)?,
            gso_size: read_ne_u16(h, 4)?,
            csum_start: read_ne_u16(h, 6)?,
            csum_offset: read_ne_u16(h, 8)?,
        })
    }

    #[cfg(test)]
    pub(crate) fn encode(&self) -> [u8; VIRTIO_NET_HDR_LEN] {
        let mut buf = [0u8; VIRTIO_NET_HDR_LEN];
        buf[0] = self.flags;
        buf[1] = self.gso_type;
        buf[2..4].copy_from_slice(&self.hdr_len.to_ne_bytes());
        buf[4..6].copy_from_slice(&self.gso_size.to_ne_bytes());
        buf[6..8].copy_from_slice(&self.csum_start.to_ne_bytes());
        buf[8..10].copy_from_slice(&self.csum_offset.to_ne_bytes());
        buf
    }
}

/// 解析带 10 字节 `virtio_net_hdr` 的一帧：拆成不超过 `mtu` 的完整报文并写入 `slab` 再推入 `out`。
pub(crate) fn split_virtio_frame(
    frame: &[u8],
    mtu: u16,
    slab: &mut BytesMut,
    out: &mut Vec<BytesMut>,
) -> io::Result<usize> {
    let hdr = VirtioNetHdr::decode(frame)?;
    let Some(pkt) = frame.get(VIRTIO_NET_HDR_LEN..) else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "报文为空"));
    };
    if pkt.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "报文为空"));
    }
    if hdr.gso_type == VIRTIO_NET_HDR_GSO_NONE {
        return emit_plain(pkt, hdr, slab, out);
    }
    split_gso(pkt, hdr, mtu, slab, out)
}

fn emit_plain(
    pkt: &[u8],
    hdr: VirtioNetHdr,
    slab: &mut BytesMut,
    out: &mut Vec<BytesMut>,
) -> io::Result<usize> {
    slab.clear();
    slab.extend_from_slice(pkt);
    if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 {
        finish_partial_checksum(slab, hdr.csum_start, hdr.csum_offset)?;
    }
    out.push(slab.split());
    Ok(1)
}

/// 补全 `VIRTIO_NET_HDR_F_NEEDS_CSUM` 的部分校验和（Virtio 1.2 第 5.1.6.2 节与 Linux `skb_checksum_help`）。
fn finish_partial_checksum(pkt: &mut [u8], csum_start: u16, csum_offset: u16) -> io::Result<()> {
    let start = usize::from(csum_start);
    let csum_at = start
        .checked_add(usize::from(csum_offset))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "校验和偏移溢出"))?;
    let csum_end = csum_at
        .checked_add(2)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "校验和位置溢出"))?;
    if csum_end > pkt.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "校验和位置越界"));
    }
    // 内核已在 csum_at 处填入伪首部正和，直接对 [start..] 求一补和再取反即可得到完整校验和。
    let tail = pkt
        .get(start..)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "校验和起点越界"))?;
    let mut csum = !fold_ones_complement(ones_complement_sum(tail));
    // RFC 768 与 RFC 8200 第 8.1 节：UDP 校验和算得 0x0000 时必须写成 0xFFFF。
    if csum == 0 && csum_offset == 6 && is_udp_packet(pkt, start) {
        csum = 0xFFFF;
    }
    write_be_u16(pkt, csum_at, csum)
}

fn is_udp_packet(pkt: &[u8], l4_offset: usize) -> bool {
    match parse_ip_l4(pkt) {
        Ok(meta) => meta.proto == PROTO_UDP && meta.l4_offset == l4_offset,
        Err(_) => false,
    }
}

#[derive(Clone, Copy)]
struct IpL4Meta {
    is_v6: bool,
    proto: u8,
    l4_offset: usize,
    l4_hdr_len: usize,
}

fn parse_ip_l4(pkt: &[u8]) -> io::Result<IpL4Meta> {
    let ver = read_u8(pkt, 0)? >> 4;
    let (is_v6, l4_offset, proto) = match ver {
        4 => {
            let (ihl, proto) = parse_ipv4(pkt)?;
            (false, ihl, proto)
        }
        6 => {
            let (off, proto) = parse_ipv6(pkt)?;
            (true, off, proto)
        }
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "未知 IP 版本")),
    };
    let l4_hdr_len = match proto {
        PROTO_TCP => {
            let doff_byte = read_u8(pkt, l4_offset.saturating_add(12))?;
            let tcp_len = usize::from(doff_byte >> 4) * 4;
            if tcp_len < 20 || l4_offset.saturating_add(tcp_len) > pkt.len() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "TCP 头长度不合规"));
            }
            tcp_len
        }
        PROTO_UDP => {
            if l4_offset.saturating_add(8) > pkt.len() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "UDP 头长度不足"));
            }
            8
        }
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "不支持的传输层协议")),
    };
    Ok(IpL4Meta { is_v6, proto, l4_offset, l4_hdr_len })
}

/// 解析 IPv4 头部（含选项），拒绝分片报文（RFC 791 第 3.1 节）。
fn parse_ipv4(pkt: &[u8]) -> io::Result<(usize, u8)> {
    if pkt.len() < 20 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "IPv4 头长度不足"));
    }
    let ihl = usize::from(read_u8(pkt, 0)? & 0x0F) * 4;
    if ihl < 20 || ihl > pkt.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "IPv4 IHL 不合规"));
    }
    let frag = read_be_u16(pkt, 6)?;
    // MF (0x2000) 或分片偏移 (0x1FFF) 非零说明已分片，不能再做传输层 GSO 拆包。
    if frag & 0x3FFF != 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "不支持已分片 IPv4 GSO"));
    }
    Ok((ihl, read_u8(pkt, 9)?))
}

/// 解析 IPv6 固定头与扩展头链（RFC 8200 第 3、4 节）。
fn parse_ipv6(pkt: &[u8]) -> io::Result<(usize, u8)> {
    if pkt.len() < 40 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "IPv6 头长度不足"));
    }
    let mut next_hdr = read_u8(pkt, 6)?;
    let mut off = 40usize;
    loop {
        match next_hdr {
            PROTO_TCP | PROTO_UDP => return Ok((off, next_hdr)),
            // Hop-by-Hop(0)、Routing(43)、Destination Options(60)、Mobility(135)、HIP(139)、Shim6(140)
            0 | 43 | 60 | 135 | 139 | 140 => {
                let nh = read_u8(pkt, off)?;
                let ext_units = usize::from(read_u8(pkt, off.saturating_add(1))?);
                let ext_len = (ext_units + 1) * 8;
                let next_off = off
                    .checked_add(ext_len)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "扩展头长度溢出"))?;
                if next_off > pkt.len() {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "IPv6 扩展头越界"));
                }
                off = next_off;
                next_hdr = nh;
            }
            _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "不支持的 IPv6 扩展头")),
        }
    }
}

fn validate_gso_header(hdr: VirtioNetHdr, meta: IpL4Meta) -> io::Result<()> {
    let has_ecn = (hdr.gso_type & VIRTIO_NET_HDR_GSO_ECN) != 0;
    let base = hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN;
    let ok = match base {
        VIRTIO_NET_HDR_GSO_TCPV4 => !meta.is_v6 && meta.proto == PROTO_TCP,
        VIRTIO_NET_HDR_GSO_TCPV6 => meta.is_v6 && meta.proto == PROTO_TCP,
        VIRTIO_NET_HDR_GSO_UDP_L4 => !has_ecn && meta.proto == PROTO_UDP,
        _ => false,
    };
    if !ok {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "GSO 类型与报文协议不匹配"));
    }
    let full_hdr = meta.l4_offset + meta.l4_hdr_len;
    if hdr.hdr_len != 0 && usize::from(hdr.hdr_len) != full_hdr {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "virtio 头长度与报文不符"));
    }
    if hdr.csum_start != 0 && usize::from(hdr.csum_start) != meta.l4_offset {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "virtio 校验和起点与报文不符"));
    }
    let expected_off = if meta.proto == PROTO_TCP { 16 } else { 6 };
    if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 && hdr.csum_offset != expected_off {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "virtio 校验和偏移与协议不符"));
    }
    Ok(())
}

fn split_gso(
    pkt: &[u8],
    hdr: VirtioNetHdr,
    mtu: u16,
    slab: &mut BytesMut,
    out: &mut Vec<BytesMut>,
) -> io::Result<usize> {
    let meta = parse_ip_l4(pkt)?;
    validate_gso_header(hdr, meta)?;
    let full_hdr = meta.l4_offset + meta.l4_hdr_len;
    let max_payload = usize::from(mtu).saturating_sub(full_hdr);
    let seg_mss = usize::from(hdr.gso_size).min(max_payload);
    if seg_mss == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "GSO 分段大小不合规"));
    }
    let data_len = pkt.len() - full_hdr;
    let count = if data_len == 0 { 1 } else { data_len.div_ceil(seg_mss) };
    if count > MAX_GSO_SEGMENTS {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "GSO 分段数量过多"));
    }

    let base_ip_id = if meta.is_v6 { 0 } else { read_be_u16(pkt, 4)? };
    let base_seq = if meta.proto == PROTO_TCP { read_be_u32(pkt, meta.l4_offset + 4)? } else { 0 };
    let header_bytes = pkt
        .get(..full_hdr)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "报文头越界"))?;

    slab.clear();
    slab.reserve(data_len + count * full_hdr);
    for idx in 0..count {
        let p_start = full_hdr + idx * seg_mss;
        let p_end = (p_start + seg_mss).min(pkt.len());
        let chunk = pkt
            .get(p_start..p_end)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "载荷切片越界"))?;
        slab.extend_from_slice(header_bytes);
        slab.extend_from_slice(chunk);
        patch_segment(slab, meta, idx, count, seg_mss, base_ip_id, base_seq)?;
        out.push(slab.split());
    }
    Ok(count)
}

fn patch_segment(
    seg: &mut [u8],
    meta: IpL4Meta,
    idx: usize,
    count: usize,
    seg_mss: usize,
    base_ip_id: u16,
    base_seq: u32,
) -> io::Result<()> {
    let total_len = seg.len();
    let l4_len = total_len - meta.l4_offset;
    let l4_len_u16 = u16::try_from(l4_len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "传输层段长度溢出"))?;

    if meta.is_v6 {
        let payload_len = u16::try_from(total_len - 40)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "IPv6 载荷长度溢出"))?;
        write_be_u16(seg, 4, payload_len)?;
    } else {
        let total_u16 = u16::try_from(total_len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "IPv4 总长度溢出"))?;
        write_be_u16(seg, 2, total_u16)?;
        write_be_u16(seg, 4, base_ip_id.wrapping_add(idx as u16))?;
        write_be_u16(seg, 10, 0)?;
        let ip_hdr = seg
            .get(..meta.l4_offset)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "IPv4 头越界"))?;
        write_be_u16(seg, 10, !fold_ones_complement(ones_complement_sum(ip_hdr)))?;
    }

    if meta.proto == PROTO_TCP {
        let seq = base_seq.wrapping_add((idx * seg_mss) as u32);
        write_be_u32(seg, meta.l4_offset + 4, seq)?;
        let mut flags = read_u8(seg, meta.l4_offset + 13)?;
        // 中间段去掉 FIN/PSH，非首段去掉 CWR（与 Linux tcp_gso_segment 一致）。
        if idx + 1 < count {
            flags &= !(TCP_FIN | TCP_PSH);
        }
        if idx > 0 {
            flags &= !TCP_CWR;
        }
        write_u8(seg, meta.l4_offset + 13, flags)?;
        write_be_u16(seg, meta.l4_offset + 16, 0)?;
        let csum = transport_checksum(seg, meta, l4_len_u16)?;
        write_be_u16(seg, meta.l4_offset + 16, csum)?;
    } else {
        write_be_u16(seg, meta.l4_offset + 4, l4_len_u16)?;
        write_be_u16(seg, meta.l4_offset + 6, 0)?;
        let mut csum = transport_checksum(seg, meta, l4_len_u16)?;
        // RFC 768 与 RFC 8200 第 8.1 节：UDP 算得 0x0000 须写成 0xFFFF。
        if csum == 0 {
            csum = 0xFFFF;
        }
        write_be_u16(seg, meta.l4_offset + 6, csum)?;
    }
    Ok(())
}

fn transport_checksum(seg: &[u8], meta: IpL4Meta, l4_len: u16) -> io::Result<u16> {
    let psum = if meta.is_v6 {
        let src = seg
            .get(8..24)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "IPv6 源地址越界"))?;
        let dst = seg
            .get(24..40)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "IPv6 目的地址越界"))?;
        pseudo_v6_sum(src, dst, u32::from(l4_len), meta.proto)
    } else {
        let src = seg
            .get(12..16)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "IPv4 源地址越界"))?;
        let dst = seg
            .get(16..20)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "IPv4 目的地址越界"))?;
        pseudo_v4_sum(src, dst, l4_len, meta.proto)
    };
    let l4 = seg
        .get(meta.l4_offset..)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "传输层越界"))?;
    Ok(!fold_ones_complement(psum + ones_complement_sum(l4)))
}

/// 没接 IPv6 时，来一个拒绝一个，软件马上改用 IPv4。组播和差错报文不回。
///
/// TCP 回“没开”：光说“到不了”，系统当成暂时的，还会再等几秒。别的回“不许去”。
#[allow(dead_code)]
pub(crate) fn refuse_v6(orig: &[u8]) -> Option<BytesMut> {
    if orig.len() < 40 || (orig.first().copied()? >> 4) != 6 || orig.get(24).copied()? == 0xFF {
        return None;
    }
    if orig.get(6).copied()? == PROTO_TCP { reset(orig) } else { icmpv6_prohibited(orig) }
}

/// 回一个 RST（RFC 9293 第 3.10.7.1 节）。
fn reset(orig: &[u8]) -> Option<BytesMut> {
    const ACK: u8 = 0x10;
    const RST: u8 = 0x04;
    let segment = orig.get(40..)?;
    let (ports, flags) = (segment.get(..4)?, segment.get(13).copied()?);
    if flags & RST != 0 {
        return None;
    }
    let number =
        |at: usize| segment.get(at..at + 4).and_then(|b| b.try_into().ok()).map(u32::from_be_bytes);
    let (seq, ack, flags) = if flags & ACK == 0 {
        // SYN、FIN 各占一个号。
        let body = segment.len().checked_sub(usize::from(segment.get(12)? >> 4) * 4)?;
        let took = body as u32 + u32::from(flags & 1) + u32::from(flags >> 1 & 1);
        (0, number(4)?.wrapping_add(took), RST | ACK)
    } else {
        (number(8)?, 0, RST)
    };
    let mut pkt = BytesMut::with_capacity(60);
    pkt.extend_from_slice(&[0x60, 0, 0, 0, 0, 20, PROTO_TCP, 64]);
    pkt.extend_from_slice(orig.get(24..40)?);
    pkt.extend_from_slice(orig.get(8..24)?);
    pkt.extend_from_slice(ports.get(2..)?);
    pkt.extend_from_slice(ports.get(..2)?);
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(&ack.to_be_bytes());
    pkt.extend_from_slice(&[5 << 4, flags, 0, 0, 0, 0, 0, 0]);
    let pseudo = pseudo_v6_sum(pkt.get(8..24)?, pkt.get(24..40)?, 20, PROTO_TCP);
    let sum = !fold_ones_complement(pseudo + ones_complement_sum(pkt.get(40..)?));
    write_be_u16(&mut pkt, 56, sum).ok()?;
    Some(pkt)
}

/// 目的不可达，不许去（RFC 4443 第 3.1 节：类型 1，代码 1）。
fn icmpv6_prohibited(orig: &[u8]) -> Option<BytesMut> {
    // 不回应 ICMPv6 差错报文，避免 RFC 4443 第 2.4 节禁止的差错风暴。
    let src = orig.get(8..24)?;
    let dst = orig.get(24..40)?;
    if orig.get(6).copied()? == PROTO_ICMPV6 {
        return None;
    }
    // RFC 4443 第 2.4(c) 节：ICMPv6 差错包总长不超过最小 IPv6 MTU 1280 字节。
    let quote_len = orig.len().min(1280 - 40 - 8);
    let quote = orig.get(..quote_len)?;
    let icmp_len = 8 + quote_len;
    let mut pkt = BytesMut::with_capacity(40 + icmp_len);
    pkt.extend_from_slice(&[0x60, 0, 0, 0]);
    pkt.extend_from_slice(&(icmp_len as u16).to_be_bytes());
    pkt.extend_from_slice(&[PROTO_ICMPV6, 64]);
    // 源/目的互换：由目标地址回发给原发送方。
    pkt.extend_from_slice(dst);
    pkt.extend_from_slice(src);
    // Type = 1 (Destination Unreachable), Code = 1 (Communication Administratively Prohibited)
    pkt.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 0]);
    pkt.extend_from_slice(quote);
    let psum = pseudo_v6_sum(dst, src, icmp_len as u32, PROTO_ICMPV6);
    let icmp_slice = pkt.get(40..)?;
    let csum = !fold_ones_complement(psum + ones_complement_sum(icmp_slice));
    let _ = write_be_u16(&mut pkt, 42, csum);
    Some(pkt)
}

/// 计算 RFC 1071 16 位一补未折叠累加和（按网络字节序 16 位字相加）。
pub(crate) fn ones_complement_sum(data: &[u8]) -> u64 {
    let mut sum = 0u64;
    let (chunks, rem) = data.as_chunks::<2>();
    for &[hi, lo] in chunks {
        sum += u64::from(u16::from_be_bytes([hi, lo]));
    }
    if let Some(&last) = rem.first() {
        sum += u64::from(u16::from_be_bytes([last, 0]));
    }
    sum
}

/// 将累加和折叠为 16 位一补和（RFC 1071 第 4.1 节）。
pub(crate) fn fold_ones_complement(mut sum: u64) -> u16 {
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum as u16
}

fn pseudo_v4_sum(src: &[u8], dst: &[u8], len: u16, proto: u8) -> u64 {
    ones_complement_sum(src) + ones_complement_sum(dst) + u64::from(proto) + u64::from(len)
}

fn pseudo_v6_sum(src: &[u8], dst: &[u8], len: u32, next_hdr: u8) -> u64 {
    let hi = (len >> 16) as u16;
    let lo = (len & 0xFFFF) as u16;
    ones_complement_sum(src)
        + ones_complement_sum(dst)
        + u64::from(hi)
        + u64::from(lo)
        + u64::from(next_hdr)
}

fn read_u8(buf: &[u8], at: usize) -> io::Result<u8> {
    buf.get(at).copied().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "读取字节越界"))
}

fn write_u8(buf: &mut [u8], at: usize, val: u8) -> io::Result<()> {
    let slot = buf
        .get_mut(at)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "写入字节越界"))?;
    *slot = val;
    Ok(())
}

fn read_ne_u16(buf: &[u8], at: usize) -> io::Result<u16> {
    let bytes: [u8; 2] = at
        .checked_add(2)
        .and_then(|end| buf.get(at..end))
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "读取 u16 越界"))?;
    Ok(u16::from_ne_bytes(bytes))
}

fn read_be_u16(buf: &[u8], at: usize) -> io::Result<u16> {
    let bytes: [u8; 2] = at
        .checked_add(2)
        .and_then(|end| buf.get(at..end))
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "读取 u16 越界"))?;
    Ok(u16::from_be_bytes(bytes))
}

fn read_be_u32(buf: &[u8], at: usize) -> io::Result<u32> {
    let bytes: [u8; 4] = at
        .checked_add(4)
        .and_then(|end| buf.get(at..end))
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "读取 u32 越界"))?;
    Ok(u32::from_be_bytes(bytes))
}

fn write_be_u16(buf: &mut [u8], at: usize, val: u16) -> io::Result<()> {
    let slice = at
        .checked_add(2)
        .and_then(|end| buf.get_mut(at..end))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "写入 u16 越界"))?;
    slice.copy_from_slice(&val.to_be_bytes());
    Ok(())
}

fn write_be_u32(buf: &mut [u8], at: usize, val: u32) -> io::Result<()> {
    let slice = at
        .checked_add(4)
        .and_then(|end| buf.get_mut(at..end))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "写入 u32 越界"))?;
    slice.copy_from_slice(&val.to_be_bytes());
    Ok(())
}

/// 乱数据测试入口：任意字节喂给 GSO 拆包都不许崩溃、越界或无限分配。
pub(crate) fn fuzz(data: &[u8]) {
    let mut slab = BytesMut::new();
    let mut out = Vec::new();
    let _ = split_virtio_frame(data, 1500, &mut slab, &mut out);
    out.clear();
    let _ = split_virtio_frame(data, 576, &mut slab, &mut out);
    let _ = refuse_v6(data);
}
