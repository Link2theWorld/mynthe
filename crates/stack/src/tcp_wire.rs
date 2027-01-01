//! TCP 报文的拆和拼。
//!
//! 管：校验 TCP 头和选项，把要发的头、选项、数据拼成完整的 IP 报文。
//! 不管：IP 头怎么写（在 `packet`），什么时候发什么（在 `tcp`）。

use std::net::{IpAddr, SocketAddr};

use bytes::BytesMut;

use crate::packet::{
    PROTO_TCP, checksum_add, checksum_finish, is_unicast, pseudo_sum, read_u16, read_u32,
    start_ip_packet, verify_transport_checksum, write_u16, write_u32,
};

/// TCP 最小头长（RFC 9293 第 3.1 节）。
pub const TCP_MIN_HDR: usize = 20;
/// 带时间戳的选项占多少（RFC 7323 附录 A，补齐到四的倍数）。
pub const STAMP_LEN: usize = 12;
/// TCP 标志位（RFC 9293 第 3.1 节）。
pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;

/// TCP 选项编号（RFC 9293 / RFC 7323 / RFC 2018）。
const OPT_EOL: u8 = 0;
const OPT_NOP: u8 = 1;
const OPT_MSS: u8 = 2;
const OPT_WIN_SCALE: u8 = 3;
const OPT_SACK_PERM: u8 = 4;
const OPT_SACK: u8 = 5;
const OPT_TIMESTAMP: u8 = 8;
/// 选项最多占多少、最多报几段选择确认。
const OPTIONS_MAX: usize = 40;
const SACK_MAX: usize = 4;

/// TCP 头里的关键内容。
#[derive(Debug, Clone, Copy)]
pub struct TcpMeta {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    /// 数据从哪里开始、有多长。
    pub header_len: usize,
    pub payload_len: usize,
    pub options: TcpOptions,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TcpOptions {
    pub mss: Option<u16>,
    pub win_scale: Option<u8>,
    pub sack_permitted: bool,
    /// 对方的时间戳，和它回应的我们的时间戳。
    pub stamps: Option<(u32, u32)>,
    sack: [(u32, u32); SACK_MAX],
    sacks: usize,
}

impl TcpOptions {
    pub fn sack(&self) -> &[(u32, u32)] {
        self.sack.get(..self.sacks).unwrap_or_default()
    }
}

impl TcpMeta {
    /// 占多少序号：数据，加上开头和结尾各算一个。
    pub fn span(&self) -> u32 {
        let marks = u32::from(self.has(TCP_SYN)) + u32::from(self.has(TCP_FIN));
        (self.payload_len as u32).wrapping_add(marks)
    }

    pub fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

/// 拆出并验证 TCP 报文头和校验和。
pub fn parse_tcp(src: IpAddr, dst: IpAddr, segment: &[u8]) -> Option<TcpMeta> {
    if segment.len() < TCP_MIN_HDR {
        return None;
    }
    let (src_port, dst_port) = (read_u16(segment, 0)?, read_u16(segment, 2)?);
    if src_port == 0 || dst_port == 0 {
        return None;
    }
    let header_len = usize::from(*segment.get(12)? >> 4) * 4;
    if header_len < TCP_MIN_HDR || header_len > segment.len() {
        return None;
    }
    if !verify_transport_checksum(src, dst, PROTO_TCP, segment) {
        return None;
    }
    Some(TcpMeta {
        src_port,
        dst_port,
        seq: read_u32(segment, 4)?,
        ack: read_u32(segment, 8)?,
        flags: *segment.get(13)?,
        window: read_u16(segment, 14)?,
        header_len,
        payload_len: segment.len() - header_len,
        options: parse_options(segment.get(TCP_MIN_HDR..header_len)?)?,
    })
}

fn parse_options(mut left: &[u8]) -> Option<TcpOptions> {
    let mut found = TcpOptions::default();
    while let Some(&kind) = left.first() {
        match kind {
            OPT_EOL => break,
            OPT_NOP => left = left.get(1..)?,
            _ => {
                let len = usize::from(*left.get(1)?);
                let body = left.get(2..len)?;
                match (kind, body.len()) {
                    (OPT_MSS, 2) => found.mss = read_u16(body, 0),
                    // RFC 7323 第 2.3 节：最多 14。
                    (OPT_WIN_SCALE, 1) => found.win_scale = body.first().map(|n| (*n).min(14)),
                    (OPT_SACK_PERM, 0) => found.sack_permitted = true,
                    (OPT_TIMESTAMP, 8) => {
                        found.stamps = Some((read_u32(body, 0)?, read_u32(body, 4)?));
                    }
                    (OPT_SACK, _) => {
                        for (slot, run) in found.sack.iter_mut().zip(body.as_chunks::<8>().0) {
                            *slot = (read_u32(run, 0)?, read_u32(run, 4)?);
                            found.sacks += 1;
                        }
                    }
                    _ => {}
                }
                left = left.get(len..)?;
            }
        }
    }
    found.sacks = found.sacks.min(SACK_MAX);
    Some(found)
}

/// 要写进报文的选项，长度总是四的倍数。
#[derive(Default)]
pub struct Options {
    bytes: Vec<u8>,
}

impl Options {
    /// 开头包里的：一个包最多多大、窗口放大几倍、能不能报选择确认。
    pub fn opening(mss: u16, shift: Option<u8>, sack: bool) -> Self {
        let mut bytes = Vec::with_capacity(OPTIONS_MAX);
        bytes.extend_from_slice(&[OPT_MSS, 4]);
        bytes.extend_from_slice(&mss.to_be_bytes());
        if let Some(shift) = shift {
            bytes.extend_from_slice(&[OPT_NOP, OPT_WIN_SCALE, 3, shift]);
        }
        if sack {
            bytes.extend_from_slice(&[OPT_NOP, OPT_NOP, OPT_SACK_PERM, 2]);
        }
        Self { bytes }
    }

    pub fn stamps(mut self, stamps: Option<(u32, u32)>) -> Self {
        if let Some((ours, theirs)) = stamps {
            self.bytes.extend_from_slice(&[OPT_NOP, OPT_NOP, OPT_TIMESTAMP, 10]);
            self.bytes.extend_from_slice(&ours.to_be_bytes());
            self.bytes.extend_from_slice(&theirs.to_be_bytes());
        }
        self
    }

    pub fn sack(mut self, runs: &[(u32, u32)]) -> Self {
        let room = (OPTIONS_MAX - self.bytes.len()).saturating_sub(4) / 8;
        let runs = runs.get(..runs.len().min(room)).unwrap_or_default();
        if !runs.is_empty() {
            self.bytes.extend_from_slice(&[OPT_NOP, OPT_NOP, OPT_SACK, 2 + 8 * runs.len() as u8]);
            for (from, to) in runs {
                self.bytes.extend_from_slice(&from.to_be_bytes());
                self.bytes.extend_from_slice(&to.to_be_bytes());
            }
        }
        self
    }
}

/// 要发的一个包的头。
#[derive(Debug, Clone, Copy)]
pub struct Head {
    pub from: SocketAddr,
    pub to: SocketAddr,
    pub seq: u32,
    pub ack: Option<u32>,
    pub flags: u8,
    pub window: u16,
}

/// 拼一个完整的 IP 报文。
pub fn build_tcp(head: &Head, options: &Options, data: &[u8]) -> Option<BytesMut> {
    let header_len = TCP_MIN_HDR + options.bytes.len();
    let len = header_len + data.len();
    let mut packet = start_ip_packet(head.from.ip(), head.to.ip(), PROTO_TCP, len)?;
    let at = packet.len();
    let mut fixed = [0u8; TCP_MIN_HDR];
    write_u16(&mut fixed, 0, head.from.port());
    write_u16(&mut fixed, 2, head.to.port());
    write_u32(&mut fixed, 4, head.seq);
    write_u32(&mut fixed, 8, head.ack.unwrap_or(0));
    fixed[12] = ((header_len / 4) as u8) << 4;
    fixed[13] = head.flags | if head.ack.is_some() { TCP_ACK } else { 0 };
    write_u16(&mut fixed, 14, head.window);
    packet.extend_from_slice(&fixed);
    packet.extend_from_slice(&options.bytes);
    packet.extend_from_slice(data);
    let segment = packet.get_mut(at..)?;
    let pseudo = pseudo_sum(head.from.ip(), head.to.ip(), PROTO_TCP, len)?;
    let sum = checksum_finish(checksum_add(pseudo, segment));
    write_u16(segment, 16, sum);
    Some(packet)
}

/// 没有数据的一个包。
pub fn build_tcp_control(
    from: SocketAddr,
    to: SocketAddr,
    seq: u32,
    ack: Option<u32>,
    flags: u8,
    window: u16,
    stamps: Option<(u32, u32)>,
) -> Option<BytesMut> {
    let head = Head { from, to, seq, ack, flags, window };
    build_tcp(&head, &Options::default().stamps(stamps), &[])
}

/// 不认识的连接、不答应的连接，回一个“拒绝”（RFC 9293 第 3.5.2 节）。
pub fn build_rst_for(src: IpAddr, dst: IpAddr, meta: &TcpMeta) -> Option<BytesMut> {
    if meta.has(TCP_RST) || !is_unicast(src) || !is_unicast(dst) {
        return None;
    }
    let from = SocketAddr::new(dst, meta.dst_port);
    let to = SocketAddr::new(src, meta.src_port);
    if meta.has(TCP_ACK) {
        build_tcp_control(from, to, meta.ack, None, TCP_RST, 0, None)
    } else {
        build_tcp_control(from, to, 0, Some(meta.seq.wrapping_add(meta.span())), TCP_RST, 0, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{IPV4_MIN_HDR, IPV6_HDR};

    #[test]
    fn what_is_built_reads_back() {
        for (from, to, ip) in [
            ("10.0.0.1:1000", "10.0.0.2:80", IPV4_MIN_HDR),
            ("[fd00::1]:1000", "[fd00::2]:80", IPV6_HDR),
        ] {
            let (from, to): (SocketAddr, SocketAddr) = (from.parse().unwrap(), to.parse().unwrap());
            let head = Head { from, to, seq: u32::MAX, ack: Some(7), flags: TCP_SYN, window: 99 };
            let options = Options::opening(1360, Some(7), true).stamps(Some((5, 6)));
            let packet = build_tcp(&head, &options, b"hello").unwrap();
            let meta = parse_tcp(from.ip(), to.ip(), &packet[ip..]).unwrap();
            assert_eq!((meta.seq, meta.ack, meta.window, meta.span()), (u32::MAX, 7, 99, 6));
            assert_eq!(&packet[ip + meta.header_len..], b"hello");
            let got = meta.options;
            assert_eq!((got.mss, got.win_scale, got.stamps), (Some(1360), Some(7), Some((5, 6))));
            assert!(got.sack_permitted && got.sack().is_empty());

            // 带时间戳时放得下三段，多的不写。
            let runs = [(1, 2), (3, 4), (5, 6), (7, 8)];
            let options = Options::default().stamps(Some((5, 6))).sack(&runs);
            let head = Head { flags: 0, ..head };
            let mut packet = build_tcp(&head, &options, &[]).unwrap();
            let meta = parse_tcp(from.ip(), to.ip(), &packet[ip..]).unwrap();
            assert_eq!(meta.options.sack(), &runs[..3]);
            // 路上坏了一个字节就不认。
            packet[ip + 5] ^= 1;
            assert!(parse_tcp(from.ip(), to.ip(), &packet[ip..]).is_none());
        }
    }
}
