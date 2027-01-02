//! GSO 拆包、部分校验和补全与 ICMPv6 拒绝回包的逐字节单元测试。

use std::net::Ipv6Addr;

use bytes::BytesMut;

use crate::tun::gso::{
    VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_ECN, VIRTIO_NET_HDR_GSO_NONE,
    VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_TCPV6, VIRTIO_NET_HDR_GSO_UDP_L4, VirtioNetHdr,
    fold_ones_complement, ones_complement_sum, refuse_v6, split_virtio_frame,
};

/// 独立参考报文构造器：按 RFC 791/9293/768 构造单个 IPv4 报文，用于与 GSO 拆包逐字节比对。
fn make_v4_packet(ip_id: u16, ip_opts: &[u8], proto: u8, l4_hdr: &[u8], payload: &[u8]) -> Vec<u8> {
    assert_eq!(ip_opts.len() % 4, 0);
    let ihl = 20 + ip_opts.len();
    let total = ihl + l4_hdr.len() + payload.len();
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x40 | ((ihl / 4) as u8);
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&ip_id.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = proto;
    pkt[12..16].copy_from_slice(&[198, 18, 0, 1]);
    pkt[16..20].copy_from_slice(&[93, 184, 216, 34]);
    pkt[20..ihl].copy_from_slice(ip_opts);
    let ip_csum = !fold_ones_complement(ones_complement_sum(&pkt[..ihl]));
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[ihl..ihl + l4_hdr.len()].copy_from_slice(l4_hdr);
    pkt[ihl + l4_hdr.len()..].copy_from_slice(payload);

    let l4_len = (l4_hdr.len() + payload.len()) as u16;
    if proto == 17 {
        pkt[ihl + 4..ihl + 6].copy_from_slice(&l4_len.to_be_bytes());
    }
    let csum_off = if proto == 6 { 16 } else { 6 };
    pkt[ihl + csum_off..ihl + csum_off + 2].fill(0);
    let psum = ones_complement_sum(&pkt[12..16])
        + ones_complement_sum(&pkt[16..20])
        + u64::from(proto)
        + u64::from(l4_len);
    let mut l4_csum = !fold_ones_complement(psum + ones_complement_sum(&pkt[ihl..]));
    if proto == 17 && l4_csum == 0 {
        l4_csum = 0xFFFF;
    }
    pkt[ihl + csum_off..ihl + csum_off + 2].copy_from_slice(&l4_csum.to_be_bytes());
    pkt
}

/// 独立参考报文构造器：按 RFC 8200/9293/768 构造单个 IPv6 报文（支持扩展头）。
fn make_v6_packet(
    first_next_hdr: u8,
    ext_hdrs: &[u8],
    proto: u8,
    l4_hdr: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let l4_off = 40 + ext_hdrs.len();
    let payload_len = ext_hdrs.len() + l4_hdr.len() + payload.len();
    let mut pkt = vec![0u8; 40 + payload_len];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    pkt[6] = first_next_hdr;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1).octets());
    pkt[24..40].copy_from_slice(&Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1).octets());
    pkt[40..l4_off].copy_from_slice(ext_hdrs);
    pkt[l4_off..l4_off + l4_hdr.len()].copy_from_slice(l4_hdr);
    pkt[l4_off + l4_hdr.len()..].copy_from_slice(payload);

    let l4_len = (l4_hdr.len() + payload.len()) as u16;
    if proto == 17 {
        pkt[l4_off + 4..l4_off + 6].copy_from_slice(&l4_len.to_be_bytes());
    }
    let csum_off = if proto == 6 { 16 } else { 6 };
    pkt[l4_off + csum_off..l4_off + csum_off + 2].fill(0);
    let psum = ones_complement_sum(&pkt[8..24])
        + ones_complement_sum(&pkt[24..40])
        + u64::from(l4_len)
        + u64::from(proto);
    let mut l4_csum = !fold_ones_complement(psum + ones_complement_sum(&pkt[l4_off..]));
    if proto == 17 && l4_csum == 0 {
        l4_csum = 0xFFFF;
    }
    pkt[l4_off + csum_off..l4_off + csum_off + 2].copy_from_slice(&l4_csum.to_be_bytes());
    pkt
}

fn make_tcp_hdr(seq: u32, flags: u8, opts: &[u8]) -> Vec<u8> {
    assert_eq!(opts.len() % 4, 0);
    let len = 20 + opts.len();
    let mut h = vec![0u8; len];
    h[0..2].copy_from_slice(&54321u16.to_be_bytes());
    h[2..4].copy_from_slice(&443u16.to_be_bytes());
    h[4..8].copy_from_slice(&seq.to_be_bytes());
    h[8..12].copy_from_slice(&999u32.to_be_bytes());
    h[12] = ((len / 4) as u8) << 4;
    h[13] = flags;
    h[14..16].copy_from_slice(&65535u16.to_be_bytes());
    h[20..].copy_from_slice(opts);
    h
}

fn make_udp_hdr() -> [u8; 8] {
    let mut h = [0u8; 8];
    h[0..2].copy_from_slice(&12345u16.to_be_bytes());
    h[2..4].copy_from_slice(&53u16.to_be_bytes());
    h
}

#[test]
fn gso_split_ipv4_tcp_with_options_and_partial_tail() {
    let ip_opts = [1u8, 1, 1, 1, 1, 1, 1, 1];
    let tcp_opts = [1u8, 1, 8, 10, 0, 1, 2, 3, 4, 5, 6, 7];
    let payload: Vec<u8> = (0..250u8).map(|i| i.wrapping_mul(37).wrapping_add(5)).collect();
    let base_seq = 0xFFFF_FF80u32;
    let base_id = 0xFFFEu16;
    let flags = 0x80 | 0x10 | 0x08 | 0x01; // CWR | ACK | PSH | FIN

    let gso_tcp = make_tcp_hdr(base_seq, flags, &tcp_opts);
    let gso_pkt = make_v4_packet(base_id, &ip_opts, 6, &gso_tcp, &payload);
    let hdr = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_ECN,
        hdr_len: (20 + ip_opts.len() + gso_tcp.len()) as u16,
        gso_size: 100,
        csum_start: (20 + ip_opts.len()) as u16,
        csum_offset: 16,
    };
    let mut frame = hdr.encode().to_vec();
    frame.extend_from_slice(&gso_pkt);

    let mut slab = BytesMut::new();
    let mut out = Vec::new();
    assert_eq!(split_virtio_frame(&frame, 1500, &mut slab, &mut out).unwrap(), 3);

    let expected = [
        make_v4_packet(
            base_id,
            &ip_opts,
            6,
            &make_tcp_hdr(base_seq, 0x80 | 0x10, &tcp_opts),
            &payload[0..100],
        ),
        make_v4_packet(
            base_id.wrapping_add(1),
            &ip_opts,
            6,
            &make_tcp_hdr(base_seq.wrapping_add(100), 0x10, &tcp_opts),
            &payload[100..200],
        ),
        make_v4_packet(
            base_id.wrapping_add(2),
            &ip_opts,
            6,
            &make_tcp_hdr(base_seq.wrapping_add(200), 0x10 | 0x08 | 0x01, &tcp_opts),
            &payload[200..250],
        ),
    ];
    for (i, exp) in expected.iter().enumerate() {
        assert_eq!(out[i].as_ref(), exp.as_slice(), "IPv4 TCP 第 {i} 段字节不一致");
    }
}

#[test]
fn gso_split_ipv6_tcp_with_ext_headers_and_options() {
    // 16 字节 IPv6 扩展头：Hop-by-Hop(0 -> 60) + DestOpts(60 -> 6)。
    let ext = [60u8, 0, 1, 4, 0, 0, 0, 0, 6, 0, 1, 4, 0, 0, 0, 0];
    let tcp_opts = [2u8, 4, 5, 180, 1, 1, 4, 2];
    let payload: Vec<u8> = (0..185u8).map(|i| i ^ 0x5A).collect();
    let base_seq = 10_000u32;

    let gso_tcp = make_tcp_hdr(base_seq, 0x80 | 0x10 | 0x08 | 0x01, &tcp_opts);
    let gso_pkt = make_v6_packet(0, &ext, 6, &gso_tcp, &payload);
    let hdr = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
        hdr_len: (40 + ext.len() + gso_tcp.len()) as u16,
        gso_size: 80,
        csum_start: (40 + ext.len()) as u16,
        csum_offset: 16,
    };
    let mut frame = hdr.encode().to_vec();
    frame.extend_from_slice(&gso_pkt);

    let mut slab = BytesMut::new();
    let mut out = Vec::new();
    assert_eq!(split_virtio_frame(&frame, 1500, &mut slab, &mut out).unwrap(), 3);

    let expected = [
        make_v6_packet(
            0,
            &ext,
            6,
            &make_tcp_hdr(base_seq, 0x80 | 0x10, &tcp_opts),
            &payload[0..80],
        ),
        make_v6_packet(
            0,
            &ext,
            6,
            &make_tcp_hdr(base_seq + 80, 0x10, &tcp_opts),
            &payload[80..160],
        ),
        make_v6_packet(
            0,
            &ext,
            6,
            &make_tcp_hdr(base_seq + 160, 0x10 | 0x08 | 0x01, &tcp_opts),
            &payload[160..185],
        ),
    ];
    for (i, exp) in expected.iter().enumerate() {
        assert_eq!(out[i].as_ref(), exp.as_slice(), "IPv6 TCP 第 {i} 段字节不一致");
    }
}

#[test]
fn gso_split_udp_v4_and_v6_with_options_and_mtu_clamp() {
    let ip_opts = [1u8, 1, 1, 1];
    let udp_hdr = make_udp_hdr();
    let payload: Vec<u8> = (0..151u8).map(|i| i.wrapping_add(11)).collect();
    let gso_v4 = make_v4_packet(400, &ip_opts, 17, &udp_hdr, &payload);
    let hdr_v4 = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_UDP_L4,
        hdr_len: (20 + ip_opts.len() + 8) as u16,
        gso_size: 200,
        csum_start: (20 + ip_opts.len()) as u16,
        csum_offset: 6,
    };
    let mut frame = hdr_v4.encode().to_vec();
    frame.extend_from_slice(&gso_v4);
    let mut slab = BytesMut::new();
    let mut out = Vec::new();
    assert_eq!(split_virtio_frame(&frame, 100, &mut slab, &mut out).unwrap(), 3);
    assert!(out.iter().all(|p| p.len() <= 100));
    let exp_v4 = [
        make_v4_packet(400, &ip_opts, 17, &udp_hdr, &payload[0..68]),
        make_v4_packet(401, &ip_opts, 17, &udp_hdr, &payload[68..136]),
        make_v4_packet(402, &ip_opts, 17, &udp_hdr, &payload[136..151]),
    ];
    for (i, exp) in exp_v4.iter().enumerate() {
        assert_eq!(out[i].as_ref(), exp.as_slice(), "IPv4 UDP 第 {i} 段字节不一致");
    }

    let ext = [17u8, 0, 1, 4, 0, 0, 0, 0];
    let gso_v6 = make_v6_packet(60, &ext, 17, &udp_hdr, &payload[..111]);
    let hdr_v6 = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_UDP_L4,
        hdr_len: (40 + ext.len() + 8) as u16,
        gso_size: 50,
        csum_start: (40 + ext.len()) as u16,
        csum_offset: 6,
    };
    let mut frame6 = hdr_v6.encode().to_vec();
    frame6.extend_from_slice(&gso_v6);
    out.clear();
    assert_eq!(split_virtio_frame(&frame6, 1500, &mut slab, &mut out).unwrap(), 3);
    let exp_v6 = [
        make_v6_packet(60, &ext, 17, &udp_hdr, &payload[0..50]),
        make_v6_packet(60, &ext, 17, &udp_hdr, &payload[50..100]),
        make_v6_packet(60, &ext, 17, &udp_hdr, &payload[100..111]),
    ];
    for (i, exp) in exp_v6.iter().enumerate() {
        assert_eq!(out[i].as_ref(), exp.as_slice(), "IPv6 UDP 第 {i} 段字节不一致");
    }
}

#[test]
fn non_gso_partial_checksum_and_icmpv6_prohibited() {
    let udp_hdr = make_udp_hdr();
    let payload = b"hello partial checksum";
    let expected = make_v4_packet(1, &[], 17, &udp_hdr, payload);

    let mut raw = expected.clone();
    let l4_len = (8 + payload.len()) as u16;
    let psum = ones_complement_sum(&raw[12..16])
        + ones_complement_sum(&raw[16..20])
        + 17u64
        + u64::from(l4_len);
    raw[26..28].copy_from_slice(&fold_ones_complement(psum).to_be_bytes());

    let hdr = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        hdr_len: 28,
        gso_size: 0,
        csum_start: 20,
        csum_offset: 6,
    };
    let mut frame = hdr.encode().to_vec();
    frame.extend_from_slice(&raw);
    let mut slab = BytesMut::new();
    let mut out = Vec::new();
    assert_eq!(split_virtio_frame(&frame, 1500, &mut slab, &mut out).unwrap(), 1);
    assert_eq!(out[0].as_ref(), expected.as_slice());

    let v6_in = make_v6_packet(17, &[], 17, &udp_hdr, &[0xAB; 1400]);
    let reply = refuse_v6(&v6_in).unwrap();
    assert_eq!(reply.len(), 1280);
    assert_eq!(reply[6], 58);
    assert_eq!(&reply[8..24], &v6_in[24..40]);
    assert_eq!(&reply[24..40], &v6_in[8..24]);
    assert_eq!((reply[40], reply[41]), (1, 1));
    let verify_psum = ones_complement_sum(&reply[8..24])
        + ones_complement_sum(&reply[24..40])
        + ((reply.len() - 40) as u64)
        + 58;
    assert_eq!(fold_ones_complement(verify_psum + ones_complement_sum(&reply[40..])), 0xFFFF);
}

/// TCP 来一个回一个“没开”，号码要对得上，不然对方不认（RFC 9293 第 3.10.7.1 节）。
#[test]
fn a_refused_connection_gets_a_reset() {
    let tcp = |seq: u32, ack: u32, flags: u8| {
        let mut head = vec![0x12, 0x34, 1, 0xBB];
        head.extend_from_slice(&seq.to_be_bytes());
        head.extend_from_slice(&ack.to_be_bytes());
        head.extend_from_slice(&[5 << 4, flags, 0xFF, 0xFF, 0, 0, 0, 0]);
        head
    };
    let syn = make_v6_packet(6, &[], 6, &tcp(u32::MAX, 0, 2), &[]);
    let reply = refuse_v6(&syn).unwrap();
    assert_eq!((reply.len(), reply[6]), (60, 6));
    assert_eq!((&reply[8..24], &reply[24..40]), (&syn[24..40], &syn[8..24]));
    assert_eq!(reply[40..44], [1, 0xBB, 0x12, 0x34]);
    assert_eq!(reply[44..54], [0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x14]);
    let pseudo = ones_complement_sum(&reply[8..40]) + 20 + 6;
    assert_eq!(fold_ones_complement(pseudo + ones_complement_sum(&reply[40..])), 0xFFFF);

    // 已经在说话的：照它等的号码回。对方自己断的不用回。
    let reply = refuse_v6(&make_v6_packet(6, &[], 6, &tcp(7, 9, 0x18), b"hi")).unwrap();
    assert_eq!(reply[44..54], [0, 0, 0, 9, 0, 0, 0, 0, 0x50, 0x04]);
    assert!(refuse_v6(&make_v6_packet(6, &[], 6, &tcp(7, 9, 0x14), &[])).is_none());
    assert!(refuse_v6(&syn[..50]).is_none());
}

#[test]
fn gso_udp_zero_checksum_becomes_ffff_and_malformed_inputs_fail() {
    // 构造使 UDP 校验和原始计算结果恰好为 0x0000 的载荷，核对 RFC 768 写成 0xFFFF。
    let udp_hdr = make_udp_hdr();
    let probe = make_v4_packet(10, &[], 17, &udp_hdr, &[0, 0]);
    let probe_csum = u16::from_be_bytes([probe[26], probe[27]]);
    // 让 2 字节载荷等于 probe_csum，使新校验和一补累加正好抵消成 0xFFFF -> 取反 0x0000 -> 写成 0xFFFF。
    let magic = probe_csum.to_be_bytes();
    let mut gso_payload = Vec::new();
    gso_payload.extend_from_slice(&magic);
    gso_payload.extend_from_slice(&magic);
    let gso_pkt = make_v4_packet(10, &[], 17, &udp_hdr, &gso_payload);
    let hdr = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_UDP_L4,
        hdr_len: 28,
        gso_size: 2,
        csum_start: 20,
        csum_offset: 6,
    };
    let mut frame = hdr.encode().to_vec();
    frame.extend_from_slice(&gso_pkt);
    let mut slab = BytesMut::new();
    let mut out = Vec::new();
    assert_eq!(split_virtio_frame(&frame, 1500, &mut slab, &mut out).unwrap(), 2);
    assert_eq!(&out[0][26..28], &[0xFF, 0xFF]);
    assert_eq!(&out[1][26..28], &[0xFF, 0xFF]);

    // 畸形输入：gso_size = 0、UDP 带 ECN、已分片 IPv4、超过最大分段数上限均须安全报错。
    let bad_hdrs = [
        VirtioNetHdr { gso_size: 0, ..hdr },
        VirtioNetHdr { gso_type: VIRTIO_NET_HDR_GSO_UDP_L4 | VIRTIO_NET_HDR_GSO_ECN, ..hdr },
        VirtioNetHdr { gso_type: VIRTIO_NET_HDR_GSO_TCPV6, ..hdr },
        VirtioNetHdr { hdr_len: 24, ..hdr },
    ];
    for bh in bad_hdrs {
        let mut f = bh.encode().to_vec();
        f.extend_from_slice(&gso_pkt);
        assert!(split_virtio_frame(&f, 1500, &mut slab, &mut out).is_err());
    }
    let mut big = make_v4_packet(1, &[], 17, &udp_hdr, &[0u8; 300]);
    let mut f_amp = VirtioNetHdr { gso_size: 1, ..hdr }.encode().to_vec();
    f_amp.extend_from_slice(&big);
    assert!(split_virtio_frame(&f_amp, 1500, &mut slab, &mut out).is_err());
    big[6] = 0x20; // 设置 IPv4 MF 分片位
    let mut f_frag = VirtioNetHdr { gso_size: 100, ..hdr }.encode().to_vec();
    f_frag.extend_from_slice(&big);
    assert!(split_virtio_frame(&f_frag, 1500, &mut slab, &mut out).is_err());
}
