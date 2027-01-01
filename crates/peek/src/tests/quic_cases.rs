//! QUIC 场景测试：`quinn-proto` 真客户端包、乱序 CRYPTO 帧、分包、拼接包、Retry 换号、上限与乱数据入口。
//!
//! 管：真实 QUIC 客户端互通与边界条件、以及 `FUZZ` 入口自检。
//! 不管：RFC 附录 A 固定向量（见 `quic_rfc`）与 TLS/HTTP/1（见 `tls_http`）。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use hello::wire::Reader;
use quinn_proto::crypto::rustls::QuicClientConfig;
use quinn_proto::{ClientConfig, Endpoint, EndpointConfig};

use super::{host, make_client_hello, recorded_browser_record, sni_ext};
use crate::quic::decode_pn;
use crate::quic::frames::{put_varint, seal_initial, varint};
use crate::quic::keys::{InitialKeys, Version};
use crate::{Datagrams, ENOUGH, FUZZ, Peek, stream};

/// 用 `quinn-proto` 现做一条真实客户端 Initial 数据报（不连网）。
#[allow(deprecated)]
fn quinn_client_initial(server_name: &str) -> Vec<u8> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let crypto = Arc::new(QuicClientConfig::try_from(tls).unwrap());
    let client_cfg = ClientConfig::new(crypto);
    let mut endpoint =
        Endpoint::new(Arc::new(EndpointConfig::default()), None, false, Some([7; 32]));
    let now = Instant::now();
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433);
    let (_ch, mut conn) = endpoint.connect(now, client_cfg, remote, server_name).unwrap();
    let mut buf = Vec::new();
    let transmit = conn.poll_transmit(now, 1, &mut buf).expect("应产出客户端 Initial 包");
    buf.truncate(transmit.size);
    buf
}

/// 从 `quinn-proto` 产出的 Initial 包里取出明文 ClientHello，以便进一步打散、乱序、分包测试。
fn extract_initial_client_hello(pkt: &[u8]) -> Vec<u8> {
    let mut r = Reader::new(pkt);
    let first = r.u8().unwrap();
    let version = Version::from_wire(u32::from_be_bytes(r.array::<4>().unwrap())).unwrap();
    let dcid = r.vec8().unwrap().rest();
    let _scid = r.vec8().unwrap();
    let tok_len = usize::try_from(varint(&mut r).unwrap()).unwrap();
    r.take(tok_len).unwrap();
    let payload_len = usize::try_from(varint(&mut r).unwrap()).unwrap();
    let pn_offset = pkt.len() - r.rest().len();
    let mut keys = InitialKeys::derive(version, dcid).unwrap();
    let sample = *pkt[pn_offset + 4..pn_offset + 20].first_chunk::<16>().unwrap();
    let mask = keys.header_mask(sample).unwrap();
    let first_plain = first ^ (mask[0] & 0x0f);
    let pn_len = usize::from(first_plain & 0x03) + 1;
    let mut aad = pkt[..pn_offset + pn_len].to_vec();
    aad[0] = first_plain;
    let mut pn = 0u64;
    for i in 0..pn_len {
        aad[pn_offset + i] ^= mask[1 + i];
        pn = pn << 8 | u64::from(aad[pn_offset + i]);
    }
    let mut body = pkt[pn_offset + pn_len..pn_offset + payload_len].to_vec();
    let plain_len = keys.open(pn, &aad, &mut body).unwrap();
    let mut fr = Reader::new(&body[..plain_len]);
    assert_eq!(varint(&mut fr), Some(0x06));
    assert_eq!(varint(&mut fr), Some(0));
    let len = usize::try_from(varint(&mut fr).unwrap()).unwrap();
    fr.take(len).unwrap().to_vec()
}

fn crypto_frame(offset: u64, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x06];
    put_varint(&mut out, offset).unwrap();
    put_varint(&mut out, data.len() as u64).unwrap();
    out.extend_from_slice(data);
    out
}

/// 构造一条长包头 0-RTT 或 Handshake 占位包，用来测试同一数据报里拼接多个包。
fn fake_long_packet(version: Version, kind_bits: u8, dcid: &[u8], body_len: usize) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.push(0xc0 | (kind_bits << 4));
    pkt.extend_from_slice(&version.to_wire().to_be_bytes());
    pkt.push(dcid.len() as u8);
    pkt.extend_from_slice(dcid);
    pkt.push(0);
    put_varint(&mut pkt, body_len as u64).unwrap();
    pkt.resize(pkt.len() + body_len, 0xab);
    pkt
}

#[test]
fn quinn_proto_real_initial_and_shuffled_split_packets() {
    let datagram = quinn_client_initial("quinn.example.com");
    assert_eq!(Datagrams::default().push(&datagram), Peek::Name(host("quinn.example.com")));

    // 把 `quinn-proto` 现做的 ClientHello 取出，打散成乱序 CRYPTO 帧并跨包重发。
    let quinn_ch = extract_initial_client_hello(&datagram);
    let recorded = recorded_browser_record();
    let browser_ch = &recorded[5..];
    let samples: &[(&[u8], &str)] =
        &[(quinn_ch.as_slice(), "quinn.example.com"), (browser_ch, "hello.example")];
    let dcids: &[&[u8]] = &[&[], &[1, 2, 3, 4, 5, 6, 7, 8], &[0x5a; 20]];

    for &(ch, want) in samples {
        for version in [Version::V1, Version::V2] {
            for &dcid in dcids {
                // 1. 单包里多条乱序 CRYPTO 帧 + PING + ACK + PADDING。
                let chunk = (ch.len() / 5).max(16);
                let pieces: Vec<(usize, &[u8])> =
                    ch.chunks(chunk).enumerate().map(|(i, s)| (i * chunk, s)).collect();
                let mut frames = vec![0x01]; // PING
                frames.extend_from_slice(&[0x02, 0x05, 0x00, 0x01, 0x02, 0x00, 0x01]); // ACK
                for &(off, slice) in pieces.iter().rev() {
                    frames.extend_from_slice(&crypto_frame(off as u64, slice));
                    frames.push(0x00); // PADDING
                }
                let pkt = seal_initial(version, dcid, b"src", &[], 1, &frames).unwrap();
                assert_eq!(Datagrams::default().push(&pkt), Peek::Name(host(want)));
            }

            // 2. 分在三个 Initial 包里、乱序送达，且夹杂重叠重传。
            let a = ch.len() / 3;
            let b = ch.len() * 2 / 3;
            let dcid = [1, 2, 3, 4, 5, 6, 7, 8];
            let p1 = seal_initial(version, &dcid, &[], &[], 2, &crypto_frame(b as u64, &ch[b..]))
                .unwrap();
            let p2 =
                seal_initial(version, &dcid, &[], &[], 0, &crypto_frame(0, &ch[..a + 10])).unwrap();
            let p3 = seal_initial(
                version,
                &dcid,
                &[],
                &[],
                1,
                &crypto_frame((a - 10) as u64, &ch[a - 10..b + 10]),
            )
            .unwrap();
            let mut d = Datagrams::default();
            assert_eq!(d.push(&p1), Peek::More);
            assert_eq!(d.push(&p2), Peek::More);
            assert_eq!(d.push(&p3), Peek::Name(host(want)));
        }
    }
}

#[test]
fn quic_packet_number_decoding_matches_rfc9000() {
    // RFC 9000 附录 A.3 的例子。
    assert_eq!(decode_pn(Some(0xa82f_30ea), 0x9b32, 2), 0xa82f_9b32);
    assert_eq!(decode_pn(None, 2, 4), 2);
    assert_eq!(decode_pn(Some(0xff), 0x00, 1), 0x100);
    assert_eq!(decode_pn(Some(0x102), 0xfe, 1), 0xfe);
}

#[test]
fn quic_coalesced_packets_and_retry_dcid_switch() {
    let ch = make_client_hello(&sni_ext(&[(0, b"coalesced.example.net")]));
    let mid = ch.len() / 2;
    let dcid_old = [0xaa; 8];
    let dcid_new = [0xbb; 12];

    // 同一数据报里拼接：[0-RTT] + [Initial 前半] + [Initial 后半] + [Short Header]。
    let p_part1 =
        seal_initial(Version::V1, &dcid_old, &[], &[], 0, &crypto_frame(0, &ch[..mid])).unwrap();
    let p_part2 =
        seal_initial(Version::V1, &dcid_old, &[], &[], 1, &crypto_frame(mid as u64, &ch[mid..]))
            .unwrap();
    let mut coalesced = fake_long_packet(Version::V1, 1, &dcid_old, 40); // v1 0-RTT
    coalesced.extend_from_slice(&p_part1);
    coalesced.extend_from_slice(&p_part2);
    coalesced.extend_from_slice(&[0x40, 1, 2, 3, 4, 5]); // Short Header
    assert_eq!(Datagrams::default().push(&coalesced), Peek::Name(host("coalesced.example.net")));

    // 收到 Retry 换了新 DCID（带 Retry token）后分两包重发；中间混入篡改包不能破坏现场。
    let mut d = Datagrams::default();
    assert_eq!(d.push(&p_part1), Peek::More);

    let mut tampered = p_part2.clone();
    *tampered.last_mut().unwrap() ^= 0xff;
    assert_eq!(d.push(&tampered), Peek::More);

    let retry_1 = seal_initial(
        Version::V2,
        &dcid_new,
        &[],
        b"retry-token-xyz",
        3,
        &crypto_frame(0, &ch[..mid]),
    )
    .unwrap();
    let retry_2 = seal_initial(
        Version::V2,
        &dcid_new,
        &[],
        b"retry-token-xyz",
        4,
        &crypto_frame(mid as u64, &ch[mid..]),
    )
    .unwrap();
    assert_eq!(d.push(&retry_1), Peek::More);
    assert_eq!(d.push(&retry_2), Peek::Name(host("coalesced.example.net")));
}

#[test]
fn quic_limits_versions_and_non_quic_rejection() {
    let ch = make_client_hello(&sni_ext(&[(0, b"limits.example")]));
    let dcid = [0x11; 8];

    // 正好 8 个包拼完可以认出来。
    let step = ch.len() / 8;
    let mut d8 = Datagrams::default();
    for i in 0..8 {
        let start = i * step;
        let end = if i == 7 { ch.len() } else { (i + 1) * step };
        let pkt = seal_initial(
            Version::V1,
            &dcid,
            &[],
            &[],
            i as u32,
            &crypto_frame(start as u64, &ch[start..end]),
        )
        .unwrap();
        let got = d8.push(&pkt);
        if i < 7 {
            assert_eq!(got, Peek::More);
        } else {
            assert_eq!(got, Peek::Name(host("limits.example")));
        }
    }

    // 8 个包还没收齐就 Nothing，第 9 个包也只能继续 Nothing。
    let mut d9 = Datagrams::default();
    for i in 0..9 {
        let start = i * 4;
        let pkt = seal_initial(
            Version::V1,
            &dcid,
            &[],
            &[],
            i as u32,
            &crypto_frame(start as u64, &ch[start..start + 4]),
        )
        .unwrap();
        let got = d9.push(&pkt);
        if i < 7 {
            assert_eq!(got, Peek::More);
        } else {
            assert_eq!(got, Peek::Nothing);
        }
    }

    // 合计超过 16 KB 返回 Nothing。
    let mut d_big = Datagrams::default();
    let pad_frame = {
        let mut f = crypto_frame(0, &ch[..20]);
        f.resize(5000, 0);
        f
    };
    for pn in 0..4u32 {
        let pkt = seal_initial(Version::V1, &dcid, &[], &[], pn, &pad_frame).unwrap();
        let got = d_big.push(&pkt);
        if pn < 3 {
            assert_eq!(got, Peek::More);
        } else {
            assert_eq!(got, Peek::Nothing);
        }
    }

    // 偏移超出 16 KB 的 CRYPTO 帧立即拒绝。
    let far_pkt =
        seal_initial(Version::V1, &dcid, &[], &[], 0, &crypto_frame(ENOUGH as u64, b"x")).unwrap();
    assert_eq!(Datagrams::default().push(&far_pkt), Peek::Nothing);

    // 非法帧（例如 Initial 不允许的 STREAM 帧 0x08）立即拒绝。
    let bad_frame_pkt = seal_initial(Version::V1, &dcid, &[], &[], 0, &[0x08, 0x00, 0x01]).unwrap();
    assert_eq!(Datagrams::default().push(&bad_frame_pkt), Peek::Nothing);

    // 非 QUIC 首包直接 Nothing，之后再送合法 Initial 也不能变 Name。
    let mut non_quic = Datagrams::default();
    assert_eq!(non_quic.push(b"not a quic packet at all"), Peek::Nothing);
    assert_eq!(non_quic.push(&quinn_client_initial("after.example")), Peek::Nothing);

    // 版本协商（version = 0，无论 Fixed Bit 是 0 还是 1）与未知版本（draft-29）直接 Nothing。
    let vn0 = [0x80, 0, 0, 0, 0, 4, 1, 2, 3, 4, 0, 0, 0, 0, 1];
    let vn1 = [0xc0, 0, 0, 0, 0, 4, 1, 2, 3, 4, 0, 0, 0, 0, 1];
    let draft29 = [0xc0, 0xff, 0x00, 0x00, 0x1d, 4, 1, 2, 3, 4, 0, 0, 10, 0, 0, 0, 0];
    assert_eq!(Datagrams::default().push(&vn0), Peek::Nothing);
    assert_eq!(Datagrams::default().push(&vn1), Peek::Nothing);
    assert_eq!(Datagrams::default().push(&draft29), Peek::Nothing);
}

#[test]
fn fuzz_entries_never_panic() {
    assert!(FUZZ.len() >= 3);
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next_byte = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state & 0xff) as u8
    };
    let mut samples: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0],
        vec![0x16, 0x03, 0x01, 0x00, 0x01, 0x01],
        b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n".to_vec(),
        recorded_browser_record(),
        quinn_client_initial("fuzz.example"),
        vec![0xff; ENOUGH + 128],
    ];
    for len in [1, 2, 5, 16, 64, 256, 1500] {
        for _ in 0..8 {
            samples.push((0..len).map(|_| next_byte()).collect());
        }
    }
    for &(_name, entry) in FUZZ {
        for data in &samples {
            entry(data);
        }
    }
}

/// 测量吞吐量：`cargo test -p peek bench_throughput -- --ignored --nocapture`。
#[test]
#[ignore]
fn bench_throughput() {
    let tls_sample = recorded_browser_record();
    let quic_sample = quinn_client_initial("bench.example.com");
    assert_eq!(stream(&tls_sample), Peek::Name(host("hello.example")));
    assert_eq!(Datagrams::default().push(&quic_sample), Peek::Name(host("bench.example.com")));

    let tls_n = 50_000usize;
    let t0 = Instant::now();
    for _ in 0..tls_n {
        assert!(matches!(std::hint::black_box(stream(&tls_sample)), Peek::Name(_)));
    }
    let tls_dt = t0.elapsed();

    let quic_n = 5_000usize;
    let t1 = Instant::now();
    for _ in 0..quic_n {
        assert!(matches!(
            std::hint::black_box(Datagrams::default().push(&quic_sample)),
            Peek::Name(_)
        ));
    }
    let quic_dt = t1.elapsed();

    println!(
        "TLS: {:.0} ops/s ({:?} for {tls_n}); QUIC: {:.0} ops/s ({:?} for {quic_n})",
        tls_n as f64 / tls_dt.as_secs_f64(),
        tls_dt,
        quic_n as f64 / quic_dt.as_secs_f64(),
        quic_dt,
    );
}
