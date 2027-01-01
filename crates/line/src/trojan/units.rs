//! Trojan 单元测试：密码 SHA-224 摘要、首包合并、UDP 逐字节解析和畸形输入。

use bytes::Bytes;
use model::Dest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::stream::TrojanStream;
use super::udp::{TrojanUdp, fuzz};
use super::wire::{CMD_CONNECT, encode_udp, parse_udp, password_hash, request_head};
use crate::Datagrams;

#[test]
fn password_hash_and_request_head() {
    // FIPS 180-4 / NIST SHA-224("abc") 标准向量。
    assert_eq!(&password_hash("abc"), b"23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7");
    let hash = password_hash("secret");
    let dest = Dest::parse("example.com:443").unwrap();
    let head = request_head(&hash, CMD_CONNECT, &dest);
    assert_eq!(&head[..56], &hash);
    assert_eq!(&head[56..59], b"\r\n\x01");
    assert_eq!(head[59], 3); // 域名
    assert_eq!(head[60], 11);
    assert_eq!(&head[61..72], b"example.com");
    assert_eq!(&head[72..76], &[0x01, 0xbb, b'\r', b'\n']);
}

#[tokio::test]
async fn tcp_request_head_coalesces_with_first_write() {
    let (client, mut server) = tokio::io::duplex(4096);
    let hash = password_hash("pw");
    let head = request_head(&hash, CMD_CONNECT, &Dest::parse("1.2.3.4:80").unwrap());
    let head_len = head.len();
    let mut s = TrojanStream::new(Box::new(client), head);
    s.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
    s.flush().await.unwrap();

    // 一次 read 就能同时拿到请求头和首批数据，没有多发小包。
    let mut buf = [0u8; 256];
    let n = server.read(&mut buf).await.unwrap();
    assert_eq!(n, head_len + 16);
    assert_eq!(&buf[head_len..n], b"GET / HTTP/1.1\r\n");
}

#[test]
fn udp_frame_parses_one_byte_at_a_time_and_rejects_bad() {
    let cases = [
        (Dest::parse("1.2.3.4:53").unwrap(), b"hello".as_slice()),
        (Dest::parse("dns.example:5353").unwrap(), b"".as_slice()),
        (Dest::parse("[2001:db8::1]:443").unwrap(), &[9u8; 500]),
    ];
    let mut wire = Vec::new();
    for (dest, body) in &cases {
        encode_udp(&mut wire, dest, body).unwrap();
    }
    let mut at = 0;
    for (want_dest, want_body) in &cases {
        for cut in at..wire.len() {
            match parse_udp(&wire[at..cut]).unwrap() {
                None => {}
                Some(f) => {
                    assert_eq!(&f.from, want_dest);
                    assert_eq!(&wire[at + f.payload_start..at + f.total], *want_body);
                    at += f.total;
                    break;
                }
            }
        }
    }
    // 最后一个包读完整个切片。
    let last = parse_udp(&wire[at..]).unwrap().unwrap();
    assert_eq!(&last.from, &cases[2].0);
    assert_eq!(&wire[at + last.payload_start..at + last.total], cases[2].1);

    // 畸形输入必须报错：未知 ATYP、空域名、缺少 CRLF、非法域名。
    assert!(parse_udp(&[0x09, 1, 2, 3, 4]).is_err());
    assert!(parse_udp(&[0x03, 0, 0, 53, 0, 0, b'\r', b'\n']).is_err());
    assert!(parse_udp(&[0x01, 1, 2, 3, 4, 0, 53, 0, 1, b'X', b'Y', b'a']).is_err());
    assert!(parse_udp(&[0x03, 3, b'a', b'\r', b'b', 0, 53, 0, 0, b'\r', b'\n']).is_err());

    // 乱数据入口不崩溃。
    for bad in [b"".as_slice(), b"\x01\x02", b"\x03\xff", b"\x04\x00\x00", &[0xff; 64]] {
        fuzz(bad);
    }
}

#[tokio::test]
async fn udp_half_cut_reports_closed() {
    let (client, mut server) = tokio::io::duplex(1024);
    let udp = TrojanUdp::new(Box::new(client), password_hash("pw"));
    let dest = Dest::parse("1.2.3.4:53").unwrap();
    udp.send(&dest, Bytes::from_static(b"hi")).await.unwrap();
    // 服务端发半个 UDP 帧后直接断开。
    server.write_all(&[0x01, 1, 2, 3, 4, 0, 53, 0, 10, b'\r', b'\n', 1, 2]).await.unwrap();
    drop(server);
    assert!(udp.recv().await.is_err());
}
