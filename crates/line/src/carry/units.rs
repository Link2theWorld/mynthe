//! 传输层自己的单元测试：每次只来一个字节、半截断开、长度离谱、各层协议细节和乱数据入口。

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{Response, StatusCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::grpc::{GrpcDecoder, GrpcStep, encode_grpc_frame};
use super::h2::H2Stream;
use super::http::{ChunkStep, ChunkedDecoder, HttpConfig, HttpSpec, parse_response};
use super::upgrade::{UpgradeConfig, UpgradeSpec};
use super::ws::{WsConfig, WsSpec, expected_accept, verify_handshake};
use super::ws_frame::{FrameDecoder, FrameEvent, encode_frame};
use crate::Stream;
use crate::h2pool::{Pool, Timing};
use crate::pulse::Pulse;

/// 把底层的 `AsyncRead` 切成每次最多交出 `step` 字节，用来测 1 字节逐字到达。
struct Trickle<S> {
    inner: S,
    step: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for Trickle<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let cap = out.remaining().min(self.step);
        let mut temp = vec![0u8; cap];
        let mut sub = ReadBuf::new(&mut temp);
        match Pin::new(&mut self.inner).poll_read(cx, &mut sub) {
            Poll::Ready(Ok(())) => {
                out.put_slice(sub.filled());
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Trickle<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// WebSocket 握手头的次序要照 Chrome 排，并能核对 `Sec-WebSocket-Accept`。
#[test]
fn ws_handshake_order_and_accept() {
    let spec = WsSpec {
        path: "/ws".into(),
        host: Some("a.example".into()),
        headers: BTreeMap::new(),
        early: 2048,
        early_header: "Sec-WebSocket-Protocol".into(),
    };
    let cfg = WsConfig::parse(spec, "fallback", "UA/1", true).unwrap();
    let (raw, accept) = cfg.build_request(b"hello").unwrap();
    let text = String::from_utf8(raw).unwrap();
    let names: Vec<&str> = text
        .lines()
        .skip(1)
        .take_while(|l| !l.is_empty())
        .map(|l| l.split(':').next().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "Host",
            "Connection",
            "Pragma",
            "Cache-Control",
            "User-Agent",
            "Upgrade",
            "Origin",
            "Sec-WebSocket-Version",
            "Accept-Encoding",
            "Accept-Language",
            "Sec-WebSocket-Key",
            "Sec-WebSocket-Protocol",
        ]
    );
    assert!(text.contains("Origin: https://a.example\r\n"));
    // RFC 6455 第 1.3 节标准向量。
    assert_eq!(expected_accept("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    let good = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    let parsed = parse_response(good.as_bytes()).unwrap().unwrap();
    assert!(verify_handshake(&parsed, &accept).is_ok());
    assert!(verify_handshake(&parsed, "wrong-accept").is_err());
}

/// WebSocket 收帧：分片、中途插 ping、close、每次 1 字节、非法位和超长帧都要处理对。
#[test]
fn ws_decoder_handles_fragments_ctrl_one_byte_and_bad_frames() {
    // 构造：分片 1（"he"）+ 穿插 ping("p") + 续帧（"llo"）+ pong + 126 扩展长度（200 字节）+ close。
    let mut wire = Vec::new();
    wire.extend([0x02, 2, b'h', b'e']); // FIN=0, BIN
    wire.extend([0x89, 1, b'p']); // FIN=1, PING
    wire.extend([0x80, 3, b'l', b'l', b'o']); // FIN=1, CONT
    wire.extend([0x8a, 0]); // FIN=1, PONG
    wire.extend([0x82, 126, 0, 200]);
    wire.extend([b'z'; 200]);
    wire.extend([0x88, 2, 0x03, 0xe8]); // CLOSE 1000

    for step in [1, 2, 7, wire.len()] {
        let mut dec = FrameDecoder::default();
        let (mut at, mut out, mut pings, mut closed) = (0, Vec::new(), Vec::new(), false);
        while at < wire.len() {
            let slice = &wire[at..(at + step).min(wire.len())];
            match dec.next(slice, 13).unwrap() {
                FrameEvent::Data { skip, take } => {
                    out.extend_from_slice(&slice[skip..skip + take]);
                    at += skip + take;
                }
                FrameEvent::Ping { used, payload } => {
                    pings.push(payload);
                    at += used;
                }
                FrameEvent::Pong { used } | FrameEvent::NeedMore { used } => at += used,
                FrameEvent::Close { .. } => {
                    closed = true;
                    break;
                }
            }
        }
        assert_eq!(out, [b"hello".as_slice(), &[b'z'; 200]].concat(), "step={step}");
        assert_eq!(pings, vec![b"p".to_vec()]);
        assert!(closed);
    }

    // 各种非法帧必须拒绝：RSV 非零、服务端带掩码、孤立续帧、控制帧分片、控制帧超长、长度离谱、1 字节关闭帧。
    let bads: &[&[u8]] = &[
        &[0x92, 0x00],                           // RSV1=1
        &[0x82, 0x80, 0, 0, 0, 0],               // MASK=1
        &[0x80, 0x00],                           // 孤立续帧
        &[0x09, 0x00],                           // ping 分片
        &[0x89, 126, 0, 126],                    // ping > 125
        &[0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 1], // 长度最高位为 1
        &[0x82, 127, 0, 0, 0, 0, 0x10, 0, 0, 0], // 256 MiB > MAX_FRAME
        &[0x88, 1, 0x03],                        // 1 字节 close
    ];
    for bad in bads {
        let mut dec = FrameDecoder::default();
        assert!(dec.next(bad, 64).is_err(), "{bad:?}");
    }
}

/// WebSocket 整条流在 1 字节逐字到达、半截断开时表现正确，并自动回 pong。
#[tokio::test]
async fn ws_stream_one_byte_and_half_cut() {
    let (client_io, mut server_io) = tokio::io::duplex(4096);
    let spec = WsSpec {
        path: "/chat".into(),
        host: Some("a.example".into()),
        headers: BTreeMap::new(),
        early: 0,
        early_header: "Sec-WebSocket-Protocol".into(),
    };
    let cfg = WsConfig::parse(spec, "a.example", "UA", false).unwrap();

    let server = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut got = Vec::new();
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = server_io.read(&mut buf).await.unwrap();
            got.extend_from_slice(&buf[..n]);
        }
        let text = String::from_utf8(got).unwrap();
        let key = text.lines().find_map(|l| l.strip_prefix("Sec-WebSocket-Key: ")).unwrap().trim();
        let accept = expected_accept(key);
        let reply = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        server_io.write_all(reply.as_bytes()).await.unwrap();
        // 发一个 ping 再发一个数据帧，再正常关闭。
        server_io.write_all(&[0x89, 2, b'h', b'i']).await.unwrap();
        server_io.write_all(&[0x82, 4, b'w', b'o', b'r', b'k']).await.unwrap();
        server_io.write_all(&[0x88, 0]).await.unwrap();
        // 核对客户端回了一个带掩码的 pong("hi")。
        let mut head = [0u8; 8];
        server_io.read_exact(&mut head).await.unwrap();
        assert_eq!(head[0], 0x8a);
        assert_eq!(head[1], 0x82);
        let mask = &head[2..6];
        assert_eq!([head[6] ^ mask[0], head[7] ^ mask[1]], *b"hi");
    });

    let slow: Stream = Box::new(Trickle { inner: client_io, step: 1 });
    let mut ws = cfg.connect(slow).await.unwrap();
    let mut data = Vec::new();
    ws.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, b"work");
    server.await.unwrap();

    // 帧写了一半就断开：必须报错。
    let (c2, mut s2) = tokio::io::duplex(1024);
    let mut frame = Vec::new();
    encode_frame(&mut frame, 2, b"test").unwrap();
    assert!(frame.len() == 10); // 2B head + 4B mask + 4B payload 在同一个包里
    let spec2 = WsSpec {
        path: "/".into(),
        host: Some("a.example".into()),
        headers: BTreeMap::new(),
        early: 2048,
        early_header: "Sec-WebSocket-Protocol".into(),
    };
    let cfg2 = WsConfig::parse(spec2, "a.example", "UA", false).unwrap();
    let mut ws2 = cfg2.connect(Box::new(c2)).await.unwrap();
    ws2.write_all(b"early").await.unwrap();
    ws2.flush().await.unwrap();
    tokio::spawn(async move {
        let mut req = [0u8; 1024];
        let n = s2.read(&mut req).await.unwrap();
        let text = String::from_utf8(req[..n].to_vec()).unwrap();
        assert!(text.contains("Sec-WebSocket-Protocol: ZWFybHk\r\n"));
        let key = text.lines().find_map(|l| l.strip_prefix("Sec-WebSocket-Key: ")).unwrap().trim();
        let reply = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
            expected_accept(key)
        );
        s2.write_all(reply.as_bytes()).await.unwrap();
        // 承诺 10 字节，只发 3 字节就断。
        s2.write_all(&[0x82, 10, 1, 2, 3]).await.unwrap();
        drop(s2);
    });
    let mut buf = Vec::new();
    assert!(ws2.read_to_end(&mut buf).await.is_err());
}

/// gRPC 帧解码：1 字节逐字来、压缩位非零、超长帧、非法 protobuf 都按规矩处理。
#[test]
fn grpc_decoder_one_byte_and_errors() {
    let mut wire = Vec::new();
    wire.extend_from_slice(&encode_grpc_frame(b"alpha"));
    wire.extend_from_slice(&encode_grpc_frame(&vec![7u8; 300]));
    wire.extend_from_slice(&[0, 0, 0, 0, 0]); // 空消息合法
    wire.extend_from_slice(&encode_grpc_frame(b"omega"));
    let want = [b"alpha".as_slice(), &[7u8; 300], b"omega"].concat();

    for step in [1, 3, 19, wire.len()] {
        let mut dec = GrpcDecoder::default();
        let (mut at, mut out) = (0, Vec::new());
        while at < wire.len() {
            let slice = &wire[at..(at + step).min(wire.len())];
            match dec.next(slice, 17).unwrap() {
                GrpcStep::Data { skip, take } => {
                    out.extend_from_slice(&slice[skip..skip + take]);
                    at += skip + take;
                }
                GrpcStep::NeedMore { used } => at += used,
            }
        }
        assert_eq!(out, want, "step={step}");
        assert!(dec.at_boundary());
    }

    let bads: &[&[u8]] = &[
        &[1, 0, 0, 0, 0],                                     // 压缩位非零
        &[0, 0x10, 0, 0, 0],                                  // 256 MiB > MAX_GRPC_MSG
        &[0, 0, 0, 0, 2, 0x12, 0],                            // 标签不是 0x0a
        &[0, 0, 0, 0, 2, 0x0a, 5],                            // varint 长度大于帧长
        &[0, 0, 0, 0, 6, 0x0a, 0xff, 0xff, 0xff, 0xff, 0x1f], // varint 溢出
    ];
    for bad in bads {
        let mut dec = GrpcDecoder::default();
        assert!(dec.next(bad, 64).is_err(), "{bad:?}");
    }
}

/// HTTP 回应头和 chunked 解码：1 字节逐字、超长头拒绝、半截断开拒绝。
#[tokio::test]
async fn http_mask_and_upgrade_one_byte_and_errors() {
    // 超过 MAX_HEAD 必须报错，不能一直攒。
    let huge = vec![b'A'; 20 * 1024];
    assert!(parse_response(&huge).is_err());

    // chunked 逐字节还原。
    let chunked = b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\nX-Trail: 1\r\n\r\n";
    let mut dec = ChunkedDecoder::default();
    let (mut at, mut out, mut done) = (0, Vec::new(), false);
    while at < chunked.len() {
        match dec.next(&chunked[at..at + 1], 3).unwrap() {
            ChunkStep::Data { skip, take } => {
                out.extend_from_slice(&chunked[at + skip..at + skip + take]);
                at += skip + take;
            }
            ChunkStep::More(u) => at += u,
            ChunkStep::Done(_) => {
                done = true;
                break;
            }
        }
    }
    assert!(done && out == b"hello world");
    // 离谱的 chunk 长度必须拒绝。
    assert!(ChunkedDecoder::default().next(b"ffffffff\r\n", 64).is_err());

    // HttpMaskStream：首包合并了 HTTP 头和内容，1 字节回应头剥离正常。
    let (c, mut s) = tokio::io::duplex(2048);
    let cfg = HttpConfig::parse(
        HttpSpec {
            method: "GET".into(),
            path: vec!["/".into()],
            host: vec!["a.example".into()],
            headers: BTreeMap::new(),
        },
        "a.example",
        "UA",
    )
    .unwrap();
    let mut stream = cfg.wrap(Box::new(Trickle { inner: c, step: 1 })).unwrap();
    stream.write_all(b"payload").await.unwrap();
    stream.flush().await.unwrap();
    let mut got = [0u8; 512];
    let n = s.read(&mut got).await.unwrap();
    let text = String::from_utf8_lossy(&got[..n]);
    assert!(text.starts_with("GET / HTTP/1.1\r\n") && text.ends_with("\r\n\r\npayload"));
    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nreply").await.unwrap();
    drop(s);
    let mut back = Vec::new();
    stream.read_to_end(&mut back).await.unwrap();
    assert_eq!(back, b"reply");

    // HTTPUpgrade：拒绝非 101，接受 101 并把后面的字节原样交给上层。
    let (c, mut s) = tokio::io::duplex(2048);
    let up = UpgradeConfig::parse(
        UpgradeSpec {
            path: "/up".into(),
            host: Some("a.example".into()),
            headers: BTreeMap::new(),
        },
        "a.example",
        "UA",
    )
    .unwrap();
    let mut u = up.wrap(Box::new(Trickle { inner: c, step: 1 }));
    u.write_all(b"first").await.unwrap();
    u.flush().await.unwrap();
    let n = s.read(&mut got).await.unwrap();
    assert!(String::from_utf8_lossy(&got[..n]).ends_with("\r\n\r\nfirst"));
    s.write_all(
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nok",
    )
    .await
    .unwrap();
    drop(s);
    let mut back = Vec::new();
    u.read_to_end(&mut back).await.unwrap();
    assert_eq!(back, b"ok");

    // HTTPUpgrade 收到 404 时必须报错。
    let (c, mut s) = tokio::io::duplex(1024);
    let mut u = up.wrap(Box::new(c));
    u.flush().await.unwrap();
    s.write_all(b"HTTP/1.1 404 Not Found\r\n\r\n").await.unwrap();
    assert!(u.read_u8().await.is_err());
}

fn duplex_pool(client_io: tokio::io::DuplexStream) -> Arc<Pool> {
    let slot = Arc::new(tokio::sync::Mutex::new(Some(client_io)));
    Pool::new(
        Arc::new(move || {
            let slot = slot.clone();
            Box::pin(async move {
                let io = slot.lock().await.take().ok_or(crate::LineError::Closed)?;
                Ok((Box::new(io) as Stream, Arc::new(Pulse::new())))
            })
        }),
        Timing::default(),
    )
}

/// `h2`（PUT）多路复用：八条流共用同一条底层连接。
#[tokio::test]
async fn h2_multiplex_shares_connection() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let mut h2s = h2::server::handshake(server_io).await.unwrap();
        while let Some(Ok((mut req, mut respond))) = h2s.accept().await {
            assert_eq!(req.method(), http::Method::PUT);
            assert_eq!(req.uri().path(), "/h2");
            tokio::spawn(async move {
                let mut send = respond
                    .send_response(
                        Response::builder().status(StatusCode::OK).body(()).unwrap(),
                        false,
                    )
                    .unwrap();
                let body = req.body_mut();
                while let Some(Ok(chunk)) = body.data().await {
                    let _ = body.flow_control().release_capacity(chunk.len());
                    send.send_data(chunk, false).unwrap();
                }
                send.send_data(Bytes::new(), true).unwrap();
            });
        }
    });
    let pool = duplex_pool(client_io);
    let mut handles = Vec::new();
    for i in 0..8u8 {
        let p = pool.clone();
        handles.push(tokio::spawn(async move {
            let opened = p
                .open(false, || {
                    let mut req = http::Request::new(());
                    *req.method_mut() = http::Method::PUT;
                    *req.version_mut() = http::Version::HTTP_2;
                    *req.uri_mut() = "http://a.example/h2".parse().unwrap();
                    Ok(req)
                })
                .await
                .unwrap();
            let mut s = H2Stream::new(opened);
            let data = vec![i; 4096];
            s.write_all(&data).await.unwrap();
            s.shutdown().await.unwrap();
            let mut back = Vec::new();
            s.read_to_end(&mut back).await.unwrap();
            assert_eq!(back, data);
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    assert_eq!(pool.count(), 1, "八条流应当共用同一条底层连接");
    pool.close();
    server.abort();
}

/// `grpc`（POST /svc/Tun）：校验头、帧编解码和拖尾 grpc-status: 0。
#[tokio::test]
async fn grpc_stream_roundtrip() {
    use super::grpc::{GrpcSpec, GrpcTransport};
    use crate::h2pool::user_agent;

    let (c_grpc, s_grpc) = tokio::io::duplex(64 * 1024);
    let srv_g = tokio::spawn(async move {
        let mut h2s = h2::server::handshake(s_grpc).await.unwrap();
        while let Some(Ok((mut req, mut respond))) = h2s.accept().await {
            assert_eq!(req.method(), http::Method::POST);
            assert_eq!(req.uri().path(), "/svc/Tun");
            assert_eq!(req.headers()["content-type"], "application/grpc");
            assert_eq!(req.headers()["te"], "trailers");
            tokio::spawn(async move {
                let mut send = respond
                    .send_response(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/grpc")
                            .body(())
                            .unwrap(),
                        false,
                    )
                    .unwrap();
                let body = req.body_mut();
                while let Some(Ok(chunk)) = body.data().await {
                    let _ = body.flow_control().release_capacity(chunk.len());
                    send.send_data(chunk, false).unwrap();
                }
                let mut trailers = http::HeaderMap::new();
                trailers.insert("grpc-status", "0".parse().unwrap());
                send.send_trailers(trailers).unwrap();
            });
        }
    });
    let grpc = GrpcTransport::new(
        GrpcSpec { service: "svc".into() },
        duplex_pool(c_grpc),
        false,
        "a.example",
        user_agent("200.0").unwrap(),
    )
    .unwrap();
    let mut gs = grpc.connect().await.unwrap();
    gs.write_all(b"hello grpc world").await.unwrap();
    gs.shutdown().await.unwrap();
    let mut gback = Vec::new();
    gs.read_to_end(&mut gback).await.unwrap();
    assert_eq!(gback, b"hello grpc world");
    grpc.close();
    srv_g.abort();
}

/// `xhttp` 元数据与 `Referer` 里的 `x_padding`（100..=1000 字节）检查。
#[test]
fn xhttp_padding_bounds() {
    use super::xhttp::{Mode, XhttpMeta};

    let meta = XhttpMeta {
        scheme: "https",
        host: "a.example".into(),
        base_path: "/x/".into(),
        mode: Mode::PacketUp,
        headers: Vec::new(),
        user_agent: "UA".into(),
    };
    for _ in 0..50 {
        let req = meta.build_h2_request(http::Method::GET, "/x/abc", None, None).unwrap();
        let referer = req.headers()["referer"].to_str().unwrap();
        let pad = referer.split("?x_padding=").nth(1).unwrap();
        assert!((100..=1000).contains(&pad.len()));
        assert!(pad.bytes().all(|b| b == b'X'));
    }
}

/// 所有乱数据入口喂入各种极端输入都不能崩溃。
#[test]
fn fuzz_entries_never_panic() {
    let inputs: &[&[u8]] = &[
        b"",
        b"\x00",
        b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff",
        b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
        b"\x82\x7f\x7f\xff\xff\xff\xff\xff\xff\xff",
        b"\x00\x00\x00\x00\x05\x0a\x80\x80\x80\x80",
    ];
    for (_, f) in super::FUZZ {
        for input in inputs {
            f(input);
        }
    }
}
