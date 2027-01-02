//! 不依赖外部服务端的单元测试：配置、请求头、字典压缩、帧格式、节奏表、HPACK、分路、竞速拨号、空闲无心跳。

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use boring::ssl::{AlpnError, SslAcceptor, SslFiletype, SslMethod};
use bytes::Bytes;
use model::{Dest, Host, Secret};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{Instant, sleep};

use super::h2_conn::{CONN_WINDOW, STREAM_WINDOW, Timing, initial_hello};
use super::head::{Card, compute_token};
use super::hpack::{Decoder, Encoder};
use super::pack::{DICT, PACK_FLAG, PACK_MAX, pack, unpack};
use super::pool::race_dial;
use super::rhythm::{FRAME_ASK, FRAME_PAD, parse as parse_rhythms, rhythms};
use super::shape::Shaper;
use super::stripe::{MAX_REORDER_BYTES, Receiver};
use super::stripe_tx::{BulkDetector, SendWork, Sender};
use super::wire::{
    EXT_ACK, EXT_CHUNK, EXT_FLAG, Event, FrameDecoder, FrameEncoder, Hello, MAX_DATA, MAX_PAD,
};
use super::{KIND, make};
use crate::testing::{NAME, cert, parts, pattern, try_line};
use crate::{Line, LineError};

#[test]
fn settings_are_checked_strictly() {
    let good_pw = "password = \"0123456789abcdef\"\n";
    assert!(try_line("2simple", 8445, &format!("{good_pw}name = \"{NAME}\"")).is_ok());

    // server 是域名时，可以省略 name。
    let mut p = parts("2simple", 8445, good_pw);
    p.server = Dest::new(Host::parse("a.example").unwrap(), 8445);
    assert!(crate::build(p).is_ok());

    // server 是 IP 且未写 name、密码太短、域名不对、多余开关（自签/指纹）都要拒绝。
    let bad = [
        good_pw.to_string(),
        format!("{good_pw}name = \"127.0.0.1\""),
        format!("{good_pw}name = \"localhost\""),
        format!("{good_pw}name = \"\""),
        "password = \"too-short\"\nname = \"a.example\"\n".to_string(),
        format!("{good_pw}name = \"{NAME}\"\ninsecure = true\n"),
        format!("{good_pw}name = \"{NAME}\"\npin_sha256 = \"{}\"\n", "aa".repeat(32)),
    ];
    for settings in bad {
        assert!(try_line("2simple", 8445, &settings).is_err(), "{settings}");
    }
}

#[tokio::test]
async fn datagrams_use_default_unsupported() {
    let line =
        try_line("2simple", 8445, "password = \"0123456789abcdef\"\nname = \"a.example\"").unwrap();
    assert!(!line.carries_datagrams());
    assert!(matches!(line.datagrams().await, Err(LineError::NoDatagram)));
}

#[test]
fn headers_and_token_match_chrome_and_original() {
    let pw = Secret::new("0123456789abcdef".into());
    let tok = compute_token(&pw).unwrap();
    assert_eq!(tok.reveal().len(), 64);
    // 与 Go `hmac.New(sha256.New, "0123456789abcdef").Write("2simple/0")` 核对一致。
    let mac = boring::hash::hmac_sha256(b"0123456789abcdef", b"2simple/0").unwrap();
    let expected: String = mac.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(tok.reveal(), expected);

    let card = Card::new("a.example", &pw, "201.0.9999.1").unwrap();
    assert!(!format!("{card:?}").contains("a.example"));
    assert!(!format!("{card:?}").contains("0123456789abcdef"));

    let mut enc = Encoder::new();
    let mut dec = Decoder::new(65_536);
    let h1 = Hello {
        target: "example.com:443".into(),
        id: [1, 2, 3, 4, 5, 6, 7, 8],
        up: false,
        room: 16,
    };
    let mut block1 = Vec::new();
    card.encode_request(&h1, &mut enc, &mut block1).unwrap();
    let mut fields = Vec::new();
    dec.decode(&block1, 65_536, |k, v| {
        fields.push((
            String::from_utf8_lossy(k).into_owned(),
            String::from_utf8_lossy(v).into_owned(),
        ));
    })
    .unwrap();
    let names: Vec<&str> = fields.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        names,
        [
            ":method",
            ":authority",
            ":scheme",
            ":path",
            "authorization",
            "content-type",
            "user-agent",
            "accept",
            "origin",
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-dest",
            "referer",
            "accept-encoding",
            "accept-language",
            "priority",
            "cookie",
        ]
    );
    assert_eq!(fields[0].1, "POST");
    assert_eq!(fields[1].1, "a.example");
    assert_eq!(fields[2].1, "https");
    assert_eq!(fields[3].1, "/api/v1/sync");
    assert_eq!(fields[4].1, format!("Bearer {expected}"));
    assert!(fields[6].1.contains("/201.0.0.0 "));
    let cookie = fields[16].1.strip_prefix("s=").unwrap();
    assert_eq!(Hello::parse(cookie).unwrap(), h1);

    // 第二次请求复用动态表，应明显变短。
    let h2 = Hello { target: "b.example:443".into(), id: [9; 8], up: false, room: 16 };
    let mut block2 = Vec::new();
    card.encode_request(&h2, &mut enc, &mut block2).unwrap();
    assert!(block2.len() < block1.len() / 2);
}

#[test]
fn initial_h2_preface_matches_chrome() {
    let start = initial_hello(CONN_WINDOW);
    let mut want = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x18\x04\x00\x00\x00\x00\x00".to_vec();
    for (id, value) in [(1u16, 65_536u32), (2, 0), (4, STREAM_WINDOW), (6, 262_144)] {
        want.extend(id.to_be_bytes());
        want.extend(value.to_be_bytes());
    }
    want.extend(b"\x00\x00\x04\x08\x00\x00\x00\x00\x00");
    want.extend((CONN_WINDOW - 65_535).to_be_bytes());
    assert_eq!(start, want);
}

#[test]
fn hello_header_matches_original_tests() {
    for h in [
        Hello {
            target: "example.com:443".into(),
            id: [1, 2, 3, 0, 0, 0, 0, 0],
            up: false,
            room: 8,
        },
        Hello { target: String::new(), id: [9, 0, 0, 0, 0, 0, 0, 0], up: true, room: 0 },
    ] {
        let encoded = h.encode().unwrap();
        assert!(!encoded.contains('='));
        assert_eq!(Hello::parse(&encoded).unwrap(), h);
    }
    for bad in ["", "AA", "BWFi", "!!", "AWEA", "AAAAAAAAAAAA_w"] {
        assert!(Hello::parse(bad).is_err(), "{bad:?} 居然没报错");
    }
}

#[test]
fn dict_pack_compatible_with_original_format() {
    // 手工按原版 wire/pack.go 格式拼出一条压缩串：3 字节原样 + 引用字典位置 10 长度 20 + 2 字节原样。
    let mut manual = Vec::new();
    manual.push(2); // 原样 3 字节
    manual.extend_from_slice(b"XYZ");
    manual.push(0x80 | (20 - 4)); // 引用 20 字节
    manual.extend_from_slice(&10u16.to_be_bytes());
    manual.push(1); // 原样 2 字节
    manual.extend_from_slice(b"!!");

    let mut plain = b"XYZ".to_vec();
    plain.extend_from_slice(&DICT[10..30]);
    plain.extend_from_slice(b"!!");
    assert_eq!(unpack(&manual).unwrap(), plain);
    assert_eq!(pack(&plain), manual);

    // 照原版 pack_test.go::TestPack，混合随机字节和字典片段，逐字节走完帧编解码。
    let mut seed = 0x1234_5678_9abc_def1u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..300 {
        let mut src = Vec::new();
        while src.len() < 350 {
            let n = 1 + (next() as usize % 180);
            if next() & 1 == 0 {
                for _ in 0..n {
                    src.push(next() as u8);
                }
            } else {
                let pos = next() as usize % DICT.len();
                src.extend_from_slice(&DICT[pos..(pos + n).min(DICT.len())]);
            }
        }
        let packed = pack(&src);
        assert_eq!(unpack(&packed).unwrap(), src);

        let mut enc = FrameEncoder::default();
        let mut wire = Vec::new();
        enc.encode_data(&src, &mut wire).unwrap();
        enc.encode_data(b"tail", &mut wire).unwrap();
        enc.encode_data(&[], &mut wire).unwrap();
        let (got, ended) = decode_one_byte_at_a_time(&wire).unwrap();
        let mut want = src;
        want.extend_from_slice(b"tail");
        assert!(ended && got == want);
    }

    // 解压结果超出 PACK_MAX 或越出字典边界都必须报错。
    let too_big = [0x80 | 127, 0, 0].repeat(40);
    assert!(unpack(&too_big).is_err());
    assert!(unpack(&[0x80, 0xff, 0xff]).is_err());
    assert!(unpack(&[0x80, 0x00]).is_err());
    assert!(unpack(&[10, b'a', b'b']).is_err());
}

fn decode_one_byte_at_a_time(wire: &[u8]) -> Result<(Vec<u8>, bool), LineError> {
    let mut dec = FrameDecoder::default();
    let mut events = VecDeque::new();
    let mut out = Vec::new();
    for &b in wire {
        dec.feed(Bytes::copy_from_slice(&[b]), &mut events)?;
        while let Some(ev) = events.pop_front() {
            if let Event::Data(d) = ev {
                out.extend_from_slice(&d);
            }
        }
    }
    Ok((out, dec.is_ended()))
}

#[test]
fn wire_one_byte_truncation_and_absurd_lengths() {
    let mut enc = FrameEncoder::default();
    let mut wire = Vec::new();
    enc.encode_data(b"hello", &mut wire).unwrap();
    let before_eof = wire.len();
    enc.encode_data(&[], &mut wire).unwrap();
    let (got, ended) = decode_one_byte_at_a_time(&wire).unwrap();
    assert_eq!(got, b"hello");
    assert!(ended);

    // 照原版 wire_test.go::TestTruncated：在结束帧或填充结束前截断都不算正常结束。
    for cut in [0, 1, 3, 6, before_eof - 1, before_eof, before_eof + 2, wire.len() - 1] {
        let res = decode_one_byte_at_a_time(&wire[..cut]);
        assert!(res.is_err() || !res.unwrap().1, "截断到 {cut} 居然当成正常结束");
    }

    // 离谱的长度和标志组合一律拒绝。
    let bad_heads: [[u8; 4]; 7] = [
        ((MAX_DATA + 1) as u16)
            .to_be_bytes()
            .into_iter()
            .chain([0, 0])
            .collect::<Vec<_>>()
            .try_into()
            .unwrap(),
        [0, 1, ((MAX_PAD + 1) >> 8) as u8, ((MAX_PAD + 1) & 0xff) as u8],
        [(PACK_FLAG >> 8) as u8, 0, 0, 0], // packed 且长度 0
        (((PACK_MAX + 1) as u16) | PACK_FLAG)
            .to_be_bytes()
            .into_iter()
            .chain([0, 0])
            .collect::<Vec<_>>()
            .try_into()
            .unwrap(),
        ((9u16 | EXT_FLAG | PACK_FLAG).to_be_bytes())
            .into_iter()
            .chain([0, 0])
            .collect::<Vec<_>>()
            .try_into()
            .unwrap(),
        ((9u16 | EXT_FLAG).to_be_bytes())
            .into_iter()
            .chain([0, 1])
            .collect::<Vec<_>>()
            .try_into()
            .unwrap(),
        ((8u16 | EXT_FLAG).to_be_bytes())
            .into_iter()
            .chain([0, 0])
            .collect::<Vec<_>>()
            .try_into()
            .unwrap(),
    ];
    for h in bad_heads {
        let mut dec = FrameDecoder::default();
        let mut ev = VecDeque::new();
        assert!(dec.feed(Bytes::copy_from_slice(&h), &mut ev).is_err(), "{h:?} 居然没拒绝");
    }

    // 混合普通帧、分路帧、结束帧和尾部 Ack（照原版 TestExt）。
    let mut mixed = Vec::new();
    let mut enc = FrameEncoder::default();
    enc.encode_data(b"one", &mut mixed).unwrap();
    FrameEncoder::encode_ext(EXT_CHUNK, 7, b"two", &mut mixed).unwrap();
    enc.encode_data(b"three", &mut mixed).unwrap();
    enc.encode_data(&[], &mut mixed).unwrap();
    let end_at = mixed.len();
    FrameEncoder::encode_ext(EXT_ACK, 9, &[], &mut mixed).unwrap();

    let mut dec = FrameDecoder::default();
    let mut ev = VecDeque::new();
    dec.feed(Bytes::copy_from_slice(&mixed[..end_at]), &mut ev).unwrap();
    assert!(dec.is_ended());
    dec.resume_ext();
    dec.feed(Bytes::copy_from_slice(&mixed[end_at..]), &mut ev).unwrap();
    let mut plain = Vec::new();
    let mut exts = Vec::new();
    while let Some(e) = ev.pop_front() {
        match e {
            Event::Data(d) => plain.extend_from_slice(&d),
            Event::Ext { kind, at, data } => exts.push((kind, at, data.len())),
            Event::End => {}
        }
    }
    assert_eq!(plain, b"onethree");
    assert_eq!(exts, vec![(EXT_CHUNK, 7, 3), (EXT_ACK, 9, 0)]);
}

#[test]
fn rhythm_and_shaper_emit_custom_frames() {
    assert!(!rhythms().is_empty());
    assert!(parse_rhythms(&[1, 0, 1]).is_none());

    let shaper = Shaper::new(initial_hello(CONN_WINDOW));
    shaper.frame(0, vec![0, 0, 4, 1, 4, 0, 0, 0, 1, 0x82, 0x87, 0x84, 0x83]);
    let waker = Waker::noop();
    let (recs, _) = shaper.take(Instant::now(), waker);
    assert!(recs.len() >= 2);
    assert_eq!(recs[0], initial_hello(CONN_WINDOW));
    // 第一拍里带 0xfb 请回应帧或 0xfa 填充帧。
    let has_custom = recs[1..]
        .iter()
        .any(|r| r.windows(4).any(|w| (w[3] == FRAME_ASK || w[3] == FRAME_PAD) && w[0] == 0));
    assert!(has_custom, "首拍应包含节奏表自定义帧");
}

#[test]
fn hpack_roundtrip_and_invalid_rejected() {
    let mut enc = Encoder::new();
    let mut dec = Decoder::new(4096);
    enc.set_max_table_size(2048);
    let mut all_bytes = Vec::new();
    for b in 0..=255u8 {
        all_bytes.push(b);
    }
    let mut buf = Vec::new();
    enc.encode(
        [
            (&b":status"[..], &b"200"[..], false),
            (&b"x-custom"[..], &b"hello-world-12345"[..], false),
            (&b"cookie"[..], &b"s=secret"[..], true),
            (&b"x-bin"[..], all_bytes.as_slice(), false),
        ],
        &mut buf,
    );
    let mut got = Vec::new();
    dec.decode(&buf, 65_536, |k, v| got.push((k.to_vec(), v.to_vec()))).unwrap();
    assert_eq!(got.len(), 4);
    assert_eq!(got[0], (b":status".to_vec(), b"200".to_vec()));
    assert_eq!(got[3].1, all_bytes);

    // 越界索引、错误哈夫曼补位、超长列表都要拒绝。
    assert!(dec.decode(&[0x80], 4096, |_, _| {}).is_err());
    assert!(dec.decode(&[0x40, 0x81, 0x00, 0x00], 4096, |_, _| {}).is_err());
    assert!(dec.decode(&buf, 64, |_, _| {}).is_err());
}

#[test]
fn stripe_receiver_handles_missing_duplicate_absurd_and_caps() {
    let rx = Receiver::with_limits(100, 4);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);

    // 先到第 2 块（缺第 1 块）：读端应返回 Pending。
    rx.add(0, 5, Bytes::from_static(b"world")).unwrap();
    assert_eq!(rx.buffered_bytes(), 5);
    assert!(matches!(rx.poll_pop(&mut cx), Poll::Pending));

    // 重复块和空块应忽略，不涨缓存。
    rx.add(1, 5, Bytes::from_static(b"world")).unwrap();
    rx.add(1, 5, Bytes::new()).unwrap();
    assert_eq!(rx.buffered_bytes(), 5);

    // 位置离谱、溢出、超过乱序字节上限、超过乱序块数上限都要拒绝（留 1 个名额给缺口块）。
    assert!(rx.add(0, 101, Bytes::from_static(b"x")).is_err());
    assert!(rx.add(0, u64::MAX, Bytes::from_static(b"ab")).is_err());
    assert!(rx.add(0, 10, Bytes::from(vec![7u8; 96])).is_err()); // 5 + 96 > 100
    rx.add(0, 10, Bytes::from_static(b"a")).unwrap();
    rx.add(0, 11, Bytes::from_static(b"b")).unwrap();
    assert!(rx.add(0, 12, Bytes::from_static(b"c")).is_err()); // 乱序已满 3 块（留第 4 块给缺口）

    // 补上缺的第 1 块并结束，应完整按序交出。
    rx.add(0, 0, Bytes::from_static(b"hello")).unwrap();
    rx.end(12).unwrap();
    assert!(rx.end(13).is_err()); // 冲突的 End
    assert!(rx.add(0, 12, Bytes::from_static(b"!")).is_err()); // 超过 End

    let mut out = Vec::new();
    while let Poll::Ready(Some(Ok(b))) = rx.poll_pop(&mut cx) {
        out.extend_from_slice(&b);
    }
    assert_eq!(out, b"helloworldab");
    assert_eq!(rx.buffered_bytes(), 0);
    assert!(matches!(rx.poll_pop(&mut cx), Poll::Ready(None)));
    const { assert!(MAX_REORDER_BYTES > (16 << 20)) };
}

#[tokio::test(start_paused = true)]
async fn stripe_sender_retransmits_when_lane_drops() {
    let tx = Sender::new(64 << 10);
    let rx = Receiver::new();
    tx.register_path(0);
    tx.register_path(1);

    let data: Vec<u8> = (0..50_000).map(pattern).collect();
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pos = 0;
    while pos < data.len() {
        let Poll::Ready(Ok(n)) = tx.poll_push(&mut cx, &data[pos..]) else { panic!() };
        pos += n;
    }
    assert!(matches!(tx.poll_finish(&mut cx), Poll::Pending));

    // 0 号路领走第一块后直接断掉，1 号路要自动补发并把全部数据搬完。
    let first = tx.take(0).await.unwrap();
    assert!(matches!(first, SendWork::Chunk { at: 0, .. }));
    tx.drop_path(0);

    let mut got_on_1 = 0u64;
    let mut out = Vec::new();
    while let Some(work) = tx.take(1).await {
        match work {
            SendWork::Chunk { at, data } => {
                got_on_1 += data.len() as u64;
                rx.add(1, at, data).unwrap();
            }
            SendWork::End(total) => rx.end(total).unwrap(),
        }
        while let Poll::Ready(Some(Ok(b))) = rx.poll_pop(&mut cx) {
            out.extend_from_slice(&b);
        }
        tx.ack(1, out.len() as u64, got_on_1).unwrap();
    }
    assert_eq!(out, data);
    assert!(matches!(tx.poll_finish(&mut cx), Poll::Ready(Ok(()))));

    // BulkDetector 顺便验一下：小流量不触发，慢大流量触发。
    let mut bulk = BulkDetector::default();
    let t0 = Instant::now();
    assert!(!bulk.observe(t0, 200 << 10));
    assert!(!bulk.observe(t0 + Duration::from_secs(2), 100 << 10));
    let mut bulk2 = BulkDetector::default();
    for i in 0..20 {
        let now = t0 + Duration::from_millis(i * 100);
        let trigger = bulk2.observe(now, 100 << 10);
        // 模拟每次写被慢网络卡了 100 毫秒，而不是应用自己闲着。
        bulk2.wrote(now + Duration::from_millis(100));
        if i == 19 {
            assert!(trigger);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn race_dial_uses_faster_second_attempt() {
    let calls = Arc::new(AtomicUsize::new(0));
    let start = Instant::now();
    let c = calls.clone();
    let winner = race_dial(Duration::from_millis(250), move || {
        let n = c.fetch_add(1, Ordering::SeqCst);
        async move {
            if n == 0 {
                sleep(Duration::from_secs(5)).await;
                Ok("first")
            } else {
                sleep(Duration::from_millis(10)).await;
                Ok("second")
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(winner, "second");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(start.elapsed() < Duration::from_millis(350));

    // 第一次立刻失败就马上返回，不白等第二次。
    let calls2 = Arc::new(AtomicUsize::new(0));
    let c2 = calls2.clone();
    let t = Instant::now();
    let err: Result<(), LineError> = race_dial(Duration::from_millis(250), move || {
        c2.fetch_add(1, Ordering::SeqCst);
        async { Err(LineError::Auth) }
    })
    .await;
    assert!(matches!(err, Err(LineError::Auth)));
    assert_eq!(calls2.load(Ordering::SeqCst), 1);
    assert!(t.elapsed() < Duration::from_millis(50));
}

#[tokio::test]
async fn idle_connection_sends_no_heartbeat() {
    let mut tls = SslAcceptor::mozilla_modern(SslMethod::tls()).unwrap();
    tls.set_certificate_chain_file(cert("good.pem")).unwrap();
    tls.set_private_key_file(cert("good.key"), SslFiletype::PEM).unwrap();
    tls.set_alpn_select_callback(|_, offered| {
        boring::ssl::select_next_proto(b"\x02h2", offered).ok_or(AlpnError::NOACK)
    });
    let acceptor = tls.build();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();

    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut s = tokio_boring::accept(&acceptor, tcp).await.unwrap();
        let mut buf = [0u8; 4096];
        let _ = s.read(&mut buf).await.unwrap();
        // 发服务器空 SETTINGS + 流 1 的 200 响应头 + 0 长度结束帧（END_STREAM）。
        s.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
        s.write_all(&[0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88]).await.unwrap();
        s.write_all(&[0, 0, 4, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0]).await.unwrap();
        let mut got_ping = false;
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                res = s.read(&mut buf) => match res {
                    Ok(n) if n > 0 => {
                        for w in buf[..n].windows(9) {
                            if w[0] == 0 && w[1] == 0 && w[2] == 8 && w[3] == 6 {
                                got_ping = true;
                            }
                        }
                    }
                    _ => break,
                }
            }
        }
        got_ping
    });

    let settings = format!("password = \"0123456789abcdef\"\nname = \"{NAME}\"");
    let timing = Timing { stale: Duration::from_secs(5), ..Timing::default() };
    let line = make(parts("2simple", port, &settings), timing).unwrap();
    let dest = Dest::parse("example.com:443").unwrap();
    let mut s = line.open(&dest).await.unwrap();
    s.shutdown().await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    drop(s);

    // 真实 TLS 握手和首条流结束后再暂停时钟，跳过 45 秒空闲期，绝不能发 PING。
    tokio::time::pause();
    sleep(Duration::from_secs(45)).await;
    let _ = stop_tx.send(());
    assert!(!server.await.unwrap(), "空闲连接发了心跳 PING");
    line.close();
}

#[test]
fn all_fuzz_targets_handle_arbitrary_bytes() {
    let samples: [&[u8]; 4] = [
        b"",
        b"\x00\x01\x02\x03",
        b"\xff\xff\xff\xff\x80\x00\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09",
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x04\x00\x08\x00\x00\x00\x01\x09abc",
    ];
    for (_, f) in KIND.fuzz {
        for s in samples {
            f(s);
        }
    }
    assert!(KIND.fuzz.len() >= 3);
}
