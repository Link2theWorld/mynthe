//! 用最小自建对端测 Shadowsocks：六种算法、多级身份头、obfs http/tls、防重放、时钟偏差、错盐、半截断开、逐字节、换会话与空闲缓冲。

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use model::Dest;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};

use super::super::crypto::{Keys, Method, SaltFilter};
use super::super::obfs::ObfsMode;
use super::super::stream::SsStream;
use super::super::{Clock, make};
use super::server::{MockTcpServer, TcpFault};
use super::udp_server::{MockUdpServer, UdpFault};
use super::{ss_line, ss_parts};
use crate::Line;
use crate::testing::{self, exercise, open, talker, target, within};

const K16_A: &str = "AAAAAAAAAAAAAAAAAAAAAA==";
const K16_B: &str = "AQEBAQEBAQEBAQEBAQEBAQ==";
const K16_C: &str = "AgICAgICAgICAgICAgICAg==";
const K32_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const K32_B: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

fn line_with_clock(port: u16, settings: &str, clock: Clock) -> Arc<dyn Line> {
    Arc::new(make(ss_parts(port, settings), clock).unwrap())
}

#[tokio::test]
async fn mock_server_all_ciphers_and_multilevel_eih() {
    let cases = [
        ("2022-blake3-aes-128-gcm", K16_A.to_string()),
        ("2022-blake3-aes-256-gcm", K32_A.to_string()),
        ("2022-blake3-chacha20-poly1305", K32_A.to_string()),
        ("2022-blake3-aes-128-gcm", format!("{K16_A}:{K16_B}:{K16_C}")),
        ("2022-blake3-aes-256-gcm", format!("{K32_A}:{K32_B}")),
        ("aes-128-gcm", "legacy-pass-1".to_string()),
        ("aes-256-gcm", "legacy-pass-2".to_string()),
        ("chacha20-ietf-poly1305", "legacy-pass-3".to_string()),
    ];
    for (method, pass) in cases {
        let keys = Keys::parse(Method::parse(method).unwrap(), &pass).unwrap();
        let tcp_srv =
            MockTcpServer::start(keys.clone(), None, Clock::system(), TcpFault::None).await;
        let udp_srv = MockUdpServer::start(keys, Clock::system(), UdpFault::None).await;
        let cfg = format!("method = \"{method}\"\npassword = \"{pass}\"\n");
        let tcp_line = ss_line(tcp_srv.port, &cfg);
        let dest = target().await;
        let mut s = open(&*tcp_line, &dest).await;
        s.write_all(b"Ehello-ss").await.unwrap();
        s.flush().await.unwrap();
        let mut back = [0u8; 8];
        within(s.read_exact(&mut back)).await.unwrap();
        assert_eq!(&back, b"hello-ss", "TCP {method}");

        // 服务器先开口（测试空首批数据 + 强制非零填充）
        let mut s = open(&*tcp_line, &talker().await).await;
        s.flush().await.unwrap();
        let mut hi = [0u8; 5];
        within(s.read_exact(&mut hi)).await.unwrap();
        assert_eq!(&hi, b"hello", "talker {method}");

        // UDP 往返（含 DNS 端口 53 触发填充）
        let udp_line = ss_line(udp_srv.port, &cfg);
        let d = within(udp_line.datagrams()).await.unwrap();
        for to_str in ["127.0.0.1:53", "127.0.0.1:5353"] {
            let to = Dest::parse(to_str).unwrap();
            let msg = Bytes::from_static(b"udp-payload-test");
            d.send(&to, msg.clone()).await.unwrap();
            let (from, got) = within(d.recv()).await.unwrap();
            assert_eq!((from, got), (to, msg), "UDP {method}");
        }
    }
}

#[tokio::test]
async fn obfs_http_and_tls_work_including_one_byte_trickle() {
    for (mode, mode_name) in [(ObfsMode::Http, "http"), (ObfsMode::Tls, "tls")] {
        for fault in [TcpFault::None, TcpFault::TrickleOneByte] {
            let keys = Keys::parse(Method::Blake3Aes128Gcm, K16_A).unwrap();
            let srv = MockTcpServer::start(keys, Some(mode), Clock::system(), fault).await;
            let cfg = format!(
                "method = \"2022-blake3-aes-128-gcm\"\npassword = \"{K16_A}\"\n\
                 plugin = {{ obfs = {{ mode = \"{mode_name}\", host = \"a.example\" }} }}\n"
            );
            let line = ss_line(srv.port, &cfg);
            let mut s = open(&*line, &target().await).await;
            let payload: Vec<u8> = (0..40_000).map(testing::pattern).collect();
            s.write_all(b"E").await.unwrap();
            s.write_all(&payload).await.unwrap();
            s.flush().await.unwrap();
            let mut back = vec![0u8; payload.len()];
            within(s.read_exact(&mut back)).await.unwrap();
            assert_eq!(back, payload, "obfs {mode_name}");

            // 服务器先开口（obfs 下首包仅含 SS 头）
            let mut t = open(&*line, &talker().await).await;
            t.flush().await.unwrap();
            let mut hi = [0u8; 5];
            within(t.read_exact(&mut hi)).await.unwrap();
            assert_eq!(&hi, b"hello", "obfs talker {mode_name}");
        }
    }
}

#[tokio::test]
async fn tcp_security_checks_and_edge_cases() {
    let dest = target().await;
    let keys2022 = Keys::parse(Method::Blake3Aes128Gcm, K16_A).unwrap();
    let cfg2022 = format!("method = \"2022-blake3-aes-128-gcm\"\npassword = \"{K16_A}\"\n");

    // 1. 逐字节到达（2022 与旧版 AEAD）
    for (m, p) in [("2022-blake3-aes-128-gcm", K16_A), ("aes-128-gcm", "p")] {
        let keys = Keys::parse(Method::parse(m).unwrap(), p).unwrap();
        let srv = MockTcpServer::start(keys, None, Clock::system(), TcpFault::TrickleOneByte).await;
        let line = ss_line(srv.port, &format!("method = \"{m}\"\npassword = \"{p}\"\n"));
        let mut s = open(&*line, &dest).await;
        s.write_all(b"Etrickle-data-12345").await.unwrap();
        s.flush().await.unwrap();
        let mut back = [0u8; 18];
        within(s.read_exact(&mut back)).await.unwrap();
        assert_eq!(&back, b"trickle-data-12345");
    }

    // 2. 时间戳超出 +-30 秒（可控时钟验证）
    let (clock, _) = Clock::manual(1_700_000_000);
    for offset in [31i64, -31i64] {
        let srv = MockTcpServer::start(
            keys2022.clone(),
            None,
            clock.clone(),
            TcpFault::TimestampOffset(offset),
        )
        .await;
        let line = line_with_clock(srv.port, &cfg2022, clock.clone());
        let mut s = open(&*line, &dest).await;
        s.write_all(b"Ehi").await.unwrap();
        s.flush().await.unwrap();
        assert!(within(s.read_u8()).await.is_err(), "时间差 {offset} 秒必须拒收");
    }

    // 3. 回应头请求盐对不上、回应盐等于请求盐、篡改密文
    for fault in
        [TcpFault::WrongRequestSalt, TcpFault::EqualClientSalt, TcpFault::CorruptFirstPayload]
    {
        let srv = MockTcpServer::start(keys2022.clone(), None, Clock::system(), fault).await;
        let line = ss_line(srv.port, &cfg2022);
        let mut s = open(&*line, &dest).await;
        s.write_all(b"Ehi").await.unwrap();
        s.flush().await.unwrap();
        assert!(within(s.read_u8()).await.is_err());
    }

    // 4. 重复盐（同一条线路的第二次连接收到相同 server_salt 必须拒收）
    let srv = MockTcpServer::start(
        keys2022.clone(),
        None,
        Clock::system(),
        TcpFault::FixedServerSalt([0x55; 32]),
    )
    .await;
    let line = ss_line(srv.port, &cfg2022);
    let mut s1 = open(&*line, &dest).await;
    s1.write_all(b"Eok").await.unwrap();
    s1.flush().await.unwrap();
    let mut b1 = [0u8; 2];
    within(s1.read_exact(&mut b1)).await.unwrap();
    assert_eq!(&b1, b"ok");
    let mut s2 = open(&*line, &dest).await;
    s2.write_all(b"Eno").await.unwrap();
    s2.flush().await.unwrap();
    assert!(within(s2.read_u8()).await.is_err(), "重复盐必须拒收");

    // 5. 半截断开（盐一半、回应头一半、数据块一半）都必须报错而不是静默 EOF
    for cut in [5usize, 20, 62] {
        let srv =
            MockTcpServer::start(keys2022.clone(), None, Clock::system(), TcpFault::CutAfter(cut))
                .await;
        let line = ss_line(srv.port, &cfg2022);
        let mut s = open(&*line, &dest).await;
        s.write_all(b"E12345678901234567890").await.unwrap();
        s.flush().await.unwrap();
        let mut out = Vec::new();
        assert!(within(s.read_to_end(&mut out)).await.is_err(), "半截断开 cut={cut} 必须报错");
    }

    // 6. 旧版 AEAD 越界长度（0x4000、0）必须拒收
    for bad_len in [0u16, 0x4000] {
        let lkeys = Keys::parse(Method::Aes128Gcm, "pass").unwrap();
        let srv =
            MockTcpServer::start(lkeys, None, Clock::system(), TcpFault::BadLegacyLength(bad_len))
                .await;
        let line = ss_line(srv.port, "method = \"aes-128-gcm\"\npassword = \"pass\"\n");
        let mut s = open(&*line, &dest).await;
        s.write_all(b"Ehi").await.unwrap();
        s.flush().await.unwrap();
        assert!(within(s.read_u8()).await.is_err(), "非法块长度 {bad_len} 必须拒收");
    }
}

#[tokio::test]
async fn udp_replay_session_switch_and_time_checks() {
    let dest = Dest::parse("127.0.0.1:9999").unwrap();
    let cfg = format!("method = \"2022-blake3-aes-128-gcm\"\npassword = \"{K16_A}\"\n");
    let keys = Keys::parse(Method::Blake3Aes128Gcm, K16_A).unwrap();

    // 1. 重复包被防重放窗口静默丢弃，随后正常包仍可收到
    let srv = MockUdpServer::start(keys.clone(), Clock::system(), UdpFault::ReplayOnce).await;
    let line = ss_line(srv.port, &cfg);
    let d = within(line.datagrams()).await.unwrap();
    d.send(&dest, Bytes::from_static(b"one")).await.unwrap();
    assert_eq!(within(d.recv()).await.unwrap().1, Bytes::from_static(b"one"));
    d.send(&dest, Bytes::from_static(b"two")).await.unwrap();
    assert_eq!(within(d.recv()).await.unwrap().1, Bytes::from_static(b"two"));

    // 2. 服务器换会话，且旧会话还有在途包晚到，两个都要正常收下
    let srv =
        MockUdpServer::start(keys.clone(), Clock::system(), UdpFault::SwitchSessionWithLateOld)
            .await;
    let line = ss_line(srv.port, &cfg);
    let d = within(line.datagrams()).await.unwrap();
    d.send(&dest, Bytes::from_static(b"first")).await.unwrap();
    assert_eq!(within(d.recv()).await.unwrap().1, Bytes::from_static(b"first"));
    d.send(&dest, Bytes::from_static(b"after-switch")).await.unwrap();
    let got1 = within(d.recv()).await.unwrap().1;
    let got2 = within(d.recv()).await.unwrap().1;
    assert_eq!(
        (got1, got2),
        (Bytes::from_static(b"after-switch"), Bytes::from_static(b"late-old"))
    );

    // 3. 乱序突发（5,3,4,2,0,3）应收到 5 个不重复包，第 2 个 3 被过滤
    let srv = MockUdpServer::start(keys.clone(), Clock::system(), UdpFault::OutOfOrderBurst).await;
    let line = ss_line(srv.port, &cfg);
    let d = within(line.datagrams()).await.unwrap();
    d.send(&dest, Bytes::from_static(b"go")).await.unwrap();
    let mut ids = Vec::new();
    for _ in 0..5 {
        ids.push(within(d.recv()).await.unwrap().1[0]);
    }
    assert_eq!(ids, vec![5, 3, 4, 2, 0]);
}

#[tokio::test]
async fn udp_bad_timestamp_and_wrong_session_are_dropped() {
    let dest = Dest::parse("127.0.0.1:9999").unwrap();
    let cfg = format!("method = \"2022-blake3-aes-128-gcm\"\npassword = \"{K16_A}\"\n");
    let keys = Keys::parse(Method::Blake3Aes128Gcm, K16_A).unwrap();
    let (clock, _) = Clock::manual(1_700_000_000);

    for fault in
        [UdpFault::BadTimestamp(31), UdpFault::BadTimestamp(-31), UdpFault::WrongClientSession]
    {
        let srv = MockUdpServer::start(keys.clone(), clock.clone(), fault).await;
        let line = line_with_clock(srv.port, &cfg, clock.clone());
        let d = line.datagrams().await.unwrap();
        d.send(&dest, Bytes::from_static(b"drop-me")).await.unwrap();
        let (_, got) = within(d.recv()).await.unwrap();
        assert_eq!(got, Bytes::from_static(b"sentinel-ok"), "坏包必须被丢弃");
    }
}

#[tokio::test]
async fn idle_tcp_and_udp_hold_no_pool_buffers() {
    let keys = Arc::new(Keys::parse(Method::Blake3Aes128Gcm, K16_A).unwrap());
    let srv = MockTcpServer::start((*keys).clone(), None, Clock::system(), TcpFault::None).await;
    let cfg = format!("method = \"2022-blake3-aes-128-gcm\"\npassword = \"{K16_A}\"\n");
    let dest = target().await;
    let mut cx = Context::from_waker(Waker::noop());
    let mut raw = [0u8; 64];

    // 直接检查 SsStream 进 Pending 后两个 Held 都已归还（不受并行测试全局计数干扰）
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", srv.port)).await.unwrap();
    let mut s = SsStream::new(
        tcp,
        keys.clone(),
        Arc::new(SaltFilter::default()),
        dest.clone(),
        Clock::system(),
    )
    .unwrap();
    let mut rb = ReadBuf::new(&mut raw);
    assert!(matches!(Pin::new(&mut s).poll_read(&mut cx, &mut rb), Poll::Pending));
    assert!(s.buffers_empty(), "空闲 TCP 连接不能攥着 pool::Buf");

    // 批量开 32 条空闲 TCP + 32 个空闲 UDP 通道，若泄露缓冲释放时会骤降 64 块（> 4 MB）
    let line = ss_line(srv.port, &cfg);
    let udp_srv = MockUdpServer::start((*keys).clone(), Clock::system(), UdpFault::None).await;
    let udp_line = ss_line(udp_srv.port, &cfg);
    let mut streams = Vec::with_capacity(32);
    let mut dgrams = Vec::with_capacity(32);
    for _ in 0..32 {
        let mut st = open(&*line, &dest).await;
        let mut rb = ReadBuf::new(&mut raw);
        assert!(matches!(Pin::new(&mut st).poll_read(&mut cx, &mut rb), Poll::Pending));
        streams.push(st);
        let d = within(udp_line.datagrams()).await.unwrap();
        let mut f = d.recv();
        assert!(matches!(f.as_mut().poll(&mut cx), Poll::Pending));
        drop(f);
        dgrams.push(d);
    }
    let before_drop = pool::lent();
    drop((streams, dgrams));
    let after_drop = pool::lent();
    assert!(
        before_drop.saturating_sub(after_drop) < 16 * pool::LARGE,
        "丢掉 64 个空闲通道前后 pool::lent 差值过大：{before_drop} -> {after_drop}"
    );
}

#[tokio::test]
async fn mock_tcp_passes_full_exercise() {
    let keys = Keys::parse(Method::Blake3Aes128Gcm, K16_A).unwrap();
    let srv = MockTcpServer::start(keys, None, Clock::system(), TcpFault::None).await;
    let cfg = format!("method = \"2022-blake3-aes-128-gcm\"\npassword = \"{K16_A}\"\n");
    let line = ss_line(srv.port, &cfg);
    exercise(&*line).await;
}
