//! Shadowsocks 2022 服务端单元测试与安全/边界校验。
//!
//! 覆盖：设置与密钥校验、防重放盐表（60 秒保留/满表不挤旧/无效包不入表）、
//! SIP022 3.1 乱连时的断开外观逐一比对、单字节流、UDP 防重放/漫游/防劫持/5 分钟回收/上限、
//! 访客名额满、Door future 丢弃即停、以及空闲零缓冲。

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use line::LineError;
use line::parts::ss::crypto::{AesEcb, Keys, Method};
use line::parts::ss::frame::TcpEncoder;
use line::parts::ss::packet::{SEPARATE_HEADER_LEN, UdpSend};
use model::{Dest, Host, Secret, ServeSpec, User};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::{Auth, Clock, MAX_SALTS, SALT_TTL, SaltTable, SsDoor, build_with, udp};
use crate::testing::local_dial;
use crate::{Arrival, Door, Needs, Parts, ServeError};

const K16_SRV: &str = "AAAAAAAAAAAAAAAAAAAAAA==";
const K16_U1: &str = "AQEBAQEBAQEBAQEBAQEBAQ==";
const K16_U2: &str = "AgICAgICAgICAgICAgICAg==";
const K16_BAD: &str = "AwMDAwMDAwMDAwMDAwMDAw==";
const K32_SRV: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const K32_U1: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

fn make_parts(users: Vec<(&str, &str)>, connections: usize, settings: &str) -> Parts {
    let spec = ServeSpec {
        name: "ss-unit".into(),
        kind: "ss".into(),
        address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        users: users
            .into_iter()
            .map(|(n, p)| User { name: n.into(), password: Secret::new(p.into()) })
            .collect(),
        connections,
        allow_private: true,
        settings: toml::from_str(settings).unwrap(),
    };
    Parts { spec, dial: local_dial() }
}

fn encode_req(method: Method, pass: &str, salt: u8, dest: &Dest, body: &[u8], ts: u64) -> Vec<u8> {
    let keys = Keys::parse(method, pass).unwrap();
    let salt_bytes = [salt; 32];
    let mut out = vec![0u8; 4096];
    let (_, w, _) = TcpEncoder::start_request(
        &keys,
        &salt_bytes[..method.salt_len()],
        dest,
        body,
        ts,
        &mut out,
    )
    .unwrap();
    out.truncate(w);
    out
}

#[test]
fn settings_and_keys_validation_is_strict() {
    for (method, u, sk) in [
        ("2022-blake3-aes-128-gcm", K16_U1, None),
        ("2022-blake3-aes-256-gcm", K32_U1, None),
        ("2022-blake3-chacha20-poly1305", K32_U1, None),
        ("2022-blake3-aes-128-gcm", K16_U1, Some(K16_SRV)),
        ("2022-blake3-aes-256-gcm", K32_U1, Some(K32_SRV)),
    ] {
        let cfg = match sk {
            Some(k) => format!("method = \"{method}\"\nkey = \"{k}\"\n"),
            None => format!("method = \"{method}\"\n"),
        };
        let door = crate::build(make_parts(vec![("u1", u)], 8, &cfg)).unwrap();
        assert_eq!(door.needs(), Needs { tcp: true, udp: true });
    }

    // ChaCha20 写了 key 必须明确报 Field("method")。
    let err = crate::build(make_parts(
        vec![("u1", K32_U1)],
        8,
        &format!("method = \"2022-blake3-chacha20-poly1305\"\nkey = \"{K32_SRV}\"\n"),
    ))
    .err()
    .unwrap();
    assert!(matches!(err, ServeError::Field("method")), "{err}");

    for old in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "none", "plain", "rc4"] {
        let cfg = format!("method = \"{old}\"\n");
        let err = crate::build(make_parts(vec![("u1", K16_U1)], 8, &cfg)).err().unwrap();
        assert!(matches!(err, ServeError::Field("method")), "{old}: {err}");
    }

    let k16_cfg = format!("method = \"2022-blake3-aes-128-gcm\"\nkey = \"{K16_SRV}\"\n");
    let k32_cfg = format!("method = \"2022-blake3-aes-128-gcm\"\nkey = \"{K32_SRV}\"\n");
    let bad_cases = [
        (vec![("u1", K16_U1)], "method = \"2022-blake3-aes-128-gcm\"\nextra = 1\n"),
        (vec![("u1", K16_U1), ("u2", K16_U2)], "method = \"2022-blake3-aes-128-gcm\"\n"),
        (vec![("u1", K16_U1), ("u2", K16_U1)], k16_cfg.as_str()),
        (vec![("u1", K32_U1)], "method = \"2022-blake3-aes-128-gcm\"\n"),
        (vec![("u1", K16_U1)], k32_cfg.as_str()),
        (vec![("u1", "not-base64!!!")], "method = \"2022-blake3-aes-128-gcm\"\n"),
        (vec![("u1", K16_U1)], "method = \"2022-blake3-aes-128-gcm\"\nkey = \"bad!!!\"\n"),
    ];
    for (users, cfg) in bad_cases {
        let err = crate::build(make_parts(users, 8, cfg)).err().unwrap();
        assert!(matches!(err, ServeError::Field(_)), "{cfg}: {err}");
    }
}

#[tokio::test(start_paused = true)]
async fn salt_table_remembers_60s_and_never_evicts_unexpired() {
    let table = SaltTable::new(2);
    let t0 = Instant::now();
    assert!(table.check_and_insert(&[1; 16], t0));
    assert!(table.check_and_insert(&[2; 16], t0));
    assert!(!table.check_and_insert(&[3; 16], t0));
    assert!(table.seen(&[1; 16], t0) && table.seen(&[2; 16], t0));

    let t60 = t0 + Duration::from_secs(60);
    assert!(table.seen(&[1; 16], t60) && !table.check_and_insert(&[3; 16], t60));

    let t_exp = t0 + SALT_TTL;
    assert!(!table.seen(&[1; 16], t_exp) && table.check_and_insert(&[3; 16], t_exp));
}

#[derive(Debug, PartialEq, Eq)]
struct ProbeOutcome {
    bytes: usize,
    eof_clean: bool,
    elapsed_secs: u64,
}

async fn run_probe(addr: SocketAddr, chunks: &[&[u8]], close_write: bool) -> ProbeOutcome {
    let start = Instant::now();
    let mut s = TcpStream::connect(addr).await.unwrap();
    for chunk in chunks {
        s.write_all(chunk).await.unwrap();
        if chunks.len() > 1 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    if close_write {
        s.shutdown().await.unwrap();
    }
    let mut buf = Vec::new();
    let eof_clean = match s.read_to_end(&mut buf).await {
        Ok(_) => true,
        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => false,
        Err(e) => panic!("意外读错: {e}"),
    };
    ProbeOutcome { bytes: buf.len(), eof_clean, elapsed_secs: start.elapsed().as_secs() }
}

async fn spawn_aes128_door(
    clock: Clock,
) -> (SocketAddr, Arc<SaltTable>, mpsc::Receiver<Arrival>, tokio::task::JoinHandle<()>) {
    let user = [User { name: "u1".into(), password: Secret::new(K16_U1.into()) }];
    let raw_door = SsDoor {
        auth: Arc::new(Auth::parse(Method::Blake3Aes128Gcm, Some(K16_SRV), &user).unwrap()),
        guests: Arc::new(crate::Guests::new(&user, 64)),
        gate: crate::gate::Gate::new(),
        salts: Arc::new(SaltTable::new(MAX_SALTS)),
        clock,
        udp_limits: udp::Limits::default(),
    };
    let salts = raw_door.salts.clone();
    let door: Arc<dyn Door> = Arc::new(raw_door);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel(64);
    let task = tokio::spawn(async move {
        while let Ok((conn, from)) = listener.accept().await {
            let (d, t) = (door.clone(), tx.clone());
            tokio::spawn(async move { d.tcp(conn, from, t).await });
        }
    });
    (addr, salts, rx, task)
}

/// 错密钥、错用户、时间差 31 秒、重放整段开头、每次来 1 字节、说一半不说了、完全沉默：
/// 外部看到的字节数、断开方式、断开时刻必须完全一致；无效请求绝不污染盐表。
#[tokio::test(start_paused = true)]
async fn probing_failures_are_indistinguishable_and_never_pollute_salt_table() {
    let clock = Clock::paused(1_750_000_000);
    let (addr, salts_check, mut rx, accept_task) = spawn_aes128_door(clock.clone()).await;

    let m = Method::Blake3Aes128Gcm;
    let target = Dest::new(Host::V4(Ipv4Addr::LOCALHOST), 80);
    let good = format!("{K16_SRV}:{K16_U1}");
    let bad_user = format!("{K16_SRV}:{K16_BAD}");
    let bad_srv = format!("{K16_BAD}:{K16_U1}");

    let open_good = encode_req(m, &good, 7, &target, b"hi", clock.unix_secs());
    {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(&open_good).await.unwrap();
        let Arrival::Stream { mut stream, .. } = rx.recv().await.unwrap() else { panic!() };
        let mut got = [0u8; 2];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hi");
    }
    assert_eq!(salts_check.len(), 1);

    // 情况 A：发完不关写端，所有坏连接都必须等满 60 秒、回 0 字节、干净 FIN。
    let p_key = encode_req(m, &bad_srv, 8, &target, b"hi", clock.unix_secs());
    let p_user = encode_req(m, &bad_user, 9, &target, b"hi", clock.unix_secs());
    let p_old = encode_req(m, &good, 10, &target, b"hi", clock.unix_secs() - 31);
    let p_fut = encode_req(m, &good, 11, &target, b"hi", clock.unix_secs() + 31);
    let trickle_vec: Vec<&[u8]> = p_key[..64].chunks(1).collect();
    let expected = ProbeOutcome { bytes: 0, eof_clean: true, elapsed_secs: 60 };
    for (name, chunks) in [
        ("沉默", vec![]),
        ("说一半不说了", vec![&open_good[..20]]),
        ("错密钥", vec![&p_key[..]]),
        ("错用户", vec![&p_user[..]]),
        ("时间差-31s", vec![&p_old[..]]),
        ("时间差+31s", vec![&p_fut[..]]),
        ("每次来1字节", trickle_vec),
    ] {
        assert_eq!(run_probe(addr, &chunks, false).await, expected, "{name}");
    }
    let fresh = encode_req(m, &good, 12, &target, b"ok", clock.unix_secs());
    {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(&fresh).await.unwrap();
        let _ = rx.recv().await.unwrap();
    }
    assert_eq!(run_probe(addr, &[&fresh], false).await, expected, "重放整段开头");
    accept_task.abort();
}

/// 对方发完立刻关写端（FIN）：五种坏连接全部 0 字节干净 FIN、立刻断开、绝不污染盐表；
/// 合法客户端每次来 1 字节仍能正常握手收发。
#[tokio::test]
async fn probing_fast_fin_no_salt_pollution_and_valid_trickle() {
    let clock = Clock::system();
    let (addr, salts_check, mut rx, accept_task) = spawn_aes128_door(clock.clone()).await;

    let m = Method::Blake3Aes128Gcm;
    let target = Dest::new(Host::V4(Ipv4Addr::LOCALHOST), 80);
    let good = format!("{K16_SRV}:{K16_U1}");
    let bad_user = format!("{K16_SRV}:{K16_BAD}");
    let bad_srv = format!("{K16_BAD}:{K16_U1}");

    let fresh2 = encode_req(m, &good, 13, &target, b"ok", clock.unix_secs());
    {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(&fresh2).await.unwrap();
        let _ = rx.recv().await.unwrap();
    }
    let salts_before = salts_check.len();
    let b_old = encode_req(m, &good, 14, &target, b"x", clock.unix_secs() - 31);
    let b_key = encode_req(m, &bad_srv, 15, &target, b"x", clock.unix_secs());
    let b_usr = encode_req(m, &bad_user, 16, &target, b"x", clock.unix_secs());
    for (name, pkt) in [
        ("半截+FIN", &fresh2[..20]),
        ("错密钥+FIN", &b_key[..]),
        ("错用户+FIN", &b_usr[..]),
        ("时间差31s+FIN", &b_old[..]),
        ("重放+FIN", &fresh2[..]),
    ] {
        let out = run_probe(addr, &[pkt], true).await;
        assert_eq!((out.bytes, out.eof_clean), (0, true), "{name}");
        assert!(out.elapsed_secs < 2, "{name} 对方关写端后应立刻断开");
    }
    assert_eq!(salts_check.len(), salts_before);
    assert!(rx.try_recv().is_err());

    // 合法客户端每次来 1 字节也能正常握手并收发。
    let valid_1b = encode_req(m, &good, 17, &target, b"1byte", clock.unix_secs());
    let mut c = TcpStream::connect(addr).await.unwrap();
    let writer = tokio::spawn(async move {
        for b in &valid_1b {
            c.write_all(&[*b]).await.unwrap();
            tokio::task::yield_now().await;
        }
        c
    });
    let Arrival::Stream { mut stream, to, .. } = rx.recv().await.unwrap() else { panic!() };
    assert_eq!(to, target);
    let mut got = [0u8; 5];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"1byte");
    let _ = writer.await.unwrap();
    accept_task.abort();
}

/// UDP：防重放、时间戳 31 秒拒绝、漫游（合法包跟走，重放/伪造包不劫持）、回程会话号随机且固定、
/// 5 分钟空闲回收、会话总数与单访客会话数上限、Door::udp 丢弃即全停。
#[tokio::test(start_paused = true)]
async fn udp_replay_roaming_idle_cleanup_limits_and_drop() {
    // 套接字是真的：占住一个阻塞线程，假时间就不会趁包还在路上自己往前跳。
    let (_still, held) = std::sync::mpsc::channel::<()>();
    tokio::task::spawn_blocking(move || held.recv());
    let clock = Clock::paused(1_750_000_000);
    let cfg = format!("method = \"2022-blake3-aes-128-gcm\"\nkey = \"{K16_SRV}\"\n");
    let limits = udp::Limits { max_total: 2, max_per_user: 1, idle_timeout: udp::IDLE_TIMEOUT };
    let door = build_with(
        make_parts(vec![("u1", K16_U1), ("u2", K16_U2)], 8, &cfg),
        clock.clone(),
        MAX_SALTS,
        limits,
    )
    .unwrap();

    let srv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_sock.local_addr().unwrap();
    let (tx, mut rx) = mpsc::channel(16);
    let udp_task = tokio::spawn(async move { door.udp(srv_sock, tx).await });

    let dest = Dest::parse("127.0.0.1:5353").unwrap();
    let m = Method::Blake3Aes128Gcm;
    let k1 = Arc::new(Keys::parse(m, &format!("{K16_SRV}:{K16_U1}")).unwrap());
    let k2 = Arc::new(Keys::parse(m, &format!("{K16_SRV}:{K16_U2}")).unwrap());
    let mut u1_send = UdpSend::new(k1.clone()).unwrap();
    let mut pkt = vec![0u8; 2048];

    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let len1 = u1_send.encode(&dest, b"first", clock.unix_secs(), &mut pkt).unwrap();
    let first_wire = pkt[..len1].to_vec();
    sock_a.send_to(&first_wire, srv_addr).await.unwrap();

    let Arrival::Datagrams { seat: seat1, channel: ch1, .. } = rx.recv().await.unwrap() else {
        panic!()
    };
    assert_eq!(seat1.name(), "u1");
    assert_eq!(ch1.recv().await.unwrap(), (dest.clone(), Bytes::from_static(b"first")));

    // 同访客第 2 个会话触发 max_per_user=1 被拒绝；随后发合法哨兵包确认服务端已处理完。
    let mut u1_extra = UdpSend::new(k1.clone()).unwrap();
    let le = u1_extra.encode(&dest, b"blocked", clock.unix_secs(), &mut pkt).unwrap();
    sock_a.send_to(&pkt[..le], srv_addr).await.unwrap();
    let l_mark = u1_send.encode(&dest, b"mark", clock.unix_secs(), &mut pkt).unwrap();
    sock_a.send_to(&pkt[..l_mark], srv_addr).await.unwrap();
    assert_eq!(ch1.recv().await.unwrap(), (dest.clone(), Bytes::from_static(b"mark")));
    assert!(rx.try_recv().is_err());

    // 攻击者用重放包、过期 31 秒包、乱包尝试劫持来源地址：全部忽略，回包仍去 sock_a。
    let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    attacker.send_to(&first_wire, srv_addr).await.unwrap();
    let len_old = u1_send.encode(&dest, b"stale", clock.unix_secs() - 31, &mut pkt).unwrap();
    attacker.send_to(&pkt[..len_old], srv_addr).await.unwrap();
    attacker.send_to(&[0xaa; 80], srv_addr).await.unwrap();

    ch1.send(&dest, Bytes::from_static(b"reply1")).await.unwrap();
    let mut rbuf = vec![0u8; 2048];
    let (rn1, _) = sock_a.recv_from(&mut rbuf).await.unwrap();
    let mut ecb = AesEcb::decryptor(m, k1.main_key.as_slice()).unwrap();
    let sep1 = ecb.process(rbuf[..SEPARATE_HEADER_LEN].try_into().unwrap()).unwrap();

    // 合法漫游：从 sock_b 发新包，回包跟去 sock_b，且回程 server_sid 保持不变。
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let len2 = u1_send.encode(&dest, b"roam", clock.unix_secs(), &mut pkt).unwrap();
    sock_b.send_to(&pkt[..len2], srv_addr).await.unwrap();
    assert_eq!(ch1.recv().await.unwrap(), (dest.clone(), Bytes::from_static(b"roam")));

    ch1.send(&dest, Bytes::from_static(b"reply2")).await.unwrap();
    let (rn2, _) = sock_b.recv_from(&mut rbuf).await.unwrap();
    let sep2 = ecb.process(rbuf[..SEPARATE_HEADER_LEN].try_into().unwrap()).unwrap();
    assert_eq!(&sep2[..8], &sep1[..8]);
    assert!(rn1 > 0 && rn2 > 0 && attacker.try_recv_from(&mut rbuf).is_err());

    // u2 开第 2 个会话（占满 max_total=2），290 秒时 ch1 刷新，320 秒时 ch2 空闲被收。
    let mut u2_send = UdpSend::new(k2).unwrap();
    let lu2 = u2_send.encode(&dest, b"u2-hi", clock.unix_secs(), &mut pkt).unwrap();
    sock_a.send_to(&pkt[..lu2], srv_addr).await.unwrap();
    let Arrival::Datagrams { seat: seat2, channel: ch2, .. } = rx.recv().await.unwrap() else {
        panic!()
    };
    assert_eq!(seat2.name(), "u2");
    assert_eq!(ch2.recv().await.unwrap(), (dest.clone(), Bytes::from_static(b"u2-hi")));

    tokio::time::advance(Duration::from_secs(200)).await;
    tokio::task::yield_now().await;
    let len3 = u1_send.encode(&dest, b"alive", clock.unix_secs(), &mut pkt).unwrap();
    sock_b.send_to(&pkt[..len3], srv_addr).await.unwrap();
    assert_eq!(ch1.recv().await.unwrap(), (dest.clone(), Bytes::from_static(b"alive")));

    tokio::time::advance(Duration::from_secs(120)).await;
    assert!(matches!(ch2.recv().await, Err(LineError::Closed)));
    assert!(matches!(ch2.send(&dest, Bytes::from_static(b"x")).await, Err(LineError::Closed)));

    // 丢掉 Door::udp 的 future：仍在活的 ch1 必须立刻终止。
    udp_task.abort();
    let _ = udp_task.await;
    assert!(matches!(ch1.recv().await, Err(LineError::Closed)));
    assert!(matches!(ch1.send(&dest, Bytes::from_static(b"x")).await, Err(LineError::Closed)));
}

/// 访客名额满了拒绝新连接，归还后恢复；`Door::tcp` future 被丢弃后连接立刻断开。
#[tokio::test]
async fn guest_seat_limit_and_tcp_door_drop() {
    let cfg = format!("method = \"2022-blake3-aes-128-gcm\"\nkey = \"{K16_SRV}\"\n");
    let door = crate::build(make_parts(vec![("u1", K16_U1), ("u2", K16_U2)], 1, &cfg)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = mpsc::channel(16);
    let door_srv = door.clone();
    let accept_task = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        while let Ok((conn, from)) = listener.accept().await {
            let (d, t) = (door_srv.clone(), tx.clone());
            conns.spawn(async move { d.tcp(conn, from, t).await });
        }
    });

    let now = Clock::system().unix_secs();
    let m = Method::Blake3Aes128Gcm;
    let target = Dest::new(Host::V4(Ipv4Addr::LOCALHOST), 80);
    let pass1 = format!("{K16_SRV}:{K16_U1}");
    let pass2 = format!("{K16_SRV}:{K16_U2}");

    let mut c1 = TcpStream::connect(addr).await.unwrap();
    c1.write_all(&encode_req(m, &pass1, 1, &target, b"1", now)).await.unwrap();
    let Arrival::Stream { seat: s1, stream: st1, .. } = rx.recv().await.unwrap() else { panic!() };

    let mut c1_dup = TcpStream::connect(addr).await.unwrap();
    c1_dup.write_all(&encode_req(m, &pass1, 2, &target, b"2", now)).await.unwrap();
    let mut buf = Vec::new();
    c1_dup.read_to_end(&mut buf).await.unwrap();
    assert!(buf.is_empty());

    let mut c2 = TcpStream::connect(addr).await.unwrap();
    c2.write_all(&encode_req(m, &pass2, 3, &target, b"3", now)).await.unwrap();
    let Arrival::Stream { seat: s2, .. } = rx.recv().await.unwrap() else { panic!() };
    assert_eq!(s2.name(), "u2");

    drop((s1, st1, c1));
    let mut c1_again = TcpStream::connect(addr).await.unwrap();
    c1_again.write_all(&encode_req(m, &pass1, 4, &target, b"4", now)).await.unwrap();
    let Arrival::Stream { seat: s1b, .. } = rx.recv().await.unwrap() else { panic!() };
    assert_eq!(s1b.name(), "u1");

    let mut hanging = TcpStream::connect(addr).await.unwrap();
    hanging.write_all(b"partial").await.unwrap();
    accept_task.abort();
    let _ = accept_task.await;
    let mut out = Vec::new();
    let _ = hanging.read_to_end(&mut out).await;
    assert!(out.is_empty());
}

const ALONE_ENV: &str = "MYNTHE_SS_IDLE_ALONE";

#[test]
fn idle_ss_connections_hold_zero_pool_buffers() {
    let name = "ss::units::idle_ss_connections_hold_zero_pool_buffers_inner";
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name])
        .env(ALONE_ENV, "1")
        .status()
        .unwrap();
    assert!(status.success());
}

async fn bind_same_port() -> (TcpListener, UdpSocket, u16) {
    loop {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = l.local_addr().unwrap().port();
        if let Ok(u) = UdpSocket::bind((Ipv4Addr::LOCALHOST, p)).await {
            return (l, u, p);
        }
    }
}

#[tokio::test]
async fn idle_ss_connections_hold_zero_pool_buffers_inner() {
    if std::env::var_os(ALONE_ENV).is_none() {
        return;
    }
    let user = [User { name: "u1".into(), password: Secret::new(K16_U1.into()) }];
    let raw_door = SsDoor {
        auth: Arc::new(Auth::parse(Method::Blake3Aes128Gcm, Some(K16_SRV), &user).unwrap()),
        guests: Arc::new(crate::Guests::new(&user, 32)),
        gate: crate::gate::Gate::new(),
        salts: Arc::new(SaltTable::new(MAX_SALTS)),
        clock: Clock::system(),
        udp_limits: udp::Limits::default(),
    };
    let gate = raw_door.gate.clone();
    let door: Arc<dyn Door> = Arc::new(raw_door);
    let (listener, udp_sock, port) = bind_same_port().await;
    let (inbox, inbox_task) = crate::tests::spawn_inbox();
    let (d_tcp, i_tcp) = (door.clone(), inbox.clone());
    let tcp_task = tokio::spawn(async move {
        while let Ok((conn, from)) = listener.accept().await {
            let (d, i) = (d_tcp.clone(), i_tcp.clone());
            tokio::spawn(async move { d.tcp(conn, from, i).await });
        }
    });
    let udp_task = tokio::spawn(async move { door.udp(udp_sock, inbox).await });

    let line_cfg =
        format!("method = \"2022-blake3-aes-128-gcm\"\npassword = \"{K16_SRV}:{K16_U1}\"\n");
    let client = crate::tests::build_client_line("ss", port, &line_cfg, &[]);
    let (tcp_dest, udp_dest) = (crate::tests::tcp_target().await, crate::tests::udp_target().await);

    let mut s = client.open(&tcp_dest).await.unwrap();
    s.write_all(b"Eping").await.unwrap();
    s.flush().await.unwrap();
    let mut back = [0u8; 4];
    s.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"ping");

    let d = client.datagrams().await.unwrap();
    d.send(&udp_dest, Bytes::from_static(b"uping")).await.unwrap();
    assert_eq!(&d.recv().await.unwrap().1[..], b"uping");

    let mut half = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap();
    half.write_all(b"12345").await.unwrap();
    while gate.open() < 1 {
        tokio::task::yield_now().await;
    }

    assert_eq!(pool::lent(), 0, "空闲 TCP/UDP 与半连接都不许攥着 pool::Buf");

    drop((s, d, half));
    tcp_task.abort();
    udp_task.abort();
    inbox_task.abort();
}

/// 双向半关闭（目标先关写端后访客仍能写；目标未发字节直接关时访客见干净 EOF）与 XChaCha20 UDP 重放/漫游。
#[tokio::test]
async fn half_close_both_ways_and_xchacha_udp_replay_roaming() {
    let cfg = "method = \"2022-blake3-chacha20-poly1305\"\n";
    let door = crate::build(make_parts(vec![("u1", K32_U1)], 16, cfg)).unwrap();
    let (listener, udp_sock, port) = bind_same_port().await;
    let (tx, mut rx) = mpsc::channel(16);
    let (d_tcp, t_tcp) = (door.clone(), tx.clone());
    let tcp_task = tokio::spawn(async move {
        while let Ok((conn, from)) = listener.accept().await {
            let (d, t) = (d_tcp.clone(), t_tcp.clone());
            tokio::spawn(async move { d.tcp(conn, from, t).await });
        }
    });
    let udp_task = tokio::spawn(async move { door.udp(udp_sock, tx).await });

    let line_cfg = format!("method = \"2022-blake3-chacha20-poly1305\"\npassword = \"{K32_U1}\"\n");
    let client = crate::tests::build_client_line("ss", port, &line_cfg, &[]);
    let dst = Dest::parse("127.0.0.1:80").unwrap();

    // 1. 服务端先发一段再半关写端：访客读完回应与 EOF，仍能继续写。
    let mut c1 = client.open(&dst).await.unwrap();
    c1.write_all(b"hi").await.unwrap();
    c1.flush().await.unwrap();
    let Arrival::Stream { mut stream, .. } = rx.recv().await.unwrap() else { panic!() };
    let mut b = [0u8; 2];
    stream.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"hi");
    stream.write_all(b"bye").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut got = Vec::new();
    c1.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"bye");
    c1.write_all(b"still-up").await.unwrap();
    c1.shutdown().await.unwrap();
    let mut tail = Vec::new();
    stream.read_to_end(&mut tail).await.unwrap();
    assert_eq!(tail, b"still-up");

    // 2. 服务端未发任何字节直接关闭：访客看到干净 EOF。
    let mut c2 = client.open(&dst).await.unwrap();
    c2.flush().await.unwrap();
    let Arrival::Stream { mut stream, .. } = rx.recv().await.unwrap() else { panic!() };
    stream.shutdown().await.unwrap();
    assert_eq!(c2.read(&mut [0]).await.unwrap(), 0);

    // 3. XChaCha20 UDP 重放拒绝与合法漫游。
    let keys = Arc::new(Keys::parse(Method::Blake3ChaCha20Poly1305, K32_U1).unwrap());
    let mut send = UdpSend::new(keys).unwrap();
    let srv_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let sa = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let atk = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let now = Clock::system().unix_secs();
    let mut pkt = vec![0u8; 2048];
    let n1 = send.encode(&dst, b"xc1", now, &mut pkt).unwrap();
    let wire1 = pkt[..n1].to_vec();
    sa.send_to(&wire1, srv_addr).await.unwrap();
    let Arrival::Datagrams { channel, .. } = rx.recv().await.unwrap() else { panic!() };
    assert_eq!(channel.recv().await.unwrap().1, Bytes::from_static(b"xc1"));
    atk.send_to(&wire1, srv_addr).await.unwrap();
    let n2 = send.encode(&dst, b"xc2", now, &mut pkt).unwrap();
    sb.send_to(&pkt[..n2], srv_addr).await.unwrap();
    assert_eq!(channel.recv().await.unwrap().1, Bytes::from_static(b"xc2"));
    channel.send(&dst, Bytes::from_static(b"back")).await.unwrap();
    let (rn, _) = sb.recv_from(&mut pkt).await.unwrap();
    assert!(rn > 0 && atk.try_recv_from(&mut pkt).is_err());

    tcp_task.abort();
    udp_task.abort();
}
