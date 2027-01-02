//! Shadowsocks 服务端端到端集成测试与性能/万级空闲内存量测。
//!
//! 覆盖：我们自己的客户端和官方 `xray` 的 `shadowsocks` 出口（2022 三种、旧版三种，一个人用和
//! 几个人用）：TCP、半关闭、10 MB 大文件、100 条并发、UDP 多目标往返与大包；吞吐和万条空闲内存。

mod old;
mod rig;
mod units;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use line::Line;
use model::{Dest, Host, Secret, ServeSpec, User};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;

use crate::testing::{Proc, free_port, local_dial, pattern, start_talker, wait_tcp};
use crate::tests::{build_client_line, spawn_inbox, tcp_target, udp_target, within};
use crate::{Door, Parts};

const K16_SRV: &str = "AAAAAAAAAAAAAAAAAAAAAA==";
const K16_U1: &str = "AQEBAQEBAQEBAQEBAQEBAQ==";
const K32_SRV: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const K32_U1: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

/// 加密方式、总密钥、访客的密钥。
const CASES: [(&str, Option<&str>, &str); 8] = [
    ("2022-blake3-aes-128-gcm", None, K16_U1),
    ("2022-blake3-aes-256-gcm", None, K32_U1),
    ("2022-blake3-chacha20-poly1305", None, K32_U1),
    ("2022-blake3-aes-128-gcm", Some(K16_SRV), K16_U1),
    ("2022-blake3-aes-256-gcm", Some(K32_SRV), K32_U1),
    ("aes-128-gcm", None, "a password"),
    ("aes-256-gcm", None, "一句密码"),
    ("chacha20-ietf-poly1305", None, "a password"),
];

/// 能写几个访客的，前面再放一个别人。
fn users<'a>(method: &str, server: Option<&str>, key: &'a str) -> Vec<(&'a str, &'a str)> {
    let many = server.is_some() || !method.starts_with("2022");
    let other = if method.ends_with("256-gcm") { K32_SRV } else { K16_SRV };
    if many { vec![("别人", other), ("u1", key)] } else { vec![("u1", key)] }
}

struct SsRelay {
    port: u16,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for SsRelay {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// 在同一个本机端口上同时启动 `Door::tcp` 和 `Door::udp`，并用测试 `inbox` 转发。
async fn start_ss_relay(door: Arc<dyn Door>) -> SsRelay {
    let (listener, udp_sock) = loop {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        if let Ok(udp_sock) = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await {
            break (listener, udp_sock);
        }
    };
    let port = listener.local_addr().unwrap().port();
    let (inbox, inbox_task) = spawn_inbox();
    let d_tcp = door.clone();
    let i_tcp = inbox.clone();
    let tcp_task = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        while let Ok((conn, from)) = listener.accept().await {
            let (d, i) = (d_tcp.clone(), i_tcp.clone());
            conns.spawn(async move { d.tcp(conn, from, i).await });
        }
    });
    let udp_task = tokio::spawn(async move { door.udp(udp_sock, inbox).await });
    SsRelay { port, tasks: vec![tcp_task, udp_task, inbox_task] }
}

fn build_ss_door(
    method: &str,
    server_key: Option<&str>,
    users: Vec<(&str, &str)>,
    connections: usize,
) -> Arc<dyn Door> {
    let settings = match server_key {
        Some(k) => format!("method = \"{method}\"\nkey = \"{k}\"\n"),
        None => format!("method = \"{method}\"\n"),
    };
    let spec = ServeSpec {
        name: "ss-e2e".into(),
        kind: "ss".into(),
        address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        users: users
            .into_iter()
            .map(|(n, p)| User { name: n.into(), password: Secret::new(p.into()) })
            .collect(),
        connections,
        allow_private: true,
        settings: toml::from_str(&settings).unwrap(),
    };
    crate::build(Parts { spec, dial: local_dial() }).unwrap()
}

fn client_pass(server_key: Option<&str>, user_key: &str) -> String {
    match server_key {
        Some(sk) => format!("{sk}:{user_key}"),
        None => user_key.to_owned(),
    }
}

async fn exercise_our_client(
    line: &Arc<dyn Line>,
    target: &Dest,
    talker: &Dest,
    udp1: &Dest,
    udp2: &Dest,
) {
    // 1. 大小往返。
    let mut s = within(line.open(target)).await.unwrap();
    s.write_all(b"E").await.unwrap();
    for size in [1usize, 100, 8000, 70_000] {
        let data: Vec<u8> = (0..size).map(pattern).collect();
        s.write_all(&data).await.unwrap();
        s.flush().await.unwrap();
        let mut back = vec![0u8; size];
        within(s.read_exact(&mut back)).await.unwrap();
        assert_eq!(back, data, "TCP 回显 size={size}");
    }

    // 2. 半关闭（客户端关写端后继续读完服务端回应）。
    let mut h = within(line.open(target)).await.unwrap();
    let body: Vec<u8> = (0..20_000).map(pattern).collect();
    h.write_all(b"H").await.unwrap();
    h.write_all(&body).await.unwrap();
    h.shutdown().await.unwrap();
    assert_eq!(within(h.read_u64()).await.unwrap(), body.len() as u64);

    // 3. 目标先开口。
    let mut t = within(line.open(talker)).await.unwrap();
    t.flush().await.unwrap();
    let mut hello = [0u8; 5];
    within(t.read_exact(&mut hello)).await.unwrap();
    assert_eq!(&hello, b"hello");

    // 4. 10 MB 大文件下载与上传。
    let big = 10usize << 20;
    let mut dl = within(line.open(target)).await.unwrap();
    dl.write_all(b"D").await.unwrap();
    dl.write_u64(big as u64).await.unwrap();
    dl.flush().await.unwrap();
    let mut got = Vec::with_capacity(big);
    within(dl.read_to_end(&mut got)).await.unwrap();
    assert_eq!(got.len(), big);
    assert!(got.iter().enumerate().all(|(i, b)| *b == pattern(i)));

    let mut ul = within(line.open(target)).await.unwrap();
    ul.write_all(b"U").await.unwrap();
    ul.write_u64(big as u64).await.unwrap();
    let upload: Vec<u8> = (0..big).map(pattern).collect();
    within(ul.write_all(&upload)).await.unwrap();
    ul.flush().await.unwrap();
    assert_eq!(within(ul.read_u8()).await.unwrap(), b'!');

    // 5. 100 条并发连接（单机同 IP 分批过预认证门卫，用 Barrier 确保 100 条同时在线收发）。
    let sem = Arc::new(tokio::sync::Semaphore::new(32));
    let ready = Arc::new(tokio::sync::Barrier::new(100));
    let mut tasks = Vec::with_capacity(100);
    for idx in 0..100usize {
        let (l, dst, sem, ready) = (line.clone(), target.clone(), sem.clone(), ready.clone());
        tasks.push(tokio::spawn(async move {
            let permit = sem.acquire_owned().await.unwrap();
            let mut c = within(l.open(&dst)).await.unwrap();
            c.write_all(b"E!").await.unwrap();
            c.flush().await.unwrap();
            assert_eq!(within(c.read_u8()).await.unwrap(), b'!');
            drop(permit);
            ready.wait().await;
            let msg: Vec<u8> = (0..2048).map(|i| pattern(i + idx)).collect();
            c.write_all(&msg).await.unwrap();
            c.shutdown().await.unwrap();
            let mut back = Vec::new();
            within(c.read_to_end(&mut back)).await.unwrap();
            assert_eq!(back, msg);
        }));
    }
    for task in tasks {
        within(task).await.unwrap();
    }

    // 6. UDP 多目标往返与大包（macOS 默认 net.inet.udp.maxdgram=9216，实测到 8500 字节）。
    let d = within(line.datagrams()).await.unwrap();
    for (round, size) in [(0usize, 16), (1, 1200), (2, 4096), (3, 8500)] {
        for to in [udp1, udp2] {
            let payload = Bytes::from((0..size).map(|i| pattern(i + round)).collect::<Vec<_>>());
            d.send(to, payload.clone()).await.unwrap();
            let (from, back) = within(d.recv()).await.unwrap();
            assert_eq!((&from, back), (to, payload), "UDP size={size}");
        }
    }
}

/// 我们的客户端连我们的服务端：三种加密，带和不带 `key`（共 5 种组合）。
#[tokio::test(flavor = "multi_thread")]
async fn our_client_works_with_every_cipher() {
    let target = tcp_target().await;
    let talker = start_talker().await;
    let (udp1, udp2) = (udp_target().await, udp_target().await);

    for (method, sk, uk) in CASES {
        let door = build_ss_door(method, sk, users(method, sk, uk), 256);
        let relay = start_ss_relay(door).await;
        let pass = client_pass(sk, uk);
        let cfg = format!("method = \"{method}\"\npassword = \"{pass}\"\n");
        let client = build_client_line("ss", relay.port, &cfg, &[]);
        exercise_our_client(&client, &target, &talker, &udp1, &udp2).await;
    }
}

async fn expect_within<F: std::future::Future>(step: &str, f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(20), f)
        .await
        .unwrap_or_else(|_| panic!("等待超时: {step}"))
}

async fn socks5_tcp(socks_port: u16, target_port: u16) -> TcpStream {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)).await.unwrap();
    s.set_nodelay(true).unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut ans = [0u8; 2];
    expect_within("socks5 greeting", s.read_exact(&mut ans)).await.unwrap();
    assert_eq!(ans, [5, 0]);
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut reply = [0u8; 10];
    expect_within("socks5 connect", s.read_exact(&mut reply)).await.unwrap();
    assert_eq!(reply[1], 0, "SOCKS5 连接失败");
    s
}

async fn socks5_udp_check(label: &str, socks_port: u16, udp1: u16, udp2: u16) {
    let mut ctrl = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)).await.unwrap();
    ctrl.write_all(&[5, 1, 0]).await.unwrap();
    let mut ans = [0u8; 2];
    expect_within("udp socks5 greeting", ctrl.read_exact(&mut ans)).await.unwrap();
    ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
    let mut reply = [0u8; 10];
    expect_within("udp socks5 assoc", ctrl.read_exact(&mut reply)).await.unwrap();
    assert_eq!(reply[1], 0);
    let relay_port = u16::from_be_bytes([reply[8], reply[9]]);

    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut rbuf = vec![0u8; 16_384];
    // Xray 单个 UDP 帧缓冲为 8192 字节，测小包、1200B、4096B、7500B。
    for (round, size) in [(0usize, 16), (1, 1200), (2, 4096), (3, 7500)] {
        for dst_port in [udp1, udp2] {
            let payload: Vec<u8> = (0..size).map(|i| pattern(i + round)).collect();
            let mut pkt = Vec::with_capacity(10 + size);
            pkt.extend_from_slice(&[0, 0, 0, 1, 127, 0, 0, 1]);
            pkt.extend_from_slice(&dst_port.to_be_bytes());
            pkt.extend_from_slice(&payload);
            sock.send_to(&pkt, (Ipv4Addr::LOCALHOST, relay_port)).await.unwrap();
            let step = format!("{label} udp recv size={size}");
            let (n, _) = expect_within(&step, sock.recv_from(&mut rbuf)).await.unwrap();
            assert_eq!(u16::from_be_bytes([rbuf[8], rbuf[9]]), dst_port);
            assert_eq!(&rbuf[10..n], &payload[..], "xray UDP size={size}");
        }
    }
}

async fn exercise_xray_client(
    label: &str,
    socks_port: u16,
    target: &Dest,
    udp1: &Dest,
    udp2: &Dest,
) {
    // 0. 普通 TCP 回显。
    let mut e = socks5_tcp(socks_port, target.port).await;
    e.write_all(b"Ehello-xray").await.unwrap();
    let mut eb = [0u8; 10];
    expect_within(&format!("{label} echo"), e.read_exact(&mut eb)).await.unwrap();
    assert_eq!(&eb, b"hello-xray");

    // 1. 10 MB 下载（测目标端半关闭后客户端收完再干净 EOF）与 10 MB 上传。
    let big = 10usize << 20;
    let mut dl = socks5_tcp(socks_port, target.port).await;
    dl.write_all(b"D").await.unwrap();
    dl.write_u64(big as u64).await.unwrap();
    let mut got = Vec::with_capacity(big);
    expect_within(&format!("{label} 10MB dl"), dl.read_to_end(&mut got)).await.unwrap();
    assert_eq!(got.len(), big);
    assert!(got.iter().enumerate().all(|(i, b)| *b == pattern(i)));

    let mut ul = socks5_tcp(socks_port, target.port).await;
    ul.write_all(b"U").await.unwrap();
    ul.write_u64(big as u64).await.unwrap();
    let upload: Vec<u8> = (0..big).map(pattern).collect();
    expect_within(&format!("{label} 10MB ul write"), ul.write_all(&upload)).await.unwrap();
    assert_eq!(expect_within(&format!("{label} 10MB ul ack"), ul.read_u8()).await.unwrap(), b'!');

    // 2. 100 条并发连接（确保 100 条同时在线收发）。
    let sem = Arc::new(tokio::sync::Semaphore::new(32));
    let ready = Arc::new(tokio::sync::Barrier::new(100));
    let mut tasks = Vec::with_capacity(100);
    for idx in 0..100usize {
        let (port, sem, ready, lbl) = (target.port, sem.clone(), ready.clone(), label.to_owned());
        tasks.push(tokio::spawn(async move {
            let permit = sem.acquire_owned().await.unwrap();
            let mut c = socks5_tcp(socks_port, port).await;
            c.write_all(b"E!").await.unwrap();
            let step = format!("{lbl} conc[{idx}] init");
            assert_eq!(expect_within(&step, c.read_u8()).await.unwrap(), b'!');
            drop(permit);
            ready.wait().await;
            let msg: Vec<u8> = (0..1024).map(|i| pattern(i + idx)).collect();
            c.write_all(&msg).await.unwrap();
            let mut back = vec![0u8; msg.len()];
            let step2 = format!("{lbl} conc[{idx}] echo");
            expect_within(&step2, c.read_exact(&mut back)).await.unwrap();
            assert_eq!(back, msg);
        }));
    }
    for task in tasks {
        expect_within(&format!("{label} conc join"), task).await.unwrap();
    }

    // 3. UDP 来回与大包。
    socks5_udp_check(label, socks_port, udp1.port, udp2.port).await;
}

/// 官方 `xray` 的 `shadowsocks` 出口连我们的服务端：每一种加密，一个人用和几个人用。
#[tokio::test(flavor = "multi_thread")]
async fn official_xray_client_works_with_every_cipher() {
    let target = tcp_target().await;
    let (udp1, udp2) = (udp_target().await, udp_target().await);

    for (method, sk, uk) in CASES {
        let door = build_ss_door(method, sk, users(method, sk, uk), 256);
        let relay = start_ss_relay(door).await;
        let pass = client_pass(sk, uk);
        let socks_port = free_port();
        let cfg = format!(
            r#"{{"log":{{"loglevel":"warning"}},
            "inbounds":[{{"listen":"127.0.0.1","port":{socks_port},"protocol":"socks","settings":{{"udp":true}}}}],
            "outbounds":[{{"sendThrough":"127.0.0.1","protocol":"shadowsocks","settings":{{
              "address":"127.0.0.1","port":{},"method":"{method}","password":"{pass}"}}}}]}}"#,
            relay.port
        );
        let _xray = Proc::start_xray(&cfg);
        wait_tcp(socks_port).await;
        let label = format!("{method}(multi={})", sk.is_some());
        exercise_xray_client(&label, socks_port, &target, &udp1, &udp2).await;
    }
}

async fn start_bench_target() -> Dest {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let block = Arc::new(vec![0x5au8; 64 << 10]);
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let block = block.clone();
            tokio::spawn(async move {
                let _ = conn.set_nodelay(true);
                let Ok(cmd) = conn.read_u8().await else { return };
                let Ok(total) = conn.read_u64().await else { return };
                let mut left = total as usize;
                if cmd == b'D' {
                    while left > 0 {
                        let n = left.min(block.len());
                        if conn.write_all(&block[..n]).await.is_err() {
                            return;
                        }
                        left -= n;
                    }
                    let _ = conn.shutdown().await;
                } else if cmd == b'U' {
                    let mut buf = vec![0u8; 64 << 10];
                    while left > 0 {
                        let Ok(n) = conn.read(&mut buf).await else { return };
                        if n == 0 {
                            return;
                        }
                        left = left.saturating_sub(n);
                    }
                    let _ = conn.write_all(b"!").await;
                }
            });
        }
    });
    addr.into()
}

async fn measure_throughput(line: &dyn Line, target: &Dest, total: usize) -> (f64, f64) {
    let t0 = Instant::now();
    let mut dl = within(line.open(target)).await.unwrap();
    dl.write_all(b"D").await.unwrap();
    dl.write_u64(total as u64).await.unwrap();
    dl.flush().await.unwrap();
    let mut buf = vec![0u8; 64 << 10];
    let mut got = 0usize;
    while got < total {
        let n = dl.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        got += n;
    }
    assert_eq!(got, total);
    let dl_mbs = (total as f64 / (1024.0 * 1024.0)) / t0.elapsed().as_secs_f64();

    let block = vec![0x5au8; 64 << 10];
    let t1 = Instant::now();
    let mut ul = within(line.open(target)).await.unwrap();
    ul.write_all(b"U").await.unwrap();
    ul.write_u64(total as u64).await.unwrap();
    let mut left = total;
    while left > 0 {
        let n = left.min(block.len());
        ul.write_all(&block[..n]).await.unwrap();
        left -= n;
    }
    ul.flush().await.unwrap();
    assert_eq!(ul.read_u8().await.unwrap(), b'!');
    let ul_mbs = (total as f64 / (1024.0 * 1024.0)) / t1.elapsed().as_secs_f64();
    (dl_mbs, ul_mbs)
}

async fn start_fast_tcp_relay(door: Arc<dyn Door>) -> SsRelay {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<crate::Arrival>(128);
    let tcp_task = tokio::spawn(async move {
        while let Ok((conn, from)) = listener.accept().await {
            let (d, i) = (door.clone(), tx.clone());
            tokio::spawn(async move { d.tcp(conn, from, i).await });
        }
    });
    let pump = tokio::spawn(async move {
        while let Some(crate::Arrival::Stream { seat, to, mut stream, .. }) = rx.recv().await {
            tokio::spawn(async move {
                let _seat = seat;
                if let Ok(mut dst) = TcpStream::connect((Ipv4Addr::LOCALHOST, to.port)).await {
                    let _ = dst.set_nodelay(true);
                    let _ = tokio::io::copy_bidirectional_with_sizes(
                        &mut stream,
                        &mut dst,
                        65_536,
                        65_536,
                    )
                    .await;
                }
            });
        }
    });
    SsRelay { port, tasks: vec![tcp_task, pump] }
}

/// 吞吐（对比官方 xray 服务端）与 1 万条空闲连接内存量测。
/// 按需运行：`cargo test -p serve ss::tests::perf_and_10k_idle -- --ignored --nocapture`
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn perf_and_10k_idle() {
    let target = start_bench_target().await;
    let total = 256usize << 20;

    for (method, sk, uk) in [
        ("2022-blake3-aes-128-gcm", None, K16_U1),
        ("2022-blake3-aes-256-gcm", Some(K32_SRV), K32_U1),
        ("2022-blake3-chacha20-poly1305", None, K32_U1),
    ] {
        let door = build_ss_door(method, sk, vec![("u1", uk)], 64);
        let relay = start_fast_tcp_relay(door).await;
        let pass = client_pass(sk, uk);
        let line_cfg = format!("method = \"{method}\"\npassword = \"{pass}\"\n");
        let our_line = build_client_line("ss", relay.port, &line_cfg, &[]);
        let (our_dl, our_ul) = measure_throughput(&*our_line, &target, total).await;
        drop(relay);

        let xray_port = free_port();
        let xray_settings = match sk {
            Some(s) => format!(
                r#"{{"method":"{method}","password":"{s}","network":"tcp,udp","clients":[{{"password":"{uk}","email":"u@t"}}]}}"#
            ),
            None => format!(r#"{{"method":"{method}","password":"{uk}","network":"tcp,udp"}}"#),
        };
        let xray_cfg = format!(
            r#"{{"log":{{"loglevel":"warning"}},
            "inbounds":[{{"listen":"127.0.0.1","port":{xray_port},"protocol":"shadowsocks","settings":{xray_settings}}}],
            "outbounds":[{{"sendThrough":"127.0.0.1","protocol":"freedom","settings":{{"finalRules":[{{"action":"allow"}}]}}}}]}}"#
        );
        let _xray = Proc::start_xray(&xray_cfg);
        wait_tcp(xray_port).await;
        let xray_line = build_client_line("ss", xray_port, &line_cfg, &[]);
        let (x_dl, x_ul) = measure_throughput(&*xray_line, &target, total).await;
        println!(
            "PERF {method} (multi={}): ours dl={our_dl:.1} ul={our_ul:.1} MB/s | xray dl={x_dl:.1} ul={x_ul:.1} MB/s",
            sk.is_some()
        );
    }

    measure_idle_10k_ss().await;
}

fn spawn_rss_meter() -> std::process::Child {
    let pid = std::process::id();
    let script = format!(
        "import subprocess,sys\nfor _ in sys.stdin:\n print(subprocess.check_output(['ps','-o','rss=','-p','{pid}']).decode().strip(),flush=True)\n"
    );
    std::process::Command::new("python3")
        .args(["-u", "-c", &script])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap()
}

fn read_rss_kib(child: &mut std::process::Child) -> usize {
    use std::io::{BufRead, BufReader, Write};
    let stdin = child.stdin.as_mut().unwrap();
    stdin.write_all(b"\n").unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.as_mut().unwrap()).read_line(&mut line).unwrap();
    line.trim().parse().unwrap_or(0)
}

async fn measure_idle_10k_ss() {
    let mut meter = spawn_rss_meter();
    let count = 10_000usize;
    let door =
        build_ss_door("2022-blake3-aes-128-gcm", Some(K16_SRV), vec![("u1", K16_U1)], count + 100);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    let accept_task = tokio::spawn(async move {
        while let Ok((conn, from)) = listener.accept().await {
            let (d, t) = (door.clone(), tx.clone());
            tokio::spawn(async move { d.tcp(conn, from, t).await });
        }
    });

    let keys = line::parts::ss::crypto::Keys::parse(
        line::parts::ss::crypto::Method::Blake3Aes128Gcm,
        &format!("{K16_SRV}:{K16_U1}"),
    )
    .unwrap();
    let (dst, now) =
        (Dest::new(Host::V4(Ipv4Addr::LOCALHOST), 80), super::Clock::system().unix_secs());
    let before = read_rss_kib(&mut meter);
    let (mut server_held, mut clients, mut req_buf, mut opened) =
        (Vec::with_capacity(count), Vec::with_capacity(count), vec![0u8; 2048], 0usize);
    for i in 0..count {
        let Ok(mut c) = TcpStream::connect(addr).await else { break };
        let mut salt = [0u8; 16];
        salt[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let (_, w, _) = line::parts::ss::frame::TcpEncoder::start_request(
            &keys,
            &salt,
            &dst,
            b"a",
            now,
            &mut req_buf,
        )
        .unwrap();
        c.write_all(&req_buf[..w]).await.unwrap();
        let crate::Arrival::Stream { seat, mut stream, .. } = rx.recv().await.unwrap() else {
            panic!()
        };
        let (mut b, mut r) = ([0u8; 1], [0u8; 128]);
        stream.read_exact(&mut b).await.unwrap();
        stream.write_all(b"b").await.unwrap();
        stream.flush().await.unwrap();
        let _ = c.read(&mut r).await.unwrap();
        server_held.push((seat, stream));
        clients.push(c);
        opened += 1;
    }
    pool::trim();
    let after = read_rss_kib(&mut meter);
    let _ = (meter.kill(), meter.wait());
    let delta_kb = after.saturating_sub(before);
    println!(
        "IDLE {opened} SS CONNS (含双端套接字): before={before}KB after={after}KB delta={delta_kb}KB (~{:.2} KB/pair), pool_lent={}, stream_size={}B",
        delta_kb as f64 / opened.max(1) as f64,
        pool::lent(),
        std::mem::size_of::<super::stream::SsServerStream>()
    );
    drop((clients, server_held));
    accept_task.abort();
}
