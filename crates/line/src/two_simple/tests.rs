//! 和官方 `.tools/bin/2simple` 服务端对端实测：基本功能、百条并发、双向大文件分路、
//! 断线重启恢复、密码与证书拒绝、本机吞吐与千条空闲隧道内存打印。

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use boring::ssl::{AlpnError, SslAcceptor, SslFiletype, SslMethod};
use boring::x509::X509;
use hello::{CertError, HelloError};
use model::{Dest, Host};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use super::h2_conn::Timing;
use super::make;
use super::multi::{DOWN_SPLITS, UP_SPLITS};
use crate::testing::{
    NAME, cert, exercise, free_port, line, open, pattern, target, tool, wait_tcp, within,
};
use crate::{BoxFuture, Dial, Line, LineError, Parts};

const PASS: &str = "0123456789abcdef";

/// 运行中的官方 `2simple` 服务端，丢掉即停并清理临时目录。
struct TwoSimpleServer {
    child: Child,
    dir: PathBuf,
}

impl Drop for TwoSimpleServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl TwoSimpleServer {
    async fn start(port: u16, name: &str, cert_name: &str, password: &str) -> Self {
        let id = format!("mynthe-2simple-{}-{}", std::process::id(), free_port());
        let dir = std::env::temp_dir().join(id);
        std::fs::create_dir_all(&dir).unwrap();
        // `TS_TEST_CA` 需要 DER 格式的根证书。
        let root_pem = std::fs::read(cert("root.pem")).unwrap();
        let root_der = X509::from_pem(&root_pem).unwrap().to_der().unwrap();
        let ca_path = dir.join("ca.der");
        std::fs::write(&ca_path, &root_der).unwrap();

        let pem = cert(&format!("{cert_name}.pem"));
        let key = cert(&format!("{cert_name}.key"));
        let log = || {
            if std::env::var_os("SERVER_LOG").is_some() { Stdio::inherit() } else { Stdio::null() }
        };
        let child = Command::new(tool("2simple"))
            .args([
                "server",
                "-listen",
                &format!("127.0.0.1:{port}"),
                "-name",
                name,
                "-cert",
                &pem,
                "-key",
                &key,
                "-udp=false",
                "-allow",
                "*",
            ])
            .env("TS_PASSWORD", password)
            .env("TS_TEST_CA", &ca_path)
            .current_dir(&dir)
            .stdout(log())
            .stderr(log())
            .spawn()
            .unwrap();
        wait_tcp(port).await;
        Self { child, dir }
    }

    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn settings(password: &str, name: &str) -> String {
    format!("password = \"{password}\"\nname = \"{name}\"\n")
}

async fn echo(line: &dyn Line, dest: &Dest, word: &[u8]) {
    let mut s = open(line, dest).await;
    s.write_all(b"E").await.unwrap();
    s.write_all(word).await.unwrap();
    s.flush().await.unwrap();
    let mut back = vec![0; word.len()];
    within(s.read_exact(&mut back)).await.unwrap();
    assert_eq!(back, word);
}

#[tokio::test]
async fn everything_works_against_official_server() {
    let port = free_port();
    let _srv = TwoSimpleServer::start(port, NAME, "good", PASS).await;
    let line = line("2simple", port, &settings(PASS, NAME));
    exercise(&*line).await;

    // 单独验证首帧真 TLS ClientHello 触发字典压缩并由官方服务端原样解压回传。
    let dest = target().await;
    let root = std::fs::read(cert("root.pem")).unwrap();
    let hello = hello::Hello::load(Some(root)).unwrap();
    let mut sample = b"E".to_vec();
    sample.extend_from_slice(&hello.sample(NAME).unwrap());
    let mut s = open(&*line, &dest).await;
    s.write_all(&sample).await.unwrap();
    s.flush().await.unwrap();
    let mut back = vec![0; sample.len() - 1];
    within(s.read_exact(&mut back)).await.unwrap();
    assert_eq!(back, &sample[1..]);

    line.close();
    assert!(matches!(line.open(&dest).await, Err(LineError::Closed)));
}

#[tokio::test(flavor = "multi_thread")]
async fn one_hundred_concurrent_tunnels() {
    let port = free_port();
    let _srv = TwoSimpleServer::start(port, NAME, "good", PASS).await;
    let line = line("2simple", port, &settings(PASS, NAME));
    let dest = target().await;
    let tasks: Vec<_> = (0..100usize)
        .map(|i| {
            let (line, dest) = (line.clone(), dest.clone());
            tokio::spawn(async move {
                let data: Vec<u8> = (0..(i + 1) * 37).map(|k| pattern(i * 13 + k)).collect();
                echo(&*line, &dest, &data).await;
            })
        })
        .collect();
    for t in tasks {
        t.await.unwrap();
    }
}

/// 每条 TCP 连接双向限速的拨号口，用来在本机真实触发客户端与官方服务端的双向分路。
struct ThrottledDial {
    bytes_per_sec: usize,
    /// 上行单独限得更慢，好让要发的一直积着。
    slow_up: Option<usize>,
    dialed: Arc<AtomicUsize>,
    notify: Arc<Notify>,
}

impl Dial for ThrottledDial {
    fn tcp<'a>(&'a self, to: &'a Dest) -> BoxFuture<'a, io::Result<TcpStream>> {
        let (rate, slow_up) = (self.bytes_per_sec, self.slow_up);
        let dialed = self.dialed.clone();
        let notify = self.notify.clone();
        Box::pin(async move {
            let ip = to.host.ip().ok_or_else(|| io::Error::other("只用 IP"))?;
            let remote = TcpStream::connect((ip, to.port)).await?;
            remote.set_nodelay(true)?;
            dialed.fetch_add(1, Ordering::SeqCst);
            notify.notify_waiters();

            let (near, far) = (TcpSocket::new_v4()?, TcpSocket::new_v4()?);
            // 系统的缓冲会自己变大，几兆内容一下子就“发完”了，看不出慢。限速时设小。
            if rate < 10_000_000 {
                near.set_send_buffer_size(16 << 10)?;
                far.set_recv_buffer_size(16 << 10)?;
            }
            far.bind((Ipv4Addr::LOCALHOST, 0).into())?;
            let listener = far.listen(1)?;
            let client = near.connect(listener.local_addr()?).await?;
            client.set_nodelay(true)?;
            let (local, _) = listener.accept().await?;
            local.set_nodelay(true)?;

            let (lr, lw) = local.into_split();
            let (rr, rw) = remote.into_split();
            tokio::spawn(pace_copy(lr, rw, slow_up.unwrap_or(rate)));
            tokio::spawn(pace_copy(rr, lw, rate));
            Ok(client)
        })
    }

    fn resolve<'a>(&'a self, host: &'a Host) -> BoxFuture<'a, io::Result<IpAddr>> {
        Box::pin(async move { host.ip().ok_or_else(|| io::Error::other("只用 IP")) })
    }

    fn udp(&self, _to: SocketAddr) -> io::Result<UdpSocket> {
        Err(io::Error::other("不用 UDP"))
    }
}

async fn pace_copy(
    mut r: impl tokio::io::AsyncRead + Unpin,
    mut w: impl tokio::io::AsyncWrite + Unpin,
    bytes_per_sec: usize,
) {
    let mut buf = vec![0u8; 16 << 10];
    let start = Instant::now();
    let mut total = 0usize;
    while let Ok(n) = r.read(&mut buf).await {
        if n == 0 {
            let _ = w.shutdown().await;
            break;
        }
        total += n;
        let want = Duration::from_secs_f64((total as f64) / (bytes_per_sec as f64));
        if let Some(wait) = want.checked_sub(start.elapsed()) {
            sleep(wait).await;
        }
        if w.write_all(&buf[..n]).await.is_err() {
            break;
        }
    }
}

/// 双向全双工目标：一边连续发 `down_total` 字节，一边收并核对 `up_total` 字节。都对了任务才正常结束。
async fn duplex_target(down_total: usize, up_total: usize) -> (Dest, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let all = tokio::spawn(async move {
        if let Ok((conn, _)) = listener.accept().await {
            let (mut r, mut w) = conn.into_split();
            let send = tokio::spawn(async move {
                let mut at = 0;
                while at < down_total {
                    let n = (down_total - at).min(32 << 10);
                    let block: Vec<u8> = (at..at + n).map(pattern).collect();
                    w.write_all(&block).await.unwrap();
                    at += n;
                }
                w.shutdown().await.unwrap();
            });
            let recv = tokio::spawn(async move {
                let mut at = 0;
                let mut buf = vec![0u8; 32 << 10];
                while at < up_total {
                    let n = r.read(&mut buf).await.unwrap();
                    assert!(n > 0, "上行提前断在 {at}/{up_total}");
                    let wrong = (0..n).find(|&i| buf[i] != pattern(at + i) ^ 0x55);
                    assert!(
                        wrong.is_none(),
                        "上行内容不对：这次读到 {at} 起的 {n} 个，第 {wrong:?} 个错，开头是 {:02x?}",
                        &buf[..n.min(32)]
                    );
                    at += n;
                }
            });
            let (a, b) = tokio::join!(send, recv);
            a.unwrap();
            b.unwrap();
        }
    });
    (addr.into(), all)
}

/// 每条连接都限速，两头同时传，内容逐字节核对。返回一共拨了几条连接。
async fn both_ways(slow_up: Option<usize>, up_size: usize, down_size: usize) -> usize {
    let port = free_port();
    let _srv = TwoSimpleServer::start(port, NAME, "good", PASS).await;
    let dialed = Arc::new(AtomicUsize::new(0));
    let root = std::fs::read(cert("root.pem")).unwrap();
    let line = crate::build(Parts {
        kind: "2simple".into(),
        server: Dest::new(Host::V4(Ipv4Addr::LOCALHOST), port),
        settings: toml::from_str(&settings(PASS, NAME)).unwrap(),
        dial: Arc::new(ThrottledDial {
            bytes_per_sec: 1_500_000,
            slow_up,
            dialed: dialed.clone(),
            notify: Arc::new(Notify::new()),
        }),
        hello: Arc::new(hello::Hello::load(Some(root)).unwrap()),
    })
    .unwrap();
    let (dest, all) = duplex_target(down_size, up_size).await;
    let (mut r, mut w) = tokio::io::split(open(&*line, &dest).await);

    let up = async move {
        let mut at = 0;
        while at < up_size {
            let n = (up_size - at).min(32 << 10);
            let block: Vec<u8> = (at..at + n).map(|i| pattern(i) ^ 0x55).collect();
            w.write_all(&block).await.unwrap();
            at += n;
        }
        w.shutdown().await.unwrap();
    };
    let down = async move {
        let mut back = Vec::with_capacity(down_size);
        r.read_to_end(&mut back).await.unwrap();
        assert_eq!(back.len(), down_size);
        assert!(back.iter().enumerate().all(|(i, &b)| b == pattern(i)), "下行内容不对");
    };
    let (_, _, all) = timeout(Duration::from_secs(30), async { tokio::join!(up, down, all) })
        .await
        .expect("双向大文件传输超时");
    all.unwrap();
    line.close();
    dialed.load(Ordering::SeqCst)
}

#[tokio::test(flavor = "multi_thread")]
async fn large_bidirectional_triggers_multipath() {
    // 双向各传 8 MiB 会同时触发上行和官方服务端的下行分路。
    let up_before = UP_SPLITS.load(Ordering::Relaxed);
    let down_before = DOWN_SPLITS.load(Ordering::Relaxed);
    let count = both_ways(None, 8 << 20, 8 << 20).await;
    assert!(count >= 4, "没有拉起多条分路辅助连接（只建了 {count} 条 TCP）");
    assert!(UP_SPLITS.load(Ordering::Relaxed) > up_before, "上行未触发分路");
    assert!(DOWN_SPLITS.load(Ordering::Relaxed) > down_before, "下行未触发分路");
}

/// 上行很慢、总积着没发完的半帧时，下行开始分路：积着的那一点一个字节也不许丢。
#[tokio::test(flavor = "multi_thread")]
async fn splitting_the_download_keeps_what_is_still_to_be_sent() {
    // 什么时候分路由服务端定，几乎每次都会分。偶尔没分，一样不许丢。
    both_ways(Some(100_000), 600_000, 6 << 20).await;
}

#[tokio::test]
async fn server_restart_recovers_within_15_seconds() {
    let port = free_port();
    let mut srv = TwoSimpleServer::start(port, NAME, "good", PASS).await;
    let line = line("2simple", port, &settings(PASS, NAME));
    let dest = target().await;
    echo(&*line, &dest, b"before").await;

    // 正在打开的隧道在中途被杀掉服务端，读端必须报错（意外中断），不能当成正常 EOF。
    let mut mid = open(&*line, &dest).await;
    mid.write_all(b"Ex").await.unwrap();
    mid.flush().await.unwrap();
    assert_eq!(within(mid.read_u8()).await.unwrap(), b'x');
    srv.kill();
    assert!(within(mid.read_u8()).await.is_err(), "意外中断被当成了正常结束");
    drop(mid);

    let start = Instant::now();
    let _srv2 = TwoSimpleServer::start(port, NAME, "good", PASS).await;
    // 15 秒内必须自动发现旧连接已死并切到新服务端。
    loop {
        if let Ok(mut s) = line.open(&dest).await
            && s.write_all(b"Eafter").await.is_ok()
            && s.flush().await.is_ok()
        {
            let mut back = [0u8; 5];
            if timeout(Duration::from_secs(3), s.read_exact(&mut back))
                .await
                .is_ok_and(|r| r.is_ok())
                && &back == b"after"
            {
                break;
            }
        }
        assert!(start.elapsed() < Duration::from_secs(15), "重启后 15 秒内没恢复");
        sleep(Duration::from_millis(50)).await;
    }
    assert!(start.elapsed() < Duration::from_secs(15));
    line.close();
}

#[tokio::test]
async fn wrong_password_and_bad_certs_are_refused() {
    let dest = target().await;

    // 1. 密码错：真实服务端返回 404，客户端报 Auth。
    let port = free_port();
    let _srv = TwoSimpleServer::start(port, NAME, "good", PASS).await;
    let wrong = line("2simple", port, &settings("wrong-password-16", NAME));
    let mut s = open(&*wrong, &dest).await;
    s.write_all(b"Ehi").await.unwrap();
    let err = within(s.read_u8()).await.unwrap_err();
    let err = err.into_inner().unwrap().downcast::<LineError>().unwrap();
    assert!(matches!(*err, LineError::Auth), "期望 Auth，实际 {err}");

    // 2. 真实服务端用 other.example 证书，客户端要求 test.example：必须拒绝。
    let port2 = free_port();
    let _srv2 = TwoSimpleServer::start(port2, "other.example", "other", PASS).await;
    let mismatch = line("2simple", port2, &settings(PASS, NAME));
    let err = within(mismatch.open(&dest)).await.err().unwrap();
    assert!(matches!(err, LineError::Hello(HelloError::Cert(CertError::WrongName))), "{err}");

    // 3. 证书过期、域名不符、自签：用 TLS 服务端发对应证书，3 条并发都拿到真实原因。
    for (name, expected) in [
        ("expired", CertError::Expired),
        ("other", CertError::WrongName),
        ("self", CertError::Untrusted),
    ] {
        let mut tls = SslAcceptor::mozilla_modern(SslMethod::tls()).unwrap();
        tls.set_certificate_chain_file(cert(&format!("{name}.pem"))).unwrap();
        tls.set_private_key_file(cert(&format!("{name}.key")), SslFiletype::PEM).unwrap();
        tls.set_alpn_select_callback(|_, offered| {
            boring::ssl::select_next_proto(b"\x02h2", offered).ok_or(AlpnError::NOACK)
        });
        let acceptor = tls.build();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            for _ in 0..3 {
                if let Ok((tcp, _)) = listener.accept().await {
                    let a = acceptor.clone();
                    tokio::spawn(async move {
                        let _ = tokio_boring::accept(&a, tcp).await;
                    });
                }
            }
        });
        let l = line("2simple", p, &settings(PASS, NAME));
        let (a, b, c) = tokio::join!(l.open(&dest), l.open(&dest), l.open(&dest));
        for res in [a, b, c] {
            let err = res.err().unwrap();
            let LineError::Hello(HelloError::Cert(why)) = err else { panic!("{name}: {err}") };
            assert_eq!(why, expected);
        }
    }
}

fn rss_kib() -> Option<usize> {
    let out = Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()?;
    String::from_utf8(out.stdout).ok()?.trim().parse().ok()
}

async fn wait_dials(dialed: &AtomicUsize, notify: &Notify, want: usize) {
    loop {
        let fut = notify.notified();
        tokio::pin!(fut);
        fut.as_mut().enable();
        if dialed.load(Ordering::SeqCst) >= want {
            return;
        }
        fut.await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pool_prewarms_second_and_rotates_after_quota() {
    let port = free_port();
    let _srv = TwoSimpleServer::start(port, NAME, "good", PASS).await;
    let dialed = Arc::new(AtomicUsize::new(0));
    let notify = Arc::new(Notify::new());
    let root = std::fs::read(cert("root.pem")).unwrap();
    // min_age 设为 0，让连接一到十几个请求上限就立刻换新，不靠睡眠碰运气。
    let timing = Timing { min_age: Duration::ZERO, ..Timing::default() };
    let line = make(
        Parts {
            kind: "2simple".into(),
            server: Dest::new(Host::V4(Ipv4Addr::LOCALHOST), port),
            settings: toml::from_str(&settings(PASS, NAME)).unwrap(),
            dial: Arc::new(ThrottledDial {
                bytes_per_sec: 100_000_000,
                slow_up: None,
                dialed: dialed.clone(),
                notify: notify.clone(),
            }),
            hello: Arc::new(hello::Hello::load(Some(root)).unwrap()),
        },
        timing,
    )
    .unwrap();
    let dest = target().await;
    // 前 5 次请求内必须提前备好第二条连接；连做 25 次必须接满换新并备好第三条。
    for i in 0..25usize {
        echo(&line, &dest, format!("r{i}").as_bytes()).await;
        if i == 4 {
            within(wait_dials(&dialed, &notify, 2)).await;
        }
    }
    within(wait_dials(&dialed, &notify, 3)).await;
    line.close();
}

/// 轻量空闲目标：连上立刻回 1 字节，之后不占缓冲地保持连接打开。
async fn idle_ready_target() -> Dest {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = conn.write_all(b"!").await;
                let mut b = [0u8; 1];
                while conn.read(&mut b).await.is_ok_and(|n| n > 0) {}
            });
        }
    });
    addr.into()
}

#[tokio::test(flavor = "multi_thread")]
async fn benchmark_throughput_and_thousand_idle_tunnels() {
    let port = free_port();
    let _srv = TwoSimpleServer::start(port, NAME, "good", PASS).await;
    let line = line("2simple", port, &settings(PASS, NAME));

    // 1. 先量一千条空闲隧道内存占用（分批并发建立，每条确认收到目标 1 字节后进入空闲）。
    let idle_dest = idle_ready_target().await;
    let before = rss_kib().unwrap_or(0);
    let mut tunnels = Vec::with_capacity(1000);
    for _ in 0..20 {
        let batch: Vec<_> = (0..50)
            .map(|_| {
                let (line, dest) = (line.clone(), idle_dest.clone());
                tokio::spawn(async move {
                    let mut t = open(&*line, &dest).await;
                    t.flush().await.unwrap();
                    assert_eq!(within(t.read_u8()).await.unwrap(), b'!');
                    t
                })
            })
            .collect();
        for task in batch {
            tunnels.push(task.await.unwrap());
        }
    }
    let after = rss_kib().unwrap_or(0);
    let delta_kib = after.saturating_sub(before);
    drop(tunnels);
    line.close();

    // 2. 用干净的新连接量单条隧道本机吞吐（64 MiB），避免和上面 1000 条拆连接撞在一起。
    let line2 = crate::testing::line("2simple", port, &settings(PASS, NAME));
    let dest = target().await;
    let total = 64usize << 20;
    let mut s = open(&*line2, &dest).await;
    let t0 = Instant::now();
    s.write_all(b"D").await.unwrap();
    s.write_u64(total as u64).await.unwrap();
    s.flush().await.unwrap();
    let mut got = 0usize;
    let mut buf = vec![0u8; 64 << 10];
    while got < total {
        let n = within(s.read(&mut buf)).await.unwrap();
        assert!(n > 0);
        got += n;
    }
    let elapsed = t0.elapsed().as_secs_f64();
    let mbps = (total as f64) / (1024.0 * 1024.0) / elapsed;
    drop(s);
    line2.close();

    eprintln!(
        "2Simple 本机实测：单条吞吐 {mbps:.1} MB/s；1000 条空闲隧道 RSS 增量 {:.2} MB（约 {:.1} KB/条，总 RSS {:.1} MB）",
        delta_kib as f64 / 1024.0,
        delta_kib as f64 / 1000.0,
        after as f64 / 1024.0,
    );
}
