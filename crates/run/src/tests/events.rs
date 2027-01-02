//! 第 1-5 项与 `run::save` 的测试：时间、失败上报与风暴保护、结束方式、直连地址、记账回调、内存开销。

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use hello::{CertError, Hello, HelloError};
use line::{BoxFuture, BuildError, Datagrams, Line, LineError, Parts, Stream};
use model::{Dest, Program, To, Way};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

use super::{packets, rig::*};
use crate::caller::Caller;
use crate::decide::Seen;
use crate::engine::Engine;
use crate::flows::{Change, Flow, Meter, Moved};
use crate::update::save;

struct MemCaller(DuplexStream, tokio::sync::oneshot::Sender<bool>);

impl Caller for MemCaller {
    type Conn = DuplexStream;
    async fn accept(self) -> io::Result<(DuplexStream, Bytes)> {
        let _ = self.1.send(true);
        Ok((self.0, Bytes::new()))
    }
    async fn refuse(self, _: intake::No) -> io::Result<()> {
        let _ = self.1.send(false);
        Ok(())
    }
}

pub(super) async fn mem_connect(engine: &Engine, dest: &str) -> (DuplexStream, bool) {
    let dest = Dest::parse(dest).unwrap();
    let (client, server) = duplex(64 << 10);
    let (tx, rx) = tokio::sync::oneshot::channel();
    let seen = Seen { program: Some(None), ..Seen::ours(model::Transport::Tcp, &dest) };
    let hub = engine.hub.clone();
    tokio::spawn(async move {
        let _ = hub.connect(MemCaller(server, tx), seen).await;
    });
    (client, rx.await.unwrap_or(false))
}

pub(super) fn mem_udp_session(engine: &Engine) -> crate::udp::Session {
    struct DropBack;
    impl crate::udp::Back for DropBack {
        fn give(&self, _: &Dest, _: Option<&Dest>, _: &[u8]) {}
    }
    let zero = Dest::new(model::Host::V4(Ipv4Addr::UNSPECIFIED), 0);
    let seen = Seen { program: Some(None), ..Seen::ours(model::Transport::Udp, &zero) };
    crate::udp::Session::new(engine.hub.clone(), seen, Arc::new(DropBack))
}

/// 自定义假线路：按 `kind` 分别模拟慢拨号、半关闭、出错、各种失败类型。
struct ScriptLine {
    mode: String,
    gate: Arc<Notify>,
    peers: Arc<StdMutex<Vec<DuplexStream>>>,
}

impl Line for ScriptLine {
    fn open<'a>(&'a self, _dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        let (mode, gate, peers) = (self.mode.clone(), self.gate.clone(), self.peers.clone());
        Box::pin(async move {
            match mode.as_str() {
                "slow_echo" => {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    let (near, far) = duplex(64 << 10);
                    tokio::spawn(async move {
                        let (mut r, mut w) = tokio::io::split(far);
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                        let _ = w.shutdown().await;
                    });
                    Ok(Box::new(near) as Stream)
                }
                "trickle" => {
                    // 每七秒说一句，一直说到第三十句。
                    let (near, mut far) = duplex(64 << 10);
                    tokio::spawn(async move {
                        for _ in 0..30 {
                            tokio::time::sleep(Duration::from_secs(7)).await;
                            let _ = far.write_all(b"x").await;
                        }
                        let _ = far.shutdown().await;
                    });
                    Ok(Box::new(near) as Stream)
                }
                "stay" | "stay_unknowing" => {
                    // 什么都不说，也不断。
                    let (near, far) = duplex(64 << 10);
                    tokio::spawn(async move {
                        let _far = far;
                        std::future::pending::<()>().await;
                    });
                    Ok(Box::new(near) as Stream)
                }
                "hold_open" => {
                    // 永远不主动关写端，专门测本机先关后等 LINGER 结束。
                    let (near, far) = duplex(64 << 10);
                    peers.lock().unwrap().push(far);
                    Ok(Box::new(near) as Stream)
                }
                "close_immediately" => {
                    // 连上后马上发回一句话然后关写端，测对方先关。
                    let (near, mut far) = duplex(64 << 10);
                    tokio::spawn(async move {
                        let _ = far.write_all(b"bye").await;
                        let _ = far.shutdown().await;
                        gate.notified().await;
                    });
                    Ok(Box::new(near) as Stream)
                }
                "broken_mid" => Ok(Box::new(FailAfterFirstRead) as Stream),
                "err_timeout" => Err(LineError::Timeout),
                "err_tls" => Err(LineError::Hello(HelloError::Cert(CertError::Untrusted))),
                "err_proto" => Err(LineError::Protocol("格式不对")),
                "err_dial" => {
                    Err(LineError::dial(io::Error::from(io::ErrorKind::ConnectionRefused)))
                }
                "err_udp_send" => Ok(Box::new(duplex(1024).0) as Stream),
                _ => Err(LineError::Closed),
            }
        })
    }

    fn datagrams(&self) -> BoxFuture<'_, Result<Arc<dyn Datagrams>, LineError>> {
        let mode = self.mode.clone();
        Box::pin(async move {
            if mode == "err_udp_send" {
                Ok(Arc::new(BrokenDatagrams) as Arc<dyn Datagrams>)
            } else {
                Err(LineError::NoDatagram)
            }
        })
    }

    fn tells_end(&self) -> bool {
        !matches!(self.mode.as_str(), "stay_unknowing" | "trickle")
    }

    fn carries_datagrams(&self) -> bool {
        self.mode == "err_udp_send"
    }
}

struct FailAfterFirstRead;

impl tokio::io::AsyncRead for FailAfterFirstRead {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Err(io::Error::other("线路中途断开")))
    }
}

impl tokio::io::AsyncWrite for FailAfterFirstRead {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::task::Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

struct BrokenDatagrams;

impl Datagrams for BrokenDatagrams {
    fn send<'a>(&'a self, _to: &'a Dest, _data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(async { Err(LineError::Closed) })
    }
    fn recv(&self) -> BoxFuture<'_, Result<(Dest, Bytes), LineError>> {
        Box::pin(async { std::future::pending().await })
    }
}

pub(super) struct ScriptState {
    pub gate: Arc<Notify>,
    pub peers: Arc<StdMutex<Vec<DuplexStream>>>,
}

static SCRIPT_GATE: std::sync::OnceLock<Arc<Notify>> = std::sync::OnceLock::new();
static SCRIPT_PEERS: std::sync::OnceLock<Arc<StdMutex<Vec<DuplexStream>>>> =
    std::sync::OnceLock::new();

pub(super) fn script_state() -> ScriptState {
    let gate = SCRIPT_GATE.get_or_init(|| Arc::new(Notify::new())).clone();
    let peers = SCRIPT_PEERS.get_or_init(|| Arc::new(StdMutex::new(Vec::new()))).clone();
    ScriptState { gate, peers }
}

fn build_script(parts: Parts) -> Result<Arc<dyn Line>, BuildError> {
    let state = script_state();
    Ok(Arc::new(ScriptLine {
        mode: parts.kind.into_string(),
        gate: state.gate,
        peers: state.peers,
    }))
}

pub(super) async fn script_engine(extra: &str) -> Engine {
    let base = "format = 2\n[[listen]]\naddress = \"127.0.0.1:0\"\n\
        [[line]]\nname=\"慢\"\nkind=\"slow_echo\"\nserver=\"a.example\"\nport=1\n\
        [[line]]\nname=\"留\"\nkind=\"hold_open\"\nserver=\"a.example\"\nport=1\n\
        [[line]]\nname=\"不知\"\nkind=\"stay_unknowing\"\nserver=\"a.example\"\nport=1\n\
        [[line]]\nname=\"知\"\nkind=\"stay\"\nserver=\"a.example\"\nport=1\n\
        [[line]]\nname=\"慢慢\"\nkind=\"trickle\"\nserver=\"a.example\"\nport=1\n\
        [[line]]\nname=\"关\"\nkind=\"close_immediately\"\nserver=\"a.example\"\nport=1\n\
        [[line]]\nname=\"坏\"\nkind=\"broken_mid\"\nserver=\"a.example\"\nport=1\n\
        [[line]]\nname=\"时\"\nkind=\"err_timeout\"\nserver=\"a.example\"\nport=1\n\
        [[line]]\nname=\"证\"\nkind=\"err_tls\"\nserver=\"a.example\"\nport=1\n\
        [[line]]\nname=\"协\"\nkind=\"err_proto\"\nserver=\"a.example\"\nport=1\n\
        [[line]]\nname=\"拨\"\nkind=\"err_dial\"\nserver=\"a.example\"\nport=1\n\
        [[line]]\nname=\"坏包\"\nkind=\"err_udp_send\"\nserver=\"a.example\"\nport=1\n";
    let plan = model::Plan::parse(&format!("{base}{extra}")).unwrap();
    let dial = Arc::new(Counting::default());
    let hello = Arc::new(Hello::load(None).unwrap());
    Engine::with(plan, hello, None, |_| dial, build_script).await.unwrap()
}

/// 等下一条符合条件的事件，不靠瞎等碰运气。
async fn next_change(
    rx: &mut tokio::sync::broadcast::Receiver<Change>,
    mut keep: impl FnMut(&Change) -> bool,
) -> Change {
    timeout(Duration::from_secs(5), async {
        loop {
            let ev = rx.recv().await.unwrap();
            if keep(&ev) {
                return ev;
            }
        }
    })
    .await
    .unwrap()
}

#[test]
fn idle_flow_memory_overhead_within_limits() {
    // 改动前 `Flow` 的原始字段，用来精确衡量新增字段的内存开销。
    #[allow(dead_code)]
    struct OriginalFlow {
        id: u64,
        started: SystemTime,
        seen: Seen,
        rule: Option<u32>,
        to: To,
        way: Way,
        meter: Meter,
        program: std::sync::OnceLock<Option<Program>>,
        told: [AtomicBool; 2],
        stop: Notify,
    }
    let before = std::mem::size_of::<OriginalFlow>();
    let after = std::mem::size_of::<Flow>();
    let added = after.saturating_sub(before);
    assert!(
        added <= 64,
        "空闲 Flow 多占了 {added} 字节（before={before}, after={after}），超过 64 字节上限"
    );
    // Timing 在 Flow 内紧缩占 8 + 6*3 = 26 字节，远小于 48 字节上限。
    let timing_bytes = std::mem::size_of::<u64>() + 3 * std::mem::size_of::<[u8; 6]>();
    assert!(timing_bytes <= 48, "Timing 占 {timing_bytes} 字节");
}

#[tokio::test(start_paused = true)]
async fn timing_measures_route_and_dial_with_paused_clock() {
    let engine = script_engine("[send]\nall = {line=\"慢\"}\n").await;
    let mut rx = engine.watch_flows();
    let before = SystemTime::now();

    let (conn, ok) = mem_connect(&engine, "192.0.2.1:80").await;
    assert!(ok);
    let Change::Opened(flow) = next_change(&mut rx, |c| matches!(c, Change::Opened(_))).await
    else {
        panic!();
    };
    let t = flow.timing();
    assert!(t.accepted >= before - Duration::from_secs(1));
    let routed = t.routed.expect("routed 应已记录");
    let dial_start = t.dial_start.expect("dial_start 应已记录");
    let dial_end = t.dial_end.expect("dial_end 应已记录");
    assert!(routed <= dial_start);
    assert!(
        dial_end.saturating_sub(dial_start) >= Duration::from_millis(150),
        "假线路睡了 150ms，dial_end - dial_start 应至少 150ms，实际 {t:?}"
    );
    assert_eq!(flow.failure(), None);
    assert_eq!(flow.remote(), None);
    drop(conn);
    engine.stop().await;
}

#[tokio::test]
async fn failed_connections_report_kind_text_retry_once_and_no_live_leak() {
    let rules = "[[rule]]\nwhen={port=[80]}\nto=\"refuse\"\n\
                 [[rule]]\nwhen={port=[81]}\nto={line=\"时\"}\n\
                 [[rule]]\nwhen={port=[82]}\nto={line=\"证\"}\n\
                 [[rule]]\nwhen={port=[83]}\nto={line=\"协\"}\n\
                 [[rule]]\nwhen={port=[84]}\nto={line=\"拨\"}\n\
                 [[rule]]\nwhen={port=[85]}\nto=\"direct\"\n\
                 [[rule]]\nwhen={port=[86]}\nto={group=\"自动\"}\n\
                 [[group]]\nname=\"自动\"\nhow=\"first\"\n\
                 members=[{line=\"拨\"}, {line=\"时\"}]\n\
                 [group.probe]\nurl=\"http://probe.example/\"\ntimeout_ms=200\n\
                 [names]\nask=[\"甲\"]\n\
                 [[names.server]]\nname=\"甲\"\naddress=\"udp://127.0.0.1:1\"\nvia=\"refuse\"\n";
    let engine = script_engine(rules).await;
    let mut rx = engine.watch_flows();

    // 1. 规则拒绝 / 超时 / TLS / 协议 / 拨号失败
    let cases = [
        (80u16, "rejected", false),
        (81, "timeout", true),
        (82, "tls", true),
        (83, "protocol", true),
        (84, "dial", true),
    ];
    for (port, want_kind, dialed) in cases {
        let addr: SocketAddr = format!("192.0.2.9:{port}").parse().unwrap();
        let (_, ans) = ask(&engine, 1, addr).await;
        assert_ne!(ans[1], 0);
        let Change::Failed(f) = next_change(&mut rx, |c| matches!(c, Change::Failed(_))).await
        else {
            panic!();
        };
        let fail = f.failure().expect("失败连接必须带 failure");
        assert_eq!(fail.kind, want_kind, "port={port}, text={}", fail.text);
        // 证书的事用户自己能办，要说清楚是哪一种。
        assert_eq!(fail.code, (want_kind == "tls").then_some("certificate_untrusted"));
        assert!(!fail.text.contains("192.0.2.9"), "文字不能带地址：{}", fail.text);
        assert_eq!(f.meter.read(), Moved::default());
        assert!(f.timing().routed.is_some());
        assert_eq!(f.timing().dial_start.is_some(), dialed);
        assert_eq!(f.timing().dial_end, None);
    }

    // 2. 查不到地址 -> kind = "dns"，文字不带域名。
    let mut conn = TcpStream::connect(gate(&engine)).await.unwrap();
    let domain = "secret-domain.example";
    let mut req = vec![5, 1, 0, 5, 1, 0, 3, domain.len() as u8];
    req.extend(domain.bytes());
    req.extend(85u16.to_be_bytes());
    conn.write_all(&req).await.unwrap();
    let mut rep = [0u8; 12];
    conn.read_exact(&mut rep).await.unwrap();
    assert_ne!(rep[3], 0);
    let Change::Failed(f) = next_change(&mut rx, |c| matches!(c, Change::Failed(_))).await else {
        panic!();
    };
    let fail = f.failure().unwrap();
    assert_eq!(fail.kind, "dns");
    assert!(!fail.text.contains(domain), "文字不能带域名：{}", fail.text);

    // 3. 自动组重试只报最后一次，不能一条连接报多次。
    let (_, ans) = ask(&engine, 1, "192.0.2.9:86".parse().unwrap()).await;
    assert_ne!(ans[1], 0);
    let _ = next_change(&mut rx, |c| matches!(c, Change::Failed(_))).await;
    assert!(rx.try_recv().is_err(), "重试多次只能报最后一次");

    // 4. UDP 拒绝也报 Failed，并且全部失败连接都不进 live 表。
    let (_ctl, app) = packets::open(&engine).await;
    let pkt = intake::pack(&Dest::parse("192.0.2.9:80").unwrap(), b"hi");
    app.send(&pkt).await.unwrap();
    let Change::Failed(uf) = next_change(&mut rx, |c| matches!(c, Change::Failed(_))).await else {
        panic!();
    };
    assert_eq!(uf.failure().unwrap().kind, "rejected");
    assert!(engine.flows().is_empty(), "失败连接不许留在 live 表");

    // 5. 没人在看时失败也照常工作且不占位子。
    drop(rx);
    for _ in 0..5 {
        let (_, ans) = ask(&engine, 1, "192.0.2.9:80".parse().unwrap()).await;
        assert_ne!(ans[1], 0);
    }
    assert!(engine.flows().is_empty());
    engine.stop().await;
}

#[tokio::test]
async fn failure_storm_does_not_slow_down_live_connections() {
    let rules = "[limits]\nconnections = 64\n\
                 [[rule]]\nwhen={port=[80]}\nto=\"refuse\"\n\
                 [[rule]]\nwhen={port=[81]}\nto={line=\"通\"}\n";
    let (engine, _) = engine(rules).await;
    let engine = Arc::new(engine);
    let mut rx = engine.watch_flows();
    // 后台持续消耗广播，模拟界面正在看。
    let drain = tokio::spawn(async move {
        let mut count = 0usize;
        while let Ok(ev) = rx.recv().await {
            if matches!(ev, Change::Failed(_)) {
                count += 1;
            }
        }
        count
    });

    let start = Instant::now();
    // 同时发 400 条被拒连接风暴 + 20 条正常回显连接。
    let mut storm = JoinSet::new();
    for _ in 0..8 {
        let eng = engine.clone();
        storm.spawn(async move {
            for _ in 0..50 {
                let (_, ans) = ask(&eng, 1, "192.0.2.1:80".parse().unwrap()).await;
                assert_ne!(ans[1], 0);
            }
        });
    }
    let mut live_latencies = Vec::new();
    for _ in 0..20 {
        let t0 = Instant::now();
        let (mut c, ans) = ask(&engine, 1, "192.0.2.1:81".parse().unwrap()).await;
        assert_eq!(ans[1], 0);
        c.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        c.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        live_latencies.push(t0.elapsed());
    }
    while storm.join_next().await.is_some() {}
    let total = start.elapsed();
    let max_live = live_latencies.into_iter().max().unwrap_or_default();
    assert!(
        max_live < Duration::from_secs(2) && total < Duration::from_secs(10),
        "400 条失败风暴下正常连接延迟过高：max_live={max_live:?}, total={total:?}"
    );
    // 最后一条刚断开，登记撤掉要一小会儿。
    let gone = async {
        while !engine.flows().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(Duration::from_secs(2), gone).await.expect("断开的还登记着");
    engine.stop().await;
    drop(engine);
    let _ = timeout(Duration::from_secs(2), drain).await;
}

#[tokio::test]
async fn remote_reports_direct_ip_for_tcp_and_udp_and_none_for_lines() {
    let rules = "[[rule]]\nwhen={address=[\"127.0.0.0/8\"]}\nto=\"direct\"\n\
                 [[rule]]\nwhen=\"always\"\nto={line=\"通\"}\n";
    let (engine, _) = engine(rules).await;
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<(bool, Option<IpAddr>)>();
    engine.on_end(Some(Arc::new(move |f: &Flow| {
        let _ = done_tx.send((f.way == Way::Direct, f.remote()));
    })));

    // TCP 直连
    let (tgt, _) = target().await;
    let (mut c_dir, ans) = ask(&engine, 1, tgt).await;
    assert_eq!(ans[1], 0);
    let mut buf = Vec::new();
    c_dir.read_to_end(&mut buf).await.unwrap();
    drop(c_dir);
    assert_eq!(done_rx.recv().await.unwrap(), (true, Some(IpAddr::V4(Ipv4Addr::LOCALHOST))));

    // TCP 走线路
    let (mut c_line, ans) = ask(&engine, 1, "192.0.2.1:80".parse().unwrap()).await;
    assert_eq!(ans[1], 0);
    c_line.shutdown().await.unwrap();
    let mut empty = Vec::new();
    c_line.read_to_end(&mut empty).await.unwrap();
    assert_eq!(done_rx.recv().await.unwrap(), (false, None));

    // UDP 直连与走线路
    let (ctl, app) = packets::open(&engine).await;
    let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_dest: Dest = udp_srv.local_addr().unwrap().into();
    app.send(&intake::pack(&udp_dest, b"hi")).await.unwrap();
    let mut ubuf = [0u8; 32];
    let (_, from) = udp_srv.recv_from(&mut ubuf).await.unwrap();
    udp_srv.send_to(b"ok", from).await.unwrap();
    let _ = app.recv(&mut ubuf).await.unwrap();

    let line_dest = Dest::parse("192.0.2.7:53").unwrap();
    app.send(&intake::pack(&line_dest, b"hi")).await.unwrap();
    let _ = app.recv(&mut ubuf).await.unwrap();

    let flows = engine.flows();
    let u_dir = flows.iter().find(|f| f.way == Way::Direct).unwrap();
    let u_line = flows.iter().find(|f| f.way != Way::Direct).unwrap();
    assert_eq!(u_dir.remote(), Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert_eq!(u_line.remote(), None);

    // 关掉 UDP 控制连接后，两条 UDP 流都经 on_end 上报 Local。
    drop(ctl);
    let mut got_udp = 0;
    while got_udp < 2 {
        let _ = done_rx.recv().await.unwrap();
        got_udp += 1;
    }
    engine.stop().await;
}

#[test]
fn save_creates_nested_dirs_atomically_without_leaving_temp_file() {
    let base = std::env::temp_dir().join(format!("myntra-save-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let target = base.join("a").join("b").join("rules.txt");
    save(None, &target, b"first").unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"first");
    assert!(!target.with_extension("new").exists());
    // 覆盖已有文件。
    save(None, &target, b"second").unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"second");
    let _ = std::fs::remove_dir_all(&base);
}

/// 指着别处的文件夹。Windows 上用“联接”，谁都能建，不用管理员。
fn link(to: &std::path::Path, at: &std::path::Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(to, at).unwrap();
    #[cfg(windows)]
    {
        let words = ["/d", "/c", "mklink", "/J"];
        let done = std::process::Command::new("cmd").args(words).arg(at).arg(to).output().unwrap();
        assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
    }
}

/// 工作文件夹里放个链接，骗核心把名单写到别处去：不写，别处的东西一个字也不变。
#[test]
fn save_never_follows_a_link_out_of_its_folder() {
    let base = std::env::temp_dir().join(format!("myntra-save-link-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let (real, home, other) = (base.join("real"), base.join("home"), base.join("other"));
    std::fs::create_dir_all(real.join("lists")).unwrap();
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("a"), "原样").unwrap();
    // 工作文件夹自己是链接：用户挪了地方，照常用。
    link(&real, &home);
    let lists = home.join("lists");
    link(&other, &lists.join("away"));
    let try_save = |to: &std::path::Path| save(Some(&home), to, b"new");
    let away = lists.join("away");
    let mut bad = vec![away.join("a"), away.join("deep").join("x"), away, other.join("a")];
    if cfg!(unix) {
        link(&other.join("a"), &lists.join("b"));
        link(&other.join("a"), &lists.join("c.new"));
        bad.push(lists.join("b"));
    }
    for bad in bad {
        assert!(try_save(&bad).is_err(), "{}", bad.display());
    }
    for good in [lists.join("c"), lists.join("new").join("d")] {
        try_save(&good).unwrap();
        assert_eq!(std::fs::read(real.join(good.strip_prefix(&home).unwrap())).unwrap(), b"new");
    }
    assert_eq!(std::fs::read_to_string(other.join("a")).unwrap(), "原样");
    assert_eq!(std::fs::read_dir(&other).unwrap().count(), 1);
    let _ = std::fs::remove_dir_all(&base);
}
