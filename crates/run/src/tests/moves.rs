//! 第 6-9 项测试：`watch_names` 跨计划续收、`network_changed`/`reset_network`、去重、`ways`、`Engine::ask`。

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use boring::ssl::{AlpnError, SslAcceptor, SslFiletype, SslMethod};
use bytes::Bytes;
use hello::Hello;
use line::{BoxFuture, BuildError, Datagrams, Line, LineError, Parts, Stream};
use model::{Aim, Dest, Plan};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::sync::Mutex;
use tokio::time::{sleep, timeout};

use super::events::{mem_connect, mem_udp_session};
use super::rig::*;
use crate::engine::Engine;
use crate::flows::How;
use crate::hub::Trouble;
use crate::moves::Ways;
use crate::update::{FetchError, Question};

fn cert_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .map(|p| p.join("e2e/certs").join(name))
        .find(|p| p.exists())
        .unwrap_or_else(|| panic!("找不到测试证书 {name}"))
}

fn tls_acceptor() -> SslAcceptor {
    let mut tls = SslAcceptor::mozilla_modern(SslMethod::tls()).unwrap();
    tls.set_certificate_chain_file(cert_path("good.pem")).unwrap();
    tls.set_private_key_file(cert_path("good.key"), SslFiletype::PEM).unwrap();
    tls.set_alpn_select_callback(|_, offered| {
        boring::ssl::select_next_proto(b"\x08http/1.1", offered).ok_or(AlpnError::NOACK)
    });
    tls.build()
}

/// 计数 `moved()` 调用次数的假线路，以及各种 HTTP/HTTPS 假服务端。
struct ProbeLine {
    kind: String,
    moves: Arc<AtomicUsize>,
    dns_hits: Arc<AtomicUsize>,
    tls: bool,
}

impl Line for ProbeLine {
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        let (kind, tls, port) = (self.kind.clone(), self.tls, dest.port);
        Box::pin(async move {
            let (near, far) = duplex(64 << 10);
            match kind.as_str() {
                "echo_static" | "migrating" => {
                    tokio::spawn(async move {
                        let (mut r, mut w) = tokio::io::split(far);
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                        let _ = w.shutdown().await;
                    });
                }
                "http_mock" => {
                    tokio::spawn(async move {
                        if tls {
                            let acc = tls_acceptor();
                            let Ok(s) = tokio_boring::accept(&acc, far).await else { return };
                            serve_http(s, port).await;
                        } else {
                            serve_http(far, port).await;
                        }
                    });
                }
                _ => return Err(LineError::Closed),
            }
            Ok(Box::new(near) as Stream)
        })
    }

    fn datagrams(&self) -> BoxFuture<'_, Result<Arc<dyn Datagrams>, LineError>> {
        let (kind, dns_hits) = (self.kind.clone(), self.dns_hits.clone());
        Box::pin(async move {
            let (tx, rx) = tokio::sync::mpsc::channel(32);
            if kind == "dns_up" {
                Ok(Arc::new(CountingDns(tx, Mutex::new(rx), dns_hits)) as Arc<dyn Datagrams>)
            } else {
                Ok(Arc::new(EchoDgram(tx, Mutex::new(rx))) as Arc<dyn Datagrams>)
            }
        })
    }

    fn carries_datagrams(&self) -> bool {
        true
    }

    fn moved(&self) -> bool {
        self.moves.fetch_add(1, Ordering::SeqCst);
        self.kind == "migrating"
    }
}

struct EchoDgram(
    tokio::sync::mpsc::Sender<(Dest, Bytes)>,
    Mutex<tokio::sync::mpsc::Receiver<(Dest, Bytes)>>,
);

impl Datagrams for EchoDgram {
    fn send<'a>(&'a self, to: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(
            async move { self.0.send((to.clone(), data)).await.map_err(|_| LineError::Closed) },
        )
    }
    fn recv(&self) -> BoxFuture<'_, Result<(Dest, Bytes), LineError>> {
        Box::pin(async { self.1.lock().await.recv().await.ok_or(LineError::Closed) })
    }
}

struct CountingDns(
    tokio::sync::mpsc::Sender<(Dest, Bytes)>,
    Mutex<tokio::sync::mpsc::Receiver<(Dest, Bytes)>>,
    Arc<AtomicUsize>,
);

impl Datagrams for CountingDns {
    fn send<'a>(&'a self, to: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(async move {
            self.2.fetch_add(1, Ordering::SeqCst);
            let name = data[12..].iter().position(|b| *b == 0).unwrap();
            let mut answer = data[..12 + name + 5].to_vec();
            answer[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
            answer.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
            self.0.send((to.clone(), answer.into())).await.map_err(|_| LineError::Closed)
        })
    }
    fn recv(&self) -> BoxFuture<'_, Result<(Dest, Bytes), LineError>> {
        Box::pin(async { self.1.lock().await.recv().await.ok_or(LineError::Closed) })
    }
}

async fn serve_http<S: AsyncReadExt + AsyncWriteExt + Unpin>(mut io: S, port: u16) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let Ok(n) = io.read(&mut tmp).await else { return };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    match port {
        // 302 跳转：不能跟着跳。
        302 => {
            let resp = b"HTTP/1.1 302 Found\r\nLocation: http://other.example/\r\nContent-Length: 4\r\n\r\njump";
            let _ = io.write_all(resp).await;
        }
        // 404 状态码也原样回。
        404 => {
            let resp = b"HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nnone";
            let _ = io.write_all(resp).await;
        }
        // 会叫人去别处，也会说有没有看到口令。
        310 => {
            let asked = String::from_utf8_lossy(&buf);
            let (code, to, body) = match asked.split(' ').nth(1).unwrap_or_default() {
                "/" => ("307 Temporary Redirect", "/here", ""),
                "/away" => ("302 Found", "http://other.example:310/here", ""),
                "/down" => ("301 Moved Permanently", "http://test.example:310/here", ""),
                "/loop" => ("308 Permanent Redirect", "/loop", ""),
                _ if asked.contains("x-key: 1") => ("200 OK", "", "key"),
                _ => ("200 OK", "", "none"),
            };
            let len = body.len();
            let to = if to.is_empty() { String::new() } else { format!("Location: {to}\r\n") };
            let resp = format!("HTTP/1.1 {code}\r\n{to}Content-Length: {len}\r\n\r\n{body}");
            let _ = io.write_all(resp.as_bytes()).await;
        }
        // 慢头 + 更慢正文：头等 60ms，正文再等 400ms，用来验 `took` 只算到收头。
        8080 => {
            tokio::time::sleep(Duration::from_millis(60)).await;
            let _ = io.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n").await;
            let _ = io.flush().await;
            tokio::time::sleep(Duration::from_millis(400)).await;
            let _ = io.write_all(b"body").await;
        }
        // 永不回答：测 patience 超时。
        9999 => {
            std::future::pending::<()>().await;
        }
        _ => {
            let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
            let _ = io.write_all(resp).await;
        }
    }
    let _ = io.flush().await;
}

static MOVE_COUNT: AtomicUsize = AtomicUsize::new(0);
static DNS_COUNT: AtomicUsize = AtomicUsize::new(0);

fn build_probe(parts: Parts) -> Result<Arc<dyn Line>, BuildError> {
    let tls = parts.server.port == 443;
    let moves = Arc::new(AtomicUsize::new(0));
    let dns_hits = Arc::new(AtomicUsize::new(0));
    // 用自定义计数器把事件转发给全局静态量，方便断言。
    struct RelayCount(ProbeLine);
    impl Line for RelayCount {
        fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
            self.0.open(dest)
        }
        fn datagrams(&self) -> BoxFuture<'_, Result<Arc<dyn Datagrams>, LineError>> {
            let inner = self.0.datagrams();
            let is_dns = self.0.kind == "dns_up";
            Box::pin(async move {
                let d = inner.await?;
                if is_dns { Ok(Arc::new(CountWrap(d)) as Arc<dyn Datagrams>) } else { Ok(d) }
            })
        }
        fn carries_datagrams(&self) -> bool {
            self.0.carries_datagrams()
        }
        fn moved(&self) -> bool {
            MOVE_COUNT.fetch_add(1, Ordering::SeqCst);
            self.0.moved()
        }
    }
    struct CountWrap(Arc<dyn Datagrams>);
    impl Datagrams for CountWrap {
        fn send<'a>(&'a self, to: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
            DNS_COUNT.fetch_add(1, Ordering::SeqCst);
            self.0.send(to, data)
        }
        fn recv(&self) -> BoxFuture<'_, Result<(Dest, Bytes), LineError>> {
            self.0.recv()
        }
    }
    Ok(Arc::new(RelayCount(ProbeLine { kind: parts.kind.into_string(), moves, dns_hits, tls })))
}

fn probe_plan(extra: &str) -> Plan {
    let base = "format = 2\n[[listen]]\naddress = \"127.0.0.1:0\"\n\
        [[line]]\nname=\"静\"\nkind=\"echo_static\"\nserver=\"a.example\"\nport=1\n\
        [[line]]\nname=\"搬\"\nkind=\"migrating\"\nserver=\"b.example\"\nport=1\n\
        [[line]]\nname=\"网\"\nkind=\"http_mock\"\nserver=\"c.example\"\nport=80\n\
        [[line]]\nname=\"密\"\nkind=\"http_mock\"\nserver=\"test.example\"\nport=443\n\
        [[line]]\nname=\"查\"\nkind=\"dns_up\"\nserver=\"d.example\"\nport=53\n";
    Plan::parse(&format!("{base}{extra}")).unwrap()
}

async fn probe_engine(extra: &str, trust_root: bool) -> Engine {
    let pem = trust_root.then(|| std::fs::read(cert_path("root.pem")).unwrap());
    let hello = Arc::new(Hello::load(pem).unwrap());
    let dial = Arc::new(Counting::default());
    Engine::with(probe_plan(extra), hello, None, |_| dial, build_probe).await.unwrap()
}

#[tokio::test]
async fn watch_names_survives_plan_reload_and_resolver_replacement() {
    let engine = probe_engine("[send]\nall = {line=\"静\"}\n", false).await;
    // 在还没有配解析服务器时先订阅，换上有解析服务器的计划后要能直接收到。
    let mut rx = engine.watch_names();
    let with_dns = "[names]\nask=[\"甲\"]\n\
                    [[names.server]]\nname=\"甲\"\naddress=\"udp://192.0.2.53:53\"\nvia={line=\"查\"}\n\
                    [send]\nall = {line=\"静\"}\n";
    engine.apply(probe_plan(with_dns)).await.unwrap();
    let _ = engine.resolve(&model::Host::parse("first.example").unwrap()).await.unwrap();
    let ev1 = timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();
    assert_eq!(&*ev1.name, "first.example");
    assert_eq!(&*ev1.server, "udp://192.0.2.53:53");

    // 再换一份解析配置（换了服务器地址、Resolver 重建），同一个接收端继续收。
    let with_dns2 = "[names]\nask=[\"乙\"]\n\
                     [[names.server]]\nname=\"乙\"\naddress=\"udp://192.0.2.54:53\"\nvia={line=\"查\"}\n\
                     [send]\nall = {line=\"静\"}\n";
    engine.apply(probe_plan(with_dns2)).await.unwrap();
    let _ = engine.resolve(&model::Host::parse("second.example").unwrap()).await.unwrap();
    let ev2 = timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();
    assert_eq!(&*ev2.name, "second.example");
    assert_eq!(&*ev2.server, "udp://192.0.2.54:53");
    engine.stop().await;
}

const NET_CFG: &str = "[names]\nask=[\"甲\"]\n\
    [[names.server]]\nname=\"甲\"\naddress=\"udp://192.0.2.53:53\"\nvia={line=\"查\"}\n\
    [[rule]]\nwhen={port=[1]}\nto={line=\"静\"}\n\
    [[rule]]\nwhen={port=[2]}\nto={line=\"搬\"}\n\
    [[rule]]\nwhen={address=[\"127.0.0.0/8\"]}\nto=\"direct\"\n";

#[tokio::test(start_paused = true)]
async fn network_changed_keeps_live_and_migrating_and_cuts_quiet_after_3s() {
    let engine = probe_engine(NET_CFG, false).await;
    let mut names_rx = engine.watch_names();

    let (mut quiet, ok1) = mem_connect(&engine, "192.0.2.1:1").await;
    let (mut active, ok2) = mem_connect(&engine, "192.0.2.2:1").await;
    let (mut migrates, ok3) = mem_connect(&engine, "192.0.2.3:2").await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let loop_addr = listener.local_addr().unwrap();
    let (_loopback, ok4) = mem_connect(&engine, &loop_addr.to_string()).await;
    let _held = listener.accept().await.unwrap();
    assert!(ok1 && ok2 && ok3 && ok4);

    let host = model::Host::parse("cache-check.example").unwrap();
    let _ = engine.resolve(&host).await.unwrap();
    assert!(!names_rx.recv().await.unwrap().cached);
    let _ = engine.resolve(&host).await.unwrap();
    assert!(names_rx.recv().await.unwrap().cached);

    let ways_before = *engine.ways().borrow();
    engine.network_changed();
    assert_eq!(
        *engine.ways().borrow(),
        Ways { epoch: ways_before.epoch + 1, version: ways_before.version + 1 }
    );
    let _ = engine.resolve(&host).await.unwrap();
    assert!(!names_rx.recv().await.unwrap().cached, "network_changed 必须清域名缓存");

    // 1.5s 时给 active 发一包并收到回显，证明它还有回应。
    tokio::time::advance(Duration::from_millis(1500)).await;
    active.write_all(b"pong").await.unwrap();
    let mut back = [0u8; 4];
    active.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"pong");

    // 到 2.5s 时 quiet 还没满 3s，仍然活着。
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(engine.flows().len(), 4, "未满 3 秒时旧连接还不该断");

    // 超过 3s：只有 quiet 断开（Closed），active、migrates、loopback 都留着。
    let (end_tx, mut end_rx) = tokio::sync::mpsc::unbounded_channel();
    engine.on_end(Some(Arc::new(move |f| {
        let _ = end_tx.send((f.seen().host.to_string(), f.end().unwrap().how));
    })));
    tokio::time::advance(Duration::from_millis(600)).await;
    let (closed_host, how) = timeout(Duration::from_secs(2), end_rx.recv()).await.unwrap().unwrap();
    assert_eq!((closed_host.as_str(), how), ("192.0.2.1", How::Closed));
    assert!(matches!(quiet.read(&mut [0u8; 1]).await, Ok(0) | Err(_)));
    active.write_all(b"ok").await.unwrap();
    active.read_exact(&mut [0u8; 2]).await.unwrap();
    migrates.write_all(b"ok").await.unwrap();
    migrates.read_exact(&mut [0u8; 2]).await.unwrap();
    assert_eq!(engine.flows().len(), 3);
    engine.stop().await;
}

#[tokio::test(start_paused = true)]
async fn network_changed_dedups_with_watcher_and_reset_cuts_everything() {
    let engine = probe_engine(NET_CFG, false).await;
    let mut names_rx = engine.watch_names();
    let host = model::Host::parse("reset-check.example").unwrap();

    // 核心自己看网卡刚处理过同一次变化：马上调 network_changed 不许再折腾第二遍。
    engine.whole.handle_watch(true).await;
    let w1 = *engine.ways().borrow();
    let m1 = MOVE_COUNT.load(Ordering::SeqCst);
    engine.network_changed();
    assert_eq!(*engine.ways().borrow(), w1, "核心自己刚处理过，不许重复加 epoch");
    assert_eq!(MOVE_COUNT.load(Ordering::SeqCst), m1, "核心自己刚处理过，不许重复调 line.moved");

    // 过了去重窗口后再调就会生效。
    tokio::time::advance(Duration::from_secs(4)).await;
    engine.network_changed();
    assert_eq!(engine.ways().borrow().epoch, w1.epoch + 1);

    // 建三条连接（静、搬、回环）+ 一条 UDP，验证 reset_network 全部断开并清缓存。
    let (mut active, ok1) = mem_connect(&engine, "192.0.2.2:1").await;
    let (mut migrates, ok2) = mem_connect(&engine, "192.0.2.3:2").await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let loop_addr = listener.local_addr().unwrap();
    let (mut loopback, ok3) = mem_connect(&engine, &loop_addr.to_string()).await;
    let _held = listener.accept().await.unwrap();
    assert!(ok1 && ok2 && ok3);

    let mut session = mem_udp_session(&engine);
    session.send(&Dest::parse("192.0.2.3:2").unwrap(), Bytes::from_static(b"u")).await;
    for _ in 0..16 {
        if engine.flows().len() >= 4 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(engine.flows().len(), 4);

    let _ = engine.resolve(&host).await.unwrap();
    let _ = names_rx.recv().await.unwrap();
    let w_pre = *engine.ways().borrow();
    engine.reset_network();
    assert_eq!(
        *engine.ways().borrow(),
        Ways { epoch: w_pre.epoch + 1, version: w_pre.version + 1 }
    );
    assert!(matches!(migrates.read(&mut [0u8; 1]).await, Ok(0) | Err(_)));
    assert!(matches!(active.read(&mut [0u8; 1]).await, Ok(0) | Err(_)));
    assert!(matches!(loopback.read(&mut [0u8; 1]).await, Ok(0) | Err(_)));
    for _ in 0..16 {
        if engine.flows().is_empty() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(engine.flows().is_empty(), "reset_network 必须断开全部连接（含 UDP）");
    let _ = engine.resolve(&host).await.unwrap();
    assert!(!names_rx.recv().await.unwrap().cached, "reset_network 必须清域名缓存");
    drop(session);
    engine.stop().await;
}

#[tokio::test]
async fn ways_tracks_apply_pick_auto_switch_and_network_changes() {
    switch(300, Some(5));
    switch(301, Some(100));
    let cfg = "[send]\nall = {group=\"选\"}\n\
               [[group]]\nname=\"选\"\nhow=\"pick\"\npicked={group=\"自动\"}\n\
               members=[{group=\"自动\"}, {line=\"通\"}, {line=\"二\"}]\n\
               [[group]]\nname=\"自动\"\nhow={fastest={margin_ms=10}}\n\
               members=[{line=\"甲\"}, {line=\"乙\"}]\n\
               [group.probe]\nurl=\"http://probe.example/\"\ntimeout_ms=1000\n\
               [[line]]\nname=\"甲\"\nkind=\"switch\"\nserver=\"a.example\"\nport=300\n\
               [[line]]\nname=\"乙\"\nkind=\"switch\"\nserver=\"a.example\"\nport=301\n";
    let (engine, _) = engine(cfg).await;
    let mut ways = engine.ways();
    // 一开起来就测自动组。等两条都测完，后面的数才稳。
    let tested = |g: &crate::GroupView| g.members.iter().all(|m| !m.history.is_empty());
    while !engine.groups().iter().filter(|g| &*g.name == "自动").all(tested) {
        sleep(Duration::from_millis(10)).await;
    }
    let start = *ways.borrow_and_update();
    assert_eq!(start.epoch, 1);

    // 1. 手选改成员：只加 version。
    let after = |n| Ways { epoch: 1, version: start.version + n };
    engine.pick("选", &Aim::Line("二".into())).await.unwrap();
    assert_eq!(*ways.borrow_and_update(), after(1));
    // 选同一条：不变。
    engine.pick("选", &Aim::Line("二".into())).await.unwrap();
    assert_eq!(*ways.borrow_and_update(), after(1));

    // 2. 自动组换人：只加 version，不加 epoch。
    engine.pick("选", &Aim::Group("自动".into())).await.unwrap();
    assert_eq!(*ways.borrow_and_update(), after(2));
    // 把 300 拉断、301 变快，重测让自动组从甲换到乙。
    switch(300, None);
    switch(301, Some(1));
    engine.test_group("自动").unwrap();
    timeout(Duration::from_secs(3), ways.changed()).await.unwrap().unwrap();
    let v_switched = *ways.borrow_and_update();
    assert_eq!(v_switched.epoch, 1);
    assert!(v_switched.version > after(2).version);

    // 3. 换计划：epoch 和 version 一起加一。
    engine.apply(plan(cfg)).await.unwrap();
    let v_applied = *ways.borrow_and_update();
    assert_eq!(v_applied, Ways { epoch: v_switched.epoch + 1, version: v_switched.version + 1 });

    // 4. 换网络：两个一起加一。
    engine.network_changed();
    let v_net = *ways.borrow_and_update();
    assert_eq!(v_net, Ways { epoch: v_applied.epoch + 1, version: v_applied.version + 1 });
    engine.stop().await;
}

#[tokio::test]
async fn ask_follows_rules_keeps_status_no_redirect_measures_head_and_verifies_tls() {
    let cfg = "[[group]]\nname=\"选\"\nhow=\"pick\"\npicked={line=\"网\"}\nmembers=[{line=\"网\"}]\n\
               [[rule]]\nwhen={name=[\"blocked.example\"]}\nto=\"refuse\"\n\
               [[rule]]\nwhen={name=[\"test.example\"]}\nto={line=\"密\"}\n\
               [[rule]]\nwhen=\"always\"\nto={group=\"选\"}\n";

    // 1. 按规则拒绝
    let engine = probe_engine(cfg, true).await;
    let q = |url| Question {
        method: "GET",
        url,
        headers: &[],
        body: Bytes::new(),
        most: 4096,
        clip: false,
        patience: Duration::from_secs(5),
        follow: false,
    };
    let err = engine.ask(None, q("http://blocked.example/")).await.err().unwrap();
    assert!(matches!(err, FetchError::Way(Trouble::Refused(_))));

    // 2. 按规则走组 -> 不跟 302 跳转、带上完整 chain。
    let told = engine.ask(None, q("http://site.example:302/")).await.unwrap();
    assert_eq!(told.answer.status, 302);
    assert_eq!(&*told.answer.body, b"jump");
    assert_eq!(told.chain, vec![Aim::Group("选".into()), Aim::Line("网".into())]);

    // 3. 任何状态码（如 404）都原样返回。
    let told =
        engine.ask(Some(&Aim::Line("网".into())), q("http://site.example:404/")).await.unwrap();
    assert_eq!(told.answer.status, 404);
    assert_eq!(told.chain, vec![Aim::Line("网".into())]);

    // 4. 严格核对证书：受信任根证书且域名匹配时成功，域名不匹配时拒绝。
    let ok = engine.ask(None, q("https://test.example:443/")).await.unwrap();
    assert_eq!(ok.answer.status, 200);
    assert_eq!(&*ok.answer.body, b"ok");
    let wrong_host = engine
        .ask(Some(&Aim::Line("密".into())), q("https://wrong.example:443/"))
        .await
        .err()
        .unwrap();
    assert!(matches!(wrong_host, FetchError::Web(web::WebError::Hello(_))));
    engine.stop().await;

    // 5. 未信任根证书的引擎连同一台 HTTPS 必须拒绝。
    let untrusted = probe_engine(cfg, false).await;
    let err = untrusted.ask(None, q("https://test.example:443/")).await.err().unwrap();
    assert!(matches!(err, FetchError::Web(web::WebError::Hello(_))));
    untrusted.stop().await;

    // 6. 假时间测 `took`（只算到收头 60ms，不含正文延迟 400ms）和 `patience` 超时。
    tokio::time::pause();
    let paused = probe_engine(cfg, true).await;
    let told = paused.ask(None, q("http://site.example:8080/")).await.unwrap();
    assert_eq!(told.answer.status, 200);
    assert_eq!(&*told.answer.body, b"body");
    assert!(
        told.took >= Duration::from_millis(60) && told.took < Duration::from_millis(200),
        "took 应反映收头耗时约 60ms，不含 400ms 正文延迟，实际 {:?}",
        told.took
    );
    let timed_out = paused
        .ask(
            None,
            Question {
                method: "GET",
                url: "http://site.example:9999/",
                headers: &[],
                body: Bytes::new(),
                most: 4096,
                clip: false,
                patience: Duration::from_millis(200),
                follow: false,
            },
        )
        .await
        .err()
        .unwrap();
    assert!(matches!(timed_out, FetchError::Timeout));
    paused.stop().await;
}

/// 让跟着走时：同一家照带口令，换一家就不带；不许掉到不加密；绕圈会停。
#[tokio::test]
async fn following_keeps_secrets_home_and_never_drops_encryption() {
    let cfg = "[[rule]]\nwhen={port=[310]}\nto={line=\"网\"}\n";
    let engine = probe_engine(cfg, true).await;
    let ask = async |url: &str, via: Option<&str>| {
        let via = via.map(|name| Aim::Line(name.into()));
        let ask = Question {
            method: "GET",
            url,
            headers: &[("x-key", "1")],
            body: Bytes::new(),
            most: 4096,
            clip: false,
            patience: Duration::from_secs(5),
            follow: true,
        };
        engine.ask(via.as_ref(), ask).await.map(|told| (told.answer.status, told.answer.body))
    };
    let good = |body: &'static str| (200, Bytes::from_static(body.as_bytes()));
    assert_eq!(ask("http://site.example:310/", None).await.unwrap(), good("key"));
    assert_eq!(ask("http://site.example:310/away", None).await.unwrap(), good("none"));
    let down = ask("https://test.example:310/down", Some("密")).await;
    assert!(matches!(down, Err(FetchError::Web(web::WebError::Url))));
    let circle = ask("http://site.example:310/loop", None).await;
    assert!(matches!(circle, Err(FetchError::Redirects)));
    engine.stop().await;
}
