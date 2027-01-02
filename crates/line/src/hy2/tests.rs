//! 和官方服务端对着测。

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use hello::{CertError, HelloError};
use model::Dest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio::time::sleep;

use crate::testing::{
    NAME, Server, cert, exercise, free_port, front, line, line_over, open, parts, pattern, target,
    udp_target, wait_udp, within,
};
use crate::{Line, LineError};

use super::Hy2;

const COVER: &str = "obfs:\n  type: salamander\n  salamander:\n    password: salt\n";

fn server(port: u16, pem: &str, extra: &str) -> Server {
    let (pem, key) = (cert(pem), cert(&pem.replace("pem", "key")));
    // 出门只绑 127.0.0.1：平时它给每个 UDP 通道开一个“两种地址都收”的口子，在 Mac 上可能和
    // 别的程序绑在 127.0.0.1 上的口子同号，回包就送错门，一整个通道都收不到东西。
    let config = format!(
        "listen: 127.0.0.1:{port}\noutbounds:\n  - name: here\n    type: direct\n    direct:\n\
         \u{20}     mode: 4\n      bindIPv4: 127.0.0.1\ntls:\n  cert: {pem}\n  key: {key}\n  sniGuard: disable\n\
         auth:\n  type: password\n  password: secret\n{extra}"
    );
    let words = ["server", "-c", "{}", "--disable-update-check"];
    let server = Server::start("hysteria", &config, "yaml", &words);
    wait_udp(port);
    server
}

fn settings(extra: &str) -> String {
    format!("password = \"secret\"\nsni = \"{NAME}\"\n{extra}")
}

async fn echo(line: &dyn Line, dest: &Dest) -> Result<(), LineError> {
    let mut s = line.open(dest).await?;
    s.write_all(b"Eping").await.map_err(|_| LineError::Closed)?;
    let mut back = [0; 4];
    s.read_exact(&mut back).await.map_err(|_| LineError::Closed)?;
    assert_eq!(&back, b"ping");
    Ok(())
}

async fn datagrams(line: &dyn Line) {
    let to = udp_target().await;
    let (a, b) = (line.datagrams().await.unwrap(), line.datagrams().await.unwrap());
    // 官方服务端连地址一次最多转 4096 字节。
    for size in [1, 1000, 3000, 4000] {
        for (channel, start) in [(&a, 0), (&b, 5)] {
            let data: Bytes = (start..start + size).map(pattern).collect();
            channel.send(&to, data.clone()).await.unwrap();
            assert_eq!(within(channel.recv()).await.unwrap(), (to.clone(), data), "{size}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn carries_everything() {
    // 不混淆；混淆；写了上行带宽，服务器肯收的更少。
    for (theirs, ours) in [
        ("", ""),
        (COVER, "obfs_password = \"salt\"\n"),
        ("bandwidth:\n  down: 200 mbps\n", "up_mbps = 1000\ndown_mbps = 1000\n"),
    ] {
        let port = free_port();
        let _server = server(port, "good.pem", theirs);
        let line = line("hy2", port, &settings(ours));
        exercise(&*line).await;
        datagrams(&*line).await;
        // 目标连不上时，读的时候会知道。
        let mut s = open(&*line, &Dest::parse("127.0.0.1:1").unwrap()).await;
        s.flush().await.unwrap();
        let error = within(s.read_u8()).await.unwrap_err();
        assert!(error.to_string().contains("目标"), "{error}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn refuses_wrong_servers() {
    // 指纹用系统自带的工具另算。
    let pem = cert("self.pem");
    let args = ["x509", "-in", &pem, "-noout", "-fingerprint", "-sha256"];
    let print = std::process::Command::new("openssl").args(args).output().unwrap().stdout;
    let print = String::from_utf8(print).unwrap();
    let print = print.trim().rsplit('=').next().unwrap().replace(':', "");
    let pin = format!("pin_sha256 = \"{print}\"");
    let other = format!("pin_sha256 = \"{}\"", "ab".repeat(32));

    let dest = target().await;
    for (pem, extra, want) in [
        ("expired.pem", "", Some(CertError::Expired)),
        ("other.pem", "", Some(CertError::WrongName)),
        ("self.pem", "", Some(CertError::Untrusted)),
        ("self.pem", &*other, Some(CertError::WrongPin)),
        ("self.pem", &*pin, None),
    ] {
        let port = free_port();
        let _server = server(port, pem, "");
        let line = line("hy2", port, &settings(extra));
        match (within(echo(&*line, &dest)).await, want) {
            (Ok(()), None) => {}
            (Err(LineError::Hello(HelloError::Cert(e))), Some(want)) if e == want => {}
            (got, _) => panic!("{pem} {extra}：{got:?}"),
        }
    }

    // 服务器只有地址时，照证书上的地址核对。
    let port = free_port();
    let _server = server(port, "address.pem", "");
    let to = |address: &str| line("hy2", port, &settings("").replace(NAME, address));
    within(echo(&*to("192.0.2.7"), &dest)).await.unwrap();
    let other = within(echo(&*to("192.0.2.8"), &dest)).await;
    assert!(matches!(other, Err(LineError::Hello(HelloError::Cert(CertError::WrongName)))));

    let port = free_port();
    let _server = server(port, "good.pem", "");
    let wrong = line("hy2", port, &settings("").replace("secret", "wrong"));
    assert!(matches!(within(wrong.open(&dest)).await, Err(LineError::Auth)));
}

/// 站在中间转发 UDP 的，记下见过哪些来源，还能装作断网、换网络。
struct Middle {
    port: u16,
    network: Arc<Mutex<Network>>,
}

#[derive(Default)]
struct Network {
    seen: HashSet<SocketAddr>,
    /// 这些来源的包来回都丢掉。
    lost: HashSet<SocketAddr>,
    deaf: bool,
}

impl Network {
    fn passes(&self, client: SocketAddr) -> bool {
        !self.deaf && !self.lost.contains(&client)
    }
}

impl Middle {
    fn seen(&self) -> usize {
        self.network.lock().unwrap().seen.len()
    }

    fn deaf(&self, deaf: bool) {
        self.network.lock().unwrap().deaf = deaf;
    }

    /// 像换了一个网络：旧的连接再也收不到东西，新开的正常。
    fn switch(&self) {
        let mut network = self.network.lock().unwrap();
        network.lost = network.seen.clone();
    }
}

async fn middle(server: u16) -> Middle {
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let port = front.local_addr().unwrap().port();
    let network = Arc::<Mutex<Network>>::default();
    let shared = network.clone();
    tokio::spawn(async move {
        let back = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        back.connect((Ipv4Addr::LOCALHOST, server)).await.unwrap();
        let passes = |client| shared.lock().unwrap().passes(client);
        let (mut client, mut a, mut b) = (None, [0; 2000], [0; 2000]);
        loop {
            tokio::select! {
                Ok((n, from)) = front.recv_from(&mut a) => {
                    shared.lock().unwrap().seen.insert(from);
                    if passes(from) {
                        client = Some(from);
                        let _ = back.send(&a[..n]).await;
                    }
                }
                Ok(n) = back.recv(&mut b) => {
                    if let Some(to) = client.filter(|c| passes(*c)) {
                        let _ = front.send_to(&b[..n], to).await;
                    }
                }
            }
        }
    });
    Middle { port, network }
}

#[tokio::test(flavor = "multi_thread")]
async fn hops_between_ports() {
    let port = free_port();
    let _server = server(port, "good.pem", COVER);
    let mut ways = Vec::new();
    for _ in 0..4 {
        ways.push(middle(port).await);
    }
    let ports: Vec<_> = ways.iter().map(|w| w.port.to_string()).collect();
    let extra =
        format!("obfs_password = \"salt\"\nports = \"{}\"\nhop_seconds = 1", ports.join(","));
    let line = line("hy2", 1, &settings(&extra));
    let mut s = open(&*line, &target().await).await;
    s.write_all(b"E").await.unwrap();
    for _ in 0..60 {
        s.write_all(&[7; 1000]).await.unwrap();
        within(s.read_exact(&mut [0; 1000])).await.unwrap();
        sleep(Duration::from_millis(100)).await;
    }
    let seen: Vec<_> = ways.iter().map(Middle::seen).collect();
    assert!(seen.iter().filter(|n| **n > 0).count() > 1, "只用过一个服务器端口：{seen:?}");
    assert!(seen.iter().sum::<usize>() > 4, "本机端口没有跟着换：{seen:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn shares_one_connection_and_recovers() {
    let port = free_port();
    let mut first = server(port, "good.pem", "");
    let way = middle(port).await;
    let line = super::make(parts("hy2", way.port, &settings(""))).unwrap();
    let dest = target().await;
    for one in many(20, &line, &dest) {
        within(one).await.unwrap().unwrap();
    }
    assert_eq!(way.seen(), 1, "该合用一条连接");
    let conn = line.keeper.conn().await.unwrap();
    // 流都关了以后没有别人拿着它，后台才知道可以关掉。后台自己偶尔会拿一下。
    within(async {
        while Arc::strong_count(&conn) > 2 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await;

    // 睡醒以后：旧连接还通就接着用。
    for _ in 0..50 {
        assert!(within(conn.answers()).await);
    }
    conn.asleep(Duration::from_secs(60));
    within(echo(&*line, &dest)).await.unwrap();
    assert!(Arc::ptr_eq(&conn, &line.keeper.conn().await.unwrap()));

    // 不通了就换一条，等的时间不长，程序察觉不到。
    first.kill();
    let _second = server(port, "good.pem", "");
    sleep(Duration::from_millis(300)).await;
    conn.asleep(Duration::from_secs(60));
    let start = Instant::now();
    within(echo(&*line, &dest)).await.unwrap();
    assert!(start.elapsed() < Duration::from_secs(3));
    // 旧的多等一会儿，真不应声才关。
    within(async {
        while conn.open() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
}

/// 同时来好几个。
fn many(count: usize, line: &Arc<Hy2>, dest: &Dest) -> Vec<JoinHandle<Result<(), LineError>>> {
    let one = |_| {
        let (line, dest) = (line.clone(), dest.clone());
        tokio::spawn(async move { echo(&*line, &dest).await })
    };
    (0..count).map(one).collect()
}

/// 前一刻还在用，忽然断网：等着的都要报错，不能一直等。网络回来以后又能用。
#[tokio::test(flavor = "multi_thread")]
async fn losing_the_network_is_reported() {
    let port = free_port();
    let _server = server(port, "good.pem", "");
    let way = middle(port).await;
    let line = super::make(parts("hy2", way.port, &settings(""))).unwrap();
    let dest = target().await;
    within(echo(&*line, &dest)).await.unwrap();
    way.deaf(true);
    for one in many(5, &line, &dest) {
        within(one).await.unwrap().unwrap_err();
    }
    way.deaf(false);
    within(echo(&*line, &dest)).await.unwrap();
}

/// 前一刻还在用，忽然换了网络：没有新网页来，也要自己发现，马上换一条。
#[tokio::test(flavor = "multi_thread")]
async fn switching_networks_is_noticed() {
    let port = free_port();
    let _server = server(port, "good.pem", "");
    let way = middle(port).await;
    let line = super::make(parts("hy2", way.port, &settings(""))).unwrap();
    let dest = target().await;
    within(echo(&*line, &dest)).await.unwrap();
    way.switch();
    let start = Instant::now();
    within(echo(&*line, &dest)).await.unwrap_err();
    // 三秒起疑心，最多一秒后去看，再问三秒，然后连新的。
    assert!(start.elapsed() < Duration::from_secs(9), "{:?}", start.elapsed());
    let start = Instant::now();
    within(echo(&*line, &dest)).await.unwrap();
    assert!(start.elapsed() < Duration::from_secs(1), "新的该已经连好了");
}

/// 网络断了几秒又好了：还是原来那条连接，正在传的不能断。
#[tokio::test(flavor = "multi_thread")]
async fn a_short_outage_breaks_nothing() {
    let port = free_port();
    let _server = server(port, "good.pem", "");
    let way = middle(port).await;
    let line = super::make(parts("hy2", way.port, &settings(""))).unwrap();
    let mut s = open(&*line, &target().await).await;
    s.write_all(b"E1").await.unwrap();
    within(s.read_u8()).await.unwrap();
    way.deaf(true);
    s.write_all(b"2").await.unwrap();
    sleep(Duration::from_secs(5)).await;
    way.deaf(false);
    assert_eq!(within(s.read_u8()).await.unwrap(), b'2');
    // 断的时候会去试新的，可旧的又通了就不能关它。
    sleep(Duration::from_secs(4)).await;
    s.write_all(b"3").await.unwrap();
    assert_eq!(within(s.read_u8()).await.unwrap(), b'3');
}

#[tokio::test(flavor = "multi_thread")]
async fn closes_at_once() {
    let port = free_port();
    let _server = server(port, "good.pem", "");
    let line = line("hy2", port, &settings(""));
    let dest = target().await;
    let mut s = open(&*line, &dest).await;
    s.write_all(b"E").await.unwrap();
    let channel = line.datagrams().await.unwrap();
    line.close();
    assert!(within(s.read_u8()).await.is_err());
    assert!(matches!(within(channel.recv()).await, Err(LineError::Closed)));
    assert!(matches!(line.open(&dest).await, Err(LineError::Closed)));
}

/// 先走另一条线路再到服务器，混淆和换端口都还有。前一段断了要知道，好了能再连上。
#[tokio::test(flavor = "multi_thread")]
async fn works_through_another_line() {
    let (front_server, front) = front().await;
    let port = free_port();
    let _server = server(port, "good.pem", COVER);
    for extra in ["", "ports = \"{}\"\nhop_seconds = 1\n"] {
        let extra = format!("obfs_password = \"salt\"\n{}", extra.replace("{}", &port.to_string()));
        let line = line_over(&front, "hy2", port, &settings(&extra));
        exercise(&*line).await;
        datagrams(&*line).await;
        line.close();
    }
    let line = line_over(&front, "hy2", port, &settings("obfs_password = \"salt\"\n"));
    let dest = target().await;
    echo(&*line, &dest).await.unwrap();
    drop(front_server);
    let start = Instant::now();
    while echo(&*line, &dest).await.is_ok() {
        assert!(start.elapsed() < Duration::from_secs(10), "前一段断了还不知道");
    }
    assert!(start.elapsed() < Duration::from_secs(15));
}
