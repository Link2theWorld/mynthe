//! 和官方服务端（Xray WireGuard 入站）对着测：exercise、UDP、杀掉再起、换本机端口、密钥错。

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use model::{Dest, Host};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

use super::units::keypair;
use crate::testing::{
    self, Server, exercise, free_port, open, pattern, target, udp_target, wait_tcp, within,
};
use crate::{BoxFuture, Datagrams, Line, LineError, Stream};

/// 仅测试用：Xray WireGuard 入站内置 gVisor 协议栈会丢掉目的地为 127.0.0.0/8 的内层包，
/// 所以测试里把 127.0.0.1 改写成保留测试地址 198.18.0.1，由 Xray freedom 出站重定向回 127.0.0.1。
const VIRTUAL_LOCAL: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);

fn to_virtual(dest: &Dest) -> Dest {
    match dest.host {
        Host::V4(ip) if ip == Ipv4Addr::LOCALHOST => Dest::new(Host::V4(VIRTUAL_LOCAL), dest.port),
        _ => dest.clone(),
    }
}

fn from_virtual(dest: Dest) -> Dest {
    match dest.host {
        Host::V4(ip) if ip == VIRTUAL_LOCAL => Dest::new(Host::V4(Ipv4Addr::LOCALHOST), dest.port),
        _ => dest,
    }
}

struct ViaVirtual(Arc<dyn Line>);

struct ViaVirtualUdp(Arc<dyn Datagrams>);

impl Datagrams for ViaVirtualUdp {
    fn send<'a>(&'a self, to: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        let mapped = to_virtual(to);
        Box::pin(async move { self.0.send(&mapped, data).await })
    }

    fn recv(&self) -> BoxFuture<'_, Result<(Dest, Bytes), LineError>> {
        Box::pin(async move {
            let (from, data) = self.0.recv().await?;
            Ok((from_virtual(from), data))
        })
    }
}

impl Line for ViaVirtual {
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        let mapped = to_virtual(dest);
        Box::pin(async move { self.0.open(&mapped).await })
    }

    fn datagrams(&self) -> BoxFuture<'_, Result<Arc<dyn Datagrams>, LineError>> {
        Box::pin(async move {
            let inner = self.0.datagrams().await?;
            Ok(Arc::new(ViaVirtualUdp(inner)) as Arc<dyn Datagrams>)
        })
    }

    fn carries_datagrams(&self) -> bool {
        self.0.carries_datagrams()
    }

    fn close(&self) {
        self.0.close();
    }
}

struct WgServer {
    _xray: Server,
    port: u16,
    client_priv: String,
    server_pub: String,
    psk: String,
}

async fn start_xray_wg(port: u16, server_priv: &str, client_pub: &str, psk: &str) -> Server {
    let ready = free_port();
    let config = format!(
        r#"{{"log":{{"loglevel":"warning"}},
        "inbounds":[
          {{"listen":"127.0.0.1","port":{port},"protocol":"wireguard",
            "settings":{{"secretKey":"{server_priv}","mtu":1420,
              "peers":[{{"publicKey":"{client_pub}","preSharedKey":"{psk}",
                "allowedIPs":["10.0.0.2/32"]}}]}}}},
          {{"listen":"127.0.0.1","port":{ready},"protocol":"dokodemo-door",
            "settings":{{"address":"127.0.0.1","port":1,"network":"tcp"}}}}
        ],
        "outbounds":[{{"sendThrough":"127.0.0.1","protocol":"freedom","settings":{{"redirect":"127.0.0.1:0",
          "finalRules":[{{"action":"allow"}}]}}}}]}}"#,
    );
    let server = Server::start("xray", &config, "json", &["run", "-c", "{}"]);
    // 用伴随 TCP 入站确认 Xray 已完成配置加载并绑定全部入站，避免固定 sleep 碰运气。
    wait_tcp(ready).await;
    server
}

async fn setup_xray(seed_base: u8) -> WgServer {
    let port = free_port();
    let (client_priv, client_pub, _, _) = keypair(seed_base);
    let (server_priv, server_pub, _, _) = keypair(seed_base + 1);
    let (psk, _, _, _) = keypair(seed_base + 2);
    let xray = start_xray_wg(port, &server_priv, &client_pub, &psk).await;
    WgServer { _xray: xray, port, client_priv, server_pub, psk }
}

impl WgServer {
    fn settings(&self) -> String {
        format!(
            "private_key = \"{}\"\naddresses = [\"10.0.0.2/32\"]\n\
             [[peers]]\npublic_key = \"{}\"\nshared_key = \"{}\"\n\
             allowed = [\"0.0.0.0/0\"]\n",
            self.client_priv, self.server_pub, self.psk
        )
    }

    fn line_to(&self, port: u16) -> Arc<dyn Line> {
        Arc::new(ViaVirtual(testing::line("wireguard", port, &self.settings())))
    }
}

/// 站在中间转发 UDP 的，能记下客户端用过哪些本机端口，也能装作换网络（把旧端口黑洞）。
struct Middle {
    port: u16,
    network: Arc<Mutex<Network>>,
    _task: tokio::task::AbortHandle,
}

#[derive(Default)]
struct Network {
    /// 服务端现在在哪个端口。
    server: u16,
    seen: HashSet<SocketAddr>,
    lost: HashSet<SocketAddr>,
}

impl Drop for Middle {
    fn drop(&mut self) {
        self._task.abort();
    }
}

impl Middle {
    fn seen(&self) -> usize {
        self.network.lock().unwrap().seen.len()
    }

    /// 服务端换成另一个端口上的那个，客户端看不出来。
    fn retarget(&self, server: u16) {
        self.network.lock().unwrap().server = server;
    }

    fn switch(&self) {
        let mut net = self.network.lock().unwrap();
        net.lost = net.seen.clone();
    }
}

async fn middle(server: u16) -> Middle {
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let port = front.local_addr().unwrap().port();
    let network = Arc::new(Mutex::new(Network { server, ..Network::default() }));
    let shared = network.clone();
    let task = tokio::spawn(async move {
        let back = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (mut client, mut a, mut b) = (None, vec![0u8; 2048], vec![0u8; 2048]);
        loop {
            tokio::select! {
                Ok((n, from)) = front.recv_from(&mut a) => {
                    let (pass, server) = {
                        let mut net = shared.lock().unwrap();
                        net.seen.insert(from);
                        (!net.lost.contains(&from), net.server)
                    };
                    if pass {
                        client = Some(from);
                        let _ = back.send_to(&a[..n], (Ipv4Addr::LOCALHOST, server)).await;
                    }
                }
                Ok((n, _)) = back.recv_from(&mut b) => {
                    if let Some(to) = client {
                        let pass = !shared.lock().unwrap().lost.contains(&to);
                        if pass {
                            let _ = front.send_to(&b[..n], to).await;
                        }
                    }
                }
            }
        }
    });
    Middle { port, network, _task: task.abort_handle() }
}

async fn echo_once(line: &dyn Line, dest: &model::Dest) -> Result<(), LineError> {
    let mut s = line.open(dest).await?;
    s.write_all(b"Eping").await.map_err(|_| LineError::Closed)?;
    s.flush().await.map_err(|_| LineError::Closed)?;
    let mut back = [0u8; 4];
    s.read_exact(&mut back).await.map_err(|_| LineError::Closed)?;
    assert_eq!(&back, b"ping");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exercise_and_udp_against_xray() {
    let s = setup_xray(40).await;
    let line = s.line_to(s.port);
    exercise(&*line).await;

    // Xray freedom 开启 redirect 时单个 UDP 会话会固定到首个目标端口，
    // 所以对 Xray 分别用两条数据报通道测两个目标；单通道复用多目标在 units.rs 的自建对端里测。
    let (one, two) = (udp_target().await, udp_target().await);
    let (d1, d2) =
        (within(line.datagrams()).await.unwrap(), within(line.datagrams()).await.unwrap());
    for size in [1usize, 300, 1200] {
        for (d, to, shift) in [(&d1, &one, 0), (&d2, &two, 7)] {
            let data: Bytes = (shift..shift + size).map(pattern).collect();
            d.send(to, data.clone()).await.unwrap();
            let (from, back) = within(d.recv()).await.unwrap();
            assert_eq!((&from, back), (to, data), "UDP {size} 字节");
        }
    }
    line.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovers_after_server_restart_and_port_switch() {
    let port = free_port();
    let (client_priv, client_pub, _, _) = keypair(50);
    let (server_priv, server_pub, _, _) = keypair(51);
    let (psk, _, _, _) = keypair(52);
    let mut first = start_xray_wg(port, &server_priv, &client_pub, &psk).await;

    let way = middle(port).await;
    let toml = format!(
        "private_key = \"{client_priv}\"\naddresses = [\"10.0.0.2/32\"]\n\
         [[peers]]\npublic_key = \"{server_pub}\"\nshared_key = \"{psk}\"\n\
         allowed = [\"0.0.0.0/0\"]\n"
    );
    let line: Arc<dyn Line> = Arc::new(ViaVirtual(testing::line("wireguard", way.port, &toml)));
    let dest = target().await;

    within(echo_once(&*line, &dest)).await.unwrap();
    assert_eq!(way.seen(), 1);

    // 1. 服务端重启：旧会话失效，没回音时先在原端口重新握手，有人应就不换端口。
    // 第二个事先开好，一瞬间切过去：真的重启要看机器快慢，停过三秒就该换端口了。
    let again = free_port();
    let _second = start_xray_wg(again, &server_priv, &client_pub, &psk).await;
    first.kill();
    way.retarget(again);
    within(echo_once(&*line, &dest)).await.unwrap();
    assert_eq!(way.seen(), 1, "路没断，不用换端口");

    // 2. 模拟换网络（旧本机端口全部黑洞）：3 秒无回应后自动换一个本机端口并恢复。
    way.switch();
    within(echo_once(&*line, &dest)).await.unwrap();
    assert_eq!(way.seen(), 2, "换网络后必须换成新的本机端口");

    // 3. 只发不收：对端认得我们，只是没话说。会话不断，端口不换。
    let quiet = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let to = quiet.local_addr().unwrap().into();
    let packets = within(line.datagrams()).await.unwrap();
    for n in 0..50u8 {
        packets.send(&to, vec![n; 100].into()).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let mut buf = [0; 200];
    for n in 0..50u8 {
        let got = within(quiet.recv(&mut buf)).await.unwrap();
        assert_eq!((got, buf[0]), (100, n), "一个都不该丢");
    }
    assert_eq!(way.seen(), 2);

    line.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_key_fails_within_ten_seconds() {
    let s = setup_xray(60).await;
    let (_, wrong_pub, _, _) = keypair(69);
    let toml = format!(
        "private_key = \"{}\"\naddresses = [\"10.0.0.2/32\"]\n\
         [[peers]]\npublic_key = \"{wrong_pub}\"\nshared_key = \"{}\"\n\
         allowed = [\"0.0.0.0/0\"]\n",
        s.client_priv, s.psk
    );
    let line: Arc<dyn Line> = Arc::new(ViaVirtual(testing::line("wireguard", s.port, &toml)));
    let dest = target().await;
    let t0 = Instant::now();
    let err = within(line.open(&dest)).await.err().expect("密钥错不能连上");
    let elapsed = t0.elapsed();
    assert!(matches!(err, LineError::Timeout), "期望超时报错，实际 {err:?}");
    assert!(elapsed <= Duration::from_secs(12), "握手失败等待过久：{elapsed:?}");
    line.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closes_at_once() {
    let s = setup_xray(70).await;
    let line = s.line_to(s.port);
    let dest = target().await;
    let mut c = open(&*line, &dest).await;
    c.write_all(b"E").await.unwrap();
    let d = within(line.datagrams()).await.unwrap();
    line.close();
    assert!(within(c.read_u8()).await.is_err());
    assert!(matches!(within(d.recv()).await, Err(LineError::Closed)));
    assert!(matches!(line.open(&dest).await, Err(LineError::Closed)));
}

/// 先走另一条线路再到服务器。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn works_through_another_line() {
    let (_server, front) = testing::front().await;
    let s = setup_xray(90).await;
    let line = ViaVirtual(testing::line_over(&front, "wireguard", s.port, &s.settings()));
    exercise(&line).await;
    line.0.moved();
    echo_once(&line, &target().await).await.unwrap();
    line.close();
}
