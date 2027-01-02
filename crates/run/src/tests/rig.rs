//! 测试用的台子：假线路、假目标、数直连次数的拨号口。

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use hello::Hello;
use line::{
    Ask, BoxFuture, BuildError, Datagrams, Dial, Families, Line, LineError, Parts, Pong, Stream,
};
use model::{Dest, Host, Plan};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, mpsc};

use super::chain::{Hop, Named};
use crate::dial::Dialer;
use crate::engine::Engine;
use crate::exit::Exit;

/// 数一数直接往外拨了几次。
#[derive(Default)]
pub struct Counting(pub AtomicUsize);

/// 计划里没写解析服务器时，拨号口不需要知道计划。
pub fn outlet() -> Dialer {
    Dialer::new(Arc::default(), Arc::new(Exit::new(None)))
}

impl Dial for Counting {
    fn tcp<'a>(&'a self, to: &'a Dest) -> BoxFuture<'a, io::Result<TcpStream>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { outlet().tcp(to).await })
    }
    fn resolve<'a>(&'a self, host: &'a Host) -> BoxFuture<'a, io::Result<IpAddr>> {
        Box::pin(async move { outlet().resolve(host).await })
    }
    fn udp(&self, to: SocketAddr) -> io::Result<UdpSocket> {
        self.0.fetch_add(1, Ordering::SeqCst);
        outlet().udp(to)
    }
    fn ping<'a>(&'a self, to: IpAddr, ask: &'a Ask) -> BoxFuture<'a, io::Result<Pong>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { outlet().ping(to, ask).await })
    }
}

/// 把收到的原样送回来的线路。
struct Echo;

impl Line for Echo {
    fn open<'a>(&'a self, _dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Box::pin(async {
            let (near, far) = duplex(64 << 10);
            tokio::spawn(async move {
                let (mut r, mut w) = tokio::io::split(far);
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            });
            Ok(Box::new(near) as Stream)
        })
    }
    fn datagrams(&self) -> BoxFuture<'_, Result<Arc<dyn Datagrams>, LineError>> {
        Box::pin(async {
            let (send, recv) = mpsc::channel(8);
            Ok(Arc::new(EchoPackets(send, Mutex::new(recv))) as Arc<dyn Datagrams>)
        })
    }
    fn carries_datagrams(&self) -> bool {
        true
    }
}

struct EchoPackets(mpsc::Sender<(Dest, Bytes)>, Mutex<mpsc::Receiver<(Dest, Bytes)>>);

impl Datagrams for EchoPackets {
    fn send<'a>(&'a self, to: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(
            async move { self.0.send((to.clone(), data)).await.map_err(|_| LineError::Closed) },
        )
    }
    fn recv(&self) -> BoxFuture<'_, Result<(Dest, Bytes), LineError>> {
        Box::pin(async { self.1.lock().await.recv().await.ok_or(LineError::Closed) })
    }
}

/// 像 `Echo`，只是不能传数据报。
struct TcpOnly;

impl Line for TcpOnly {
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Echo.open(dest)
    }
}

/// 那一头就是解析服务器的线路：问什么都答 192.0.2.7。
struct Resolving;

/// 开过几条通道。
pub static CHANNELS: AtomicUsize = AtomicUsize::new(0);

impl Line for Resolving {
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Echo.open(dest)
    }
    fn datagrams(&self) -> BoxFuture<'_, Result<Arc<dyn Datagrams>, LineError>> {
        Box::pin(async {
            CHANNELS.fetch_add(1, Ordering::SeqCst);
            let (send, recv) = mpsc::channel(64);
            Ok(Arc::new(Answers(send, Mutex::new(recv))) as Arc<dyn Datagrams>)
        })
    }
    fn carries_datagrams(&self) -> bool {
        true
    }
}

/// 那头不会查域名、只通 IPv4 的线路，像 WireGuard。给它域名就出错。
struct Flat;

impl Line for Flat {
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Box::pin(async move {
            dest.host.ip().filter(|ip| ip.is_ipv4()).ok_or(LineError::Target)?;
            Echo.open(dest).await
        })
    }
    fn datagrams(&self) -> BoxFuture<'_, Result<Arc<dyn Datagrams>, LineError>> {
        Echo.datagrams()
    }
    fn carries_datagrams(&self) -> bool {
        true
    }
    fn only_addresses(&self) -> Option<Families> {
        Some(Families { v4: true, v6: false })
    }
}

/// 也是解析服务器，但每条通道只答一次，以后就没有回音了，像换了网络那样。
struct Fading;

impl Line for Fading {
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Echo.open(dest)
    }
    fn datagrams(&self) -> BoxFuture<'_, Result<Arc<dyn Datagrams>, LineError>> {
        Box::pin(async {
            let (send, recv) = mpsc::channel(64);
            let answers = Answers(send, Mutex::new(recv));
            Ok(Arc::new(Once(answers, AtomicUsize::new(0))) as Arc<dyn Datagrams>)
        })
    }
    fn carries_datagrams(&self) -> bool {
        true
    }
}

struct Once(Answers, AtomicUsize);

impl Datagrams for Once {
    fn send<'a>(&'a self, to: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(async move {
            match self.1.fetch_add(1, Ordering::SeqCst) {
                0 => self.0.send(to, data).await,
                _ => Ok(()),
            }
        })
    }
    fn recv(&self) -> BoxFuture<'_, Result<(Dest, Bytes), LineError>> {
        self.0.recv()
    }
}

struct Answers(mpsc::Sender<(Dest, Bytes)>, Mutex<mpsc::Receiver<(Dest, Bytes)>>);

impl Datagrams for Answers {
    fn send<'a>(&'a self, to: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(async move {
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

/// 回答时只写地址的线路，像 HY2：`乙.example` 这样的域名，地址是 203.0.113.加上头一个字节。
/// 网络换了，它开着的连接能跟着搬。
struct ByAddress;

impl Line for ByAddress {
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Echo.open(dest)
    }
    fn datagrams(&self) -> BoxFuture<'_, Result<Arc<dyn Datagrams>, LineError>> {
        Box::pin(async {
            let (send, recv) = mpsc::channel(8);
            Ok(Arc::new(Addressed(EchoPackets(send, Mutex::new(recv)))) as Arc<dyn Datagrams>)
        })
    }
    fn carries_datagrams(&self) -> bool {
        true
    }
    fn moved(&self) -> bool {
        true
    }
}

struct Addressed(EchoPackets);

impl Datagrams for Addressed {
    fn send<'a>(&'a self, to: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(async move {
            let Host::Name(name) = &to.host else { return self.0.send(to, data).await };
            let ip: IpAddr = [203, 0, 113, name.as_bytes()[0]].into();
            self.0.send(&Dest::new(ip.into(), to.port), data).await
        })
    }
    fn recv(&self) -> BoxFuture<'_, Result<(Dest, Bytes), LineError>> {
        self.0.recv()
    }
}

/// 断了的线路。
struct Dead;

impl Line for Dead {
    fn open<'a>(&'a self, _dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Box::pin(async { Err(LineError::Closed) })
    }
}

/// 可以随时拉断、调快慢的线路。每个请求回一个 204，并说明是哪条线路回的。
struct Switched {
    line: u16,
    /// 只答一次，再问就断开。
    once: bool,
}

/// 每条的快慢，没有就是断了。
static SWITCHES: std::sync::Mutex<BTreeMap<u16, Option<Duration>>> =
    std::sync::Mutex::new(BTreeMap::new());

/// 各个测试一起跑，所以编号（写在 `port` 里）不能重。
pub fn switch(line: u16, to: Option<u64>) {
    SWITCHES.lock().unwrap().insert(line, to.map(Duration::from_millis));
}

fn speed(line: u16) -> Option<Duration> {
    SWITCHES.lock().unwrap().get(&line).copied().flatten()
}

impl Line for Switched {
    fn open<'a>(&'a self, _dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        let (line, once) = (self.line, self.once);
        Box::pin(async move {
            speed(line).ok_or(LineError::Closed)?;
            let (near, mut far) = duplex(64 << 10);
            tokio::spawn(async move {
                let (mut head, mut answered) = (Vec::new(), false);
                while far.read_buf(&mut head).await.is_ok_and(|n| n > 0) {
                    if head.ends_with(b"\r\n\r\n") {
                        if once && answered {
                            return;
                        }
                        answered = true;
                        let Some(speed) = speed(line) else { return };
                        tokio::time::sleep(speed).await;
                        let answer = format!("HTTP/1.1 204 OK\r\nX-Line: {line:05}\r\n\r\n");
                        far.write_all(answer.as_bytes()).await.unwrap();
                        head.clear();
                    }
                }
            });
            Ok(Box::new(near) as Stream)
        })
    }
}

fn build(parts: Parts) -> Result<Arc<dyn Line>, BuildError> {
    match &*parts.kind {
        "echo" => Ok(Arc::new(Echo)),
        "switch" => Ok(Arc::new(Switched { line: parts.server.port, once: false })),
        "once" => Ok(Arc::new(Switched { line: parts.server.port, once: true })),
        "tcp_only" => Ok(Arc::new(TcpOnly)),
        "resolving" => Ok(Arc::new(Resolving)),
        "fading" => Ok(Arc::new(Fading)),
        "flat" => Ok(Arc::new(Flat)),
        "by_address" => Ok(Arc::new(ByAddress)),
        "dead" => Ok(Arc::new(Dead)),
        "named" => Ok(Arc::new(Named(parts.server))),
        "hop" => Ok(Arc::new(Hop::new(parts))),
        _ => Err(BuildError::UnknownKind),
    }
}

const LINES: &str = "
[[line]]
name = \"通\"
kind = \"echo\"
server = \"a.example\"
port = 1
[[line]]
name = \"二\"
kind = \"echo\"
server = \"b.example\"
port = 1
[[line]]
name = \"断\"
kind = \"dead\"
server = \"a.example\"
port = 1
";

/// 选中的线路不在了。
pub const GONE: &str = "[send]\nall = {group=\"组\"}\n[[group]]\nname=\"组\"\nhow=\"pick\"\npicked={line=\"没有这条\"}\nmembers=[{line=\"通\"}, \"direct\"]";
/// 还没有选。
pub const NOT_PICKED: &str = "[send]\nall = {group=\"组\"}\n[[group]]\nname=\"组\"\nhow=\"pick\"\nmembers=[\"direct\", {line=\"通\"}]";

pub fn plan(send: &str) -> Plan {
    let listen = "[[listen]]\naddress = \"127.0.0.1:0\"";
    let listen = if send.contains("[[listen]]") { "" } else { listen };
    Plan::parse(&format!("format = 2\n{listen}\n{send}\n{LINES}")).unwrap_or_else(|e| panic!("{e}"))
}

pub async fn engine(send: &str) -> (Engine, Arc<Counting>) {
    let dial = Arc::new(Counting::default());
    let hello = Arc::new(Hello::load(None).unwrap());
    let given = dial.clone();
    (Engine::with(plan(send), hello, None, |_| given, build).await.unwrap(), dial)
}

/// 唯一的那个本机口子。
pub fn gate(engine: &Engine) -> SocketAddr {
    engine.addresses()[0]
}

/// 用 SOCKS5 请求一个目标，返回连接和回话代号。
pub async fn ask(engine: &Engine, command: u8, dest: SocketAddr) -> (TcpStream, [u8; 10]) {
    let mut conn = TcpStream::connect(gate(engine)).await.unwrap();
    conn.write_all(&[5, 1, 0, 5, command, 0, 1]).await.unwrap();
    let SocketAddr::V4(dest) = dest else { panic!() };
    conn.write_all(&dest.ip().octets()).await.unwrap();
    conn.write_all(&dest.port().to_be_bytes()).await.unwrap();
    let mut answer = [0; 12];
    conn.read_exact(&mut answer).await.unwrap();
    (conn, answer[2..].try_into().unwrap())
}

/// 请求一个域名，返回成没成。
pub async fn ask_name(engine: &Engine, name: &str) -> bool {
    ask_at(engine, name, 443).await
}

pub async fn ask_at(engine: &Engine, name: &str, port: u16) -> bool {
    let mut conn = TcpStream::connect(gate(engine)).await.unwrap();
    let mut head = vec![5, 1, 0, 5, 1, 0, 3, u8::try_from(name.len()).unwrap()];
    head.extend(name.bytes());
    head.extend(port.to_be_bytes());
    conn.write_all(&head).await.unwrap();
    let mut answer = [0; 12];
    conn.read_exact(&mut answer).await.unwrap();
    answer[3] == 0
}

/// 一个真实的目标，数有几条连接直接找上门。
pub async fn target() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            let _ = conn.write_all(b"direct").await;
        }
    });
    (address, count)
}
