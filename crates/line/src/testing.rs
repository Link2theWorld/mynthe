//! 各协议的对端测试共用的东西：拨号口、测试目标、启动官方服务端。只在测试时编译。
//!
//! 官方服务端放在仓库根目录的 `.tools/bin`（不进仓库），证书由 `e2e/make_certs.sh` 生成。
//! 两样都从当前文件夹往上找，所以在子工作区里跑也找得到。

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use model::{Dest, Host};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::{BoxFuture, BuildError, Dial, Line, Parts, Stream, Through, UdpWire, Wire};

/// 测试证书上写的域名。
pub const NAME: &str = "test.example";

struct Plain;

impl Dial for Plain {
    fn tcp<'a>(&'a self, to: &'a Dest) -> BoxFuture<'a, io::Result<TcpStream>> {
        Box::pin(async move {
            let ip = self.resolve(&to.host).await?;
            let stream = TcpStream::connect((ip, to.port)).await?;
            stream.set_nodelay(true)?;
            Ok(stream)
        })
    }

    fn resolve<'a>(&'a self, host: &'a Host) -> BoxFuture<'a, io::Result<IpAddr>> {
        Box::pin(async move { host.ip().ok_or_else(|| io::Error::other("测试里只用 IP")) })
    }

    fn udp(&self, _to: SocketAddr) -> io::Result<UdpSocket> {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
        socket.set_nonblocking(true)?;
        UdpSocket::from_std(socket)
    }
}

fn above(relative: &str) -> PathBuf {
    let start = Path::new(env!("CARGO_MANIFEST_DIR"));
    let found = start.ancestors().map(|p| p.join(relative)).find(|p| p.exists());
    found.unwrap_or_else(|| panic!("找不到 {relative}，先准备好官方服务端和测试证书"))
}

pub fn tool(name: &str) -> PathBuf {
    above(".tools/bin").join(name)
}

pub fn cert(name: &str) -> String {
    // 要写进官方程序的设置里，反斜杠在那里有别的意思。Windows 也认正斜杠。
    above("e2e/certs").join(name).to_str().unwrap().replace('\\', "/")
}

/// 建一条线路。`settings` 是 TOML 写的协议设置。信任测试用的根证书。
pub fn line(kind: &str, port: u16, settings: &str) -> Arc<dyn Line> {
    try_line(kind, port, settings).unwrap()
}

pub fn try_line(kind: &str, port: u16, settings: &str) -> Result<Arc<dyn Line>, BuildError> {
    crate::build(parts(kind, port, settings))
}

pub fn parts(kind: &str, port: u16, settings: &str) -> Parts {
    let root = std::fs::read(cert("root.pem")).unwrap();
    Parts {
        kind: kind.into(),
        server: Dest::new(Host::V4(Ipv4Addr::LOCALHOST), port),
        settings: toml::from_str(settings).unwrap(),
        dial: Arc::new(Plain),
        hello: Arc::new(hello::Hello::load(Some(root)).unwrap()),
    }
}

/// 一条先走 `front` 再去自己服务器的线路。
pub fn line_over(front: &Arc<dyn Line>, kind: &str, port: u16, settings: &str) -> Arc<dyn Line> {
    let dial = Arc::new(Over(front.clone()));
    crate::build(Parts { dial, ..parts(kind, port, settings) }).unwrap()
}

/// 当前一段用的线路：官方服务端开的 SOCKS5，数据报也能传。
pub async fn front() -> (Server, Arc<dyn Line>) {
    let port = free_port();
    let config = format!(
        r#"{{"log":{{"loglevel":"warning"}},
        "inbounds":[{{"listen":"127.0.0.1","port":{port},"protocol":"socks",
          "settings":{{"auth":"noauth","udp":true,"ip":"127.0.0.1"}}}}],
        "outbounds":[{{"sendThrough":"127.0.0.1","protocol":"freedom","settings":{{"finalRules":[{{"action":"allow"}}]}}}}]}}"#
    );
    let server = Server::start("xray", &config, "json", &["run", "-c", "{}"]);
    wait_tcp(port).await;
    (server, line("socks5", port, ""))
}

/// 只许从另一条线路里穿过去的拨号口，自己一步也不许出去。
struct Over(Arc<dyn Line>);

impl Dial for Over {
    fn wire<'a>(&'a self, server: &'a Dest) -> BoxFuture<'a, io::Result<Wire>> {
        Box::pin(async move { Ok(Wire::Over(self.0.open(server).await?)) })
    }

    fn locate<'a>(&'a self, server: &'a Dest) -> BoxFuture<'a, io::Result<Dest>> {
        Box::pin(async move { Ok(server.clone()) })
    }

    fn udp_wire(&self, server: &Dest) -> io::Result<UdpWire> {
        let (front, server) = (self.0.clone(), server.clone());
        let open = async move { Ok((front.datagrams().await?, server)) };
        Ok(UdpWire::Over(Through::new(Box::pin(open))))
    }

    fn tcp<'a>(&'a self, _: &'a Dest) -> BoxFuture<'a, io::Result<TcpStream>> {
        panic!("自己直接连出去了")
    }

    fn resolve<'a>(&'a self, _: &'a Host) -> BoxFuture<'a, io::Result<IpAddr>> {
        panic!("自己查了服务器的地址")
    }

    fn udp(&self, _: SocketAddr) -> io::Result<UdpSocket> {
        panic!("自己直接发出去了")
    }
}

/// 一个正在跑的官方服务端，丢掉就停。
pub struct Server {
    child: Child,
    _folder: Folder,
}

struct Folder(PathBuf);
impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    /// 写好设置文件再启动。`args` 里的 `{}` 会换成设置文件的路径。
    pub fn start(program: &str, config: &str, extension: &str, args: &[&str]) -> Self {
        let id = format!("mynthe-{program}-{}-{}", std::process::id(), free_port());
        let folder = Folder(std::env::temp_dir().join(id));
        std::fs::create_dir_all(&folder.0).unwrap();
        let file = folder.0.join(format!("config.{extension}"));
        std::fs::write(&file, config).unwrap();
        let args = args.iter().map(|a| a.replace("{}", file.to_str().unwrap()));
        let log = || {
            if std::env::var_os("SERVER_LOG").is_some() { Stdio::inherit() } else { Stdio::null() }
        };
        let child = Command::new(tool(program))
            .args(args)
            .current_dir(&folder.0)
            .stdout(log())
            .stderr(log())
            .spawn()
            .unwrap();
        Self { child, _folder: folder }
    }

    /// 把服务端杀掉，用来测断线。
    pub fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub use spare::port as free_port;

/// 等一个 UDP 端口被服务端占上。机器忙的时候，官方程序要好几秒才开得起来。
/// 不能用“占一下试试”的办法：正好占着的那一刻，官方程序就开不了，直接退出了。
pub fn wait_udp(port: u16) {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    socket.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
    let start = Instant::now();
    // 没人听的端口，系统会马上说“拒绝”；有人听就没有回音。
    let refused = |e: io::Error| e.kind() == io::ErrorKind::ConnectionRefused;
    while socket.send(&[0]).is_err_and(refused) || socket.recv(&mut [0]).is_err_and(refused) {
        assert!(start.elapsed() < Duration::from_secs(20), "UDP 端口 {port} 一直没开");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// 等一个 TCP 端口开起来。
pub async fn wait_tcp(port: u16) {
    let start = Instant::now();
    while TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.is_err() {
        assert!(start.elapsed() < Duration::from_secs(10), "服务端没有启动");
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

/// 测试目标。头一个字节说要干什么：`E` 原样回；`D` 加 8 字节长度，回这么多数据；
/// `U` 加 8 字节长度，收够以后回一个 `!`。
pub async fn target() -> Dest {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            tokio::spawn(serve(conn));
        }
    });
    addr.into()
}

/// 先开口的目标：一连上就发 `hello`，之后原样回。
pub async fn talker() -> Dest {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                conn.write_all(b"hello").await?;
                let (mut r, mut w) = conn.split();
                tokio::io::copy(&mut r, &mut w).await
            });
        }
    });
    addr.into()
}

pub fn pattern(at: usize) -> u8 {
    (at.wrapping_mul(31) ^ (at >> 11)) as u8
}

async fn serve(mut conn: TcpStream) -> io::Result<()> {
    match conn.read_u8().await? {
        b'E' => {
            let (mut r, mut w) = conn.split();
            tokio::io::copy(&mut r, &mut w).await?;
            w.shutdown().await
        }
        b'D' => {
            let total = usize::try_from(conn.read_u64().await?).unwrap();
            let mut at = 0;
            while at < total {
                let n = (total - at).min(1 << 16);
                let block: Vec<u8> = (at..at + n).map(pattern).collect();
                conn.write_all(&block).await?;
                at += n;
            }
            conn.shutdown().await
        }
        b'U' => {
            let total = usize::try_from(conn.read_u64().await?).unwrap();
            let (mut at, mut buf) = (0, vec![0; 1 << 16]);
            while at < total {
                let n = conn.read(&mut buf).await?;
                if n == 0 || buf[..n].iter().enumerate().any(|(i, b)| *b != pattern(at + i)) {
                    return Ok(());
                }
                at += n;
            }
            conn.write_all(b"!").await
        }
        _ => Ok(()),
    }
}

/// UDP 目标：原样回。
pub async fn udp_target() -> Dest {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0; 1 << 16];
        while let Ok((n, from)) = spare::hear(&socket, &mut buf).await {
            let _ = socket.send_to(&buf[..n], from).await;
        }
    });
    addr.into()
}

/// 每条线路都要过的一遍：小往返、大下载、大上传、服务器先开口、关闭。
pub async fn exercise(line: &dyn Line) {
    let dest = target().await;

    let mut s = open(line, &dest).await;
    s.write_all(b"E").await.unwrap();
    for size in [1usize, 100, 5000, 70_000] {
        let data: Vec<u8> = (0..size).map(pattern).collect();
        s.write_all(&data).await.unwrap();
        s.flush().await.unwrap();
        let mut back = vec![0; size];
        within(s.read_exact(&mut back)).await.unwrap();
        assert_eq!(back, data, "往返 {size} 字节");
    }

    let total = 20 << 20;
    let mut s = open(line, &dest).await;
    s.write_all(b"D").await.unwrap();
    s.write_u64(total as u64).await.unwrap();
    s.flush().await.unwrap();
    let mut back = Vec::new();
    within(s.read_to_end(&mut back)).await.unwrap();
    assert_eq!(back.len(), total);
    assert!(back.iter().enumerate().all(|(i, b)| *b == pattern(i)), "下载的内容不对");

    let mut s = open(line, &dest).await;
    s.write_all(b"U").await.unwrap();
    s.write_u64(total as u64).await.unwrap();
    let data: Vec<u8> = (0..total).map(pattern).collect();
    within(s.write_all(&data)).await.unwrap();
    s.flush().await.unwrap();
    assert_eq!(within(s.read_u8()).await.unwrap(), b'!', "上传的内容不对");

    // 我方先说完，对方还没说完的照样收得全。
    let mut s = open(line, &dest).await;
    s.write_all(b"D").await.unwrap();
    s.write_u64(1 << 20).await.unwrap();
    s.shutdown().await.unwrap();
    let mut back = Vec::new();
    let end = tokio::time::timeout(Duration::from_secs(20), s.read_to_end(&mut back)).await;
    assert!(
        matches!(end, Ok(Ok(_))) && back.len() == 1 << 20,
        "我方先说完以后收到的不全：收到 {} 字节，{end:?}",
        back.len()
    );

    let mut s = open(line, &talker().await).await;
    s.flush().await.unwrap(); // 还没有数据可发，也要把请求头送出去
    let mut first = [0; 5];
    within(s.read_exact(&mut first)).await.unwrap();
    assert_eq!(&first, b"hello");
}

pub async fn open(line: &dyn Line, dest: &Dest) -> Stream {
    within(line.open(dest)).await.unwrap_or_else(|e| panic!("开不了连接：{e}"))
}

pub async fn within<F: Future>(f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(20), f).await.expect("等得太久")
}
