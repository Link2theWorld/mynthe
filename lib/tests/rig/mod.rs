//! 台子：装成界面的、装成手机上别的软件的、装成外面服务器的。

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::RawFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::thread;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use model::{Program, Transport};
use mynthe::{App, Core, Guard};
use pool::{BoxFuture, Stream};
use serde_json::{Value, json};
use stack::{Packets, Shape, Stack};
use system::card::{Card, Handle, pair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::time::timeout;

const PATIENCE: Duration = Duration::from_secs(5);

/// 数描述符和线程的时候不能有别的测试在跑。
pub fn turn() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(PoisonError::into_inner)
}

const NAMES: &str = "dns: {enable: true, enhanced-mode: fake-ip, fake-ip-range: 10.117.0.1/16, \
                     nameserver: ['udp://192.0.2.53']}\n";
pub const DIRECT_ONLY: &str = "dns: {enable: true, enhanced-mode: fake-ip, \
    fake-ip-range: 10.117.0.1/16, nameserver: ['udp://192.0.2.53']}\nrules: ['MATCH,DIRECT']\n";

/// 程序那头的地址，和它以为自己连的是哪里。
type Ends = (SocketAddr, SocketAddr);

/// 界面那一头记下来的。
pub struct Seen {
    pub said: AtomicUsize,
    lines: Mutex<VecDeque<Value>>,
    news: Condvar,
    pub guard: Mutex<Guard>,
    pub guarded: AtomicUsize,
    pub owner: Mutex<Option<Program>>,
    pub asked: Mutex<Vec<Ends>>,
    /// 按包进出时，核心送来的报文往这里放。
    packets: Mutex<Option<UnboundedSender<BytesMut>>>,
}

struct Front(Arc<Seen>);

impl App for Front {
    fn say(&self, text: &[u8]) {
        self.0.said.fetch_add(1, SeqCst);
        self.0.lines.lock().unwrap().push_back(serde_json::from_slice(text).unwrap());
        self.0.news.notify_all();
    }
    fn guard(&self, socket: i32) -> Guard {
        assert!(is_open(socket));
        self.0.guarded.fetch_add(1, SeqCst);
        *self.0.guard.lock().unwrap()
    }
    fn whose(&self, _: Transport, from: SocketAddr, to: SocketAddr) -> Option<Program> {
        self.0.asked.lock().unwrap().push((from, to));
        self.0.owner.lock().unwrap().clone()
    }
    fn send(&self, packets: &[BytesMut]) {
        let to = self.0.packets.lock().unwrap();
        packets.iter().for_each(|p| drop(to.as_ref().unwrap().send(p.clone())));
    }
}

/// 按包进出的那头：报文一批一批交给核心。
struct Hand {
    core: Weak<Core>,
    from: tokio::sync::Mutex<UnboundedReceiver<BytesMut>>,
}

impl Packets for Hand {
    fn recv<'a>(&'a self, into: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            into.push(self.from.lock().await.recv().await.ok_or(io::ErrorKind::BrokenPipe)?);
            Ok(())
        })
    }
    fn send<'a>(&'a self, from: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let core = self.core.upgrade().ok_or(io::ErrorKind::BrokenPipe)?;
            core.feed(std::mem::take(from).iter().map(|p| &p[..]));
            Ok(())
        })
    }
}

/// 界面。
pub struct Ui {
    pub core: Arc<Core>,
    pub app: Arc<Seen>,
    next: AtomicU64,
    home: PathBuf,
}

impl Drop for Ui {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

impl Ui {
    pub fn start() -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let at = format!("mynthe-lib-{}-{}", std::process::id(), COUNT.fetch_add(1, SeqCst));
        let home = std::env::temp_dir().join(at);
        std::fs::create_dir_all(&home).unwrap();
        let app = Arc::new(Seen {
            said: AtomicUsize::new(0),
            lines: Mutex::default(),
            news: Condvar::new(),
            guard: Mutex::new(Guard::Done),
            guarded: AtomicUsize::new(0),
            owner: Mutex::default(),
            asked: Mutex::default(),
            packets: Mutex::default(),
        });
        let core = Arc::new(Core::open(Box::new(Front(app.clone())), None).unwrap());
        Self { core, app, next: AtomicU64::new(1), home }
    }

    /// 下一条核心说的。
    pub fn hear(&self) -> Value {
        let lines = self.app.lines.lock().unwrap();
        let wait = self.app.news.wait_timeout_while(lines, PATIENCE, |l| l.is_empty());
        wait.unwrap().0.pop_front().expect("核心一直不说话")
    }

    /// 出错时回是哪一种。
    pub fn ask(&self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.next.fetch_add(1, SeqCst);
        let said = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        self.core.tell(said.to_string().as_bytes()).unwrap();
        loop {
            let got = self.hear();
            if got["id"] == id {
                let kind = got["error"]["data"]["kind"].as_str();
                return kind.map_or(Ok(got["result"].clone()), |kind| Err(kind.into()));
            }
        }
    }

    pub fn greet(&self) {
        self.ask("core.hello", json!({ "protocol": { "min": 1, "max": 1 } })).unwrap();
        self.ask("core.init", json!({ "home": self.home })).unwrap();
    }

    pub fn apply(&self, text: &str) -> Result<Value, String> {
        let at = self.home.join("config.yaml");
        std::fs::write(&at, text).unwrap();
        self.ask("config.apply", json!({ "source": { "whole": { "path": at } } }))
    }

    /// 一路到开起来，还没交网卡。
    pub fn up(&self, text: &str) {
        self.greet();
        self.apply(text).unwrap();
        self.ask("engine.start", json!({})).unwrap();
    }

    pub fn attach(&self, far: &Far) {
        self.attach_as(far, true);
    }

    pub fn attach_as(&self, far: &Far, ours: bool) {
        let addresses = json!(["10.117.0.1/30"]);
        let card = json!({ "fd": far.near, "close": ours, "mtu": 9000, "addresses": addresses });
        self.ask("card.attach", card).unwrap();
    }

    pub fn state(&self) -> Value {
        self.ask("engine.state", json!({})).unwrap()["snapshot"].clone()
    }

    pub fn until(&self, right: impl Fn(&Value) -> bool) -> Value {
        let start = Instant::now();
        loop {
            let state = self.state();
            if right(&state) {
                return state;
            }
            assert!(start.elapsed() < Duration::from_secs(2), "{state}");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

/// 网卡那一头：手机上别的软件。
pub struct Far {
    /// 交给核心的那个描述符。
    pub near: RawFd,
    /// 它是哪一个套接字。关掉以后，核心可能马上又拿到同一个号码。
    mark: Option<u64>,
    card: Arc<dyn Packets>,
    stack: Stack,
    runtime: Runtime,
}

impl Far {
    pub fn new() -> Self {
        let (near, far) = pair().unwrap();
        Self::over(near, || Arc::new(Card::new(Handle::take(far, true), false, true).unwrap()))
    }

    /// 没有描述符，按包进出的。
    pub fn by_hand(ui: &Ui) -> Self {
        let (to, from) = unbounded_channel();
        *ui.app.packets.lock().unwrap() = Some(to);
        let far =
            Self::over(-1, || Arc::new(Hand { core: Arc::downgrade(&ui.core), from: from.into() }));
        let addresses = json!(["10.117.0.1/30"]);
        let card = json!({ "packets": true, "mtu": 1500, "addresses": addresses });
        ui.ask("card.attach", card).unwrap();
        far
    }

    fn over(near: RawFd, card: impl FnOnce() -> Arc<dyn Packets>) -> Self {
        let runtime =
            tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build();
        let runtime = runtime.unwrap();
        let _inside = runtime.enter();
        let card = card();
        let own = vec![[10, 117, 0, 1].into()];
        let shape = Shape { own, mtu: 1500, accept: false, connections: 1000, sparing: false };
        let stack = Stack::start(shape, card.clone()).0;
        drop(_inside);
        Self { near, mark: which(near), card, stack, runtime }
    }

    pub fn is_held(&self) -> bool {
        which(self.near) == self.mark
    }

    /// 核心不该关的那个，自己关。
    pub fn release(&self) {
        if self.is_held() {
            drop(Handle::take(self.near, true));
        }
    }

    /// 系统把 VPN 关了。
    pub fn close(&self) {
        // 两头一起断，和网卡没了一样：核心那头读到的是出错，不是“暂时没有”。
        // SAFETY: 只断开，不关描述符。
        unsafe { libc::shutdown(self.near, libc::SHUT_RDWR) };
        self.card.close();
    }

    pub fn connect(&self, to: SocketAddr) -> io::Result<Stream> {
        self.runtime.block_on(async { timeout(PATIENCE, self.stack.connect(to)).await? })
    }

    pub fn say_on(&self, conn: &mut Stream) -> io::Result<()> {
        self.runtime.block_on(async {
            conn.write_all(b"hello").await?;
            conn.flush().await?;
            let mut back = [0; 5];
            timeout(PATIENCE, conn.read_exact(&mut back)).await??;
            assert_eq!(&back, b"hello");
            Ok(())
        })
    }

    pub fn echo(&self, to: SocketAddr) -> io::Result<()> {
        self.say_on(&mut self.connect(to)?)
    }

    pub fn look_up(&self, name: &str) -> Option<IpAddr> {
        let answer = self.question(name, 1)?;
        answer.last_chunk::<4>().map(|a| IpAddr::from(*a))
    }

    pub fn look_up_v6(&self, name: &str) -> Option<IpAddr> {
        let answer = self.question(name, 28)?;
        answer.last_chunk::<16>().map(|a| IpAddr::from(*a))
    }

    /// 问一个域名。说查不了、说没有，都是空的。
    fn question(&self, name: &str, kind: u8) -> Option<Vec<u8>> {
        let mut query = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for part in name.split('.') {
            query.push(part.len() as u8);
            query.extend(part.bytes());
        }
        query.extend([0, 0, kind, 0, 1]);
        let answer = self.runtime.block_on(async {
            let port = self.stack.bind(false).unwrap();
            port.send("10.117.0.2:53".parse().unwrap(), &query).unwrap();
            timeout(PATIENCE, port.recv()).await.expect("问了域名没人理").unwrap().1
        });
        assert_eq!(answer[..2], query[..2]);
        (answer[3] & 15 == 0 && answer[7] > 0).then(|| answer.to_vec())
    }
}

/// 外面的服务器。
pub struct Servers {
    pub echo: SocketAddr,
    /// 有几条直接连到了上面那个。
    pub reached: Arc<AtomicUsize>,
    socks: SocketAddr,
    /// 线路那头被要求去哪里。
    pub asked: Arc<Mutex<Vec<String>>>,
    /// 一台解析服务器，问什么都说是本机。
    pub names: SocketAddr,
}

impl Servers {
    pub fn start() -> Self {
        let (reached, asked) =
            (Arc::new(AtomicUsize::new(0)), Arc::<Mutex<Vec<String>>>::default());
        let (count, list) = (reached.clone(), asked.clone());
        let echo = serve(move |conn| {
            count.fetch_add(1, SeqCst);
            copy(conn);
        });
        let socks = serve(move |conn| drop(socks(conn, &list)));
        let names = UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = names.local_addr().unwrap();
        thread::spawn(move || {
            let mut room = [0; 512];
            while let Ok((n, from)) = names.recv_from(&mut room) {
                let mut answer = room[..n].to_vec();
                answer[2] = 0x81;
                answer[3] = 0x80;
                answer[7] = 1;
                answer.truncate(12 + question_len(&answer[12..]));
                (answer[10], answer[11]) = (0, 0);
                answer.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
                let _ = names.send_to(&answer, from);
            }
        });
        Self { echo, reached, socks, asked, names: at }
    }

    /// `.example` 走线路，本机地址直连，别的拒绝。
    pub fn config(&self) -> String {
        format!(
            "{NAMES}proxies: [{{name: 线, type: socks5, server: 127.0.0.1, port: {}}}]\n\
             rules: ['DOMAIN-SUFFIX,example,线', 'IP-CIDR,127.0.0.0/8,DIRECT', 'MATCH,REJECT']\n",
            self.socks.port()
        )
    }
}

fn question_len(question: &[u8]) -> usize {
    question.iter().position(|b| *b == 0).unwrap() + 5
}

fn serve(each: impl Fn(TcpStream) + Send + Sync + 'static) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    let each = Arc::new(each);
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let each = each.clone();
            thread::spawn(move || each(conn));
        }
    });
    at
}

fn copy(conn: TcpStream) {
    let _ = io::copy(&mut &conn, &mut &conn);
}

/// 一个只认域名的 SOCKS5：记下要去哪里，然后把来的原样送回去。
fn socks(mut conn: TcpStream, asked: &Mutex<Vec<String>>) -> io::Result<()> {
    let mut head = [0; 2];
    conn.read_exact(&mut head)?;
    conn.read_exact(&mut vec![0; head[1].into()])?;
    conn.write_all(&[5, 0])?;
    let mut ask = [0; 5];
    conn.read_exact(&mut ask)?;
    assert_eq!(ask[3], 3, "名字要原样交给线路");
    let mut name = vec![0; usize::from(ask[4]) + 2];
    conn.read_exact(&mut name)?;
    let port = u16::from_be_bytes(name.split_off(name.len() - 2).try_into().unwrap());
    asked.lock().unwrap().push(format!("{}:{port}", String::from_utf8(name).unwrap()));
    conn.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
    copy(conn);
    Ok(())
}

/// 这个号码现在是哪一个套接字，没开着就是空的。
fn which(fd: RawFd) -> Option<u64> {
    // SAFETY: 全是数字，清零就是一份好的。
    let mut now: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `now` 可写，描述符不对时报错。
    (unsafe { libc::fstat(fd, &raw mut now) } == 0).then_some(now.st_ino)
}

pub fn is_open(fd: RawFd) -> bool {
    // SAFETY: 只问标志。
    unsafe { libc::fcntl(fd, libc::F_GETFD) >= 0 }
}

pub fn descriptors() -> usize {
    (0..1024).filter(|fd| is_open(*fd)).count()
}

pub fn threads() -> usize {
    if let Ok(tasks) = std::fs::read_dir("/proc/self/task") {
        return tasks.count();
    }
    let me = std::process::id().to_string();
    let said = std::process::Command::new("ps").args(["-M", "-p", &me]).output().unwrap().stdout;
    String::from_utf8_lossy(&said).lines().count() - 1
}

/// 做这件事的时候，整个程序用了多少处理器。
pub fn cpu(work: impl FnOnce()) -> Duration {
    let used = || {
        // SAFETY: 全是数字，清零就是一份好的。
        let mut all: libc::rusage = unsafe { std::mem::zeroed() };
        // SAFETY: `all` 可写。
        unsafe { libc::getrusage(libc::RUSAGE_SELF, &raw mut all) };
        let add = |t: libc::timeval| {
            let (s, us) = (u64::try_from(t.tv_sec), u64::try_from(t.tv_usec));
            Duration::from_secs(s.unwrap()) + Duration::from_micros(us.unwrap())
        };
        add(all.ru_utime) + add(all.ru_stime)
    };
    let before = used();
    work();
    used() - before
}
