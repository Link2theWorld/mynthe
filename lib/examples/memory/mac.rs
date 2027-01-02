// 理由：台子要把描述符交给另一个进程、问它占多少内存，只有系统调用。
#![allow(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::print_stdout)]

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, RawFd};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use mynthe::{App, Core};
use serde_json::{Value, json};
use stack::{Shape, Stack};
use system::card::{Card, Handle, pair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;

const MB: f64 = 1048576.0;

struct Out;

impl App for Out {
    fn say(&self, text: &[u8]) {
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(text).and_then(|()| out.write_all(b"\n")).and_then(|()| out.flush());
    }
}

/// 核心那个进程：一行进一句，一行出一句。
fn child() {
    let core = Core::open(Box::new(Out), None).unwrap();
    for line in std::io::stdin().lock().split(b'\n') {
        core.tell(&line.unwrap()).unwrap();
    }
}

struct Far {
    child: Child,
    to: ChildStdin,
    said: mpsc::Receiver<Value>,
    near: RawFd,
    stack: Stack,
    next: u64,
    home: std::path::PathBuf,
}

impl Far {
    fn start() -> Self {
        let (near, far) = pair().unwrap();
        // SAFETY: 去掉“换程序时关掉”，好让那个进程拿到同一个号码。
        unsafe { libc::fcntl(near, libc::F_SETFD, 0) };
        let me = std::env::current_exe().unwrap();
        let mut child = Command::new(me)
            .arg("child")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (to, from) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
        drop(Handle::take(near, true));
        let (tell, said) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(from).lines().map_while(Result::ok) {
                let _ = tell.send(serde_json::from_str(&line).unwrap());
            }
        });
        let card = Arc::new(Card::new(Handle::take(far, true), false, true).unwrap());
        let own = vec![[10, 117, 0, 1].into()];
        let shape = Shape { own, mtu: 1500, accept: false, connections: 4000, sparing: false };
        let stack = Stack::start(shape, card).0;
        let home = std::env::temp_dir().join(format!("mynthe-memory-{}", child.id()));
        std::fs::create_dir_all(&home).unwrap();
        Self { child, to, said, near, stack, next: 0, home }
    }

    fn ask(&mut self, method: &str, params: &Value) -> Value {
        self.next += 1;
        let (id, jsonrpc) = (self.next, "2.0");
        let said = json!({ "jsonrpc": jsonrpc, "id": id, "method": method, "params": params });
        writeln!(self.to, "{said}").unwrap();
        loop {
            let got = self.said.recv_timeout(Duration::from_secs(60)).unwrap();
            if got["id"] == id {
                assert!(got["error"].is_null(), "{method}：{}", got["error"]);
                return got["result"].clone();
            }
        }
    }

    fn up(&mut self, config: &str) {
        self.ask("core.hello", &json!({ "protocol": { "min": 1, "max": 1 } }));
        let home = self.home.clone();
        self.ask("core.init", &json!({ "home": home }));
        let at = self.home.join("config.yaml");
        std::fs::write(&at, config).unwrap();
        self.ask("config.apply", &json!({ "source": { "whole": { "path": at } } }));
        self.ask("engine.start", &json!({}));
        let addresses = json!(["10.117.0.1/30"]);
        let card = json!({ "fd": self.near, "close": true, "mtu": 1500, "addresses": addresses });
        self.ask("card.attach", &card);
    }

    /// 现在占多少、最多占过多少。
    fn memory(&self) -> (f64, f64) {
        // SAFETY: 全是数字，清零就是一份好的。
        let mut info: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
        let pid = self.child.id().cast_signed();
        // SAFETY: `info` 正是第四版那么大，可写。
        unsafe { libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V4, (&raw mut info).cast()) };
        (info.ri_phys_footprint as f64 / MB, info.ri_lifetime_max_phys_footprint as f64 / MB)
    }

    fn show(&self, what: &str, most: f64) {
        let (now, top) = self.memory();
        say(&format!("{what}（最多到过 {top:.1}）"), now, most);
    }
}

impl Drop for Far {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

/// 一条 SOCKS5 线路，去哪里都接到自己这里：说“下”就一直给，说别的原样送回。
fn line(served: Arc<AtomicU64>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    // SAFETY: 只把排队的长度改大，一千条一起来时不丢。
    unsafe { libc::listen(listener.as_raw_fd(), 1024) };
    let at = listener.local_addr().unwrap();
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let served = served.clone();
            let work = move || serve(conn, &served);
            thread::Builder::new().stack_size(64 << 10).spawn(work).unwrap();
        }
    });
    at
}

fn serve(mut conn: TcpStream, served: &AtomicU64) -> Option<()> {
    let mut room = [0; 262];
    conn.read_exact(&mut room[..2]).ok()?;
    let many = usize::from(room[1]);
    conn.read_exact(&mut room[..many]).ok()?;
    conn.write_all(&[5, 0]).ok()?;
    conn.read_exact(&mut room[..4]).ok()?;
    let more = match room[3] {
        1 => 6,
        3 => {
            conn.read_exact(&mut room[..1]).ok()?;
            usize::from(room[0]) + 2
        }
        _ => 18,
    };
    conn.read_exact(&mut room[..more]).ok()?;
    conn.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).ok()?;
    let n = conn.read(&mut room).ok()?;
    if room[..n].starts_with("下".as_bytes()) {
        let block = [0x5a; 32 << 10];
        while conn.write_all(&block).is_ok() {
            served.fetch_add(block.len() as u64, SeqCst);
        }
        return None;
    }
    conn.write_all(&room[..n]).ok()?;
    while let Ok(n @ 1..) = conn.read(&mut room) {
        conn.write_all(&room[..n]).ok()?;
    }
    None
}

fn config(at: SocketAddr, lines: usize, rules: usize) -> String {
    let mut text = String::from(
        "dns: {enable: true, enhanced-mode: fake-ip, fake-ip-range: 10.117.0.1/16, \
         nameserver: ['tcp://192.0.2.53']}\nproxies:\n",
    );
    for n in 0..lines {
        let port = at.port();
        let _ = writeln!(text, "- {{name: 线-{n}, type: socks5, server: 127.0.0.1, port: {port}}}");
    }
    text.push_str("proxy-groups:\n- {name: 选, type: select, proxies: [");
    for n in 0..lines {
        let _ = write!(text, "线-{n}, ");
    }
    text.push_str("]}\nrules:\n");
    for n in 0..rules {
        let _ = match n % 4 {
            0 => writeln!(
                text,
                "- IP-CIDR,{}.{}.{}.0/24,DIRECT",
                1 + n / 65536,
                n / 256 % 256,
                n % 256
            ),
            _ => writeln!(text, "- DOMAIN-SUFFIX,site-{n}.example-{}.com,选", n % 977),
        };
    }
    text.push_str("- MATCH,选\n");
    text
}

pub fn main() {
    if std::env::args().nth(1).as_deref() == Some("child") {
        return child();
    }
    let served = Arc::new(AtomicU64::new(0));
    let at = line(served.clone());
    let runtime = Runtime::new().unwrap();
    let _inside = runtime.enter();
    idle(&runtime, at);
    downloads(&runtime, at);

    let mut far = Far::start();
    far.up(&config(at, 3000, 200_000));
    say("3000 条线路、20 万条规则，装的那一刻", far.memory().1, 40.0);
    thread::sleep(Duration::from_secs(1));
    far.show("装好以后", 40.0);
    drop(far);
    if OVER.load(SeqCst) {
        std::process::exit(1);
    }
}

/// 有没有超了的。
static OVER: AtomicBool = AtomicBool::new(false);

fn say(what: &str, top: f64, most: f64) {
    let good = if top <= most { "✓" } else { "✗" };
    OVER.fetch_or(top > most, SeqCst);
    println!("{good} {what}：{top:.1} MB（定的是 {most}）");
}

/// 连接都闲着的时候。
fn idle(runtime: &Runtime, at: SocketAddr) {
    let mut far = Far::start();
    far.up(&config(at, 50, 5000));
    thread::sleep(Duration::from_secs(1));
    far.show("刚连上，50 条线路", 20.0);
    let mut open = Vec::new();
    for (many, most) in [(200, 28.0), (1000, 35.0)] {
        while open.len() < many {
            let stack = far.stack.clone();
            let some = (open.len()..many.min(open.len() + 50)).map(|n| {
                let stack = stack.clone();
                runtime.spawn(async move {
                    let to = SocketAddr::from(([203, 0, 113, (n % 250) as u8], 80));
                    let mut conn = stack.connect(to).await.unwrap();
                    conn.write_all(b"hello").await.unwrap();
                    conn.flush().await.unwrap();
                    conn.read_exact(&mut [0; 5]).await.unwrap();
                    conn
                })
            });
            let some: Vec<_> = some.collect();
            runtime.block_on(async {
                for one in some {
                    open.push(one.await.unwrap());
                }
            });
        }
        thread::sleep(Duration::from_secs(1));
        far.show(&format!("{many} 条连接，都闲着"), most);
    }
}

/// 同时 8 个下载：软件取得快的，和取得慢、东西都堵在核心手里的。
fn downloads(runtime: &Runtime, at: SocketAddr) {
    let mut far = Far::start();
    far.up(&config(at, 50, 5000));
    for (what, pause) in [("满速", 0), ("取得慢", 20)] {
        let stop = Arc::new(tokio::sync::Notify::new());
        let took = Arc::new(AtomicU64::new(0));
        let begun = Instant::now();
        for n in 0..8 {
            let (stack, stop, took) = (far.stack.clone(), stop.clone(), took.clone());
            runtime.spawn(async move {
                let to = SocketAddr::from(([203, 0, 113, n], 80));
                let mut conn = stack.connect(to).await.unwrap();
                conn.write_all("下".as_bytes()).await.unwrap();
                conn.flush().await.unwrap();
                let mut room = vec![0; 64 << 10];
                let take = async {
                    while let Ok(n @ 1..) = conn.read(&mut room).await {
                        took.fetch_add(n as u64, SeqCst);
                        if pause > 0 {
                            tokio::time::sleep(Duration::from_millis(pause)).await;
                        }
                    }
                };
                tokio::select! { () = take => {}, () = stop.notified() => {} }
            });
        }
        let mut top = 0_f64;
        while begun.elapsed() < Duration::from_secs(4) {
            thread::sleep(Duration::from_millis(20));
            top = top.max(far.memory().0);
        }
        let fast = took.load(SeqCst) as f64 / MB / begun.elapsed().as_secs_f64();
        say(&format!("8 个{what}的下载，每秒 {fast:.0} MB"), top, 35.0);
        stop.notify_waiters();
        thread::sleep(Duration::from_millis(500));
    }
}
