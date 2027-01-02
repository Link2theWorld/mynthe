//! 当服务器用：访客走和本机程序一样的规则，但碰不到服务器自己和它的内网。

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use line::{BoxFuture, Datagrams, Dial, LineError};
use model::{Dest, Host, Secret, ServeSpec, User};
use serve::{Answer, Arrival, Guests};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::AbortHandle;
use tokio::time::{sleep, timeout};

use super::rig::*;
use crate::engine::Engine;
use crate::outside::Visitors;

/// 一个对外的口子，访客从 `inbox` 进来。丢掉就关门。
struct Inn {
    inbox: mpsc::Sender<Arrival>,
    guests: Guests,
    task: AbortHandle,
}

impl Drop for Inn {
    fn drop(&mut self) {
        self.task.abort();
    }
}

const FROM: &str = "203.0.113.9:5000";

impl Inn {
    fn open(engine: &Engine, allow_private: bool) -> Self {
        let users = vec![User { name: "客".into(), password: Secret::new("a".into()) }];
        let guests = Guests::new(&users, 8);
        let spec = ServeSpec {
            name: "门".into(),
            kind: "vless".into(),
            address: "127.0.0.1:0".parse().unwrap(),
            users,
            connections: 8,
            allow_private,
            settings: toml::Table::new(),
        };
        let visitors = Visitors::new(engine.hub.clone(), &spec, spec.address);
        let (inbox, arrivals) = mpsc::channel(8);
        let task = tokio::spawn(async move { visitors.receive(arrivals).await }).abort_handle();
        Self { inbox, guests, task }
    }

    /// 要去一个地方。返回连接，和主人说连上了没有。
    async fn ask(&self, to: Dest) -> (DuplexStream, bool) {
        let (near, far) = duplex(64 << 10);
        let (tell, told) = oneshot::channel();
        let answer = Answer::new(move |ok| _ = tell.send(ok));
        let (seat, from) = (self.guests.seat(0).unwrap(), FROM.parse().unwrap());
        let stream = Box::new(far);
        let arrival = Arrival::Stream { seat, from, to, stream, answer };
        self.inbox.send(arrival).await.ok().unwrap();
        (near, timeout(Duration::from_secs(5), told).await.unwrap().unwrap())
    }

    async fn packets(&self) -> Packets {
        let ((to_host, heard), (say, answers)) = (mpsc::channel(8), mpsc::channel(8));
        let channel = Arc::new(Channel(say, Mutex::new(heard)));
        let (seat, from) = (self.guests.seat(0).unwrap(), FROM.parse().unwrap());
        self.inbox.send(Arrival::Datagrams { seat, from, channel }).await.ok().unwrap();
        Packets(to_host, answers)
    }
}

/// 访客手里的那一头。
struct Packets(mpsc::Sender<(Dest, Bytes)>, mpsc::Receiver<(Dest, Bytes)>);

/// 主人手里的那一头。
struct Channel(mpsc::Sender<(Dest, Bytes)>, Mutex<mpsc::Receiver<(Dest, Bytes)>>);

impl Datagrams for Channel {
    fn send<'a>(&'a self, to: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(
            async move { self.0.send((to.clone(), data)).await.map_err(|_| LineError::Closed) },
        )
    }
    fn recv(&self) -> BoxFuture<'_, Result<(Dest, Bytes), LineError>> {
        Box::pin(async { self.1.lock().await.recv().await.ok_or(LineError::Closed) })
    }
}

fn name(host: &str) -> Dest {
    Dest::new(Host::parse(host).unwrap(), 443)
}

async fn echo(conn: &mut DuplexStream) -> io::Result<()> {
    conn.write_all(b"hello").await?;
    let mut back = [0; 5];
    timeout(Duration::from_secs(5), conn.read_exact(&mut back)).await??;
    assert_eq!(&back, b"hello");
    Ok(())
}

/// 规则只许这个口子进来的走线路。
const RULES: &str = "[[rule]]\nwhen={entry=[\"门\"]}\nto={line=\"通\"}\n";

#[tokio::test]
async fn visitors_follow_the_same_rules() {
    let (engine, dial) = engine(RULES).await;
    let inn = Inn::open(&engine, false);
    let (mut conn, connected) = inn.ask(name("site.example")).await;
    assert!(connected);
    echo(&mut conn).await.unwrap();
    let flows = engine.flows();
    assert_eq!((&*flows[0].seen().user, flows[0].seen().door.name.as_ref()), ("客", "门"));
    drop(conn);
    // 同样的规则，本机程序从别的口子进来没写明，照样拒绝。
    assert!(!ask_name(&engine, "site.example").await);
    assert_eq!(dial.0.load(Ordering::SeqCst), 0);
    engine.stop().await;
}

#[tokio::test]
async fn nothing_written_means_refused() {
    let (engine, dial) = engine("").await;
    let inn = Inn::open(&engine, true);
    let (mut conn, connected) = inn.ask(name("site.example")).await;
    assert!(!connected);
    assert!(echo(&mut conn).await.is_err());
    assert_eq!(dial.0.load(Ordering::SeqCst), 0);
    engine.stop().await;
}

/// 内网地址：直接写的、域名查出来的、走线路的、UDP 的，都不行。写明了许可才行。
#[tokio::test]
async fn the_inside_is_out_of_reach() {
    let (target, count) = target().await;
    let inside = |port| {
        format!(
            "[names]\nask=[\"甲\"]\n[names.fixed]\n\"inner.example\"=[\"127.0.0.1\"]\n\
             [[names.server]]\nname=\"甲\"\naddress=\"udp://192.0.2.53\"\nvia=\"direct\"\n\
             [[rule]]\nwhen={{port=[{port}]}}\nto=\"direct\"\n\
             [[rule]]\nwhen=\"always\"\nto={{line=\"通\"}}"
        )
    };
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp = socket.local_addr().unwrap();
    let (engine, dial) = engine(&inside(target.port())).await;
    let inn = Inn::open(&engine, false);
    let inner = || Dest::new(Host::parse("inner.example").unwrap(), target.port());
    for to in [target.into(), inner(), name("10.0.0.1"), name("169.254.169.254"), name("::1")] {
        assert!(!inn.ask(to).await.1);
    }
    let packets = inn.packets().await;
    packets.0.send((udp.into(), Bytes::from_static(b"in"))).await.unwrap();
    let mut buf = [0; 8];
    assert!(timeout(Duration::from_millis(300), socket.recv_from(&mut buf)).await.is_err());
    assert_eq!((count.load(Ordering::SeqCst), dial.0.load(Ordering::SeqCst)), (0, 0));

    let inn = Inn::open(&engine, true);
    for to in [target.into(), inner()] {
        assert!(inn.ask(to).await.1);
    }
    engine.stop().await;
}

/// WireGuard 的访客 ping 一个地址：规则许的才去，服务器自己和内网的照样碰不到。
#[tokio::test]
async fn pings_stay_outside_too() {
    use std::io::ErrorKind::PermissionDenied;
    use std::net::{IpAddr, Ipv4Addr};
    // 随便写的两把钥匙：私钥是 32 个 1、32 个 2。
    const SERVER: [&str; 2] = [
        "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        "pOCSkrZRwni5dyxWn1+puxPZBrRqtoyd+dwrRAn4ogk=",
    ];
    const GUEST: [&str; 2] = [
        "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
        "zo060cy2M+x7cMF4FKXHbs0CloUFDTRHRboFhw5YfVk=",
    ];
    let text = |allow: bool| {
        format!(
            "[[rule]]\nwhen=\"always\"\nto=\"direct\"\n\
             [[serve]]\nname=\"门\"\nkind=\"wireguard\"\naddress=\"[::1]:0\"\n\
             allow_private={allow}\nusers=[{{name=\"客\", password=\"{}\"}}]\n\
             settings={{private_key=\"{}\"}}\n",
            GUEST[1], SERVER[0]
        )
    };
    let here = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let ask = line::Ask { hops: 64, seq: 1, data: Bytes::from_static(b"hi") };
    // 有的 Linux 不让普通用户 ping：那样许了的也没有回音，但还是要看它去没去。
    let can = !outlet().ping(here, &ask).await.is_err_and(|e| e.kind() == PermissionDenied);
    for allow in [false, true] {
        let (engine, dial) = engine(&text(allow)).await;
        let at = engine.outer_addresses().await[0];
        let line = line::build(line::Parts {
            kind: "wireguard".into(),
            server: at.into(),
            settings: toml::from_str(&format!(
                "private_key=\"{}\"\naddresses=[\"10.0.0.2/32\"]\n\
                 [[peers]]\npublic_key=\"{}\"\nallowed=[\"0.0.0.0/0\"]\n",
                GUEST[0], SERVER[1]
            ))
            .unwrap(),
            dial: Arc::new(Counting(0.into())),
            hello: Arc::new(hello::Hello::load(None).unwrap()),
        })
        .unwrap();
        // 没权限的等不到回音，看到它去问了就行。没许的多等一会儿，看它会不会偷偷去。
        let asked = async {
            while can || dial.0.load(Ordering::SeqCst) == 0 {
                sleep(Duration::from_millis(20)).await;
            }
        };
        let pong = async {
            tokio::select! {
                pong = line.ping(here, &ask) => pong.is_ok(),
                () = asked => false,
            }
        };
        let wait = Duration::from_secs(if allow { 10 } else { 2 });
        let answered = timeout(wait, pong).await.unwrap_or(false);
        assert_eq!((answered, dial.0.load(Ordering::SeqCst)), (allow && can, allow.into()));
        line.close();
        engine.stop().await;
    }
}

/// 访客的数据报：来回都通，回来的写着是从哪里来的。
#[tokio::test]
async fn packets_go_both_ways() {
    let (engine, _) = engine(RULES).await;
    let inn = Inn::open(&engine, false);
    let mut packets = inn.packets().await;
    for host in ["a.example", "198.51.100.7"] {
        packets.0.send((name(host), Bytes::from_static(b"hi"))).await.unwrap();
        let back = timeout(Duration::from_secs(5), packets.1.recv()).await.unwrap().unwrap();
        assert_eq!(back, (name(host), Bytes::from_static(b"hi")));
    }
    engine.stop().await;
}

/// 换计划：没变的口子不动，变了的重开，写错的整份不换。
#[tokio::test]
async fn doors_change_with_the_plan() {
    let key = "8e6a1a4e-6c0e-4d6e-9d0b-2f5b1f0a7c11";
    let text = |name: &str, key: &str| {
        format!(
            "{RULES}[[serve]]\nname=\"{name}\"\nkind=\"vless\"\naddress=\"[::1]:0\"\n\
             users=[{{name=\"客\", password=\"{key}\"}}]\n[serve.settings]\nflow=true\n\
             [serve.settings.secure.reality]\nkey=\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\"\n\
             cover=\"127.0.0.1:9\"\nnames=[\"a.example\"]\n"
        )
    };
    let (engine, _) = engine(&text("门", key)).await;
    let at = engine.outer_addresses().await;
    assert_eq!(at.len(), 1);
    engine.apply(plan(&text("门", key))).await.unwrap();
    assert_eq!(engine.outer_addresses().await, at, "没变的不该重开");
    assert!(engine.apply(plan(&text("门", "写错了"))).await.is_err());
    assert_eq!(engine.outer_addresses().await, at, "写错了就不换");
    engine.apply(plan(&text("换名", key))).await.unwrap();
    assert_eq!(engine.outer_addresses().await.len(), 1);
    engine.apply(plan(RULES)).await.unwrap();
    assert_eq!(engine.outer_addresses().await, Vec::<SocketAddr>::new());
    assert!(tokio::net::TcpStream::connect(at[0]).await.is_err(), "不要了的要关掉");
    engine.stop().await;
}
