//! 接管全机：用两个对接的网络栈当虚拟网卡，一头装成本机的程序。

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::BytesMut;
use line::BoxFuture;
use model::{Host, To, Transport, TunSpec, Why};
use stack::{Packets, Port, Shape, Stack};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, mpsc};
use tokio::task::AbortHandle;
use tokio::time::{Instant, timeout};

use super::rig::*;
use crate::catch::Catch;
use crate::decide::Seen;
use crate::engine::Engine;
use crate::whole::{stack, take_in};

/// 一根网线的一头。
struct Wire(mpsc::Sender<BytesMut>, Mutex<mpsc::Receiver<BytesMut>>);

impl Packets for Wire {
    fn recv<'a>(&'a self, into: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let packet = self.1.lock().await.recv().await;
            into.push(packet.ok_or(io::ErrorKind::BrokenPipe)?);
            Ok(())
        })
    }
    fn send<'a>(&'a self, from: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            for packet in from.drain(..) {
                let _ = self.0.try_send(packet);
            }
            Ok(())
        })
    }
}

/// 插在假网卡上的“电脑”。丢掉就拔掉。
pub struct Computer(pub Stack, AbortHandle);

impl Drop for Computer {
    fn drop(&mut self) {
        self.1.abort();
    }
}

/// 谁来回答域名都一样，随便写一个。
const SOMEONE: &str = "192.0.2.53:53";

impl Computer {
    pub fn plug(engine: &Engine) -> Self {
        let address = vec!["198.18.0.1/16".parse_own()];
        let spec = TunSpec { address, mtu: 1500, ..TunSpec::default() };
        let (a, b) = (mpsc::channel(4096), mpsc::channel(4096));
        let (near, far) = (Wire(a.0, Mutex::new(b.1)), Wire(b.0, Mutex::new(a.1)));
        let (ours, arrivals) = stack(Arc::new(far), &spec, &engine.hub);
        let catch = Catch::new(engine.hub.clone(), "tun", "", true);
        let task = tokio::spawn(take_in(ours, arrivals, catch));
        let own = vec![[198, 18, 0, 1].into()];
        let shape = Shape { own, mtu: 1500, accept: false, connections: 1000, sparing: false };
        Self(Stack::start(shape, Arc::new(near)).0, task.abort_handle())
    }

    /// 像系统那样问一个域名。
    pub async fn look_up(&self, name: &str) -> IpAddr {
        let port = self.0.bind(false).unwrap();
        port.send(SOMEONE.parse().unwrap(), &question(name)).unwrap();
        let (from, answer) = hear(&port).await;
        assert_eq!(from, SOMEONE.parse().unwrap(), "要装成是它问的那台回答的");
        address_in(&answer)
    }

    async fn echo(&self, to: SocketAddr) -> io::Result<()> {
        let mut conn = timeout(Duration::from_secs(5), self.0.connect(to)).await??;
        conn.write_all(b"hello").await?;
        conn.flush().await?;
        let mut back = [0; 5];
        timeout(Duration::from_secs(5), conn.read_exact(&mut back)).await??;
        assert_eq!(&back, b"hello");
        Ok(())
    }
}

trait ParseOwn {
    fn parse_own(&self) -> model::Own;
}

impl ParseOwn for str {
    fn parse_own(&self) -> model::Own {
        let (ip, bits) = self.split_once('/').unwrap();
        model::Own { ip: ip.parse().unwrap(), bits: bits.parse().unwrap() }
    }
}

fn question(name: &str) -> Vec<u8> {
    let mut query = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for part in name.split('.') {
        query.push(part.len() as u8);
        query.extend(part.bytes());
    }
    query.extend([0, 0, 1, 0, 1]);
    query
}

/// 回答里最后四个字节就是地址。
fn address_in(answer: &[u8]) -> IpAddr {
    assert_eq!(answer[..2], [0xab, 0xcd]);
    IpAddr::from(*answer.last_chunk::<4>().unwrap())
}

async fn hear(port: &Port) -> (SocketAddr, Vec<u8>) {
    let (from, data) = timeout(Duration::from_secs(5), port.recv()).await.unwrap().unwrap();
    (from, data.to_vec())
}

/// 给假地址；`.example` 走线路，写死的地址直连，别的都没有规则。
fn names(line: &str) -> String {
    format!(
        "[names]\nask=[\"甲\"]\n[names.fake]\nv4=\"198.18.0.0/16\"\n\
         [[names.server]]\nname=\"甲\"\naddress=\"udp://192.0.2.53\"\nvia=\"direct\"\n\
         [[rule]]\nwhen={{suffix=[\"example\"]}}\nto={{line=\"{line}\"}}\n\
         [[rule]]\nwhen={{address=[\"127.0.0.0/8\"]}}\nto=\"direct\"\n\
         [[line]]\nname=\"址\"\nkind=\"by_address\"\nserver=\"c.example\"\nport=1\n"
    )
}

/// 虚拟网卡那一段里没有别的设备。Windows 往那里的广播地址喊自己的电脑名，不能照规则送出去。
#[tokio::test]
async fn nothing_leaves_for_the_cards_own_range() {
    let (engine, _dial) = engine("[[rule]]\nwhen=\"always\"\nto=\"direct\"\n").await;
    let hub = &engine.hub;
    let ask = async |to: &str| {
        let setup = hub.now.get().unwrap();
        let mut seen = Seen::ours(Transport::Udp, &to.parse::<SocketAddr>().unwrap().into());
        hub.consult(&setup, &mut seen).await.map(|said| said.to)
    };
    let (broadcast, outside) = ("198.18.255.255:137", "203.0.113.1:137");
    assert_eq!(ask(broadcast).await, Ok(To::Direct), "没接管时和别的地址一样");
    let address = vec!["198.18.0.1/16".parse_own(), "fdfe:dcba:9876::1/64".parse_own()];
    hub.exit.take_over("没有这张网卡", &TunSpec { address, ..TunSpec::default() });
    for inside in [broadcast, "198.18.0.1:80", "[fdfe:dcba:9876::5]:443", "[::ffff:198.18.3.4]:53"]
    {
        assert_eq!(ask(inside).await, Err(Why::Loop), "{inside}");
    }
    assert_eq!(ask(outside).await, Ok(To::Direct));
    // 替程序去 ping 的绕回来时，认得出不是程序发的。
    assert!(hub.exit.is_from_card([198, 18, 0, 1].into()));
    assert!(!hub.exit.is_from_card([192, 168, 1, 2].into()));
}

#[tokio::test]
async fn programs_are_carried_without_knowing_it() {
    let (engine, dial) = engine(&names("通")).await;
    let computer = Computer::plug(&engine);
    let fake = computer.look_up("site.example").await;
    computer.echo(SocketAddr::new(fake, 443)).await.unwrap();
    let flow = |f: &Arc<crate::Flow>| f.seen().host == Host::Name("site.example".into());
    assert!(engine.flows().iter().any(flow), "要认得出原来的域名");
    // 没有规则的、没给过的假地址：都当场拒绝，不是干等，也没有偷偷直连。
    for to in ["203.0.113.5:443", "198.18.200.200:443"] {
        let start = Instant::now();
        assert!(computer.echo(to.parse().unwrap()).await.is_err());
        assert!(start.elapsed() < Duration::from_secs(1), "{to}");
    }
    assert_eq!(dial.0.load(Ordering::SeqCst), 0);
    engine.stop().await;
}

#[tokio::test]
async fn names_can_be_asked_over_tcp() {
    let (engine, _) = engine(&names("通")).await;
    let computer = Computer::plug(&engine);
    let mut conn = computer.0.connect(SOMEONE.parse().unwrap()).await.unwrap();
    for _ in 0..2 {
        let query = question("site.example");
        conn.write_u16(query.len() as u16).await.unwrap();
        conn.write_all(&query).await.unwrap();
        conn.flush().await.unwrap();
        let mut answer = vec![0; conn.read_u16().await.unwrap().into()];
        conn.read_exact(&mut answer).await.unwrap();
        assert_eq!(address_in(&answer), computer.look_up("site.example").await);
    }
    engine.stop().await;
}

/// 同一个口子发往好几个域名，线路回来只写地址：要装成是程序当初去的那个假地址回答的。
#[tokio::test]
async fn answers_come_from_where_the_program_sent() {
    let (engine, dial) = engine(&names("址")).await;
    let computer = Computer::plug(&engine);
    let port = computer.0.bind(false).unwrap();
    let mut sites = Vec::new();
    for name in ["a.example", "b.example", "c.example"] {
        sites.push(SocketAddr::new(computer.look_up(name).await, 443));
    }
    for site in &sites {
        port.send(*site, site.to_string().as_bytes()).unwrap();
    }
    for _ in &sites {
        let (from, data) = hear(&port).await;
        assert_eq!(from.to_string().as_bytes(), data);
    }
    // 认熟了以后，换个次序也不会认错。
    for site in sites.iter().rev() {
        port.send(*site, site.to_string().as_bytes()).unwrap();
        let (from, data) = hear(&port).await;
        assert_eq!(from.to_string().as_bytes(), data);
    }
    assert_eq!(dial.0.load(Ordering::SeqCst), 0);
    engine.stop().await;
}

/// 网络真的换了：直连的和搬不了的马上断开，能搬的接着用，送到本机程序的也留着。
/// 只是睡了一觉的话都留着。
#[tokio::test]
async fn moving_cuts_only_what_cannot_follow() {
    // 认不出域名指着本机，当成外面的。
    let here = "[[rule]]\nwhen={name=[\"here.test\"]}\nto=\"direct\"\n\
                [names.fixed]\n\"here.test\"=[\"127.0.0.1\"]\n";
    let (engine, _) = engine(&format!("{}{here}", names("址"))).await;
    let computer = Computer::plug(&engine);
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let site = SocketAddr::new(computer.look_up("site.example").await, 443);
    let to = target.local_addr().unwrap();
    let mut inside = computer.0.connect(to).await.unwrap();
    let mut direct = TcpStream::connect(gate(&engine)).await.unwrap();
    direct.write_all(&[&[5, 1, 0, 5, 1, 0, 3, 9], &b"here.test"[..]].concat()).await.unwrap();
    direct.write_u16(to.port()).await.unwrap();
    direct.read_exact(&mut [0; 12]).await.unwrap();
    let _held = [target.accept().await.unwrap(), target.accept().await.unwrap()];
    let mut follows = computer.0.connect(site).await.unwrap();

    engine.hub.moved(false);
    assert!(timeout(Duration::from_millis(200), direct.read_u8()).await.is_err(), "还开着");
    engine.hub.moved(true);
    assert!(timeout(Duration::from_secs(2), direct.read_u8()).await.unwrap().is_err());
    assert!(timeout(Duration::from_millis(200), inside.read_u8()).await.is_err(), "不该断");
    follows.write_all(b"still").await.unwrap();
    follows.flush().await.unwrap();
    let mut back = [0; 5];
    timeout(Duration::from_secs(5), follows.read_exact(&mut back)).await.unwrap().unwrap();
    assert_eq!(&back, b"still");
    engine.stop().await;
}
