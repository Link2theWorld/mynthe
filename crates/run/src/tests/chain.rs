//! 两跳线路：真的从前一条里穿过去，前一条换了马上跟着换，绕圈就拒绝，绝不自己直接去。

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use line::{BoxFuture, Datagrams, Dial, Line, LineError, Parts, Stream, UdpWire};
use model::{Aim, Dest};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::{packets, rig::*};

/// 一开头就说“谁→要去哪里”的线路，之后原样回。
pub struct Named(pub Dest);

impl Named {
    fn said(&self, to: &Dest) -> String {
        format!("[{}→{to}]", self.0.host)
    }
}

async fn saying(text: String) -> Stream {
    let (near, mut far) = duplex(64 << 10);
    far.write_all(text.as_bytes()).await.unwrap();
    tokio::spawn(async move {
        let (mut r, mut w) = tokio::io::split(far);
        let _ = tokio::io::copy(&mut r, &mut w).await;
    });
    Box::new(near)
}

impl Line for Named {
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Box::pin(async { Ok(saying(self.said(dest)).await) })
    }
    fn datagrams(&self) -> BoxFuture<'_, Result<Arc<dyn Datagrams>, LineError>> {
        let (send, recv) = mpsc::channel(8);
        let named = NamedPackets(Self(self.0.clone()), send, recv.into());
        Box::pin(async { Ok(Arc::new(named) as Arc<dyn Datagrams>) })
    }
    fn carries_datagrams(&self) -> bool {
        true
    }
}

type Post = (Dest, Bytes);
struct NamedPackets(Named, mpsc::Sender<Post>, tokio::sync::Mutex<mpsc::Receiver<Post>>);

impl Datagrams for NamedPackets {
    fn send<'a>(&'a self, to: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        let back = [self.0.said(to).as_bytes(), &data].concat();
        Box::pin(async {
            self.1.send((to.clone(), back.into())).await.map_err(|_| LineError::Closed)
        })
    }
    fn recv(&self) -> BoxFuture<'_, Result<Post, LineError>> {
        Box::pin(async { self.2.lock().await.recv().await.ok_or(LineError::Closed) })
    }
}

/// 照规矩去自己服务器的线路，连接留着大家共用，`moved` 以后才换新的。
pub struct Hop {
    dial: Arc<dyn Dial>,
    server: Dest,
    /// 留着的那条连接是怎么来的。
    kept: Mutex<Option<String>>,
}

impl Hop {
    pub fn new(parts: Parts) -> Self {
        Self { dial: parts.dial, server: parts.server, kept: Mutex::default() }
    }
}

impl Line for Hop {
    fn open<'a>(&'a self, _: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Box::pin(async {
            let kept = self.kept.lock().unwrap().clone();
            if let Some(kept) = kept {
                return Ok(saying(kept).await);
            }
            let mut wire = self.dial.wire(&self.server).await.map_err(LineError::dial)?;
            if wire.tcp().is_some() {
                return Ok(wire.into_stream());
            }
            let mut said = Vec::new();
            while !said.ends_with(b"]") {
                assert!(wire.read_buf(&mut said).await.unwrap() > 0);
            }
            let said = String::from_utf8(said).unwrap();
            *self.kept.lock().unwrap() = Some(said.clone());
            Ok(saying(said).await)
        })
    }
    fn datagrams(&self) -> BoxFuture<'_, Result<Arc<dyn Datagrams>, LineError>> {
        Box::pin(async {
            let server = self.dial.locate(&self.server).await.map_err(LineError::dial)?;
            let wire = self.dial.udp_wire(&server).map_err(LineError::dial)?;
            Ok(Arc::new(HopPackets(wire, Mutex::default())) as Arc<dyn Datagrams>)
        })
    }
    fn carries_datagrams(&self) -> bool {
        true
    }
    fn moved(&self) -> bool {
        *self.kept.lock().unwrap() = None;
        true
    }
}

/// 只记最后一个目标，回来的都算是它的。
struct HopPackets(UdpWire, Mutex<Option<Dest>>);

impl Datagrams for HopPackets {
    fn send<'a>(&'a self, to: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        *self.1.lock().unwrap() = Some(to.clone());
        Box::pin(async move { self.0.try_send(&data).map_err(LineError::dial) })
    }
    fn recv(&self) -> BoxFuture<'_, Result<Post, LineError>> {
        Box::pin(async {
            self.0.readable().await.map_err(LineError::dial)?;
            let mut buf = vec![0; 2000];
            let n = self.0.try_recv(&mut buf).map_err(LineError::dial)?;
            buf.truncate(n);
            Ok((self.1.lock().unwrap().clone().unwrap(), buf.into()))
        })
    }
}

/// `甲`、`乙` 说得出谁从它们那里经过；`两跳` 经过组里选中的那条再去自己的服务器。
const HOPS: &str = "
[[line]]
name=\"甲\"
kind=\"named\"
server=\"first.example\"
port=1
[[line]]
name=\"乙\"
kind=\"named\"
server=\"second.example\"
port=1
[[line]]
name=\"两跳\"
kind=\"hop\"
server=\"far.example\"
port=9
via={group=\"前面\"}
[[group]]
name=\"前面\"
how=\"pick\"
picked={line=\"甲\"}
members=[{line=\"甲\"}, {line=\"乙\"}, {line=\"两跳\"}, \"direct\", \"refuse\"]
[send]
all={line=\"两跳\"}
";

/// 走了哪条路。被拒绝了就是空的。
async fn route(engine: &crate::Engine) -> Option<String> {
    let (mut conn, answer) = ask(engine, 1, "192.0.2.9:80".parse().unwrap()).await;
    if answer[1] != 0 {
        return None;
    }
    let mut text = Vec::new();
    while !text.ends_with(b"]") {
        assert!(conn.read_buf(&mut text).await.unwrap() > 0, "{text:?}");
    }
    Some(String::from_utf8(text).unwrap())
}

/// 发一个数据报，看回来的是什么。
async fn bounce(app: &tokio::net::UdpSocket) -> Option<String> {
    let to = Dest::parse("a.example:53").unwrap();
    app.send(&intake::pack(&to, b"hi")).await.unwrap();
    let mut buf = vec![0; 2000];
    let n = timeout(Duration::from_secs(1), app.recv(&mut buf)).await.ok()?.ok()?;
    let head = intake::pack(&to, b"").len();
    Some(String::from_utf8(buf[head..n].to_vec()).unwrap())
}

fn line(name: &str) -> Aim {
    Aim::Line(name.into())
}

#[tokio::test]
async fn the_far_server_is_reached_through_the_picked_line() {
    let (engine, dial) = engine(HOPS).await;
    // 服务器的域名原样交给前一条，本机不查。
    let first = Some("[first.example→far.example:9]".to_owned());
    assert_eq!(route(&engine).await, first);
    assert_eq!(route(&engine).await, first);
    // 前一条换了，留着的底层连接不许再用。
    engine.pick("前面", &line("乙")).await.unwrap();
    assert_eq!(route(&engine).await, Some("[second.example→far.example:9]".to_owned()));
    // 选了自己就是绕圈；选了拒绝就是拒绝。都不能自己直接去。
    for bad in [line("两跳"), Aim::Refuse] {
        engine.pick("前面", &bad).await.unwrap();
        assert_eq!(route(&engine).await, None, "{bad:?}");
    }
    engine.pick("前面", &line("甲")).await.unwrap();
    assert_eq!(route(&engine).await, first);
    assert_eq!(dial.0.load(Ordering::SeqCst), 0);
    engine.stop().await;
}

/// 前一段选了直连，就是自己直接去第二条的服务器。
#[tokio::test]
async fn a_direct_front_goes_straight_to_the_far_server() {
    let (target, count) = target().await;
    let far = format!("server=\"127.0.0.1\"\nport={}", target.port());
    let text = HOPS
        .replace("server=\"far.example\"\nport=9", &far)
        .replace("picked={line=\"甲\"}", "picked=\"direct\"");
    let (engine, dial) = engine(&text).await;
    let (mut conn, answer) = ask(&engine, 1, "192.0.2.9:80".parse().unwrap()).await;
    assert_eq!(answer[1], 0);
    let mut said = [0; 6];
    conn.read_exact(&mut said).await.unwrap();
    assert_eq!(&said, b"direct");
    assert_eq!((count.load(Ordering::SeqCst), dial.0.load(Ordering::SeqCst)), (1, 1));
    engine.stop().await;
}

/// 两条互相经过，或者经过的那一组自动挑、里面又有自己：都不许转圈。
#[tokio::test]
async fn circles_are_refused_not_followed() {
    let hop = |name: &str, via: &str| {
        format!(
            "[[line]]\nname=\"{name}\"\nkind=\"hop\"\nserver=\"{name}.example\"\nport=9\nvia={via}\n"
        )
    };
    let text = hop("x", "{line=\"y\"}") + &hop("y", "{line=\"z\"}") + &hop("z", "{line=\"x\"}");
    let (engine, dial) = engine(&(text + "[send]\nall={line=\"x\"}\n")).await;
    assert_eq!(route(&engine).await, None);
    assert_eq!(dial.0.load(Ordering::SeqCst), 0);
    engine.stop().await;
}

/// 三跳也行，一层一层穿过去。
#[tokio::test]
async fn hops_can_be_stacked() {
    let more = "[[line]]\nname=\"三跳\"\nkind=\"hop\"\nserver=\"end.example\"\nport=7\n\
                via={line=\"两跳\"}\n";
    let text = HOPS.replace("all={line=\"两跳\"}", "all={line=\"三跳\"}");
    let (engine, dial) = engine(&(text + more)).await;
    assert_eq!(route(&engine).await, Some("[first.example→far.example:9]".to_owned()));
    assert_eq!(dial.0.load(Ordering::SeqCst), 0);
    engine.stop().await;
}

/// 数据报也从前一条里穿过去。前一条不能传数据报，就发不出去，不会自己直接发。
#[tokio::test]
async fn packets_go_through_the_front_line_too() {
    let (engine, dial) = engine(HOPS).await;
    let (_control, app) = packets::open(&engine).await;
    assert_eq!(bounce(&app).await.unwrap(), "[first.example→far.example:9]hi");
    engine.stop().await;

    let (engine, still) = self::engine(&HOPS.replacen("\"named\"", "\"dead\"", 1)).await;
    let (_, answer) = ask(&engine, 3, "0.0.0.0:0".parse().unwrap()).await;
    if answer[1] == 0 {
        let (_control, app) = packets::open(&engine).await;
        assert_eq!(bounce(&app).await, None);
    }
    assert_eq!(dial.0.load(Ordering::SeqCst) + still.0.load(Ordering::SeqCst), 0);
    engine.stop().await;
}
