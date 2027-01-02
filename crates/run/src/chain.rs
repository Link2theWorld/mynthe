//! 两跳：线路先走另一条（`via`），再从那里去自己的服务器。
//!
//! 管：这种线路用的拨号口，每次现查前一段该走哪条；前一段换了，新来的马上走新的；
//! 绕回自己就拒绝。
//! 不管：前一段在组里怎么挑（在 `decide`、`groups`），协议本身。
//!
//! 自己服务器的域名原样交给前一段去查，本机不查，本机的网络就看不到它。

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use line::{
    Ask, BoxFuture, Datagrams, Dial, Families, Front, Line, LineError, Pong, Stream, Through,
    UdpWire, Wire,
};
use model::{Aim, Dest, Host, LineId, Transport, Way, Why};
use names::Whose;
use pool::Buf;
use tokio::net::{TcpStream, UdpSocket};

use crate::decide::Seen;
use crate::hub::{Hub, within};
use crate::road::Paths;
use crate::setup::Setup;

/// 一条线路的前一段。
#[derive(Clone)]
pub(crate) struct Chain {
    me: LineId,
    via: Aim,
    road: Arc<Paths>,
}

fn failed(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("先走的那条线路：{e}"))
}

fn no<T>() -> io::Result<T> {
    Err(io::ErrorKind::Unsupported.into())
}

impl Chain {
    pub fn new(me: LineId, via: Aim, road: Arc<Paths>) -> Self {
        Self { me, via, road }
    }

    /// 前一段现在走哪条路。
    async fn front(
        &self,
        server: &Dest,
        how: Transport,
    ) -> io::Result<(Arc<Hub>, Arc<Setup>, Way)> {
        let (hub, setup) = self.road.hub()?;
        let via = setup.find(&self.via).ok_or_else(|| failed(Why::PickGone))?;
        let (way, _) = hub.settle(&setup, via.into(), &Seen::ours(how, server)).await;
        match way {
            Way::Refuse(why) => Err(failed(why)),
            Way::Line(id) if setup.leads_to(id, self.me) => Err(failed(Why::Loop)),
            way => Ok((hub, setup, way)),
        }
    }

    async fn channel(&self, server: Dest) -> io::Result<Front> {
        let (hub, setup, way) = self.front(&server, Transport::Udp).await?;
        let way = setup.for_datagrams(way);
        match way {
            Way::Refuse(why) => Err(failed(why)),
            Way::Direct => {
                let dial = &hub.tools.dial;
                let wire = dial.udp_wire(&dial.locate(&server).await?)?;
                Ok((Arc::new(Alone(wire, server.clone())), server))
            }
            Way::Line(id) => {
                let mut seen = Seen::ours(Transport::Udp, &server);
                let to = hub.as_taken(&setup, way, &mut seen, Whose::Line).await.map_err(failed)?;
                let line = setup.line(id).ok_or_else(|| failed(Why::PickGone))?;
                Ok((within(line.datagrams()).await.map_err(failed)?, to))
            }
        }
    }
}

impl Dial for Chain {
    fn sparing(&self) -> bool {
        self.road.hub().is_ok_and(|(hub, _)| hub.tools.dial.sparing())
    }

    fn wire<'a>(&'a self, server: &'a Dest) -> BoxFuture<'a, io::Result<Wire>> {
        Box::pin(async move {
            let (hub, setup, way) = self.front(server, Transport::Tcp).await?;
            if way == Way::Direct {
                return hub.tools.dial.wire(server).await;
            }
            hub.raw(&setup, way, server).await.map(Wire::Over).map_err(failed)
        })
    }

    fn locate<'a>(&'a self, server: &'a Dest) -> BoxFuture<'a, io::Result<Dest>> {
        Box::pin(async move { Ok(server.clone()) })
    }

    fn udp_wire(&self, server: &Dest) -> io::Result<UdpWire> {
        let (chain, server) = (self.clone(), server.clone());
        Ok(UdpWire::Over(Through::new(Box::pin(async move { chain.channel(server).await }))))
    }

    // 下面三个都是从本机直接出去的，这种线路不许用。

    fn tcp<'a>(&'a self, _: &'a Dest) -> BoxFuture<'a, io::Result<TcpStream>> {
        Box::pin(async { no() })
    }

    fn resolve<'a>(&'a self, _: &'a Host) -> BoxFuture<'a, io::Result<IpAddr>> {
        Box::pin(async { no() })
    }

    /// 去查的话，就在本机露出了要去的是哪个网站。
    fn sealing<'a>(&'a self, _: &'a str, _: bool) -> BoxFuture<'a, io::Result<Option<Vec<u8>>>> {
        let why = "先走另一条线路的，隐藏网站名用的公钥要直接写在设置里";
        Box::pin(async move { Err(io::Error::other(why)) })
    }

    fn udp(&self, _: SocketAddr) -> io::Result<UdpSocket> {
        no()
    }
}

/// 前一段选了直连时，自己的套接字也装成一条通道。
struct Alone(UdpWire, Dest);

impl Datagrams for Alone {
    fn send<'a>(&'a self, _: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(async move {
            loop {
                self.0.writable().await.map_err(LineError::dial)?;
                match self.0.try_send(&data) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    _ => return Ok(()),
                }
            }
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<(Dest, Bytes), LineError>> {
        Box::pin(async move {
            loop {
                self.0.readable().await.map_err(LineError::dial)?;
                let mut buf = Buf::large();
                match self.0.try_recv(&mut buf) {
                    Ok(n) => {
                        let data = Bytes::copy_from_slice(buf.get(..n).unwrap_or_default());
                        return Ok((self.1.clone(), data));
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::ConnectionReset
                        ) => {}
                    Err(e) => return Err(LineError::dial(e)),
                }
            }
        })
    }
}

/// 要先走另一条的线路。协议照旧，只多看一眼前一段有没有换。
pub(crate) struct TwoHop {
    line: Arc<dyn Line>,
    chain: Chain,
    server: Dest,
    /// 上次前一段走的是哪条。
    last: Mutex<Option<Way>>,
}

impl TwoHop {
    pub fn new(line: Arc<dyn Line>, chain: Chain, server: Dest) -> Self {
        Self { line, chain, server, last: Mutex::default() }
    }

    /// 前一段换了人，留着的底层连接还在走旧的：新来的不许再用它。
    async fn fresh(&self) -> Result<(), LineError> {
        let (_, _, way) =
            self.chain.front(&self.server, Transport::Tcp).await.map_err(LineError::dial)?;
        let old = self.last.lock().unwrap_or_else(PoisonError::into_inner).replace(way);
        if old.is_some_and(|old| old != way) {
            self.line.moved();
        }
        Ok(())
    }
}

impl Line for TwoHop {
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Box::pin(async move {
            self.fresh().await?;
            self.line.open(dest).await
        })
    }

    fn datagrams(&self) -> BoxFuture<'_, Result<Arc<dyn Datagrams>, LineError>> {
        Box::pin(async move {
            self.fresh().await?;
            self.line.datagrams().await
        })
    }

    fn carries_datagrams(&self) -> bool {
        self.line.carries_datagrams()
    }

    fn carries_pings(&self) -> bool {
        self.line.carries_pings()
    }

    fn ping<'a>(&'a self, to: IpAddr, ask: &'a Ask) -> BoxFuture<'a, Result<Pong, LineError>> {
        Box::pin(async move {
            self.fresh().await?;
            self.line.ping(to, ask).await
        })
    }

    fn only_addresses(&self) -> Option<Families> {
        self.line.only_addresses()
    }

    fn tells_end(&self) -> bool {
        self.line.tells_end()
    }

    /// 前一段断了，里面的就都断了，搬不过去。
    fn moved(&self) -> bool {
        self.line.moved();
        false
    }

    fn close(&self) {
        self.line.close();
    }
}

impl Setup {
    /// 从这条线路出去，会不会经过 `to`：它自己、它要先走的、替它传数据报的。
    /// 自动挑的组随时会换，里面每一条都算。
    fn leads_to(&self, from: LineId, to: LineId) -> bool {
        let (mut todo, mut done) = (vec![from], HashSet::new());
        while let Some(id) = todo.pop() {
            if id == to {
                return true;
            }
            let Some(entry) = self.lines.get(&id).filter(|_| done.insert(id)) else { continue };
            todo.extend(entry.udp_via);
            let via = entry.via.as_ref().and_then(|via| self.find(via));
            todo.extend(via.into_iter().flat_map(|via| self.groups.lines(via)));
        }
        false
    }
}
