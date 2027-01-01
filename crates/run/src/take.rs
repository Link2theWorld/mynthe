//! 透明代理入口（只有 Linux）：防火墙把别的设备的连接转到这里，软路由用。
//!
//! 管：开口子、认出原来要去哪里、把回答装成目标自己发的送回去。
//! 不管：防火墙规则（独立版附带的脚本设），去向（和别处一样由规则定，没写明的一律拒绝）。

use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use intake::No;
use model::{Dest, TakeKind, TakeSpec};
use pool::Buf;
use socket2::SockRef;
use system::tproxy;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::sleep;

use crate::caller::Caller;
use crate::catch::Catch;
use crate::dial::tune;
use crate::engine::{StartError, next_conn};
use crate::hub::Hub;
use crate::ports::{Now, Ports, Ready, Spec, listen, plain};
use crate::udp::Back;

/// 一个程序口子最多同时冒充几个目标往回发，多了先关掉随便哪个，用到再开。
const SPEAKERS: usize = 64;
/// 收包出错后歇多久，不空转。
const PAUSE: Duration = Duration::from_millis(100);

/// 开着的透明代理口子。
pub(crate) struct Takers {
    hub: Arc<Hub>,
    ports: Ports<TakeSpec>,
}

impl Spec for TakeSpec {
    fn clashes(&self, other: &Self) -> bool {
        self.address == other.address
    }
}

pub(crate) struct Sockets {
    tcp: TcpListener,
    udp: Option<tproxy::Packets>,
}

impl Sockets {
    fn open(spec: &TakeSpec) -> io::Result<Self> {
        let at = spec.address;
        Ok(match spec.kind {
            TakeKind::Redirect => Self { tcp: listen(at)?, udp: None },
            TakeKind::Tproxy => {
                Self { tcp: tproxy::listen(at)?, udp: Some(tproxy::Packets::listen(at)?) }
            }
        })
    }
}

/// 端口还被旧的占着时，套接字先空着。
type Waiting = Option<Sockets>;

impl Takers {
    pub fn new(hub: Arc<Hub>) -> Self {
        Self { hub, ports: Ports::new() }
    }

    /// 出了错旧的原样接着用。
    pub async fn prepare(
        &self,
        wanted: &[TakeSpec],
    ) -> Result<Ready<TakeSpec, Waiting>, StartError> {
        let mut ready = Vec::with_capacity(wanted.len());
        for (at, spec) in wanted.iter().enumerate() {
            let sockets = match self.ports.look(spec).await {
                Now::Same => None,
                Now::Busy => Some(None),
                Now::Free => {
                    Some(Some(Sockets::open(spec).map_err(|e| StartError::Take(at + 1, e))?))
                }
            };
            ready.push((spec.clone(), sockets));
        }
        Ok(ready)
    }

    pub async fn switch(&self, ready: Ready<TakeSpec, Waiting>) {
        let start = |spec: &TakeSpec, sockets: Waiting| {
            let sockets = match sockets {
                Some(sockets) => sockets,
                None => Sockets::open(spec)?,
            };
            let kind = match spec.kind {
                TakeKind::Redirect => "redirect",
                TakeKind::Tproxy => "tproxy",
            };
            let at = sockets.tcp.local_addr()?;
            let catch = Catch::new(self.hub.clone(), kind, &spec.name, spec.take_names);
            Ok((at, tokio::spawn(run(sockets, TakeSpec { address: at, ..spec.clone() }, catch))))
        };
        self.ports.switch(ready, start).await;
    }

    pub async fn close(&self) {
        self.ports.close().await;
    }

    pub async fn addresses(&self) -> Vec<SocketAddr> {
        self.ports.addresses().await
    }
}

async fn run(sockets: Sockets, spec: TakeSpec, mut catch: Catch) {
    let Sockets { tcp, udp } = sockets;
    loop {
        tokio::select! {
            (conn, from) = next_conn(&tcp) => {
                if let Some(to) = wanted(&conn, &spec) {
                    catch.tcp(Taken(conn), from, to);
                }
            }
            Some((from, to, data)) = next_packet(udp.as_ref()) => {
                // 直接发给这个口子的，不是防火墙转来的：不理，不然会绕回自己。
                if !is_here(to, &spec) {
                    let back = Arc::new(AsTarget { app: from, speakers: Mutex::default() });
                    catch.udp(from, to, data, back);
                }
            }
            () = catch.tidy() => {}
        }
    }
}

/// 这条连接原来要去哪里。有人直接来连这个口子的，说不出原来的去处，不理。
fn wanted(conn: &TcpStream, spec: &TakeSpec) -> Option<SocketAddr> {
    tune(conn).ok()?;
    let here = plain(conn.local_addr().ok()?);
    match spec.kind {
        TakeKind::Redirect => tproxy::original(conn).ok()?.map(plain).filter(|to| *to != here),
        TakeKind::Tproxy => Some(here).filter(|to| !is_here(*to, spec)),
    }
}

/// 目标就是这个口子自己。
fn is_here(to: SocketAddr, spec: &TakeSpec) -> bool {
    let any = spec.address.ip().is_unspecified();
    to.port() == spec.address.port() && (any || to.ip() == spec.address.ip())
}

async fn next_packet(udp: Option<&tproxy::Packets>) -> Option<(SocketAddr, SocketAddr, Bytes)> {
    let Some(udp) = udp else { return std::future::pending().await };
    let mut buf = Buf::large();
    match udp.recv(&mut buf).await {
        Ok((n, from, to)) => Some((from, to, Bytes::copy_from_slice(buf.get(..n)?))),
        Err(e) => {
            tracing::warn!("透明代理收包出错：{e}");
            sleep(PAUSE).await;
            None
        }
    }
}

/// 防火墙转来的连接。系统已经替我们答应了对方，不该通的马上断掉。
struct Taken(TcpStream);

impl Caller for Taken {
    type Conn = TcpStream;

    async fn accept(self) -> io::Result<(TcpStream, Bytes)> {
        Ok((self.0, Bytes::new()))
    }

    async fn refuse(self, _: No) -> io::Result<()> {
        // 关的时候发“重置”，那边的程序马上知道不通，不用干等。
        SockRef::from(&self.0).set_linger(Some(Duration::ZERO))
    }
}

/// 装成目标自己，把回答发给那台设备。
struct AsTarget {
    app: SocketAddr,
    speakers: Mutex<HashMap<SocketAddr, UdpSocket>>,
}

impl Back for AsTarget {
    fn give(&self, from: &Dest, asked: Option<&Dest>, data: &[u8]) {
        let address = |d: &Dest| d.host.ip().map(|ip| SocketAddr::new(ip, d.port));
        let Some(from) = asked.and_then(address).or_else(|| address(from)) else { return };
        // 两头不是同一种地址的，冒充不了。
        if from.is_ipv4() != self.app.is_ipv4() {
            return;
        }
        let mut speakers = self.speakers.lock().unwrap_or_else(PoisonError::into_inner);
        if !speakers.contains_key(&from) {
            let Ok(speaker) = tproxy::speak_as(from) else { return };
            if speakers.len() >= SPEAKERS
                && let Some(one) = speakers.keys().next().copied()
            {
                speakers.remove(&one);
            }
            speakers.insert(from, speaker);
        }
        if let Some(speaker) = speakers.get(&from) {
            let _ = speaker.send_to(data, self.app);
        }
    }
}
