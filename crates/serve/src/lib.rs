//! 当服务器用：收别人用各种协议连进来的线路。只编进独立版。
//!
//! 管：握手、登录、把里面的每个请求拆出来交给 `run`。
//! 不管：访客想去的地方能不能去、怎么去（那些在 `run`，和本机程序的连接用同一套规则，
//! 没写明的一律拒绝）；听哪个端口（套接字由 `run` 开好了交进来）。
//!
//! 每种协议一个文件夹，在 `KINDS` 里登记一行。报文的读写和客户端共用 `line` 里的那一份。

mod cert;
mod chunk;
mod cover;
mod fresh;
mod front;
mod gate;
mod guests;
mod hy2;
mod naive;
mod reality;
mod site;
mod splice;
mod ss;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;
mod trojan;
mod two_simple;
mod vless;
mod vmess;
mod wireguard;
mod xudp;

use std::net::SocketAddr;
use std::sync::Arc;

use line::{Datagrams, Dial};
use model::{Dest, ServeSpec};
use pool::{BoxFuture, Stream};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;

pub use guests::{Guests, Seat};
pub use hello::Fuzz;

/// 这条连接哪个方向只剩套接字里的原样字节。不是这里的连接就是空的。
pub fn bare(conn: &dyn std::any::Any) -> Option<pool::Bare<'_>> {
    Some(conn.downcast_ref::<vless::ServerStream>()?.bare())
}

/// 访客要的东西。
pub enum Arrival {
    /// 连到一个目标。
    Stream { seat: Seat, from: SocketAddr, to: Dest, stream: Stream, answer: Answer },
    /// 一个收发数据报的通道，对应访客那边的一个 UDP 套接字。
    /// `recv` 拿到的是访客要发给谁、发什么；`send` 的头一个参数是从哪里回来的。
    Datagrams { seat: Seat, from: SocketAddr, channel: Arc<dyn Datagrams> },
    /// 访客在 ping 一个地址。
    Ping { seat: Seat, from: SocketAddr, ping: stack::Ping },
}

/// 告诉访客目标连上了没有。有的协议不用说，就是空的。
/// 没有调用就丢掉，等于说没连上。
pub struct Answer(Option<Box<dyn FnOnce(bool) + Send>>);

impl Answer {
    pub fn new(tell: impl FnOnce(bool) + Send + 'static) -> Self {
        Self(Some(Box::new(tell)))
    }

    pub fn none() -> Self {
        Self(None)
    }

    pub fn tell(mut self, connected: bool) {
        if let Some(tell) = self.0.take() {
            tell(connected);
        }
    }
}

impl Drop for Answer {
    fn drop(&mut self) {
        if let Some(tell) = self.0.take() {
            tell(false);
        }
    }
}

/// 请求交到这里。满了就等，等不到就说明 `run` 忙不过来，不要无限堆着。
pub type Inbox = mpsc::Sender<Arrival>;

/// 一个对外的口子。
///
/// 两个方法都一直跑到连接（或者口子）结束才返回；中途丢掉 future 就全部关掉，不留后台任务。
/// 来路不明、握手不对、登录不对的：不写日志、不回能让人认出我们的东西，照各协议说明里写的办法应付。
pub trait Door: Send + Sync {
    /// 收到一条 TCP 连接。
    fn tcp<'a>(&'a self, conn: TcpStream, from: SocketAddr, inbox: Inbox) -> BoxFuture<'a, ()>;

    /// 管一个 UDP 口子。
    fn udp<'a>(&'a self, socket: UdpSocket, inbox: Inbox) -> BoxFuture<'a, ()>;

    /// 要开哪几种口子。
    fn needs(&self) -> Needs;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Needs {
    pub tcp: bool,
    pub udp: bool,
}

/// 建一个口子要用的东西。
pub struct Parts {
    pub spec: ServeSpec,
    /// 只用来连后备网站。访客要去的地方不从这里走。
    pub dial: Arc<dyn Dial>,
}

#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error("不认识这种协议")]
    UnknownKind,
    #[error("设置“{0}”不对")]
    Field(&'static str),
    #[error("证书或私钥用不了：{0}")]
    Cert(&'static str),
    #[error("至少要写一个访客")]
    NoGuest,
}

/// 一种协议的登记卡。
pub struct Kind {
    pub name: &'static str,
    pub build: fn(Parts) -> Result<Arc<dyn Door>, ServeError>,
    pub fuzz: &'static [Fuzz],
}

pub const KINDS: &[Kind] = &[
    hy2::KIND,
    naive::KIND,
    ss::KIND,
    trojan::KIND,
    two_simple::KIND,
    vless::KIND,
    vmess::KIND,
    wireguard::KIND,
];

pub fn build(parts: Parts) -> Result<Arc<dyn Door>, ServeError> {
    if parts.spec.users.is_empty() {
        return Err(ServeError::NoGuest);
    }
    let kind = KINDS.iter().find(|k| *k.name == *parts.spec.kind).ok_or(ServeError::UnknownKind)?;
    (kind.build)(parts)
}
