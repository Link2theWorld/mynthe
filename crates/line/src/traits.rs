//! 协议和外面打交道的全部接口。

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use model::{Dest, Host};
use pool::{BoxFuture, Stream, Wire};
use stack::{Ask, Pong};
use tokio::net::{TcpStream, UdpSocket};

use crate::{LineError, UdpWire};

pub trait Line: Send + Sync {
    /// 开一条连到 `dest` 的连接。返回时线路本身已经通了（握手、登录都过了），
    /// 但不保证目标已经连上；目标连不上时，之后的读写会出错。
    ///
    /// 中途丢掉这个 future 必须是安全的，不留下半开的东西。
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>>;

    /// 开一个数据报通道。不支持的协议用默认实现，由 `run` 决定拒绝还是走 `udp_via`。
    fn datagrams(&self) -> BoxFuture<'_, Result<Arc<dyn Datagrams>, LineError>> {
        Box::pin(async { Err(LineError::NoDatagram) })
    }

    fn carries_datagrams(&self) -> bool {
        false
    }

    /// 能不能把 ping 原样送过去。大多数协议不能。
    fn carries_pings(&self) -> bool {
        false
    }

    /// 真的送过去问 `to`，等它的回音。等多久由叫的人定，中途丢掉这个 future 必须是安全的。
    fn ping<'a>(&'a self, _to: IpAddr, _ask: &'a Ask) -> BoxFuture<'a, Result<Pong, LineError>> {
        Box::pin(async { Err(LineError::NoDatagram) })
    }

    /// 线路那头不会查域名的（比如 WireGuard），说明它通得到哪种地址。域名由 `run` 照用户的
    /// 解析规则查好再交给它；自己不许查，不然要去的网站会漏给查服务器地址用的那台。
    fn only_addresses(&self) -> Option<Families> {
        None
    }

    /// 我方先说完的时候，能不能只告诉对面“我说完了”、接着听它说。不能的话流里什么都不说，
    /// 对面就不知道这条其实没人要了，`run` 收尾时要少等一会儿。
    fn tells_end(&self) -> bool {
        true
    }

    /// 网络换过，或者电脑睡醒了：手里留着的底层连接多半已经断了。新来的马上用新的，
    /// 不要等旧的超时；正在用的不用管。
    ///
    /// 返回真表示正在用的能跟着搬到新网络上，接着传；假的话，网络真换了时 `run` 会断开它们，
    /// 让程序马上重连。
    fn moved(&self) -> bool {
        false
    }

    /// 计划换掉、程序退出时调用：断开还留着的底层连接。
    fn close(&self) {}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Families {
    pub v4: bool,
    pub v6: bool,
}

impl Families {
    pub fn has(self, ip: IpAddr) -> bool {
        if ip.is_ipv4() { self.v4 } else { self.v6 }
    }
}

/// 一个数据报通道，对应本机程序的一个 UDP 套接字。丢掉就关闭。
pub trait Datagrams: Send + Sync {
    /// 发一个数据报。发不出去就丢掉，和普通 UDP 一样；只有线路断了才报错。
    fn send<'a>(&'a self, to: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>>;

    /// 收一个数据报，连同它是从哪里来的。
    fn recv(&self) -> BoxFuture<'_, Result<(Dest, Bytes), LineError>>;
}

/// 问系统：这条连接发出去、对方还没确认收到的有多少字节。
pub type Backlog = Box<dyn Fn() -> Option<usize> + Send + Sync>;

/// 拨号口。所有往外的连接都从这里开，实现在 `run`，协议里不许自己建套接字。
///
/// 协议去自己的服务器只用 `wire`、`locate`、`udp_wire`：线路要先走另一条时，换掉的就是这三个。
pub trait Dial: Send + Sync {
    /// 连到服务器。平常就是 `tcp`。
    fn wire<'a>(&'a self, server: &'a Dest) -> BoxFuture<'a, io::Result<Wire>> {
        Box::pin(async move { self.tcp(server).await.map(Wire::Tcp) })
    }

    /// 服务器写成能往那里发数据报的样子。平常是查好地址；要穿过另一条线路时，
    /// 域名原样交给那一条去查，不在本机查。
    fn locate<'a>(&'a self, server: &'a Dest) -> BoxFuture<'a, io::Result<Dest>> {
        Box::pin(
            async move { Ok(Dest::new(self.resolve(&server.host).await?.into(), server.port)) },
        )
    }

    /// 开一个去服务器的数据报口子。`server` 是 `locate` 给的，端口可以换。
    fn udp_wire(&self, server: &Dest) -> io::Result<UdpWire> {
        let ip = server.host.ip().ok_or(io::ErrorKind::InvalidInput)?;
        let to = SocketAddr::new(ip, server.port);
        Ok(UdpWire::Own(self.udp(to)?, to))
    }

    /// 连到服务器。已经设好不攒小包（TCP_NODELAY）。
    fn tcp<'a>(&'a self, to: &'a Dest) -> BoxFuture<'a, io::Result<TcpStream>>;

    /// 查服务器的地址。
    fn resolve<'a>(&'a self, host: &'a Host) -> BoxFuture<'a, io::Result<IpAddr>>;

    /// 查 `name` 公布的隐藏网站名要用的公钥（RFC 9848）。没公布是空的。
    /// `secret` 是这个名字本身就是要藏的，不能让路上的人看见在查它。
    fn sealing<'a>(
        &'a self,
        _name: &'a str,
        _secret: bool,
    ) -> BoxFuture<'a, io::Result<Option<Vec<u8>>>> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }

    /// 开一个 UDP 套接字，准备往 `to` 发。没有 connect，可以换端口。
    fn udp(&self, to: SocketAddr) -> io::Result<UdpSocket>;

    /// 不经过线路，真的 ping 一次 `to`。
    fn ping<'a>(&'a self, _to: IpAddr, _ask: &'a Ask) -> BoxFuture<'a, io::Result<Pong>> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }

    /// 在手机上，每醒一次都费电：保活少发，没人用的连接早点放掉。
    fn sparing(&self) -> bool {
        false
    }

    /// 怎么问这条连接还有多少没确认。只在连接还开着时有用。系统不支持就是空的。
    fn backlog(&self, _tcp: &TcpStream) -> Option<Backlog> {
        None
    }
}

/// 建一条线路要用的东西。
pub struct Parts {
    pub kind: Box<str>,
    pub server: Dest,
    /// 这种协议自己的设置，用 `settings` 读成结构。
    pub settings: toml::Table,
    pub dial: Arc<dyn Dial>,
    pub hello: Arc<hello::Hello>,
}
