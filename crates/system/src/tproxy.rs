//! 透明代理入口（只有 Linux）：防火墙把别的设备的连接转到一个本机端口，这里认出它们原来要去哪里。
//!
//! 管：打开带 `IP_TRANSPARENT`/`IPV6_TRANSPARENT` 的 TCP 与 UDP 透明代理监听口、
//! 用 `SO_ORIGINAL_DST`/`IP6T_SO_ORIGINAL_DST` 读取 REDIRECT 原始目的地址、
//! 用 `recvmmsg` 批量收取 TPROXY UDP 数据报与原始目的地址，以及创建可并发复用的 `speak_as` 回包套接字。
//! 防火墙转来的 ping 也在这里收、在这里回（`pings`）。
//! 不管：防火墙规则（由独立版附带脚本设置），也不管非 Linux 系统（一律返回不支持）。

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod pings;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;

use tokio::net::{TcpListener, TcpStream};

/// 开一个收透明转发（TPROXY）的 TCP 口子。收到的连接，`local_addr` 就是原来的目标。
pub fn listen(at: SocketAddr) -> io::Result<TcpListener> {
    #[cfg(target_os = "linux")]
    {
        linux::listen(at)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = at;
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// 被改过目标（REDIRECT）的连接，原来要去哪里。没被改过就是 `None`。
pub fn original(conn: &TcpStream) -> io::Result<Option<SocketAddr>> {
    #[cfg(target_os = "linux")]
    {
        linux::original(conn)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = conn;
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// 收透明转发来的数据报。
pub struct Packets {
    #[cfg(target_os = "linux")]
    inner: linux::LinuxTproxyUdp,
    #[cfg(not(target_os = "linux"))]
    _unsupported: (),
}

impl Packets {
    pub fn listen(at: SocketAddr) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            Ok(Self { inner: linux::LinuxTproxyUdp::listen(at)? })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = at;
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    /// 收一个：内容放进 `into`，返回长度、谁发的、原来要去哪里。
    pub async fn recv(&self, into: &mut [u8]) -> io::Result<(usize, SocketAddr, SocketAddr)> {
        #[cfg(target_os = "linux")]
        {
            self.inner.recv(into).await
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = into;
            Err(io::ErrorKind::Unsupported.into())
        }
    }
}

/// 防火墙给要交给核心的 ping 做的记号，和 `router.sh` 里的一样。
pub const PING_IN: u32 = 0x6e63;
/// 核心替别人回的 ping 上的记号。防火墙只放这种，系统自己抢着回的不放。
pub const PING_BACK: u32 = 0x6e64;

/// 听防火墙转来的 ping。
pub struct Pings {
    #[cfg(target_os = "linux")]
    inner: pings::Pings,
    #[cfg(not(target_os = "linux"))]
    _unsupported: (),
}

/// 有设备 ping 了一个地址。
#[derive(Debug)]
pub struct Heard {
    pub from: SocketAddr,
    pub to: IpAddr,
    /// 到这里时还能过几个路由器。
    pub hops: u8,
    /// IP 头后面的部分在收进来的内容里的哪一段。
    pub body: Range<usize>,
}

impl Pings {
    pub fn listen(v6: bool) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            Ok(Self { inner: pings::Pings::listen(v6)? })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = v6;
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    /// 收一个，内容放进 `into`。中途丢下不会丢。
    pub async fn recv(&self, into: &mut [u8]) -> io::Result<Heard> {
        #[cfg(target_os = "linux")]
        {
            self.inner.recv(into).await
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = into;
            Err(io::ErrorKind::Unsupported.into())
        }
    }
}

/// 装成 `from`，把拼好的回音发给 `to`。
pub fn echo_as(from: IpAddr, to: SocketAddr, hops: u8, body: &[u8]) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        pings::speak(from, to, hops, body)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (from, to, hops, body);
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// 冒充 `from` 往回发的套接字：那台设备以为是目标自己回答的。只用来发，不会卡住。
///
/// 不给异步运行时管：它不知道刚开的套接字能不能发，头一个包会直接被它拦下，
/// 而域名的回答往往只有一个包。
pub fn speak_as(from: SocketAddr) -> io::Result<std::net::UdpSocket> {
    #[cfg(target_os = "linux")]
    {
        linux::speak_as(from)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = from;
        Err(io::ErrorKind::Unsupported.into())
    }
}
