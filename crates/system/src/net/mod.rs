//! 电脑现在从哪张网卡上网，什么时候变了。
//!
//! 管：对外 `Outlet`、`Outlets`、`current`、`resolvers`、`bind`、`Watch` 接口，
//! 按目标平台分发到对应实现。
//! 不管：各系统的报文解析（在 `net/parse.rs`）和防抖/睡醒算法（在 `net/watch.rs`）。

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(any(target_os = "macos", target_os = "ios"))]
mod mac;
pub(crate) mod parse;
#[cfg(test)]
mod tests;
#[cfg(unix)]
mod unix;
pub(crate) mod watch;
#[cfg(target_os = "windows")]
mod windows;

use std::io;
use std::net::{IpAddr, SocketAddr};

use model::Net;
use socket2::Socket;

use watch::Driver;

#[cfg(any(target_os = "linux", target_os = "android"))]
use linux as platform;
#[cfg(any(target_os = "macos", target_os = "ios"))]
use mac as platform;
#[cfg(target_os = "windows")]
use windows as platform;

/// 一张能上网的网卡。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Outlet {
    pub index: u32,
    pub name: Box<str>,
}

/// 默认走哪张网卡，IPv4 和 IPv6 可能不一样，没有就是上不了。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outlets {
    pub v4: Option<Outlet>,
    pub v6: Option<Outlet>,
}

/// 一张网卡直接连着的一段地址（家里的局域网、虚拟机的网段），和本机在里面的地址。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Near {
    pub ip: IpAddr,
    pub net: Net,
    pub outlet: Outlet,
}

pub type Backlog = Box<dyn Fn() -> Option<usize> + Send + Sync>;

/// 各张网卡直接连着的地址段，不算 `except`、本机回环和链路本地地址。
pub fn near(except: Option<&str>) -> Vec<Near> {
    #[cfg(unix)]
    {
        unix::near(except)
    }
    #[cfg(target_os = "windows")]
    {
        windows::near(except)
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = except;
        Vec::new()
    }
}

/// 链路本地地址不看：每张网卡都有同样的一段，分不出是哪张。
pub(crate) fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    }
}

/// 现在的样子。`except` 是我们自己的虚拟网卡，它不算。
pub fn current(except: Option<&str>) -> io::Result<Outlets> {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "linux",
        target_os = "android",
        target_os = "windows",
    ))]
    {
        platform::current(except)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "linux",
        target_os = "android",
        target_os = "windows",
    )))]
    {
        let _ = except;
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// 系统正在用的解析服务器，不算指向 `except` 那张网卡的。
pub fn resolvers(except: Option<&str>) -> Vec<SocketAddr> {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "linux",
        target_os = "android",
        target_os = "windows",
    ))]
    {
        platform::resolvers(except)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "linux",
        target_os = "android",
        target_os = "windows",
    )))]
    {
        let _ = except;
        Vec::new()
    }
}

/// 怎么问这条 TCP 连接发出去、对方还没确认收到的有多少字节。连接关了以后不能再问。
#[cfg(unix)]
pub fn backlog(tcp: &impl std::os::fd::AsRawFd) -> Option<Backlog> {
    let fd = tcp.as_raw_fd();
    unix::unacked(fd)?;
    Some(Box::new(move || unix::unacked(fd)))
}

/// Windows 只说得出路上有多少，没发的不算在内，判断不了。
#[cfg(windows)]
pub fn backlog<T>(_tcp: &T) -> Option<Backlog> {
    None
}

/// 让一个还没连出去的套接字只走这张网卡，免得绕回自己的虚拟网卡。
pub fn bind(socket: &Socket, outlet: &Outlet, v6: bool) -> io::Result<()> {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "linux",
        target_os = "android",
        target_os = "windows",
    ))]
    {
        platform::bind(socket, outlet, v6)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "linux",
        target_os = "android",
        target_os = "windows",
    )))]
    {
        let _ = (socket, outlet, v6);
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// 列出本机各网卡上的单播地址，供 `who` 过滤外部设备地址。
pub(crate) fn local_ips() -> Vec<IpAddr> {
    #[cfg(unix)]
    {
        unix::local_ips()
    }
    #[cfg(target_os = "windows")]
    {
        windows::local_ips()
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        Vec::new()
    }
}

/// 看着网络变化。丢掉就停。
pub struct Watch {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "linux",
        target_os = "android",
        target_os = "windows",
    ))]
    source: platform::PlatformSource,
    driver: Driver,
}

impl Watch {
    pub fn start() -> io::Result<Self> {
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "linux",
            target_os = "android",
            target_os = "windows",
        ))]
        {
            Ok(Self { source: platform::PlatformSource::start()?, driver: Driver::system() })
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "linux",
            target_os = "android",
            target_os = "windows",
        )))]
        {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    /// 等到下一次变化：默认网卡换了、网卡的地址变了、电脑睡醒了。
    /// 一次变化系统会报很多条，安静下来 300 毫秒才算一次。返回真表示电脑睡过一觉。
    pub async fn changed(&mut self) -> bool {
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "linux",
            target_os = "android",
            target_os = "windows",
        ))]
        {
            self.driver.changed(&mut self.source).await
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "linux",
            target_os = "android",
            target_os = "windows",
        )))]
        {
            let _ = &mut self.driver;
            std::future::pending().await
        }
    }
}
