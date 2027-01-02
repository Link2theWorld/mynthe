//! 虚拟网卡：接管整台电脑的流量。
//!
//! 管：开网卡、设地址和路由、让系统查域名都来问它、收发报文；关掉时把自己加的全部收回。
//! 不管：报文怎么变成连接（在 `stack`），断网保护（由外面的程序负责，它靠网卡的名字认）。

mod gso;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod linux_route;
#[cfg(target_os = "macos")]
mod mac_names;
#[cfg(target_os = "macos")]
mod macos;
mod netlink;
// 手机上不自己开网卡、不改路由，用不着。
#[cfg_attr(not(any(target_os = "linux", target_os = "macos", windows)), allow(dead_code))]
mod plan;
mod rtmsg;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
mod windows_card;
#[cfg(windows)]
mod windows_names;
#[cfg(windows)]
mod windows_records;

#[cfg(test)]
mod tests;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
struct UnsupportedPackets;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
impl Packets for UnsupportedPackets {
    fn recv<'a>(
        &'a self,
        _into: &'a mut Vec<bytes::BytesMut>,
    ) -> pool::BoxFuture<'a, std::io::Result<()>> {
        Box::pin(async { Err(std::io::ErrorKind::Unsupported.into()) })
    }

    fn send<'a>(
        &'a self,
        from: &'a mut Vec<bytes::BytesMut>,
    ) -> pool::BoxFuture<'a, std::io::Result<()>> {
        from.clear();
        Box::pin(async { Err(std::io::ErrorKind::Unsupported.into()) })
    }
}

use std::sync::Arc;

#[cfg(unix)]
pub(crate) use gso::refuse_v6;
use model::TunSpec;
use stack::Packets;

#[cfg(target_os = "linux")]
use self::linux::PlatformTun;
#[cfg(target_os = "macos")]
use self::macos::PlatformTun;
#[cfg(windows)]
use self::windows::PlatformTun;

/// 乱数据测试入口签名（与 `hello::Fuzz` 保持一致）。
pub type Fuzz = (&'static str, fn(&[u8]));

/// 乱数据测试入口：解析内核发来的路由报文（macOS/Linux）与 Linux GSO 拆包。
pub const FUZZ: &[Fuzz] =
    &[("tun-bsd-route", rtmsg::fuzz), ("tun-netlink-route", netlink::fuzz), ("tun-gso", gso::fuzz)];

#[derive(Debug, thiserror::Error)]
pub enum TunError {
    #[error("没有权限开虚拟网卡，要用管理员身份运行")]
    Denied,
    /// 后面接着写是谁占着、等了多久，也可以空着。
    #[error("这个名字的网卡已经有了{0}")]
    Taken(Box<str>),
    /// 系统给的名字。别的软件是照要求的名字找它的，找不到就等于没开。
    #[error("系统给这张网卡起了别的名字：{0}")]
    Renamed(Box<str>),
    #[error("缺少系统组件：{0}")]
    Missing(&'static str),
    /// 没有它就拦不住系统从别的网卡查域名，所以不开。
    #[error("Windows 的“基础筛选引擎”服务（Base Filtering Engine，BFE）没有开，要先打开它")]
    NoFilter,
    #[error("{0}：{1}")]
    System(&'static str, std::io::Error),
}

impl TunError {
    /// 是不是因为没有管理员权限。界面要照这个教用户怎么办。
    pub fn denied(&self) -> bool {
        match self {
            Self::Denied => true,
            Self::System(_, e) => e.kind() == std::io::ErrorKind::PermissionDenied,
            _ => false,
        }
    }

    /// 用户自己能办的那几种，给程序认的代码。
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::NoFilter => Some("filter_service_off"),
            _ => None,
        }
    }
}

/// 一张开着的虚拟网卡。丢掉就收回路由、关掉网卡。程序被强行结束时，
/// 系统会跟着收走网卡、指着它的路由和查域名的设置，不留下断网的烂摊子。
pub struct Tun {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    inner: PlatformTun,
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    _unsupported: (),
}

impl Tun {
    /// 开网卡、设好地址和路由。中途出错的话，已经设好的全部撤回。
    /// 要在异步运行环境里调用。
    pub fn open(spec: &TunSpec) -> Result<Self, TunError> {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            let checked = plan::prepare(spec, plan::TargetOs::CURRENT)
                .map_err(|(msg, err)| TunError::System(msg, err))?;
            let inner = PlatformTun::open(&checked)?;
            Ok(Self { inner })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = spec;
            Err(TunError::System(
                "当前系统不支持虚拟网卡",
                std::io::Error::from(std::io::ErrorKind::Unsupported),
            ))
        }
    }

    /// 真正的名字。
    pub fn name(&self) -> &str {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            self.inner.name()
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            ""
        }
    }

    /// 收发报文。只给一个网络栈用。
    pub fn packets(&self) -> Arc<dyn Packets> {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            self.inner.packets()
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            Arc::new(UnsupportedPackets)
        }
    }

    /// 网络变过以后再看一眼：路由被系统或别的程序删掉的补回来。
    pub fn renew(&self) -> Result<(), TunError> {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            self.inner.renew()
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            Ok(())
        }
    }
}
