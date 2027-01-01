//! macOS / iOS 上的默认出口网卡、解析服务器、绑定出口与路由事件监听。
//!
//! 管：`sysctl(NET_RT_DUMP)` 查默认路由、读 `/etc/resolv.conf`、`IP_BOUND_IF`/`IPV6_BOUND_IF`、
//! 以及 `PF_ROUTE` 套接字收网络变化。
//! 不管：字节解析（在 `net/parse.rs`）和防抖/睡醒检测（在 `net/watch.rs`）。

// 理由：必须调用 `sysctl(NET_RT_DUMP)` 和 `PF_ROUTE` 路由套接字系统接口。
#![allow(unsafe_code)]

use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use socket2::Socket;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

#[cfg(target_os = "macos")]
use super::parse::BSD_RTM_HDR_LEN;
use super::parse::{parse_bsd_event, parse_bsd_routes, parse_resolv_conf, select_bsd_outlets};
use super::unix::{ExceptFilter, if_index, if_name};
use super::watch::EventSource;
use super::{Outlet, Outlets};
#[cfg(target_os = "macos")]
use crate::mac_store::{Store, texts};

/// 编译期核对 `rt_msghdr` 长度与解析器常量一致。
#[cfg(target_os = "macos")]
const _: () = assert!(std::mem::size_of::<libc::rt_msghdr>() == BSD_RTM_HDR_LEN);

/// `NET_RT_DUMP` 缓冲上限。
const MAX_RT_BYTES: usize = 16 << 20;

/// 通过 `sysctl([CTL_NET, PF_ROUTE, 0, 0, NET_RT_DUMP, 0])` 查默认出口网卡。
pub(crate) fn current(except: Option<&str>) -> io::Result<Outlets> {
    let bytes = dump_routes()?;
    let routes = parse_bsd_routes(&bytes);
    Ok(select_bsd_outlets(&routes, except, if_name))
}

/// 读 `/etc/resolv.conf`，跳过指向 `except` 的解析服务器。
///
/// 我们自己接管着域名查询时（`except` 有值），那个文件里写的是我们自己，要去问主网卡原来那条。
pub(crate) fn resolvers(except: Option<&str>) -> Vec<SocketAddr> {
    let own = except.and_then(|_| primary());
    let Some(text) = own.or_else(|| std::fs::read_to_string("/etc/resolv.conf").ok()) else {
        return Vec::new();
    };
    let filter = ExceptFilter::for_name(except);
    parse_resolv_conf(&text, except, filter.index, if_index, |ip| filter.matches_ip(ip))
}

/// 主网卡自己的解析服务器，写成 `resolv.conf` 的样子。用户手动设过的优先，没设过是路由器给的。
#[cfg(target_os = "macos")]
fn primary() -> Option<String> {
    let store = Store::open("resolver")?;
    let main = store.read("State:/Network/Global/IPv4")?;
    let id = *texts(&main, "PrimaryService").first()?;
    ["Setup", "State"].iter().find_map(|from| {
        let xml = store.read(&format!("{from}:/Network/Service/{id}/DNS"))?;
        let found = texts(&xml, "ServerAddresses");
        let lines = found.iter().map(|ip| format!("nameserver {ip}\n"));
        (!found.is_empty()).then(|| lines.collect())
    })
}

#[cfg(not(target_os = "macos"))]
fn primary() -> Option<String> {
    None
}

/// 绑定套接字到指定网卡（`IP_BOUND_IF` / `IPV6_BOUND_IF`）。
pub(crate) fn bind(socket: &Socket, outlet: &Outlet, v6: bool) -> io::Result<()> {
    let idx = NonZeroU32::new(outlet.index)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    if v6 {
        socket.bind_device_by_index_v6(Some(idx))
    } else {
        socket.bind_device_by_index_v4(Some(idx))
    }
}

/// `PF_ROUTE` 异步事件源。延迟包装成 `AsyncFd`，确保在非 Tokio 线程里 `start` 也能建好套接字。
pub(crate) struct PlatformSource {
    raw: Option<OwnedFd>,
    async_fd: Option<AsyncFd<OwnedFd>>,
}

impl PlatformSource {
    pub(crate) fn start() -> io::Result<Self> {
        let fd = open_route_socket()?;
        if tokio::runtime::Handle::try_current().is_ok() {
            Ok(Self { raw: None, async_fd: Some(register_read(fd)?) })
        } else {
            Ok(Self { raw: Some(fd), async_fd: None })
        }
    }

    fn ensure_async(&mut self) -> io::Result<&AsyncFd<OwnedFd>> {
        if self.async_fd.is_none()
            && let Some(fd) = self.raw.take()
        {
            self.async_fd = Some(register_read(fd)?);
        }
        self.async_fd.as_ref().ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))
    }
}

impl EventSource for PlatformSource {
    async fn recv(&mut self) {
        let Ok(afd) = self.ensure_async() else {
            std::future::pending::<()>().await;
            return;
        };
        let mut buf = [0u8; 4096];
        loop {
            let Ok(mut guard) = afd.readable().await else {
                std::future::pending::<()>().await;
                return;
            };
            let fd = afd.as_raw_fd();
            // SAFETY: `buf` 是栈上已初始化的 4096 字节可写切片。
            let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n > 0 {
                let used = usize::try_from(n).unwrap_or(0).min(buf.len());
                if parse_bsd_event(buf.get(..used).unwrap_or(&[])) {
                    return;
                }
                continue;
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EAGAIN) => guard.clear_ready(),
                Some(libc::EINTR) => continue,
                // 内核路由缓冲溢出意味着错过了消息，应当视为一次网络变化。
                Some(libc::ENOBUFS) => return,
                _ => {
                    std::future::pending::<()>().await;
                    return;
                }
            }
        }
    }
}

fn dump_routes() -> io::Result<Vec<u8>> {
    let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, libc::NET_RT_DUMP, 0];
    for _ in 0..4 {
        let mut len: libc::size_t = 0;
        // SAFETY: `mib` 有效长度 6，`oldp` 为空仅查询所需字节数，`len` 在栈上有效对齐。
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                std::ptr::null_mut(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        if len > MAX_RT_BYTES {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        let alloc = len.saturating_add(len / 4).clamp(len, MAX_RT_BYTES);
        let mut buf = vec![0u8; alloc];
        let mut out_len = alloc;
        // SAFETY: `buf` 已初始化 `alloc` 字节，`out_len` 传入容量并返回实际写入长度。
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                buf.as_mut_ptr().cast(),
                &mut out_len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 {
            buf.truncate(out_len.min(buf.len()));
            return Ok(buf);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOMEM) {
            return Err(err);
        }
    }
    Err(io::Error::from(io::ErrorKind::Other))
}

fn register_read(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
    // SAFETY: `fd` 为本对象独占的已打开 `OwnedFd`，在 `AsyncFd` 丢弃前保持打开且不变。
    let afd = unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) }?;
    Ok(afd)
}

fn open_route_socket() -> io::Result<OwnedFd> {
    // SAFETY: 仅传入常量参数打开 `PF_ROUTE` 原始套接字，成功后的 fd 立即交由 `OwnedFd` 托管。
    let raw = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` 为刚创建的独立有效描述符。
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    set_fd_flag(fd.as_raw_fd(), libc::F_GETFD, libc::F_SETFD, libc::FD_CLOEXEC)?;
    set_fd_flag(fd.as_raw_fd(), libc::F_GETFL, libc::F_SETFL, libc::O_NONBLOCK)?;
    Ok(fd)
}

fn set_fd_flag(
    fd: libc::c_int,
    get: libc::c_int,
    set: libc::c_int,
    flag: libc::c_int,
) -> io::Result<()> {
    // SAFETY: `fd` 有效，`fcntl` 仅读写标准文件描述符标志。
    let cur = unsafe { libc::fcntl(fd, get) };
    if cur < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: 同上，把目标标志位置 1。
    if unsafe { libc::fcntl(fd, set, cur | flag) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
