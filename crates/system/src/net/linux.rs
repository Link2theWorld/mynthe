//! Linux / Android 上的默认出口网卡、解析服务器、绑定出口与 netlink 路由监听。
//!
//! 管：`RTM_GETROUTE` 查 main 表默认路由、读 `/etc/resolv.conf`（含 systemd-resolved 回退）、
//! `SO_BINDTODEVICE` 绑定出口、以及 `NETLINK_ROUTE` 广播组监听。
//! 不管：字节解析（在 `net/parse.rs`）和防抖/睡醒检测（在 `net/watch.rs`）。

// 理由：必须调用 `AF_NETLINK` 的 `socket`/`bind`/`sendto`/`recv` 系统接口。
#![allow(unsafe_code)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use socket2::Socket;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use super::parse::{
    LINUX_AF_INET, LINUX_AF_INET6, LinuxDefault, RtOutcome, build_rtm_getroute, parse_linux_event,
    parse_linux_routes, parse_resolv_conf, select_linux_outlets,
};
use super::unix::{ExceptFilter, if_index, if_name};
use super::watch::EventSource;
use super::{Outlet, Outlets};

/// `<linux/netlink.h>`：`NETLINK_ROUTE` 协议号。
const NETLINK_ROUTE: libc::c_int = 0;
/// `<linux/rtnetlink.h>`：监听网卡、IPv4/IPv6 地址与路由广播组。
const WATCH_GROUPS: u32 = 0x0001 | 0x0010 | 0x0040 | 0x0100 | 0x0400;
/// systemd-resolved 本机存根地址。
const SYSTEMD_STUB: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53));

/// 通过 `NETLINK_ROUTE` 的 `RTM_GETROUTE` 查 main 表最小跃点默认路由。
pub(crate) fn current(except: Option<&str>) -> io::Result<Outlets> {
    let fd = open_nl_socket(0, false)?;
    let mut routes: Vec<LinuxDefault> = Vec::new();
    dump_family(fd.as_raw_fd(), LINUX_AF_INET, 1, &mut routes)?;
    dump_family(fd.as_raw_fd(), LINUX_AF_INET6, 2, &mut routes)?;
    Ok(select_linux_outlets(&routes, except, if_name))
}

/// 读 `/etc/resolv.conf`；若包含 `127.0.0.53`，尝试读 `/run/systemd/resolve/resolv.conf` 替换。
pub(crate) fn resolvers(except: Option<&str>) -> Vec<SocketAddr> {
    let Ok(primary) = std::fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    let filter = ExceptFilter::for_name(except);
    let list =
        parse_resolv_conf(&primary, except, filter.index, if_index, |ip| filter.matches_ip(ip));
    if !list.iter().any(|s| s.ip() == SYSTEMD_STUB) {
        return list;
    }
    let Ok(resolved) = std::fs::read_to_string("/run/systemd/resolve/resolv.conf") else {
        return list;
    };
    let upstream =
        parse_resolv_conf(&resolved, except, filter.index, if_index, |ip| filter.matches_ip(ip));
    if upstream.is_empty() {
        return list;
    }
    let mut merged = Vec::new();
    for addr in list {
        if addr.ip() == SYSTEMD_STUB {
            for up in &upstream {
                if !merged.contains(up) {
                    merged.push(*up);
                }
            }
        } else if !merged.contains(&addr) {
            merged.push(addr);
        }
    }
    merged
}

/// 绑定套接字到指定网卡名（`SO_BINDTODEVICE`），不许时直接报错。
pub(crate) fn bind(socket: &Socket, outlet: &Outlet, _v6: bool) -> io::Result<()> {
    if outlet.name.is_empty() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    socket.bind_device(Some(outlet.name.as_bytes()))
}

/// `NETLINK_ROUTE` 广播组异步事件源。
pub(crate) struct PlatformSource {
    raw: Option<OwnedFd>,
    async_fd: Option<AsyncFd<OwnedFd>>,
}

impl PlatformSource {
    pub(crate) fn start() -> io::Result<Self> {
        let fd = open_nl_socket(WATCH_GROUPS, true)?;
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
        let mut buf = [0u8; 8192];
        loop {
            let Ok(mut guard) = afd.readable().await else {
                std::future::pending::<()>().await;
                return;
            };
            let fd = afd.as_raw_fd();
            // SAFETY: `buf` 是栈上已初始化的 8192 字节可写切片。
            let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n > 0 {
                let used = usize::try_from(n).unwrap_or(0).min(buf.len());
                if parse_linux_event(buf.get(..used).unwrap_or(&[])) {
                    return;
                }
                continue;
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EAGAIN) => guard.clear_ready(),
                Some(libc::EINTR) => continue,
                Some(libc::ENOBUFS) => return,
                _ => {
                    std::future::pending::<()>().await;
                    return;
                }
            }
        }
    }
}

fn register_read(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
    // SAFETY: `fd` 为本对象独占的已打开 `OwnedFd`，在 `AsyncFd` 丢弃前保持打开且不变。
    let afd = unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) }?;
    Ok(afd)
}

fn dump_family(
    fd: libc::c_int,
    family: u8,
    seq: u32,
    out: &mut Vec<LinuxDefault>,
) -> io::Result<()> {
    let req = build_rtm_getroute(family, seq);
    // SAFETY: `sockaddr_nl` 全零有效，`nl_pid = 0` 表示发往内核。
    let mut dst: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    dst.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: `req` 和 `dst` 有效且长度匹配。
    let sent = unsafe {
        libc::sendto(
            fd,
            req.as_ptr().cast(),
            req.len(),
            0,
            (&raw const dst).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u8; 32768];
    for _ in 0..256 {
        // SAFETY: `buf` 已初始化，长度与指针一致。
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
        let used = usize::try_from(n).unwrap_or(0).min(buf.len());
        match parse_linux_routes(buf.get(..used).unwrap_or(&[]), out) {
            RtOutcome::Done => return Ok(()),
            RtOutcome::More => continue,
            RtOutcome::Error(code) => {
                // 个别机器关掉了 IPv6，返回 EAFNOSUPPORT 时按空路由处理。
                if -code == libc::EAFNOSUPPORT {
                    return Ok(());
                }
                return Err(io::Error::from_raw_os_error(-code));
            }
        }
    }
    Ok(())
}

fn open_nl_socket(groups: u32, nonblock: bool) -> io::Result<OwnedFd> {
    let mut kind = libc::SOCK_DGRAM | libc::SOCK_CLOEXEC;
    if nonblock {
        kind |= libc::SOCK_NONBLOCK;
    }
    // SAFETY: 仅传入常量参数创建 netlink 套接字，正返回值立即交给 `OwnedFd`。
    let raw = unsafe { libc::socket(libc::AF_NETLINK, kind, NETLINK_ROUTE) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` 为刚创建的独立有效描述符。
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: `sockaddr_nl` 全零有效，填入协议族与广播组掩码。
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    addr.nl_groups = groups;
    // SAFETY: `addr` 在栈上有效对齐，大小与 `sockaddr_nl` 一致。
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const addr).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if !nonblock {
        let tv = libc::timeval { tv_sec: 2, tv_usec: 0 };
        // SAFETY: `tv` 在栈上有效对齐，大小与 `timeval` 匹配。
        let _ = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const tv).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
    }
    Ok(fd)
}
