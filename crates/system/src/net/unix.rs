//! Unix 共用的网卡名编号转换与 `getifaddrs` 地址查询。
//!
//! 管：`if_indextoname`、`if_nametoindex`、`getifaddrs`（查本机所有地址及 `except` 网卡网段）。
//! 不管：路由表读取和事件监听（在 `net/mac.rs` 和 `net/linux.rs`）。

// 理由：必须调用 POSIX `if_indextoname`、`if_nametoindex`、`getifaddrs`/`freeifaddrs`；
// 问一条连接还有多少没确认，也只有 `ioctl`、`getsockopt` 这两个口。
#![allow(unsafe_code)]

use std::ffi::{CStr, CString};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;

use model::Net;

use super::{Near, Outlet, is_link_local};

/// 某张网卡上的网段（用来排除指向 `except` 虚拟网卡的解析服务器）。
pub(crate) struct ExceptFilter {
    pub index: Option<u32>,
    v4_nets: Vec<(u32, u32)>,
    v6_nets: Vec<(u128, u128)>,
    exact: Vec<IpAddr>,
}

impl ExceptFilter {
    pub(crate) fn for_name(except: Option<&str>) -> Self {
        let Some(name) = except else {
            return Self {
                index: None,
                v4_nets: Vec::new(),
                v6_nets: Vec::new(),
                exact: Vec::new(),
            };
        };
        let mut filter = Self {
            index: if_index(name),
            v4_nets: Vec::new(),
            v6_nets: Vec::new(),
            exact: Vec::new(),
        };
        for_each_ifaddr(|if_name, flags, addr, mask, peer| {
            if if_name != name {
                return;
            }
            if let Some(ip) = addr {
                filter.exact.push(ip);
                add_subnet(&mut filter, ip, mask);
            }
            if (flags & (libc::IFF_POINTOPOINT as u32)) != 0
                && let Some(p) = peer
            {
                filter.exact.push(p);
            }
        });
        filter
    }

    pub(crate) fn matches_ip(&self, ip: IpAddr) -> bool {
        if self.exact.contains(&ip) {
            return true;
        }
        match ip {
            IpAddr::V4(v4) => {
                let raw = u32::from(v4);
                self.v4_nets.iter().any(|&(net, mask)| (raw & mask) == net)
            }
            IpAddr::V6(v6) => {
                let raw = u128::from(v6);
                self.v6_nets.iter().any(|&(net, mask)| (raw & mask) == net)
            }
        }
    }
}

fn add_subnet(filter: &mut ExceptFilter, ip: IpAddr, mask: Option<IpAddr>) {
    match (ip, mask) {
        (IpAddr::V4(v4), Some(IpAddr::V4(m))) => {
            let bits = u32::from(m);
            if bits != 0 {
                filter.v4_nets.push((u32::from(v4) & bits, bits));
            }
        }
        (IpAddr::V6(v6), Some(IpAddr::V6(m))) => {
            let bits = u128::from(m);
            if bits != 0 {
                filter.v6_nets.push((u128::from(v6) & bits, bits));
            }
        }
        _ => {}
    }
}

/// 网卡编号转名字。
pub(crate) fn if_name(index: u32) -> Option<Box<str>> {
    if index == 0 {
        return None;
    }
    let mut buf = [0 as libc::c_char; libc::IFNAMSIZ];
    // SAFETY: `buf` 长度为 `IFNAMSIZ`（POSIX 要求），调用期间保持有效。
    let res = unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) };
    if res.is_null() {
        return None;
    }
    // SAFETY: `if_indextoname` 成功时在 `buf` 中写入 NUL 结尾的字符串。
    let cstr = unsafe { CStr::from_ptr(buf.as_ptr()) };
    let text = cstr.to_str().ok()?;
    (!text.is_empty()).then(|| Box::from(text))
}

/// 网卡名字转编号。
pub(crate) fn if_index(name: &str) -> Option<u32> {
    let cname = CString::new(name).ok()?;
    // SAFETY: `cname` 是有效的 NUL 结尾 C 字符串。
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    (idx > 0).then_some(idx)
}

/// 列出本机所有网卡上的单播 IPv4 / IPv6 地址。
pub(crate) fn local_ips() -> Vec<IpAddr> {
    let mut out = Vec::new();
    for_each_ifaddr(|_, _, addr, _, _| {
        if let Some(ip) = addr
            && !out.contains(&ip)
        {
            out.push(ip);
        }
    });
    out
}

/// 各张网卡直接连着的地址段。
pub(crate) fn near(except: Option<&str>) -> Vec<Near> {
    let mut out: Vec<Near> = Vec::new();
    for_each_ifaddr(|name, flags, addr, mask, _| {
        let up = flags & libc::IFF_UP as u32 != 0 && flags & libc::IFF_LOOPBACK as u32 == 0;
        let (Some(ip), true) = (addr, up && Some(name) != except) else { return };
        let bits = match mask {
            Some(IpAddr::V4(mask)) => u32::from(mask).count_ones(),
            Some(IpAddr::V6(mask)) => u128::from(mask).count_ones(),
            None => return,
        };
        let Ok(net) = Net::new(ip, u8::try_from(bits).unwrap_or(128)) else { return };
        if let (false, Some(index)) = (is_link_local(ip), if_index(name)) {
            out.push(Near { ip, net, outlet: Outlet { index, name: name.into() } });
        }
    });
    out
}

struct IfAddrsGuard {
    head: *mut libc::ifaddrs,
}

impl Drop for IfAddrsGuard {
    fn drop(&mut self) {
        if !self.head.is_null() {
            // SAFETY: `head` 由 `getifaddrs` 成功分配，此处仅释放一次。
            unsafe { libc::freeifaddrs(self.head) };
        }
    }
}

fn for_each_ifaddr(
    mut visit: impl FnMut(&str, u32, Option<IpAddr>, Option<IpAddr>, Option<IpAddr>),
) {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `head` 有效且对齐，成功返回 0 时由 `IfAddrsGuard` 保证释放。
    if unsafe { libc::getifaddrs(&mut head) } != 0 || head.is_null() {
        return;
    }
    let guard = IfAddrsGuard { head };
    let mut cur = guard.head;
    // 上限防循环链表或异常内核数据导致死循环。
    for _ in 0..4096 {
        if cur.is_null() {
            break;
        }
        // SAFETY: `cur` 指向 `getifaddrs` 链表中的有效节点，受 `guard` 保护直到函数返回。
        let item = unsafe { &*cur };
        if !item.ifa_name.is_null() {
            // SAFETY: `ifa_name` 非空时是内核给出的 NUL 结尾接口名。
            if let Ok(name) = unsafe { CStr::from_ptr(item.ifa_name) }.to_str() {
                let addr = sockaddr_ip(item.ifa_addr);
                let mask = sockaddr_ip(item.ifa_netmask);
                let peer = sockaddr_ip(ifaddr_peer(item));
                visit(name, item.ifa_flags, addr, mask, peer);
            }
        }
        cur = item.ifa_next;
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn ifaddr_peer(item: &libc::ifaddrs) -> *mut libc::sockaddr {
    item.ifa_dstaddr
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn ifaddr_peer(item: &libc::ifaddrs) -> *mut libc::sockaddr {
    item.ifa_ifu
}

fn sockaddr_ip(ptr: *mut libc::sockaddr) -> Option<IpAddr> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ptr` 由 `getifaddrs` 给出且非空，至少可读出 `sa_family`。
    let family = i32::from(unsafe { (*ptr).sa_family });
    if family == libc::AF_INET {
        // SAFETY: `sa_family == AF_INET` 表明指向有效 `sockaddr_in`，用 `read_unaligned` 不假设额外对齐。
        let sin = unsafe { std::ptr::read_unaligned(ptr.cast::<libc::sockaddr_in>()) };
        return Some(IpAddr::V4(Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes())));
    }
    if family == libc::AF_INET6 {
        // SAFETY: `sa_family == AF_INET6` 表明指向有效 `sockaddr_in6`，用 `read_unaligned` 避免对齐风险。
        let sin6 = unsafe { std::ptr::read_unaligned(ptr.cast::<libc::sockaddr_in6>()) };
        let mut raw = sin6.sin6_addr.s6_addr;
        // macOS `getifaddrs` 也会在链路本地地址中嵌入 KAME 接口编号。
        if crate::who::mac_parse::is_kame_scoped(&raw) {
            raw[2] = 0;
            raw[3] = 0;
        }
        return Some(IpAddr::V6(Ipv6Addr::from(raw)));
    }
    None
}

/// 这条 TCP 连接发出去、对方还没确认收到的有多少字节，包括还没发的。
pub(crate) fn unacked(fd: RawFd) -> Option<usize> {
    let mut left: libc::c_int = 0;
    // 安全：只往 `left` 里写一个整数；描述符不对时系统返回错误。
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let failed = unsafe { libc::ioctl(fd, libc::TIOCOUTQ, &raw mut left) };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let failed = {
        let mut size = size_of::<libc::c_int>() as libc::socklen_t;
        let out = (&raw mut left).cast();
        // 安全：同上，`size` 写的就是 `left` 的大小。
        unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_NWRITE, out, &raw mut size) }
    };
    if failed == 0 { usize::try_from(left).ok() } else { None }
}
