//! Windows 上的默认出口网卡、解析服务器、绑定出口与网卡/路由变化监听。
//!
//! 管：`GetIpForwardTable2` + `GetIpInterfaceTable` 查默认出口、`GetAdaptersAddresses` 取 DNS
//! 和本机地址、`IP_UNICAST_IF`/`IPV6_UNICAST_IF` 绑定出口、
//! 以及 `NotifyIpInterfaceChange`/`NotifyRouteChange2` 回调监听（丢掉时先取消登记再放内存）。
//! 不管：防抖和睡醒检测（在 `net/watch.rs`）。

// 理由：必须调用 Win32 IP Helper 和 WinSock `setsockopt` 系统接口。
#![allow(unsafe_code)]

use std::collections::HashMap;
use std::ffi::c_void;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::windows::io::AsRawSocket;

use model::Net;
use socket2::Socket;
use tokio::sync::Notify;
use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, ConvertInterfaceLuidToAlias, ConvertInterfaceLuidToNameW, FreeMibTable,
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, GetAdaptersAddresses,
    GetIpForwardTable2, GetIpInterfaceTable, IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARD_ROW2,
    MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_IPINTERFACE_TABLE, MIB_NOTIFICATION_TYPE,
    NotifyIpInterfaceChange, NotifyRouteChange2,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF,
    SOCKADDR_IN, SOCKADDR_IN6, SOCKET, SOCKET_ERROR, WSAGetLastError, setsockopt,
};

use super::watch::EventSource;
use super::{Near, Outlet, Outlets, is_link_local};

/// `GetAdaptersAddresses` 缓冲上限。
const MAX_ADAPTER_BYTES: usize = 16 << 20;

/// 查 Windows 默认出口网卡：前缀长度 0、网卡已连上、路由跃点加网卡跃点最小、跳过 `except`。
pub(crate) fn current(except: Option<&str>) -> io::Result<Outlets> {
    let ifaces = fetch_interfaces()?;
    let mut fwd_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: `fwd_ptr` 在栈上有效，成功时由 `MibGuard` 调用 `FreeMibTable` 释放。
    let rc = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut fwd_ptr) };
    if rc != NO_ERROR || fwd_ptr.is_null() {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let _guard = MibGuard(fwd_ptr.cast());
    // SAFETY: `fwd_ptr` 指向内核分配的有效 `MIB_IPFORWARD_TABLE2`，`NumEntries` 标明连续行数量并设上限保护。
    let rows = unsafe {
        let count = ((*fwd_ptr).NumEntries as usize).min(65_536);
        std::slice::from_raw_parts((*fwd_ptr).Table.as_ptr(), count)
    };
    Ok(pick_win_outlets(rows, &ifaces, except))
}

/// 取默认出口网卡上的解析服务器，跳过指向 `except` 的和微软站点本地占位地址，链路本地带范围号。
pub(crate) fn resolvers(except: Option<&str>) -> Vec<SocketAddr> {
    let Ok(outlets) = current(except) else {
        return Vec::new();
    };
    let v4_idx = outlets.v4.as_ref().map(|o| o.index);
    let v6_idx = outlets.v6.as_ref().map(|o| o.index);
    if v4_idx.is_none() && v6_idx.is_none() {
        return Vec::new();
    }
    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let Some(buf) = fetch_adapters(flags) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for_each_adapter(&buf, |ad| {
        if ad.OperStatus != IfOperStatusUp {
            return;
        }
        // SAFETY: `Anonymous1.Anonymous` 是 `IP_ADAPTER_ADDRESSES_LH` 的固定头布局。
        let ad_v4 = unsafe { ad.Anonymous1.Anonymous.IfIndex };
        let ad_v6 = ad.Ipv6IfIndex;
        let want = v4_idx.is_some_and(|i| i == ad_v4 && i != 0)
            || v6_idx.is_some_and(|i| i == ad_v6 && i != 0);
        if !want || adapter_matches_except(ad, except) {
            return;
        }
        collect_dns(ad, &mut out);
    });
    out
}

/// 列出本机所有网卡上的单播地址，供 `who` 过滤非本机地址。
pub(crate) fn local_ips() -> Vec<IpAddr> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let Some(buf) = fetch_adapters(flags) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for_each_adapter(&buf, |ad| {
        let mut cur = ad.FirstUnicastAddress;
        for _ in 0..256 {
            if cur.is_null() {
                break;
            }
            // SAFETY: `cur` 位于 `buf` 内且受其生命周期保护。
            let node = unsafe { &*cur };
            if let Some(ip) = win_sockaddr_ip(node.Address.lpSockaddr, node.Address.iSockaddrLength)
                && !out.contains(&ip)
            {
                out.push(ip);
            }
            cur = node.Next;
        }
    });
    out
}

/// 各张网卡直接连着的地址段。
pub(crate) fn near(except: Option<&str>) -> Vec<Near> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let Some(buf) = fetch_adapters(flags) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for_each_adapter(&buf, |ad| {
        if ad.OperStatus != IfOperStatusUp || adapter_matches_except(ad, except) {
            return;
        }
        // SAFETY: `Anonymous1.Anonymous` 是 `IP_ADAPTER_ADDRESSES_LH` 的固定头布局。
        let v4_index = unsafe { ad.Anonymous1.Anonymous.IfIndex };
        let mut cur = ad.FirstUnicastAddress;
        for _ in 0..256 {
            if cur.is_null() {
                break;
            }
            // SAFETY: `cur` 位于 `buf` 内且受其生命周期保护。
            let node = unsafe { &*cur };
            cur = node.Next;
            let ip = win_sockaddr_ip(node.Address.lpSockaddr, node.Address.iSockaddrLength);
            let Some(ip) = ip.filter(|ip| !ip.is_loopback() && !is_link_local(*ip)) else {
                continue;
            };
            let index = if ip.is_ipv4() { v4_index } else { ad.Ipv6IfIndex };
            let Ok(net) = Net::new(ip, node.OnLinkPrefixLength) else { continue };
            if index != 0 {
                let name = index.to_string().into();
                out.push(Near { ip, net, outlet: Outlet { index, name } });
            }
        }
    });
    out
}

/// 绑定套接字到指定网卡：IPv4 用网络字节序 `IP_UNICAST_IF`，IPv6 用主机字节序 `IPV6_UNICAST_IF`。
pub(crate) fn bind(socket: &Socket, outlet: &Outlet, v6: bool) -> io::Result<()> {
    if outlet.index == 0 {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let raw = socket.as_raw_socket() as SOCKET;
    let (level, opt, val) = if v6 {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, outlet.index)
    } else {
        // 微软 WinSock 文档要求 `IP_UNICAST_IF` 设值时传网络字节序（大端）。
        (IPPROTO_IP, IP_UNICAST_IF, outlet.index.to_be())
    };
    // SAFETY: `val` 在栈上有效且长度为 4 字节，与 `setsockopt` 要求一致。
    let rc = unsafe {
        setsockopt(raw, level, opt, (&raw const val).cast(), std::mem::size_of::<u32>() as i32)
    };
    if rc == SOCKET_ERROR {
        // SAFETY: 在同线程紧接失败的 WinSock 调用后读取错误码。
        Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
    } else {
        Ok(())
    }
}

/// Windows 路由和网卡变化通知源。
///
/// 内存安全顺序：`Drop` 里先取消两个通知句柄（内核会等正在跑的回调彻底结束），再释放 `state`。
pub(crate) struct PlatformSource {
    iface_handle: HANDLE,
    route_handle: HANDLE,
    state: *mut Notify,
}

// SAFETY: `HANDLE` 与 `*mut Notify` 仅被本结构独占拥有，`Notify` 本身是 `Send + Sync`，
// 取消句柄后才释放 `state`。
unsafe impl Send for PlatformSource {}

impl PlatformSource {
    pub(crate) fn start() -> io::Result<Self> {
        let state = Box::into_raw(Box::new(Notify::new()));
        let mut iface_handle: HANDLE = std::ptr::null_mut();
        let mut route_handle: HANDLE = std::ptr::null_mut();

        // SAFETY: `state` 在取消登记前一直有效，回调只调用线程安全的 `Notify::notify_one`。
        let rc1 = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(on_iface_change),
                state.cast(),
                false,
                &mut iface_handle,
            )
        };
        if rc1 != NO_ERROR {
            // SAFETY: 注册失败，不会有任何回调触发，安全收回内存。
            unsafe { drop(Box::from_raw(state)) };
            return Err(io::Error::from_raw_os_error(rc1 as i32));
        }
        // SAFETY: 同上；若此次失败，先取消已登记的 `iface_handle` 再释放 `state`。
        let rc2 = unsafe {
            NotifyRouteChange2(
                AF_UNSPEC,
                Some(on_route_change),
                state.cast(),
                false,
                &mut route_handle,
            )
        };
        if rc2 != NO_ERROR {
            // SAFETY: `iface_handle` 已成功登记；取消会等待在途回调退出，之后可安全释放 `state`。
            unsafe {
                CancelMibChangeNotify2(iface_handle);
                drop(Box::from_raw(state));
            }
            return Err(io::Error::from_raw_os_error(rc2 as i32));
        }
        Ok(Self { iface_handle, route_handle, state })
    }
}

impl EventSource for PlatformSource {
    async fn recv(&mut self) {
        // SAFETY: `self.state` 在 `PlatformSource` 存活期间始终有效且不会移动。
        let notify = unsafe { &*self.state };
        notify.notified().await;
    }
}

impl Drop for PlatformSource {
    fn drop(&mut self) {
        // SAFETY: 必须先调用 `CancelMibChangeNotify2` 取消全部登记（系统保证等在途回调返回），
        // 之后绝不再有线程访问 `self.state`，最后才收回 `Box<Notify>`。
        unsafe {
            if !self.iface_handle.is_null() {
                CancelMibChangeNotify2(self.iface_handle);
            }
            if !self.route_handle.is_null() {
                CancelMibChangeNotify2(self.route_handle);
            }
            if !self.state.is_null() {
                drop(Box::from_raw(self.state));
            }
        }
    }
}

unsafe extern "system" fn on_iface_change(
    ctx: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    if !ctx.is_null() {
        // SAFETY: `ctx` 是由 `PlatformSource::start` 传入的 `Notify` 指针，取消登记前有效。
        let notify = unsafe { &*ctx.cast::<Notify>() };
        notify.notify_one();
    }
}

unsafe extern "system" fn on_route_change(
    ctx: *const c_void,
    _row: *const MIB_IPFORWARD_ROW2,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    if !ctx.is_null() {
        // SAFETY: 同 `on_iface_change`。
        let notify = unsafe { &*ctx.cast::<Notify>() };
        notify.notify_one();
    }
}

struct MibGuard(*const c_void);

impl Drop for MibGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: 指针由 `GetIpForwardTable2` / `GetIpInterfaceTable` 分配，仅释放一次。
            unsafe { FreeMibTable(self.0) };
        }
    }
}

fn fetch_interfaces() -> io::Result<HashMap<(u16, u32), (u32, bool)>> {
    let mut ptr: *mut MIB_IPINTERFACE_TABLE = std::ptr::null_mut();
    // SAFETY: `ptr` 在栈上有效，成功时由 `MibGuard` 释放。
    let rc = unsafe { GetIpInterfaceTable(AF_UNSPEC, &mut ptr) };
    if rc != NO_ERROR || ptr.is_null() {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let _guard = MibGuard(ptr.cast());
    // SAFETY: `ptr` 有效，`NumEntries` 为表内行数并设上限保护。
    let rows = unsafe {
        let count = ((*ptr).NumEntries as usize).min(65_536);
        std::slice::from_raw_parts((*ptr).Table.as_ptr(), count)
    };
    let mut map = HashMap::with_capacity(rows.len());
    for row in rows {
        map.insert((row.Family, row.InterfaceIndex), (row.Metric, row.Connected));
    }
    Ok(map)
}

fn pick_win_outlets(
    rows: &[MIB_IPFORWARD_ROW2],
    ifaces: &HashMap<(u16, u32), (u32, bool)>,
    except: Option<&str>,
) -> Outlets {
    let mut best_v4: Option<(u32, Outlet)> = None;
    let mut best_v6: Option<(u32, Outlet)> = None;
    for row in rows {
        if row.DestinationPrefix.PrefixLength != 0 || row.Loopback || row.InterfaceIndex == 0 {
            continue;
        }
        // SAFETY: `si_family` 是 `SOCKADDR_INET` 联合体首部公共字段。
        let family = unsafe { row.DestinationPrefix.Prefix.si_family };
        let slot = match family {
            AF_INET => &mut best_v4,
            AF_INET6 => &mut best_v6,
            _ => continue,
        };
        let Some(&(if_metric, connected)) = ifaces.get(&(family, row.InterfaceIndex)) else {
            continue;
        };
        if !connected {
            continue;
        }
        let total = row.Metric.saturating_add(if_metric);
        if slot.as_ref().is_some_and(|(m, _)| total >= *m) {
            continue;
        }
        let alias = luid_alias(&row.InterfaceLuid);
        let lname = luid_name(&row.InterfaceLuid);
        if except.is_some_and(|ex| alias.as_deref() == Some(ex) || lname.as_deref() == Some(ex)) {
            continue;
        }
        let Some(name) = alias.or(lname) else {
            continue;
        };
        *slot = Some((total, Outlet { index: row.InterfaceIndex, name: name.into_boxed_str() }));
    }
    Outlets { v4: best_v4.map(|(_, o)| o), v6: best_v6.map(|(_, o)| o) }
}

fn luid_alias(luid: &NET_LUID_LH) -> Option<String> {
    let mut buf = [0u16; 257];
    // SAFETY: `luid` 和 `buf` 在调用期间有效，`buf.len()` 为容量上限。
    let rc = unsafe { ConvertInterfaceLuidToAlias(luid, buf.as_mut_ptr(), buf.len()) };
    if rc != NO_ERROR {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let text = String::from_utf16_lossy(buf.get(..end)?);
    (!text.is_empty()).then_some(text)
}

fn luid_name(luid: &NET_LUID_LH) -> Option<String> {
    let mut buf = [0u16; 257];
    // SAFETY: `luid` 和 `buf` 在调用期间有效。
    let rc = unsafe { ConvertInterfaceLuidToNameW(luid, buf.as_mut_ptr(), buf.len()) };
    if rc != NO_ERROR {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let text = String::from_utf16_lossy(buf.get(..end)?);
    (!text.is_empty()).then_some(text)
}

fn fetch_adapters(flags: u32) -> Option<Vec<u64>> {
    // 用 `Vec<u64>` 保证 8 字节对齐，满足 `IP_ADAPTER_ADDRESSES_LH` 的对齐要求。
    let mut bytes: u32 = 16384;
    for _ in 0..4 {
        if (bytes as usize) > MAX_ADAPTER_BYTES {
            return None;
        }
        let words = (bytes as usize).div_ceil(8);
        let mut buf = vec![0u64; words];
        let mut size = u32::try_from(buf.len() * 8).ok()?;
        // SAFETY: `buf` 按 8 字节对齐且已初始化，`size` 传入字节容量。
        let rc = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                flags,
                std::ptr::null(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if rc == NO_ERROR {
            return Some(buf);
        }
        if rc != ERROR_BUFFER_OVERFLOW || size == 0 {
            return None;
        }
        bytes = size;
    }
    None
}

fn for_each_adapter(buf: &[u64], mut visit: impl FnMut(&IP_ADAPTER_ADDRESSES_LH)) {
    if buf.len() * 8 < std::mem::size_of::<IP_ADAPTER_ADDRESSES_LH>() {
        return;
    }
    let mut cur = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    for _ in 0..1024 {
        if cur.is_null() {
            break;
        }
        // SAFETY: `cur` 位于 `GetAdaptersAddresses` 填充的 `buf` 链表内，生命周期受 `buf` 保护。
        let ad = unsafe { &*cur };
        visit(ad);
        cur = ad.Next;
    }
}

fn adapter_matches_except(ad: &IP_ADAPTER_ADDRESSES_LH, except: Option<&str>) -> bool {
    let Some(ex) = except else {
        return false;
    };
    if !ad.FriendlyName.is_null() && wide_str_eq(ad.FriendlyName, ex) {
        return true;
    }
    luid_name(&ad.Luid).as_deref() == Some(ex)
}

fn wide_str_eq(ptr: *const u16, target: &str) -> bool {
    let mut len = 0usize;
    while len < 512 {
        // SAFETY: `ptr` 是 Win32 返回的 NUL 结尾宽字符串，逐字检查直到 0。
        if unsafe { *ptr.add(len) } == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: `ptr..ptr+len` 不含 NUL 且位于同一字符串内。
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice) == target
}

fn collect_dns(ad: &IP_ADAPTER_ADDRESSES_LH, out: &mut Vec<SocketAddr>) {
    let mut cur = ad.FirstDnsServerAddress;
    for _ in 0..64 {
        if cur.is_null() {
            break;
        }
        // SAFETY: `cur` 指向 `GetAdaptersAddresses` 缓冲内有效节点。
        let node = unsafe { &*cur };
        if let Some(addr) =
            win_dns_addr(node.Address.lpSockaddr, node.Address.iSockaddrLength, ad.Ipv6IfIndex)
            && !out.contains(&addr)
        {
            out.push(addr);
        }
        cur = node.Next;
    }
}

fn win_dns_addr(
    ptr: *mut windows_sys::Win32::Networking::WinSock::SOCKADDR,
    len: i32,
    fallback_scope: u32,
) -> Option<SocketAddr> {
    if ptr.is_null() || len < 2 {
        return None;
    }
    // SAFETY: `len >= 2` 保证可读出 `sa_family`。
    let family = unsafe { (*ptr).sa_family };
    if family == AF_INET && (len as usize) >= std::mem::size_of::<SOCKADDR_IN>() {
        // SAFETY: `len` 足够容纳 `SOCKADDR_IN`，使用 `read_unaligned` 不假设对齐。
        let sin = unsafe { std::ptr::read_unaligned(ptr.cast::<SOCKADDR_IN>()) };
        // SAFETY: `S_addr` 是 `IN_ADDR` 联合体的原始 32 位网络序地址。
        let ip = Ipv4Addr::from(unsafe { sin.sin_addr.S_un.S_addr }.to_ne_bytes());
        return Some(SocketAddr::new(IpAddr::V4(ip), 53));
    }
    if family == AF_INET6 && (len as usize) >= std::mem::size_of::<SOCKADDR_IN6>() {
        // SAFETY: `len` 足够容纳 `SOCKADDR_IN6`，使用 `read_unaligned` 不假设对齐。
        let sin6 = unsafe { std::ptr::read_unaligned(ptr.cast::<SOCKADDR_IN6>()) };
        // SAFETY: `Byte` 是 `IN6_ADDR` 联合体的 16 字节地址。
        let v6 = Ipv6Addr::from(unsafe { sin6.sin6_addr.u.Byte });
        // 跳过微软自动填充的站点本地占位 DNS（`fec0:0:0:ffff::1..3`）。
        if is_windows_site_local_dns(v6) {
            return None;
        }
        // SAFETY: `sin6_scope_id` 是 `SOCKADDR_IN6_0` 的标准 32 位范围号。
        let raw_scope = unsafe { sin6.Anonymous.sin6_scope_id };
        let scope = if v6.is_unicast_link_local() {
            if raw_scope != 0 { raw_scope } else { fallback_scope }
        } else {
            0
        };
        return Some(SocketAddr::V6(SocketAddrV6::new(v6, 53, 0, scope)));
    }
    None
}

fn win_sockaddr_ip(
    ptr: *mut windows_sys::Win32::Networking::WinSock::SOCKADDR,
    len: i32,
) -> Option<IpAddr> {
    win_dns_addr(ptr, len, 0).map(|s| s.ip())
}

/// 仅测试用：找出 Windows 本机回环网卡（127.0.0.1），用来测 `bind`。
#[cfg(test)]
pub(crate) fn loopback_outlet() -> Option<Outlet> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let buf = fetch_adapters(flags)?;
    let mut found = None;
    for_each_adapter(&buf, |ad| {
        if found.is_some() {
            return;
        }
        // SAFETY: `Anonymous1.Anonymous` 是 `IP_ADAPTER_ADDRESSES_LH` 固定头。
        let idx = unsafe { ad.Anonymous1.Anonymous.IfIndex };
        if idx == 0 {
            return;
        }
        let mut cur = ad.FirstUnicastAddress;
        for _ in 0..64 {
            if cur.is_null() {
                break;
            }
            // SAFETY: `cur` 位于 `buf` 链表内且受其生命周期保护。
            let node = unsafe { &*cur };
            if win_sockaddr_ip(node.Address.lpSockaddr, node.Address.iSockaddrLength)
                == Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
            {
                let name = luid_alias(&ad.Luid)
                    .or_else(|| luid_name(&ad.Luid))
                    .unwrap_or_else(|| "loopback".to_owned());
                found = Some(Outlet { index: idx, name: name.into_boxed_str() });
                return;
            }
            cur = node.Next;
        }
    });
    found
}

fn is_windows_site_local_dns(ip: Ipv6Addr) -> bool {
    matches!(ip.segments(), [0xfec0, 0x0000, 0x0000, 0xffff, 0x0000, 0x0000, 0x0000, 1..=3])
}
