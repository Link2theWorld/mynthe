//! Windows 上用系统自带的 ping 接口问，不要管理员。
//!
//! 这个接口不能绑网卡，只能写明从哪个地址出去。写了地址，系统就只从有这个地址的网卡送
//! （Windows 从 Vista 起都这样），不会绕回我们自己的虚拟网卡。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::null;

use bytes::Bytes;
use stack::{Ask, Pong};
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetBestRoute2, ICMP_ECHO_REPLY, ICMPV6_ECHO_REPLY_LH, IP_OPTION_INFORMATION, IP_SUCCESS,
    Icmp6CreateFile, Icmp6SendEcho2, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2Ex,
    MIB_IPFORWARD_ROW2,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_IN6, SOCKADDR_INET};

use crate::net::Outlet;

/// 回答后面还要留的地方：一个 ICMP 错误（8 字节）和系统自己记账用的（16 字节），多给一点。
const SPARE: usize = 64;

/// 问 `to` 一次。`outlet` 是该走的网卡，没写就由系统挑。
pub async fn ask(outlet: Option<Outlet>, to: IpAddr, ask: &Ask) -> io::Result<Pong> {
    let ask = ask.clone();
    // 系统的接口要等到有结果才回来，放到一边去做。
    let asking = tokio::task::spawn_blocking(move || {
        let from = outlet.map(|o| source(&o, to)).transpose()?;
        match (from, to) {
            (None | Some(IpAddr::V4(_)), IpAddr::V4(to)) => ask_v4(from, to, &ask),
            (None | Some(IpAddr::V6(_)), IpAddr::V6(to)) => ask_v6(from, to, &ask),
            _ => Err(io::ErrorKind::AddrNotAvailable.into()),
        }
    });
    asking.await.map_err(io::Error::other)?
}

fn address(ip: IpAddr) -> SOCKADDR_INET {
    let mut out = SOCKADDR_INET::default();
    match ip {
        IpAddr::V4(ip) => {
            out.Ipv4.sin_family = AF_INET;
            out.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
        }
        IpAddr::V6(ip) => {
            out.Ipv6.sin6_family = AF_INET6;
            out.Ipv6.sin6_addr.u.Byte = ip.octets();
        }
    }
    out
}

/// 从这张网卡去 `to`，系统自己会用哪个地址。
fn source(outlet: &Outlet, to: IpAddr) -> io::Result<IpAddr> {
    let (to, mut from) = (address(to), SOCKADDR_INET::default());
    let mut route = MIB_IPFORWARD_ROW2::default();
    // SAFETY: 指针在调用期间都有效，后两个可写。
    let code = unsafe {
        GetBestRoute2(null(), outlet.index, null(), &raw const to, 0, &raw mut route, &raw mut from)
    };
    if code != NO_ERROR {
        return Err(io::Error::from_raw_os_error(code.cast_signed()));
    }
    // SAFETY: 两种地址的种类都写在开头同一个位置，按种类读。
    Ok(unsafe {
        if from.si_family == AF_INET {
            Ipv4Addr::from(from.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into()
        } else {
            Ipv6Addr::from(from.Ipv6.sin6_addr.u.Byte).into()
        }
    })
}

/// 和系统说话的口子，丢掉就关。
struct Door(HANDLE);

impl Door {
    fn open(handle: HANDLE) -> io::Result<Self> {
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }
}

impl Drop for Door {
    fn drop(&mut self) {
        // SAFETY: 句柄是自己开的，只关一次。
        unsafe { IcmpCloseHandle(self.0) };
    }
}

fn options(ask: &Ask) -> IP_OPTION_INFORMATION {
    IP_OPTION_INFORMATION { Ttl: ask.hops, ..IP_OPTION_INFORMATION::default() }
}

/// 装回答的地方。里面有指针，按八字节对齐。
fn room(head: usize, ask: &Ask) -> Vec<u64> {
    vec![0; (head + ask.data.len() + SPARE).div_ceil(8)]
}

fn size(ask: &Ask) -> io::Result<u16> {
    u16::try_from(ask.data.len()).map_err(|_| io::ErrorKind::InvalidInput.into())
}

/// 有回音，但不是目标答的（比如半路的路由器说到不了），也算没有。
fn no_answer() -> io::Error {
    io::ErrorKind::HostUnreachable.into()
}

fn ask_v4(from: Option<IpAddr>, to: Ipv4Addr, ask: &Ask) -> io::Result<Pong> {
    // SAFETY: 没有参数。
    let door = Door::open(unsafe { IcmpCreateFile() })?;
    let from = match from {
        Some(IpAddr::V4(ip)) => u32::from_ne_bytes(ip.octets()),
        _ => 0,
    };
    let (options, mut buf) = (options(ask), room(size_of::<ICMP_ECHO_REPLY>(), ask));
    let to = u32::from_ne_bytes(to.octets());
    // SAFETY: 指针和长度都是上面几块内存的；没给事件和回调，做完才返回，期间都有效。
    let count = unsafe {
        IcmpSendEcho2Ex(
            door.0,
            std::ptr::null_mut(),
            None,
            null(),
            from,
            to,
            ask.data.as_ptr().cast(),
            size(ask)?,
            &raw const options,
            buf.as_mut_ptr().cast(),
            size_of_val(&*buf) as u32,
            super::WAIT.as_millis() as u32,
        )
    };
    if count == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: 有回答时，开头就是这个结构；`buf` 够大，也对齐了。
    let reply = unsafe { buf.as_ptr().cast::<ICMP_ECHO_REPLY>().read() };
    if reply.Status != IP_SUCCESS || reply.Address != to {
        return Err(no_answer());
    }
    let len = usize::from(reply.DataSize);
    let data = if len == 0 || reply.Data.is_null() {
        Bytes::new()
    } else {
        // SAFETY: 系统说内容在这里、这么长，就在 `buf` 里，`buf` 还没丢。
        Bytes::copy_from_slice(unsafe { std::slice::from_raw_parts(reply.Data.cast(), len) })
    };
    Ok(Pong { hops: Some(reply.Options.Ttl), data })
}

fn ask_v6(from: Option<IpAddr>, to: Ipv6Addr, ask: &Ask) -> io::Result<Pong> {
    // SAFETY: 没有参数。
    let door = Door::open(unsafe { Icmp6CreateFile() })?;
    let from = from.unwrap_or(Ipv6Addr::UNSPECIFIED.into());
    // SAFETY: 按 IPv6 写进去的，按 IPv6 读出来。
    let (from, to): (SOCKADDR_IN6, SOCKADDR_IN6) =
        unsafe { (address(from).Ipv6, address(to.into()).Ipv6) };
    let (options, mut buf) = (options(ask), room(size_of::<ICMPV6_ECHO_REPLY_LH>(), ask));
    // SAFETY: 指针和长度都是上面几块内存的；没给事件和回调，做完才返回，期间都有效。
    let count = unsafe {
        Icmp6SendEcho2(
            door.0,
            std::ptr::null_mut(),
            None,
            null(),
            &raw const from,
            &raw const to,
            ask.data.as_ptr().cast(),
            size(ask)?,
            &raw const options,
            buf.as_mut_ptr().cast(),
            size_of_val(&*buf) as u32,
            super::WAIT.as_millis() as u32,
        )
    };
    if count == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: 有回答时，开头就是这个结构；`buf` 够大，也对齐了。
    let reply = unsafe { buf.as_ptr().cast::<ICMPV6_ECHO_REPLY_LH>().read() };
    if reply.Status != IP_SUCCESS {
        return Err(no_answer());
    }
    // IPv6 的接口不说回音里有多长、还能过几个路由器。回显本来就要原样送回，照问的算。
    Ok(Pong { hops: None, data: ask.data.clone() })
}
