//! 透明代理入口（只有 Linux）：防火墙把别的设备的连接转到一个本机端口，这里认出它们原来要去哪里。
//!
//! 管：打开带 `IP_TRANSPARENT`/`IPV6_TRANSPARENT` 的 TCP 与 UDP 透明代理监听口、
//! 用 `SO_ORIGINAL_DST`/`IP6T_SO_ORIGINAL_DST` 读取 REDIRECT 原始目的地址、
//! 用 `recvmmsg` 批量收取 TPROXY UDP 数据报与原始目的地址，以及创建可并发复用的 `speak_as` 回包套接字。
//! 不管：防火墙规则（由独立版附带脚本设置），也不管非 Linux 系统（一律返回不支持）。

use std::io;
use std::net::SocketAddr;

use tokio::net::{TcpListener, TcpStream};

#[cfg(target_os = "linux")]
use linux_impl as imp;

/// 开一个收透明转发（TPROXY）的 TCP 口子。收到的连接，`local_addr` 就是原来的目标。
pub fn listen(at: SocketAddr) -> io::Result<TcpListener> {
    #[cfg(target_os = "linux")]
    {
        imp::listen(at)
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
        imp::original(conn)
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
    inner: imp::LinuxTproxyUdp,
    #[cfg(not(target_os = "linux"))]
    _unsupported: (),
}

impl Packets {
    pub fn listen(at: SocketAddr) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            Ok(Self { inner: imp::LinuxTproxyUdp::listen(at)? })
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

/// 冒充 `from` 往回发的套接字：那台设备以为是目标自己回答的。只用来发，不会卡住。
///
/// 不给异步运行时管：它不知道刚开的套接字能不能发，头一个包会直接被它拦下，
/// 而域名的回答往往只有一个包。
pub fn speak_as(from: SocketAddr) -> io::Result<std::net::UdpSocket> {
    #[cfg(target_os = "linux")]
    {
        imp::speak_as(from)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = from;
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::ptr;
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use tokio::io::unix::AsyncFd;
    use tokio::net::{TcpListener, TcpStream};

    /// 单次 `recvmmsg` 最多批量拉取的数据报数量。
    const BATCH_SIZE: usize = 16;
    /// 单个 UDP 数据报最大载荷长度（RFC 768，16 位长度字段上限）。
    const MAX_UDP_PACKET: usize = 65535;
    /// 控制消息缓冲长度（足以容纳 `IP_ORIGDSTADDR` / `IPV6_ORIGDSTADDR`）。
    const CMSG_BUF_LEN: usize = 128;
    /// TCP 监听队列长度。
    const TCP_BACKLOG: libc::c_int = 1024;

    #[repr(C, align(16))]
    #[derive(Clone, Copy)]
    struct AlignedCmsg([u8; CMSG_BUF_LEN]);

    struct ReceivedSlot {
        len: usize,
        src: SocketAddr,
        orig_dst: SocketAddr,
        buf: Vec<u8>,
    }

    struct BatchState {
        slots: Vec<ReceivedSlot>,
        head: usize,
        count: usize,
    }

    pub(super) struct LinuxTproxyUdp {
        fd: AsyncFd<OwnedFd>,
        local_addr: SocketAddr,
        batch: Mutex<BatchState>,
    }

    pub(super) fn listen(at: SocketAddr) -> io::Result<TcpListener> {
        let fd = create_socket(at.is_ipv6(), libc::SOCK_STREAM, libc::IPPROTO_TCP)?;
        set_int_opt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
        enable_transparent(fd.as_raw_fd(), at)?;
        bind_raw(fd.as_raw_fd(), at)?;
        // SAFETY: `fd` 为已绑定的有效 TCP 监听套接字。
        if unsafe { libc::listen(fd.as_raw_fd(), TCP_BACKLOG) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` 所有权完整移交给 `std::net::TcpListener`，且已设 `SOCK_NONBLOCK`。
        let std_listener = unsafe { std::net::TcpListener::from_raw_fd(into_raw_fd(fd)) };
        TcpListener::from_std(std_listener)
    }

    pub(super) fn original(conn: &TcpStream) -> io::Result<Option<SocketAddr>> {
        let local = conn.local_addr()?;
        let raw_fd = conn.as_raw_fd();
        match local {
            SocketAddr::V4(v4_local) => query_original_v4(raw_fd, v4_local),
            SocketAddr::V6(v6_local) => {
                // 双栈 IPv6 监听口接到的 IPv4 连接，其 local_addr 是 ::ffff:x.y.z.w，
                // Linux netfilter 要求用 `SOL_IP` + `SO_ORIGINAL_DST` 查询。
                if let Some(mapped) = v6_local.ip().to_ipv4_mapped() {
                    let v4_local = SocketAddrV4::new(mapped, v6_local.port());
                    query_original_v4(raw_fd, v4_local)
                } else {
                    query_original_v6(raw_fd, v6_local)
                }
            }
        }
    }

    pub(super) fn speak_as(from: SocketAddr) -> io::Result<std::net::UdpSocket> {
        let fd = create_socket(from.is_ipv6(), libc::SOCK_DGRAM, libc::IPPROTO_UDP)?;
        set_int_opt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
        // `SO_REUSEPORT` 允许多个 `speak_as` 套接字同时绑定同一个源地址和端口。
        set_int_opt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEPORT, 1)?;
        enable_transparent(fd.as_raw_fd(), from)?;
        bind_raw(fd.as_raw_fd(), from)?;
        // SAFETY: `fd` 所有权完整移交给 `std::net::UdpSocket`，且已设 `SOCK_NONBLOCK`。
        Ok(unsafe { std::net::UdpSocket::from_raw_fd(into_raw_fd(fd)) })
    }

    impl LinuxTproxyUdp {
        pub(super) fn listen(at: SocketAddr) -> io::Result<Self> {
            let fd = create_socket(at.is_ipv6(), libc::SOCK_DGRAM, libc::IPPROTO_UDP)?;
            set_int_opt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
            enable_transparent(fd.as_raw_fd(), at)?;
            enable_recv_orig_dst(fd.as_raw_fd(), at)?;
            bind_raw(fd.as_raw_fd(), at)?;
            let local_addr = getsockname_raw(fd.as_raw_fd()).unwrap_or(at);
            // SAFETY: `fd` 由 `AsyncFd` 独占持有，生命周期内不会被另行关闭或替换。
            let async_fd = unsafe { AsyncFd::register(fd) }.map_err(|e| e.into_parts().1)?;
            Ok(Self {
                fd: async_fd,
                local_addr,
                batch: Mutex::new(BatchState { slots: Vec::new(), head: 0, count: 0 }),
            })
        }

        pub(super) async fn recv(
            &self,
            into: &mut [u8],
        ) -> io::Result<(usize, SocketAddr, SocketAddr)> {
            loop {
                {
                    let mut state = lock_unpoison(&self.batch);
                    if let Some(item) = state.pop_into(into) {
                        return Ok(item);
                    }
                }
                let mut guard = self.fd.readable().await?;
                let mut state = lock_unpoison(&self.batch);
                if let Some(item) = state.pop_into(into) {
                    return Ok(item);
                }
                let filled = guard.try_io(|inner| {
                    state.fill_via_recvmmsg(inner.get_ref().as_raw_fd(), self.local_addr)
                });
                match filled {
                    Ok(Ok(())) => {
                        if let Some(item) = state.pop_into(into) {
                            return Ok(item);
                        }
                        guard.clear_ready();
                    }
                    Ok(Err(err)) => return Err(err),
                    Err(_would_block) => continue,
                }
            }
        }
    }

    impl BatchState {
        fn pop_into(&mut self, into: &mut [u8]) -> Option<(usize, SocketAddr, SocketAddr)> {
            if self.head >= self.count {
                return None;
            }
            let slot = self.slots.get(self.head)?;
            self.head += 1;
            let copy_len = slot.len.min(into.len());
            if let (Some(dst), Some(src)) = (into.get_mut(..copy_len), slot.buf.get(..copy_len)) {
                dst.copy_from_slice(src);
            }
            Some((copy_len, slot.src, slot.orig_dst))
        }

        fn ensure_slots(&mut self) {
            if self.slots.is_empty() {
                let fallback = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
                self.slots.reserve_exact(BATCH_SIZE);
                for _ in 0..BATCH_SIZE {
                    self.slots.push(ReceivedSlot {
                        len: 0,
                        src: fallback,
                        orig_dst: fallback,
                        buf: vec![0u8; MAX_UDP_PACKET],
                    });
                }
            }
        }

        fn fill_via_recvmmsg(&mut self, raw_fd: RawFd, fallback_dst: SocketAddr) -> io::Result<()> {
            self.ensure_slots();
            self.head = 0;
            self.count = 0;

            // SAFETY: `sockaddr_storage`、`iovec`、`mmsghdr` 均为纯 C POD 结构体，全零初始化安全。
            let mut names: [libc::sockaddr_storage; BATCH_SIZE] = unsafe { zeroed() };
            let mut cmsgs = [AlignedCmsg([0u8; CMSG_BUF_LEN]); BATCH_SIZE];
            // SAFETY: `iovec` 为纯 C POD，随后每一项都填入有效缓冲区指针与长度。
            let mut iovs: [libc::iovec; BATCH_SIZE] = unsafe { zeroed() };
            // SAFETY: `mmsghdr` 为纯 C POD，随后每一项都填入有效指针与长度。
            let mut msgs: [libc::mmsghdr; BATCH_SIZE] = unsafe { zeroed() };

            for i in 0..BATCH_SIZE {
                let (Some(slot), Some(iov), Some(name), Some(cmsg), Some(mmsg)) = (
                    self.slots.get_mut(i),
                    iovs.get_mut(i),
                    names.get_mut(i),
                    cmsgs.get_mut(i),
                    msgs.get_mut(i),
                ) else {
                    break;
                };
                iov.iov_base = slot.buf.as_mut_ptr().cast();
                iov.iov_len = slot.buf.len();
                mmsg.msg_hdr.msg_name = ptr::from_mut(name).cast();
                mmsg.msg_hdr.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                mmsg.msg_hdr.msg_iov = ptr::from_mut(iov);
                mmsg.msg_hdr.msg_iovlen = 1;
                mmsg.msg_hdr.msg_control = cmsg.0.as_mut_ptr().cast();
                mmsg.msg_hdr.msg_controllen = CMSG_BUF_LEN;
            }

            // SAFETY: 所有 `msgs` 指向的 `names`、`iovs`、`slots[i].buf`、`cmsgs` 在本调用返回前全部存活且互不重叠。
            let got = unsafe {
                libc::recvmmsg(
                    raw_fd,
                    msgs.as_mut_ptr(),
                    BATCH_SIZE as libc::c_uint,
                    libc::MSG_DONTWAIT,
                    ptr::null_mut(),
                )
            };
            if got < 0 {
                return Err(io::Error::last_os_error());
            }
            let received = (got as usize).min(BATCH_SIZE);
            for i in 0..received {
                let (Some(slot), Some(name), Some(mmsg)) =
                    (self.slots.get_mut(i), names.get(i), msgs.get(i))
                else {
                    break;
                };
                let src =
                    decode_sockaddr_storage(name, mmsg.msg_hdr.msg_namelen).unwrap_or(fallback_dst);
                let orig = parse_orig_dst_cmsg(&mmsg.msg_hdr).unwrap_or(fallback_dst);
                let (src, orig) = normalize_addr_pair(src, orig);
                slot.len = (mmsg.msg_len as usize).min(slot.buf.len());
                slot.src = src;
                slot.orig_dst = orig;
            }
            self.count = received;
            Ok(())
        }
    }

    fn create_socket(v6: bool, ty: libc::c_int, proto: libc::c_int) -> io::Result<OwnedFd> {
        let domain = if v6 { libc::AF_INET6 } else { libc::AF_INET };
        // SAFETY: 创建非阻塞且带 `SOCK_CLOEXEC` 的标准 TCP/UDP 套接字。
        let raw =
            unsafe { libc::socket(domain, ty | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, proto) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw >= 0` 是刚创建成功的新描述符，交由 `OwnedFd` 托管释放。
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }

    fn into_raw_fd(fd: OwnedFd) -> RawFd {
        use std::os::fd::IntoRawFd;
        fd.into_raw_fd()
    }

    fn set_int_opt(
        fd: RawFd,
        level: libc::c_int,
        opt: libc::c_int,
        val: libc::c_int,
    ) -> io::Result<()> {
        // SAFETY: `val` 为合法栈上 `c_int`，长度与类型匹配 `setsockopt`。
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                opt,
                (&raw const val).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    fn enable_transparent(fd: RawFd, addr: SocketAddr) -> io::Result<()> {
        if addr.is_ipv6() {
            set_int_opt(fd, libc::SOL_IPV6, libc::IPV6_TRANSPARENT, 1)?;
            // 监听 [::] 双栈时顺带打开 IPv4 透明标志（若内核设了 IPV6_V6ONLY 失败也无妨）。
            if addr.ip().is_unspecified() {
                let _ = set_int_opt(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1);
            }
        } else {
            set_int_opt(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
        }
        Ok(())
    }

    fn enable_recv_orig_dst(fd: RawFd, addr: SocketAddr) -> io::Result<()> {
        if addr.is_ipv6() {
            set_int_opt(fd, libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR, 1)?;
            if addr.ip().is_unspecified() {
                let _ = set_int_opt(fd, libc::SOL_IP, libc::IP_RECVORIGDSTADDR, 1);
            }
        } else {
            set_int_opt(fd, libc::SOL_IP, libc::IP_RECVORIGDSTADDR, 1)?;
        }
        Ok(())
    }

    fn bind_raw(fd: RawFd, addr: SocketAddr) -> io::Result<()> {
        let rc = match addr {
            SocketAddr::V4(v4) => {
                // SAFETY: `sockaddr_in` 为纯 C POD，清零后写入地址族、端口与 IPv4 地址。
                let mut sa: libc::sockaddr_in = unsafe { zeroed() };
                sa.sin_family = libc::AF_INET as libc::sa_family_t;
                sa.sin_port = v4.port().to_be();
                sa.sin_addr = libc::in_addr { s_addr: u32::from_ne_bytes(v4.ip().octets()) };
                // SAFETY: `sa` 指针和大小与 `AF_INET` 绑定要求一致。
                unsafe {
                    libc::bind(
                        fd,
                        (&raw const sa).cast::<libc::sockaddr>(),
                        size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                }
            }
            SocketAddr::V6(v6) => {
                // SAFETY: `sockaddr_in6` 为纯 C POD，清零后写入全部 IPv6 地址字段。
                let mut sa: libc::sockaddr_in6 = unsafe { zeroed() };
                sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sa.sin6_port = v6.port().to_be();
                sa.sin6_flowinfo = v6.flowinfo();
                sa.sin6_addr = libc::in6_addr { s6_addr: v6.ip().octets() };
                sa.sin6_scope_id = v6.scope_id();
                // SAFETY: `sa` 指针和大小与 `AF_INET6` 绑定要求一致。
                unsafe {
                    libc::bind(
                        fd,
                        (&raw const sa).cast::<libc::sockaddr>(),
                        size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    )
                }
            }
        };
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    fn getsockname_raw(fd: RawFd) -> io::Result<SocketAddr> {
        // SAFETY: `sockaddr_storage` 为纯 C POD，清零后由 `getsockname` 填充。
        let mut storage: libc::sockaddr_storage = unsafe { zeroed() };
        let mut len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        // SAFETY: `storage` 和 `len` 均为有效可写指针。
        if unsafe {
            libc::getsockname(fd, (&raw mut storage).cast::<libc::sockaddr>(), &raw mut len)
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        decode_sockaddr_storage(&storage, len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "无法识别本机套接字地址"))
    }

    fn query_original_v4(fd: RawFd, local: SocketAddrV4) -> io::Result<Option<SocketAddr>> {
        // SAFETY: `sockaddr_in` 为纯 C POD，由 `getsockopt(SO_ORIGINAL_DST)` 写入。
        let mut sa: libc::sockaddr_in = unsafe { zeroed() };
        let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        // SAFETY: Linux `<linux/netfilter_ipv4.h>` `SO_ORIGINAL_DST` (80) 输出 `sockaddr_in`。
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_IP,
                libc::SO_ORIGINAL_DST,
                (&raw mut sa).cast(),
                &raw mut len,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ENOPROTOOPT)) {
                return Ok(None);
            }
            return Err(err);
        }
        let orig = SocketAddrV4::new(
            Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes()),
            u16::from_be(sa.sin_port),
        );
        if orig == local { Ok(None) } else { Ok(Some(SocketAddr::V4(orig))) }
    }

    fn query_original_v6(fd: RawFd, local: SocketAddrV6) -> io::Result<Option<SocketAddr>> {
        // SAFETY: `sockaddr_in6` 为纯 C POD，由 `getsockopt(IP6T_SO_ORIGINAL_DST)` 写入。
        let mut sa: libc::sockaddr_in6 = unsafe { zeroed() };
        let mut len = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        // SAFETY: Linux `<linux/netfilter_ipv6/ip6_tables.h>` `IP6T_SO_ORIGINAL_DST` (80) 输出 `sockaddr_in6`。
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_IPV6,
                libc::IP6T_SO_ORIGINAL_DST,
                (&raw mut sa).cast(),
                &raw mut len,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ENOPROTOOPT)) {
                return Ok(None);
            }
            return Err(err);
        }
        let orig = SocketAddrV6::new(
            Ipv6Addr::from(sa.sin6_addr.s6_addr),
            u16::from_be(sa.sin6_port),
            sa.sin6_flowinfo,
            sa.sin6_scope_id,
        );
        if orig == local { Ok(None) } else { Ok(Some(SocketAddr::V6(orig))) }
    }

    fn decode_sockaddr_storage(
        storage: &libc::sockaddr_storage,
        len: libc::socklen_t,
    ) -> Option<SocketAddr> {
        let len = len as usize;
        match i32::from(storage.ss_family) {
            libc::AF_INET if len >= size_of::<libc::sockaddr_in>() => {
                // SAFETY: `ss_family == AF_INET` 且长度覆盖完整 `sockaddr_in`，按未对齐安全拷贝读取。
                let sa = unsafe {
                    ptr::read_unaligned(ptr::from_ref(storage).cast::<libc::sockaddr_in>())
                };
                let ip = Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes());
                Some(SocketAddr::V4(SocketAddrV4::new(ip, u16::from_be(sa.sin_port))))
            }
            libc::AF_INET6 if len >= size_of::<libc::sockaddr_in6>() => {
                // SAFETY: `ss_family == AF_INET6` 且长度覆盖完整 `sockaddr_in6`，按未对齐安全拷贝读取。
                let sa = unsafe {
                    ptr::read_unaligned(ptr::from_ref(storage).cast::<libc::sockaddr_in6>())
                };
                let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
                Some(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    u16::from_be(sa.sin6_port),
                    sa.sin6_flowinfo,
                    sa.sin6_scope_id,
                )))
            }
            _ => None,
        }
    }

    fn parse_orig_dst_cmsg(hdr: &libc::msghdr) -> Option<SocketAddr> {
        // SAFETY: `hdr` 由同一次 `recvmmsg` 填好，且指向存活的 `AlignedCmsg` 缓冲区。
        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(hdr) };
        while !cmsg.is_null() {
            // SAFETY: `CMSG_FIRSTHDR` / `CMSG_NXTHDR` 返回的指针已验证位于 `msg_control` 边界内。
            let (level, ty, cmsg_len) =
                unsafe { ((*cmsg).cmsg_level, (*cmsg).cmsg_type, (*cmsg).cmsg_len) };
            // SAFETY: `CMSG_DATA` 返回该控制消息负载起始指针。
            let data = unsafe { libc::CMSG_DATA(cmsg) };
            // SAFETY: `CMSG_LEN` 为纯算术宏函数，无内存访问。
            let v4_need = unsafe { libc::CMSG_LEN(size_of::<libc::sockaddr_in>() as u32) as _ };
            // SAFETY: `CMSG_LEN` 为纯算术宏函数，无内存访问。
            let v6_need = unsafe { libc::CMSG_LEN(size_of::<libc::sockaddr_in6>() as u32) as _ };
            if level == libc::SOL_IP && ty == libc::IP_ORIGDSTADDR && cmsg_len >= v4_need {
                // SAFETY: `cmsg_len >= CMSG_LEN(sizeof(sockaddr_in))`，读取未对齐 `sockaddr_in` 安全。
                let sa = unsafe { ptr::read_unaligned(data.cast::<libc::sockaddr_in>()) };
                let ip = Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes());
                return Some(SocketAddr::V4(SocketAddrV4::new(ip, u16::from_be(sa.sin_port))));
            }
            if level == libc::SOL_IPV6 && ty == libc::IPV6_ORIGDSTADDR && cmsg_len >= v6_need {
                // SAFETY: `cmsg_len >= CMSG_LEN(sizeof(sockaddr_in6))`，读取未对齐 `sockaddr_in6` 安全。
                let sa = unsafe { ptr::read_unaligned(data.cast::<libc::sockaddr_in6>()) };
                let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
                return Some(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    u16::from_be(sa.sin6_port),
                    sa.sin6_flowinfo,
                    sa.sin6_scope_id,
                )));
            }
            // SAFETY: `cmsg` 来自当前 `hdr` 的控制消息链，`CMSG_NXTHDR` 会做边界校验。
            cmsg = unsafe { libc::CMSG_NXTHDR(hdr, cmsg) };
        }
        None
    }

    /// 双栈套接字上收到的 IPv4 映射地址与 `IP_ORIGDSTADDR` 保持同一地址族，避免 `speak_as` 回发时报 `EAFNOSUPPORT`。
    fn normalize_addr_pair(src: SocketAddr, orig: SocketAddr) -> (SocketAddr, SocketAddr) {
        let unmap = |a: SocketAddr| match a {
            SocketAddr::V6(v6) => v6
                .ip()
                .to_ipv4_mapped()
                .map_or(a, |v4| SocketAddr::V4(SocketAddrV4::new(v4, v6.port()))),
            SocketAddr::V4(_) => a,
        };
        let s = unmap(src);
        let o = unmap(orig);
        if s.is_ipv4() && o.is_ipv4() { (s, o) } else { (src, orig) }
    }

    fn lock_unpoison<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
