//! macOS 虚拟网卡（`utun`）与 `PF_ROUTE` 路由实现。
//!
//! 管：打开 `utun`、配置地址与 MTU、经 `PF_ROUTE` 安装/更新/收回路由、
//! 以及使用可复用缓冲块批量收发 IP 报文。
//! 不管：协议栈处理（在 `stack`）与网络变化监听（在 `net.rs`）。
//!
//! 强杀安全说明（SIGKILL）：
//! 所有由本模块添加的路由（`except` 通过网段差集挖空）
//! 都以本 `utun` 的链路地址 `sockaddr_dl`（`AF_LINK`）作为网关。程序被强杀时内核关闭
//! `com.apple.net.utun_control` 描述符并卸载该 `utun`，内核路由表随之自动清除所有指向它的路由，
//! 且原默认路由从未被修改，因此绝不会留下让人断网的残留路由。

use std::io;
use std::net::Ipv6Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bytes::BytesMut;
use pool::BoxFuture;
use stack::Packets;
use tokio::sync::Notify;
use tun_rs::{AsyncDevice, DeviceBuilder};

use crate::tun::TunError;
use crate::tun::gso::refuse_v6;
use crate::tun::mac_names::Names;
use crate::tun::plan::{CheckedSpec, RoutePlan};
use crate::tun::rtmsg::{self, RTM_ADD, RTM_DELETE, RouteTarget};

/// 单次 `Packets::recv` 最多批量拉取的报文数。
const MAX_BATCH: usize = 64;
/// 可复用读缓冲块初始容量。
const RX_SLAB_INIT: usize = 64 * 1024;

pub(crate) struct PlatformTun {
    name: String,
    if_index: u16,
    plan: RoutePlan,
    state: Mutex<MacRouteState>,
    io: Arc<MacPackets>,
}

struct MacRouteState {
    installed: Vec<RouteTarget>,
    next_seq: i32,
    names: Option<Names>,
}

struct MacPackets {
    dev: AsyncDevice,
    has_v6: bool,
    closed: AtomicBool,
    close_notify: Notify,
    rx_slab: Mutex<BytesMut>,
}

impl PlatformTun {
    pub(crate) fn open(checked: &CheckedSpec) -> Result<Self, TunError> {
        let mut builder = DeviceBuilder::new().mtu(checked.mtu).with(|opt| {
            // 路由完全由本模块经 PF_ROUTE 精确管理，避免 tun-rs 自动添加未登记路由。
            opt.associate_route(false).packet_information(false);
        });
        if let Some(name) = &checked.name {
            builder = builder.name(name);
        }
        if let Some(&(ip, bits)) = checked.v4_addrs.first() {
            builder = builder.ipv4(ip, bits, None);
        }
        for &(ip, bits) in &checked.v6_addrs {
            builder = builder.ipv6(ip, bits);
        }
        // 网卡上没有 IPv6 地址时，系统不让 IPv6 的路由指过来，IPv6 就会从原来的网卡出去。
        // 给它一个只在本机有用的，接过来全部拒绝（在 `drain_ready`）。
        if !checked.routes.v6_reject.is_empty() {
            let ip = private_v6().map_err(|e| TunError::System("给 Mac 虚拟网卡取地址失败", e))?;
            builder = builder.ipv6(ip, 64);
        }

        let dev = builder.build_async().map_err(map_open_error)?;
        for &(ip, bits) in checked.v4_addrs.iter().skip(1) {
            dev.add_address_v4(ip, bits)
                .map_err(|e| TunError::System("配置 Mac 虚拟网卡附加地址失败", e))?;
        }

        let real_name = dev.name().map_err(|e| TunError::System("读取 Mac 虚拟网卡名字失败", e))?;
        let raw_idx =
            dev.if_index().map_err(|e| TunError::System("读取 Mac 虚拟网卡编号失败", e))?;
        let if_index = u16::try_from(raw_idx).map_err(|_| {
            TunError::System("网卡编号超出 u16 范围", io::Error::from(io::ErrorKind::InvalidData))
        })?;

        let mut route_state = MacRouteState { installed: Vec::new(), next_seq: 1, names: None };
        if !checked.routes.is_empty() {
            let sock =
                RouteSocket::open().map_err(|e| map_route_error("打开 Mac 路由套接字失败", e))?;
            if let Err(err) = reconcile_routes(
                &sock,
                if_index,
                &real_name,
                &checked.routes,
                false,
                &mut route_state,
            ) {
                teardown_routes(&sock, if_index, &real_name, &mut route_state);
                return Err(err);
            }
            // 路由先通，再让系统来问。
            match checked.names.map(|server| Names::take(&real_name, server)).transpose() {
                Ok(names) => route_state.names = names,
                Err(err) => {
                    teardown_routes(&sock, if_index, &real_name, &mut route_state);
                    return Err(err);
                }
            }
        }

        let io = Arc::new(MacPackets {
            dev,
            has_v6: !checked.v6_addrs.is_empty(),
            closed: AtomicBool::new(false),
            close_notify: Notify::new(),
            rx_slab: Mutex::new(BytesMut::with_capacity(RX_SLAB_INIT)),
        });

        Ok(Self {
            name: real_name,
            if_index,
            plan: checked.routes.clone(),
            state: Mutex::new(route_state),
            io,
        })
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn packets(&self) -> Arc<dyn Packets> {
        self.io.clone()
    }

    pub(crate) fn renew(&self) -> Result<(), TunError> {
        let mut guard = lock_unpoison(&self.state);
        if self.plan.is_empty() {
            return Ok(());
        }
        let sock =
            RouteSocket::open().map_err(|e| map_route_error("打开 Mac 路由套接字失败", e))?;
        reconcile_routes(&sock, self.if_index, &self.name, &self.plan, true, &mut guard)?;
        guard.names.as_mut().map_or(Ok(()), Names::renew)
    }
}

impl Drop for PlatformTun {
    fn drop(&mut self) {
        // 严格顺序：先让系统别再来问域名，再收回自己加的路由，最后停收发并析构关闭 utun 网卡。
        let mut guard = lock_unpoison(&self.state);
        guard.names = None;
        if let Ok(sock) = RouteSocket::open() {
            teardown_routes(&sock, self.if_index, &self.name, &mut guard);
        }
        drop(guard);
        self.io.close();
    }
}

fn reconcile_routes(
    sock: &RouteSocket,
    if_index: u16,
    if_name: &str,
    plan: &RoutePlan,
    allow_existing: bool,
    state: &mut MacRouteState,
) -> Result<(), TunError> {
    for &p in &plan.v4 {
        add_one(sock, if_index, if_name, RouteTarget::V4(p), allow_existing, state)?;
    }
    for &p in plan.v6.iter().chain(&plan.v6_reject) {
        add_one(sock, if_index, if_name, RouteTarget::V6(p), allow_existing, state)?;
    }
    Ok(())
}

fn add_one(
    sock: &RouteSocket,
    if_index: u16,
    if_name: &str,
    target: RouteTarget,
    allow_existing: bool,
    state: &mut MacRouteState,
) -> Result<(), TunError> {
    let seq = next_seq(state);
    let msg = rtmsg::encode_interface_route(RTM_ADD, target, if_index, if_name, seq, sock.pid);
    match sock.write_msg(&msg) {
        Ok(()) => {
            if !state.installed.contains(&target) {
                state.installed.push(target);
            }
            Ok(())
        }
        Err(e) if allow_existing && e.raw_os_error() == Some(libc::EEXIST) => Ok(()),
        Err(e) => Err(map_route_error("添加 Mac 虚拟网卡路由失败", e)),
    }
}

fn teardown_routes(sock: &RouteSocket, if_index: u16, if_name: &str, state: &mut MacRouteState) {
    while let Some(target) = state.installed.pop() {
        let seq = next_seq(state);
        let msg =
            rtmsg::encode_interface_route(RTM_DELETE, target, if_index, if_name, seq, sock.pid);
        let _ = sock.write_msg(&msg);
    }
}

fn next_seq(state: &mut MacRouteState) -> i32 {
    let seq = state.next_seq;
    state.next_seq = state.next_seq.wrapping_add(1).max(1);
    seq
}

/// 一个只在本机有用的 IPv6 地址，每次开都不同（RFC 4193 第 3.2 节）。
fn private_v6() -> io::Result<Ipv6Addr> {
    let mut ip = [0; 16];
    // SAFETY: 写满的是同一个数组的头六个字节。
    if unsafe { libc::getentropy(ip.as_mut_ptr().cast(), 6) } != 0 {
        return Err(io::Error::last_os_error());
    }
    (ip[0], ip[15]) = (0xfd, 1);
    Ok(ip.into())
}

fn map_open_error(err: io::Error) -> TunError {
    match err.raw_os_error() {
        Some(libc::EPERM | libc::EACCES) => TunError::Denied,
        Some(libc::EBUSY | libc::EEXIST) => TunError::Taken(Box::default()),
        _ => TunError::System("打开 Mac 虚拟网卡失败", err),
    }
}

fn map_route_error(ctx: &'static str, err: io::Error) -> TunError {
    match err.raw_os_error() {
        Some(libc::EPERM | libc::EACCES) => TunError::Denied,
        _ => TunError::System(ctx, err),
    }
}

impl MacPackets {
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.close_notify.notify_waiters();
    }

    fn drain_ready(&self, raw: &mut [u8], into: &mut Vec<BytesMut>) -> io::Result<()> {
        let mut slab = lock_unpoison(&self.rx_slab);
        while into.len() < MAX_BATCH {
            let n = match self.dev.try_recv(raw) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            };
            let Some(pkt) = raw.get(..n) else { break };
            if pkt.is_empty() {
                continue;
            }
            if !self.has_v6 && pkt.first().is_some_and(|b| (b >> 4) == 6) {
                if let Some(reply) = refuse_v6(pkt) {
                    let _ = self.dev.try_send(&reply);
                }
                continue;
            }
            slab.clear();
            slab.extend_from_slice(pkt);
            into.push(slab.split());
        }
        Ok(())
    }
}

impl Packets for MacPackets {
    fn recv<'a>(&'a self, into: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            loop {
                // 先挂上号再看关没关，当中关掉的也叫得醒。
                let closing = self.close_notify.notified();
                if self.closed.load(Ordering::Acquire) {
                    return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                }
                tokio::select! {
                    biased;
                    () = closing => {
                        return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                    }
                    ready = self.dev.readable() => {
                        ready?;
                    }
                }
                let mut raw = pool::Buf::large();
                self.drain_ready(&mut raw, into)?;
                if !into.is_empty() {
                    return Ok(());
                }
            }
        })
    }

    fn send<'a>(&'a self, from: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            if from.is_empty() {
                return Ok(());
            }
            if self.closed.load(Ordering::Acquire) {
                from.clear();
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            for pkt in from.drain(..) {
                if let Err(err) = self.dev.try_send(&pkt)
                    && matches!(
                        err.raw_os_error(),
                        Some(libc::EBADF | libc::ENXIO | libc::ENODEV | libc::EIO)
                    )
                {
                    return Err(err);
                }
            }
            Ok(())
        })
    }
}

fn lock_unpoison<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// 同步 `PF_ROUTE` 路由套接字（`man 4 route`）。
struct RouteSocket {
    fd: OwnedFd,
    pid: i32,
}

impl RouteSocket {
    fn open() -> io::Result<Self> {
        // SAFETY: 按 `man 4 route` 创建 `PF_ROUTE` 原始套接字。
        let raw = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw >= 0` 是刚创建的有效文件描述符，所有权移交给 `OwnedFd`。
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: 对合法文件描述符设置 `FD_CLOEXEC`，防止子进程继承路由套接字。
        let _ = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };

        // 关闭本套接字的回显（`SO_USELOOPBACK = 0`），免得内核把发出的路由消息堆满接收缓冲；
        // `write()` 仍同步返回内核校验与执行结果。
        let zero: libc::c_int = 0;
        // SAFETY: 传入有效 `c_int` 指针与长度，关闭 `SO_USELOOPBACK`。
        let _ = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_USELOOPBACK,
                (&raw const zero).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        // SAFETY: `getpid` 无副作用且线程安全。
        let pid = unsafe { libc::getpid() };
        Ok(Self { fd, pid })
    }

    fn write_msg(&self, msg: &[u8]) -> io::Result<()> {
        loop {
            // SAFETY: `msg` 切片指针与长度在同步系统调用期间有效。
            let n = unsafe { libc::write(self.fd.as_raw_fd(), msg.as_ptr().cast(), msg.len()) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            return Ok(());
        }
    }
}
