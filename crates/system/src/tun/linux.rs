//! Linux 虚拟网卡设备与批量 GSO/GRO 收发实现。
//!
//! 管：打开 `/dev/net/tun`（优先启用 GSO/GRO）、调用 `linux_route` 安装与收回路由/规则、
//! 以及复用缓冲池与 GRO 表做批量收发。
//! 不管：Netlink 路由与策略规则细节（在 `linux_route.rs`）与协议栈处理（在 `stack`）。

use std::ffi::CString;
use std::io;
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bytes::BytesMut;
use pool::BoxFuture;
use stack::Packets;
use tokio::sync::Notify;
use tun_rs::{AsyncDevice, DeviceBuilder, GROTable, VIRTIO_NET_HDR_LEN};

use crate::card::is_shut;
use crate::tun::TunError;
use crate::tun::gso::{self, refuse_v6};
use crate::tun::linux_route::{LinuxRouteState, NetlinkSocket};
use crate::tun::plan::{CheckedSpec, RoutePlan, pick_name};

/// 单次 `Packets::recv` 最多批量拉取的报文数，平衡吞吐与延迟。
const MAX_BATCH: usize = 64;
/// 可复用读缓冲块初始容量。
const RX_SLAB_INIT: usize = 64 * 1024;

pub(crate) struct PlatformTun {
    name: String,
    if_index: u32,
    plan: RoutePlan,
    has_v6: bool,
    state: Mutex<LinuxRouteState>,
    io: Arc<LinuxPackets>,
}

struct LinuxPackets {
    dev: AsyncDevice,
    mtu: u16,
    has_v6: bool,
    offload: bool,
    /// 问得出来有没有被关停。少数系统刚开好就说不能写，那就不拿这个判断。
    tells: bool,
    closed: AtomicBool,
    close_notify: Notify,
    rx_slab: Mutex<BytesMut>,
    tx: tokio::sync::Mutex<LinuxTx>,
}

struct LinuxTx {
    gro: GROTable,
    bufs: Vec<BytesMut>,
}

impl PlatformTun {
    pub(crate) fn open(checked: &CheckedSpec) -> Result<Self, TunError> {
        let wanted = match &checked.name {
            Some(name) if interface_exists(name)? => None,
            Some(name) => Some(name.clone()),
            None => pick_name("tun", 0, |name| interface_exists(name).unwrap_or(true)),
        };
        let wanted = wanted.ok_or_else(|| TunError::Taken(Box::default()))?;

        let (dev, offload) = build_linux_device(checked, &wanted)?;
        let real_name = dev.name().map_err(|e| TunError::System("读取虚拟网卡名字失败", e))?;
        let if_index = dev.if_index().map_err(|e| TunError::System("读取虚拟网卡编号失败", e))?;

        let mut nl = NetlinkSocket::open()?;
        // 补装额外的 IPv4 地址（tun-rs 未开 address-management 时仅设第一个 IPv4）。
        for &(ip, bits) in checked.v4_addrs.iter().skip(1) {
            nl.add_addr(if_index, IpAddr::V4(ip), bits)?;
        }

        let has_v6 = !checked.v6_addrs.is_empty();
        let mut route_state = LinuxRouteState::new(&mut nl);
        if let Err(err) = route_state.install(&mut nl, if_index, &checked.routes, has_v6) {
            route_state.teardown(&mut nl);
            return Err(err);
        }

        let io = Arc::new(LinuxPackets {
            tells: !is_shut(dev.as_raw_fd()),
            dev,
            mtu: checked.mtu,
            has_v6,
            offload,
            closed: AtomicBool::new(false),
            close_notify: Notify::new(),
            rx_slab: Mutex::new(BytesMut::with_capacity(RX_SLAB_INIT)),
            tx: tokio::sync::Mutex::new(LinuxTx { gro: GROTable::default(), bufs: Vec::new() }),
        });

        Ok(Self {
            name: real_name,
            if_index,
            plan: checked.routes.clone(),
            has_v6,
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
        // 网卡被别的程序关停或者删掉了：路由补了也没用。让收包的停下，上面会另开一张。
        if self.io.tells && is_shut(self.io.dev.as_raw_fd()) {
            self.io.close();
            return Ok(());
        }
        let mut guard = lock_unpoison(&self.state);
        if self.plan.is_empty() {
            return Ok(());
        }
        let mut nl = NetlinkSocket::open()?;
        guard.install(&mut nl, self.if_index, &self.plan, self.has_v6)
    }
}

impl Drop for PlatformTun {
    fn drop(&mut self) {
        // 严格顺序：先收回自己加的策略规则和路由，再通知收发停机，最后随字段析构关闭网卡。
        let mut guard = lock_unpoison(&self.state);
        if let Ok(mut nl) = NetlinkSocket::open() {
            guard.teardown(&mut nl);
        }
        drop(guard);
        self.io.close();
    }
}

fn build_linux_device(checked: &CheckedSpec, name: &str) -> Result<(AsyncDevice, bool), TunError> {
    match try_build_device(checked, name, true) {
        Ok(dev) => {
            let offload = dev.tcp_gso();
            Ok((dev, offload))
        }
        Err(err) if is_offload_unsupported(&err) => {
            let dev = try_build_device(checked, name, false).map_err(map_device_open_error)?;
            Ok((dev, false))
        }
        Err(err) => Err(map_device_open_error(err)),
    }
}

fn try_build_device(checked: &CheckedSpec, name: &str, offload: bool) -> io::Result<AsyncDevice> {
    let mut builder = DeviceBuilder::new().name(name).mtu(checked.mtu).with(|opt| {
        opt.offload(offload).packet_information(false);
    });
    if let Some(&(ip, bits)) = checked.v4_addrs.first() {
        builder = builder.ipv4(ip, bits, None);
    }
    for &(ip, bits) in &checked.v6_addrs {
        builder = builder.ipv6(ip, bits);
    }
    builder.build_async()
}

fn is_offload_unsupported(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS))
}

fn map_device_open_error(err: io::Error) -> TunError {
    match err.raw_os_error() {
        Some(libc::EPERM | libc::EACCES) => TunError::Denied,
        Some(libc::EBUSY | libc::EEXIST) => TunError::Taken(Box::default()),
        Some(libc::ENOENT | libc::ENODEV) => TunError::Missing("/dev/net/tun"),
        _ => TunError::System("打开 Linux 虚拟网卡失败", err),
    }
}

fn interface_exists(name: &str) -> Result<bool, TunError> {
    let cname = CString::new(name).map_err(|_| {
        TunError::System("虚拟网卡名字含非法字符", io::Error::from(io::ErrorKind::InvalidInput))
    })?;
    // SAFETY: `cname` 为合法的以 NUL 结尾的 C 字符串指针，只读传入 `if_nametoindex`。
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    Ok(idx != 0)
}

impl LinuxPackets {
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
            let Some(frame) = raw.get(..n) else { break };
            if self.offload {
                let before = into.len();
                if gso::split_virtio_frame(frame, self.mtu, &mut slab, into).is_err() {
                    continue;
                }
                if !self.has_v6 {
                    self.reject_unexpected_v6(into, before);
                }
            } else if !self.has_v6 && frame.first().is_some_and(|b| (b >> 4) == 6) {
                self.refuse(frame);
            } else if !frame.is_empty() {
                slab.clear();
                slab.extend_from_slice(frame);
                into.push(slab.split());
            }
        }
        Ok(())
    }

    fn reject_unexpected_v6(&self, into: &mut Vec<BytesMut>, from_idx: usize) {
        let mut i = from_idx;
        while i < into.len() {
            let is_v6 = into.get(i).and_then(|p| p.first()).is_some_and(|b| (b >> 4) == 6);
            if is_v6 {
                let pkt = into.swap_remove(i);
                self.refuse(&pkt);
            } else {
                i += 1;
            }
        }
    }

    fn refuse(&self, orig: &[u8]) {
        let Some(reply) = refuse_v6(orig) else { return };
        if self.offload {
            let mut framed = BytesMut::with_capacity(VIRTIO_NET_HDR_LEN + reply.len());
            framed.extend_from_slice(&[0u8; VIRTIO_NET_HDR_LEN]);
            framed.extend_from_slice(&reply);
            let _ = self.dev.try_send(&framed);
        } else {
            let _ = self.dev.try_send(&reply);
        }
    }
}

impl Packets for LinuxPackets {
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
                // 等到可读后才从共用缓冲池借大块内存，空闲时不占池缓冲。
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
            if self.offload {
                let mut tx = self.tx.lock().await;
                let count = from.len();
                if tx.bufs.len() < count {
                    tx.bufs.resize_with(count, BytesMut::new);
                }
                for (dst, src) in tx.bufs.iter_mut().zip(from.iter()) {
                    dst.clear();
                    dst.reserve(VIRTIO_NET_HDR_LEN + src.len());
                    dst.extend_from_slice(&[0u8; VIRTIO_NET_HDR_LEN]);
                    dst.extend_from_slice(src);
                }
                from.clear();
                let LinuxTx { gro, bufs } = &mut *tx;
                if let Some(slice) = bufs.get_mut(..count)
                    && let Err(err) = self.dev.send_multiple(gro, slice, VIRTIO_NET_HDR_LEN).await
                    && is_fatal_tx_error(&err)
                {
                    return Err(err);
                }
                return Ok(());
            }
            for pkt in from.drain(..) {
                if let Err(err) = self.dev.try_send(&pkt)
                    && is_fatal_tx_error(&err)
                {
                    return Err(err);
                }
            }
            Ok(())
        })
    }
}

fn is_fatal_tx_error(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::EBADF | libc::EBADFD | libc::ENODEV | libc::EIO))
}

fn lock_unpoison<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
