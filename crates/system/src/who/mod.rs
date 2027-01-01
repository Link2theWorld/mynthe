//! 认出本机是哪个程序在联网。查不到就是空的，不猜。
//!
//! 管：对外 `Who` 接口、本机地址快筛、IPv4 映射地址归一、套接字快照缓存与进程路径缓存。
//! 不管：各操作系统的具体取表和报文解析（在同目录各平台文件里）。

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
pub(crate) mod linux_parse;
#[cfg(any(target_os = "macos", target_os = "ios"))]
mod mac;
pub(crate) mod mac_parse;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod units;
#[cfg(target_os = "windows")]
mod windows;
pub(crate) mod windows_parse;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "windows"))]
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use model::{Program, Transport};

/// 单张套接字快照最多留多少条，防异常负载撑爆内存。
pub(crate) const MAX_SOCKETS: usize = 32_768;
/// 进程号到路径缓存上限与最长保鲜时间（防进程号重用）。
const MAX_PIDS: usize = 1024;
const PID_TTL: Duration = Duration::from_secs(1);
/// 套接字快照最长保鲜时间。
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "windows"))]
const TABLE_TTL: Duration = Duration::from_secs(1);
/// 本机网卡地址清单刷新间隔与上限。
const LOCAL_IP_TTL: Duration = Duration::from_secs(2);
const MAX_LOCAL_IPS: usize = 1024;

/// 某条套接字归属的进程号与（可选）用户编号。
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "windows"))]
#[derive(Debug, Clone, Copy)]
pub(crate) struct SockOwner {
    pub pid: u32,
    pub uid: Option<u32>,
}

/// 进程路径查询结果，带上可选启动时间以识别进程号重用。
pub(crate) struct ProcInfo {
    pub program: Program,
    pub start_time: Option<u64>,
}

/// 要查的一条：走什么、哪个地址、哪个端口。不是本机的是空的。
type Ask = Option<(Transport, IpAddr, u16)>;

struct CachedPid {
    program: Program,
    start_time: Option<u64>,
    at: Instant,
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "windows"))]
#[derive(Default)]
struct TableSnap {
    entries: HashMap<(IpAddr, u16), SockOwner>,
    at: Option<Instant>,
}

#[derive(Default)]
struct LocalIps {
    ips: HashSet<IpAddr>,
    at: Option<Instant>,
}

#[derive(Default)]
struct State {
    local: LocalIps,
    pids: HashMap<u32, CachedPid>,
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "windows"))]
    tcp_table: TableSnap,
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "windows"))]
    udp_table: TableSnap,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    linux: linux::LinuxState,
}

/// 查的时候会记住最近的结果，所以整个核心共用一个。
#[derive(Default)]
pub struct Who {
    state: Mutex<State>,
}

impl Who {
    /// `from` 是程序那一头的地址和端口。别的设备连进来的查不到，直接给空的。
    /// 会卡住当前线程，但不超过几毫秒。
    pub fn find(&self, transport: Transport, from: SocketAddr) -> Option<Program> {
        let port = from.port();
        if port == 0 {
            return None;
        }
        let ip = canonical(from.ip());
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        if !state.is_local(ip, now) {
            return None;
        }
        state.find_local(transport, ip, port, now)
    }

    /// 一次查好几条，次序和问的一样。整张表最多重新要一回。
    pub fn find_many(&self, asks: &[(Transport, SocketAddr)]) -> Vec<Option<Program>> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let asks = asks.iter().map(|(transport, from)| {
            let ip = canonical(from.ip());
            (from.port() != 0 && state.is_local(ip, now)).then_some((*transport, ip, from.port()))
        });
        let asks: Vec<_> = asks.collect();
        state.find_locals(&asks, now)
    }

    /// 仅测试用：直接查出归属进程号，核对子进程归属时用。
    #[cfg(test)]
    pub(crate) fn find_pid(&self, transport: Transport, from: SocketAddr) -> Option<u32> {
        let port = from.port();
        if port == 0 {
            return None;
        }
        let ip = canonical(from.ip());
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        if !state.is_local(ip, now) {
            return None;
        }
        state.find_owner_pid(transport, ip, port, now)
    }
}

impl State {
    fn is_local(&mut self, ip: IpAddr, now: Instant) -> bool {
        if ip.is_loopback() || ip.is_unspecified() {
            return true;
        }
        if self.local.ips.contains(&ip)
            && self.local.at.is_some_and(|at| now.duration_since(at) < LOCAL_IP_TTL)
        {
            return true;
        }
        if self.local.at.is_some_and(|at| now.duration_since(at) < LOCAL_IP_TTL) {
            return false;
        }
        self.local.ips.clear();
        for addr in crate::net::local_ips().into_iter().take(MAX_LOCAL_IPS) {
            self.local.ips.insert(canonical(addr));
        }
        self.local.at = Some(now);
        self.local.ips.contains(&ip)
    }

    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "windows"))]
    fn find_local(
        &mut self,
        transport: Transport,
        ip: IpAddr,
        port: u16,
        now: Instant,
    ) -> Option<Program> {
        let owner = self.lookup_table(transport, ip, port, now)?;
        self.resolve_pid(owner.pid, owner.uid, now)
    }

    #[cfg(all(test, any(target_os = "macos", target_os = "ios", target_os = "windows")))]
    fn find_owner_pid(
        &mut self,
        transport: Transport,
        ip: IpAddr,
        port: u16,
        now: Instant,
    ) -> Option<u32> {
        self.lookup_table(transport, ip, port, now).map(|o| o.pid)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn find_local(
        &mut self,
        transport: Transport,
        ip: IpAddr,
        port: u16,
        now: Instant,
    ) -> Option<Program> {
        let (pid, uid) = self.linux.find_owner(transport, ip, port)?;
        self.resolve_pid(pid, Some(uid), now)
    }

    #[cfg(all(test, any(target_os = "linux", target_os = "android")))]
    fn find_owner_pid(
        &mut self,
        transport: Transport,
        ip: IpAddr,
        port: u16,
        _now: Instant,
    ) -> Option<u32> {
        self.linux.find_owner(transport, ip, port).map(|(pid, _)| pid)
    }

    #[cfg(all(
        test,
        not(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "linux",
            target_os = "android",
            target_os = "windows",
        ))
    ))]
    fn find_owner_pid(
        &mut self,
        _transport: Transport,
        _ip: IpAddr,
        _port: u16,
        _now: Instant,
    ) -> Option<u32> {
        None
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "linux",
        target_os = "android",
        target_os = "windows",
    )))]
    fn find_local(
        &mut self,
        _transport: Transport,
        _ip: IpAddr,
        _port: u16,
        _now: Instant,
    ) -> Option<Program> {
        None
    }

    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "windows"))]
    fn lookup_table(
        &mut self,
        transport: Transport,
        ip: IpAddr,
        port: u16,
        now: Instant,
    ) -> Option<SockOwner> {
        self.lookup_tables(&[Some((transport, ip, port))], now).pop().flatten()
    }

    /// 先在手里的表里找，还有没找到的，就重新要一份再找。
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "windows"))]
    fn lookup_tables(&mut self, asks: &[Ask], now: Instant) -> Vec<Option<SockOwner>> {
        let mut found = vec![None; asks.len()];
        for transport in [Transport::Tcp, Transport::Udp] {
            let snap = match transport {
                Transport::Tcp => &mut self.tcp_table,
                Transport::Udp => &mut self.udp_table,
            };
            // 回的是还有没有没找到的。
            let mut look = |snap: &mut TableSnap| {
                let mut missing = false;
                for (found, ask) in found.iter_mut().zip(asks) {
                    if let Some((_, ip, port)) = ask.filter(|a| a.0 == transport)
                        && found.is_none()
                    {
                        *found = take_match(&mut snap.entries, transport, ip, port);
                        missing |= found.is_none();
                    }
                }
                missing
            };
            if snap.at.is_none_or(|at| now.duration_since(at) >= TABLE_TTL) {
                snap.entries.clear();
            }
            if !look(snap) {
                continue;
            }
            let (rows, complete) = platform_list(transport);
            snap.entries.clear();
            snap.entries.extend(
                rows.into_iter().take(MAX_SOCKETS).map(|(ip, port, owner)| ((ip, port), owner)),
            );
            snap.at = Some(now);
            let missing = look(snap);
            // macOS 非管理员下若本进程恰好占了一半以上套接字，仍可能漏掉别的同用户进程，补扫一次。
            #[cfg(target_os = "macos")]
            if missing && !complete {
                for (ip, port, owner) in mac::list_sockets_proc(transport) {
                    if snap.entries.len() >= MAX_SOCKETS {
                        break;
                    }
                    snap.entries.entry((ip, port)).or_insert(owner);
                }
                look(snap);
            }
            let _ = (missing, complete);
        }
        found
    }

    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "windows"))]
    fn find_locals(&mut self, asks: &[Ask], now: Instant) -> Vec<Option<Program>> {
        let owners = self.lookup_tables(asks, now);
        let program = |o: Option<SockOwner>| o.and_then(|o| self.resolve_pid(o.pid, o.uid, now));
        owners.into_iter().map(program).collect()
    }

    /// 别的系统上一条条问就很快。
    #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "windows")))]
    fn find_locals(&mut self, asks: &[Ask], now: Instant) -> Vec<Option<Program>> {
        let one = |ask: &Ask| ask.and_then(|(how, ip, port)| self.find_local(how, ip, port, now));
        asks.iter().map(one).collect()
    }

    fn resolve_pid(&mut self, pid: u32, hint_uid: Option<u32>, now: Instant) -> Option<Program> {
        if let Some(entry) = self.pids.get(&pid)
            && now.duration_since(entry.at) < PID_TTL
        {
            return Some(entry.program.clone());
        }
        let fresh = platform_proc(pid, hint_uid)?;
        if let Some(prev) = self.pids.get_mut(&pid)
            && prev.start_time.is_some()
            && prev.start_time == fresh.start_time
        {
            prev.at = now;
            return Some(prev.program.clone());
        }
        if self.pids.len() >= MAX_PIDS {
            self.pids.retain(|_, v| now.duration_since(v.at) < PID_TTL);
            if self.pids.len() >= MAX_PIDS {
                self.pids.clear();
            }
        }
        let out = fresh.program.clone();
        self.pids.insert(
            pid,
            CachedPid { program: fresh.program, start_time: fresh.start_time, at: now },
        );
        Some(out)
    }
}

/// 命中后立即从快照取走，防止刚关闭或短时间复用的端口错认成旧程序，
/// 同时同一批几百条不同新连接仍然只拉一次表。
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "windows"))]
fn take_match(
    map: &mut HashMap<(IpAddr, u16), SockOwner>,
    transport: Transport,
    ip: IpAddr,
    port: u16,
) -> Option<SockOwner> {
    if let Some(hit) = map.remove(&(ip, port)) {
        return Some(hit);
    }
    if transport != Transport::Udp {
        return None;
    }
    let same_any = match ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    if let Some(hit) = map.remove(&(same_any, port)) {
        return Some(hit);
    }
    if ip.is_ipv4() {
        return map.remove(&(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port));
    }
    None
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn platform_list(transport: Transport) -> (Vec<(IpAddr, u16, SockOwner)>, bool) {
    mac::list_sockets(transport)
}

#[cfg(target_os = "windows")]
fn platform_list(transport: Transport) -> (Vec<(IpAddr, u16, SockOwner)>, bool) {
    (windows::list_sockets(transport), true)
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn platform_proc(pid: u32, hint_uid: Option<u32>) -> Option<ProcInfo> {
    mac::process_info(pid, hint_uid)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn platform_proc(pid: u32, hint_uid: Option<u32>) -> Option<ProcInfo> {
    linux::process_info(pid, hint_uid)
}

#[cfg(target_os = "windows")]
fn platform_proc(pid: u32, hint_uid: Option<u32>) -> Option<ProcInfo> {
    windows::process_info(pid, hint_uid)
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "linux",
    target_os = "android",
    target_os = "windows",
)))]
fn platform_proc(_pid: u32, _hint_uid: Option<u32>) -> Option<ProcInfo> {
    None
}

/// 把 `::ffff:a.b.c.d` 归一成 `a.b.c.d`，让 IPv4/IPv6 双栈套接字总能对上。
pub(crate) fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
    }
}

/// 当前进程占用的内存（字节）。
pub(crate) fn memory() -> u64 {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        mac::memory()
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux::memory()
    }
    #[cfg(target_os = "windows")]
    {
        windows::memory()
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "linux",
        target_os = "android",
        target_os = "windows",
    )))]
    {
        0
    }
}
