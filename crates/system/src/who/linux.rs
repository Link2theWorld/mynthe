//! Linux / Android 上通过 `NETLINK_SOCK_DIAG` 查套接字 inode，再在 `/proc` 里找程序。
//!
//! 管：向内核发 `SOCK_DIAG_BY_FAMILY` 查询（失败时退回 `/proc/net/*`），
//! 缓存 `inode -> pid` 并扫描 `/proc/<pid>/fd`，读取 `/proc/<pid>/exe` 和启动时间。
//! 不管：报文拼装和文本解析（在 `who/linux_parse.rs`）、对外缓存接口（在 `who/mod.rs`）。

// 理由：必须调用 `AF_NETLINK` 的 `socket`/`setsockopt`/`sendto`/`recv` 系统接口。
#![allow(unsafe_code)]

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

use model::{Program, Transport};

use super::linux_parse::{
    ACTIVE_TCP_STATES, AF_INET, AF_INET6, ALL_UDP_STATES, DiagOutcome, IPPROTO_TCP, IPPROTO_UDP,
    LinuxEntry, build_exact_req, build_plain_dump_req, build_port_dump_req, parse_diag_reply,
    parse_proc_net, parse_proc_stat_start, parse_socket_inode, parse_statm_rss,
};
use super::{MAX_SOCKETS, ProcInfo};

/// `<linux/netlink.h>`：`NETLINK_SOCK_DIAG` 协议号。
const NETLINK_SOCK_DIAG: libc::c_int = 4;
/// `inode -> pid` 缓存上限与过期时间。
const MAX_INODES: usize = 8192;
const INODE_TTL: Duration = Duration::from_secs(1);

/// Linux 侧持久状态：复用的 netlink 套接字与 `inode -> pid` 缓存。
#[derive(Default)]
pub(crate) struct LinuxState {
    sock: Option<OwnedFd>,
    diag_disabled: bool,
    seq: u32,
    inodes: HashMap<u64, (u32, Instant)>,
}

impl LinuxState {
    /// 查询某个本机地址和端口属于哪个 `(pid, uid)`。
    pub(crate) fn find_owner(
        &mut self,
        transport: Transport,
        ip: IpAddr,
        port: u16,
    ) -> Option<(u32, u32)> {
        let (inode, uid) = self.find_inode(transport, ip, port)?;
        let pid = self.inode_to_pid(inode)?;
        Some((pid, uid))
    }

    fn find_inode(&mut self, transport: Transport, ip: IpAddr, port: u16) -> Option<(u64, u32)> {
        if !self.diag_disabled {
            match self.query_diag(transport, ip, port) {
                Ok(found) => return found,
                Err(DiagErr::Unavailable) => self.diag_disabled = true,
                Err(DiagErr::Transient) => self.sock = None,
            }
        }
        query_proc_net(transport, ip, port)
    }

    fn query_diag(
        &mut self,
        transport: Transport,
        ip: IpAddr,
        port: u16,
    ) -> Result<Option<(u64, u32)>, DiagErr> {
        let proto = match transport {
            Transport::Tcp => IPPROTO_TCP,
            Transport::Udp => IPPROTO_UDP,
        };
        if transport == Transport::Udp
            && let Some(hit) = self.try_exact_udp(ip, port)?
        {
            return Ok(Some(hit));
        }
        // TCP（未知对端地址端口）和已连接的 UDP 走按源端口过滤的 `NLM_F_DUMP`。
        let states = if transport == Transport::Tcp { ACTIVE_TCP_STATES } else { ALL_UDP_STATES };
        let families: &[u8] = match ip {
            IpAddr::V4(_) => &[AF_INET, AF_INET6],
            IpAddr::V6(_) => &[AF_INET6],
        };
        for &family in families {
            let entries =
                self.dump_by_port(family, proto, states, port, transport == Transport::Tcp)?;
            if let Some(found) = match_entries(&entries, transport, ip, port) {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    fn try_exact_udp(&mut self, ip: IpAddr, port: u16) -> Result<Option<(u64, u32)>, DiagErr> {
        // 先按本机地址查，查不到再按同族通配地址和双栈 `::` 查。
        let probes: Vec<(u8, IpAddr)> = match ip {
            IpAddr::V4(v4) => vec![
                (AF_INET, IpAddr::V4(v4)),
                (AF_INET, IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                (AF_INET6, IpAddr::V6(v4.to_ipv6_mapped())),
                (AF_INET6, IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            ],
            IpAddr::V6(v6) => {
                vec![(AF_INET6, IpAddr::V6(v6)), (AF_INET6, IpAddr::V6(Ipv6Addr::UNSPECIFIED))]
            }
        };
        for (family, probe_ip) in probes {
            let seq = self.next_seq();
            let req = build_exact_req(family, IPPROTO_UDP, probe_ip, port, seq);
            let mut entries = Vec::new();
            match self.exchange(&req, family, false, false, &mut entries) {
                Ok(()) => {
                    if let Some(e) = entries.first() {
                        return Ok(Some((e.inode, e.uid)));
                    }
                }
                Err(DiagErr::Transient) => return Err(DiagErr::Transient),
                Err(DiagErr::Unavailable) => return Err(DiagErr::Unavailable),
            }
        }
        Ok(None)
    }

    fn dump_by_port(
        &mut self,
        family: u8,
        proto: u8,
        states: u32,
        port: u16,
        tcp: bool,
    ) -> Result<Vec<LinuxEntry>, DiagErr> {
        let seq = self.next_seq();
        let req = build_port_dump_req(family, proto, states, port, seq);
        let mut entries = Vec::new();
        match self.exchange(&req, family, tcp, true, &mut entries) {
            Ok(()) => Ok(entries),
            Err(DiagErr::Transient) => {
                // 个别旧内核可能拒绝字节码，退回普通 dump 再由本机过滤。
                let seq2 = self.next_seq();
                let plain = build_plain_dump_req(family, proto, states, seq2);
                entries.clear();
                self.exchange(&plain, family, tcp, true, &mut entries)?;
                Ok(entries)
            }
            Err(DiagErr::Unavailable) => Err(DiagErr::Unavailable),
        }
    }

    fn exchange(
        &mut self,
        req: &[u8],
        family: u8,
        tcp: bool,
        multipart: bool,
        out: &mut Vec<LinuxEntry>,
    ) -> Result<(), DiagErr> {
        let fd = self.ensure_socket()?.as_raw_fd();
        send_nl(fd, req)?;
        let mut buf = vec![0u8; 32768];
        for _ in 0..256 {
            let n = recv_nl(fd, &mut buf)?;
            let slice = buf.get(..n).unwrap_or(&[]);
            match parse_diag_reply(slice, tcp, out, MAX_SOCKETS) {
                DiagOutcome::Done => return Ok(()),
                DiagOutcome::Error(err) => {
                    // `-ENOENT` 查无此套接字，`-EAFNOSUPPORT` 该协议族未启用，均按空结果处理。
                    if matches!(-err, libc::ENOENT | libc::EAFNOSUPPORT) {
                        return Ok(());
                    }
                    if matches!(
                        -err,
                        libc::EOPNOTSUPP | libc::EPROTONOSUPPORT | libc::EPERM | libc::EACCES
                    ) {
                        // 仅 IPv6 诊断模块未加载时跳过 IPv6，不关停 IPv4 的 netlink 查询。
                        if family == AF_INET6
                            && matches!(-err, libc::EOPNOTSUPP | libc::EPROTONOSUPPORT)
                        {
                            return Ok(());
                        }
                        return Err(DiagErr::Unavailable);
                    }
                    return Err(DiagErr::Transient);
                }
                DiagOutcome::More => {
                    if !multipart {
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }

    fn ensure_socket(&mut self) -> Result<&OwnedFd, DiagErr> {
        if self.sock.is_none() {
            self.sock = Some(open_diag_socket()?);
        }
        self.sock.as_ref().ok_or(DiagErr::Unavailable)
    }

    fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1).max(1);
        self.seq
    }

    fn inode_to_pid(&mut self, inode: u64) -> Option<u32> {
        let now = Instant::now();
        // `inet_diag` 刚确认该套接字和 inode 仍活跃，1 秒内直接复用缓存免得重扫 `/proc/<pid>/fd`。
        if let Some(&(pid, at)) = self.inodes.get(&inode)
            && now.duration_since(at) < INODE_TTL
        {
            return Some(pid);
        }
        self.scan_proc_inodes(inode, now)
    }

    fn scan_proc_inodes(&mut self, target: u64, now: Instant) -> Option<u32> {
        if self.inodes.len() >= MAX_INODES {
            self.inodes.retain(|_, (_, at)| now.duration_since(*at) < INODE_TTL);
            if self.inodes.len() >= MAX_INODES {
                self.inodes.clear();
            }
        }
        let entries = fs::read_dir("/proc").ok()?;
        let mut found = None;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            let fd_dir = format!("/proc/{pid}/fd");
            let Ok(fds) = fs::read_dir(fd_dir) else {
                continue;
            };
            for fd in fds.flatten() {
                let Ok(link) = fs::read_link(fd.path()) else {
                    continue;
                };
                let Some(ino) = link.to_str().and_then(parse_socket_inode) else {
                    continue;
                };
                if self.inodes.len() < MAX_INODES {
                    self.inodes.insert(ino, (pid, now));
                }
                if ino == target {
                    found = Some(pid);
                }
            }
            if found.is_some() {
                return found;
            }
        }
        found
    }
}

enum DiagErr {
    Unavailable,
    Transient,
}

/// 读取进程路径与启动时间（`/proc/<pid>/exe` 和 `/proc/<pid>/stat`）。
pub(crate) fn process_info(pid: u32, uid: Option<u32>) -> Option<ProcInfo> {
    let exe = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let path = exe.to_string_lossy();
    let clean = path.strip_suffix(" (deleted)").unwrap_or(&path);
    if clean.is_empty() {
        return None;
    }
    let start_time = fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|text| parse_proc_stat_start(&text));
    Some(ProcInfo { program: Program { path: Arc::from(clean), user: uid }, start_time })
}

fn query_proc_net(transport: Transport, ip: IpAddr, port: u16) -> Option<(u64, u32)> {
    let tcp = transport == Transport::Tcp;
    let files: &[(&str, bool)] = match (tcp, ip) {
        (true, IpAddr::V4(_)) => &[("/proc/net/tcp", false), ("/proc/net/tcp6", true)],
        (true, IpAddr::V6(_)) => &[("/proc/net/tcp6", true)],
        (false, IpAddr::V4(_)) => &[("/proc/net/udp", false), ("/proc/net/udp6", true)],
        (false, IpAddr::V6(_)) => &[("/proc/net/udp6", true)],
    };
    let mut entries = Vec::new();
    for &(path, v6) in files {
        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        entries.clear();
        parse_proc_net(&text, v6, tcp, &mut entries, MAX_SOCKETS);
        if let Some(hit) = match_entries(&entries, transport, ip, port) {
            return Some(hit);
        }
    }
    None
}

fn match_entries(
    entries: &[LinuxEntry],
    transport: Transport,
    ip: IpAddr,
    port: u16,
) -> Option<(u64, u32)> {
    if let Some(e) = entries.iter().find(|e| e.local_port == port && e.local_ip == ip) {
        return Some((e.inode, e.uid));
    }
    if transport != Transport::Udp {
        return None;
    }
    let any_same = match ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    if let Some(e) = entries.iter().find(|e| e.local_port == port && e.local_ip == any_same) {
        return Some((e.inode, e.uid));
    }
    if ip.is_ipv4() {
        let any6 = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        if let Some(e) = entries.iter().find(|e| e.local_port == port && e.local_ip == any6) {
            return Some((e.inode, e.uid));
        }
    }
    None
}

fn open_diag_socket() -> Result<OwnedFd, DiagErr> {
    // SAFETY: 仅传入常量参数创建内核 netlink 套接字，返回值负值立即转错误，正值交给 `OwnedFd` 管理。
    let raw = unsafe {
        libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, NETLINK_SOCK_DIAG)
    };
    if raw < 0 {
        return Err(DiagErr::Unavailable);
    }
    // SAFETY: `raw` 是上面刚创建且有效的独立文件描述符，交由 `OwnedFd` 独占关闭。
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let tv = libc::timeval { tv_sec: 1, tv_usec: 0 };
    // SAFETY: `tv` 在栈上对齐且有效，大小与 `timeval` 匹配。
    let _ = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const tv).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    Ok(fd)
}

fn send_nl(fd: libc::c_int, req: &[u8]) -> Result<(), DiagErr> {
    // SAFETY: `sockaddr_nl` 全零有效，再填入 `AF_NETLINK` 发往内核（`nl_pid = 0`）。
    let mut dst: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    dst.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: `req` 与 `dst` 在调用期间有效且长度与对应指针一致。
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
    if sent < 0 { Err(DiagErr::Transient) } else { Ok(()) }
}

fn recv_nl(fd: libc::c_int, buf: &mut [u8]) -> Result<usize, DiagErr> {
    // SAFETY: `buf` 是已初始化的可写字节切片，长度与指针一致。
    let got = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
    usize::try_from(got).map_err(|_| DiagErr::Transient)
}

/// 当前进程的常驻内存（字节），读 `/proc/self/statm` 的第 2 栏乘以系统页大小。
pub(crate) fn memory() -> u64 {
    // SAFETY: `sysconf(_SC_PAGESIZE)` 无额外前提条件。
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let Ok(page) = u64::try_from(page) else {
        return 0;
    };
    let Ok(text) = fs::read_to_string("/proc/self/statm") else {
        return 0;
    };
    parse_statm_rss(&text, page)
}
