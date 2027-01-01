//! macOS / iOS 上列出套接字归属和查询进程路径。
//!
//! 管：在 macOS 上通过 `sysctlbyname("net.inet.{tcp,udp}.pcblist_n")` 列出全部套接字，
//! 用 `proc_pidpath` 取可执行文件路径、用 `proc_pidinfo(PROC_PIDTBSDINFO)` 取用户编号与启动时间；
//! iOS 沙盒不允许查别的程序，直接给空的。
//! 不管：字节解析（在 `who/mac_parse.rs`）和缓存策略（在 `who/mod.rs`）。

// 理由：必须调用 XNU 的 `sysctlbyname`、`proc_pidpath`、`proc_pidinfo` 系统接口。
#![allow(unsafe_code)]

#[cfg(target_os = "macos")]
use std::ffi::CStr;
#[cfg(target_os = "macos")]
use std::mem::{MaybeUninit, size_of};
#[cfg(target_os = "macos")]
use std::sync::Arc;

#[cfg(target_os = "macos")]
use model::Program;
use model::Transport;

#[cfg(target_os = "macos")]
use super::MAX_SOCKETS;
#[cfg(target_os = "macos")]
use super::mac_parse::{MacEntry, parse_pcblist_n, parse_socket_fdinfo};
use super::{ProcInfo, SockOwner};

/// `sysctl` 返回缓冲上限，防止异常内核返回把内存撑爆。
#[cfg(target_os = "macos")]
const MAX_SYSCTL_BYTES: usize = 32 << 20;
/// `libproc.h` 常量：列全部进程、查套接字 fd 详情、`socket_fdinfo` 字节长度。
#[cfg(target_os = "macos")]
const PROC_ALL_PIDS: u32 = 1;
#[cfg(target_os = "macos")]
const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
#[cfg(target_os = "macos")]
const SOCKET_FDINFO_LEN: usize = 792;

/// 列出 macOS 上 TCP 或 UDP 的活跃套接字归属。
///
/// 优先走单次 `sysctlbyname("...pcblist_n")`（管理员权限下能看到所有用户且快近 10 倍）；
/// 在新版 macOS 非管理员下内核会过滤掉别的进程的记录，此时自动补扫 `proc_listpids + proc_pidfdinfo`。
#[cfg(target_os = "macos")]
pub(crate) fn list_sockets(
    transport: Transport,
) -> (Vec<(std::net::IpAddr, u16, SockOwner)>, bool) {
    let name = match transport {
        Transport::Tcp => c"net.inet.tcp.pcblist_n",
        Transport::Udp => c"net.inet.udp.pcblist_n",
    };
    let mut out = Vec::new();
    let (filtered, complete_pcb);
    if let Some(bytes) = sysctl_bytes(name) {
        let mut parsed: Vec<MacEntry> = Vec::new();
        let stats = parse_pcblist_n(&bytes, transport == Transport::Tcp, &mut parsed, MAX_SOCKETS);
        filtered = stats.declared > 0 && stats.seen_sockets.saturating_mul(2) < stats.declared;
        // SAFETY: `geteuid` 无参数、无前置条件。
        let is_root = unsafe { libc::geteuid() } == 0;
        complete_pcb = is_root && !filtered;
        out.extend(
            parsed
                .into_iter()
                .map(|e| (e.local_ip, e.local_port, SockOwner { pid: e.pid, uid: Some(e.uid) })),
        );
    } else {
        filtered = true;
        complete_pcb = false;
    }
    if filtered {
        let mut via_proc = list_sockets_proc(transport);
        via_proc.extend(out);
        return (via_proc, true);
    }
    (out, complete_pcb)
}

/// 在非管理员且 `pcblist_n` 漏掉别的进程时用的退路：`proc_listpids + proc_pidfdinfo`。
#[cfg(target_os = "macos")]
pub(crate) fn list_sockets_proc(transport: Transport) -> Vec<(std::net::IpAddr, u16, SockOwner)> {
    let tcp = transport == Transport::Tcp;
    let pids = list_all_pids();
    let mut out = Vec::new();
    let mut fds = Vec::new();
    let mut sock_buf = [0u8; SOCKET_FDINFO_LEN];

    for pid in pids {
        if out.len() >= MAX_SOCKETS {
            break;
        }
        let Ok(pid_u32) = u32::try_from(pid) else {
            continue;
        };
        if pid_u32 == 0 || !list_pid_fds(pid, &mut fds) {
            continue;
        }
        let mut uid_cache: Option<Option<u32>> = None;
        for fd in &fds {
            if out.len() >= MAX_SOCKETS {
                break;
            }
            if fd.proc_fdtype != libc::PROX_FDTYPE_SOCKET as u32 {
                continue;
            }
            // SAFETY: `sock_buf` 在栈上已初始化 792 字节，与 `PROC_PIDFDSOCKETINFO` 结构体大小一致。
            let got = unsafe {
                libc::proc_pidfdinfo(
                    pid,
                    fd.proc_fd,
                    PROC_PIDFDSOCKETINFO,
                    sock_buf.as_mut_ptr().cast(),
                    SOCKET_FDINFO_LEN as libc::c_int,
                )
            };
            let Ok(used) = usize::try_from(got) else {
                continue;
            };
            let used = used.min(sock_buf.len());
            if let Some((ip, port)) = parse_socket_fdinfo(sock_buf.get(..used).unwrap_or(&[]), tcp)
            {
                let uid = *uid_cache.get_or_insert_with(|| proc_bsd_meta(pid).0);
                out.push((ip, port, SockOwner { pid: pid_u32, uid }));
            }
        }
    }
    out
}

#[cfg(target_os = "macos")]
fn list_all_pids() -> Vec<libc::c_int> {
    // SAFETY: 空指针查询进程表字节长度，无额外前提。
    let need = unsafe { libc::proc_listpids(PROC_ALL_PIDS, 0, std::ptr::null_mut(), 0) };
    let Ok(bytes) = usize::try_from(need) else {
        return Vec::new();
    };
    let cap = (bytes / size_of::<libc::c_int>()).saturating_add(64).min(16_384);
    let mut pids = vec![0 as libc::c_int; cap];
    let byte_cap = libc::c_int::try_from(pids.len() * size_of::<libc::c_int>()).unwrap_or(0);
    // SAFETY: `pids` 已初始化 `byte_cap` 字节，指针在调用期间有效。
    let got = unsafe { libc::proc_listpids(PROC_ALL_PIDS, 0, pids.as_mut_ptr().cast(), byte_cap) };
    let count = usize::try_from(got).unwrap_or(0) / size_of::<libc::c_int>();
    pids.truncate(count.min(pids.len()));
    pids
}

#[cfg(target_os = "macos")]
fn list_pid_fds(pid: libc::c_int, buf: &mut Vec<libc::proc_fdinfo>) -> bool {
    let elem = size_of::<libc::proc_fdinfo>();
    // SAFETY: 空指针查询该进程的文件描述符表字节数。
    let need =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    let Ok(bytes) = usize::try_from(need) else {
        return false;
    };
    if bytes == 0 {
        return false;
    }
    let cap = (bytes / elem).saturating_add(16).min(8192);
    buf.resize(cap, libc::proc_fdinfo { proc_fd: 0, proc_fdtype: 0 });
    let byte_cap = libc::c_int::try_from(buf.len() * elem).unwrap_or(0);
    // SAFETY: `buf` 已初始化 `byte_cap` 字节，指针在调用期间有效。
    let got = unsafe {
        libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, buf.as_mut_ptr().cast(), byte_cap)
    };
    let count = usize::try_from(got).unwrap_or(0) / elem;
    buf.truncate(count.min(buf.len()));
    !buf.is_empty()
}

/// iOS 没有 `libproc` 进程查询权限，返回空表。
#[cfg(not(target_os = "macos"))]
pub(crate) fn list_sockets(
    _transport: Transport,
) -> (Vec<(std::net::IpAddr, u16, SockOwner)>, bool) {
    (Vec::new(), true)
}

/// 查询进程的完整路径、用户编号和启动时间（用于防进程号重用）。
#[cfg(target_os = "macos")]
pub(crate) fn process_info(pid: u32, hint_uid: Option<u32>) -> Option<ProcInfo> {
    let pid_i32 = libc::c_int::try_from(pid).ok()?;
    let path = proc_path(pid_i32)?;
    let (bsd_uid, start_time) = proc_bsd_meta(pid_i32);
    let user = bsd_uid.or(hint_uid);
    Some(ProcInfo { program: Program { path: Arc::from(path), user }, start_time })
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn process_info(_pid: u32, _hint_uid: Option<u32>) -> Option<ProcInfo> {
    None
}

/// 调用 `sysctlbyname` 把变长内核输出读入 `Vec<u8>`。
#[cfg(target_os = "macos")]
pub(crate) fn sysctl_bytes(name: &CStr) -> Option<Vec<u8>> {
    // 套接字数量随时波动，先查长度再多留 1/4 余量，不够最多重试 4 次。
    for _ in 0..4 {
        let mut len: libc::size_t = 0;
        // SAFETY: `name` 是有效的 NUL 结尾 C 字符串，`oldp` 为空指针仅用于查询所需字节数，
        // `len` 在栈上有效且对齐。
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || len == 0 || len > MAX_SYSCTL_BYTES {
            return None;
        }
        let alloc = len.saturating_add(len / 4).clamp(len, MAX_SYSCTL_BYTES);
        let mut buf = vec![0u8; alloc];
        let mut out_len = alloc;
        // SAFETY: `buf` 已分配并初始化 `alloc` 字节，`out_len` 传入其容量并在返回后标明写入长度，
        // 指针在调用期间保持有效。
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                buf.as_mut_ptr().cast(),
                &mut out_len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 {
            let final_len = out_len.min(buf.len());
            buf.truncate(final_len);
            return Some(buf);
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOMEM) {
            return None;
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn proc_path(pid: libc::c_int) -> Option<String> {
    let cap = usize::try_from(libc::PROC_PIDPATHINFO_MAXSIZE).ok()?;
    let mut buf = vec![0u8; cap];
    let buf_len = u32::try_from(buf.len()).ok()?;
    // SAFETY: `buf` 指向已分配的 `buf_len` 字节可写内存，整个调用期间有效。
    let written = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf_len) };
    if written <= 0 {
        return None;
    }
    let len = usize::try_from(written).ok()?.min(buf.len());
    let slice = buf.get(..len)?;
    // `proc_pidpath` 返回不含末尾 NUL 的长度，但也防备里面带 NUL。
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let text = std::str::from_utf8(slice.get(..end)?).ok()?;
    (!text.is_empty()).then(|| text.to_owned())
}

#[cfg(target_os = "macos")]
fn proc_bsd_meta(pid: libc::c_int) -> (Option<u32>, Option<u64>) {
    let mut info = MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let expected = libc::c_int::try_from(size_of::<libc::proc_bsdinfo>()).unwrap_or(0);
    if expected <= 0 {
        return (None, None);
    }
    // SAFETY: `info` 指向栈上对齐的 `proc_bsdinfo` 空间，大小为 `expected`；
    // 只有返回值等于 `expected` 时才认为结构体已被内核完整写入。
    let got = unsafe {
        libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, info.as_mut_ptr().cast(), expected)
    };
    if got != expected {
        return (None, None);
    }
    // SAFETY: 内核已按 `expected` 字节完整填充 `proc_bsdinfo`。
    let info = unsafe { info.assume_init() };
    let start =
        info.pbi_start_tvsec.saturating_mul(1_000_000).saturating_add(info.pbi_start_tvusec);
    (Some(info.pbi_uid), Some(start))
}

/// 当前进程占用的物理内存（字节），与 macOS 活动监视器口径一致（`ri_phys_footprint`）。
#[cfg(target_os = "macos")]
pub(crate) fn memory() -> u64 {
    let mut info = MaybeUninit::<libc::rusage_info_v2>::zeroed();
    // SAFETY: `getpid` 无前提条件；`info` 在栈上有效且与 `RUSAGE_INFO_V2` 布局匹配，
    // 只有 `proc_pid_rusage` 返回 0 时才认为已被内核完整写入。
    let rc = unsafe {
        libc::proc_pid_rusage(libc::getpid(), libc::RUSAGE_INFO_V2, info.as_mut_ptr().cast())
    };
    if rc != 0 {
        return 0;
    }
    // SAFETY: 内核已按 `rusage_info_v2` 完整写入 `info`。
    unsafe { info.assume_init() }.ri_phys_footprint
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn memory() -> u64 {
    0
}
