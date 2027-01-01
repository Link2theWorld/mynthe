//! Windows 上列出套接字归属和查询进程完整路径。
//!
//! 管：调用 `GetExtendedTcpTable`、`GetExtendedUdpTable` 取得套接字与进程号，
//! 再用 `OpenProcess` + `QueryFullProcessImageNameW` + `GetProcessTimes` 查路径与启动时间。
//! 不管：字节表解析（在 `who/windows_parse.rs`）和缓存策略（在 `who/mod.rs`）。

// 理由：必须调用 Win32 IP Helper 和进程查询接口。
#![allow(unsafe_code)]

use std::net::IpAddr;
use std::sync::Arc;

use model::{Program, Transport};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, FILETIME, HANDLE, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW,
};

use super::windows_parse::{WinEntry, parse_tcp4, parse_tcp6, parse_udp4, parse_udp6};
use super::{MAX_SOCKETS, ProcInfo, SockOwner};

/// 单张表缓冲上限，避免异常返回占满内存。
const MAX_TABLE_BYTES: usize = 32 << 20;
/// Windows 长路径上限（UTF-16 码元）。
const MAX_PATH_CHARS: usize = 32768;

/// 列出 Windows 上 TCP 或 UDP（同时含 IPv4 与 IPv6）的活跃套接字归属。
pub(crate) fn list_sockets(transport: Transport) -> Vec<(IpAddr, u16, SockOwner)> {
    let mut parsed: Vec<WinEntry> = Vec::new();
    match transport {
        Transport::Tcp => {
            if let Some(buf) = fetch_tcp_table(u32::from(AF_INET)) {
                parse_tcp4(&buf, &mut parsed, MAX_SOCKETS);
            }
            if let Some(buf) = fetch_tcp_table(u32::from(AF_INET6)) {
                parse_tcp6(&buf, &mut parsed, MAX_SOCKETS);
            }
        }
        Transport::Udp => {
            if let Some(buf) = fetch_udp_table(u32::from(AF_INET)) {
                parse_udp4(&buf, &mut parsed, MAX_SOCKETS);
            }
            if let Some(buf) = fetch_udp_table(u32::from(AF_INET6)) {
                parse_udp6(&buf, &mut parsed, MAX_SOCKETS);
            }
        }
    }
    parsed
        .into_iter()
        .map(|e| (e.local_ip, e.local_port, SockOwner { pid: e.pid, uid: None }))
        .collect()
}

/// 用进程号查完整路径与启动时间。Windows 没有用户编号，给 `None`。
pub(crate) fn process_info(pid: u32, _hint_uid: Option<u32>) -> Option<ProcInfo> {
    if pid == 0 {
        return None;
    }
    let handle = OwnedHandle::open(pid)?;
    let path = query_image_path(handle.raw)?;
    let start_time = query_creation_time(handle.raw);
    Some(ProcInfo { program: Program { path: Arc::from(path), user: None }, start_time })
}

struct OwnedHandle {
    raw: HANDLE,
}

impl OwnedHandle {
    fn open(pid: u32) -> Option<Self> {
        // SAFETY: `OpenProcess` 仅接收值参数，失败时返回空指针。
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if raw.is_null() { None } else { Some(Self { raw }) }
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: `raw` 是 `OpenProcess` 返回的有效非空句柄，此处仅关闭一次。
        unsafe {
            CloseHandle(self.raw);
        }
    }
}

fn fetch_tcp_table(family: u32) -> Option<Vec<u8>> {
    let mut size: u32 = 0;
    let mut buf: Vec<u8> = Vec::new();
    for _ in 0..4 {
        let ptr = if buf.is_empty() { std::ptr::null_mut() } else { buf.as_mut_ptr().cast() };
        // SAFETY: `ptr` 要么为空（首次查长度），要么指向 `buf` 内已初始化的 `size` 字节；
        // `size` 是栈上有效且对齐的 `u32`。
        let rc =
            unsafe { GetExtendedTcpTable(ptr, &mut size, 0, family, TCP_TABLE_OWNER_PID_ALL, 0) };
        if rc == NO_ERROR && !buf.is_empty() {
            let final_len = (size as usize).min(buf.len());
            buf.truncate(final_len);
            return Some(buf);
        }
        if rc != ERROR_INSUFFICIENT_BUFFER || size == 0 || (size as usize) > MAX_TABLE_BYTES {
            return None;
        }
        let alloc = (size as usize).saturating_add(size as usize / 4).min(MAX_TABLE_BYTES);
        buf.resize(alloc, 0);
        size = u32::try_from(buf.len()).ok()?;
    }
    None
}

fn fetch_udp_table(family: u32) -> Option<Vec<u8>> {
    let mut size: u32 = 0;
    let mut buf: Vec<u8> = Vec::new();
    for _ in 0..4 {
        let ptr = if buf.is_empty() { std::ptr::null_mut() } else { buf.as_mut_ptr().cast() };
        // SAFETY: `ptr` 要么为空（首次查长度），要么指向 `buf` 内已初始化的 `size` 字节；
        // `size` 是栈上有效且对齐的 `u32`。
        let rc = unsafe { GetExtendedUdpTable(ptr, &mut size, 0, family, UDP_TABLE_OWNER_PID, 0) };
        if rc == NO_ERROR && !buf.is_empty() {
            let final_len = (size as usize).min(buf.len());
            buf.truncate(final_len);
            return Some(buf);
        }
        if rc != ERROR_INSUFFICIENT_BUFFER || size == 0 || (size as usize) > MAX_TABLE_BYTES {
            return None;
        }
        let alloc = (size as usize).saturating_add(size as usize / 4).min(MAX_TABLE_BYTES);
        buf.resize(alloc, 0);
        size = u32::try_from(buf.len()).ok()?;
    }
    None
}

fn query_image_path(handle: HANDLE) -> Option<String> {
    let mut cap = 512usize;
    while cap <= MAX_PATH_CHARS {
        let mut buf = vec![0u16; cap];
        let mut len = u32::try_from(buf.len()).ok()?;
        // SAFETY: `handle` 为有效进程句柄，`buf` 为已初始化的 `len` 个 `u16`，调用期间有效。
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
        if ok != 0 {
            let used = (len as usize).min(buf.len());
            let text = String::from_utf16_lossy(buf.get(..used)?);
            return (!text.is_empty()).then_some(text);
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32)
        {
            return None;
        }
        cap = cap.saturating_mul(2);
    }
    None
}

fn query_creation_time(handle: HANDLE) -> Option<u64> {
    let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut creation, mut exit, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: `handle` 为有效进程句柄，四个 `FILETIME` 都在栈上对齐有效。
    let ok = unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
    if ok == 0 {
        return None;
    }
    Some((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
}

/// 当前进程占用的内存（字节），通过 `GetProcessMemoryInfo` 读取私有内存（为空时回退工作集）。
pub(crate) fn memory() -> u64 {
    let mut counters = std::mem::MaybeUninit::<PROCESS_MEMORY_COUNTERS_EX>::zeroed();
    let Ok(cb) = u32::try_from(std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>()) else {
        return 0;
    };
    // SAFETY: `GetCurrentProcess` 返回伪句柄无需关闭；`counters` 大小为 `cb` 且在栈上对齐有效，
    // 只有 `GetProcessMemoryInfo` 返回非零时才读取结构体内容。
    let ok = unsafe {
        (*counters.as_mut_ptr()).cb = cb;
        GetProcessMemoryInfo(GetCurrentProcess(), counters.as_mut_ptr().cast(), cb)
    };
    if ok == 0 {
        return 0;
    }
    // SAFETY: `GetProcessMemoryInfo` 已成功写入 `PROCESS_MEMORY_COUNTERS_EX`。
    let counters = unsafe { counters.assume_init() };
    let bytes =
        if counters.PrivateUsage > 0 { counters.PrivateUsage } else { counters.WorkingSetSize };
    u64::try_from(bytes).unwrap_or(u64::MAX)
}
