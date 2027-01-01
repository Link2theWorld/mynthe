//! 解析 Windows `GetExtendedTcpTable` / `GetExtendedUdpTable` 返回的字节表。
//!
//! 管：校验表头行计数和总字节数，安全提取本机地址、端口和进程号。
//! 不管：调用 Win32 接口（在 `who/windows.rs`）和缓存（在 `who/mod.rs`）。
//!
//! 结构体布局见微软文档（Win32 IP Helper API `tcpmib.h` / `udpmib.h`）：
//! `MIB_TCPTABLE_OWNER_PID`、`MIB_TCP6TABLE_OWNER_PID`、
//! `MIB_UDPTABLE_OWNER_PID`、`MIB_UDP6TABLE_OWNER_PID`。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::canonical;

/// Windows TCP 状态编号（`MIB_TCP_STATE`，`tcpmib.h`）。
const MIB_TCP_STATE_CLOSED: u32 = 1;
const MIB_TCP_STATE_LISTEN: u32 = 2;
const MIB_TCP_STATE_TIME_WAIT: u32 = 11;
const MIB_TCP_STATE_DELETE_TCB: u32 = 12;

/// 各表行大小（字节）。表头均为 `dwNumEntries: u32`（4 字节）。
const TCP4_ROW: usize = 24;
const TCP6_ROW: usize = 56;
const UDP4_ROW: usize = 12;
const UDP6_ROW: usize = 28;

/// 从 Windows 套接字表解析出的一条记录。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WinEntry {
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub pid: u32,
}

/// 解析 `MIB_TCPTABLE_OWNER_PID`（`AF_INET`）。
pub(crate) fn parse_tcp4(data: &[u8], out: &mut Vec<WinEntry>, limit: usize) {
    for row in table_rows(data, TCP4_ROW, limit.saturating_sub(out.len())) {
        let (Some(state), Some(addr), Some(port_raw), Some(pid)) =
            (read_u32(row, 0), row.get(4..8), read_u32(row, 8), read_u32(row, 20))
        else {
            continue;
        };
        if !tcp_active(state) || pid == 0 {
            continue;
        }
        let port = mib_port(port_raw);
        let Ok(v4): Result<[u8; 4], _> = addr.try_into() else {
            continue;
        };
        if port > 0 {
            out.push(WinEntry { local_ip: IpAddr::V4(Ipv4Addr::from(v4)), local_port: port, pid });
        }
    }
}

/// 解析 `MIB_TCP6TABLE_OWNER_PID`（`AF_INET6`）。
pub(crate) fn parse_tcp6(data: &[u8], out: &mut Vec<WinEntry>, limit: usize) {
    for row in table_rows(data, TCP6_ROW, limit.saturating_sub(out.len())) {
        let (Some(addr), Some(port_raw), Some(state), Some(pid)) =
            (row.get(0..16), read_u32(row, 20), read_u32(row, 48), read_u32(row, 52))
        else {
            continue;
        };
        if !tcp_active(state) || pid == 0 {
            continue;
        }
        let port = mib_port(port_raw);
        let Ok(v6): Result<[u8; 16], _> = addr.try_into() else {
            continue;
        };
        if port > 0 {
            let local_ip = canonical(IpAddr::V6(Ipv6Addr::from(v6)));
            out.push(WinEntry { local_ip, local_port: port, pid });
        }
    }
}

/// 解析 `MIB_UDPTABLE_OWNER_PID`（`AF_INET`）。
pub(crate) fn parse_udp4(data: &[u8], out: &mut Vec<WinEntry>, limit: usize) {
    for row in table_rows(data, UDP4_ROW, limit.saturating_sub(out.len())) {
        let (Some(addr), Some(port_raw), Some(pid)) =
            (row.get(0..4), read_u32(row, 4), read_u32(row, 8))
        else {
            continue;
        };
        let port = mib_port(port_raw);
        let Ok(v4): Result<[u8; 4], _> = addr.try_into() else {
            continue;
        };
        if pid > 0 && port > 0 {
            out.push(WinEntry { local_ip: IpAddr::V4(Ipv4Addr::from(v4)), local_port: port, pid });
        }
    }
}

/// 解析 `MIB_UDP6TABLE_OWNER_PID`（`AF_INET6`）。
pub(crate) fn parse_udp6(data: &[u8], out: &mut Vec<WinEntry>, limit: usize) {
    for row in table_rows(data, UDP6_ROW, limit.saturating_sub(out.len())) {
        let (Some(addr), Some(port_raw), Some(pid)) =
            (row.get(0..16), read_u32(row, 20), read_u32(row, 24))
        else {
            continue;
        };
        let port = mib_port(port_raw);
        let Ok(v6): Result<[u8; 16], _> = addr.try_into() else {
            continue;
        };
        if pid > 0 && port > 0 {
            let local_ip = canonical(IpAddr::V6(Ipv6Addr::from(v6)));
            out.push(WinEntry { local_ip, local_port: port, pid });
        }
    }
}

fn table_rows(data: &[u8], row_len: usize, cap: usize) -> impl Iterator<Item = &[u8]> {
    let declared = read_u32(data, 0).map_or(0, |n| n as usize);
    let body = data.get(4..).unwrap_or(&[]);
    let avail = body.len() / row_len;
    let count = declared.min(avail).min(cap);
    body.chunks_exact(row_len).take(count)
}

fn tcp_active(state: u32) -> bool {
    !matches!(
        state,
        MIB_TCP_STATE_CLOSED
            | MIB_TCP_STATE_LISTEN
            | MIB_TCP_STATE_TIME_WAIT
            | MIB_TCP_STATE_DELETE_TCB
    )
}

/// Windows MIB 表的端口字段低 16 位是网络字节序（大端），高 16 位未定义。
fn mib_port(raw: u32) -> u16 {
    u16::from_be((raw & 0xffff) as u16)
}

fn read_u32(buf: &[u8], at: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(at..at + 4)?.try_into().ok()?;
    Some(u32::from_ne_bytes(bytes))
}

/// 乱数据测试入口：四张 Windows 套接字表。
pub(crate) fn fuzz_tables(data: &[u8]) {
    let mut out = Vec::new();
    parse_tcp4(data, &mut out, 256);
    out.clear();
    parse_tcp6(data, &mut out, 256);
    out.clear();
    parse_udp4(data, &mut out, 256);
    out.clear();
    parse_udp6(data, &mut out, 256);
}
