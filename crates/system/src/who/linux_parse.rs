//! 解析与拼装 Linux `sock_diag`（`inet_diag`）报文以及 `/proc` 文本。
//!
//! 管：拼 `SOCK_DIAG_BY_FAMILY` 请求（含源端口字节码过滤），解析内核回包，
//! 以及在无法打开 netlink 时解析 `/proc/net/{tcp,tcp6,udp,udp6}`、`/proc/<pid>/stat` 和 fd 链接。
//! 不管：netlink 套接字收发和遍历 `/proc` 目录（在 `who/linux.rs`）。
//!
//! 常量与结构体布局来自 Linux 内核 UAPI 头文件：
//! `<linux/netlink.h>`、`<linux/sock_diag.h>`、`<linux/inet_diag.h>`、`<net/tcp_states.h>`。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::canonical;

/// Netlink 消息类型（`<linux/netlink.h>`、`<linux/sock_diag.h>`）。
pub(crate) const NLMSG_ERROR: u16 = 2;
pub(crate) const NLMSG_DONE: u16 = 3;
pub(crate) const SOCK_DIAG_BY_FAMILY: u16 = 20;

/// Netlink 请求标志位（`<linux/netlink.h>`）。
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) const NLM_F_REQUEST: u16 = 0x01;
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) const NLM_F_DUMP: u16 = 0x0100 | 0x0200;

/// Linux 协议族与传输层编号（`<linux/socket.h>`、`<linux/in.h>`）。
pub(crate) const AF_INET: u8 = 2;
pub(crate) const AF_INET6: u8 = 10;
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) const IPPROTO_TCP: u8 = 6;
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) const IPPROTO_UDP: u8 = 17;

/// `inet_diag` 扩展请求属性与字节码指令（`<linux/inet_diag.h>`）。
#[cfg(any(target_os = "linux", target_os = "android", test))]
const INET_DIAG_REQ_BYTECODE: u16 = 1;
#[cfg(any(target_os = "linux", target_os = "android", test))]
const INET_DIAG_BC_S_GE: u8 = 2;
#[cfg(any(target_os = "linux", target_os = "android", test))]
const INET_DIAG_BC_S_LE: u8 = 3;
#[cfg(any(target_os = "linux", target_os = "android", test))]
const INET_DIAG_NOCOOKIE: u32 = u32::MAX;

/// Linux TCP 状态编号（`<net/tcp_states.h>`）。
#[cfg(any(target_os = "linux", target_os = "android", test))]
const TCP_ESTABLISHED: u8 = 1;
#[cfg(any(target_os = "linux", target_os = "android", test))]
const TCP_SYN_SENT: u8 = 2;
#[cfg(any(target_os = "linux", target_os = "android", test))]
const TCP_SYN_RECV: u8 = 3;
#[cfg(any(target_os = "linux", target_os = "android", test))]
const TCP_FIN_WAIT1: u8 = 4;
#[cfg(any(target_os = "linux", target_os = "android", test))]
const TCP_FIN_WAIT2: u8 = 5;
const TCP_TIME_WAIT: u8 = 6;
const TCP_CLOSE: u8 = 7;
#[cfg(any(target_os = "linux", target_os = "android", test))]
const TCP_CLOSE_WAIT: u8 = 8;
#[cfg(any(target_os = "linux", target_os = "android", test))]
const TCP_LAST_ACK: u8 = 9;
const TCP_LISTEN: u8 = 10;
#[cfg(any(target_os = "linux", target_os = "android", test))]
const TCP_CLOSING: u8 = 11;
#[cfg(any(target_os = "linux", target_os = "android", test))]
const TCP_NEW_SYN_RECV: u8 = 12;

/// 活跃 TCP 状态掩码：排除 CLOSED、LISTEN、TIME_WAIT。
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) const ACTIVE_TCP_STATES: u32 = (1 << TCP_ESTABLISHED)
    | (1 << TCP_SYN_SENT)
    | (1 << TCP_SYN_RECV)
    | (1 << TCP_FIN_WAIT1)
    | (1 << TCP_FIN_WAIT2)
    | (1 << TCP_CLOSE_WAIT)
    | (1 << TCP_LAST_ACK)
    | (1 << TCP_CLOSING)
    | (1 << TCP_NEW_SYN_RECV);

/// UDP 在内核里只有 ESTABLISHED（已连）和 CLOSE（未连）两种状态。
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) const ALL_UDP_STATES: u32 = (1 << TCP_ESTABLISHED) | (1 << TCP_CLOSE);

/// `nlmsghdr`(16) + `inet_diag_req_v2`(56)。
#[cfg(any(target_os = "linux", target_os = "android", test))]
const REQ_BASE_LEN: usize = 72;
/// `inet_diag_msg` 固定长度（`<linux/inet_diag.h>`）。
const DIAG_MSG_LEN: usize = 72;

/// 从 `inet_diag` 或 `/proc/net/*` 解析出的套接字记录。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LinuxEntry {
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub uid: u32,
    pub inode: u64,
}

/// 一批 netlink 回复的解析结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiagOutcome {
    /// 还有后续分片，继续收。
    More,
    /// 多分片结束（`NLMSG_DONE`）。
    Done,
    /// 内核返回负 errno（如 `-ENOENT`、`-EINVAL`）。
    Error(i32),
}

/// 拼一条精确查询报文（不带 `NLM_F_DUMP`，用于未连接的 UDP 套接字）。
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) fn build_exact_req(
    family: u8,
    proto: u8,
    src_ip: IpAddr,
    sport: u16,
    seq: u32,
) -> [u8; REQ_BASE_LEN] {
    let mut buf = [0u8; REQ_BASE_LEN];
    write_req_header(
        &mut buf,
        REQ_BASE_LEN as u32,
        NLM_F_REQUEST,
        seq,
        family,
        proto,
        ALL_UDP_STATES,
    );
    put_bytes(&mut buf, 24, &sport.to_be_bytes());
    write_diag_addr(&mut buf, 28, src_ip);
    put_bytes(&mut buf, 64, &INET_DIAG_NOCOOKIE.to_ne_bytes());
    put_bytes(&mut buf, 68, &INET_DIAG_NOCOOKIE.to_ne_bytes());
    buf
}

/// 拼一条带源端口字节码过滤的 `NLM_F_DUMP` 请求（TCP 和已连 UDP 用）。
///
/// 字节码两条指令：`sport >= port && sport <= port`，由内核直接过滤，只回传匹配端口的套接字。
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) fn build_port_dump_req(
    family: u8,
    proto: u8,
    states: u32,
    sport: u16,
    seq: u32,
) -> [u8; REQ_BASE_LEN + 20] {
    let mut buf = [0u8; REQ_BASE_LEN + 20];
    let flags = NLM_F_REQUEST | NLM_F_DUMP;
    let total = buf.len() as u32;
    write_req_header(&mut buf, total, flags, seq, family, proto, states);
    put_bytes(&mut buf, 64, &INET_DIAG_NOCOOKIE.to_ne_bytes());
    put_bytes(&mut buf, 68, &INET_DIAG_NOCOOKIE.to_ne_bytes());

    // `struct nlattr` (4B) + 4 条 4B 的 `inet_diag_bc_op` (16B) = 20B。
    put_bytes(&mut buf, 72, &20u16.to_ne_bytes());
    put_bytes(&mut buf, 74, &INET_DIAG_REQ_BYTECODE.to_ne_bytes());
    // op[0]: `S_GE` 成功跳 8 字节到 op[2]，失败跳 20 字节（16 + 4 = 拒绝哨兵）。
    put_bc_op(&mut buf, 76, INET_DIAG_BC_S_GE, 8, 20);
    // op[1]: `no` 存主机字节序目标端口（见内核 `net/ipv4/inet_diag.c` `inet_diag_bc_run`）。
    put_bc_op(&mut buf, 80, 0, 0, sport);
    // op[2]: `S_LE` 成功跳 8 字节到末尾（16 = 命中），失败跳 12 字节（8 + 12 = 20 = 拒绝）。
    put_bc_op(&mut buf, 84, INET_DIAG_BC_S_LE, 8, 12);
    put_bc_op(&mut buf, 88, 0, 0, sport);
    buf
}

/// 拼一条不带字节码的 `NLM_F_DUMP` 请求（内核拒绝字节码时的回退）。
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) fn build_plain_dump_req(
    family: u8,
    proto: u8,
    states: u32,
    seq: u32,
) -> [u8; REQ_BASE_LEN] {
    let mut buf = [0u8; REQ_BASE_LEN];
    let flags = NLM_F_REQUEST | NLM_F_DUMP;
    write_req_header(&mut buf, REQ_BASE_LEN as u32, flags, seq, family, proto, states);
    put_bytes(&mut buf, 64, &INET_DIAG_NOCOOKIE.to_ne_bytes());
    put_bytes(&mut buf, 68, &INET_DIAG_NOCOOKIE.to_ne_bytes());
    buf
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn write_req_header(
    buf: &mut [u8],
    len: u32,
    flags: u16,
    seq: u32,
    family: u8,
    proto: u8,
    states: u32,
) {
    put_bytes(buf, 0, &len.to_ne_bytes());
    put_bytes(buf, 4, &SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    put_bytes(buf, 6, &flags.to_ne_bytes());
    put_bytes(buf, 8, &seq.to_ne_bytes());
    // `nlmsg_pid = 0` 发往内核；`inet_diag_req_v2` 从偏移 16 开始。
    put_bytes(buf, 16, &[family, proto, 0, 0]);
    put_bytes(buf, 20, &states.to_ne_bytes());
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn write_diag_addr(buf: &mut [u8], at: usize, ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => put_bytes(buf, at, &v4.octets()),
        IpAddr::V6(v6) => put_bytes(buf, at, &v6.octets()),
    }
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn put_bc_op(buf: &mut [u8], at: usize, code: u8, yes: u8, no: u16) {
    put_bytes(buf, at, &[code, yes]);
    put_bytes(buf, at + 2, &no.to_ne_bytes());
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn put_bytes(buf: &mut [u8], at: usize, src: &[u8]) {
    if let Some(dst) = buf.get_mut(at..at + src.len()) {
        dst.copy_from_slice(src);
    }
}

/// 解析一帧 `NETLINK_SOCK_DIAG` 回包，不信任长度字段。
pub(crate) fn parse_diag_reply(
    data: &[u8],
    tcp: bool,
    out: &mut Vec<LinuxEntry>,
    limit: usize,
) -> DiagOutcome {
    let mut offset = 0usize;
    while offset + 16 <= data.len() {
        let Some(nl_len) = read_u32(data, offset).map(|v| v as usize) else {
            break;
        };
        let Some(nl_type) = read_u16(data, offset + 4) else {
            break;
        };
        if nl_len < 16 || nl_len > data.len() - offset {
            break;
        }
        let payload = data.get(offset + 16..offset + nl_len).unwrap_or(&[]);
        if nl_type == NLMSG_DONE {
            return DiagOutcome::Done;
        }
        if nl_type == NLMSG_ERROR {
            let err = read_i32(payload, 0).unwrap_or(-libc_einval());
            return if err == 0 { DiagOutcome::Done } else { DiagOutcome::Error(err) };
        }
        if nl_type == SOCK_DIAG_BY_FAMILY
            && out.len() < limit
            && let Some(entry) = parse_diag_msg(payload, tcp)
        {
            out.push(entry);
        }
        let step = align4(nl_len);
        if step == 0 {
            break;
        }
        offset = offset.saturating_add(step);
    }
    DiagOutcome::More
}

fn parse_diag_msg(msg: &[u8], tcp: bool) -> Option<LinuxEntry> {
    if msg.len() < DIAG_MSG_LEN {
        return None;
    }
    let family = *msg.first()?;
    let state = *msg.get(1)?;
    if tcp && matches!(state, TCP_TIME_WAIT | TCP_CLOSE | TCP_LISTEN) {
        return None;
    }
    let port_bytes: [u8; 2] = msg.get(4..6)?.try_into().ok()?;
    let local_port = u16::from_be_bytes(port_bytes);
    let local_ip = match family {
        AF_INET => {
            let raw: [u8; 4] = msg.get(8..12)?.try_into().ok()?;
            IpAddr::V4(Ipv4Addr::from(raw))
        }
        AF_INET6 => {
            let raw: [u8; 16] = msg.get(8..24)?.try_into().ok()?;
            canonical(IpAddr::V6(Ipv6Addr::from(raw)))
        }
        _ => return None,
    };
    let uid = read_u32(msg, 64)?;
    let inode = u64::from(read_u32(msg, 68)?);
    if inode == 0 || local_port == 0 {
        return None;
    }
    Some(LinuxEntry { local_ip, local_port, uid, inode })
}

/// 解析 `/proc/net/{tcp,tcp6,udp,udp6}` 文本（仅作 netlink 不可用时的退路）。
pub(crate) fn parse_proc_net(
    text: &str,
    v6: bool,
    tcp: bool,
    out: &mut Vec<LinuxEntry>,
    limit: usize,
) {
    for line in text.lines().skip(1) {
        if out.len() >= limit {
            break;
        }
        if let Some(entry) = parse_proc_net_line(line, v6, tcp) {
            out.push(entry);
        }
    }
}

fn parse_proc_net_line(line: &str, v6: bool, tcp: bool) -> Option<LinuxEntry> {
    let mut cols = line.split_whitespace();
    let _sl = cols.next()?;
    let local = cols.next()?;
    let _rem = cols.next()?;
    let state_hex = cols.next()?;
    let state = u8::from_str_radix(state_hex, 16).ok()?;
    if tcp && matches!(state, TCP_TIME_WAIT | TCP_CLOSE | TCP_LISTEN) {
        return None;
    }
    let _txrx = cols.next()?;
    let _tr = cols.next()?;
    let _retrans = cols.next()?;
    let uid: u32 = cols.next()?.parse().ok()?;
    let _timeout = cols.next()?;
    let inode: u64 = cols.next()?.parse().ok()?;
    if inode == 0 {
        return None;
    }
    let (ip_hex, port_hex) = local.split_once(':')?;
    let local_port = u16::from_str_radix(port_hex, 16).ok()?;
    if local_port == 0 {
        return None;
    }
    let local_ip = parse_proc_ip(ip_hex, v6)?;
    Some(LinuxEntry { local_ip, local_port, uid, inode })
}

fn parse_proc_ip(hex: &str, v6: bool) -> Option<IpAddr> {
    if !v6 {
        if hex.len() != 8 || !hex.is_ascii() {
            return None;
        }
        let word = u32::from_str_radix(hex, 16).ok()?;
        return Some(IpAddr::V4(Ipv4Addr::from(word.to_ne_bytes())));
    }
    if hex.len() != 32 || !hex.is_ascii() {
        return None;
    }
    let mut out = [0u8; 16];
    for (idx, chunk) in hex.as_bytes().as_chunks::<8>().0.iter().enumerate() {
        let piece = std::str::from_utf8(chunk).ok()?;
        let word = u32::from_str_radix(piece, 16).ok()?.to_ne_bytes();
        let start = idx * 4;
        if let Some(dst) = out.get_mut(start..start + 4) {
            dst.copy_from_slice(&word);
        }
    }
    Some(canonical(IpAddr::V6(Ipv6Addr::from(out))))
}

/// 从 `/proc/<pid>/stat` 提取第 22 栏进程启动时间（`starttime`）。
///
/// 进程名 `comm` 夹在圆括号里且本身可能含空格和 `)`，所以必须找最后一个 `)` 再数栏位。
pub(crate) fn parse_proc_stat_start(text: &str) -> Option<u64> {
    let close = text.rfind(')')?;
    let tail = text.get(close + 1..)?;
    // 第 3 栏 `state` 是 `tail` 的第 0 项，第 22 栏 `starttime` 就是第 19 项。
    tail.split_whitespace().nth(19)?.parse().ok()
}

/// 从 `/proc/self/statm` 读出常驻内存（第 2 栏，单位为页）并换算成字节。
pub(crate) fn parse_statm_rss(text: &str, page_size: u64) -> u64 {
    text.split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u64>().ok())
        .map_or(0, |pages| pages.saturating_mul(page_size))
}

/// 从 `/proc/<pid>/fd/*` 符号链接目标（如 `socket:[12345]`）提取 inode。
pub(crate) fn parse_socket_inode(target: &str) -> Option<u64> {
    let rest = target.strip_prefix("socket:[")?.strip_suffix(']')?;
    rest.parse().ok()
}

fn align4(n: usize) -> usize {
    n.saturating_add(3) & !3
}

fn read_u16(buf: &[u8], at: usize) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(at..at + 2)?.try_into().ok()?;
    Some(u16::from_ne_bytes(bytes))
}

fn read_u32(buf: &[u8], at: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(at..at + 4)?.try_into().ok()?;
    Some(u32::from_ne_bytes(bytes))
}

fn read_i32(buf: &[u8], at: usize) -> Option<i32> {
    let bytes: [u8; 4] = buf.get(at..at + 4)?.try_into().ok()?;
    Some(i32::from_ne_bytes(bytes))
}

fn libc_einval() -> i32 {
    22
}

/// 乱数据测试入口：`inet_diag` 回复报文。
pub(crate) fn fuzz_inet_diag(data: &[u8]) {
    let mut out = Vec::new();
    let _ = parse_diag_reply(data, true, &mut out, 256);
    out.clear();
    let _ = parse_diag_reply(data, false, &mut out, 256);
}

/// 乱数据测试入口：`/proc/net/*` 和 `/proc/<pid>/stat`。
pub(crate) fn fuzz_proc(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        let mut out = Vec::new();
        parse_proc_net(text, false, true, &mut out, 256);
        out.clear();
        parse_proc_net(text, true, false, &mut out, 256);
        let _ = parse_proc_stat_start(text);
        let _ = parse_statm_rss(text, 4096);
        let _ = parse_socket_inode(text);
    }
}
