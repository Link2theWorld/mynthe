//! 解析 macOS `net.inet.{tcp,udp}.pcblist_n` 返回的字节块。
//!
//! 管：按长度和种类把 `xinpgen`、`xsocket_n`、`xinpcb_n`、`xtcpcb_n` 拆成套接字归属表。
//! 不管：调用系统接口（在 `who/mac.rs`）、进程路径查询和缓存（在 `who/mod.rs`）。
//!
//! 结构体布局与常量来自苹果公开的 XNU 源码（APSL）：
//! `bsd/netinet/in_pcb.h`、`bsd/sys/socketvar.h`、`bsd/netinet/tcp_var.h`、`bsd/netinet/tcp_fsm.h`。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::canonical;

/// `struct xinpgen` 最小字节长度（`bsd/netinet/in_pcb.h`）。
const XINPGEN_MIN: usize = 24;
/// `struct xgen_n` 头长度：`xgn_len(u32) + xgn_kind(u32)`。
const XGEN_HEAD: usize = 8;

/// 记录块种类标记（`bsd/sys/socketvar.h`、`bsd/netinet/in_pcb.h`、`bsd/netinet/tcp_var.h`）。
const XSO_SOCKET: u32 = 0x001;
const XSO_INPCB: u32 = 0x010;
const XSO_TCPCB: u32 = 0x020;

/// `xinpcb_n.inp_vflag` 标志位（`bsd/netinet/in_pcb.h`）。
const INP_IPV4: u8 = 0x01;
const INP_IPV6: u8 = 0x02;

/// `xsocket_n.so_state`：已无文件描述符引用（`bsd/sys/socketvar.h`）。
const SS_NOFDREF: u16 = 0x0001;

/// TCP 状态机常量（`bsd/netinet/tcp_fsm.h`）。
const TCPS_CLOSED: i32 = 0;
const TCPS_LISTEN: i32 = 1;
const TCPS_TIME_WAIT: i32 = 10;

/// `socket_fdinfo`（`bsd/sys/proc_info.h`）里的协议与种类常量。
const SOCKINFO_IN: i32 = 1;
const SOCKINFO_TCP: i32 = 2;
const IPPROTO_TCP: i32 = 6;
const IPPROTO_UDP: i32 = 17;

/// 从 `pcblist_n` 解析出的一条活跃套接字记录。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MacEntry {
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub pid: u32,
    pub uid: u32,
}

/// `pcblist_n` 一次扫描的统计，用来判断非管理员下内核是否屏蔽了别的进程的套接字。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PcbStats {
    pub declared: usize,
    pub seen_sockets: usize,
}

#[derive(Default)]
struct Pending {
    has_inpcb: bool,
    has_socket: bool,
    so_active: bool,
    pid: u32,
    uid: u32,
    local: Option<(IpAddr, u16)>,
    tcp_active: bool,
}

impl Pending {
    fn flush(&mut self, tcp: bool, out: &mut Vec<MacEntry>, limit: usize) {
        if self.has_socket
            && self.so_active
            && self.pid > 0
            && (!tcp || self.tcp_active)
            && let Some((local_ip, local_port)) = self.local
            && local_port > 0
            && out.len() < limit
        {
            out.push(MacEntry { local_ip, local_port, pid: self.pid, uid: self.uid });
        }
        *self = Self::default();
    }
}

/// 解析 `net.inet.{tcp,udp}.pcblist_n` 的原始字节，不信任内核给的任何长度或偏移。
pub(crate) fn parse_pcblist_n(
    data: &[u8],
    tcp: bool,
    out: &mut Vec<MacEntry>,
    limit: usize,
) -> PcbStats {
    let Some(head_len) = read_u32(data, 0).map(|v| v as usize) else {
        return PcbStats::default();
    };
    if head_len < XINPGEN_MIN || head_len > data.len() {
        return PcbStats::default();
    }
    let declared = read_u32(data, 4).map_or(0, |v| v as usize);
    let mut seen_sockets = 0usize;

    let mut offset = roundup64(head_len);
    let mut pending = Pending::default();

    while offset + XGEN_HEAD <= data.len() && out.len() < limit {
        let Some(rec_len) = read_u32(data, offset).map(|v| v as usize) else {
            break;
        };
        let Some(rec_kind) = read_u32(data, offset + 4) else {
            break;
        };
        if rec_len < XGEN_HEAD || rec_len > data.len() - offset {
            break;
        }
        // 尾部也是一个 `struct xinpgen`，长度等于开头那份且紧贴缓冲区末尾。
        if rec_len == head_len && offset + rec_len == data.len() {
            break;
        }
        let Some(rec) = data.get(offset..offset + rec_len) else {
            break;
        };
        let step = roundup64(rec_len);
        if step == 0 {
            break;
        }
        offset = offset.saturating_add(step);

        match rec_kind {
            XSO_INPCB => {
                if pending.has_inpcb {
                    pending.flush(tcp, out, limit);
                }
                pending.has_inpcb = true;
                pending.local = parse_xinpcb_n(rec);
            }
            XSO_SOCKET => {
                if pending.has_socket {
                    pending.flush(tcp, out, limit);
                }
                seen_sockets = seen_sockets.saturating_add(1);
                parse_xsocket_n(rec, &mut pending);
            }
            XSO_TCPCB if tcp => {
                pending.tcp_active = parse_xtcpcb_active(rec);
            }
            _ => {}
        }
    }
    pending.flush(tcp, out, limit);
    PcbStats { declared, seen_sockets }
}

/// 解析 `struct xsocket_n`（`#pragma pack(4)`，见 `bsd/sys/socketvar.h`）。
///
/// 关键偏移：`so_state@26(u16)`、`so_uid@64(u32)`、`so_last_pid@68(i32)`、`so_e_pid@72(i32)`。
fn parse_xsocket_n(rec: &[u8], pending: &mut Pending) {
    let (Some(so_state), Some(so_uid), Some(last_pid)) =
        (read_u16(rec, 26), read_u32(rec, 64), read_i32(rec, 68))
    else {
        return;
    };
    let e_pid = read_i32(rec, 72).unwrap_or(0);
    // 被系统代理进程代发的套接字会把真实程序记在 `so_e_pid`，优先取它。
    let pid = if e_pid > 0 { e_pid } else { last_pid };
    pending.has_socket = true;
    pending.so_active = (so_state & SS_NOFDREF) == 0;
    pending.uid = so_uid;
    pending.pid = u32::try_from(pid).unwrap_or(0);
}

/// 解析 `struct xinpcb_n`（`#pragma pack(4)`，见 `bsd/netinet/in_pcb.h`）。
///
/// 关键偏移：`inp_lport@18(be16)`、`inp_vflag@44(u8)`、`inp_dependladdr@64..80`。
fn parse_xinpcb_n(rec: &[u8]) -> Option<(IpAddr, u16)> {
    let port_bytes = rec.get(18..20)?;
    let port = u16::from_be_bytes([*port_bytes.first()?, *port_bytes.get(1)?]);
    let vflag = *rec.get(44)?;
    let ip = decode_xnu_ip(vflag, rec.get(64..80)?)?;
    Some((ip, port))
}

/// 解析 `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)` 返回的 `struct socket_fdinfo`（792 字节）。
///
/// 布局来自 XNU `bsd/sys/proc_info.h`：
/// `soi_protocol@180(i32)`、`soi_state@192(u16)`、`soi_kind@256(i32)`、
/// `insi_lport@268(u32 低 16 位大端)`、`insi_vflag@288(u8)`、`insi_laddr@312..328`、
/// `tcpsi_state@344(i32)`。
pub(crate) fn parse_socket_fdinfo(data: &[u8], tcp: bool) -> Option<(IpAddr, u16)> {
    let proto = read_i32(data, 180)?;
    let want_proto = if tcp { IPPROTO_TCP } else { IPPROTO_UDP };
    if proto != want_proto {
        return None;
    }
    let so_state = read_u16(data, 192)?;
    if (so_state & SS_NOFDREF) != 0 {
        return None;
    }
    let kind = read_i32(data, 256)?;
    let want_kind = if tcp { SOCKINFO_TCP } else { SOCKINFO_IN };
    if kind != want_kind {
        return None;
    }
    if tcp {
        let t_state = read_i32(data, 344)?;
        if t_state == TCPS_CLOSED || t_state == TCPS_LISTEN || t_state == TCPS_TIME_WAIT {
            return None;
        }
    }
    let raw_port = read_u32(data, 268)?;
    let port = u16::from_be((raw_port & 0xffff) as u16);
    if port == 0 {
        return None;
    }
    let vflag = *data.get(288)?;
    let ip = decode_xnu_ip(vflag, data.get(312..328)?)?;
    Some((ip, port))
}

fn decode_xnu_ip(vflag: u8, addr_slot: &[u8]) -> Option<IpAddr> {
    if (vflag & INP_IPV6) != 0 {
        let mut raw: [u8; 16] = addr_slot.try_into().ok()?;
        // 双栈套接字同时带 `INP_IPV4 | INP_IPV6` 且以 `in_addr_4in6` 存非零 IPv4 时（避开 `::` 和 `::1`）。
        if (vflag & INP_IPV4) != 0 && raw.get(..12) == Some(&[0u8; 12]) && raw[12] != 0 {
            let v4: [u8; 4] = raw.get(12..16)?.try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(v4)))
        } else {
            // BSD/XNU 会在链路本地 IPv6 的第 2..4 字节嵌入接口编号，比较前要清零。
            if is_kame_scoped(&raw) {
                raw[2] = 0;
                raw[3] = 0;
            }
            Some(canonical(IpAddr::V6(Ipv6Addr::from(raw))))
        }
    } else if (vflag & INP_IPV4) != 0 {
        // `struct in_addr_4in6` 前 12 字节补零，后 4 字节是 IPv4 地址。
        let v4: [u8; 4] = addr_slot.get(12..16)?.try_into().ok()?;
        Some(IpAddr::V4(Ipv4Addr::from(v4)))
    } else {
        None
    }
}

/// 解析 `struct xtcpcb_n`（`#pragma pack(4)`，见 `bsd/netinet/tcp_var.h`）。
///
/// 关键偏移：`t_state@36(i32)`。
fn parse_xtcpcb_active(rec: &[u8]) -> bool {
    let Some(state) = read_i32(rec, 36) else {
        return false;
    };
    state != TCPS_CLOSED && state != TCPS_LISTEN && state != TCPS_TIME_WAIT
}

/// KAME 协议栈把范围编号嵌在 `fe80::/10`、`ff01::/16`、`ff02::/16` 的字节 2..4。
pub(crate) fn is_kame_scoped(bytes: &[u8; 16]) -> bool {
    let link_local = bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80;
    let scoped_mcast = bytes[0] == 0xff && matches!(bytes[1] & 0x0f, 0x01 | 0x02);
    link_local || scoped_mcast
}

fn roundup64(n: usize) -> usize {
    n.saturating_add(7) & !7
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

/// 乱数据测试入口：TCP `pcblist_n`。
pub(crate) fn fuzz_tcp(data: &[u8]) {
    let mut out = Vec::new();
    parse_pcblist_n(data, true, &mut out, 256);
}

/// 乱数据测试入口：UDP `pcblist_n`。
pub(crate) fn fuzz_udp(data: &[u8]) {
    let mut out = Vec::new();
    let _ = parse_pcblist_n(data, false, &mut out, 256);
}

/// 乱数据测试入口：`proc_pidfdinfo(PROC_PIDFDSOCKETINFO)`。
pub(crate) fn fuzz_fdinfo(data: &[u8]) {
    let _ = parse_socket_fdinfo(data, true);
    let _ = parse_socket_fdinfo(data, false);
}
