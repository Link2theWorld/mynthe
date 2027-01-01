//! Linux 同步 `NETLINK_ROUTE` 套接字与策略路由/严格 `rp_filter` 管理。
//!
//! 管：在独立路由表（202..=240 中首个空表）安装绑定 `oif = tun` 的路由、下发策略规则、
//! 在不改动系统 `rp_filter` 设置的前提下为物理口回包放行，并在出错或析构时精确撤回。
//! 不管：打开 `/dev/net/tun` 与报文收发（在 `linux.rs`）。
//!
//! 关键设计说明：
//! 1. 独立路由表加策略规则，按号从小到大查：
//!    - `8990 dport 53 lookup <tun_table>`：要截域名时才有。不然问局域网路由器的域名查询会绕过去。
//!    - `9000 lookup main suppress_prefixlength 0`：局域网和明细路由照旧。
//!    - `9010 from <物理口 IP>/32 uidrange 0-0 lookup main`：只在系统开着严格的 `rp_filter` 时才有。
//!      内核核对回包时拿回包的目的地址（物理口 IP）反查路由，用户算 0 号，要能查到物理口。
//!      不限用户的话，自己绑物理口地址的程序（浏览器的实时通话就会）全从这里漏出去。
//!    - `9020 lookup <tun_table>`，查不到再落回 `main`。
//!
//!    我们自己往外的连接绑死在物理口上，`<tun_table>` 里没有对得上的，自然落回 `main`。
//!    睡醒、换网络、拔网线时 `main` 由系统维护，`except` 从 `<tun_table>` 里挖空，`renew()` 补齐缺的。
//! 2. 强行结束（SIGKILL）：`<tun_table>` 里每条都指着虚拟网卡，网卡没了内核就清空它，剩下的规则查空表，
//!    落回 `main`，不会断网。IPv6 也是送进虚拟网卡再由我们当场回绝，不用“拒绝”类型的路由：
//!    内核把那种路由挂在回环网卡上，我们没了它还在，IPv6 就一直断着。

use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use crate::tun::TunError;
use crate::tun::netlink::{
    self, NetlinkMsg, RT_SCOPE_HOST, RT_TABLE_MAIN, RTN_UNICAST, RTN_UNREACHABLE, RouteSpec,
    RuleSpec,
};
use crate::tun::plan::RoutePlan;

/// 独立路由表候选区间（避开内核保留的 0、253、254、255）。
const TUN_TABLE_START: u32 = 202;
const TUN_TABLE_END: u32 = 240;

/// 策略路由优先级：介于内核 `local(0)` 与 `main(32766)` 之间。
const RULE_PREF_NAMES: u32 = 8990;
const RULE_PREF_SUPPRESS: u32 = 9000;
const RULE_PREF_RPF: u32 = 9010;
const RULE_PREF_TUN: u32 = 9020;

pub(crate) struct LinuxRouteState {
    table: u32,
    installed_routes: Vec<RouteSpec>,
    installed_rules: Vec<RuleSpec>,
    rpf_ips: BTreeSet<Ipv4Addr>,
}

impl LinuxRouteState {
    pub(crate) fn new(nl: &mut NetlinkSocket) -> Self {
        Self {
            table: pick_free_table(nl),
            installed_routes: Vec::new(),
            installed_rules: Vec::new(),
            rpf_ips: BTreeSet::new(),
        }
    }

    pub(crate) fn install(
        &mut self,
        nl: &mut NetlinkSocket,
        if_index: u32,
        plan: &RoutePlan,
        has_v6: bool,
    ) -> Result<(), TunError> {
        if plan.is_empty() {
            return Ok(());
        }
        self.reconcile_routes(nl, if_index, plan, has_v6)?;
        self.reconcile_rules(nl, if_index, plan, has_v6)?;
        Ok(())
    }

    pub(crate) fn teardown(&mut self, nl: &mut NetlinkSocket) {
        while let Some(rule) = self.installed_rules.pop() {
            let _ = nl.rule_op(false, &rule);
        }
        self.rpf_ips.clear();
        while let Some(route) = self.installed_routes.pop() {
            let _ = nl.route_op(false, &route);
        }
    }

    fn reconcile_routes(
        &mut self,
        nl: &mut NetlinkSocket,
        if_index: u32,
        plan: &RoutePlan,
        has_v6: bool,
    ) -> Result<(), TunError> {
        let table = self.table;
        for p in &plan.v4 {
            let r = RouteSpec {
                dst: IpAddr::V4(p.addr),
                prefix_len: p.bits,
                table,
                oif: if_index,
                rtm_type: RTN_UNICAST,
                metric: Some(1),
            };
            add_route_tracked(nl, r, &mut self.installed_routes, false)?;
        }
        for p in &plan.v6 {
            let r = RouteSpec {
                dst: IpAddr::V6(p.addr),
                prefix_len: p.bits,
                table,
                oif: if_index,
                rtm_type: RTN_UNICAST,
                metric: Some(1),
            };
            add_route_tracked(nl, r, &mut self.installed_routes, false)?;
        }
        for p in &plan.v6_reject {
            let mut r = RouteSpec {
                dst: IpAddr::V6(p.addr),
                prefix_len: p.bits,
                table,
                oif: if_index,
                rtm_type: RTN_UNICAST,
                metric: Some(1),
            };
            if add_route_tracked(nl, r, &mut self.installed_routes, !has_v6).is_err() {
                // 这张网卡上的 IPv6 被系统关了，送不进来：只好用“拒绝”路由，先保证不漏。
                r.rtm_type = RTN_UNREACHABLE;
                add_route_tracked(nl, r, &mut self.installed_routes, !has_v6)?;
            }
        }
        Ok(())
    }

    fn reconcile_rules(
        &mut self,
        nl: &mut NetlinkSocket,
        if_index: u32,
        plan: &RoutePlan,
        has_v6: bool,
    ) -> Result<(), TunError> {
        let table = self.table;
        if !plan.v4.is_empty() {
            if plan.take_names {
                add_rule_tracked(nl, names_rule(false, table), &mut self.installed_rules, false)?;
            }
            add_rule_tracked(nl, suppress_rule(false), &mut self.installed_rules, false)?;
            self.refresh_rpf_rules(nl, if_index)?;
            add_rule_tracked(nl, table_rule(false, table), &mut self.installed_rules, false)?;
        }
        if !plan.v6.is_empty() || !plan.v6_reject.is_empty() {
            let ignore = !has_v6;
            if plan.take_names {
                add_rule_tracked(nl, names_rule(true, table), &mut self.installed_rules, ignore)?;
            }
            add_rule_tracked(nl, suppress_rule(true), &mut self.installed_rules, ignore)?;
            add_rule_tracked(nl, table_rule(true, table), &mut self.installed_rules, ignore)?;
        }
        Ok(())
    }

    fn refresh_rpf_rules(
        &mut self,
        nl: &mut NetlinkSocket,
        tun_if_index: u32,
    ) -> Result<(), TunError> {
        let strict = strict_rp_filter();
        let current =
            if strict { collect_host_v4_addrs(nl, tun_if_index) } else { BTreeSet::new() };
        let stale: Vec<Ipv4Addr> = self.rpf_ips.difference(&current).copied().collect();
        for ip in stale {
            let rule = rpf_rule(ip);
            let _ = nl.rule_op(false, &rule);
            self.installed_rules.retain(|r| r != &rule);
            self.rpf_ips.remove(&ip);
        }
        for ip in current {
            let rule = rpf_rule(ip);
            add_rule_tracked(nl, rule, &mut self.installed_rules, false)?;
            self.rpf_ips.insert(ip);
        }
        Ok(())
    }
}

fn names_rule(v6: bool, table: u32) -> RuleSpec {
    RuleSpec { v6, priority: RULE_PREF_NAMES, table, dport: Some(53), ..RuleSpec::default() }
}

fn suppress_rule(v6: bool) -> RuleSpec {
    let (priority, table) = (RULE_PREF_SUPPRESS, RT_TABLE_MAIN);
    RuleSpec { v6, priority, table, suppress_prefixlen: Some(0), ..RuleSpec::default() }
}

fn table_rule(v6: bool, table: u32) -> RuleSpec {
    RuleSpec { v6, priority: RULE_PREF_TUN, table, ..RuleSpec::default() }
}

fn rpf_rule(ip: Ipv4Addr) -> RuleSpec {
    let (priority, table) = (RULE_PREF_RPF, RT_TABLE_MAIN);
    let src = Some((IpAddr::V4(ip), 32));
    RuleSpec { priority, table, src, uid: Some(0), ..RuleSpec::default() }
}

/// 有没有哪张网卡开着严格的反向路由核对（1）。真正生效的是 `all` 和网卡自己里大的那个，
/// 2 是宽松的，不碍事。
fn strict_rp_filter() -> bool {
    let read = |path: std::path::PathBuf| -> u8 {
        std::fs::read_to_string(path).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0)
    };
    let root = std::path::Path::new("/proc/sys/net/ipv4/conf");
    let all = read(root.join("all/rp_filter"));
    let Ok(cards) = std::fs::read_dir(root) else { return false };
    let mut each = cards.flatten().filter(|c| c.file_name() != "all" && c.file_name() != "default");
    each.any(|card| all.max(read(card.path().join("rp_filter"))) == 1)
}

fn pick_free_table(nl: &mut NetlinkSocket) -> u32 {
    let mut used = BTreeSet::new();
    for v6 in [false, true] {
        if let Ok(msgs) = nl.dump_routes(v6) {
            for msg in msgs {
                if let NetlinkMsg::Route(r) = msg {
                    used.insert(r.table);
                }
            }
        }
    }
    (TUN_TABLE_START..=TUN_TABLE_END).find(|t| !used.contains(t)).unwrap_or(TUN_TABLE_START)
}

fn collect_host_v4_addrs(nl: &mut NetlinkSocket, tun_if_index: u32) -> BTreeSet<Ipv4Addr> {
    let mut set = BTreeSet::new();
    let Ok(msgs) = nl.dump_addrs(false) else {
        return set;
    };
    for msg in msgs {
        let NetlinkMsg::Addr(a) = msg else { continue };
        if a.if_index == tun_if_index || a.scope == RT_SCOPE_HOST {
            continue;
        }
        if let Some(IpAddr::V4(ip)) = a.local.or(a.address)
            && !ip.is_loopback()
            && !ip.is_unspecified()
        {
            set.insert(ip);
        }
    }
    set
}

fn add_route_tracked(
    nl: &mut NetlinkSocket,
    route: RouteSpec,
    installed: &mut Vec<RouteSpec>,
    ignore_v6_disabled: bool,
) -> Result<(), TunError> {
    match nl.route_op(true, &route) {
        Ok(()) => {
            if !installed.contains(&route) {
                installed.push(route);
            }
            Ok(())
        }
        // 已经有了：上次加的。记下来，走的时候一起收。
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
            if !installed.contains(&route) {
                installed.push(route);
            }
            Ok(())
        }
        Err(e) if ignore_v6_disabled && is_v6_disabled(&e) => Ok(()),
        Err(e) => Err(map_nl_error("添加 Linux 虚拟网卡路由失败", e)),
    }
}

fn add_rule_tracked(
    nl: &mut NetlinkSocket,
    rule: RuleSpec,
    installed: &mut Vec<RuleSpec>,
    ignore_v6_disabled: bool,
) -> Result<(), TunError> {
    match nl.rule_op(true, &rule) {
        Ok(()) => {
            if !installed.contains(&rule) {
                installed.push(rule);
            }
            Ok(())
        }
        // 一模一样的已经有了：被强行结束时留下的。收归自己，走的时候一起收。
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
            if !installed.contains(&rule) {
                installed.push(rule);
            }
            Ok(())
        }
        Err(e) if ignore_v6_disabled && is_v6_disabled(&e) => Ok(()),
        Err(e) => Err(map_nl_error("添加 Linux 策略路由规则失败", e)),
    }
}

fn is_v6_disabled(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::EPFNOSUPPORT | libc::EADDRNOTAVAIL)
    )
}

fn map_nl_error(ctx: &'static str, err: io::Error) -> TunError {
    match err.raw_os_error() {
        Some(libc::EPERM | libc::EACCES) => TunError::Denied,
        Some(libc::EEXIST | libc::EBUSY) => TunError::Taken(Box::default()),
        _ => TunError::System(ctx, err),
    }
}

/// 同步 `NETLINK_ROUTE` 套接字，用于 `open`、`renew`、`Drop` 中的路由、规则与地址操作。
pub(crate) struct NetlinkSocket {
    fd: OwnedFd,
    seq: u32,
    buf: Vec<u8>,
}

impl NetlinkSocket {
    pub(crate) fn open() -> Result<Self, TunError> {
        Self::open_io().map_err(|e| map_nl_error("打开 Netlink 套接字失败", e))
    }

    fn open_io() -> io::Result<Self> {
        // SAFETY: 按 `man 7 netlink` 创建同步 NETLINK_ROUTE 数据报套接字并设 CLOEXEC。
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw >= 0` 是刚创建成功的新文件描述符，所有权移交给 `OwnedFd`。
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        // SAFETY: `libc::sockaddr_nl` 为纯 C POD 结构体，全零初始化安全。
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: `addr` 指针与长度满足 `bind` 要求。
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }

        let tv = libc::timeval { tv_sec: 5, tv_usec: 0 };
        // SAFETY: 传入有效栈上 `timeval`，防止异常情况下同步读无限阻塞。
        let _ = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const tv).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        Ok(Self { fd, seq: 1, buf: vec![0u8; 32 * 1024] })
    }

    fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1).max(1);
        s
    }

    pub(crate) fn add_addr(&mut self, if_index: u32, ip: IpAddr, bits: u8) -> Result<(), TunError> {
        let seq = self.next_seq();
        let req = netlink::encode_addr_add(if_index, ip, bits, seq);
        match self.send_expect_ack(&req, seq) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(()),
            Err(e) => Err(map_nl_error("配置虚拟网卡附加地址失败", e)),
        }
    }

    fn route_op(&mut self, add: bool, spec: &RouteSpec) -> io::Result<()> {
        let seq = self.next_seq();
        let req = netlink::encode_route_op(add, spec, seq);
        self.send_expect_ack(&req, seq)
    }

    fn rule_op(&mut self, add: bool, spec: &RuleSpec) -> io::Result<()> {
        let seq = self.next_seq();
        let req = netlink::encode_rule_op(add, spec, seq);
        self.send_expect_ack(&req, seq)
    }

    fn dump_routes(&mut self, v6: bool) -> io::Result<Vec<NetlinkMsg>> {
        let seq = self.next_seq();
        let req = netlink::encode_route_dump(v6, seq);
        self.send_and_dump(&req, seq)
    }

    fn dump_addrs(&mut self, v6: bool) -> io::Result<Vec<NetlinkMsg>> {
        let seq = self.next_seq();
        let req = netlink::encode_addr_dump(v6, seq);
        self.send_and_dump(&req, seq)
    }

    fn send_raw(&self, req: &[u8]) -> io::Result<()> {
        // SAFETY: `libc::sockaddr_nl` 为纯 C POD 结构体，全零即内核地址 `nl_pid = 0`。
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: `req` 缓冲区与 `kernel` 地址在本同步调用期间有效。
        let n = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                req.as_ptr().cast(),
                req.len(),
                0,
                (&raw const kernel).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if n < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    fn recv_raw(&mut self) -> io::Result<usize> {
        loop {
            // SAFETY: `self.buf` 为有效可写字节切片。
            let n = unsafe {
                libc::recv(self.fd.as_raw_fd(), self.buf.as_mut_ptr().cast(), self.buf.len(), 0)
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            return Ok(n as usize);
        }
    }

    fn send_expect_ack(&mut self, req: &[u8], expected_seq: u32) -> io::Result<()> {
        self.send_raw(req)?;
        loop {
            let n = self.recv_raw()?;
            let slice = self.buf.get(..n).unwrap_or(&[]);
            for msg in netlink::decode_messages(slice) {
                if let NetlinkMsg::Error { seq, errno } = msg
                    && seq == expected_seq
                {
                    return if errno == 0 {
                        Ok(())
                    } else {
                        Err(io::Error::from_raw_os_error(errno))
                    };
                }
            }
        }
    }

    fn send_and_dump(&mut self, req: &[u8], expected_seq: u32) -> io::Result<Vec<NetlinkMsg>> {
        self.send_raw(req)?;
        let mut all = Vec::new();
        loop {
            let n = self.recv_raw()?;
            let slice = self.buf.get(..n).unwrap_or(&[]);
            for msg in netlink::decode_messages(slice) {
                match msg {
                    NetlinkMsg::Done { seq } if seq == expected_seq => return Ok(all),
                    NetlinkMsg::Error { seq, errno } if seq == expected_seq => {
                        return if errno == 0 {
                            Ok(all)
                        } else {
                            Err(io::Error::from_raw_os_error(errno))
                        };
                    }
                    other => all.push(other),
                }
            }
        }
    }
}
