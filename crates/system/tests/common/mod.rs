//! Linux 网络隔离空间测试公共辅助：创建 `CLONE_NEWNET` 命名空间、启用 `lo`、
//! 搭建 dummy 模拟出口网卡，以及通过纯 Netlink 核对路由和策略规则。

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdp};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// 在全新线程里调用 `unshare(CLONE_NEWNET)` 并建立单线程 Tokio 运行时，
/// 确保所有异步任务与系统调用严格待在隔离命名空间内，绝不碰宿主机网络。
pub fn run_in_netns<F>(f: F)
where
    F: FnOnce(&tokio::runtime::Runtime) + Send + 'static,
{
    let handle = std::thread::spawn(move || {
        // SAFETY: 在新建隔离线程里切换网络命名空间，不影响宿主机网络。
        let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
        assert_eq!(
            rc,
            0,
            "unshare(CLONE_NEWNET) 失败（需要 root/CAP_NET_ADMIN）: {}",
            io::Error::last_os_error()
        );
        bring_up_interface("lo");
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let _guard = rt.enter();
        f(&rt);
    });
    if let Err(payload) = handle.join() {
        std::panic::resume_unwind(payload);
    }
}

pub fn bring_up_interface(name: &str) {
    switch_interface(name, true);
}

/// 打开，或者关停。关停的还在，只是不再收发。
pub fn switch_interface(name: &str, on: bool) {
    // SAFETY: 标准 AF_INET ioctl 控制套接字。
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    assert!(fd >= 0);
    // SAFETY: 新建有效描述符交由 OwnedFd 释放。
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: `libc::ifreq` 为纯 C POD。
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, &b) in req.ifr_name.iter_mut().zip(name.as_bytes()) {
        *dst = b as libc::c_char;
    }
    // SAFETY: 传入有效 `ifreq` 查询并改 `IFF_UP | IFF_RUNNING`。
    unsafe {
        assert_eq!(libc::ioctl(fd.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut req), 0);
        let flags = (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        let now = req.ifr_ifru.ifru_flags;
        req.ifr_ifru.ifru_flags = if on { now | flags } else { now & !flags };
        assert_eq!(libc::ioctl(fd.as_raw_fd(), libc::SIOCSIFFLAGS as _, &req), 0);
    }
}

/// 用纯 netlink 在隔离 netns 内建一张 dummy 模拟出口网卡，配好 IPv4/IPv6 地址与原默认路由。
pub fn setup_dummy_outlet(name: &str) -> u32 {
    let mut nl = TestNl::open();
    nl.create_dummy_link(name);
    bring_up_interface(name);
    let idx = if_index(name);
    assert_ne!(idx, 0);
    nl.add_addr(idx, IpAddr::V4(Ipv4Addr::new(10, 99, 0, 2)), 24);
    nl.add_addr(idx, IpAddr::V6("2001:db8:99::2".parse().unwrap()), 64);
    nl.add_route(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0, 254, idx, libc::RTN_UNICAST);
    nl.add_route(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0, 254, idx, libc::RTN_UNICAST);
    idx
}

pub fn if_index(name: &str) -> u32 {
    let c = std::ffi::CString::new(name).unwrap();
    // SAFETY: `c` 为合法 NUL 结尾字符串。
    unsafe { libc::if_nametoindex(c.as_ptr()) }
}

/// 用未绑定 UDP `connect` 查询内核选出的出口源地址，间接验证路由命中结果。
pub fn route_source_ip(target: SocketAddr) -> io::Result<IpAddr> {
    let bind_addr = if target.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let sock = StdUdp::bind(bind_addr)?;
    sock.connect(target)?;
    Ok(sock.local_addr()?.ip())
}

/// 测试辅助用的精简同步 Netlink 封装。
pub struct TestNl {
    fd: OwnedFd,
    seq: u32,
}

impl TestNl {
    pub fn open() -> Self {
        // SAFETY: 在测试隔离命名空间内创建 NETLINK_ROUTE 套接字。
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        assert!(raw >= 0);
        // SAFETY: 有效新描述符交给 OwnedFd。
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: `sockaddr_nl` 为纯 C POD。
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as _;
        // SAFETY: 绑定本套接字到内核分配的 Netlink PID。
        assert_eq!(
            unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&raw const addr).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_nl>() as _,
                )
            },
            0
        );
        Self { fd, seq: 1 }
    }

    fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq += 1;
        s
    }

    pub fn create_dummy_link(&mut self, name: &str) {
        let seq = self.next_seq();
        let mut buf = Vec::new();
        let fl = libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_EXCL;
        push_nl(&mut buf, libc::RTM_NEWLINK, fl as u16, seq);
        buf.extend_from_slice(&[0u8; 16]);
        push_rta(&mut buf, libc::IFLA_IFNAME, name.as_bytes());
        let mut linkinfo = Vec::new();
        push_rta(&mut linkinfo, libc::IFLA_INFO_KIND, b"dummy");
        push_rta(&mut buf, libc::IFLA_LINKINFO | 0x8000, &linkinfo);
        finish_nl(&mut buf);
        self.send_ack(&buf, seq);
    }

    pub fn delete_link(&mut self, if_idx: u32) {
        let seq = self.next_seq();
        let mut buf = Vec::new();
        push_nl(&mut buf, libc::RTM_DELLINK, (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16, seq);
        buf.extend_from_slice(&[0; 4]);
        buf.extend_from_slice(&if_idx.to_ne_bytes());
        buf.extend_from_slice(&[0; 8]);
        finish_nl(&mut buf);
        self.send_ack(&buf, seq);
    }

    pub fn add_addr(&mut self, if_idx: u32, ip: IpAddr, bits: u8) {
        let seq = self.next_seq();
        let mut buf = Vec::new();
        let fl = libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_EXCL;
        push_nl(&mut buf, libc::RTM_NEWADDR, fl as u16, seq);
        let fam = if ip.is_ipv6() { libc::AF_INET6 as u8 } else { libc::AF_INET as u8 };
        buf.extend_from_slice(&[fam, bits, 0, 0]);
        buf.extend_from_slice(&if_idx.to_ne_bytes());
        match ip {
            IpAddr::V4(v4) => {
                push_rta(&mut buf, libc::IFA_LOCAL, &v4.octets());
                push_rta(&mut buf, libc::IFA_ADDRESS, &v4.octets());
            }
            IpAddr::V6(v6) => push_rta(&mut buf, libc::IFA_ADDRESS, &v6.octets()),
        }
        finish_nl(&mut buf);
        self.send_ack(&buf, seq);
    }

    pub fn add_route(&mut self, dst: IpAddr, bits: u8, table: u32, oif: u32, rtm_type: u8) {
        self.route_op(true, dst, bits, table, oif, rtm_type);
    }

    pub fn del_route(&mut self, dst: IpAddr, bits: u8, table: u32, oif: u32) {
        self.route_op(false, dst, bits, table, oif, libc::RTN_UNICAST);
    }

    fn route_op(&mut self, add: bool, dst: IpAddr, bits: u8, table: u32, oif: u32, rtm_type: u8) {
        let seq = self.next_seq();
        let mut buf = Vec::new();
        let ty = if add { libc::RTM_NEWROUTE } else { libc::RTM_DELROUTE };
        let fl = libc::NLM_F_REQUEST
            | libc::NLM_F_ACK
            | if add { libc::NLM_F_CREATE | libc::NLM_F_REPLACE } else { 0 };
        push_nl(&mut buf, ty, fl as u16, seq);
        let fam = if dst.is_ipv6() { libc::AF_INET6 as u8 } else { libc::AF_INET as u8 };
        let tbl_u8 = if table <= 255 { table as u8 } else { 0 };
        let scope = if rtm_type == libc::RTN_LOCAL { libc::RT_SCOPE_HOST } else { 0 };
        buf.extend_from_slice(&[fam, bits, 0, 0, tbl_u8, 4, scope, rtm_type, 0, 0, 0, 0]);
        push_rta(&mut buf, libc::RTA_TABLE, &table.to_ne_bytes());
        if bits > 0 {
            match dst {
                IpAddr::V4(v4) => push_rta(&mut buf, libc::RTA_DST, &v4.octets()),
                IpAddr::V6(v6) => push_rta(&mut buf, libc::RTA_DST, &v6.octets()),
            }
        }
        push_rta(&mut buf, libc::RTA_OIF, &oif.to_ne_bytes());
        finish_nl(&mut buf);
        self.send_ack(&buf, seq);
    }

    pub fn count_routes_for_oif(&mut self, v6: bool, oif: u32) -> usize {
        self.dump_routes(v6).into_iter().filter(|&(_, o)| o == oif).count()
    }

    pub fn find_table_for_oif(&mut self, v6: bool, oif: u32) -> Option<u32> {
        self.dump_routes(v6)
            .into_iter()
            .find(|&(t, o)| o == oif && t != 254 && t != 255)
            .map(|(t, _)| t)
    }

    fn dump_routes(&mut self, v6: bool) -> Vec<(u32, u32)> {
        let seq = self.next_seq();
        let mut buf = Vec::new();
        push_nl(&mut buf, libc::RTM_GETROUTE, (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16, seq);
        let fam = if v6 { libc::AF_INET6 as u8 } else { libc::AF_INET as u8 };
        buf.extend_from_slice(&[fam, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        finish_nl(&mut buf);
        let mut out = Vec::new();
        for (ty, payload) in self.dump(&buf, seq) {
            if ty == libc::RTM_NEWROUTE && payload.len() >= 12 {
                let mut table = u32::from(payload[4]);
                let mut oif = 0u32;
                walk_rtas(&payload[12..], |t, d| {
                    if t == libc::RTA_TABLE && d.len() >= 4 {
                        table = u32::from_ne_bytes(d[..4].try_into().unwrap());
                    } else if t == libc::RTA_OIF && d.len() >= 4 {
                        oif = u32::from_ne_bytes(d[..4].try_into().unwrap());
                    }
                });
                out.push((table, oif));
            }
        }
        out
    }

    pub fn count_rules_in_pref_range(&mut self, v6: bool, low: u32, high: u32) -> usize {
        let seq = self.next_seq();
        let mut buf = Vec::new();
        push_nl(&mut buf, libc::RTM_GETRULE, (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16, seq);
        let fam = if v6 { libc::AF_INET6 as u8 } else { libc::AF_INET as u8 };
        buf.extend_from_slice(&[fam, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        finish_nl(&mut buf);
        let mut count = 0;
        for (ty, payload) in self.dump(&buf, seq) {
            if ty == libc::RTM_NEWRULE && payload.len() >= 12 {
                walk_rtas(&payload[12..], |t, d| {
                    if t == 6 && d.len() >= 4 {
                        let pref = u32::from_ne_bytes(d[..4].try_into().unwrap());
                        if (low..=high).contains(&pref) {
                            count += 1;
                        }
                    }
                });
            }
        }
        count
    }

    fn send_ack(&self, req: &[u8], expected: u32) {
        self.send_raw(req);
        let mut buf = vec![0u8; 8192];
        loop {
            let n = self.recv_raw(&mut buf);
            let mut off = 0;
            while off + 16 <= n {
                let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                let ty = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
                let seq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap());
                if ty == libc::NLMSG_ERROR as u16 && seq == expected {
                    let err = i32::from_ne_bytes(buf[off + 16..off + 20].try_into().unwrap());
                    assert!(
                        err == 0 || -err == libc::EEXIST,
                        "netlink error: {}",
                        io::Error::from_raw_os_error(-err)
                    );
                    return;
                }
                off += (len + 3) & !3;
            }
        }
    }

    fn dump(&self, req: &[u8], expected: u32) -> Vec<(u16, Vec<u8>)> {
        self.send_raw(req);
        let mut buf = vec![0u8; 16384];
        let mut res = Vec::new();
        loop {
            let n = self.recv_raw(&mut buf);
            let mut off = 0;
            while off + 16 <= n {
                let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                let ty = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
                let seq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap());
                if ty == libc::NLMSG_DONE as u16 && seq == expected {
                    return res;
                }
                res.push((ty, buf[off + 16..off + len].to_vec()));
                off += (len + 3) & !3;
            }
        }
    }

    fn send_raw(&self, req: &[u8]) {
        // SAFETY: `sockaddr_nl` 为纯 C POD。
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as _;
        // SAFETY: 向内核发送已构造好的 Netlink 请求。
        let n = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                req.as_ptr().cast(),
                req.len(),
                0,
                (&raw const kernel).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_nl>() as _,
            )
        };
        assert!(n >= 0);
    }

    fn recv_raw(&self, buf: &mut [u8]) -> usize {
        // SAFETY: 同步读取 Netlink 回复到有效可写缓冲。
        let n = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        assert!(n >= 0);
        n as usize
    }
}

fn push_nl(buf: &mut Vec<u8>, ty: u16, flags: u16, seq: u32) {
    buf.extend_from_slice(&0u32.to_ne_bytes());
    buf.extend_from_slice(&ty.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes());
}

fn finish_nl(buf: &mut Vec<u8>) {
    let aligned = (buf.len() + 3) & !3;
    buf.resize(aligned, 0);
    let len = buf.len() as u32;
    buf[..4].copy_from_slice(&len.to_ne_bytes());
}

fn push_rta(buf: &mut Vec<u8>, ty: u16, data: &[u8]) {
    let len = (4 + data.len()) as u16;
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&ty.to_ne_bytes());
    buf.extend_from_slice(data);
    let aligned = (buf.len() + 3) & !3;
    buf.resize(aligned, 0);
}

fn walk_rtas(buf: &[u8], mut f: impl FnMut(u16, &[u8])) {
    let mut off = 0;
    while off + 4 <= buf.len() {
        let len = u16::from_ne_bytes(buf[off..off + 2].try_into().unwrap()) as usize;
        let ty = u16::from_ne_bytes(buf[off + 2..off + 4].try_into().unwrap()) & 0x3FFF;
        if len < 4 || off + len > buf.len() {
            break;
        }
        f(ty, &buf[off + 4..off + len]);
        off += (len + 3) & !3;
    }
}
