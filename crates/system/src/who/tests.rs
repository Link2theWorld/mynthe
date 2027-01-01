//! `who` 模块测试：本机 TCP/UDP、IPv4 映射地址、通配 UDP、子进程、500 套接字测速、
//! 三个系统的字节解析单元测试以及乱数据测试。

use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::Command;
use std::time::Instant;

use model::Transport;
use socket2::{Domain, Protocol, Socket, Type};

use super::Who;

fn current_exe_str() -> String {
    std::env::current_exe().unwrap().to_string_lossy().into_owned()
}

fn same_exe(found: &str, expected: &str) -> bool {
    if found == expected {
        return true;
    }
    match (std::fs::canonicalize(found), std::fs::canonicalize(expected)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

#[cfg(unix)]
fn check_user(user: Option<u32>) {
    // SAFETY: 测试中读取本进程用户号无前置条件。
    #[allow(unsafe_code)]
    let uid = unsafe { libc::getuid() };
    assert_eq!(user, Some(uid));
}

#[cfg(target_os = "windows")]
fn check_user(user: Option<u32>) {
    assert_eq!(user, None);
}

/// 关掉以后很快就查不到。别的测试正好在起子进程时，那个子进程会短暂占着同一个套接字。
fn gone(who: &Who, transport: Transport, from: SocketAddr) -> bool {
    (0..100).any(|_| {
        let none = who.find(transport, from).is_none();
        if !none {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        none
    })
}

#[test]
fn tcp_ipv4_found_and_gone_after_close() {
    let who = Who::default();
    let exe = current_exe_str();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).unwrap();
    let (server, _) = listener.accept().unwrap();
    let local = client.local_addr().unwrap();

    let prog = who.find(Transport::Tcp, local).expect("应查到本机 TCP 连接");
    assert!(same_exe(&prog.path, &exe), "got={}, want={exe}", prog.path);
    check_user(prog.user);

    drop(client);
    drop(server);
    drop(listener);
    assert!(gone(&who, Transport::Tcp, local), "关掉后应查不到");
}

#[test]
fn tcp_ipv6_found_and_gone_after_close() {
    let Ok(listener) = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) else {
        return;
    };
    let who = Who::default();
    let exe = current_exe_str();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).unwrap();
    let (server, _) = listener.accept().unwrap();
    let local = client.local_addr().unwrap();

    let prog = who.find(Transport::Tcp, local).expect("应查到 IPv6 TCP 连接");
    assert!(same_exe(&prog.path, &exe), "got={}, want={exe}", prog.path);
    check_user(prog.user);

    drop(client);
    drop(server);
    drop(listener);
    assert!(gone(&who, Transport::Tcp, local), "关掉后应查不到");
}

#[test]
fn udp_ipv4_ipv6_wildcard_and_mapped() {
    let who = Who::default();
    let exe = current_exe_str();

    // 1. 绑定 127.0.0.1
    let u4 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let a4 = u4.local_addr().unwrap();
    let p4 = who.find(Transport::Udp, a4).expect("应查到 IPv4 UDP");
    assert!(same_exe(&p4.path, &exe));
    check_user(p4.user);
    drop(u4);
    assert!(gone(&who, Transport::Udp, a4), "关掉后应查不到");

    // 2. 绑定 ::1
    if let Ok(u6) = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)) {
        let a6 = u6.local_addr().unwrap();
        let p6 = who.find(Transport::Udp, a6).expect("应查到 IPv6 UDP");
        assert!(same_exe(&p6.path, &exe));
        drop(u6);
        assert!(gone(&who, Transport::Udp, a6), "关掉后应查不到");
    }

    // 3. 通配地址 0.0.0.0 上的 UDP，分别用 127.0.0.1 和 ::ffff:127.0.0.1 去查
    let wild4 = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let port4 = wild4.local_addr().unwrap().port();
    let p_lo = who.find(Transport::Udp, SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port4));
    assert!(same_exe(&p_lo.expect("通配 IPv4 UDP 应命中").path, &exe));
    let mapped = SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), port4);
    let p_map = who.find(Transport::Udp, mapped);
    assert!(same_exe(&p_map.expect("IPv4 映射地址查通配 UDP 应命中").path, &exe));
    drop(wild4);
    assert!(gone(&who, Transport::Udp, mapped), "关掉后应查不到");

    // 4. 双栈 IPv6 通配地址 [::] 上的 UDP，用 127.0.0.1 查也能对上
    if let Ok(sock) = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))
        && sock.set_only_v6(false).is_ok()
        && sock.bind(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0).into()).is_ok()
    {
        let dual: UdpSocket = sock.into();
        let port6 = dual.local_addr().unwrap().port();
        let q4 = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port6);
        let p_dual = who.find(Transport::Udp, q4);
        assert!(same_exe(&p_dual.expect("双栈 [::] UDP 用 IPv4 查应命中").path, &exe));
        drop(dual);
        assert!(gone(&who, Transport::Udp, q4), "关掉后应查不到");
    }
}

#[test]
fn tcp_ipv4_mapped_v6_socket_matches() {
    let Ok(sock) = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP)) else {
        return;
    };
    if sock.set_only_v6(false).is_err() {
        return;
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let dst_port = listener.local_addr().unwrap().port();
    let mapped_dst = SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), dst_port);
    sock.connect(&mapped_dst.into()).expect("双栈 IPv6 连 ::ffff:127.0.0.1 应成功");
    let client: TcpStream = sock.into();
    let (_server, peer) = listener.accept().unwrap();

    let who = Who::default();
    let exe = current_exe_str();
    let port = peer.port();
    let as_v4 = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port);
    let as_mapped = SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), port);

    assert!(same_exe(&who.find(Transport::Tcp, as_v4).expect("IPv4 形式应命中").path, &exe));
    assert!(same_exe(&who.find(Transport::Tcp, as_mapped).expect("映射形式应命中").path, &exe));
    drop(client);
}

#[test]
fn unused_port_and_non_local_return_none() {
    let who = Who::default();
    // 借一个端口再立刻释放。别的测试可能正好又拿去用了，那就换一个再看。
    let unused = || {
        let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        probe.local_addr().unwrap()
    };
    for transport in [Transport::Tcp, Transport::Udp] {
        assert!((0..20).any(|_| gone(&who, transport, unused())));
    }

    // RFC 5737 / RFC 3849 文档地址绝不是本机地址，必须直接给空。
    let remote4: SocketAddr = "198.51.100.42:443".parse().unwrap();
    let remote6: SocketAddr = "[2001:db8::42]:443".parse().unwrap();
    assert!(gone(&who, Transport::Tcp, remote4), "关掉后应查不到");
    assert!(gone(&who, Transport::Udp, remote6), "关掉后应查不到");
    assert_eq!(who.find(Transport::Tcp, SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)), None);
}

/// 子进程入口：由 `subprocess_pid_attributed_to_child` 启动，不单独做事。
#[test]
fn child_helper() {
    let Ok(target) = std::env::var("SYSTEM_WHO_CHILD_ADDR") else {
        return;
    };
    let mut stream = TcpStream::connect(target).unwrap();
    let mut buf = [0u8; 1];
    // 等父进程读完并关连接再退出，不靠 sleep。
    let _ = stream.read(&mut buf);
}

#[test]
fn subprocess_pid_attributed_to_child() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let exe = std::env::current_exe().unwrap();

    let mut child = Command::new(&exe)
        .args(["--exact", "who::tests::child_helper"])
        .env("SYSTEM_WHO_CHILD_ADDR", addr.to_string())
        .spawn()
        .unwrap();
    let child_pid = child.id();
    assert_ne!(child_pid, std::process::id());

    // 避免子进程启动失败时父进程在 `accept` 里无限卡住。
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    let (server, peer) = loop {
        match listener.accept() {
            Ok(pair) => break pair,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if let Some(status) = child.try_wait().unwrap() {
                    panic!("子进程提前退出: {status}");
                }
                assert!(Instant::now() < deadline, "等待子进程连接超时");
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => panic!("accept 失败: {e}"),
        }
    };
    let who = Who::default();
    let found_pid = who.find_pid(Transport::Tcp, peer);
    let found_prog = who.find(Transport::Tcp, peer);

    drop(server);
    let status = child.wait().unwrap();
    assert!(status.success());

    assert_eq!(found_pid, Some(child_pid), "应查到子进程编号而非自己");
    let prog = found_prog.expect("应查到子进程路径");
    assert!(same_exe(&prog.path, &exe.to_string_lossy()));
    assert_eq!(who.find(Transport::Tcp, peer), None, "子进程退出后应查不到");
}

#[test]
fn benchmark_500_sockets() {
    let sockets: Vec<UdpSocket> =
        (0..500).map(|_| UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap()).collect();
    let addrs: Vec<SocketAddr> = sockets.iter().map(|s| s.local_addr().unwrap()).collect();
    let exe = current_exe_str();

    let who = Who::default();
    let t0 = Instant::now();
    let first = who.find(Transport::Udp, addrs[0]).expect("头一次查应命中");
    let first_us = t0.elapsed().as_micros();
    assert!(same_exe(&first.path, &exe));

    let t1 = Instant::now();
    for &addr in &addrs[1..] {
        let got = who.find(Transport::Udp, addr).expect("接着查应命中");
        assert!(same_exe(&got.path, &exe));
    }
    let rest_total_us = t1.elapsed().as_micros();
    let rest_avg_ns = t1.elapsed().as_nanos() / (addrs.len() as u128 - 1);
    eprintln!(
        "[bench-500-udp] first={}us, rest_499_total={}us, rest_avg={}ns ({:.2}us)",
        first_us,
        rest_total_us,
        rest_avg_ns,
        rest_avg_ns as f64 / 1000.0,
    );
    drop(sockets);
}

#[cfg(target_os = "macos")]
fn scan_proc_pidfdinfo(my_uid: u32) -> (usize, usize, usize) {
    const PROC_ALL_PIDS: u32 = 1;
    const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
    let mut pids = vec![0i32; 4096];
    #[allow(unsafe_code)]
    let nbytes = unsafe {
        libc::proc_listpids(PROC_ALL_PIDS, 0, pids.as_mut_ptr().cast(), (pids.len() * 4) as i32)
    };
    let pid_count = (nbytes.max(0) as usize) / 4;
    let mut fds = vec![libc::proc_fdinfo { proc_fd: 0, proc_fdtype: 0 }; 1024];
    let mut sock_buf = [0u8; 792];
    let (mut fd_socks, mut other_procs) = (0usize, 0usize);
    let fd_sz = std::mem::size_of::<libc::proc_fdinfo>();
    let bsd_sz = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
    for &pid in &pids[..pid_count] {
        if pid <= 0 {
            continue;
        }
        #[allow(unsafe_code)]
        let got = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast(),
                (fds.len() * fd_sz) as i32,
            )
        };
        if got <= 0 {
            continue;
        }
        let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
        #[allow(unsafe_code)]
        if unsafe {
            libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, info.as_mut_ptr().cast(), bsd_sz)
        } == bsd_sz
        {
            #[allow(unsafe_code)]
            if unsafe { info.assume_init().pbi_uid } != my_uid {
                other_procs += 1;
            }
        }
        for fd in &fds[..(got as usize) / fd_sz] {
            if fd.proc_fdtype == libc::PROX_FDTYPE_SOCKET as u32 {
                #[allow(unsafe_code)]
                let n = unsafe {
                    libc::proc_pidfdinfo(
                        pid,
                        fd.proc_fd,
                        PROC_PIDFDSOCKETINFO,
                        sock_buf.as_mut_ptr().cast(),
                        792,
                    )
                };
                if n > 0 {
                    fd_socks += 1;
                }
            }
        }
    }
    (pid_count, fd_socks, other_procs)
}

#[cfg(target_os = "macos")]
#[test]
fn compare_mac_pcblist_vs_proc_pidfdinfo() {
    #[allow(unsafe_code)]
    let my_uid = unsafe { libc::getuid() };

    let t0 = Instant::now();
    let tcp_raw = super::mac::sysctl_bytes(c"net.inet.tcp.pcblist_n").unwrap_or_default();
    let udp_raw = super::mac::sysctl_bytes(c"net.inet.udp.pcblist_n").unwrap_or_default();
    let (mut pcb_tcp, mut pcb_udp) = (Vec::new(), Vec::new());
    super::mac_parse::parse_pcblist_n(&tcp_raw, true, &mut pcb_tcp, 32_768);
    super::mac_parse::parse_pcblist_n(&udp_raw, false, &mut pcb_udp, 32_768);
    let pcb_us = t0.elapsed().as_micros();
    let tcp_head_cnt = tcp_raw.get(4..8).map(|b| u32::from_ne_bytes(b.try_into().unwrap()));
    eprintln!(
        "[mac-raw] tcp_bytes={} tcp_head_cnt={tcp_head_cnt:?} udp_bytes={}",
        tcp_raw.len(),
        udp_raw.len()
    );
    let pcb_other: Vec<_> = pcb_tcp.iter().chain(&pcb_udp).filter(|e| e.uid != my_uid).collect();
    let pcb_other_paths =
        pcb_other.iter().filter(|e| super::mac::process_info(e.pid, Some(e.uid)).is_some()).count();

    let t1 = Instant::now();
    let (pid_count, fd_socks, fd_other_procs) = scan_proc_pidfdinfo(my_uid);
    eprintln!(
        "[mac-compare] pcblist_n={}us (tcp={} udp={} other_uid={} with_path={}) | proc_pidfdinfo={}us (pids={} socks={} other_uid_procs={})",
        pcb_us,
        pcb_tcp.len(),
        pcb_udp.len(),
        pcb_other.len(),
        pcb_other_paths,
        t1.elapsed().as_micros(),
        pid_count,
        fd_socks,
        fd_other_procs,
    );
}

/// 一次查好几条：次序对得上，查不到的空着，不影响别的。
#[test]
fn many_are_found_in_one_go() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    let conns: Vec<_> = (0..5).map(|_| std::net::TcpStream::connect(at).unwrap()).collect();
    let mut asks: Vec<_> =
        conns.iter().map(|c| (Transport::Tcp, c.local_addr().unwrap())).collect();
    // 一号端口没有人用。随便挑一个刚关掉的不行，别的程序马上会拿去用。
    let gone = "127.0.0.1:1".parse().unwrap();
    asks.insert(2, (Transport::Tcp, gone));
    asks.push((Transport::Udp, gone));
    asks.push((Transport::Tcp, "192.0.2.1:5".parse().unwrap()));
    let who = Who::default();
    for _ in 0..2 {
        let began = Instant::now();
        let found: Vec<_> = who.find_many(&asks).iter().map(Option::is_some).collect();
        println!("一次查八条用了 {:?}", began.elapsed());
        assert_eq!(found, [true, true, false, true, true, true, false, false]);
    }
}
