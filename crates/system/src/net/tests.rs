//! `net` 模块测试：本机回环绑定、默认出口、解析服务器、三系统报文解析、
//! 假时间防抖与睡醒检测、以及全部乱数据入口冒烟测试。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::mpsc;
use tokio::time::{Instant, advance};

use super::parse::{
    BSD_RTM_HDR_LEN, BSD_RTM_VERSION, LINUX_AF_INET, LINUX_AF_INET6, NLMSG_DONE, RTM_GETROUTE,
    RtOutcome, build_rtm_getroute, parse_bsd_event, parse_bsd_routes, parse_linux_event,
    parse_linux_routes, parse_resolv_conf, select_bsd_outlets, select_linux_outlets,
};
use super::watch::{Driver, EventSource, MAX_BATCH, QUIET, WAKE_POLL};
use super::{Outlet, Watch, bind, current, resolvers};

struct ChannelSource {
    rx: mpsc::UnboundedReceiver<()>,
}

impl EventSource for ChannelSource {
    async fn recv(&mut self) {
        if self.rx.recv().await.is_none() {
            std::future::pending().await
        }
    }
}

#[test]
fn bsd_routes_ignore_half_prefixes_and_prefer_unscoped() {
    let mut buf = Vec::new();
    let push_route = |dst: &mut Vec<u8>, if_idx: u16, flags: i32, v6: bool, mask_b0: u8| {
        let mut msg = vec![0u8; BSD_RTM_HDR_LEN];
        msg[2] = BSD_RTM_VERSION;
        msg[3] = 4; // RTM_GET
        msg[4..6].copy_from_slice(&if_idx.to_ne_bytes());
        msg[8..12].copy_from_slice(&flags.to_ne_bytes());
        msg[12..16].copy_from_slice(&(0x1i32 | 0x4i32).to_ne_bytes()); // RTA_DST | RTA_NETMASK
        if v6 {
            let mut sa_dst = [0u8; 28];
            sa_dst[0] = 28;
            sa_dst[1] = 30; // AF_INET6
            msg.extend_from_slice(&sa_dst);
            if mask_b0 == 0 {
                msg.extend_from_slice(&[0u8; 4]);
            } else {
                let mut sa_mask = [0u8; 28];
                sa_mask[0] = 28;
                sa_mask[1] = 30;
                sa_mask[8] = mask_b0;
                msg.extend_from_slice(&sa_mask);
            }
        } else {
            let mut sa_dst = [0u8; 16];
            sa_dst[0] = 16;
            sa_dst[1] = 2; // AF_INET
            msg.extend_from_slice(&sa_dst);
            if mask_b0 == 0 {
                msg.extend_from_slice(&[0u8; 4]);
            } else {
                let mut sa_mask = [0u8; 16];
                sa_mask[0] = 16;
                sa_mask[1] = 2;
                sa_mask[4] = mask_b0;
                msg.extend_from_slice(&sa_mask);
            }
        }
        let len = msg.len() as u16;
        msg[0..2].copy_from_slice(&len.to_ne_bytes());
        dst.extend_from_slice(&msg);
    };

    let up = 0x1;
    let ifscope = 0x0100_0000;
    // 0/1 覆盖路由（掩码 128.0.0.0），必须忽略！
    push_route(&mut buf, 9, up, false, 0x80);
    // 带 IFSCOPE 的 en0 排在前面，没带 IFSCOPE 的 utun3 排在后面
    push_route(&mut buf, 4, up | ifscope, false, 0);
    push_route(&mut buf, 7, up, false, 0);
    // IPv6 默认路由：utun5（我们的虚拟网卡）和 en0（带 IFSCOPE）
    push_route(&mut buf, 5, up, true, 0);
    push_route(&mut buf, 4, up | ifscope, true, 0);

    let names = |idx: u32| match idx {
        4 => Some(Box::from("en0")),
        5 => Some(Box::from("utun5")),
        7 => Some(Box::from("utun3")),
        9 => Some(Box::from("utun9")),
        _ => None,
    };

    let parsed = parse_bsd_routes(&buf);
    // 跳过 0/1，剩下的 4 条都是前缀 0。
    assert_eq!(parsed.len(), 4);

    // 排除 utun5 时：v4 选未带 IFSCOPE 的 utun3（别的 VPN 也要认），v6 退回带 IFSCOPE 的 en0。
    let outlets = select_bsd_outlets(&parsed, Some("utun5"), names);
    assert_eq!(outlets.v4, Some(Outlet { index: 7, name: Box::from("utun3") }));
    assert_eq!(outlets.v6, Some(Outlet { index: 4, name: Box::from("en0") }));
}

#[test]
fn bsd_and_linux_watch_event_parsers() {
    let make_bsd = |kind: u8, ver: u8| -> Vec<u8> {
        let mut msg = vec![0u8; 16];
        msg[0..2].copy_from_slice(&16u16.to_ne_bytes());
        msg[2] = ver;
        msg[3] = kind;
        msg
    };
    assert!(parse_bsd_event(&make_bsd(0x01, BSD_RTM_VERSION))); // RTM_ADD
    assert!(parse_bsd_event(&make_bsd(0x0c, BSD_RTM_VERSION))); // RTM_NEWADDR
    assert!(parse_bsd_event(&make_bsd(0x0e, BSD_RTM_VERSION))); // RTM_IFINFO
    assert!(!parse_bsd_event(&make_bsd(0x07, BSD_RTM_VERSION))); // RTM_MISS 忽略
    assert!(!parse_bsd_event(&make_bsd(0x01, 4))); // 版本不对

    let make_nl = |kind: u16| -> Vec<u8> {
        let mut msg = vec![0u8; 16];
        msg[0..4].copy_from_slice(&16u32.to_ne_bytes());
        msg[4..6].copy_from_slice(&kind.to_ne_bytes());
        msg
    };
    assert!(parse_linux_event(&make_nl(16))); // RTM_NEWLINK
    assert!(parse_linux_event(&make_nl(20))); // RTM_NEWADDR
    assert!(parse_linux_event(&make_nl(24))); // RTM_NEWROUTE
    assert!(!parse_linux_event(&make_nl(26))); // RTM_GETROUTE 忽略
}

#[test]
fn linux_routes_main_table_lowest_metric_and_except() {
    let req = build_rtm_getroute(LINUX_AF_INET, 3);
    assert_eq!(u32::from_ne_bytes(req[0..4].try_into().unwrap()), 28);
    assert_eq!(u16::from_ne_bytes(req[4..6].try_into().unwrap()), RTM_GETROUTE);

    let mut data = Vec::new();
    let push_rt = |dst: &mut Vec<u8>, fam: u8, dst_len: u8, table: u32, oif: u32, metric: u32| {
        let mut pkt = vec![0u8; 16 + 12];
        pkt[4..6].copy_from_slice(&24u16.to_ne_bytes()); // RTM_NEWROUTE
        pkt[16] = fam;
        pkt[17] = dst_len;
        pkt[20] = if table <= 255 { table as u8 } else { 0 };
        pkt[23] = 1; // RTN_UNICAST
        let mut add_attr = |kind: u16, val: u32| {
            pkt.extend_from_slice(&8u16.to_ne_bytes());
            pkt.extend_from_slice(&kind.to_ne_bytes());
            pkt.extend_from_slice(&val.to_ne_bytes());
        };
        add_attr(15, table); // RTA_TABLE
        add_attr(4, oif); // RTA_OIF
        add_attr(6, metric); // RTA_PRIORITY
        let len = pkt.len() as u32;
        pkt[0..4].copy_from_slice(&len.to_ne_bytes());
        dst.extend_from_slice(&pkt);
    };

    // 非 main 表（table 100）：应忽略
    push_rt(&mut data, LINUX_AF_INET, 0, 100, 1, 1);
    // 前缀长度 1（0/1）：应忽略
    push_rt(&mut data, LINUX_AF_INET, 1, 254, 1, 1);
    // main 表三条默认路由：tun0 跃点最小（被 except 跳过），wlan0 跃点 600，eth0 跃点 100
    push_rt(&mut data, LINUX_AF_INET, 0, 254, 9, 10);
    push_rt(&mut data, LINUX_AF_INET, 0, 254, 3, 600);
    push_rt(&mut data, LINUX_AF_INET, 0, 254, 2, 100);
    // IPv6 main 表默认路由
    push_rt(&mut data, LINUX_AF_INET6, 0, 254, 3, 50);

    let mut done = vec![0u8; 16];
    done[0..4].copy_from_slice(&16u32.to_ne_bytes());
    done[4..6].copy_from_slice(&NLMSG_DONE.to_ne_bytes());
    data.extend_from_slice(&done);

    let mut routes = Vec::new();
    assert_eq!(parse_linux_routes(&data, &mut routes), RtOutcome::Done);
    assert_eq!(routes.len(), 4);

    let names = |idx: u32| match idx {
        2 => Some(Box::from("eth0")),
        3 => Some(Box::from("wlan0")),
        9 => Some(Box::from("tun0")),
        _ => None,
    };
    let outlets = select_linux_outlets(&routes, Some("tun0"), names);
    assert_eq!(outlets.v4, Some(Outlet { index: 2, name: Box::from("eth0") }));
    assert_eq!(outlets.v6, Some(Outlet { index: 3, name: Box::from("wlan0") }));
}

#[test]
fn resolv_conf_dedup_link_local_and_except() {
    let text = "\
# 注释
nameserver 1.1.1.1
nameserver 1.1.1.1 ; 重复
nameserver 198.18.0.2 # 指向虚拟网卡
nameserver fe80::1%en0
nameserver fe80::1%4
nameserver fe80::2%utun5
nameserver 2001:4860:4860::8888
";
    let zone = |z: &str| match z {
        "en0" => Some(4),
        "utun5" => Some(9),
        _ => None,
    };
    let skip_ip = |ip: IpAddr| ip == IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2));
    let got = parse_resolv_conf(text, Some("utun5"), Some(9), zone, skip_ip);
    assert_eq!(
        got,
        vec![
            SocketAddr::new(Ipv4Addr::new(1, 1, 1, 1).into(), 53),
            SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 53, 0, 4)),
            SocketAddr::new("2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap().into(), 53),
        ]
    );
}

#[test]
fn bind_loopback_and_connect_localhost() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let dst = listener.local_addr().unwrap();

    #[cfg(unix)]
    let lo = {
        let name = if cfg!(any(target_os = "macos", target_os = "ios")) { "lo0" } else { "lo" };
        let index = super::unix::if_index(name).expect("应查到本机回环网卡编号");
        Some(Outlet { index, name: Box::from(name) })
    };
    #[cfg(target_os = "windows")]
    let lo = super::windows::loopback_outlet();

    if let Some(lo) = lo {
        let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        bind(&sock, &lo, false).expect("绑定到回环网卡应成功");
        sock.connect(&dst.into()).expect("绑定回环后应能连 127.0.0.1");
        let _ = listener.accept().unwrap();
    }

    // 编号 0 / 空名字必须报错，不许悄悄当没事。
    let bad = Outlet { index: 0, name: Box::from("") };
    let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
    assert!(bind(&sock, &bad, false).is_err());
}

#[test]
fn live_current_and_resolvers_sanity() {
    match current(None) {
        Ok(outlets) => {
            eprintln!("[net-current] v4={:?} v6={:?}", outlets.v4, outlets.v6);
            if let Some(v4) = &outlets.v4 {
                let without = current(Some(&v4.name)).unwrap();
                assert_ne!(without.v4.as_ref().map(|o| &o.name), Some(&v4.name));
            }
        }
        Err(err) => {
            // 沙盒可能拦截路由接口，记录原因供汇报。
            eprintln!("[net-current-err] kind={:?}", err.kind());
        }
    }
    let dns = resolvers(None);
    for (i, a) in dns.iter().enumerate() {
        assert_eq!(a.port(), 53);
        assert!(!dns[i + 1..].contains(a), "解析服务器不应重复");
    }
}

#[tokio::test(start_paused = true)]
async fn watch_debounces_quiet_300ms_and_caps_at_2s() {
    let wall = Arc::new(Mutex::new(UNIX_EPOCH + Duration::from_secs(1_700_000_000)));
    let wall_ref = Arc::clone(&wall);
    let mut driver = Driver::with_wall(move || *wall_ref.lock().unwrap());
    let (tx, rx) = mpsc::unbounded_channel();
    let mut source = ChannelSource { rx };

    // 1. 连发 3 条间隔 150ms 的事件：应在最后一条后安静 300ms 才响一次。
    let start = Instant::now();
    let tx_burst = tx.clone();
    let feeder = tokio::spawn(async move {
        tx_burst.send(()).unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        tx_burst.send(()).unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        tx_burst.send(()).unwrap();
    });
    driver.changed(&mut source).await;
    feeder.await.unwrap();
    assert_eq!(start.elapsed(), Duration::from_millis(300) + QUIET);

    // 2. 持续每 100ms 发事件超过 3 秒：最多攒 2 秒也必须响一次。
    let start2 = Instant::now();
    let tx_storm = tx.clone();
    let storm = tokio::spawn(async move {
        for _ in 0..30 {
            let _ = tx_storm.send(());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    driver.changed(&mut source).await;
    assert_eq!(start2.elapsed(), MAX_BATCH);
    storm.abort();
}

#[tokio::test(start_paused = true)]
async fn watch_detects_sleep_wake_drift() {
    let base_mono = Instant::now();
    let base_wall = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let extra_jump = Arc::new(Mutex::new(Duration::ZERO));
    let jump_ref = Arc::clone(&extra_jump);

    let mut driver = Driver::with_wall(move || {
        let elapsed = base_mono.elapsed();
        let jump = *jump_ref.lock().unwrap();
        base_wall + elapsed + jump
    });
    let (_tx, rx) = mpsc::unbounded_channel();
    let mut source = ChannelSource { rx };

    // 正常走过 10 秒没有休眠差值：不应触发。
    let mut fut = Box::pin(driver.changed(&mut source));
    assert!(tokio::time::timeout(Duration::from_secs(10), &mut fut).await.is_err());

    // 模拟电脑休眠：墙上时间多跳了 8 秒（>= 5 秒），下一次检查应触发并在 300ms 安静后返回。
    *extra_jump.lock().unwrap() = Duration::from_secs(8);
    let before = Instant::now();
    tokio::time::timeout(WAKE_POLL + QUIET + Duration::from_millis(50), &mut fut)
        .await
        .expect("睡醒差值超过 5 秒应触发通知");
    assert!(before.elapsed() >= QUIET);
    advance(Duration::from_millis(1)).await;
}

#[tokio::test]
async fn live_watch_starts_and_drops_cleanly() {
    match Watch::start() {
        Ok(watch) => drop(watch),
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {}
        Err(err) => panic!("Watch::start 意外失败: {err}"),
    }
}

#[test]
fn all_fuzz_entries_survive_arbitrary_bytes() {
    let mut samples: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0],
        vec![0xff; 4],
        vec![0; 128],
        vec![0xff; 128],
        b"nameserver 1.1.1.1\nnameserver fe80::1%en0\n".to_vec(),
    ];
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    for len in [1usize, 7, 16, 24, 64, 92, 256, 1024] {
        let mut buf = Vec::with_capacity(len);
        for _ in 0..len {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            buf.push((seed >> 56) as u8);
        }
        samples.push(buf);
    }
    for (name, func) in crate::FUZZ {
        for sample in &samples {
            func(sample);
        }
        assert!(!name.is_empty());
    }
}

/// 对方不收，就看得出积压；收完了就没有了。
#[cfg(unix)]
#[test]
fn backlog_counts_what_is_not_acknowledged() {
    use std::io::{Read, Write};
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut here = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut there, _) = listener.accept().unwrap();
    let left = super::backlog(&here).unwrap();
    assert_eq!(left(), Some(0));
    here.set_nonblocking(true).unwrap();
    let mut sent = 0;
    while let Ok(n) = here.write(&[7; 65536]) {
        sent += n;
    }
    assert!(left().unwrap() > 0);
    there.read_exact(&mut vec![0; sent]).unwrap();
    for _ in 0..500 {
        if left() == Some(0) {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("都收完了，还说有 {:?} 字节没确认", left());
}
