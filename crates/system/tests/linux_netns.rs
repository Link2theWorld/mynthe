//! 需要管理员身份的 Linux 网络隔离空间集成测试。
//!
//! 管：在 `unshare(CLONE_NEWNET)` 创建的全新网络命名空间里真开虚拟网卡、核对三种 `routes`、
//! `except`、IPv6 拒绝路由、正常丢掉与 `SIGKILL` 强杀后的清理、以及 TPROXY TCP/UDP。
//! 不管：宿主机真实网络（所有操作严格隔离在新 netns 内，绝不碰宿主机网卡和路由）。

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use std::io::{self, BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream as StdTcp, UdpSocket as StdUdp};
use std::os::fd::RawFd;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use common::{
    TestNl, bring_up_interface, if_index, route_source_ip, run_in_netns, setup_dummy_outlet,
    switch_interface,
};
use model::{Net, Own, Routes, TunSpec};
use stack::Packets;
use system::card::{Card, Handle};
use system::tproxy;
use system::tun::Tun;
use tokio::runtime::Runtime;

const SIGKILL_CHILD_ENV: &str = "MYNTHE_TUN_SIGKILL_CHILD";

fn own(s: &str) -> Own {
    let (ip, bits) = s.split_once('/').unwrap();
    Own { ip: ip.parse().unwrap(), bits: bits.parse().unwrap() }
}

fn net(s: &str) -> Net {
    Net::parse(s).unwrap()
}

fn spec(name: &str, routes: Routes) -> TunSpec {
    let address = vec![own("198.18.0.1/16")];
    let name = name.into();
    TunSpec { name, address, mtu: 1500, routes, except: Vec::new(), take_names: false }
}

/// 本机从 `from` 发一个包，看是不是进了虚拟网卡。
fn lands_in(rt: &Runtime, tun: &Tun, from: &str, to: &str) -> bool {
    let socket = StdUdp::bind(from).unwrap();
    socket.send_to(b"where", to).unwrap();
    let packets = tun.packets();
    let wanted: std::net::SocketAddrV4 = to.parse().unwrap();
    let wanted = wanted.ip().octets();
    rt.block_on(async {
        let mut got: Vec<BytesMut> = Vec::new();
        let wait = async {
            while !got.iter().any(|p| p.get(16..20) == Some(&wanted)) {
                packets.recv(&mut got).await.unwrap();
            }
        };
        tokio::time::timeout(Duration::from_millis(300), wait).await.is_ok()
    })
}

#[test]
#[ignore = "要管理员身份，在虚拟机里跑，见 scripts/test_linux_system.sh"]
fn open_tun_and_drop_cleans_routes() {
    run_in_netns(|rt| {
        let _dummy = setup_dummy_outlet("dummy0");
        let spec = TunSpec {
            name: "nc_test0".into(),
            address: vec![own("198.18.0.1/16"), own("fd99::1/64")],
            mtu: 1400,
            routes: Routes::All,
            except: Vec::new(),
            take_names: false,
        };
        let tun = Tun::open(&spec).unwrap();
        assert_eq!(tun.name(), "nc_test0");
        let tun_idx = if_index("nc_test0");
        assert_ne!(tun_idx, 0);

        let packets = tun.packets();
        let udp = StdUdp::bind("0.0.0.0:0").unwrap();
        udp.send_to(b"ping-tun", "8.8.8.8:5353").unwrap();
        rt.block_on(async {
            let mut batch: Vec<BytesMut> = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), packets.recv(&mut batch))
                .await
                .unwrap()
                .unwrap();
            assert!(!batch.is_empty());
        });

        drop(packets);
        drop(tun);

        assert_eq!(if_index("nc_test0"), 0);
        let mut nl = TestNl::open();
        assert_eq!(nl.count_routes_for_oif(false, tun_idx), 0);
        assert_eq!(nl.count_routes_for_oif(true, tun_idx), 0);
        assert_eq!(nl.count_rules_in_pref_range(false, 9000, 9020), 0);
        assert_eq!(nl.count_rules_in_pref_range(true, 9000, 9020), 0);
    });
}

#[test]
#[ignore = "要管理员身份，在虚拟机里跑，见 scripts/test_linux_system.sh"]
fn routes_all_only_outside_and_except() {
    run_in_netns(|_rt| {
        let _dummy = setup_dummy_outlet("dummy0");
        let tun_ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1));
        let dummy_ip = IpAddr::V4(Ipv4Addr::new(10, 99, 0, 2));

        {
            let spec =
                TunSpec { except: vec![net("100.64.0.0/10")], ..spec("nc_all", Routes::All) };
            let _tun = Tun::open(&spec).unwrap();
            assert_eq!(route_source_ip("8.8.8.8:53".parse().unwrap()).unwrap(), tun_ip);
            assert_eq!(route_source_ip("100.64.1.1:53".parse().unwrap()).unwrap(), dummy_ip);
            assert_eq!(route_source_ip("10.99.0.5:53".parse().unwrap()).unwrap(), dummy_ip);
        }

        {
            let spec = TunSpec {
                except: vec![net("10.88.1.0/24")],
                ..spec("nc_only", Routes::Only(vec![net("10.88.0.0/16")]))
            };
            let _tun = Tun::open(&spec).unwrap();
            assert_eq!(route_source_ip("10.88.2.1:53".parse().unwrap()).unwrap(), tun_ip);
            assert_eq!(route_source_ip("10.88.1.9:53".parse().unwrap()).unwrap(), dummy_ip);
            assert_eq!(route_source_ip("8.8.8.8:53".parse().unwrap()).unwrap(), dummy_ip);
        }

        {
            let spec = spec("nc_out", Routes::Outside);
            let _tun = Tun::open(&spec).unwrap();
            assert_eq!(route_source_ip("8.8.8.8:53".parse().unwrap()).unwrap(), dummy_ip);
            let mut nl = TestNl::open();
            assert_eq!(nl.count_rules_in_pref_range(false, 9000, 9020), 0);
        }
    });
}

#[test]
#[ignore = "要管理员身份，在虚拟机里跑，见 scripts/test_linux_system.sh"]
fn ipv6_rejected_when_no_v6_address() {
    run_in_netns(|rt| {
        let _dummy = setup_dummy_outlet("dummy0");
        let spec = spec("nc_nov6", Routes::All);
        let tun = Tun::open(&spec).unwrap();

        // 送进网卡由我们回绝：程序马上知道不通，改用 IPv4。
        let packets = tun.packets();
        let answering = rt.spawn(async move {
            let mut got = Vec::new();
            while packets.recv(&mut got).await.is_ok() {}
            got.iter().filter(|p| p.first().is_some_and(|b| b >> 4 == 6)).count()
        });
        let connect = tokio::net::TcpStream::connect("[2606:4700::1]:443");
        let refused = rt.block_on(tokio::time::timeout(Duration::from_millis(300), connect));
        assert!(refused.expect("要马上回绝，不能干等").is_err());
        assert_eq!(
            route_source_ip("[::1]:53".parse().unwrap()).unwrap(),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );

        drop(tun);
        assert_eq!(rt.block_on(answering).unwrap(), 0, "IPv6 报文不该交上去");
        assert_eq!(
            route_source_ip("[2606:4700::1]:443".parse().unwrap()).unwrap(),
            IpAddr::V6("2001:db8:99::2".parse().unwrap())
        );
    });
}

#[test]
#[ignore = "要管理员身份，在虚拟机里跑，见 scripts/test_linux_system.sh"]
fn sigkill_leaves_no_broken_routes() {
    if std::env::var_os(SIGKILL_CHILD_ENV).is_some() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let _guard = rt.enter();
        let spec = spec("nc_kill", Routes::All);
        let _tun = Tun::open(&spec).unwrap();
        let mut out = io::stdout();
        writeln!(out, "READY").unwrap();
        out.flush().unwrap();
        std::thread::sleep(Duration::from_secs(60));
        return;
    }

    run_in_netns(|_rt| {
        let _dummy = setup_dummy_outlet("dummy0");
        let exe = std::env::current_exe().unwrap();
        let mut child = Command::new(exe)
            .args(["--exact", "sigkill_leaves_no_broken_routes", "--ignored", "--nocapture"])
            .env(SIGKILL_CHILD_ENV, "1")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();

        // 前面几行是测试程序自己打印的标题。
        let reader = BufReader::new(child.stdout.take().unwrap());
        assert!(reader.lines().any(|line| line.unwrap().ends_with("READY")));

        assert_ne!(if_index("nc_kill"), 0);
        let mut nl = TestNl::open();
        assert_ne!(nl.count_routes_for_oif(true, if_index("nc_kill")), 0);

        child.kill().unwrap();
        let _ = child.wait().unwrap();

        assert_eq!(if_index("nc_kill"), 0);
        assert_eq!(
            route_source_ip("8.8.8.8:53".parse().unwrap()).unwrap(),
            IpAddr::V4(Ipv4Addr::new(10, 99, 0, 2))
        );
        assert_eq!(
            route_source_ip("[2606:4700::1]:443".parse().unwrap()).unwrap(),
            IpAddr::V6("2001:db8:99::2".parse().unwrap())
        );
    });
}

#[test]
#[ignore = "要管理员身份，在虚拟机里跑，见 scripts/test_linux_system.sh"]
fn renew_restores_deleted_routes() {
    run_in_netns(|_rt| {
        let _dummy = setup_dummy_outlet("dummy0");
        let spec = spec("nc_renew", Routes::All);
        let tun = Tun::open(&spec).unwrap();
        let tun_idx = if_index("nc_renew");
        let mut nl = TestNl::open();
        let table = nl.find_table_for_oif(false, tun_idx).unwrap();
        nl.del_route(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 1, table, tun_idx);
        assert_eq!(
            route_source_ip("8.8.8.8:53".parse().unwrap()).unwrap(),
            IpAddr::V4(Ipv4Addr::new(10, 99, 0, 2))
        );

        tun.renew().unwrap();
        assert_eq!(
            route_source_ip("8.8.8.8:53".parse().unwrap()).unwrap(),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))
        );
    });
}

/// 一张开好的真网卡，只有描述符，和安卓上界面交过来的一样。
fn given(name: &str) -> RawFd {
    // SAFETY: 路径是以零结尾的文字，`req` 全是数字；开起来的描述符交给调用的人。
    unsafe {
        let fd = libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        assert!(fd >= 0, "{}", io::Error::last_os_error());
        let mut req: libc::ifreq = std::mem::zeroed();
        for (to, &from) in req.ifr_name.iter_mut().zip(name.as_bytes()) {
            *to = from as libc::c_char;
        }
        req.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
        assert_eq!(libc::ioctl(fd, libc::TUNSETIFF as _, &req), 0);
        bring_up_interface(name);
        fd
    }
}

/// 开始收，收到头才回来。
fn until_it_ends(packets: Arc<dyn Packets>) -> tokio::task::JoinHandle<io::Error> {
    tokio::spawn(async move {
        loop {
            if let Err(e) = packets.recv(&mut Vec::new()).await {
                return e;
            }
        }
    })
}

/// 系统把交过来的网卡删掉，或者关停（安卓上用户关掉 VPN、别的 VPN 抢走就是这样），都要知道。
#[test]
#[ignore = "要管理员身份，在虚拟机里跑，见 scripts/test_linux_system.sh"]
fn a_given_card_that_goes_away_is_noticed() {
    run_in_netns(|rt| {
        rt.block_on(async {
            for how in ["删掉", "关停，有东西要发", "关停，界面来问"] {
                let card = Card::new(Handle::take(given("given0"), true), false, true).unwrap();
                let card = Arc::new(card);
                let end = until_it_ends(card.clone());
                tokio::time::sleep(Duration::from_millis(50)).await;
                card.check();
                tokio::time::sleep(Duration::from_millis(50)).await;
                assert!(!end.is_finished(), "{how}：好好的就说没了");
                if how == "删掉" {
                    TestNl::open().delete_link(if_index("given0"));
                } else {
                    switch_interface("given0", false);
                }
                match how {
                    "关停，有东西要发" => {
                        let mut packet = BytesMut::zeroed(20);
                        packet[0] = 0x45;
                        assert!(card.send(&mut vec![packet]).await.is_err());
                    }
                    "关停，界面来问" => card.check(),
                    _ => {}
                }
                let end = tokio::time::timeout(Duration::from_secs(1), end).await;
                println!("{how}：{}", end.unwrap_or_else(|_| panic!("{how}：没发现")).unwrap());
            }
        });
    });
}

/// 自己开的也一样：网卡没了，网络变化来的时候就停下，好让上面另开一张。
#[test]
#[ignore = "要管理员身份，在虚拟机里跑，见 scripts/test_linux_system.sh"]
fn our_own_card_that_goes_away_is_noticed() {
    run_in_netns(|rt| {
        rt.block_on(async {
            for delete in [true, false] {
                let tun = Tun::open(&spec("nc_gone", Routes::All)).unwrap();
                let end = until_it_ends(tun.packets());
                tun.renew().unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
                assert!(!end.is_finished(), "好好的就说没了");
                if delete {
                    TestNl::open().delete_link(if_index("nc_gone"));
                } else {
                    switch_interface("nc_gone", false);
                }
                tun.renew().unwrap();
                tokio::time::timeout(Duration::from_secs(1), end).await.expect("没发现").unwrap();
            }
        });
    });
}

#[test]
#[ignore = "要管理员身份，在虚拟机里跑，见 scripts/test_linux_system.sh"]
fn binding_to_the_real_card_does_not_slip_past() {
    run_in_netns(|rt| {
        let _dummy = setup_dummy_outlet("dummy0");
        let conf = |card: &str| format!("/proc/sys/net/ipv4/conf/{card}/rp_filter");
        for card in ["all", "dummy0"] {
            std::fs::write(conf(card), "2").unwrap();
        }
        let tun = Tun::open(&spec("nc_rpf", Routes::All)).unwrap();
        let mut nl = TestNl::open();
        // 浏览器的实时通话会自己绑物理口的地址。系统没开严格核对时，一点口子都不留。
        assert_eq!(nl.count_rules_in_pref_range(false, 9010, 9010), 0);
        assert!(lands_in(rt, &tun, "0.0.0.0:0", "8.8.8.8:3478"));
        assert!(lands_in(rt, &tun, "10.99.0.2:0", "8.8.8.8:3478"));

        // 开着严格核对：收回包要留一条，只认管理员；系统的设置不动。
        std::fs::write(conf("dummy0"), "1").unwrap();
        std::fs::write(conf("all"), "0").unwrap();
        tun.renew().unwrap();
        assert_eq!(nl.count_rules_in_pref_range(false, 9010, 9010), 1);
        assert_eq!(std::fs::read_to_string(conf("dummy0")).unwrap().trim(), "1");
        assert!(lands_in(rt, &tun, "0.0.0.0:0", "8.8.8.8:3478"));

        drop(tun);
        assert_eq!(nl.count_rules_in_pref_range(false, 8990, 9020), 0);
    });
}

#[test]
#[ignore = "要管理员身份，在虚拟机里跑，见 scripts/test_linux_system.sh"]
fn names_asked_of_the_router_are_taken_too() {
    run_in_netns(|rt| {
        let _dummy = setup_dummy_outlet("dummy0");
        for (take_names, taken) in [(true, true), (false, false)] {
            let spec = TunSpec { take_names, ..spec("nc_names", Routes::All) };
            let tun = Tun::open(&spec).unwrap();
            assert_eq!(lands_in(rt, &tun, "0.0.0.0:0", "10.99.0.1:53"), taken);
            assert!(!lands_in(rt, &tun, "0.0.0.0:0", "10.99.0.1:80"), "局域网照旧直连");
        }
    });
}

#[test]
#[ignore = "要管理员身份，在虚拟机里跑，见 scripts/test_linux_system.sh"]
fn tproxy_tcp_and_udp_v4_and_v6() {
    run_in_netns(|rt| {
        let mut nl = TestNl::open();
        let lo_idx = if_index("lo");
        let foreign_v4 = Ipv4Addr::new(198, 51, 100, 1);
        let foreign_v6: Ipv6Addr = "2001:db8:cafe::1".parse().unwrap();
        nl.add_route(IpAddr::V4(foreign_v4), 32, 255, lo_idx, libc::RTN_LOCAL);
        nl.add_route(IpAddr::V6(foreign_v6), 128, 255, lo_idx, libc::RTN_LOCAL);

        rt.block_on(async {
            for target in [
                SocketAddr::new(IpAddr::V4(foreign_v4), 18443),
                SocketAddr::new(IpAddr::V6(foreign_v6), 18443),
            ] {
                let listener = tproxy::listen(target).unwrap();
                let client = StdTcp::connect(target).unwrap();
                let (accepted, _) = listener.accept().await.unwrap();
                assert_eq!(accepted.local_addr().unwrap(), target);
                assert_eq!(tproxy::original(&accepted).unwrap(), None);
                drop(client);

                let udp_target = SocketAddr::new(target.ip(), 18053);
                let pkt_rx = tproxy::Packets::listen(udp_target).unwrap();
                let bind = if target.is_ipv6() { "[::1]:0" } else { "127.0.0.1:0" };
                let sender = StdUdp::bind(bind).unwrap();
                for i in 0..4u8 {
                    sender.send_to(&[b'p', i], udp_target).unwrap();
                }
                let mut buf = [0u8; 64];
                for i in 0..4u8 {
                    let (n, src, orig) = pkt_rx.recv(&mut buf).await.unwrap();
                    assert_eq!(&buf[..n], &[b'p', i]);
                    assert_eq!(src, sender.local_addr().unwrap());
                    assert_eq!(orig, udp_target);
                }

                let spoof = SocketAddr::new(target.ip(), 18099);
                let s1 = tproxy::speak_as(spoof).unwrap();
                let s2 = tproxy::speak_as(spoof).unwrap();
                let s3 = tproxy::speak_as(spoof).unwrap();
                let peer = StdUdp::bind(bind).unwrap();
                s1.send_to(b"reply-1", peer.local_addr().unwrap()).unwrap();
                s2.send_to(b"reply-2", peer.local_addr().unwrap()).unwrap();
                let mut rbuf = [0u8; 32];
                let (n1, from1) = peer.recv_from(&mut rbuf).unwrap();
                assert_eq!((&rbuf[..n1], from1), (&b"reply-1"[..], spoof));
                let (n2, from2) = peer.recv_from(&mut rbuf).unwrap();
                assert_eq!((&rbuf[..n2], from2), (&b"reply-2"[..], spoof));
                drop(s3);
            }
        });
    });
}
