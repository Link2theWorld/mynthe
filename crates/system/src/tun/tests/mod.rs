//! 虚拟网卡纯逻辑单元测试（无需管理员身份）：配置校验、网段差集、BSD/Netlink 路由报文编解码、
//! 乱数据入口冒烟测试与非 Linux TPROXY 行为检查。

mod gso;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use model::{Net, Own, Routes, TunSpec};

use super::netlink::{
    self, NetlinkMsg, RT_TABLE_MAIN, RTN_UNICAST, RTN_UNREACHABLE, RouteSpec, RuleSpec,
};
use super::plan::{self, TargetOs, V4Prefix, V6Prefix};
use super::rtmsg::{self, RTF_HOST, RTM_ADD, RTM_DELETE, RTM_GET, RouteAddr, RouteTarget};
use super::{FUZZ, TunError};

fn own(text: &str) -> Own {
    let (ip, bits) = text.split_once('/').unwrap();
    Own { ip: ip.parse().unwrap(), bits: bits.parse().unwrap() }
}

fn net(text: &str) -> Net {
    Net::parse(text).unwrap()
}

fn v4_contains(prefixes: &[V4Prefix], ip: Ipv4Addr) -> bool {
    prefixes.iter().any(|p| Net::new(IpAddr::V4(p.addr), p.bits).unwrap().contains(IpAddr::V4(ip)))
}

fn v6_contains(prefixes: &[V6Prefix], ip: Ipv6Addr) -> bool {
    prefixes.iter().any(|p| Net::new(IpAddr::V6(p.addr), p.bits).unwrap().contains(IpAddr::V6(ip)))
}

#[test]
fn validate_names_for_all_platforms() {
    assert_eq!(plan::validate_name("", TargetOs::MacOs).unwrap(), None);
    assert_eq!(plan::validate_name("utun", TargetOs::MacOs).unwrap(), None);
    assert_eq!(plan::validate_name("utun0", TargetOs::MacOs).unwrap().as_deref(), Some("utun0"));
    assert_eq!(plan::validate_name("utun12", TargetOs::MacOs).unwrap().as_deref(), Some("utun12"));
    for bad in ["tun0", "mynthe", "utun01", "utun-1", "utunabc", "utun70000", "utun 1"] {
        assert!(plan::validate_name(bad, TargetOs::MacOs).is_err(), "{bad}");
    }

    assert_eq!(plan::validate_name("", TargetOs::Linux).unwrap(), None);
    assert_eq!(plan::validate_name("tun0", TargetOs::Linux).unwrap().as_deref(), Some("tun0"));
    assert!(plan::validate_name("1234567890123456", TargetOs::Linux).is_err());
    assert!(plan::validate_name("bad/name", TargetOs::Linux).is_err());
    assert!(plan::validate_name("bad name", TargetOs::Linux).is_err());

    assert_eq!(plan::validate_name("", TargetOs::Windows).unwrap(), None);
    assert_eq!(
        plan::validate_name("My Tun", TargetOs::Windows).unwrap().as_deref(),
        Some("My Tun")
    );
    assert!(plan::validate_name(&"a".repeat(128), TargetOs::Windows).is_err());
}

#[test]
fn prepare_validates_addresses_and_mtu() {
    let mut spec = TunSpec {
        name: "".into(),
        address: vec![own("198.18.0.1/16")],
        mtu: 576,
        routes: Routes::All,
        except: Vec::new(),
        take_names: true,
    };
    assert!(plan::prepare(&spec, TargetOs::Linux).is_ok());
    // Mac 上我们自己会再加一个 IPv6 地址，写的太小就抬高，不能说是写错了。
    assert_eq!(plan::prepare(&spec, TargetOs::MacOs).unwrap().mtu, 1280);
    assert_eq!(plan::prepare(&spec, TargetOs::Windows).unwrap().mtu, 576);
    spec.mtu = 575;
    assert!(plan::prepare(&spec, TargetOs::Linux).is_err());
    assert!(plan::prepare(&spec, TargetOs::MacOs).is_err());

    spec.address.push(own("fd00::1/64"));
    spec.mtu = 1279;
    assert!(plan::prepare(&spec, TargetOs::Linux).is_err());
    spec.mtu = 1280;
    assert!(plan::prepare(&spec, TargetOs::Linux).is_ok());

    spec.address = vec![own("fd00::1/64")];
    assert!(plan::prepare(&spec, TargetOs::Linux).is_err(), "缺少 IPv4 地址必须报错");
}

/// 没写名字时挑的名字不撞别人的，也看不出是谁开的。
#[test]
fn the_picked_name_is_free_and_says_nothing() {
    assert_eq!(plan::pick_name("tun", 0, |_| false).unwrap(), "tun0");
    let taken = |name: &str| ["Ethernet 2", "Ethernet 3"].contains(&name);
    assert_eq!(plan::pick_name("Ethernet ", 2, taken).unwrap(), "Ethernet 4");
    assert_eq!(plan::pick_name("tun", 0, |_| true), None);
}

/// 系统在名字后面加了号码时：写明名字的算没开成，没写的换几个再试，最后也一定开得起来。
#[test]
fn a_name_the_system_changed_stops_only_those_who_asked_for_it() {
    use plan::{Named, settle_name};
    use std::cell::Cell;

    /// 开着的网卡。不对的要先关掉，才能开下一张。
    struct Open<'a>(&'a Cell<u32>);
    impl Drop for Open<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() - 1);
        }
    }
    let open = Cell::new(0);
    // 挑到第几个名字时系统照给。写零就是每次都改。
    let make = |good: usize| {
        let open = &open;
        move |tried: &mut Vec<String>| {
            assert_eq!(open.get(), 0, "上一张还没关");
            let wanted = format!("Ethernet {}", tried.len() + 2);
            tried.push(wanted.clone());
            open.set(1);
            let real =
                if tried.len() == good { wanted.to_uppercase() } else { format!("{wanted} 1") };
            Ok(Named { wanted, real, card: Open(open) })
        }
    };
    let real = |strict, good| settle_name(strict, make(good)).map(|made| made.real);
    assert_eq!(real(true, 1).unwrap(), "ETHERNET 2");
    assert!(matches!(real(true, 2), Err(TunError::Renamed(name)) if &*name == "Ethernet 2 1"));
    assert_eq!(real(false, 1).unwrap(), "ETHERNET 2");
    assert_eq!(real(false, 3).unwrap(), "ETHERNET 4");
    assert_eq!(real(false, 0).unwrap(), "Ethernet 4 1");
    assert_eq!(open.get(), 0);

    // 挑好以后才被人占的，换一个再试；连挑都挑不成的、没有权限的，马上说。
    let (times, taken) = (Cell::new(0), || TunError::Taken("".into()));
    let count = |strict, picks: bool, why: fn() -> TunError| {
        times.set(0);
        let made = settle_name::<()>(strict, |tried| {
            times.set(times.get() + 1);
            if picks {
                tried.push(format!("{}", times.get()));
            }
            Err(why())
        });
        assert!(made.is_err());
        times.get()
    };
    assert_eq!(count(false, true, taken), 3);
    assert_eq!(count(false, false, taken), 1);
    assert_eq!(count(true, true, taken), 1);
    assert_eq!(count(false, true, || TunError::Denied), 1);
}

/// 网卡的编号每次开都一样，才不会每被强行结束一次就多留一条记录。
#[test]
fn a_card_keeps_its_id() {
    let id = plan::card_id("My Tun", "PC-1");
    assert_eq!(id, plan::card_id("my tun", "pc-1"));
    assert_ne!(id, plan::card_id("My Tun 2", "PC-1"));
    assert_ne!(id, plan::card_id("My Tun", "PC-2"));
    // 别的程序给的编号：写法要全对，不猜。
    let text = plan::id_text(id);
    for good in [text.clone(), text.to_lowercase(), format!("{{{text}}}")] {
        assert_eq!(plan::parse_id(&good), Some(id), "{good}");
    }
    let bare = text.replace('-', "");
    for bad in ["", "{}", "1", &format!("{{{text}"), &bare, &format!("{text}0"), "+1"] {
        assert_eq!(plan::parse_id(bad), None, "{bad}");
    }
    assert_eq!(plan::parse_id(&plan::id_text(0)), None);
    assert_eq!((id >> 76 & 0xf, id >> 62 & 3), (8, 2));
    let id = 0x0123_4567_89ab_8def_8123_4567_89ab_cdef;
    assert_eq!(plan::id_text(id), "01234567-89AB-8DEF-8123-456789ABCDEF");
}

/// Mac、Windows 上让系统查域名去问虚拟网卡里的一个邻居地址，它一定要在路由里。
#[test]
fn names_are_asked_inside_the_tunnel() {
    let ask = |address: &str, routes: Routes, take_names: bool, os: TargetOs| {
        let spec = TunSpec {
            name: "".into(),
            address: vec![own(address)],
            mtu: 1500,
            routes,
            except: Vec::new(),
            take_names,
        };
        plan::prepare(&spec, os).unwrap()
    };
    for (address, want) in [
        ("198.18.0.1/16", "198.18.0.2"),
        ("10.0.0.1/30", "10.0.0.2"),
        ("10.0.0.2/30", "10.0.0.1"),
        ("10.0.0.5/31", "10.0.0.4"),
        ("10.0.0.4/31", "10.0.0.5"),
        ("10.9.0.1/32", "10.9.0.2"),
    ] {
        let want: Ipv4Addr = want.parse().unwrap();
        for os in [TargetOs::MacOs, TargetOs::Windows] {
            let all = ask(address, Routes::All, true, os);
            let routes = if os == TargetOs::MacOs { 8 } else { 2 };
            assert_eq!((all.names, all.routes.v4.len()), (Some(want), routes), "{address}");
            let some = ask(address, Routes::Only(vec![net("8.8.8.0/24")]), true, os);
            assert_eq!(some.names, Some(want));
            assert!(v4_contains(&some.routes.v4, want));
        }
    }
    assert_eq!(ask("198.18.0.1/16", Routes::All, false, TargetOs::MacOs).names, None);
    assert_eq!(ask("198.18.0.1/16", Routes::Outside, true, TargetOs::MacOs).names, None);
    let linux = ask("198.18.0.1/16", Routes::All, true, TargetOs::Linux);
    assert_eq!((linux.names, linux.routes.take_names), (None, true));
}

#[test]
fn route_plan_all_only_outside_and_except() {
    let p = plan::build_routes(&Routes::All, &[], false);
    assert_eq!(
        p.v4,
        vec![
            V4Prefix { addr: Ipv4Addr::new(0, 0, 0, 0), bits: 1 },
            V4Prefix { addr: Ipv4Addr::new(128, 0, 0, 0), bits: 1 },
        ]
    );
    assert!(p.v6.is_empty());
    assert!(p.v6_reject.iter().all(|r| r.bits >= 1));
    assert!(v6_contains(&p.v6_reject, "2606:4700::1".parse().unwrap()));
    assert!(v6_contains(&p.v6_reject, "fd00::1".parse().unwrap()));
    assert!(!v6_contains(&p.v6_reject, "fe80::1".parse().unwrap()));
    assert!(!v6_contains(&p.v6_reject, "febf:ffff::1".parse().unwrap()));
    assert!(!v6_contains(&p.v6_reject, "ff02::1".parse().unwrap()));

    let exc = vec![
        net("10.0.0.0/8"),
        net("100.64.0.0/10"),
        net("255.255.255.255/32"),
        net("2001:db8::/32"),
    ];
    let p2 = plan::build_routes(&Routes::All, &exc, true);
    assert!(p2.v6_reject.is_empty());
    assert!(p2.v4.iter().all(|r| r.bits >= 1));
    assert!(p2.v6.iter().all(|r| r.bits >= 1));
    assert!(!v4_contains(&p2.v4, Ipv4Addr::new(10, 1, 2, 3)));
    assert!(!v4_contains(&p2.v4, Ipv4Addr::new(100, 100, 0, 1)));
    assert!(!v4_contains(&p2.v4, Ipv4Addr::new(255, 255, 255, 255)));
    assert!(v4_contains(&p2.v4, Ipv4Addr::new(8, 8, 8, 8)));
    assert!(v4_contains(&p2.v4, Ipv4Addr::new(100, 63, 255, 255)));
    assert!(v4_contains(&p2.v4, Ipv4Addr::new(100, 128, 0, 0)));
    assert!(!v6_contains(&p2.v6, "2001:db8::1".parse().unwrap()));
    assert!(v6_contains(&p2.v6, "2606:4700::1".parse().unwrap()));

    let only = Routes::Only(vec![net("172.16.0.0/12"), net("2001:db8::/32")]);
    let p3 = plan::build_routes(&only, &[net("172.20.0.0/16")], false);
    assert!(p3.v6.is_empty() && p3.v6_reject.is_empty());
    assert!(v4_contains(&p3.v4, Ipv4Addr::new(172, 16, 0, 1)));
    assert!(!v4_contains(&p3.v4, Ipv4Addr::new(172, 20, 5, 1)));
    assert!(!v4_contains(&p3.v4, Ipv4Addr::new(8, 8, 8, 8)));

    assert!(plan::build_routes(&Routes::Outside, &exc, true).is_empty());
    assert!(plan::build_routes(&Routes::All, &[net("0.0.0.0/0"), net("::/0")], true).is_empty());
}

/// Mac 把地址全是零的路由当成默认路由，核心绑在真网卡上就连不出去了，所以一条都不能有。
/// 别的地址还是一个不少地接过来，包括 IPv6 网络里代表 IPv4 的 `64:ff9b::/96`。
#[test]
fn mac_routes_never_look_like_the_default_route() {
    let wants = [
        Routes::All,
        Routes::Only(vec![net("0.0.0.0/1"), net("::/0"), net("203.0.113.0/24")]),
        Routes::Only(vec![net("0.0.0.0/0"), net("::/3")]),
    ];
    for routes in wants {
        for address in [vec![own("198.18.0.1/16")], vec![own("198.18.0.1/16"), own("fd00::1/64")]] {
            let has_v6 = address.len() > 1;
            let spec = TunSpec {
                name: "".into(),
                address,
                mtu: 1500,
                routes: routes.clone(),
                except: vec![net("10.0.0.0/8")],
                take_names: true,
            };
            let p = plan::prepare(&spec, TargetOs::MacOs).unwrap().routes;
            assert!(p.v4.iter().all(|r| !r.addr.is_unspecified()), "{routes:?}");
            assert!(p.v6.iter().chain(&p.v6_reject).all(|r| !r.addr.is_unspecified()));
            for ip in ["1.0.0.0", "1.1.1.1", "9.9.9.9", "100.64.0.1"] {
                assert!(v4_contains(&p.v4, ip.parse().unwrap()), "{routes:?} {ip}");
            }
            assert!(!v4_contains(&p.v4, Ipv4Addr::new(10, 1, 2, 3)));
            let v6 = if has_v6 { &p.v6 } else { &p.v6_reject };
            for ip in ["64:ff9b::101:101", "100::1", "1::"] {
                let wanted = has_v6 || routes == Routes::All;
                assert_eq!(v6_contains(v6, ip.parse().unwrap()), wanted, "{routes:?} {ip}");
            }
        }
    }
}

#[test]
fn bsd_route_message_encode_and_decode() {
    let target_v4 = RouteTarget::V4(V4Prefix { addr: Ipv4Addr::new(128, 0, 0, 0), bits: 1 });
    let raw = rtmsg::encode_interface_route(RTM_ADD, target_v4, 15, "utun7", 42, 1234);
    let msg = rtmsg::decode_reply(&raw).unwrap();
    assert_eq!((msg.msg_type, msg.index, msg.seq, msg.pid), (RTM_ADD, 15, 42, 1234));
    assert_eq!(msg.dst, Some(RouteAddr::Ip(IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)))));
    assert_eq!(msg.netmask, Some(RouteAddr::Ip(IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)))));
    assert_eq!(msg.gateway, Some(RouteAddr::Link { index: 15, name: "utun7".to_owned() }));

    let host_v4 = RouteTarget::V4(V4Prefix { addr: Ipv4Addr::new(1, 2, 3, 4), bits: 32 });
    let decoded_host =
        rtmsg::decode_reply(&rtmsg::encode_interface_route(RTM_DELETE, host_v4, 9, "utun2", 7, 99))
            .unwrap();
    assert_ne!(decoded_host.flags & RTF_HOST, 0);
    assert_eq!(decoded_host.netmask, None);

    let rej_ip = Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0);
    let rej_v6 = RouteTarget::V6(V6Prefix { addr: rej_ip, bits: 2 });
    let msg_v6 =
        rtmsg::decode_reply(&rtmsg::encode_interface_route(RTM_ADD, rej_v6, 15, "utun7", 88, 1234))
            .unwrap();
    assert_eq!(msg_v6.dst, Some(RouteAddr::Ip(IpAddr::V6(rej_ip))));
    assert_eq!(
        msg_v6.netmask,
        Some(RouteAddr::Ip(IpAddr::V6(Ipv6Addr::new(0xc000, 0, 0, 0, 0, 0, 0, 0))))
    );

    let get_msg = rtmsg::decode_reply(&rtmsg::encode_get_route(target_v4, 9, 100)).unwrap();
    assert_eq!(get_msg.msg_type, RTM_GET);
    assert_eq!(get_msg.gateway, None);

    // 模拟 BSD 内核返回的压缩掩码（sa_len = 6，family = 0，255.255 -> 255.255.0.0）。
    let mut compressed = rtmsg::encode_get_route(target_v4, 10, 100);
    let mask_off = rtmsg::RT_MSGHDR_LEN + 16;
    compressed.truncate(mask_off + 8);
    compressed[mask_off..mask_off + 8].copy_from_slice(&[6, 0, 0, 0, 255, 255, 0, 0]);
    let new_len = compressed.len() as u16;
    compressed[..2].copy_from_slice(&new_len.to_ne_bytes());
    let dec = rtmsg::decode_reply(&compressed).unwrap();
    assert_eq!(dec.netmask, Some(RouteAddr::Ip(IpAddr::V4(Ipv4Addr::new(255, 255, 0, 0)))));
}

#[test]
fn netlink_route_encode_and_decode() {
    let route = RouteSpec {
        dst: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
        prefix_len: 8,
        table: 20220,
        oif: 7,
        rtm_type: RTN_UNICAST,
        metric: Some(1),
    };
    let rej = RouteSpec {
        dst: IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)),
        prefix_len: 2,
        table: 202,
        oif: 7,
        rtm_type: RTN_UNREACHABLE,
        metric: Some(1),
    };
    let mut stream = netlink::encode_route_op(true, &route, 11);
    stream.extend_from_slice(&netlink::encode_route_op(true, &rej, 12));

    let msgs = netlink::decode_messages(&stream);
    assert_eq!(msgs.len(), 2);
    let NetlinkMsg::Route(r0) = &msgs[0] else { panic!("expected route") };
    assert!(!r0.v6 && r0.dst_len == 8 && r0.table == 20220 && r0.oif == Some(7));
    assert_eq!(r0.dst, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0))));
    let NetlinkMsg::Route(r1) = &msgs[1] else { panic!("expected v6 route") };
    assert!(r1.v6 && r1.rtm_type == RTN_UNREACHABLE && r1.oif == Some(7));
}

#[test]
fn netlink_rule_addr_and_control_encode_and_decode() {
    let rule = RuleSpec {
        priority: 9000,
        table: RT_TABLE_MAIN,
        src: Some((IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 32)),
        suppress_prefixlen: Some(0),
        uid: Some(7),
        dport: Some(53),
        ..RuleSpec::default()
    };
    let mut stream = netlink::encode_rule_op(true, &rule, 13);
    stream.extend_from_slice(&netlink::encode_addr_add(
        7,
        IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
        16,
        14,
    ));

    // 拼接 NLMSG_ERROR (errno = -EEXIST) 和 NLMSG_DONE。
    let mut err_msg = Vec::new();
    err_msg.extend_from_slice(&20u32.to_ne_bytes());
    err_msg.extend_from_slice(&netlink::NLMSG_ERROR.to_ne_bytes());
    err_msg.extend_from_slice(&0u16.to_ne_bytes());
    err_msg.extend_from_slice(&15u32.to_ne_bytes());
    err_msg.extend_from_slice(&0u32.to_ne_bytes());
    err_msg.extend_from_slice(&(-17i32).to_ne_bytes());
    stream.extend_from_slice(&err_msg);

    let mut done_msg = Vec::new();
    done_msg.extend_from_slice(&16u32.to_ne_bytes());
    done_msg.extend_from_slice(&netlink::NLMSG_DONE.to_ne_bytes());
    done_msg.extend_from_slice(&0u16.to_ne_bytes());
    done_msg.extend_from_slice(&16u32.to_ne_bytes());
    done_msg.extend_from_slice(&0u32.to_ne_bytes());
    stream.extend_from_slice(&done_msg);

    let msgs = netlink::decode_messages(&stream);
    assert_eq!(msgs.len(), 4);
    let NetlinkMsg::Rule(r) = &msgs[0] else { panic!("expected rule") };
    assert_eq!((r.priority, r.table, r.suppress_prefixlen), (Some(9000), RT_TABLE_MAIN, Some(0)));
    assert_eq!(r.src, Some((IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 32)));
    let NetlinkMsg::Addr(a) = &msgs[1] else { panic!("expected addr") };
    assert_eq!((a.if_index, a.prefix_len), (7, 16));
    assert_eq!(msgs[2], NetlinkMsg::Error { seq: 15, errno: 17 });
    assert_eq!(msgs[3], NetlinkMsg::Done { seq: 16 });
}

#[test]
fn fuzz_entrypoints_never_panic() {
    assert!(FUZZ.len() >= 3);
    let samples: &[&[u8]] = &[
        &[],
        &[0],
        &[0xFF; 16],
        &[0x00; 128],
        &[0x01, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0x45, 0, 0, 40],
        &[0xFF; 512],
    ];
    for &(_, f) in FUZZ {
        for sample in samples {
            f(sample);
        }
        let mut seed = 0x1234_5678_9ABC_DEF0u64;
        let mut buf = vec![0u8; 256];
        for len in 0..=256usize {
            for b in &mut buf[..len] {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *b = (seed >> 56) as u8;
            }
            f(&buf[..len]);
        }
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn tproxy_reports_unsupported_on_non_linux() {
    use std::io::ErrorKind;
    use std::net::SocketAddr;
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    assert_eq!(crate::tproxy::listen(addr).unwrap_err().kind(), ErrorKind::Unsupported);
    assert_eq!(crate::tproxy::Packets::listen(addr).err().unwrap().kind(), ErrorKind::Unsupported);
    assert_eq!(crate::tproxy::speak_as(addr).unwrap_err().kind(), ErrorKind::Unsupported);
}

#[test]
fn tun_open_rejects_invalid_spec_before_touching_os() {
    let mut bad = TunSpec {
        name: "badname".into(),
        address: vec![own("198.18.0.1/16")],
        mtu: 1500,
        routes: Routes::All,
        except: Vec::new(),
        take_names: false,
    };
    // 缺少 IPv4 与 MTU 过小在三个系统上都会在打开网卡前直接拦截，绝不触碰系统网络。
    bad.address.clear();
    assert!(super::Tun::open(&bad).is_err());
    bad.address = vec![own("198.18.0.1/16")];
    bad.mtu = 100;
    assert!(super::Tun::open(&bad).is_err());
    #[cfg(target_os = "macos")]
    {
        bad.mtu = 1500;
        bad.name = "tun0".into();
        assert!(super::Tun::open(&bad).is_err());
    }
}
