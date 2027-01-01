//! 解析策略测试：`fixed`、分组选路与竞速、IPv6 50ms、CNAME、单飞取消、`doubt`、特殊域名、缓存与过期兜底。

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use model::{Doubt, Names, Only, When};
use tokio::sync::Notify;

use super::{
    FakeRoad, ReplyAction, StreamMode, addr4, ns, reply_cname, reply_ips, reply_nxdomain,
    simple_resolver, test_hello,
};
use crate::{Checks, NameError, Resolver, Whose};

#[tokio::test]
async fn fixed_and_special_names_never_go_upstream() {
    let road = FakeRoad::new();
    let up = addr4(10, 2, 0, 1, 53);
    let up_ip = IpAddr::V4(Ipv4Addr::new(5, 5, 5, 5));
    road.add(
        up,
        StreamMode::Tcp,
        Arc::new(move |req, _| ReplyAction::Message(reply_ips(req, &[up_ip], 60))),
    );

    let mut fixed = BTreeMap::new();
    fixed.insert("exact.example".into(), vec!["1.2.3.4".into(), "2001:db8::1".into()]);
    fixed.insert("*.star.example".into(), vec!["1.2.3.5".into()]);
    fixed.insert("+.plus.example".into(), vec!["1.2.3.6".into()]);
    for i in 0..8 {
        fixed.insert(format!("h{i}.example").into(), vec![format!("h{}.example", i + 1).into()]);
    }
    fixed.insert("h8.example".into(), vec!["1.2.3.8".into()]);
    fixed.insert("too_deep.example".into(), vec!["h0.example".into()]);
    fixed.insert("loop.example".into(), vec!["loop.example".into()]);

    let spec = Names {
        ipv6: false,
        ask: vec!["u".into()],
        fixed,
        server: vec![ns("u", "udp://10.2.0.1:53")],
        ..Names::empty()
    };
    let r = Resolver::build(spec, Checks::default(), road.clone(), test_hello(), None).unwrap();

    assert_eq!(
        &*r.find("exact.example", Whose::Target).await.unwrap(),
        &[IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]
    );
    assert_eq!(
        &*r.find("a.star.example", Whose::Target).await.unwrap(),
        &[IpAddr::V4(Ipv4Addr::new(1, 2, 3, 5))]
    );
    assert_eq!(&*r.find("a.b.star.example", Whose::Target).await.unwrap(), &[up_ip]);
    assert_eq!(road.udp_calls(up), 1);
    assert_eq!(
        &*r.find("plus.example", Whose::Target).await.unwrap(),
        &[IpAddr::V4(Ipv4Addr::new(1, 2, 3, 6))]
    );
    assert_eq!(
        &*r.find("x.y.plus.example", Whose::Target).await.unwrap(),
        &[IpAddr::V4(Ipv4Addr::new(1, 2, 3, 6))]
    );
    assert_eq!(
        &*r.find("h0.example", Whose::Target).await.unwrap(),
        &[IpAddr::V4(Ipv4Addr::new(1, 2, 3, 8))]
    );
    assert_eq!(r.find("too_deep.example", Whose::Target).await, Err(NameError::NoAddress));
    assert_eq!(r.find("loop.example", Whose::Target).await, Err(NameError::NoAddress));

    let before = road.udp_calls(up);
    assert_eq!(
        &*r.find("localhost", Whose::Target).await.unwrap(),
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)]
    );
    assert_eq!(
        &*r.find("sub.localhost", Whose::Target).await.unwrap(),
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)]
    );
    for blocked in ["router", "printer.local", "hidden.onion"] {
        assert_eq!(r.find(blocked, Whose::Target).await, Err(NameError::NoSuchName));
    }
    assert_eq!(road.udp_calls(up), before);
}

#[tokio::test(start_paused = true)]
async fn only_whose_and_ipv6_fifty_ms_wait() {
    let road = FakeRoad::new();
    let (s_ask, s_dir, s_line, s_only) = (
        addr4(10, 3, 0, 1, 53),
        addr4(10, 3, 0, 2, 53),
        addr4(10, 3, 0, 3, 53),
        addr4(10, 3, 0, 4, 53),
    );
    let ip_v4 = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    let ip_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
    let (ip_dir, ip_line, ip_only) = (
        IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)),
        IpAddr::V4(Ipv4Addr::new(3, 3, 3, 3)),
        IpAddr::V4(Ipv4Addr::new(4, 4, 4, 4)),
    );

    road.add(
        s_ask,
        StreamMode::Tcp,
        Arc::new(move |req, _| {
            let name = req.queries[0].name().to_ascii();
            match req.queries[0].query_type() {
                RecordType::A => ReplyAction::Message(reply_ips(req, &[ip_v4], 60)),
                RecordType::AAAA => {
                    let wait = if name.starts_with("fast.") { 30 } else { 200 };
                    ReplyAction::Delay(
                        Duration::from_millis(wait),
                        Box::new(ReplyAction::Message(reply_ips(req, &[ip_v6], 60))),
                    )
                }
                _ => ReplyAction::Message(reply_ips(req, &[], 60)),
            }
        }),
    );
    for (addr, ip) in [(s_dir, ip_dir), (s_line, ip_line), (s_only, ip_only)] {
        road.add(
            addr,
            StreamMode::Tcp,
            Arc::new(move |req, _| ReplyAction::Message(reply_ips(req, &[ip], 60))),
        );
    }

    let spec = Names {
        ipv6: true,
        ask: vec!["ask".into()],
        for_direct: vec!["dir".into()],
        for_lines: vec!["line".into()],
        only: vec![
            Only { when: When::Always, ask: vec!["only".into()] },
            Only { when: When::Always, ask: vec!["dir".into()] },
        ],
        server: vec![
            ns("ask", "udp://10.3.0.1:53"),
            ns("dir", "udp://10.3.0.2:53"),
            ns("line", "udp://10.3.0.3:53"),
            ns("only", "udp://10.3.0.4:53"),
        ],
        ..Names::empty()
    };
    let checks = Checks {
        only: vec![Arc::new(|n| n.ends_with(".corp")), Arc::new(|n| n.ends_with(".corp"))],
        ..Checks::default()
    };
    let r = Resolver::build(spec, checks, road.clone(), test_hello(), None).unwrap();

    assert_eq!(&*r.find("a.corp", Whose::Target).await.unwrap(), &[ip_only]);
    assert_eq!(&*r.find("d.example", Whose::Direct).await.unwrap(), &[ip_dir]);
    assert_eq!(&*r.find("l.example", Whose::Line).await.unwrap(), &[ip_line]);
    assert_eq!(
        &*r.find("localhost", Whose::Target).await.unwrap(),
        &[IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)]
    );

    let t0 = tokio::time::Instant::now();
    assert_eq!(&*r.find("fast.example", Whose::Target).await.unwrap(), &[ip_v4, ip_v6]);
    assert_eq!(t0.elapsed(), Duration::from_millis(30));

    let t1 = tokio::time::Instant::now();
    assert_eq!(&*r.find("slow6.example", Whose::Target).await.unwrap(), &[ip_v4]);
    assert_eq!(t1.elapsed(), Duration::from_millis(50));

    // for_direct 和 for_lines 空着时自动回退到 ask
    let r_fb = simple_resolver(road, vec![ns("ask", "udp://10.3.0.1:53")], vec!["ask"], false);
    assert_eq!(&*r_fb.find("fb1.example", Whose::Direct).await.unwrap(), &[ip_v4]);
    assert_eq!(&*r_fb.find("fb2.example", Whose::Line).await.unwrap(), &[ip_v4]);
}

#[tokio::test(start_paused = true)]
async fn group_racing_rules() {
    let road = FakeRoad::new();
    let (g1, g2) = (addr4(10, 3, 1, 1, 53), addr4(10, 3, 1, 2, 53));
    let ip = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    road.add(g1, StreamMode::Tcp, Arc::new(|req, _| ReplyAction::Message(reply_nxdomain(req, 60))));
    road.add(
        g2,
        StreamMode::Tcp,
        Arc::new(move |req, _| {
            ReplyAction::Delay(
                Duration::from_millis(20),
                Box::new(ReplyAction::Message(reply_ips(req, &[ip], 60))),
            )
        }),
    );
    let r = simple_resolver(
        road.clone(),
        vec![ns("g1", "udp://10.3.1.1:53"), ns("g2", "udp://10.3.1.2:53")],
        vec!["g1", "g2"],
        false,
    );
    // 一台说没有、另一台有答案 -> 有用答案胜出
    assert_eq!(&*r.find("race.example", Whose::Target).await.unwrap(), &[ip]);
    // 两台都说没有 -> 才算没有
    road.set_handler(g2, Arc::new(|req, _| ReplyAction::Message(reply_nxdomain(req, 60))));
    assert_eq!(r.find("gone.example", Whose::Target).await, Err(NameError::NoSuchName));
    // 两台都没回答 -> 才算没回答
    road.set_handler(g1, Arc::new(|_, _| ReplyAction::Drop));
    road.set_handler(g2, Arc::new(|_, _| ReplyAction::Drop));
    assert_eq!(r.find("dead.example", Whose::Target).await, Err(NameError::NoAnswer));
}

#[tokio::test(start_paused = true)]
async fn cname_singleflight_and_cancel_safety() {
    let road = FakeRoad::new();
    let srv = addr4(10, 4, 0, 1, 53);
    let target_ip = IpAddr::V4(Ipv4Addr::new(9, 8, 7, 6));
    let sf_hit = Arc::new(Notify::new());
    let sf_hit_c = sf_hit.clone();

    road.add(
        srv,
        StreamMode::Tcp,
        Arc::new(move |req, _| {
            let name = req.queries[0].name().to_ascii();
            let clean = name.trim_end_matches('.');
            if clean == "inline.example" {
                let extra = vec![Record::from_rdata(
                    Name::from_ascii("mid.example.").unwrap(),
                    60,
                    RData::A(A(Ipv4Addr::new(9, 8, 7, 6))),
                )];
                return ReplyAction::Message(reply_cname(req, "mid.example", 60, extra));
            }
            if let Some(n) = clean.strip_prefix('c').and_then(|s| s.strip_suffix(".example"))
                && let Ok(idx) = n.parse::<usize>()
            {
                return if idx < 8 {
                    ReplyAction::Message(reply_cname(
                        req,
                        &format!("c{}.example", idx + 1),
                        60,
                        vec![],
                    ))
                } else {
                    ReplyAction::Message(reply_ips(req, &[target_ip], 60))
                };
            }
            if clean == "too_long.example" {
                return ReplyAction::Message(reply_cname(req, "c0.example", 60, vec![]));
            }
            sf_hit_c.notify_one();
            ReplyAction::Delay(
                Duration::from_millis(100),
                Box::new(ReplyAction::Message(reply_ips(req, &[target_ip], 60))),
            )
        }),
    );

    let r = Arc::new(simple_resolver(
        road.clone(),
        vec![ns("u", "udp://10.4.0.1:53")],
        vec!["u"],
        false,
    ));
    assert_eq!(&*r.find("inline.example", Whose::Target).await.unwrap(), &[target_ip]);
    assert_eq!(road.udp_calls(srv), 1);
    assert_eq!(&*r.find("c0.example", Whose::Target).await.unwrap(), &[target_ip]);
    assert_eq!(r.find("too_long.example", Whose::Target).await, Err(NameError::NoAddress));

    // 等首位调用者确实把查询发到假服务器后，再让第二位加入，然后取消首位
    let before = road.udp_calls(srv);
    let r1 = r.clone();
    let f1 = tokio::spawn(async move { r1.find("sf.example", Whose::Target).await });
    sf_hit.notified().await;
    let r2 = r.clone();
    let f2 = tokio::spawn(async move { r2.find("sf.example", Whose::Target).await });
    tokio::task::yield_now().await;
    f1.abort();
    assert_eq!(&*f2.await.unwrap().unwrap(), &[target_ip]);
    assert_eq!(road.udp_calls(srv) - before, 1, "同一域名并发查询只应发一次上游请求");
}

#[tokio::test(start_paused = true)]
async fn doubt_checks_never_believe_and_doubt_names() {
    let road = FakeRoad::new();
    let (norm, trust) = (addr4(10, 5, 0, 1, 53), addr4(10, 5, 0, 2, 53));
    let cn_ip = IpAddr::V4(Ipv4Addr::new(114, 1, 1, 1));
    let poison_ip = IpAddr::V4(Ipv4Addr::new(198, 18, 9, 9));
    let foreign_ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let clean_ip = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));

    road.add(
        norm,
        StreamMode::Tcp,
        Arc::new(move |req, _| {
            let n = req.queries[0].name().to_ascii();
            let ip = if n.starts_with("cn.") {
                cn_ip
            } else if n.starts_with("poison.") {
                poison_ip
            } else {
                foreign_ip
            };
            ReplyAction::Message(reply_ips(req, &[ip], 60))
        }),
    );
    road.add(
        trust,
        StreamMode::Tcp,
        Arc::new(move |req, _| {
            ReplyAction::Delay(
                Duration::from_millis(40),
                Box::new(ReplyAction::Message(reply_ips(req, &[clean_ip], 60))),
            )
        }),
    );

    let spec = Names {
        ask: vec!["norm".into()],
        doubt: Some(Doubt {
            ask: vec!["trust".into()],
            believe: Vec::new(),
            never: Vec::new(),
            names: Vec::new(),
        }),
        server: vec![ns("norm", "udp://10.5.0.1:53"), ns("trust", "udp://10.5.0.2:53")],
        ..Names::empty()
    };
    let checks = Checks {
        believe: Some(Arc::new(move |ip| ip == cn_ip)),
        never: Some(Arc::new(move |ip| ip == poison_ip)),
        doubt_names: Some(Arc::new(|n| n == "always-trust.example")),
        ..Checks::default()
    };
    let r = Resolver::build(spec, checks, road.clone(), test_hello(), None).unwrap();

    let t0 = tokio::time::Instant::now();
    assert_eq!(&*r.find("cn.example", Whose::Target).await.unwrap(), &[cn_ip]);
    assert!(t0.elapsed() < Duration::from_millis(40));
    assert_eq!(&*r.find("poison.example", Whose::Target).await.unwrap(), &[clean_ip]);
    assert_eq!(&*r.find("foreign.example", Whose::Target).await.unwrap(), &[clean_ip]);

    let before_norm = road.udp_calls(norm);
    assert_eq!(&*r.find("always-trust.example", Whose::Target).await.unwrap(), &[clean_ip]);
    assert_eq!(road.udp_calls(norm), before_norm);
}

#[tokio::test(start_paused = true)]
async fn cache_ttl_negative_lru_and_serve_stale() {
    let road = FakeRoad::new();
    let srv = addr4(10, 6, 0, 1, 53);
    let ip1 = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
    let ip2 = IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8));
    road.add(
        srv,
        StreamMode::Tcp,
        Arc::new(move |req, _| {
            let n = req.queries[0].name().to_ascii();
            if n.starts_with("nx.") {
                ReplyAction::Message(reply_nxdomain(req, 600))
            } else if n.starts_with("zero.") {
                ReplyAction::Message(reply_ips(req, &[ip1], 0))
            } else if n.starts_with("huge.") {
                ReplyAction::Message(reply_ips(req, &[ip1], 200_000))
            } else {
                ReplyAction::Message(reply_ips(req, &[ip1], 10))
            }
        }),
    );
    let r = simple_resolver(road.clone(), vec![ns("u", "udp://10.6.0.1:53")], vec!["u"], false);

    // 最短 1 秒、最长 1 天、否定缓存最长 5 分钟
    assert_eq!(&*r.find("zero.example", Whose::Target).await.unwrap(), &[ip1]);
    assert_eq!(&*r.find("zero.example", Whose::Target).await.unwrap(), &[ip1]);
    assert_eq!(road.udp_calls(srv), 1);
    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(&*r.find("zero.example", Whose::Target).await.unwrap(), &[ip1]);
    assert_eq!(road.udp_calls(srv), 2);

    let before = road.udp_calls(srv);
    assert_eq!(r.find("nx.example", Whose::Target).await, Err(NameError::NoSuchName));
    tokio::time::advance(Duration::from_secs(290)).await;
    assert_eq!(r.find("nx.example", Whose::Target).await, Err(NameError::NoSuchName));
    assert_eq!(road.udp_calls(srv), before + 1);
    tokio::time::advance(Duration::from_secs(20)).await;
    assert_eq!(r.find("nx.example", Whose::Target).await, Err(NameError::NoSuchName));
    assert_eq!(road.udp_calls(srv), before + 2);

    // RFC 8767 过期兜底 + 后台重问（通过 Notify 等后台刷新真正发生）
    assert_eq!(&*r.find("stale.example", Whose::Target).await.unwrap(), &[ip1]);
    tokio::time::advance(Duration::from_secs(20)).await;
    road.set_handler(srv, Arc::new(|_, _| ReplyAction::Drop));
    assert_eq!(&*r.find("stale.example", Whose::Target).await.unwrap(), &[ip1]);
    let refreshed = Arc::new(Notify::new());
    let ref_srv = refreshed.clone();
    road.set_handler(
        srv,
        Arc::new(move |req, _| {
            ref_srv.notify_one();
            ReplyAction::Message(reply_ips(req, &[ip2], 60))
        }),
    );
    refreshed.notified().await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert_eq!(&*r.find("stale.example", Whose::Target).await.unwrap(), &[ip2]);

    // 过期超过 1 天不再兜底
    tokio::time::advance(Duration::from_secs(86_400 + 70)).await;
    road.set_handler(srv, Arc::new(|_, _| ReplyAction::Drop));
    assert_eq!(r.find("stale.example", Whose::Target).await, Err(NameError::NoAnswer));
}

#[tokio::test(start_paused = true)]
async fn cache_max_ttl_and_lru_eviction() {
    let road = FakeRoad::new();
    let srv = addr4(10, 6, 0, 2, 53);
    let ip1 = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
    road.add(
        srv,
        StreamMode::Tcp,
        Arc::new(move |req, _| ReplyAction::Message(reply_ips(req, &[ip1], 200_000))),
    );
    let r = simple_resolver(road.clone(), vec![ns("u", "udp://10.6.0.2:53")], vec!["u"], false);

    // 正答案最长 1 天（86400 秒）
    let _ = r.find("huge.example", Whose::Target).await.unwrap();
    let before = road.udp_calls(srv);
    tokio::time::advance(Duration::from_secs(86_390)).await;
    let _ = r.find("huge.example", Whose::Target).await.unwrap();
    assert_eq!(road.udp_calls(srv), before);
    tokio::time::advance(Duration::from_secs(20)).await;
    let _ = r.find("huge.example", Whose::Target).await.unwrap();
    assert_eq!(road.udp_calls(srv), before + 1);

    // 4096 条上限，满后淘汰最久未用
    r.clear();
    for i in 0..4096 {
        let _ = r.find(&format!("k{i}.example"), Whose::Target).await.unwrap();
    }
    assert_eq!(r.cache_len(), 4096);
    let _ = r.find("k0.example", Whose::Target).await.unwrap();
    let _ = r.find("k4096.example", Whose::Target).await.unwrap();
    let before = road.udp_calls(srv);
    let _ = r.find("k0.example", Whose::Target).await.unwrap();
    assert_eq!(road.udp_calls(srv), before);
    let _ = r.find("k1.example", Whose::Target).await.unwrap();
    assert_eq!(road.udp_calls(srv), before + 1);
}
