//! 域名查询观察事件（`Resolver::watch` / `Asked`）测试。

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::rr::RecordType;
use model::{Fake, Names};

use super::*;
use crate::{Checks, NameError, Resolver, Who, Whose};

#[tokio::test(start_paused = true)]
async fn watch_reports_find_timing_cache_server_and_errors() {
    let road = FakeRoad::new();
    let up = addr4(192, 0, 2, 10, 53);
    let drop_srv = addr4(192, 0, 2, 11, 53);
    road.add(
        up,
        StreamMode::Tcp,
        Arc::new(|req, _| {
            let name = req.queries[0].name().to_ascii();
            let msg = if name.starts_with("missing.") {
                reply_nxdomain(req, 60)
            } else {
                reply_ips(req, &[IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))], 60)
            };
            ReplyAction::Delay(Duration::from_millis(80), Box::new(ReplyAction::Message(msg)))
        }),
    );
    road.add(drop_srv, StreamMode::Tcp, Arc::new(|_, _| ReplyAction::Drop));

    let spec = Names {
        ask: vec!["主".into()],
        for_lines: vec!["主".into()],
        for_direct: vec!["主".into()],
        server: vec![ns("主", "udp://192.0.2.10:53"), ns("坏", "udp://192.0.2.11:53")],
        ..Names::empty()
    };
    let resolver =
        Resolver::build(spec, Checks::default(), road.clone(), test_hello(), None).unwrap();
    let mut rx = resolver.watch();

    // 1. 首次查询：走上游，记下配置里的服务器写法与耗时。
    let ips = resolver.find("App.Example.", Whose::Target).await.unwrap();
    assert_eq!(&*ips, &[IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]);
    let ev = rx.try_recv().unwrap();
    assert_eq!(&*ev.name, "app.example");
    assert_eq!(ev.kind, 1);
    assert_eq!(ev.by, Who::Target);
    assert!(!ev.cached);
    assert_eq!(&*ev.answers, &[Box::from("1.2.3.4")]);
    assert_eq!(&*ev.server, "udp://192.0.2.10:53");
    assert_eq!(ev.code, Some(0));
    assert_eq!(ev.error, None);
    assert_eq!(ev.took, Duration::from_millis(80));

    // 2. 第二次命中缓存：`cached = true`，`server` 为空，耗时为 0。
    let _ = resolver.find("app.example", Whose::Target).await.unwrap();
    let ev = rx.try_recv().unwrap();
    assert!(ev.cached);
    assert_eq!(&*ev.server, "");
    assert_eq!(ev.took, Duration::ZERO);
    assert_eq!(ev.code, Some(0));

    // 3. `Line` 和 `Direct` 各自标明来源。
    let _ = resolver.find("line.example", Whose::Line).await.unwrap();
    assert_eq!(rx.try_recv().unwrap().by, Who::Line);
    let _ = resolver.find("direct.example", Whose::Direct).await.unwrap();
    assert_eq!(rx.try_recv().unwrap().by, Who::Direct);

    // 4. NXDOMAIN：RCODE = 3。
    assert_eq!(resolver.find("missing.example", Whose::Target).await, Err(NameError::NoSuchName));
    let ev = rx.try_recv().unwrap();
    assert_eq!(ev.code, Some(3));
    assert!(ev.answers.is_empty());
    assert_eq!(&*ev.server, "udp://192.0.2.10:53");
    assert_eq!(ev.error, None);

    // 5. 所有服务器无回应：带上 `error` 且 `code` 为空。
    let bad = simple_resolver(road, vec![ns("坏", "udp://192.0.2.11:53")], vec!["坏"], false);
    let mut bad_rx = bad.watch();
    assert_eq!(bad.find("timeout.example", Whose::Target).await, Err(NameError::NoAnswer));
    let ev = bad_rx.try_recv().unwrap();
    assert_eq!(ev.code, None);
    assert!(ev.error.is_some());
    assert_eq!(&*ev.server, "");
    assert!(ev.took >= crate::PATIENCE);
}

#[tokio::test(start_paused = true)]
async fn watch_reports_program_packets_once_and_survives_keep() {
    let road = FakeRoad::new();
    let up = addr4(192, 0, 2, 20, 53);
    road.add(
        up,
        StreamMode::Tcp,
        Arc::new(|req, _| {
            let qtype = req.queries[0].query_type();
            let msg = match qtype {
                RecordType::TXT => reply_txt(req, &["hello"], 60),
                _ => reply_ips(req, &[IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8))], 60),
            };
            ReplyAction::Delay(Duration::from_millis(25), Box::new(ReplyAction::Message(msg)))
        }),
    );

    let spec = Names {
        ask: vec!["甲".into()],
        fake: Some(Fake {
            v4: "198.18.0.0/16".into(),
            v6: None,
            except: Vec::new(),
            only_these: true,
        }),
        server: vec![ns("甲", "udp://192.0.2.20:53")],
        ..Names::empty()
    };
    let r1 =
        Resolver::build(spec.clone(), Checks::default(), road.clone(), test_hello(), None).unwrap();
    let mut rx = r1.watch();

    // 截获 A 查询：只报一次 `Who::Program`，不重复报 `Who::Target`。
    let q = make_query_bytes("web.example", RecordType::A);
    assert!(r1.answer(&q).await.is_some());
    let ev = rx.try_recv().unwrap();
    assert_eq!(ev.by, Who::Program);
    assert_eq!(ev.kind, 1);
    assert!(!ev.cached);
    assert_eq!(&*ev.answers, &[Box::from("5.6.7.8")]);
    assert_eq!(&*ev.server, "udp://192.0.2.20:53");
    assert_eq!(ev.took, Duration::from_millis(25));
    assert!(rx.try_recv().is_err(), "不应重复发出 Target 事件");

    // 再次查询命中缓存。
    assert!(r1.answer_stream(&q).await.is_some());
    let ev = rx.try_recv().unwrap();
    assert_eq!(ev.by, Who::Program);
    assert!(ev.cached);
    assert_eq!(&*ev.server, "");

    // TXT 透传查询。
    let q_txt = make_query_bytes("txt.example", RecordType::TXT);
    assert!(r1.answer(&q_txt).await.is_some());
    let ev = rx.try_recv().unwrap();
    assert_eq!(ev.by, Who::Program);
    assert_eq!(ev.kind, 16);
    assert_eq!(ev.code, Some(0));
    assert_eq!(&*ev.server, "udp://192.0.2.20:53");
    assert!(!ev.answers.is_empty());

    // 换成新的 Resolver（带 `keep()`）后，旧的接收端照样接着收。
    let kept = r1.keep();
    let r2 = Resolver::build(spec, Checks::default(), road, test_hello(), Some(kept)).unwrap();
    drop(r1);
    let _ = r2.find("after-reload.example", Whose::Direct).await.unwrap();
    let ev = rx.try_recv().unwrap();
    assert_eq!(&*ev.name, "after-reload.example");
    assert_eq!(ev.by, Who::Direct);
}
