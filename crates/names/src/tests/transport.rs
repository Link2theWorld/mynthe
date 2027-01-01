//! 传输层测试：UDP 校验/TC/重试、TCP/DoT/DoH 长连接复用与自动重连、`system` 与 `first` 自举。

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use hickory_proto::op::{Message, OpCode, Query};
use hickory_proto::rr::{Name, RecordType};
use model::Names;

use super::{
    FakeRoad, ReplyAction, StreamMode, TEST_CERT_NAME, addr4, encode_msg, ns, reply_ips,
    simple_resolver, test_hello,
};
use crate::{Checks, NameError, PATIENCE, Resolver, Whose};

#[tokio::test]
async fn tcp_dot_doh_reuse_and_auto_reconnect() {
    let road = FakeRoad::new();
    let ip1 = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    let ip2 = IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2));
    let mk_handler = || {
        Arc::new(move |req: &Message, _| {
            let name = req.queries[0].name().to_ascii();
            let ip = if name.starts_with("a.") { ip1 } else { ip2 };
            ReplyAction::Message(reply_ips(req, &[ip], 60))
        })
    };

    // 1. TCP 长连接复用 + 断线自动重连
    let tcp_addr = addr4(10, 0, 0, 1, 53);
    road.add(tcp_addr, StreamMode::Tcp, mk_handler());
    road.set_drop_after(tcp_addr, 2);
    let r = simple_resolver(road.clone(), vec![ns("t", "tcp://10.0.0.1:53")], vec!["t"], false);
    assert_eq!(&*r.find("a.example", Whose::Target).await.unwrap(), &[ip1]);
    assert_eq!(&*r.find("b.example", Whose::Target).await.unwrap(), &[ip2]);
    assert_eq!(road.open_calls(tcp_addr), 1, "前两次查询应共用同一条 TCP 连接");
    r.clear();
    assert_eq!(&*r.find("a.example", Whose::Target).await.unwrap(), &[ip1]);
    assert_eq!(road.open_calls(tcp_addr), 2, "服务端断开后应自动重连");

    // 2. DoT（RFC 7858）长连接复用 + 自动重连 + first 自举查域名服务器地址
    let first_addr = addr4(10, 0, 0, 2, 53);
    let dot_addr = addr4(10, 0, 0, 3, 853);
    road.add(
        first_addr,
        StreamMode::Tcp,
        Arc::new(move |req, _| {
            ReplyAction::Message(reply_ips(req, &[IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3))], 60))
        }),
    );
    road.add(dot_addr, StreamMode::Dot, mk_handler());
    road.set_drop_after(dot_addr, 2);
    let spec = Names {
        first: vec!["boot".into()],
        ask: vec!["dot".into()],
        server: vec![
            ns("boot", "udp://10.0.0.2:53"),
            ns("dot", &format!("tls://{TEST_CERT_NAME}:853")),
        ],
        ..Names::empty()
    };
    let r = Resolver::build(spec, Checks::default(), road.clone(), test_hello(), None).unwrap();
    assert_eq!(&*r.find("a.example", Whose::Target).await.unwrap(), &[ip1]);
    assert_eq!(&*r.find("b.example", Whose::Target).await.unwrap(), &[ip2]);
    assert_eq!(road.udp_calls(first_addr), 1, "first 查到的服务器地址应按有效期缓存");
    assert_eq!(road.open_calls(dot_addr), 1, "DoT 应保持一条连接复用");
    r.clear();
    assert_eq!(&*r.find("a.example", Whose::Target).await.unwrap(), &[ip1]);
    assert_eq!(road.open_calls(dot_addr), 2, "DoT 断开后应自动重连");

    // 3. DoH（RFC 8484 POST，编号填 0）长连接复用 + 自动重连
    let doh_addr = addr4(10, 0, 0, 4, 443);
    road.set_handler(
        first_addr,
        Arc::new(move |req, _| {
            ReplyAction::Message(reply_ips(req, &[IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4))], 60))
        }),
    );
    road.add(doh_addr, StreamMode::Doh, mk_handler());
    road.set_drop_after(doh_addr, 2);
    let spec = Names {
        first: vec!["boot".into()],
        ask: vec!["doh".into()],
        server: vec![
            ns("boot", "udp://10.0.0.2:53"),
            ns("doh", &format!("https://{TEST_CERT_NAME}/dns-query")),
        ],
        ..Names::empty()
    };
    let r = Resolver::build(spec, Checks::default(), road.clone(), test_hello(), None).unwrap();
    assert_eq!(&*r.find("a.example", Whose::Target).await.unwrap(), &[ip1]);
    assert_eq!(&*r.find("b.example", Whose::Target).await.unwrap(), &[ip2]);
    assert_eq!(road.open_calls(doh_addr), 1, "DoH 应保持一条 H2 连接复用");
    r.clear();
    assert_eq!(&*r.find("a.example", Whose::Target).await.unwrap(), &[ip1]);
    assert_eq!(road.open_calls(doh_addr), 2, "DoH 断开后应自动重连");
}

#[tokio::test]
async fn system_and_build_validation() {
    let road = FakeRoad::new();
    let sys_addr = addr4(192, 0, 2, 53, 53);
    let ip = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
    road.add(
        sys_addr,
        StreamMode::Tcp,
        Arc::new(move |req, _| ReplyAction::Message(reply_ips(req, &[ip], 60))),
    );
    road.set_system(vec![sys_addr]);

    // 显式 system 服务器
    let r = simple_resolver(road.clone(), vec![ns("sys", "system")], vec!["sys"], false);
    assert_eq!(&*r.find("sys.example", Whose::Target).await.unwrap(), &[ip]);
    assert_eq!(road.udp_calls(sys_addr), 1);

    // 没配 first 却写了域名型服务器 -> build 报错
    let spec = Names {
        ask: vec!["doh".into()],
        server: vec![ns("doh", "https://dns.example/dns-query")],
        ..Names::empty()
    };
    assert!(Resolver::build(spec, Checks::default(), road.clone(), test_hello(), None).is_err());

    // first 里写了域名而不是 IP -> build 报错
    let spec = Names {
        first: vec!["bad".into()],
        ask: vec!["bad".into()],
        server: vec![ns("bad", "udp://ns.example:53")],
        ..Names::empty()
    };
    assert!(Resolver::build(spec, Checks::default(), road.clone(), test_hello(), None).is_err());

    // 不支持的协议 -> build 报错
    let spec = Names {
        ask: vec!["bad".into()],
        server: vec![ns("bad", "http://1.1.1.1/dns-query")],
        ..Names::empty()
    };
    assert!(Resolver::build(spec, Checks::default(), road, test_hello(), None).is_err());
}

#[tokio::test(start_paused = true)]
async fn udp_validation_tc_fallback_and_retries() {
    let road = FakeRoad::new();
    let ip = IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4));

    // 1. 第 1 次答错编号、第 2 次答错问题、第 3 次乱码、第 4 次正常 -> 在第 4 秒收到正确结果
    let flaky = addr4(10, 1, 0, 1, 53);
    road.add(
        flaky,
        StreamMode::Tcp,
        Arc::new(move |req, seq| match seq {
            1 => {
                let mut wrong_id = reply_ips(req, &[IpAddr::V4(Ipv4Addr::new(6, 6, 6, 6))], 60);
                wrong_id.metadata.id = req.metadata.id.wrapping_add(1);
                ReplyAction::Message(wrong_id)
            }
            2 => {
                let mut wrong_q = Message::response(req.metadata.id, OpCode::Query);
                wrong_q.add_query(Query::query(
                    Name::from_ascii("evil.example.").unwrap(),
                    RecordType::A,
                ));
                ReplyAction::Raw(encode_msg(&wrong_q))
            }
            3 => ReplyAction::Raw(Bytes::from_static(b"not-a-dns-packet")),
            _ => ReplyAction::Message(reply_ips(req, &[ip], 60)),
        }),
    );
    let r = simple_resolver(road.clone(), vec![ns("u", "udp://10.1.0.1:53")], vec!["u"], false);
    let start = tokio::time::Instant::now();
    let got = r.find("check.example", Whose::Target).await.unwrap();
    assert_eq!(&*got, &[ip]);
    assert_eq!(road.udp_calls(flaky), 4);
    assert_eq!(start.elapsed(), Duration::from_secs(3));

    // 2. UDP 一直丢包：每秒重问一次，到 PATIENCE（5 秒）停止并报 NoAnswer
    let silent = addr4(10, 1, 0, 2, 53);
    road.add(silent, StreamMode::Tcp, Arc::new(|_, _| ReplyAction::Drop));
    let r = simple_resolver(road.clone(), vec![ns("s", "udp://10.1.0.2:53")], vec!["s"], false);
    let start = tokio::time::Instant::now();
    assert_eq!(r.find("drop.example", Whose::Target).await, Err(NameError::NoAnswer));
    assert_eq!(start.elapsed(), PATIENCE);
    assert_eq!(road.udp_calls(silent), 5);

    // 3. UDP 返回 TC 截断标记 -> 自动改用 TCP 拿到完整回答
    let trunc = addr4(10, 1, 0, 3, 53);
    road.add(
        trunc,
        StreamMode::Tcp,
        Arc::new(move |req, seq| {
            let mut resp = reply_ips(req, &[ip], 60);
            // 仅 UDP 的第一次回答标 TC（stream_queries 走独立的计数器）
            if seq == 1 && req.queries[0].name().to_ascii().starts_with("tc.") {
                resp.metadata.truncation = true;
                resp.answers.clear();
            }
            ReplyAction::Message(resp)
        }),
    );
    // 让 UDP 返回 TC、TCP 返回真答案：通过区分 udp_calls 和 stream_queries
    let road_tc = road.clone();
    road.set_handler(
        trunc,
        Arc::new(move |req, _| {
            if road_tc.stream_queries(trunc) == 0 {
                let mut resp = reply_ips(req, &[], 60);
                resp.metadata.truncation = true;
                ReplyAction::Message(resp)
            } else {
                ReplyAction::Message(reply_ips(req, &[ip], 60))
            }
        }),
    );
    let r = simple_resolver(road.clone(), vec![ns("t", "udp://10.1.0.3:53")], vec!["t"], false);
    assert_eq!(&*r.find("tc.example", Whose::Target).await.unwrap(), &[ip]);
    assert_eq!(road.udp_calls(trunc), 1);
    assert_eq!(road.open_calls(trunc), 1);
}
