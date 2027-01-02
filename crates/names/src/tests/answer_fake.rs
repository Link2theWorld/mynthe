//! 假地址池、`answer`/`answer_stream` 报文应答、乱数据入口以及缓存速度/内存实测打印。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::svcb::{Alpn, IpHint, Mandatory, SVCB, SvcParamKey, SvcParamValue};
use hickory_proto::rr::rdata::{A, AAAA, HTTPS};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::BinDecodable;
use model::{Fake, Names};

use super::{
    FakeRoad, ReplyAction, StreamMode, addr4, encode_msg, make_query_bytes, ns, reply_ips,
    reply_nxdomain, reply_txt, simple_resolver, test_hello,
};
use crate::{Checks, FUZZ, Marks, NameError, Resolver, Whose};

async fn ask_fake_v4(r: &Resolver, domain: &str) -> Ipv4Addr {
    let raw = r.answer(&make_query_bytes(domain, RecordType::A)).await.unwrap();
    let msg = Message::from_bytes(&raw).unwrap();
    assert_eq!(msg.answers[0].ttl, 1);
    match msg.answers[0].data {
        RData::A(A(ip)) => ip,
        _ => panic!("expected A"),
    }
}

fn fake_spec(v4: &str, v6: Option<&str>, only_these: bool, srv_addr: &str) -> Names<model::To> {
    Names {
        ipv6: true,
        fake: Some(Fake { v4: v4.into(), v6: v6.map(Into::into), except: Vec::new(), only_these }),
        ask: vec!["u".into()],
        server: vec![ns("u", srv_addr)],
        ..Names::empty()
    }
}

#[tokio::test]
async fn fake_ip_pool_recycling_and_kept() {
    let road = FakeRoad::new();
    let srv = addr4(10, 7, 0, 1, 53);
    let real_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    road.add(
        srv,
        StreamMode::Tcp,
        Arc::new(move |req, _| ReplyAction::Message(reply_ips(req, &[real_ip], 60))),
    );
    let checks =
        Checks { fake_except: Some(Arc::new(|n| n == "real.example")), ..Checks::default() };
    let r = Resolver::build(
        fake_spec("198.18.0.0/30", Some("fc00::/126"), false, "udp://10.7.0.1:53"),
        checks.clone(),
        road.clone(),
        test_hello(),
        None,
    )
    .unwrap();

    // /30 只有 .1 和 .2 可用，网络地址 .0 与广播地址 .3 不给；池满按 LRU 回收
    let a1 = ask_fake_v4(&r, "one.example").await;
    let a2 = ask_fake_v4(&r, "two.example").await;
    assert_eq!((a1, a2), (Ipv4Addr::new(198, 18, 0, 1), Ipv4Addr::new(198, 18, 0, 2)));
    assert_eq!(ask_fake_v4(&r, "one.example").await, a1);
    let a3 = ask_fake_v4(&r, "three.example").await;
    assert_eq!(a3, a2);
    assert_eq!(&*r.real_name(IpAddr::V4(a1)).unwrap(), "one.example");
    assert_eq!(&*r.real_name(IpAddr::V4(a3)).unwrap(), "three.example");
    assert!(r.is_fake(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0))));
    assert_eq!(r.real_name(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0))), Err(NameError::UnknownFake));

    // v6 独立记录，clear() 不清对应表
    let q6 = make_query_bytes("one.example", RecordType::AAAA);
    let resp6 = Message::from_bytes(&r.answer(&q6).await.unwrap()).unwrap();
    let v6 = match resp6.answers[0].data {
        RData::AAAA(AAAA(ip)) => ip,
        _ => panic!("expected AAAA"),
    };
    assert_eq!(v6, Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1));
    r.clear();
    assert_eq!(&*r.real_name(IpAddr::V4(a1)).unwrap(), "one.example");

    // keep/kept：段相同保留，段变了作废
    let r_same = Resolver::build(
        fake_spec("198.18.0.0/30", Some("fc00::/126"), false, "udp://10.7.0.1:53"),
        checks.clone(),
        road.clone(),
        test_hello(),
        Some(r.keep()),
    )
    .unwrap();
    assert_eq!(&*r_same.real_name(IpAddr::V4(a1)).unwrap(), "one.example");
    assert_eq!(&*r_same.real_name(IpAddr::V6(v6)).unwrap(), "one.example");

    let r_diff = Resolver::build(
        fake_spec("198.19.0.0/30", Some("fc00::/126"), false, "udp://10.7.0.1:53"),
        checks,
        road,
        test_hello(),
        Some(r_same.keep()),
    )
    .unwrap();
    assert_eq!(r_diff.real_name(IpAddr::V4(a1)), Err(NameError::UnknownFake));
    assert_eq!(&*r_diff.real_name(IpAddr::V6(v6)).unwrap(), "one.example");
}

/// 网卡自己的地址不当假地址发：系统会以为是找本机的，那个网站就打不开。
#[tokio::test]
async fn the_cards_own_address_is_never_handed_out() {
    let road = FakeRoad::new();
    let build = |own: &[&str], kept| {
        let checks =
            Checks { own: own.iter().map(|ip| ip.parse().unwrap()).collect(), ..Checks::default() };
        let spec = fake_spec("198.18.0.0/29", Some("fc00::/125"), false, "udp://10.7.0.1:53");
        Resolver::build(spec, checks, road.clone(), test_hello(), kept)
    };
    let ip = |last| Ipv4Addr::new(198, 18, 0, last);
    let r = build(&["198.18.0.1", "198.18.0.3", "fc00::1", "192.0.2.1"], None).unwrap();
    let mut got = Vec::new();
    for name in ["a.example", "b.example", "c.example", "d.example", "e.example"] {
        got.push(ask_fake_v4(&r, name).await);
    }
    // 满了以后回收最久没用的，也轮不到网卡自己的。
    assert_eq!(got, [ip(2), ip(4), ip(5), ip(6), ip(2)]);
    assert_eq!(r.real_name(IpAddr::V4(ip(1))), Err(NameError::UnknownFake));
    let asked = r.answer(&make_query_bytes("a.example", RecordType::AAAA)).await.unwrap();
    let RData::AAAA(AAAA(v6)) = Message::from_bytes(&asked).unwrap().answers[0].data else {
        panic!("该是 IPv6");
    };
    assert_eq!(v6, "fc00::2".parse::<Ipv6Addr>().unwrap());

    // 后来才开网卡：地址正好发出去过，就收回来，那个域名换一个，别的不变。
    let later = build(&["198.18.0.4"], Some(r.keep())).unwrap();
    assert_eq!(later.real_name(IpAddr::V4(ip(4))), Err(NameError::UnknownFake));
    assert_eq!(&*later.real_name(IpAddr::V4(ip(5))).unwrap(), "c.example");
    assert_ne!(ask_fake_v4(&later, "b.example").await, ip(4));

    // 一个能发的都不剩就说清楚。
    let all: Vec<String> = (1..7).map(|last| ip(last).to_string()).collect();
    let all: Vec<&str> = all.iter().map(|ip| &**ip).collect();
    assert!(build(&all, None).is_err());
}

#[tokio::test]
async fn fake_ip_except_and_only_these() {
    let road = FakeRoad::new();
    let srv = addr4(10, 7, 0, 2, 53);
    let real_ip = Ipv4Addr::new(93, 184, 216, 34);
    road.add(
        srv,
        StreamMode::Tcp,
        Arc::new(move |req, _| ReplyAction::Message(reply_ips(req, &[IpAddr::V4(real_ip)], 60))),
    );
    let checks =
        Checks { fake_except: Some(Arc::new(|n| n == "mark.example")), ..Checks::default() };

    // only_these=false：命中 except 给真地址，未命中给假地址
    let r_exc = Resolver::build(
        fake_spec("198.18.0.0/24", None, false, "udp://10.7.0.2:53"),
        checks.clone(),
        road.clone(),
        test_hello(),
        None,
    )
    .unwrap();
    let q_mark = make_query_bytes("mark.example", RecordType::A);
    let q_other = make_query_bytes("other.example", RecordType::A);
    assert_eq!(
        Message::from_bytes(&r_exc.answer(&q_mark).await.unwrap()).unwrap().answers[0].data,
        RData::A(A(real_ip))
    );
    assert_eq!(ask_fake_v4(&r_exc, "other.example").await, Ipv4Addr::new(198, 18, 0, 1));

    // only_these=true：反过来，只有命中 except 的才给假地址
    let r_only = Resolver::build(
        fake_spec("198.18.0.0/24", None, true, "udp://10.7.0.2:53"),
        checks,
        road,
        test_hello(),
        None,
    )
    .unwrap();
    assert_eq!(ask_fake_v4(&r_only, "mark.example").await, Ipv4Addr::new(198, 18, 0, 1));
    assert_eq!(
        Message::from_bytes(&r_only.answer(&q_other).await.unwrap()).unwrap().answers[0].data,
        RData::A(A(real_ip))
    );
}

fn mock_svcb_handler(req: &Message, _: usize) -> ReplyAction {
    let q = &req.queries[0];
    match q.query_type() {
        RecordType::HTTPS | RecordType::SVCB => {
            let svcb = SVCB::new(
                1,
                Name::root(),
                vec![
                    (
                        SvcParamKey::Mandatory,
                        SvcParamValue::Mandatory(Mandatory(vec![
                            SvcParamKey::Alpn,
                            SvcParamKey::Ipv4Hint,
                        ])),
                    ),
                    (SvcParamKey::Alpn, SvcParamValue::Alpn(Alpn(vec!["h2".into()]))),
                    (
                        SvcParamKey::Ipv4Hint,
                        SvcParamValue::Ipv4Hint(IpHint(vec![A(Ipv4Addr::new(1, 2, 3, 4))])),
                    ),
                    (
                        SvcParamKey::Ipv6Hint,
                        SvcParamValue::Ipv6Hint(IpHint(vec![AAAA(Ipv6Addr::LOCALHOST)])),
                    ),
                ],
            );
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            resp.add_queries(req.queries.iter().cloned());
            let rdata = if q.query_type() == RecordType::HTTPS {
                RData::HTTPS(HTTPS(svcb))
            } else {
                RData::SVCB(svcb)
            };
            resp.add_answer(Record::from_rdata(q.name().clone(), 60, rdata));
            ReplyAction::Message(resp)
        }
        RecordType::TXT => {
            let chunk = "a".repeat(80);
            let items: Vec<&str> = vec![chunk.as_str(); 10];
            ReplyAction::Message(reply_txt(req, &items, 60))
        }
        _ if q.name().to_ascii().starts_with("missing.") => {
            ReplyAction::Message(reply_nxdomain(req, 60))
        }
        _ => ReplyAction::Message(reply_ips(req, &[IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))], 60)),
    }
}

#[tokio::test]
async fn answer_svcb_ptr_and_ipv6_off() {
    let road = FakeRoad::new();
    let srv = addr4(10, 8, 0, 1, 53);
    road.add(srv, StreamMode::Tcp, Arc::new(mock_svcb_handler));
    let mut spec = fake_spec("198.18.0.0/16", None, false, "udp://10.8.0.1:53");
    spec.ipv6 = false;
    let checks =
        Checks { fake_except: Some(Arc::new(|n| n == "real.example")), ..Checks::default() };
    let r = Resolver::build(spec, checks, road.clone(), test_hello(), None).unwrap();

    // 假地址域名查 HTTPS/SVCB 直接回没有，真地址域名剥掉地址提示并保留 alpn
    let before = road.udp_calls(srv);
    for qt in [RecordType::HTTPS, RecordType::SVCB] {
        let msg =
            Message::from_bytes(&r.answer(&make_query_bytes("fake.example", qt)).await.unwrap())
                .unwrap();
        assert_eq!((msg.metadata.response_code, msg.answers.len()), (ResponseCode::NoError, 0));
    }
    assert_eq!(road.udp_calls(srv), before);

    for qt in [RecordType::HTTPS, RecordType::SVCB] {
        let msg =
            Message::from_bytes(&r.answer(&make_query_bytes("real.example", qt)).await.unwrap())
                .unwrap();
        let svcb = match &msg.answers[0].data {
            RData::HTTPS(HTTPS(s)) | RData::SVCB(s) => s,
            _ => panic!("expected HTTPS/SVCB"),
        };
        assert!(
            !svcb
                .svc_params
                .iter()
                .any(|(k, _)| { matches!(k, SvcParamKey::Ipv4Hint | SvcParamKey::Ipv6Hint) })
        );
        assert!(svcb.svc_params.iter().any(|(k, _)| *k == SvcParamKey::Alpn));
    }

    // ipv6=false 时 AAAA 直接回没有，不问上游
    let before = road.udp_calls(srv);
    let msg = Message::from_bytes(
        &r.answer(&make_query_bytes("real.example", RecordType::AAAA)).await.unwrap(),
    )
    .unwrap();
    assert_eq!((msg.metadata.response_code, msg.answers.len()), (ResponseCode::NoError, 0));
    assert_eq!(road.udp_calls(srv), before);

    // PTR：假地址回域名；内网 IPv4 和 IPv6 回 NXDOMAIN 且不问上游
    let _ = ask_fake_v4(&r, "hello.example").await;
    let ptr_fake = make_query_bytes("1.0.18.198.in-addr.arpa", RecordType::PTR);
    let msg = Message::from_bytes(&r.answer(&ptr_fake).await.unwrap()).unwrap();
    match &msg.answers[0].data {
        RData::PTR(ptr) => assert_eq!(ptr.0.to_ascii(), "hello.example."),
        other => panic!("expected PTR, got {other:?}"),
    }
    let before = road.udp_calls(srv);
    for lan in [
        "1.1.168.192.in-addr.arpa",
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.c.f.ip6.arpa",
    ] {
        let msg =
            Message::from_bytes(&r.answer(&make_query_bytes(lan, RecordType::PTR)).await.unwrap())
                .unwrap();
        assert_eq!(msg.metadata.response_code, ResponseCode::NXDomain);
    }
    assert_eq!(road.udp_calls(srv), before);
}

#[tokio::test(start_paused = true)]
async fn answer_errors_truncation_and_stream() {
    let road = FakeRoad::new();
    let srv = addr4(10, 8, 0, 2, 53);
    road.add(srv, StreamMode::Tcp, Arc::new(mock_svcb_handler));
    let r = simple_resolver(road.clone(), vec![ns("u", "udp://10.8.0.2:53")], vec!["u"], false);

    // 读不懂回 None，0/2 个问题回 FORMERR，查不到回 NXDOMAIN
    assert!(r.answer(b"short").await.is_none());
    let mut bad_q = Message::new(7, MessageType::Query, OpCode::Query);
    let r0 = Message::from_bytes(&r.answer(&encode_msg(&bad_q)).await.unwrap()).unwrap();
    assert_eq!(r0.metadata.response_code, ResponseCode::FormErr);
    bad_q.add_query(Query::query(Name::from_ascii("a.example.").unwrap(), RecordType::A));
    bad_q.add_query(Query::query(Name::from_ascii("b.example.").unwrap(), RecordType::A));
    let r2 = Message::from_bytes(&r.answer(&encode_msg(&bad_q)).await.unwrap()).unwrap();
    assert_eq!(r2.metadata.response_code, ResponseCode::FormErr);

    let nx = Message::from_bytes(
        &r.answer(&make_query_bytes("missing.example", RecordType::A)).await.unwrap(),
    )
    .unwrap();
    assert_eq!(nx.metadata.response_code, ResponseCode::NXDomain);

    // 超大 TXT：无 EDNS 按 512 字节截断标 TC，带 EDNS 2048 和 answer_stream 不截断
    let q_txt = make_query_bytes("big.example", RecordType::TXT);
    let udp_raw = r.answer(&q_txt).await.unwrap();
    assert!(udp_raw.len() <= 512 && Message::from_bytes(&udp_raw).unwrap().metadata.truncation);

    let mut q_edns = Message::from_bytes(&q_txt).unwrap();
    let mut edns = Edns::new();
    edns.set_max_payload(2048);
    q_edns.set_edns(edns);
    let edns_msg = Message::from_bytes(&r.answer(&encode_msg(&q_edns)).await.unwrap()).unwrap();
    assert!(!edns_msg.metadata.truncation && edns_msg.answers.len() == 10);

    let tcp_msg = Message::from_bytes(&r.answer_stream(&q_txt).await.unwrap()).unwrap();
    assert!(!tcp_msg.metadata.truncation && tcp_msg.answers.len() == 10);

    // 服务器全失联回 SERVFAIL
    road.set_handler(srv, Arc::new(|_, _| ReplyAction::Drop));
    let sf = Message::from_bytes(
        &r.answer(&make_query_bytes("down.example", RecordType::A)).await.unwrap(),
    )
    .unwrap();
    assert_eq!(sf.metadata.response_code, ResponseCode::ServFail);
}

#[test]
fn fuzz_entries_never_panic() {
    let samples: &[&[u8]] = &[
        b"",
        b"short",
        &[0u8; 12],
        &[0xff; 64],
        &make_query_bytes("a.example", RecordType::A),
        &make_query_bytes("1.0.18.198.in-addr.arpa", RecordType::PTR),
        &make_query_bytes("a.example", RecordType::HTTPS),
    ];
    for (_, func) in FUZZ {
        for sample in samples {
            func(sample);
        }
        let mut state: u64 = 0xfeed_face_cafe_beef;
        for len in [12, 24, 64, 256] {
            let mut buf = vec![0u8; len];
            for b in &mut buf {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (state >> 32) as u8;
            }
            func(&buf);
        }
    }
}

#[tokio::test]
async fn bench_cache_hit_and_ten_thousand_fake_ips() {
    let road = FakeRoad::new();
    let srv = addr4(10, 9, 0, 1, 53);
    road.add(
        srv,
        StreamMode::Tcp,
        Arc::new(|req, _| {
            ReplyAction::Message(reply_ips(req, &[IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))], 3600))
        }),
    );

    let r = simple_resolver(road.clone(), vec![ns("u", "udp://10.9.0.1:53")], vec!["u"], false);
    let _ = r.find("hot.example.com", Whose::Target).await.unwrap();
    let iters: u64 = 50_000;
    let t0 = std::time::Instant::now();
    for _ in 0..iters {
        let _ = std::hint::black_box(r.find("hot.example.com", Whose::Target).await.unwrap());
    }
    let ns_per_hit = t0.elapsed().as_nanos() / u128::from(iters);
    println!("[基准] 缓存命中一次：{ns_per_hit} ns（{iters} 次平均）");

    let spec = fake_spec("198.18.0.0/15", None, false, "udp://10.9.0.1:53");
    let rf = Resolver::build(spec, Checks::default(), road, test_hello(), None).unwrap();
    for i in 0..10_000usize {
        let q = make_query_bytes(&format!("host-{i:05}.example.com"), RecordType::A);
        let _ = rf.answer(&q).await.unwrap();
    }
    let total_bytes = rf.fake_v4_memory_bytes();
    let per_domain = total_bytes / 10_000;
    println!(
        "[基准] 一万个假地址占内存：{total_bytes} 字节（约 {:.2} KB，平均每个域名 {per_domain} 字节）",
        total_bytes as f64 / 1024.0
    );
    assert!(per_domain < 200, "每个假地址域名超过 200 字节目标：{per_domain}");
}

/// 重启以后接着往后发：旧的假地址不会对到别的名字上，用它就说不认识。
#[tokio::test]
async fn old_fakes_never_mean_another_name() {
    struct Book(Mutex<u32>);
    impl Marks for Book {
        fn from(&self, _: bool) -> u32 {
            *self.0.lock().unwrap()
        }
        fn upto(&self, _: bool, at: u32) {
            *self.0.lock().unwrap() = at;
        }
    }
    let book: Arc<dyn Marks> = Arc::new(Book(Mutex::new(65_000)));
    let fresh = || {
        let checks = Checks { marks: Some(book.clone()), ..Checks::default() };
        let road = FakeRoad::new();
        let spec = fake_spec("10.117.0.0/16", None, false, "udp://192.0.2.1");
        Resolver::build(spec, checks, road, test_hello(), None).unwrap()
    };
    let mut old: Vec<Ipv4Addr> = Vec::new();
    for round in 0..3 {
        let r = fresh();
        for ip in &old {
            assert_eq!(r.real_name((*ip).into()), Err(NameError::UnknownFake));
        }
        for n in 0..300 {
            let name = format!("n{n}-{round}.example");
            let ip = ask_fake_v4(&r, &name).await;
            assert!(!old.contains(&ip), "{ip}");
            assert_eq!(*r.real_name(ip.into()).unwrap(), *name);
            old.push(ip);
        }
    }
}
