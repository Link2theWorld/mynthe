//! 查网站公布的隐藏网站名用的公钥。

use std::sync::Arc;

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::HTTPS;
use hickory_proto::rr::rdata::svcb::{Alpn, EchConfigList, SVCB, SvcParamKey, SvcParamValue};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use model::Names;

use super::*;
use crate::NameError;

fn record(priority: u16, target: &str, key: Option<&[u8]>) -> RData {
    let alpn = SvcParamValue::Alpn(Alpn(vec!["h2".into()]));
    let mut params = vec![(SvcParamKey::Alpn, alpn)];
    if let Some(key) = key {
        let key = SvcParamValue::EchConfigList(EchConfigList(key.to_vec()));
        params.push((SvcParamKey::EchConfigList, key));
    }
    let params = if priority == 0 { Vec::new() } else { params };
    RData::HTTPS(HTTPS(SVCB::new(priority, Name::from_ascii(target).unwrap(), params)))
}

fn said(req: &Message, _: usize) -> ReplyAction {
    let query = &req.queries[0];
    assert_eq!(query.query_type(), RecordType::HTTPS);
    let records = match query.name().to_ascii().trim_end_matches('.') {
        "has.example" => vec![record(2, ".", Some(b"two")), record(1, ".", Some(b"one"))],
        "alias.example" => vec![record(0, "has.example.", None)],
        "circle.example" => vec![record(0, "circle.example.", None)],
        "none.example" => vec![record(1, ".", None)],
        "empty.example" => Vec::new(),
        _ => return ReplyAction::Message(reply_nxdomain(req, 60)),
    };
    let mut reply = reply_ips(req, &[], 60);
    reply.metadata.response_code = ResponseCode::NoError;
    for data in records {
        reply.add_answer(Record::from_rdata(query.name().clone(), 60, data));
    }
    ReplyAction::Message(reply)
}

/// 问的是给线路用的那几台，和查线路地址时一样。开着假地址也要拿到真的。
#[tokio::test]
async fn the_key_comes_from_the_resolvers_for_lines() {
    let road = FakeRoad::new();
    let (ours, other) = (addr4(10, 8, 0, 1, 53), addr4(10, 8, 0, 2, 53));
    road.add(ours, StreamMode::Tcp, Arc::new(said));
    road.add(other, StreamMode::Tcp, Arc::new(|_, _| panic!("问错了地方")));
    let spec = Names {
        ask: vec!["别的".into()],
        for_lines: vec!["线路".into()],
        server: vec![ns("别的", "udp://10.8.0.2:53"), ns("线路", "udp://10.8.0.1:53")],
        ..Names::empty()
    };
    let r = Resolver::build(spec, Checks::default(), road, test_hello(), None).unwrap();
    for (name, want) in [
        ("has.example", Ok(Some(b"one".to_vec()))),
        ("Alias.Example.", Ok(Some(b"one".to_vec()))),
        ("circle.example", Ok(None)),
        ("none.example", Ok(None)),
        ("empty.example", Ok(None)),
        ("gone.example", Err(NameError::NoSuchName)),
    ] {
        assert_eq!(r.sealing(name, false).await, want, "{name}");
    }
    // 名字本身要藏的，不加密的一台都不问。
    assert_eq!(r.sealing("has.example", true).await, Err(NameError::NotPrivate));
}
