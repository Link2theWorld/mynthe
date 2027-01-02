//! 截下来的 DNS 查询报文应答（`answer` 与 `answer_stream`）。
//!
//! 管：校验问题个数、按 A/AAAA/HTTPS/SVCB/PTR/其它类型分发、去掉地址提示、按需截断标 TC。
//! 不管：缓存淘汰、单飞去重和上游连接维护。

use std::borrow::Cow;
use std::net::IpAddr;
use std::sync::Arc;

use bytes::Bytes;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RecordType};
use hickory_proto::serialize::binary::BinDecodable;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::engine::{Inner, STATIC_TTL};
use crate::fixed::FixedStep;
use crate::watch::{PacketReply, WatchView};
use crate::wire::{
    DEFAULT_UDP_MAX, MIN_DNS_LEN, Special, base_response, classify_special, encode_response,
    ip_record, is_private_ip, normalize_name, parse_ptr_ip, ptr_record, strip_svcb_hints,
};
use crate::{NameError, Whose};

/// 假地址返回给客户端的 TTL（秒）。
const FAKE_TTL: u32 = 1;
const NO_ANSWER: &str = "解析服务器都没有回答";

impl Inner {
    /// 回答截下来的 DNS 查询报文；`truncate_udp` 为真按 UDP 大小截断并标 TC，为假不截断。
    pub(crate) async fn answer_packet(
        self: &Arc<Self>,
        raw: &[u8],
        truncate_udp: bool,
    ) -> Option<Bytes> {
        if raw.len() < MIN_DNS_LEN || raw.len() > usize::from(u16::MAX) {
            return None;
        }
        let req = Message::from_bytes(raw).ok()?;
        if req.metadata.message_type != MessageType::Query {
            return None;
        }
        let udp_limit =
            truncate_udp.then(|| req.edns.as_ref().map_or(DEFAULT_UDP_MAX, |e| e.max_payload()));

        if let Some(edns) = &req.edns
            && edns.version() != 0
        {
            return encode_response(&base_response(&req, ResponseCode::BADVERS), udp_limit);
        }
        if req.metadata.op_code != OpCode::Query {
            return encode_response(&base_response(&req, ResponseCode::NotImp), udp_limit);
        }
        let [q] = req.queries.as_slice() else {
            return encode_response(&base_response(&req, ResponseCode::FormErr), udp_limit);
        };

        let start = self.watching().then(Instant::now);
        let ascii = q.name().to_ascii();
        let lower = normalize_name(&ascii);
        let reply = self.answer_one(&req, q, &lower).await;
        if let Some(start) = start {
            let view = WatchView { tx: &self.asked, servers: &self.servers };
            view.emit_packet(&lower, q.query_type(), &reply, start);
        }
        encode_response(&reply.resp, udp_limit)
    }

    async fn answer_one(self: &Arc<Self>, req: &Message, q: &Query, lower: &str) -> PacketReply {
        let qname = q.name().clone();
        let qtype = q.query_type();

        if q.query_class() != DNSClass::IN {
            return self.answer_passthrough(req, lower, q, false).await;
        }
        if qtype == RecordType::PTR {
            return self.answer_ptr(req, q, lower).await;
        }
        match qtype {
            RecordType::A | RecordType::AAAA => self.answer_addr(req, qname, lower, qtype).await,
            RecordType::HTTPS | RecordType::SVCB => self.answer_svcb(req, q, lower).await,
            _ => match classify_special(lower) {
                Special::Localhost => PacketReply::local(base_response(req, ResponseCode::NoError)),
                Special::LocalOnly => {
                    PacketReply::local(base_response(req, ResponseCode::NXDomain))
                }
                Special::Normal => self.answer_passthrough(req, lower, q, false).await,
            },
        }
    }

    async fn answer_ptr(self: &Arc<Self>, req: &Message, q: &Query, lower: &str) -> PacketReply {
        if let Some(ip) = parse_ptr_ip(lower) {
            if self.is_fake(ip) {
                return PacketReply::local(match self.real_name(ip) {
                    Ok(domain) => {
                        let mut resp = base_response(req, ResponseCode::NoError);
                        if let Some(rec) = ptr_record(q.name().clone(), &domain, FAKE_TTL) {
                            resp.add_answer(rec);
                        }
                        resp
                    }
                    Err(_) => base_response(req, ResponseCode::NXDomain),
                });
            }
            if is_private_ip(ip) {
                return PacketReply::local(base_response(req, ResponseCode::NXDomain));
            }
            return self.answer_passthrough(req, lower, q, false).await;
        }
        match classify_special(lower) {
            Special::Localhost => PacketReply::local(base_response(req, ResponseCode::NoError)),
            Special::LocalOnly => PacketReply::local(base_response(req, ResponseCode::NXDomain)),
            Special::Normal => self.answer_passthrough(req, lower, q, false).await,
        }
    }

    async fn answer_addr(
        self: &Arc<Self>,
        req: &Message,
        qname: Name,
        lower: &str,
        qtype: RecordType,
    ) -> PacketReply {
        if qtype == RecordType::AAAA && !self.ipv6 {
            return PacketReply::local(base_response(req, ResponseCode::NoError));
        }
        // 先检查写死表和特殊域名，避免给 localhost 或静态 IP 分配假地址。
        let effective = match self.fixed.resolve(lower, self.ipv6) {
            FixedStep::Ips(ips) => {
                return PacketReply::local(make_addr_resp(req, qname, &ips, STATIC_TTL, qtype));
            }
            FixedStep::Error(NameError::NoSuchName) => {
                return PacketReply::local(base_response(req, ResponseCode::NXDomain));
            }
            FixedStep::Error(_) => {
                return PacketReply::local(base_response(req, ResponseCode::NoError));
            }
            FixedStep::Target(next) => Cow::Owned(next),
            FixedStep::None => Cow::Borrowed(lower),
        };
        match classify_special(&effective) {
            Special::Localhost => {
                let ips = self.localhost_ips();
                return PacketReply::local(make_addr_resp(req, qname, &ips, STATIC_TTL, qtype));
            }
            Special::LocalOnly => {
                return PacketReply::local(base_response(req, ResponseCode::NXDomain));
            }
            Special::Normal => {}
        }

        if let Some(fake) = &self.fake
            && fake.should_fake(&effective)
        {
            let mut resp = base_response(req, ResponseCode::NoError);
            match qtype {
                RecordType::A => {
                    let ip = IpAddr::V4(fake.assign_v4(&effective));
                    resp.add_answer(ip_record(qname, ip, FAKE_TTL));
                }
                RecordType::AAAA => {
                    if let Some(v6) = fake.assign_v6(&effective) {
                        resp.add_answer(ip_record(qname, IpAddr::V6(v6), FAKE_TTL));
                    }
                }
                _ => {}
            }
            return PacketReply::local(resp);
        }

        let (res, cached, meta) = self.find_detail(&effective, Whose::Target, None).await;
        let (resp, error) = match res {
            Ok((ips, ttl)) => (make_addr_resp(req, qname, &ips, ttl, qtype), None),
            Err(NameError::NoAddress) => (base_response(req, ResponseCode::NoError), None),
            Err(NameError::NoSuchName) => (base_response(req, ResponseCode::NXDomain), None),
            Err(NameError::NoAnswer | NameError::UnknownFake) => {
                (base_response(req, ResponseCode::ServFail), Some(NO_ANSWER))
            }
        };
        PacketReply { resp, cached, server: meta.server, error }
    }

    async fn answer_svcb(self: &Arc<Self>, req: &Message, q: &Query, lower: &str) -> PacketReply {
        match classify_special(lower) {
            Special::Localhost => {
                return PacketReply::local(base_response(req, ResponseCode::NoError));
            }
            Special::LocalOnly => {
                return PacketReply::local(base_response(req, ResponseCode::NXDomain));
            }
            Special::Normal => {}
        }
        // 给假地址的域名直接回“没有”，防止浏览器从 HTTPS/SVCB 拿到真地址绕开代理。
        if self.fake.as_ref().is_some_and(|f| f.should_fake(lower)) {
            return PacketReply::local(base_response(req, ResponseCode::NoError));
        }
        self.answer_passthrough(req, lower, q, true).await
    }

    async fn answer_passthrough(
        self: &Arc<Self>,
        req: &Message,
        lower: &str,
        q: &Query,
        strip_hints: bool,
    ) -> PacketReply {
        let Some((mut up, server_id)) = self.forward_raw(lower, q.clone()).await else {
            return PacketReply {
                resp: base_response(req, ResponseCode::ServFail),
                cached: false,
                server: None,
                error: Some(NO_ANSWER),
            };
        };
        if strip_hints {
            strip_svcb_hints(&mut up.answers);
            strip_svcb_hints(&mut up.authorities);
            strip_svcb_hints(&mut up.additionals);
        }
        let mut resp = base_response(req, up.metadata.response_code);
        resp.metadata.authoritative = up.metadata.authoritative;
        resp.answers = up.answers;
        resp.authorities = up.authorities;
        resp.additionals = up.additionals;
        PacketReply { resp, cached: false, server: Some(server_id), error: None }
    }

    async fn forward_raw(
        self: &Arc<Self>,
        lower_name: &str,
        query: Query,
    ) -> Option<(Message, usize)> {
        self.ask_all(self.raw_group(lower_name), query).await
    }

    /// 同时问这几台，先要有内容的回答。一台都没有就是空的。
    pub(crate) async fn ask_all(
        self: &Arc<Self>,
        ids: &[usize],
        query: Query,
    ) -> Option<(Message, usize)> {
        let mut set = JoinSet::new();
        for &id in ids {
            let this = self.clone();
            let q = query.clone();
            set.spawn(async move { Some((this.ask_server(id, q).await?, id)) });
        }
        let mut fallback: Option<(Message, usize)> = None;
        while let Some(joined) = set.join_next().await {
            let Ok(Some((msg, id))) = joined else { continue };
            match msg.metadata.response_code {
                ResponseCode::NoError if !msg.answers.is_empty() => return Some((msg, id)),
                ResponseCode::NoError | ResponseCode::NXDomain => {
                    let replace = fallback.as_ref().is_none_or(|(f, _)| {
                        f.metadata.response_code == ResponseCode::NXDomain
                            && msg.metadata.response_code == ResponseCode::NoError
                    });
                    if replace {
                        fallback = Some((msg, id));
                    }
                }
                _ => {}
            }
        }
        fallback
    }
}

fn make_addr_resp(
    req: &Message,
    qname: Name,
    ips: &[IpAddr],
    ttl: u32,
    qtype: RecordType,
) -> Message {
    let mut resp = base_response(req, ResponseCode::NoError);
    for &ip in ips {
        let want = matches!(
            (ip, qtype),
            (IpAddr::V4(_), RecordType::A) | (IpAddr::V6(_), RecordType::AAAA)
        );
        if want {
            resp.add_answer(ip_record(qname.clone(), ip, ttl));
        }
    }
    resp
}
