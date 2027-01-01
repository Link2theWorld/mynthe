//! DNS 报文的读写、校验、改写与常用域名/地址判定。
//!
//! 管：用 `hickory-proto` 拼读报文、检查编号和问题、提取 A/AAAA/CNAME/SOA、
//! 去掉 HTTPS/SVCB 里的地址提示、解析 PTR 反查名、识别内网地址与特殊域名。
//! 不管：网络收发、缓存和假地址分配。

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::time::Duration;

use bytes::Bytes;
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::svcb::{SVCB, SvcParamKey, SvcParamValue};
use hickory_proto::rr::rdata::{A, AAAA, HTTPS, PTR};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable, BinEncoder};

/// RFC 1035 第 4.2.1 节：未声明 EDNS 时的 UDP 报文上限。
pub(crate) const DEFAULT_UDP_MAX: u16 = 512;
/// 报文头固定 12 字节（RFC 1035 第 4.1.1 节）。
pub(crate) const MIN_DNS_LEN: usize = 12;
/// 回应里声明的 EDNS 缓冲区大小（DNS Flag Day 2020 建议值，避开分片）。
pub(crate) const EDNS_PAYLOAD: u16 = 1232;
/// RFC 2308 否定缓存默认 TTL（缺少 SOA 时使用）。
pub(crate) const DEFAULT_NEG_TTL: u32 = 60;
/// 缓存最短和最长 TTL，以及否定缓存最长 TTL（RFC 2308）。
pub(crate) const MIN_TTL: Duration = Duration::from_secs(1);
pub(crate) const MAX_TTL: Duration = Duration::from_secs(86_400);
pub(crate) const MAX_NEG_TTL: Duration = Duration::from_secs(300);

/// 生成随机的 16 位查询编号。
pub(crate) fn random_id() -> u16 {
    let mut b = [0u8; 2];
    let _ = hello::random(&mut b);
    u16::from_be_bytes(b)
}

/// 规范化域名：去掉末尾的点并转为 ASCII 小写。多数已经规范的输入不分配内存。
pub(crate) fn normalize_name(name: &str) -> Cow<'_, str> {
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.bytes().all(|b| !b.is_ascii_uppercase()) {
        Cow::Borrowed(trimmed)
    } else {
        Cow::Owned(trimmed.to_ascii_lowercase())
    }
}

/// 特殊域名分类（RFC 6761、6762、7686）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Special {
    /// `localhost` 或 `*.localhost`（RFC 6761 第 6.3 节）。
    Localhost,
    /// 单个标签、`.local`（RFC 6762）、`.onion`（RFC 7686），不往外问直接回“没有”。
    LocalOnly,
    /// 普通域名。
    Normal,
}

pub(crate) fn classify_special(lower_name: &str) -> Special {
    if lower_name.is_empty() {
        return Special::LocalOnly;
    }
    if lower_name == "localhost" || lower_name.ends_with(".localhost") {
        return Special::Localhost;
    }
    if lower_name == "local"
        || lower_name.ends_with(".local")
        || lower_name == "onion"
        || lower_name.ends_with(".onion")
        || !lower_name.contains('.')
    {
        return Special::LocalOnly;
    }
    Special::Normal
}

/// 内网和本地保留地址（RFC 1918、RFC 6303、RFC 6598 等），PTR 反查不往外问。
pub(crate) fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_v4(mapped);
            }
            let seg = v6.segments();
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 唯一本地地址
                || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 链路本地地址
        }
    }
}

fn is_private_v4(v4: Ipv4Addr) -> bool {
    let [a, b, ..] = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_unspecified()
        || v4.is_multicast()
        || a == 0
        || (a == 100 && (64..=127).contains(&b)) // 100.64.0.0/10（RFC 6598）
        || a >= 240 // 240.0.0.0/4 保留地址
}

/// 把 `*.in-addr.arpa` 或 `*.ip6.arpa` 还原为 IP 地址。
pub(crate) fn parse_ptr_ip(lower_name: &str) -> Option<IpAddr> {
    if let Some(rest) = lower_name.strip_suffix(".in-addr.arpa") {
        let mut parts = rest.split('.');
        let d: u8 = parts.next()?.parse().ok()?;
        let c: u8 = parts.next()?.parse().ok()?;
        let b: u8 = parts.next()?.parse().ok()?;
        let a: u8 = parts.next()?.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        return Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d)));
    }
    if let Some(rest) = lower_name.strip_suffix(".ip6.arpa") {
        let mut bytes = [0u8; 16];
        let mut count = 0usize;
        for label in rest.split('.') {
            if label.len() != 1 || count >= 32 {
                return None;
            }
            let nibble = u8::from_str_radix(label, 16).ok()?;
            // 反转顺序：最前面的标签是最低 4 位（RFC 3596 第 2.5 节）。
            let rev = 31 - count;
            let slot = bytes.get_mut(rev / 2)?;
            if rev.is_multiple_of(2) {
                *slot |= nibble << 4;
            } else {
                *slot |= nibble;
            }
            count += 1;
        }
        if count == 32 {
            return Some(IpAddr::V6(Ipv6Addr::from(bytes)));
        }
    }
    None
}

/// 把域名字符串转成带根点的 `Name`。
pub(crate) fn fqdn(name: &str) -> Option<Name> {
    let clean = name.strip_suffix('.').unwrap_or(name);
    if clean.is_empty() {
        return None;
    }
    Name::from_str(&format!("{clean}.")).ok()
}

/// 拼一条标准查询报文（RD=1）。
pub(crate) fn build_query(id: u16, query: Query) -> Option<Bytes> {
    let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.add_query(query);
    let mut buf = Vec::with_capacity(64);
    let mut enc = BinEncoder::new(&mut buf);
    msg.emit(&mut enc).ok()?;
    Some(buf.into())
}

/// 校验收到的回答：必须是 Response、编号一致、问题原样一致。
pub(crate) fn decode_reply(raw: &[u8], expected_id: u16, expected: &Query) -> Option<Message> {
    if raw.len() < MIN_DNS_LEN {
        return None;
    }
    let msg = Message::from_bytes(raw).ok()?;
    if msg.metadata.message_type != MessageType::Response || msg.metadata.id != expected_id {
        return None;
    }
    let [q] = msg.queries.as_slice() else { return None };
    if q.query_type() != expected.query_type()
        || q.query_class() != expected.query_class()
        || !q.name().to_lowercase().eq(&expected.name().to_lowercase())
    {
        return None;
    }
    Some(msg)
}

/// 在一条回答报文内顺着 CNAME 跟到底，返回目标记录或未完的 CNAME 目标。
pub(crate) enum ChainStep {
    Ips(Vec<IpAddr>, u32),
    FollowCname(String, u32, usize),
    TooManyHops,
    Empty,
}

pub(crate) fn extract_in_packet(
    answers: &[Record],
    start: &str,
    qtype: RecordType,
    hops_so_far: usize,
    max_hops: usize,
) -> ChainStep {
    let mut current = normalize_name(start).into_owned();
    let mut hops = hops_so_far;
    let mut min_ttl = u32::MAX;

    loop {
        let mut ips = Vec::new();
        for rec in answers {
            if !name_matches(&rec.name, &current) {
                continue;
            }
            match (&rec.data, qtype) {
                (RData::A(A(ip)), RecordType::A) => {
                    ips.push(IpAddr::V4(*ip));
                    min_ttl = min_ttl.min(rec.ttl);
                }
                (RData::AAAA(AAAA(ip)), RecordType::AAAA) => {
                    ips.push(IpAddr::V6(*ip));
                    min_ttl = min_ttl.min(rec.ttl);
                }
                _ => {}
            }
        }
        if !ips.is_empty() {
            return ChainStep::Ips(ips, if min_ttl == u32::MAX { 1 } else { min_ttl });
        }

        let next = answers.iter().find_map(|rec| {
            if !name_matches(&rec.name, &current) {
                return None;
            }
            if let RData::CNAME(cname) = &rec.data {
                let target = normalize_name(&cname.0.to_ascii()).into_owned();
                Some((target, rec.ttl))
            } else {
                None
            }
        });
        let Some((target, ttl)) = next else {
            break;
        };
        if hops >= max_hops {
            return ChainStep::TooManyHops;
        }
        hops += 1;
        min_ttl = min_ttl.min(ttl);
        current = target;
    }

    if hops > hops_so_far {
        ChainStep::FollowCname(current, if min_ttl == u32::MAX { 1 } else { min_ttl }, hops)
    } else {
        ChainStep::Empty
    }
}

fn name_matches(rr_name: &Name, lower_clean: &str) -> bool {
    let ascii = rr_name.to_ascii();
    let clean = ascii.strip_suffix('.').unwrap_or(&ascii);
    clean.eq_ignore_ascii_case(lower_clean)
}

/// 从权威段提取否定缓存有效期（RFC 2308 第 5 节：取 SOA 的 TTL 与 minimum 较小值）。
pub(crate) fn negative_ttl(msg: &Message) -> Duration {
    let secs = msg
        .authorities
        .iter()
        .find_map(|rec| match &rec.data {
            RData::SOA(soa) => Some(rec.ttl.min(soa.minimum)),
            _ => None,
        })
        .unwrap_or(DEFAULT_NEG_TTL);
    clamp_neg_ttl(secs)
}

pub(crate) fn clamp_pos_ttl(secs: u32) -> Duration {
    Duration::from_secs(u64::from(secs)).clamp(MIN_TTL, MAX_TTL)
}

pub(crate) fn clamp_neg_ttl(secs: u32) -> Duration {
    Duration::from_secs(u64::from(secs)).clamp(MIN_TTL, MAX_NEG_TTL)
}

/// 去掉 HTTPS 和 SVCB 记录里的地址提示（`ipv4hint`、`ipv6hint`），防止绕过代理或泄露真地址。
pub(crate) fn strip_svcb_hints(records: &mut [Record]) {
    for rec in records {
        match &mut rec.data {
            RData::HTTPS(HTTPS(svcb)) | RData::SVCB(svcb) => strip_one_svcb(svcb),
            _ => {}
        }
    }
}

fn strip_one_svcb(svcb: &mut SVCB) {
    svcb.svc_params.retain(|(k, _)| !matches!(k, SvcParamKey::Ipv4Hint | SvcParamKey::Ipv6Hint));
    // RFC 9460 第 8 节：mandatory 里不能留下已经删掉的键，空了也一并去掉。
    for (k, v) in &mut svcb.svc_params {
        if *k == SvcParamKey::Mandatory
            && let SvcParamValue::Mandatory(m) = v
        {
            m.0.retain(|mk| !matches!(mk, SvcParamKey::Ipv4Hint | SvcParamKey::Ipv6Hint));
        }
    }
    svcb.svc_params.retain(|(k, v)| {
        !(*k == SvcParamKey::Mandatory
            && matches!(v, SvcParamValue::Mandatory(m) if m.0.is_empty()))
    });
}

/// 构造基础回应报文，保留请求编号、问题和 EDNS OPT。
pub(crate) fn base_response(req: &Message, code: ResponseCode) -> Message {
    let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
    resp.metadata.recursion_desired = req.metadata.recursion_desired;
    resp.metadata.recursion_available = true;
    resp.metadata.response_code = code;
    resp.add_queries(req.queries.iter().cloned());
    if req.edns.is_some() {
        let mut edns = Edns::new();
        edns.set_max_payload(EDNS_PAYLOAD);
        resp.set_edns(edns);
    }
    resp
}

/// 构造一条 PTR 记录。
pub(crate) fn ptr_record(qname: Name, target: &str, ttl: u32) -> Option<Record> {
    Some(Record::from_rdata(qname, ttl, RData::PTR(PTR(fqdn(target)?))))
}

/// 构造一条 A 或 AAAA 记录。
pub(crate) fn ip_record(qname: Name, ip: IpAddr, ttl: u32) -> Record {
    let rdata = match ip {
        IpAddr::V4(v4) => RData::A(A(v4)),
        IpAddr::V6(v6) => RData::AAAA(AAAA(v6)),
    };
    Record::from_rdata(qname, ttl, rdata)
}

/// 编码回应报文；`udp_limit` 为 `Some(limit)` 时按上限截断并标记 TC。
pub(crate) fn encode_response(resp: &Message, udp_limit: Option<u16>) -> Option<Bytes> {
    let max_size = udp_limit.map_or(u16::MAX, |n| n.max(DEFAULT_UDP_MAX));
    let mut buf = Vec::with_capacity(512);
    let mut enc = BinEncoder::new(&mut buf);
    enc.set_max_size(max_size);
    if resp.emit(&mut enc).is_ok() {
        return Some(buf.into());
    }
    // 极端情况下连问题都快塞不下，退回只带头和问题的截断报文。
    let truncated = resp.truncate();
    buf.clear();
    let mut enc = BinEncoder::new(&mut buf);
    enc.set_max_size(max_size);
    truncated.emit(&mut enc).ok()?;
    Some(buf.into())
}

/// 单台上游服务器对某个记录类型的回答分类。
pub(crate) enum RaceOut {
    Ips(std::sync::Arc<[IpAddr]>, u32),
    FollowCname(String, u32, usize),
    NoAddress(Duration),
    NoSuchName(Duration),
    NoAnswer,
}

/// 一次上游策略查询的综合结果（含最小 TTL 与应答来源）。
pub(crate) enum LookupRes {
    Ips(std::sync::Arc<[IpAddr]>, Duration, crate::watch::Meta),
    Err(crate::NameError, Duration, crate::watch::Meta),
    NoAnswer,
}

pub(crate) fn merge_ips(
    ips4: std::sync::Arc<[IpAddr]>,
    ttl4: Duration,
    ips6: std::sync::Arc<[IpAddr]>,
    ttl6: Duration,
    meta: crate::watch::Meta,
) -> LookupRes {
    let mut out = Vec::with_capacity(ips4.len() + ips6.len());
    for &ip in ips4.iter().chain(ips6.iter()) {
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    LookupRes::Ips(out.into(), ttl4.min(ttl6), meta)
}

pub(crate) fn combine_neg(a: LookupRes, b: LookupRes) -> LookupRes {
    use crate::NameError::{NoAddress, NoSuchName};
    use LookupRes::{Err, Ips, NoAnswer};
    match (a, b) {
        (Ips(ips, ttl, m), _) | (_, Ips(ips, ttl, m)) => Ips(ips, ttl, m),
        (Err(NoAddress, t1, m1), Err(NoAddress, t2, m2)) => {
            Err(NoAddress, t1.min(t2), if t1 <= t2 { m1 } else { m2 })
        }
        (Err(NoAddress, t, m), _) | (_, Err(NoAddress, t, m)) => Err(NoAddress, t, m),
        (Err(NoSuchName, t1, m1), Err(NoSuchName, t2, m2)) => {
            Err(NoSuchName, t1.min(t2), if t1 <= t2 { m1 } else { m2 })
        }
        (Err(NoSuchName, t, m), _) | (_, Err(NoSuchName, t, m)) => Err(NoSuchName, t, m),
        _ => NoAnswer,
    }
}

pub(crate) fn min_secs(prev: Duration, ttl: u32) -> u32 {
    if prev == Duration::MAX {
        ttl
    } else {
        u32::try_from(prev.as_secs()).unwrap_or(u32::MAX).min(ttl)
    }
}

pub(crate) fn classify_qtype_reply(
    msg: &Message,
    name: &str,
    qtype: RecordType,
    hops: usize,
    max_hops: usize,
) -> RaceOut {
    match msg.metadata.response_code {
        ResponseCode::NXDomain => RaceOut::NoSuchName(negative_ttl(msg)),
        ResponseCode::NoError => match extract_in_packet(&msg.answers, name, qtype, hops, max_hops)
        {
            ChainStep::Ips(ips, ttl) => RaceOut::Ips(ips.into(), ttl),
            ChainStep::FollowCname(next, ttl, new_hops) => {
                RaceOut::FollowCname(next, ttl, new_hops)
            }
            ChainStep::TooManyHops | ChainStep::Empty => RaceOut::NoAddress(negative_ttl(msg)),
        },
        _ => RaceOut::NoAnswer,
    }
}

/// 乱数据入口：用任意字节测回答报文解析、CNAME/IP 提取与 HTTPS/SVCB 清理。
pub(crate) fn fuzz_reply(data: &[u8]) {
    if let Some(qname) = fqdn("a.example") {
        let q = Query::query(qname, RecordType::A);
        let _ = decode_reply(data, 0, &q);
    }
    if let Ok(mut msg) = Message::from_bytes(data) {
        let _ = extract_in_packet(&msg.answers, "a.example", RecordType::A, 0, 8);
        let _ = extract_in_packet(&msg.answers, "a.example", RecordType::AAAA, 0, 8);
        let _ = negative_ttl(&msg);
        strip_svcb_hints(&mut msg.answers);
        strip_svcb_hints(&mut msg.additionals);
        let _ = encode_response(&msg, Some(DEFAULT_UDP_MAX));
        let _ = encode_response(&msg, None);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let lower = normalize_name(text);
        let _ = parse_ptr_ip(&lower);
        let _ = classify_special(&lower);
    }
}
