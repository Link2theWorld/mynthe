//! 单台上游解析服务器的地址解析与查询分发（UDP、TCP、DoT、DoH、DoQ 和 `system`）。
//!
//! 管：各种服务器地址解析、UDP 校验/重试/TC 转 TCP、`system` 多地址竞速。
//! 不管：缓存、分组策略、CNAME 跟踪和假地址。

use std::collections::HashMap;
use std::future::poll_fn;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use hello::Hello;
use hickory_proto::op::{Message, Query};
use model::{Dest, Host, NameServer, Names, To};
use pool::BoxFuture;
use tokio::io::AsyncWriteExt;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout_at};
use web::Url;

use crate::conn::{DialEnv, DohPool, StreamPool, read_tcp_frame, tcp_frame};
use crate::quic::{QuicPool, Speak};
use crate::wire::{build_query, decode_reply, random_id};
use crate::{NamesError, PATIENCE, Road};

/// UDP 单次未答后的重试间隔。
const UDP_RETRY: Duration = Duration::from_secs(1);

pub(crate) enum Proto {
    Udp(Dest),
    Tcp(Dest, StreamPool),
    Tls(Dest, StreamPool),
    Https(Url, DohPool),
    Quic(Dest, QuicPool),
    System,
}

pub(crate) struct Upstream {
    pub(crate) address: Box<str>,
    pub(crate) via: To,
    pub(crate) proto: Proto,
}

impl Upstream {
    /// 路上的人看不见问了什么：问的时候加密，或者从线路里去问。走组的不算，组里可能选了直连。
    pub(crate) fn is_private(&self) -> bool {
        let sealed = matches!(self.proto, Proto::Tls(..) | Proto::Https(..) | Proto::Quic(..));
        sealed || (matches!(self.via, To::Line(_)) && !matches!(self.proto, Proto::System))
    }

    pub(crate) fn parse(spec: &NameServer<To>, at: usize) -> Result<Self, NamesError> {
        let bad = |why| NamesError { at, why };
        let addr = spec.address.trim();
        let proto = if addr == "system" {
            Proto::System
        } else if let Some(rest) = addr.strip_prefix("udp://") {
            Proto::Udp(parse_host_port(rest, 53).ok_or_else(|| bad("UDP 地址写得不对"))?)
        } else if let Some(rest) = addr.strip_prefix("tcp://") {
            let dest = parse_host_port(rest, 53).ok_or_else(|| bad("TCP 地址写得不对"))?;
            Proto::Tcp(dest, StreamPool::new())
        } else if let Some(rest) = addr.strip_prefix("tls://") {
            let dest = parse_host_port(rest, 853).ok_or_else(|| bad("DoT 地址写得不对"))?;
            Proto::Tls(dest, StreamPool::new())
        } else if addr.starts_with("https://") || addr.starts_with("HTTPS://") {
            let url = Url::parse(addr).map_err(|_| bad("DoH 网址写得不对"))?;
            if !url.tls {
                return Err(bad("DoH 必须使用 https"));
            }
            Proto::Https(url, DohPool::new())
        } else if let Some(rest) = addr.strip_prefix("h3://") {
            let url = Url::parse(&format!("https://{rest}"));
            let url = url.map_err(|_| bad("HTTP/3 网址写得不对"))?;
            Proto::Quic(url.dest.clone(), QuicPool::new(Speak::Http(url)))
        } else if let Some(rest) = addr.strip_prefix("quic://") {
            let dest = parse_host_port(rest, 853).ok_or_else(|| bad("DoQ 地址写得不对"))?;
            let name = cert_name(&dest.host).into();
            Proto::Quic(dest, QuicPool::new(Speak::Plain(name)))
        } else {
            return Err(bad("只支持 udp://、tcp://、tls://、https://、h3://、quic:// 或 system"));
        };
        Ok(Self { address: addr.into(), via: spec.via, proto })
    }

    /// 服务器地址是不是写成域名（需要先通过 `first` 解析）。
    pub(crate) fn domain_host(&self) -> Option<&str> {
        let host = match &self.proto {
            Proto::Udp(d) | Proto::Tcp(d, _) | Proto::Tls(d, _) => &d.host,
            Proto::Https(u, _) => &u.dest.host,
            Proto::Quic(d, _) => &d.host,
            Proto::System => return None,
        };
        match host {
            Host::Name(name) => Some(name),
            Host::V4(_) | Host::V6(_) => None,
        }
    }

    /// 向这台服务器发一次标准 DNS 查询，受 `PATIENCE` 时限约束。
    pub(crate) async fn ask(
        &self,
        query: Query,
        road: &Arc<dyn Road>,
        hello: &Arc<Hello>,
        ips: Option<Arc<[IpAddr]>>,
    ) -> Option<Message> {
        let deadline = Instant::now() + PATIENCE;
        match &self.proto {
            Proto::Udp(dest) => {
                let target = resolved_dest(dest, ips.as_deref())?;
                ask_udp(road, self.via, &target, query, deadline).await
            }
            Proto::Tcp(dest, pool) => {
                let targets = resolved_dests(dest, ips.as_deref());
                let env = DialEnv { road, hello, via: self.via, targets: &targets, deadline };
                pool.ask_tcp(&env, query).await
            }
            Proto::Tls(dest, pool) => {
                let targets = resolved_dests(dest, ips.as_deref());
                let name = cert_name(&dest.host);
                let env = DialEnv { road, hello, via: self.via, targets: &targets, deadline };
                pool.ask_tls(&env, &name, query).await
            }
            Proto::Https(url, pool) => {
                let targets = resolved_dests(&url.dest, ips.as_deref());
                let env = DialEnv { road, hello, via: self.via, targets: &targets, deadline };
                pool.ask(&env, url, query).await
            }
            Proto::Quic(dest, pool) => {
                let targets = resolved_dests(dest, ips.as_deref());
                let env = DialEnv { road, hello, via: self.via, targets: &targets, deadline };
                pool.ask(&env, query).await
            }
            Proto::System => ask_system(road, self.via, query, deadline).await,
        }
    }
}

fn parse_host_port(text: &str, default_port: u16) -> Option<Dest> {
    if text.is_empty() || text.contains('/') || text.contains('@') {
        return None;
    }
    if let Some(rest) = text.strip_prefix('[') {
        let (inside, after) = rest.split_once(']')?;
        if !inside.contains(':') {
            return None;
        }
        let host = Host::parse(inside).ok()?;
        let port =
            if after.is_empty() { default_port } else { parse_port(after.strip_prefix(':')?)? };
        return Some(Dest::new(host, port));
    }
    if text.contains('[') || text.contains(']') {
        return None;
    }
    let (host_str, port) = match text.split_once(':') {
        Some((h, p)) => (h, parse_port(p)?),
        None => (text, default_port),
    };
    Some(Dest::new(Host::parse(host_str).ok()?, port))
}

fn parse_port(text: &str) -> Option<u16> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = text.parse().ok()?;
    (port != 0).then_some(port)
}

fn cert_name(host: &Host) -> String {
    match host {
        Host::Name(n) => n.to_string(),
        Host::V4(ip) => ip.to_string(),
        Host::V6(ip) => ip.to_string(),
    }
}

fn resolved_dest(orig: &Dest, ips: Option<&[IpAddr]>) -> Option<Dest> {
    if orig.host.ip().is_some() {
        return Some(orig.clone());
    }
    let ip = *ips?.first()?;
    Some(Dest::new(Host::from(ip), orig.port))
}

fn resolved_dests(orig: &Dest, ips: Option<&[IpAddr]>) -> Vec<Dest> {
    if orig.host.ip().is_some() {
        return vec![orig.clone()];
    }
    match ips {
        Some(list) => list.iter().map(|&ip| Dest::new(Host::from(ip), orig.port)).collect(),
        None => Vec::new(),
    }
}

/// UDP 查询：随机编号，校验编号与问题原样一致，TC 时改用 TCP，每秒重试直到 `deadline`。
/// 前几次问的也接着等：线路慢的时候，回答可能比重问还晚到。
async fn ask_udp(
    road: &Arc<dyn Road>,
    via: To,
    dest: &Dest,
    query: Query,
    deadline: Instant,
) -> Option<Message> {
    let mut asked = Vec::new();
    loop {
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let id = random_id();
        asked.push((id, road.ask(via, dest, build_query(id, query.clone())?)));
        let slot_end = (now + UDP_RETRY).min(deadline);
        while !asked.is_empty() {
            let Ok((id, reply)) = timeout_at(slot_end, first_of(&mut asked)).await else { break };
            // 没问成，或者编号不对、问题不对、乱码：不能接受，接着等别的。
            let Some(msg) = reply.ok().and_then(|r| decode_reply(&r, id, &query)) else { continue };
            if msg.metadata.truncation {
                return tcp_once(road, via, dest, query, deadline).await;
            }
            return Some(msg);
        }
        // 到点才再问，免得对方乱回时空转。
        sleep_until(slot_end).await;
    }
}

type Asked<'a> = (u16, BoxFuture<'a, io::Result<Bytes>>);

/// 哪个先有结果就拿出来哪个。
async fn first_of(asked: &mut Vec<Asked<'_>>) -> (u16, io::Result<Bytes>) {
    poll_fn(|cx| {
        for at in 0..asked.len() {
            if let Some((id, ask)) = asked.get_mut(at)
                && let Poll::Ready(reply) = ask.as_mut().poll(cx)
            {
                let id = *id;
                drop(asked.swap_remove(at));
                return Poll::Ready((id, reply));
            }
        }
        Poll::Pending
    })
    .await
}

/// UDP 截断（TC）后改用一次性 TCP 再问一次（RFC 1035 第 4.2.2 节）。
async fn tcp_once(
    road: &Arc<dyn Road>,
    via: To,
    dest: &Dest,
    query: Query,
    deadline: Instant,
) -> Option<Message> {
    let id = random_id();
    let raw = build_query(id, query.clone())?;
    let frame = tcp_frame(&raw)?;
    let work = async {
        let mut stream = road.open(via, dest).await.ok()?;
        stream.write_all(&frame).await.ok()?;
        stream.flush().await.ok()?;
        let reply = read_tcp_frame(&mut stream).await?;
        decode_reply(&reply, id, &query)
    };
    timeout_at(deadline, work).await.ok().flatten()
}

/// 询问系统 DNS（`system`）：同时向系统给的每台地址发 UDP 查询，先答为准。
async fn ask_system(
    road: &Arc<dyn Road>,
    via: To,
    query: Query,
    deadline: Instant,
) -> Option<Message> {
    let addrs = road.system();
    if addrs.is_empty() {
        return None;
    }
    let mut set = JoinSet::new();
    for addr in addrs {
        let road = road.clone();
        let q = query.clone();
        let dest = Dest::from(addr);
        set.spawn(async move { ask_udp(&road, via, &dest, q, deadline).await });
    }
    while let Some(res) = set.join_next().await {
        if let Ok(Some(msg)) = res {
            return Some(msg);
        }
    }
    None
}

pub(crate) type ParsedServers = (Vec<Arc<Upstream>>, HashMap<Box<str>, usize>);

pub(crate) fn parse_servers(spec: &Names<To>) -> Result<ParsedServers, NamesError> {
    let mut servers = Vec::with_capacity(spec.server.len());
    let mut by_name = HashMap::with_capacity(spec.server.len());
    for (i, srv) in spec.server.iter().enumerate() {
        let at = i + 1;
        if by_name.insert(srv.name.clone(), i).is_some() {
            return Err(NamesError { at, why: "服务器名字重复" });
        }
        servers.push(Arc::new(Upstream::parse(srv, at)?));
    }
    Ok((servers, by_name))
}

pub(crate) fn resolve_ids(
    names: &[Box<str>],
    by_name: &HashMap<Box<str>, usize>,
) -> Result<Vec<usize>, NamesError> {
    let mut out = Vec::with_capacity(names.len());
    for (i, n) in names.iter().enumerate() {
        let &id =
            by_name.get(n).ok_or(NamesError { at: i + 1, why: "找不到指明的服务器" })?;
        out.push(id);
    }
    Ok(out)
}

pub(crate) fn validate_bootstrap(
    servers: &[Arc<Upstream>],
    first: &[usize],
) -> Result<(), NamesError> {
    for &id in first {
        if servers.get(id).and_then(|s| s.domain_host()).is_some() {
            return Err(NamesError {
                at: id + 1, why: "first 里的服务器必须写成 IP 地址"
            });
        }
    }
    if first.is_empty()
        && let Some(pos) = servers.iter().position(|s| s.domain_host().is_some())
    {
        return Err(NamesError { at: pos + 1, why: "服务器写了域名，但没有配 first" });
    }
    Ok(())
}
