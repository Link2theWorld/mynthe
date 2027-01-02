//! 域名查询的观察事件：记录每次查询的结果、耗时与应答来源，给界面看。
//!
//! 管：`Who`、`Asked`、查询结果元信息、回答记录文字化，以及没人订阅时的零开销分发。
//! 不管：缓存淘汰、单飞去重与上游网络收发（在 `engine.rs`、`answer.rs` 和 `server.rs`）。

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::{RData, Record, RecordType};
use tokio::sync::broadcast;
use tokio::time::Instant;

use crate::server::Upstream;
use crate::{NameError, Whose};

/// 订阅者来不及收时最多攒这么多条，再多丢掉旧的。
pub(crate) const WAITING: usize = 1024;

/// 谁发起的域名查询。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Who {
    /// 截下来的程序查询。
    Program,
    /// 分流时查目标地址。
    Target,
    /// 查线路服务器自己的地址。
    Line,
    /// 目标要直连时查地址。
    Direct,
}

impl From<Whose> for Who {
    fn from(whose: Whose) -> Self {
        match whose {
            Whose::Target => Self::Target,
            Whose::Direct => Self::Direct,
            Whose::Line => Self::Line,
        }
    }
}

/// 一次域名查询的结果，给界面看。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// 第几次查询，从 1 数。连接详情里说的是哪一次，就是这个数。
    pub id: u64,
    pub name: Box<str>,
    /// 查询类型的编号（如 A=1、AAAA=28、PTR=12、HTTPS=65）。
    pub kind: u16,
    pub by: Who,
    pub cached: bool,
    pub answers: Box<[Box<str>]>,
    /// 谁答的，配置里的写法；没有就是空的。
    pub server: Box<str>,
    /// 回答里的 RCODE。
    pub code: Option<u8>,
    pub error: Option<NameError>,
    pub took: Duration,
    pub at: SystemTime,
}

/// 程序最近查过的域名，各是第几次查询。有人在看才记。
#[derive(Default)]
pub(crate) struct Recent(Mutex<VecDeque<(Box<str>, u64)>>);

/// 记住最近这么多次。
const REMEMBERED: usize = 256;

impl Recent {
    fn lock(&self) -> MutexGuard<'_, VecDeque<(Box<str>, u64)>> {
        // 持锁的几行不会崩溃；万一别处崩溃过，里面的数据也仍然完整。
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn add(&self, name: &str, id: u64) {
        let mut all = self.lock();
        if all.len() == REMEMBERED {
            all.pop_front();
        }
        all.push_back((name.into(), id));
    }

    pub(crate) fn find(&self, name: &str) -> Option<u64> {
        let name = crate::wire::normalize_name(name);
        self.lock().iter().rev().find(|(n, _)| **n == *name).map(|(_, id)| *id)
    }
}

/// 换了计划、换了解析器也接着数。
pub(crate) fn next_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// 随内部解析结果一起回传的轻量来源信息，不分配堆内存。
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Meta {
    pub(crate) server: Option<usize>,
    pub(crate) code: Option<u8>,
}

/// `answer` 路径的应答和观察元信息。
pub(crate) struct PacketReply {
    pub(crate) resp: Message,
    pub(crate) cached: bool,
    pub(crate) server: Option<usize>,
    pub(crate) error: Option<NameError>,
}

impl PacketReply {
    pub(crate) fn local(resp: Message) -> Self {
        Self { resp, cached: false, server: None, error: None }
    }
}

/// 绑定广播通道和上游表，简化事件发出调用。
pub(crate) struct WatchView<'a> {
    pub(crate) tx: &'a broadcast::Sender<Arc<Asked>>,
    pub(crate) servers: &'a [Arc<Upstream>],
    pub(crate) recent: &'a Recent,
}

pub(crate) fn rcode(code: ResponseCode) -> Option<u8> {
    u8::try_from(u16::from(code)).ok()
}

fn format_record(rec: &Record) -> Box<str> {
    match &rec.data {
        RData::A(a) => a.0.to_string().into_boxed_str(),
        RData::AAAA(aaaa) => aaaa.0.to_string().into_boxed_str(),
        RData::CNAME(c) => strip_dot(&c.0.to_ascii()),
        RData::PTR(p) => strip_dot(&p.0.to_ascii()),
        other => other.to_string().into_boxed_str(),
    }
}

fn strip_dot(text: &str) -> Box<str> {
    text.strip_suffix('.').unwrap_or(text).into()
}

impl WatchView<'_> {
    fn server_text(&self, cached: bool, id: Option<usize>) -> Box<str> {
        if cached {
            return Box::default();
        }
        id.and_then(|i| self.servers.get(i)).map_or_else(Box::default, |s| s.address.clone())
    }

    /// 发出一次内部 `find` 的观察事件。调用方已确认有订阅者，这里再兜底判断一次。
    pub(crate) fn emit_find(
        &self,
        name: &str,
        ipv6: bool,
        by: Who,
        out: &(crate::engine::AddrResult, bool, Meta),
        (id, start): (u64, Instant),
    ) {
        if self.tx.receiver_count() == 0 {
            return;
        }
        let (res, cached, meta) = out;
        let server = self.server_text(*cached, meta.server);
        let (kind, answers, code, error) = match res {
            Ok((ips, _)) => {
                let kind = if ipv6 && !ips.is_empty() && ips.iter().all(IpAddr::is_ipv6) {
                    u16::from(RecordType::AAAA)
                } else {
                    u16::from(RecordType::A)
                };
                let answers: Box<[Box<str>]> =
                    ips.iter().map(|ip| ip.to_string().into_boxed_str()).collect();
                (kind, answers, meta.code.or(Some(0)), None)
            }
            Err(NameError::NoSuchName) => {
                (u16::from(RecordType::A), Box::default(), meta.code.or(Some(3)), None)
            }
            Err(NameError::NoAddress) => {
                (u16::from(RecordType::A), Box::default(), meta.code.or(Some(0)), None)
            }
            Err(NameError::NoAnswer) => {
                (u16::from(RecordType::A), Box::default(), meta.code, Some(NameError::NoAnswer))
            }
            Err(why @ (NameError::UnknownFake | NameError::NotPrivate)) => {
                (u16::from(RecordType::A), Box::default(), None, Some(*why))
            }
        };
        let _ = self.tx.send(Arc::new(Asked {
            id,
            name: name.into(),
            kind,
            by,
            cached: *cached,
            answers,
            server,
            code,
            error,
            took: start.elapsed(),
            at: SystemTime::now(),
        }));
    }

    /// 发出一次截获报文查询（`answer` / `answer_stream`）的观察事件。
    pub(crate) fn emit_packet(
        &self,
        lower: &str,
        qtype: RecordType,
        reply: &PacketReply,
        start: Instant,
    ) {
        if self.tx.receiver_count() == 0 {
            return;
        }
        let answers: Box<[Box<str>]> = reply.resp.answers.iter().map(format_record).collect();
        let id = next_id();
        self.recent.add(lower, id);
        let _ = self.tx.send(Arc::new(Asked {
            id,
            name: lower.into(),
            kind: u16::from(qtype),
            by: Who::Program,
            cached: reply.cached,
            answers,
            server: self.server_text(reply.cached, reply.server),
            code: rcode(reply.resp.metadata.response_code),
            error: reply.error,
            took: start.elapsed(),
            at: SystemTime::now(),
        }));
    }
}
