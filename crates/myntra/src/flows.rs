//! 连接给界面看的样子，和这段时间里的变化。
//!
//! 一条连接从来到走最多说三次：来了、字节数、走了。界面收得慢时，
//! 中间的并成一次说：已经走了的不再报“来了又走了”之外的字节数。

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use model::{Aim, Host as To, Transport};
use run::{Change, Flow, How, Moved};
use serde_json::{Map, Value, json};

use crate::faces::Clue;
use crate::host::{Host, Loaded};

/// 1970 年起的毫秒。
pub fn millis(at: SystemTime) -> u64 {
    let since = at.duration_since(UNIX_EPOCH).unwrap_or_default();
    u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
}

pub fn now_ms() -> u64 {
    millis(SystemTime::now())
}

fn micros(took: Duration) -> u64 {
    u64::try_from(took.as_micros()).unwrap_or(u64::MAX)
}

/// 口子的种类在界面上的叫法。
fn door(kind: &str) -> &str {
    match kind {
        "http" => "HTTP",
        "socks" => "Socks5",
        "tun" => "TUN",
        other => other,
    }
}

fn ending(how: How) -> &'static str {
    match how {
        How::Local => "local",
        How::Remote => "remote",
        How::Finished => "finished",
        How::Closed => "closed",
        How::Broken => "error",
    }
}

/// 去哪里：域名和地址，不知道的是空的。
pub fn whither(flow: &Flow) -> (String, String) {
    let seen = flow.seen();
    match seen.name() {
        To::Name(name) => {
            let first = seen.addresses.as_deref().and_then(<[_]>::first);
            (name.to_string(), first.map(ToString::to_string).unwrap_or_default())
        }
        To::V4(ip) => (String::new(), ip.to_string()),
        To::V6(ip) => (String::new(), ip.to_string()),
    }
}

/// 一条连接。
pub fn show(host: &Host, now: Option<&Loaded>, flow: &Flow) -> Value {
    let seen = flow.seen();
    let Moved { up, down } = flow.meter.read();
    let (name, ip) = whither(flow);
    let chain = host.desk.engine().chain(flow);
    let named = |aim: &Aim| now.map_or_else(String::new, |n| n.faces.name(aim).to_owned());
    let source = |aim: &Aim| now.map_or_else(String::new, |n| n.faces.source(aim).to_owned());
    let program = flow.program();
    let given = seen.host.ip();
    let clue = Clue {
        name: &name,
        addresses: seen.addresses.as_deref().unwrap_or(given.as_slice()),
        program: program.map(|p| p.name()).unwrap_or_default(),
    };
    let rule = flow.rule.and_then(|at| now?.faces.rules.hit(at, &clue));
    let timing = flow.timing();
    let mut times = Map::from_iter([("accepted".to_owned(), millis(timing.accepted).into())]);
    let steps =
        [("routed", timing.routed), ("dialStart", timing.dial_start), ("dialEnd", timing.dial_end)];
    for (name, took) in steps {
        if let Some(took) = took {
            times.insert(name.into(), micros(took).into());
        }
    }
    let steps = [
        ("dnsStart", "dnsEnd", timing.names),
        ("connectStart", "connected", timing.connect),
        ("tlsStart", "tlsEnd", timing.secure),
    ];
    for (start, end, took) in steps {
        if let Some(took) = took {
            times.insert(start.into(), micros(took.from).into());
            times.insert(end.into(), micros(took.to).into());
        }
    }
    let mut told = json!({
        "id": flow.id,
        "start": millis(flow.started),
        "network": match seen.transport { Transport::Tcp => "tcp", Transport::Udp => "udp" },
        "sourceIp": seen.from.map(|a| a.ip().to_string()).unwrap_or_default(),
        "sourcePort": seen.from.map_or(0, |a| a.port()),
        "destinationIp": ip,
        "destinationPort": seen.port,
        "host": name,
        "inboundType": door(&seen.door.kind),
        "inboundName": seen.door.name,
        "inboundPort": seen.door.port,
        "process": program.map(|p| p.name()).unwrap_or_default(),
        "processPath": program.map(|p| &*p.path).unwrap_or_default(),
        "remoteDestination": flow.remote().map(|ip| ip.to_string()).unwrap_or_default(),
        "chains": chain.iter().rev().map(named).collect::<Vec<_>>(),
        "providerChains": chain.iter().rev().map(source).collect::<Vec<_>>(),
        "rule": rule.map_or("", |r| r.kind),
        "rulePayload": rule.map_or("", |r| r.payload),
        "upload": up,
        "download": down,
        "timing": times,
    });
    if let Some(told) = told.as_object_mut() {
        if let Some(rule) = rule {
            told.insert("ruleIndex".into(), rule.at.into());
        }
        if let Some(asked) = timing.asked {
            told.insert("dnsId".into(), asked.into());
        }
        if let Some(why) = flow.failure() {
            let mut failure = json!({ "kind": why.kind, "message": why.text });
            if let (Some(code), Some(failure)) = (why.code, failure.as_object_mut()) {
                failure.insert("code".into(), code.into());
            }
            told.insert("failure".into(), failure);
        }
    }
    told
}

/// 一条连接说成一句话：去哪里、对上哪条规则、走哪条线路，没连上的再加上原因。
pub fn sentence(host: &Host, now: Option<&Loaded>, flow: &Flow) -> String {
    let seen = flow.seen();
    let (name, ip) = whither(flow);
    let place = match (name.is_empty(), ip.contains(':')) {
        (false, _) => name.clone(),
        (true, true) => format!("[{ip}]"),
        (true, false) => ip,
    };
    let how = match seen.transport {
        Transport::Tcp => "TCP",
        Transport::Udp => "UDP",
    };
    let mut told = format!("{how} {place}:{}", seen.port);
    let given = seen.host.ip();
    let clue = Clue {
        name: &name,
        addresses: seen.addresses.as_deref().unwrap_or(given.as_slice()),
        program: flow.program().map(|p| p.name()).unwrap_or_default(),
    };
    if let Some(rule) = flow.rule.and_then(|at| now?.faces.rules.hit(at, &clue)) {
        let text = [rule.kind, rule.payload].into_iter().filter(|t| !t.is_empty());
        told += &format!("，规则 {}", text.collect::<Vec<_>>().join(" "));
    }
    let chain = host.desk.engine().chain(flow);
    let chain = chain.iter().map(|aim| now.map_or("", |n| n.faces.name(aim)));
    told += &format!("，走 {}", chain.collect::<Vec<_>>().join(" / "));
    if let Some(why) = flow.failure() {
        told += &format!("，没连上：{}", why.text);
    }
    told
}

/// 两次说话之间攒下的变化。
#[derive(Default)]
pub struct Changes {
    /// 界面知道、还开着的。
    open: BTreeMap<u64, (Arc<Flow>, Moved)>,
    fresh: Vec<Arc<Flow>>,
    gone: BTreeSet<u64>,
    ended: Vec<Arc<Flow>>,
}

/// 一件事里最多几条连接，长了分开说。
const AT_ONCE: usize = 64;

impl Changes {
    /// 一开始就开着的。
    pub fn new(live: &[Arc<Flow>]) -> Self {
        let open = live.iter().map(|f| (f.id, (f.clone(), f.meter.read()))).collect();
        Self { open, ..Self::default() }
    }

    pub fn add(&mut self, change: Change) {
        match change {
            // 订阅那一刻两边都看得到的，只算一次。
            Change::Opened(flow) => {
                if let Entry::Vacant(slot) = self.open.entry(flow.id) {
                    slot.insert((flow.clone(), Moved::default()));
                    self.fresh.push(flow);
                }
            }
            Change::Closed(flow) => {
                if self.open.remove(&flow.id).is_some() && self.gone.insert(flow.id) {
                    self.ended.push(flow);
                }
            }
            // 没连上的：来了就走。
            Change::Failed(flow) => {
                self.fresh.push(flow.clone());
                if self.gone.insert(flow.id) {
                    self.ended.push(flow);
                }
            }
        }
    }

    /// 攒着几件没说的。
    pub fn len(&self) -> usize {
        self.fresh.len() + self.ended.len()
    }

    /// 说一遍来的和走的。
    pub fn take(&mut self, host: &Host) -> Vec<Value> {
        let now = host.now();
        let mut told = Vec::new();
        for some in std::mem::take(&mut self.fresh).chunks(AT_ONCE) {
            let some: Vec<_> = some.iter().map(|f| show(host, now.as_deref(), f)).collect();
            told.push(json!({ "opened": some }));
        }
        self.gone.clear();
        for some in std::mem::take(&mut self.ended).chunks(AT_ONCE) {
            let ids: Vec<_> = some.iter().map(|f| f.id).collect();
            let counters: Vec<_> = some.iter().map(|f| counter(f.id, f.meter.read())).collect();
            let ended: Vec<_> = some.iter().map(|f| finish(f)).collect();
            told.push(json!({ "closed": ids, "counters": counters, "ended": ended }));
        }
        told
    }

    /// 还开着的里面，字节数变了的。
    pub fn count(&mut self) -> Vec<Value> {
        let moved = self.open.iter_mut().filter_map(|(id, (flow, last))| {
            let now = flow.meter.read();
            (std::mem::replace(last, now) != now).then(|| counter(*id, now))
        });
        let moved: Vec<_> = moved.collect();
        moved.chunks(AT_ONCE * 8).map(|some| json!({ "counters": some })).collect()
    }
}

fn counter(id: u64, Moved { up, down }: Moved) -> Value {
    json!({ "id": id, "upload": up, "download": down })
}

fn finish(flow: &Flow) -> Value {
    let end = flow.end();
    let how = match (flow.failure(), &end) {
        (Some(_), _) => "error",
        (None, Some(end)) => ending(end.how),
        (None, None) => "finished",
    };
    json!({ "id": flow.id, "reason": how, "endedAt": end.map_or_else(now_ms, |e| millis(e.at)) })
}
