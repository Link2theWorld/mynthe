//! 把名字换成编号，顺便查出写错的地方。

use std::collections::{HashMap, HashSet};
use std::hash::Hash;

use super::doors::shut_unguarded;
use super::group::{GroupSpec, Picked};
use super::line::{LineDraft, LineSpec, also, line_id};
use super::{
    Aim, Doors, Draft, FORMAT, Group, Listen, NameServer, Names, Plan, PlanError, Rule, Send,
    ServeSpec, SetSpec, TakeSpec, TunSpec, Update, WebSpec,
};
use crate::{Dest, GroupId, Host, LineId, To};

const MAX_LINES: usize = 1 << 16;
const MAX_GROUPS: usize = 1 << 12;
const MAX_RULES: usize = 1 << 20;
/// 线路组最多套几层。正常的订阅两三层，太深的多半是故意的。
const MAX_DEPTH: usize = 16;

/// 名字对编号。
struct Book {
    lines: HashMap<Box<str>, LineId>,
    groups: HashMap<Box<str>, GroupId>,
}

const NO_TARGET: &str = "指的线路或线路组不存在";

impl Book {
    fn find(&self, aim: &Aim) -> Option<To> {
        Some(match aim {
            Aim::Direct => To::Direct,
            Aim::Refuse => To::Refuse,
            Aim::Line(name) => To::Line(*self.lines.get(name)?),
            Aim::Group(name) => To::Group(*self.groups.get(name)?),
        })
    }

    fn all<A, B>(
        &self,
        what: &'static str,
        items: Vec<A>,
        mut one: impl FnMut(&Self, A) -> Result<B, &'static str>,
    ) -> Result<Vec<B>, PlanError> {
        let numbered = items.into_iter().enumerate();
        numbered
            .map(|(at, item)| {
                one(self, item).map_err(|why| PlanError::At { what, at: at + 1, why })
            })
            .collect()
    }
}

impl Draft {
    /// 查一遍并换成 `Plan`。不联网，也不读规则集文件。
    pub fn check(mut self) -> Result<Plan, PlanError> {
        if self.format != FORMAT {
            return Err(PlanError::Format);
        }
        let (lines, rules) = (self.line.len(), self.rule.len());
        if lines > MAX_LINES || self.group.len() > MAX_GROUPS || rules > MAX_RULES {
            return Err(PlanError::TooBig);
        }
        let mut book = Book { lines: HashMap::new(), groups: HashMap::new() };
        let lines = read_lines(self.line, &mut book)?;
        for (at, group) in self.group.iter().enumerate() {
            let id = GroupId(u32::try_from(at).map_err(|_| PlanError::TooBig)?);
            unique(&mut book.groups, "个线路组", at, &group.name, id)?;
        }
        for (at, line) in lines.iter().enumerate() {
            let Some(via) = &line.via else { continue };
            if book.find(via).is_none_or(|to| to == To::Line(line.id)) {
                let why = "要先走的线路（via）不存在，或者就是它自己";
                return Err(PlanError::At { what: "条线路", at: at + 1, why });
            }
        }
        let groups = book.all("个线路组", self.group, read_group)?;
        no_circles(&groups)?;
        let rules = book.all("条规则", self.rule, |book, r| {
            let to = book.find(&r.to).ok_or(NO_TARGET)?;
            Ok(Rule { when: r.when, to, look_up: r.look_up })
        })?;
        let mut seen = HashMap::new();
        for (at, set) in self.set.iter().enumerate() {
            unique(&mut seen, "份规则集", at, &set.name, ())?;
        }
        let sets = book.all("份规则集", self.set, read_set)?;
        let names = read_names(&book, self.names)?;
        let send = match self.send {
            Send::Rules => Send::Rules,
            Send::All(aim) => {
                let why = PlanError::At { what: "个总去向", at: 1, why: NO_TARGET };
                Send::All(book.find(&aim).ok_or(why)?)
            }
        };
        shut_unguarded(&mut self.listen);
        check_listen(&self.listen, &self.take, &self.serve)?;
        let mut ways = HashMap::new();
        for (at, listen) in self.listen.iter().enumerate() {
            let Some(aim) = &listen.to else { continue };
            let why = PlanError::At { what: "个本机口子", at: at + 1, why: NO_TARGET };
            ways.insert(listen.address, book.find(aim).ok_or(why)?);
        }
        let door = |what, why| PlanError::At { what, at: 1, why };
        self.tun.as_ref().map_or(Ok(()), check_tun).map_err(|why| door("张虚拟网卡", why))?;
        // 让系统去查的话，系统问的话会被我们自己截下来，绕成一圈。
        if self.tun.is_some() && names.server.is_empty() {
            return Err(door("张虚拟网卡", NO_RESOLVER));
        }
        if let Some(at) = self.take.iter().position(|t| t.take_names && names.server.is_empty()) {
            let what = "个透明代理口子";
            return Err(PlanError::At { what, at: at + 1, why: NO_RESOLVER });
        }
        self.web.as_ref().map_or(Ok(()), check_web).map_err(|why| door("个网页接口", why))?;
        self.mesh.as_ref().map_or(Ok(()), |m| m.check()).map_err(|why| door("个组网", why))?;
        let Self { limits, geo, listen, take, serve, mesh, tun, peek, web, .. } = self;
        Ok(Plan {
            send,
            limits,
            geo,
            names,
            listen,
            ways,
            take,
            serve,
            mesh,
            tun,
            peek,
            web,
            rules,
            sets,
            groups,
            lines,
        })
    }
}

impl Doors {
    /// 和整份计划里的查得一样。`names` 是写了解析服务器没有。
    pub fn check(&mut self, names: bool) -> Result<(), PlanError> {
        shut_unguarded(&mut self.listen);
        check_listen(&self.listen, &[], &[])?;
        let Some(tun) = &self.tun else { return Ok(()) };
        let bad = check_tun(tun).err().or((!names).then_some(NO_RESOLVER));
        bad.map_or(Ok(()), |why| Err(PlanError::At { what: "张虚拟网卡", at: 1, why }))
    }
}

const NO_RESOLVER: &str = "没有写解析服务器";
const NOT_OPEN: &str = "没有写明允许别的设备来连，只能听本机地址";

fn check_listen(
    listens: &[Listen],
    takes: &[TakeSpec],
    serves: &[ServeSpec],
) -> Result<(), PlanError> {
    let mut seen = HashSet::new();
    for (at, listen) in listens.iter().enumerate() {
        let why = if !seen.insert(listen.address) {
            "和前面的用了同一个地址"
        } else if !listen.open && !listen.address.ip().is_loopback() {
            NOT_OPEN
        } else {
            continue;
        };
        return Err(PlanError::At { what: "个本机口子", at: at + 1, why });
    }
    for (at, take) in takes.iter().enumerate() {
        if !seen.insert(take.address) {
            let why = "和前面的用了同一个地址";
            return Err(PlanError::At { what: "个透明代理口子", at: at + 1, why });
        }
    }
    for (at, serve) in serves.iter().enumerate() {
        let before = serves.iter().take(at);
        let why = if seen.contains(&serve.address) || before.clone().any(|s| s.clashes(serve)) {
            "和前面的用了同一个地址"
        } else if serve.users.is_empty() {
            "没有写谁能连"
        } else {
            continue;
        };
        return Err(PlanError::At { what: "个对外口子", at: at + 1, why });
    }
    Ok(())
}

fn check_tun(tun: &TunSpec) -> Result<(), &'static str> {
    let has = |v4| tun.address.iter().any(|a| a.ip.is_ipv4() == v4);
    if !has(true) {
        return Err("没有写 IPv4 地址");
    }
    // RFC 8200 第 5 节：能传 IPv6 的网卡至少 1280。
    if tun.mtu < if has(false) { 1280 } else { 576 } {
        return Err("mtu 太小");
    }
    let name = tun.name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_. ".contains(&b));
    (name && tun.name.len() < 128).then_some(()).ok_or("网卡名字里有不能用的字")
}

fn check_web(web: &WebSpec) -> Result<(), &'static str> {
    if web.token.reveal().is_empty() {
        return Err("必须有口令");
    }
    (web.open || web.address.ip().is_loopback()).then_some(()).ok_or(NOT_OPEN)
}

fn unique<K: Hash + Eq + Clone, V>(
    map: &mut HashMap<K, V>,
    what: &'static str,
    at: usize,
    name: &K,
    value: V,
) -> Result<(), PlanError> {
    let why = PlanError::At { what, at: at + 1, why: "名字和别的重复" };
    map.insert(name.clone(), value).map_or(Ok(()), |_| Err(why))
}

fn read_lines(drafts: Vec<LineDraft>, book: &mut Book) -> Result<Vec<LineSpec>, PlanError> {
    let mut vias = Vec::new();
    let mut out = Vec::with_capacity(drafts.len());
    let mut taken = HashSet::with_capacity(drafts.len());
    for (at, draft) in drafts.into_iter().enumerate() {
        let why =
            PlanError::At { what: "条线路", at: at + 1, why: "服务器地址写得不对" };
        let server = Dest::new(Host::parse(&draft.server).map_err(|_| why)?, draft.port);
        let LineDraft { name, kind, via, udp_via, no_udp, settings, .. } = draft;
        let same = line_id(&kind, &server, via.as_ref(), &settings);
        // 内容一样、名字不同的是两条，各选各的、各测各的。名字不会重，编号也就不会重。
        let id = if taken.insert(same) { same } else { also(same, &name) };
        unique(&mut book.lines, "条线路", at, &name, id)?;
        vias.push(udp_via);
        out.push(LineSpec { id, name, kind, server, via, udp_via: None, no_udp, settings });
    }
    for (at, (line, via)) in out.iter_mut().zip(vias).enumerate() {
        let Some(via) = via else { continue };
        let target = book.lines.get(&via).filter(|id| **id != line.id);
        let why =
            PlanError::At { what: "条线路", at: at + 1, why: "udp_via 指的线路不存在" };
        line.udp_via = Some(*target.ok_or(why)?);
    }
    Ok(out)
}

fn read_group(book: &Book, group: Group<Aim>) -> Result<GroupSpec, &'static str> {
    let members: Option<Vec<To>> = group.members.iter().map(|m| book.find(m)).collect();
    let members = members.ok_or(NO_TARGET)?;
    if group.picked.is_some() && !group.how.takes_pick() {
        return Err("分摊的组不能写选中哪个");
    }
    let picked = match group.picked {
        None => Picked::Nothing,
        Some(aim) => match book.find(&aim) {
            Some(to) if members.contains(&to) => Picked::One(to),
            _ => Picked::Gone,
        },
    };
    Ok(GroupSpec { name: group.name, how: group.how, picked, members, probe: group.probe })
}

/// 组里可以套组，但不能绕回自己。从没有出路的开始一层层剥，剥不动了就是有圈。
fn no_circles(groups: &[GroupSpec]) -> Result<(), PlanError> {
    let mut done: HashSet<GroupId> = HashSet::new();
    let ready = |done: &HashSet<GroupId>, g: &GroupSpec| {
        g.members.iter().all(|m| !matches!(m, To::Group(id) if !done.contains(id)))
    };
    for _ in 0..MAX_DEPTH {
        let layer = groups.iter().zip(0..).filter(|(g, _)| ready(&done, g));
        let layer: Vec<_> = layer.map(|(_, at)| GroupId(at)).collect();
        done.extend(layer);
        if done.len() == groups.len() {
            return Ok(());
        }
    }
    let at = (0..groups.len()).find(|i| !done.iter().any(|d| d.0 as usize == *i)).unwrap_or(0);
    Err(PlanError::At {
        what: "个线路组", at: at + 1, why: "组套组绕了圈，或者套得太深"
    })
}

fn read_set(book: &Book, set: SetSpec<Aim>) -> Result<SetSpec<To>, &'static str> {
    let update = match set.update {
        None => None,
        Some(Update { url, every_s, via }) => {
            let via = via.map(|via| book.find(&via).ok_or(NO_TARGET)).transpose()?;
            Some(Update { url, every_s, via })
        }
    };
    let SetSpec { name, kind, format, path, .. } = set;
    Ok(SetSpec { name, kind, format, path, update })
}

fn read_names(book: &Book, names: Names<Aim>) -> Result<Names<To>, PlanError> {
    let mut known = HashMap::new();
    for (at, server) in names.server.iter().enumerate() {
        unique(&mut known, "台解析服务器", at, &server.name, ())?;
    }
    let lists = [&names.ask, &names.for_lines, &names.for_direct, &names.first];
    let only = names.only.iter().map(|o| &o.ask);
    let doubt = names.doubt.iter().map(|d| &d.ask);
    for list in lists.into_iter().chain(only).chain(doubt) {
        if let Some(at) = list.iter().position(|n| !known.contains_key(n)) {
            let why = "没有写这台服务器的地址";
            return Err(PlanError::At { what: "台要问的解析服务器", at: at + 1, why });
        }
    }
    let server = book.all("台解析服务器", names.server, |book, s| {
        let via = book.find(&s.via).ok_or(NO_TARGET)?;
        Ok(NameServer { name: s.name, address: s.address, via })
    })?;
    let Names { ipv6, fake, ask, for_lines, for_direct, first, only, doubt, fixed, .. } = names;
    Ok(Names { ipv6, fake, ask, for_lines, for_direct, first, only, doubt, fixed, server })
}
