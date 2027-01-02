//! 解析引擎核心：缓存、单飞去重、分组竞速、IPv4/IPv6 并行、CNAME 跟跳、可疑校验与过期刷新。
//!
//! 管：域名到真地址的完整查询流程和后台刷新任务的停止控制。
//! 不管：DNS 报文拦截应答（在 `answer.rs`）和单台服务器传输实现（在 `server.rs`/`conn.rs`）。

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError};
use std::time::Duration;

use hello::Hello;
use hickory_proto::op::{Message, Query};
use hickory_proto::rr::RecordType;
use model::{Names, To};
use pool::BoxFuture;
use tokio::sync::{broadcast, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

use crate::cache::{Cache, DEFAULT_CAP, Hit, PolicyKey, STALE_TTL, Value};
use crate::fake::{FakeSet, Kept};
use crate::fixed::{FixedStep, FixedTable};
use crate::server::{Upstream, parse_servers, resolve_ids, validate_bootstrap};
use crate::watch::{Asked, Meta, Recent, WAITING, WatchView, Who, next_id, rcode};
use crate::wire::{
    LookupRes, MIN_TTL, RaceOut, Special, clamp_pos_ttl, classify_qtype_reply, classify_special,
    combine_neg, fqdn, merge_ips, min_secs, normalize_name,
};
use crate::{Checks, NameError, NamesError, Road, Whose};

/// CNAME 最多跟跳次数，防止成环。
const MAX_CNAME_HOPS: usize = 8;
/// `ipv6` 为真且 IPv4 先到时，最多再等 IPv6 多久。
const IPV6_WAIT: Duration = Duration::from_millis(50);
/// 写死记录和本机地址给客户端的 TTL（秒）。
pub(crate) const STATIC_TTL: u32 = 60;

pub(crate) type AddrResult = Result<(Arc<[IpAddr]>, u32), NameError>;
type FlightResult = (AddrResult, Meta);
type FlightKey = (Box<str>, PolicyKey);

pub(crate) struct Inner {
    pub(crate) ipv6: bool,
    pub(crate) fake: Option<FakeSet>,
    pub(crate) fixed: FixedTable,
    pub(crate) servers: Vec<Arc<Upstream>>,
    pub(crate) asked: broadcast::Sender<Arc<Asked>>,
    pub(crate) recent: Recent,
    ask: Vec<usize>,
    for_lines: Vec<usize>,
    for_direct: Vec<usize>,
    first: Vec<usize>,
    only: Vec<Vec<usize>>,
    doubt_ask: Option<Vec<usize>>,
    checks: Checks,
    road: Arc<dyn Road>,
    hello: Arc<Hello>,
    cache: StdMutex<Cache>,
    inflight: StdMutex<HashMap<FlightKey, watch::Receiver<Option<FlightResult>>>>,
    refreshing: StdMutex<HashMap<FlightKey, ()>>,
    stop_rx: watch::Receiver<bool>,
}

impl Inner {
    pub(crate) fn build(
        spec: Names<To>,
        checks: Checks,
        road: Arc<dyn Road>,
        hello: Arc<Hello>,
        mut kept: Option<Kept>,
        asked: Option<broadcast::Sender<Arc<Asked>>>,
        stop_rx: watch::Receiver<bool>,
    ) -> Result<Self, NamesError> {
        let (mut servers, by_name) = parse_servers(&spec)?;
        let mut ask = resolve_ids(&spec.ask, &by_name)?;
        let for_lines = resolve_ids(&spec.for_lines, &by_name)?;
        let for_direct = resolve_ids(&spec.for_direct, &by_name)?;
        let first = resolve_ids(&spec.first, &by_name)?;
        let only = spec
            .only
            .iter()
            .map(|o| resolve_ids(&o.ask, &by_name))
            .collect::<Result<Vec<_>, _>>()?;
        let doubt_ask = spec.doubt.as_ref().map(|d| resolve_ids(&d.ask, &by_name)).transpose()?;

        validate_bootstrap(&servers, &first)?;

        // 一台服务器都没写时按 `model` 约定回退到系统解析。
        if servers.is_empty() && ask.is_empty() {
            let sys = model::NameServer {
                name: "system".into(),
                address: "system".into(),
                via: To::Direct,
            };
            servers.push(Arc::new(Upstream::parse(&sys, 1)?));
            ask.push(0);
        }

        let asked = asked
            .or_else(|| kept.as_mut().and_then(|k| k.asked.take()))
            .unwrap_or_else(|| broadcast::channel(WAITING).0);
        let fake = spec
            .fake
            .as_ref()
            .map(|f| {
                let (except, marks) = (checks.fake_except.clone(), checks.marks.as_ref());
                FakeSet::build(f, except, &checks.own, marks, kept)
            })
            .transpose()?;

        Ok(Self {
            ipv6: spec.ipv6,
            fake,
            fixed: FixedTable::build(&spec.fixed),
            servers,
            asked,
            recent: Recent::default(),
            ask,
            for_lines,
            for_direct,
            first,
            only,
            doubt_ask,
            checks,
            road,
            hello,
            cache: StdMutex::new(Cache::new(DEFAULT_CAP)),
            inflight: StdMutex::new(HashMap::new()),
            refreshing: StdMutex::new(HashMap::new()),
            stop_rx,
        })
    }

    pub(crate) fn watching(&self) -> bool {
        self.asked.receiver_count() > 0
    }

    pub(crate) fn view(&self) -> WatchView<'_> {
        WatchView { tx: &self.asked, servers: &self.servers, recent: &self.recent }
    }

    pub(crate) fn is_fake(&self, ip: IpAddr) -> bool {
        self.fake.as_ref().is_some_and(|f| f.is_fake(ip))
    }

    pub(crate) fn real_name(&self, ip: IpAddr) -> Result<Arc<str>, NameError> {
        self.fake.as_ref().map_or(Err(NameError::UnknownFake), |f| f.real_name(ip))
    }

    pub(crate) fn clear(&self) {
        lock_std(&self.cache).clear();
    }

    pub(crate) fn keep(&self) -> Kept {
        let mut kept = self.fake.as_ref().map_or_else(Kept::default, FakeSet::keep);
        kept.asked = Some(self.asked.clone());
        kept
    }

    #[cfg(test)]
    pub(crate) fn fake_v4_memory_bytes(&self) -> usize {
        self.fake.as_ref().map_or(0, FakeSet::v4_memory_bytes)
    }

    #[cfg(test)]
    pub(crate) fn cache_len(&self) -> usize {
        lock_std(&self.cache).len()
    }

    pub(crate) fn localhost_ips(&self) -> Arc<[IpAddr]> {
        if self.ipv6 {
            Arc::from([IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)])
        } else {
            Arc::from([IpAddr::V4(Ipv4Addr::LOCALHOST)])
        }
    }

    /// 对外 `find`：返回真地址，并在有人订阅时发出一次查询事件。
    pub(crate) async fn find_with_ttl(
        self: &Arc<Self>,
        raw_name: &str,
        whose: Whose,
    ) -> AddrResult {
        self.find_detail(raw_name, whose, Some(whose.into())).await.0
    }

    /// 内部查找：附带是否命中缓存及应答服务器元信息；`report` 非空且有订阅者时发事件。
    pub(crate) async fn find_detail(
        self: &Arc<Self>,
        raw_name: &str,
        whose: Whose,
        report: Option<Who>,
    ) -> (AddrResult, bool, Meta) {
        let (id, start) = (next_id(), Instant::now());
        let lower = normalize_name(raw_name);
        let out = self.find_normalized(&lower, whose).await;
        if let Some(by) = report {
            pool::steps::named(start, Some(id));
            if self.watching() {
                self.view().emit_find(&lower, self.ipv6, by, &out, (id, start));
            }
        }
        out
    }

    async fn find_normalized(
        self: &Arc<Self>,
        lower: &str,
        whose: Whose,
    ) -> (AddrResult, bool, Meta) {
        let local = |r| (r, false, Meta::default());
        if lower.is_empty() {
            return local(Err(NameError::NoSuchName));
        }
        let target: Cow<'_, str> = match self.fixed.resolve(lower, self.ipv6) {
            FixedStep::Ips(ips) => return local(Ok((ips, STATIC_TTL))),
            FixedStep::Error(e) => return local(Err(e)),
            FixedStep::Target(next) => Cow::Owned(next),
            FixedStep::None => Cow::Borrowed(lower),
        };
        if let Ok(ip) = target.parse::<IpAddr>() {
            return local(if ip.is_ipv6() && !self.ipv6 {
                Err(NameError::NoAddress)
            } else {
                Ok((Arc::from([ip]), STATIC_TTL))
            });
        }
        match classify_special(&target) {
            Special::Localhost => return local(Ok((self.localhost_ips(), STATIC_TTL))),
            Special::LocalOnly => return local(Err(NameError::NoSuchName)),
            Special::Normal => {}
        }
        let policy = self.pick_policy(&target, whose);
        self.find_by_policy_detail(&target, policy).await
    }

    pub(crate) fn raw_group(&self, lower_name: &str) -> &[usize] {
        for (idx, check) in self.checks.only.iter().enumerate() {
            if idx < self.only.len() && check(lower_name) {
                return self.only.get(idx).map_or(&[][..], Vec::as_slice);
            }
        }
        if let Some(doubt) = &self.doubt_ask
            && self.checks.doubt_names.as_ref().is_some_and(|f| f(lower_name))
        {
            return doubt;
        }
        &self.ask
    }

    pub(crate) fn pick_policy(&self, lower_name: &str, whose: Whose) -> PolicyKey {
        for (idx, check) in self.checks.only.iter().enumerate() {
            if idx < self.only.len() && check(lower_name) {
                return PolicyKey::Only(idx);
            }
        }
        match whose {
            Whose::Line if !self.for_lines.is_empty() => PolicyKey::Line,
            Whose::Line => PolicyKey::Target,
            Whose::Direct if !self.for_direct.is_empty() => PolicyKey::Direct,
            Whose::Target | Whose::Direct if self.doubt_ask.is_some() => {
                if self.checks.doubt_names.as_ref().is_some_and(|f| f(lower_name)) {
                    PolicyKey::DoubtOnly
                } else {
                    PolicyKey::Doubt
                }
            }
            Whose::Target | Whose::Direct => PolicyKey::Target,
        }
    }

    /// 显式返回 `BoxFuture`，打破域名型上游服务器通过 `first` 自举查询时的异步递归类型环。
    fn find_by_policy_detail<'a>(
        self: &'a Arc<Self>,
        lower_name: &'a str,
        policy: PolicyKey,
    ) -> BoxFuture<'a, (AddrResult, bool, Meta)> {
        Box::pin(async move {
            let now = Instant::now();
            match lock_std(&self.cache).get_fresh(lower_name, policy, now) {
                Hit::FreshIps(ips, ttl) => return (Ok((ips, ttl)), true, Meta::default()),
                Hit::FreshErr(err) => return (Err(err), true, Meta::default()),
                Hit::Miss => {}
            }
            let (res, meta) = self.singleflight(lower_name, policy).await;
            if let Err(NameError::NoAnswer) = res {
                // RFC 8767：服务器全无回应时，过期不到一天的旧正答案先兜底并马上后台重问。
                let stale = lock_std(&self.cache).get_stale(lower_name, policy, Instant::now());
                if let Some(ips) = stale {
                    self.spawn_refresh(lower_name.into(), policy);
                    return (Ok((ips, STALE_TTL)), true, Meta::default());
                }
            }
            (res, false, meta)
        })
    }

    /// 同一域名同一策略并发来问时合并成一次后台任务；某个调用者中途走了不影响其他人。
    async fn singleflight(self: &Arc<Self>, lower_name: &str, policy: PolicyKey) -> FlightResult {
        let key: FlightKey = (lower_name.into(), policy);
        let mut rx = {
            let mut map = lock_std(&self.inflight);
            // 已经有结果，或者还有人在查；查的那个任务意外没了就重新查。
            let going = |rx: &&watch::Receiver<_>| rx.has_changed().is_ok();
            if let Some(existing) = map.get(&key).filter(going) {
                existing.clone()
            } else {
                let (tx, rx) = watch::channel(None);
                map.insert(key.clone(), rx.clone());
                let this = self.clone();
                let name_owned = lower_name.to_owned();
                let mut stop = self.stop_rx.clone();
                tokio::spawn(async move {
                    let epoch = lock_std(&this.cache).generation();
                    let outcome = tokio::select! {
                        r = this.execute_policy(&name_owned, policy) => r,
                        () = wait_stopped(&mut stop) => LookupRes::NoAnswer,
                    };
                    let final_res = this.commit_cache(&name_owned, policy, outcome, epoch);
                    lock_std(&this.inflight).remove(&key);
                    let _ = tx.send(Some(final_res));
                });
                rx
            }
        };
        loop {
            if let Some(val) = rx.borrow().clone() {
                return val;
            }
            if rx.changed().await.is_err() {
                return (Err(NameError::NoAnswer), Meta::default());
            }
        }
    }

    fn spawn_refresh(self: &Arc<Self>, name: Box<str>, policy: PolicyKey) {
        let key = (name.clone(), policy);
        {
            let mut map = lock_std(&self.refreshing);
            if map.contains_key(&key) {
                return;
            }
            map.insert(key.clone(), ());
        }
        let this = self.clone();
        let mut stop = self.stop_rx.clone();
        tokio::spawn(async move {
            let epoch = lock_std(&this.cache).generation();
            let outcome = tokio::select! {
                r = this.execute_policy(&name, policy) => r,
                () = wait_stopped(&mut stop) => LookupRes::NoAnswer,
            };
            let _ = this.commit_cache(&name, policy, outcome, epoch);
            lock_std(&this.refreshing).remove(&key);
        });
    }

    fn commit_cache(
        &self,
        name: &str,
        policy: PolicyKey,
        outcome: LookupRes,
        epoch: u64,
    ) -> FlightResult {
        let now = Instant::now();
        match outcome {
            LookupRes::Ips(ips, ttl, meta) => {
                lock_std(&self.cache).insert(
                    name,
                    policy,
                    Value::Ips(ips.clone()),
                    ttl,
                    now,
                    epoch,
                );
                let secs = u32::try_from(ttl.as_secs().max(1)).unwrap_or(u32::MAX);
                (Ok((ips, secs)), meta)
            }
            LookupRes::Err(err, ttl, meta) => {
                lock_std(&self.cache).insert(name, policy, Value::Negative(err), ttl, now, epoch);
                (Err(err), meta)
            }
            LookupRes::NoAnswer => (Err(NameError::NoAnswer), Meta::default()),
        }
    }

    async fn execute_policy(self: &Arc<Self>, name: &str, policy: PolicyKey) -> LookupRes {
        match policy {
            PolicyKey::Doubt => self.query_doubt(name).await,
            _ => self.query_dual(self.ids(policy), name).await,
        }
    }

    /// 该问哪几台。
    pub(crate) fn ids(&self, policy: PolicyKey) -> &[usize] {
        match policy {
            PolicyKey::Only(idx) => self.only.get(idx).map_or(&[], Vec::as_slice),
            PolicyKey::Direct => &self.for_direct,
            PolicyKey::Line => &self.for_lines,
            PolicyKey::First => &self.first,
            PolicyKey::Target => &self.ask,
            PolicyKey::DoubtOnly | PolicyKey::Doubt => self.doubt_ask.as_deref().unwrap_or(&[]),
        }
    }

    async fn query_doubt(self: &Arc<Self>, name: &str) -> LookupRes {
        let trusted_ids = self.doubt_ask.as_deref().unwrap_or(&[]);
        let normal_fut = self.query_dual(&self.ask, name);
        let trusted_fut = self.query_dual(trusted_ids, name);
        tokio::pin!(normal_fut);
        tokio::pin!(trusted_fut);
        let mut trusted_res: Option<LookupRes> = None;
        let normal_res = loop {
            tokio::select! {
                r = &mut normal_fut => break r,
                r = &mut trusted_fut, if trusted_res.is_none() => {
                    trusted_res = Some(r);
                }
            }
        };
        if let LookupRes::Ips(ref ips, _, _) = normal_res
            && self.trust_ips(ips)
        {
            return normal_res;
        }
        match trusted_res {
            Some(r) => r,
            None => trusted_fut.await,
        }
    }

    fn trust_ips(&self, ips: &[IpAddr]) -> bool {
        if let Some(never) = &self.checks.never
            && ips.iter().any(|&ip| never(ip))
        {
            return false;
        }
        if let Some(believe) = &self.checks.believe {
            return ips.iter().all(|&ip| believe(ip));
        }
        true
    }

    /// `ipv6` 为真时 A 和 AAAA 同时问，IPv4 先到最多再等 IPv6 50 毫秒；为假只问 A。
    async fn query_dual(self: &Arc<Self>, ids: &[usize], name: &str) -> LookupRes {
        if ids.is_empty() {
            return LookupRes::NoAnswer;
        }
        if !self.ipv6 {
            return self.query_qtype(ids, name, RecordType::A).await;
        }
        let a_fut = self.query_qtype(ids, name, RecordType::A);
        let aaaa_fut = self.query_qtype(ids, name, RecordType::AAAA);
        tokio::pin!(a_fut);
        tokio::pin!(aaaa_fut);
        tokio::select! {
            v4 = &mut a_fut => match v4 {
                LookupRes::Ips(ips4, ttl4, m4) => match timeout(IPV6_WAIT, aaaa_fut).await {
                    Ok(LookupRes::Ips(ips6, ttl6, _)) => merge_ips(ips4, ttl4, ips6, ttl6, m4),
                    _ => LookupRes::Ips(ips4, ttl4, m4),
                },
                other => combine_neg(other, aaaa_fut.await),
            },
            v6 = &mut aaaa_fut => match v6 {
                LookupRes::Ips(ips6, ttl6, m6) => match a_fut.await {
                    LookupRes::Ips(ips4, ttl4, m4) => merge_ips(ips4, ttl4, ips6, ttl6, m4),
                    _ => LookupRes::Ips(ips6, ttl6, m6),
                },
                other => combine_neg(a_fut.await, other),
            },
        }
    }

    /// 查单个记录类型（A 或 AAAA），包内与跨包跟踪 CNAME，最多 8 跳。
    async fn query_qtype(
        self: &Arc<Self>,
        ids: &[usize],
        start: &str,
        qtype: RecordType,
    ) -> LookupRes {
        let mut current = start.to_owned();
        let mut hops = 0usize;
        let mut min_ttl = Duration::MAX;

        loop {
            let (step, meta) = self.race_qtype(ids, &current, qtype, hops).await;
            match step {
                RaceOut::Ips(ips, ttl) => {
                    return LookupRes::Ips(ips, clamp_pos_ttl(min_secs(min_ttl, ttl)), meta);
                }
                RaceOut::FollowCname(next, ttl, new_hops) => {
                    if new_hops > MAX_CNAME_HOPS {
                        return LookupRes::Err(NameError::NoAddress, MIN_TTL, meta);
                    }
                    min_ttl = min_ttl.min(Duration::from_secs(u64::from(ttl)));
                    hops = new_hops;
                    match classify_special(&next) {
                        Special::Localhost => {
                            let ip = if qtype == RecordType::A {
                                IpAddr::V4(Ipv4Addr::LOCALHOST)
                            } else {
                                IpAddr::V6(Ipv6Addr::LOCALHOST)
                            };
                            return LookupRes::Ips(
                                Arc::from([ip]),
                                clamp_pos_ttl(STATIC_TTL),
                                meta,
                            );
                        }
                        Special::LocalOnly => {
                            return LookupRes::Err(NameError::NoSuchName, MIN_TTL, meta);
                        }
                        Special::Normal => current = next,
                    }
                }
                RaceOut::NoAddress(ttl) => return LookupRes::Err(NameError::NoAddress, ttl, meta),
                RaceOut::NoSuchName(ttl) => {
                    return LookupRes::Err(NameError::NoSuchName, ttl, meta);
                }
                RaceOut::NoAnswer => return LookupRes::NoAnswer,
            }
        }
    }

    async fn race_qtype(
        self: &Arc<Self>,
        ids: &[usize],
        name: &str,
        qtype: RecordType,
        hops: usize,
    ) -> (RaceOut, Meta) {
        let Some(qname) = fqdn(name) else {
            return (RaceOut::NoSuchName(MIN_TTL), Meta::default());
        };
        let query = Query::query(qname, qtype);
        let mut set = JoinSet::new();
        for &id in ids {
            let (this, q, n) = (self.clone(), query.clone(), name.to_owned());
            set.spawn(async move {
                let msg = this.ask_server(id, q).await?;
                let meta = Meta { server: Some(id), code: rcode(msg.metadata.response_code) };
                Some((classify_qtype_reply(&msg, &n, qtype, hops, MAX_CNAME_HOPS), meta))
            });
        }
        let mut cname: Option<(String, u32, usize, Meta)> = None;
        let mut no_addr: Option<(Duration, Meta)> = None;
        let mut nxdomain: Option<(Duration, Meta)> = None;
        while let Some(joined) = set.join_next().await {
            let Ok(Some((one, meta))) = joined else { continue };
            match one {
                RaceOut::Ips(ips, ttl) => return (RaceOut::Ips(ips, ttl), meta),
                RaceOut::FollowCname(t, ttl, h) if cname.is_none() => {
                    cname = Some((t, ttl, h, meta));
                }
                RaceOut::NoAddress(ttl) if no_addr.is_none_or(|(p, _)| ttl < p) => {
                    no_addr = Some((ttl, meta));
                }
                RaceOut::NoSuchName(ttl) if nxdomain.is_none_or(|(p, _)| ttl < p) => {
                    nxdomain = Some((ttl, meta));
                }
                _ => {}
            }
        }
        if let Some((t, ttl, h, m)) = cname {
            (RaceOut::FollowCname(t, ttl, h), m)
        } else if let Some((ttl, m)) = no_addr {
            (RaceOut::NoAddress(ttl), m)
        } else if let Some((ttl, m)) = nxdomain {
            (RaceOut::NoSuchName(ttl), m)
        } else {
            (RaceOut::NoAnswer, Meta::default())
        }
    }

    pub(crate) async fn ask_server(self: &Arc<Self>, id: usize, query: Query) -> Option<Message> {
        let srv = self.servers.get(id)?.clone();
        let ips = if let Some(host) = srv.domain_host() {
            let (ips, _) = self.find_by_policy_detail(host, PolicyKey::First).await.0.ok()?;
            Some(ips)
        } else {
            None
        };
        srv.ask(query, &self.road, &self.hello, ips).await
    }
}

async fn wait_stopped(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() && rx.changed().await.is_ok() {}
}

fn lock_std<T>(m: &StdMutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
