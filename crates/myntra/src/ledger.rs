//! 流量账：每一刻钟、每个软件、每个网站、每条线路各用了多少。
//!
//! 管：连接结束时记一笔，按（一刻钟、软件、域名、线路、是否直连）合并，攒成一批给界面取走。
//! 没人要时什么都不记；条目达到上限后把新域名并到空域名条目里，不丢流量也不无限占内存。
//! 不管：存盘（界面自己存）。

use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use serde::Serialize;

/// 一刻钟（15 分钟），单位毫秒。
const SLOT_MS: u64 = 15 * 60 * 1000;
/// 最多攒这么多不同的条目，再多就把新域名并到 `host` 和 `domain` 都为空的条目里。
const MAX_ENTRIES: usize = 20_000;
/// 分片数量，降低多线程同时 `add` 时的锁争用。
const SHARDS: usize = 64;

/// 一条结束了的连接。
pub struct Ended {
    pub at: SystemTime,
    /// 软件的名字，不知道就是空的。
    pub app: Box<str>,
    /// 去哪里：域名，没有域名就是地址。
    pub host: Box<str>,
    /// 走的线路原来的名字。
    pub node: Box<str>,
    pub direct: bool,
    pub up: u64,
    pub down: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Entry {
    /// 这一刻钟的开头，1970 年起的毫秒。
    pub slot: u64,
    pub app: Box<str>,
    /// 网站：`a.b.example.co.uk` 是 `example.co.uk`。地址就是它自己。
    pub domain: Box<str>,
    pub host: Box<str>,
    pub node: Box<str>,
    pub direct: bool,
    pub up: u64,
    pub down: u64,
}

/// 一批。没有新的时编号是 0。
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct Batch {
    pub id: u64,
    pub entries: Vec<Entry>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Key {
    slot: u64,
    app: Box<str>,
    host: Box<str>,
    node: Box<str>,
    direct: bool,
}

impl Key {
    fn without_host(&self) -> Self {
        Self { host: "".into(), ..self.clone() }
    }
}

#[derive(Default, Clone, Copy)]
struct Totals {
    up: u64,
    down: u64,
}

impl Totals {
    fn add(&mut self, other: Self) {
        self.up = self.up.saturating_add(other.up);
        self.down = self.down.saturating_add(other.down);
    }
}

#[derive(Default)]
struct Overflow {
    /// 超出条目上限后，按（一刻钟、软件、线路、是否直连）把新域名并到这里（`host` 恒为空）。
    by_group: HashMap<Key, Totals>,
    /// 长期无人取走导致连不同分组也占满 20000 条时的兜底条目，避免无限涨内存。
    catch_all: Option<(u64, Totals)>,
}

#[derive(Default)]
struct TakeState {
    inflight: Option<Batch>,
    last_id: u64,
}

/// 并发安全的内存流量账本。
/// 锁顺序严格固定为 `state -> overflow -> shards[i]`（每次只锁一片），杜绝死锁。
pub struct Ledger {
    active: AtomicBool,
    count: AtomicUsize,
    hasher: RandomState,
    shards: [Mutex<HashMap<Key, Totals>>; SHARDS],
    overflow: Mutex<Overflow>,
    state: Mutex<TakeState>,
}

impl Default for Ledger {
    fn default() -> Self {
        Self {
            active: AtomicBool::new(false),
            count: AtomicUsize::new(0),
            hasher: RandomState::new(),
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
            overflow: Mutex::new(Overflow::default()),
            state: Mutex::new(TakeState::default()),
        }
    }
}

impl Ledger {
    /// 记一笔。没人取过（或者叫停了）就不记。
    pub fn add(&self, ended: Ended) {
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        let delta = Totals { up: ended.up, down: ended.down };
        let key = Key {
            slot: slot_of(ended.at),
            app: ended.app,
            host: normalize_host(ended.host),
            node: ended.node,
            direct: ended.direct,
        };
        let idx = usize::try_from(self.hasher.hash_one(&key) & ((SHARDS as u64) - 1)).unwrap_or(0);
        let Some(shard_lock) = self.shards.get(idx) else { return };
        let overflow_key = {
            let mut shard = lock(shard_lock);
            if !self.active.load(Ordering::Acquire) {
                return;
            }
            if let Some(totals) = shard.get_mut(&key) {
                totals.add(delta);
                return;
            }
            if self.try_reserve() {
                shard.insert(key, delta);
                return;
            }
            Key { host: "".into(), ..key }
        };
        self.add_overflow(overflow_key, delta);
    }

    /// 取一批。还没确认的那批会原样再给一次，所以不会丢也不会重。
    pub fn take(&self) -> Batch {
        let mut state = lock(&self.state);
        if let Some(batch) = &state.inflight {
            return batch.clone();
        }
        if !self.active.swap(true, Ordering::AcqRel) {
            return Batch::default();
        }
        let entries = self.drain_entries();
        if entries.is_empty() {
            return Batch::default();
        }
        let id = millis(SystemTime::now()).max(state.last_id.saturating_add(1)).max(1);
        state.last_id = id;
        let batch = Batch { id, entries };
        state.inflight = Some(batch.clone());
        batch
    }

    /// 这一批收到了，可以丢掉。编号对不上就当没说。
    pub fn confirm(&self, id: u64) {
        if id != 0 {
            let mut state = lock(&self.state);
            if state.inflight.as_ref().is_some_and(|b| b.id == id) {
                state.inflight = None;
            }
        }
    }

    /// 不记了，记着的也丢掉。
    pub fn stop(&self) {
        let mut state = lock(&self.state);
        self.active.store(false, Ordering::Release);
        state.inflight = None;
        let mut ov = lock(&self.overflow);
        for shard_lock in &self.shards {
            let mut shard = lock(shard_lock);
            self.count.fetch_sub(shard.len(), Ordering::AcqRel);
            shard.clear();
        }
        let ov_len = ov.by_group.len().saturating_add(usize::from(ov.catch_all.is_some()));
        ov.by_group.clear();
        ov.catch_all = None;
        self.count.fetch_sub(ov_len, Ordering::AcqRel);
    }

    fn try_reserve(&self) -> bool {
        self.count
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| (n < MAX_ENTRIES).then_some(n + 1))
            .is_ok()
    }

    fn add_overflow(&self, group: Key, delta: Totals) {
        let mut ov = lock(&self.overflow);
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        if let Some(totals) = ov.by_group.get_mut(&group) {
            totals.add(delta);
            return;
        }
        if self.try_reserve() {
            ov.by_group.insert(group, delta);
            return;
        }
        if let Some((_, totals)) = ov.catch_all.as_mut() {
            totals.add(delta);
            return;
        }
        if !self.reclaim_from_shards(&mut ov, &group, delta) {
            self.fold_into_catch_all(&mut ov, group.slot, delta);
        }
    }

    /// 从分片里并走一条同组/已有溢出组条目，或并合同一分片里的两条同组条目，腾出名额。
    fn reclaim_from_shards(&self, ov: &mut Overflow, want: &Key, delta: Totals) -> bool {
        for shard_lock in &self.shards {
            let mut shard = lock(shard_lock);
            let found = shard.keys().find_map(|key| {
                let g = key.without_host();
                (g == *want || ov.by_group.contains_key(&g)).then(|| (key.clone(), g))
            });
            if let Some((key, g)) = found
                && let Some(mut moved) = shard.remove(&key)
            {
                if g == *want {
                    moved.add(delta);
                    ov.by_group.insert(g, moved);
                } else {
                    if let Some(existing) = ov.by_group.get_mut(&g) {
                        existing.add(moved);
                    }
                    ov.by_group.insert(want.clone(), delta);
                }
                return true;
            }
            let mut seen: HashMap<Key, Key> = HashMap::new();
            let pair = shard.keys().find_map(|key| {
                let g = key.without_host();
                seen.insert(g.clone(), key.clone()).map(|first| (g, first, key.clone()))
            });
            if let Some((g, first, second)) = pair
                && let (Some(mut a), Some(b)) = (shard.remove(&first), shard.remove(&second))
            {
                a.add(b);
                ov.by_group.insert(g, a);
                ov.by_group.insert(want.clone(), delta);
                return true;
            }
        }
        false
    }

    /// 所有 20000 条都属于不同分组时，挑一条并进兜底条目，确保条目数不超上限且不丢流量。
    fn fold_into_catch_all(&self, ov: &mut Overflow, slot: u64, delta: Totals) {
        if let Some(oldest) = ov.by_group.keys().min_by_key(|g| g.slot).cloned()
            && let Some(mut moved) = ov.by_group.remove(&oldest)
        {
            moved.add(delta);
            ov.catch_all = Some((oldest.slot, moved));
            return;
        }
        for shard_lock in &self.shards {
            let mut shard = lock(shard_lock);
            if let Some(key) = shard.keys().next().cloned()
                && let Some(mut moved) = shard.remove(&key)
            {
                moved.add(delta);
                ov.catch_all = Some((key.slot, moved));
                return;
            }
        }
        if self.try_reserve() {
            ov.catch_all = Some((slot, delta));
        }
    }

    fn drain_entries(&self) -> Vec<Entry> {
        let mut ov = lock(&self.overflow);
        let mut empty_map = std::mem::take(&mut ov.by_group);
        let catch_all = ov.catch_all.take();
        let ov_taken = empty_map.len().saturating_add(usize::from(catch_all.is_some()));
        self.count.fetch_sub(ov_taken, Ordering::AcqRel);
        let merge_empty = !empty_map.is_empty() || catch_all.is_some();

        let mut out = Vec::new();
        for shard_lock in &self.shards {
            let taken = {
                let mut shard = lock(shard_lock);
                self.count.fetch_sub(shard.len(), Ordering::AcqRel);
                std::mem::take(&mut *shard)
            };
            for (key, totals) in taken {
                if key.host.is_empty() && merge_empty {
                    empty_map.entry(key).or_default().add(totals);
                } else {
                    out.push(to_entry(key, totals));
                }
            }
        }
        drop(ov);

        if let Some((slot, totals)) = catch_all {
            let g = Key { slot, app: "".into(), host: "".into(), node: "".into(), direct: false };
            empty_map.entry(g).or_default().add(totals);
        }
        out.extend(empty_map.into_iter().map(|(k, t)| to_entry(k, t)));
        out.sort_unstable_by(|a, b| {
            (a.slot, &a.app, &a.host, &a.node, a.direct)
                .cmp(&(b.slot, &b.app, &b.host, &b.node, b.direct))
        });
        out
    }
}

fn to_entry(key: Key, totals: Totals) -> Entry {
    let domain: Box<str> = site_of(&key.host).into();
    Entry {
        slot: key.slot,
        app: key.app,
        domain,
        host: key.host,
        node: key.node,
        direct: key.direct,
        up: totals.up,
        down: totals.down,
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn millis(when: SystemTime) -> u64 {
    let since = when.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
}

fn slot_of(when: SystemTime) -> u64 {
    let ms = millis(when);
    ms - (ms % SLOT_MS)
}

/// 统一域名写法（去空白、去末尾点、IPv6 去方括号、转小写）；已规范的零分配复用。
fn normalize_host(host: Box<str>) -> Box<str> {
    let b = host.as_bytes();
    let clean = !b.first().is_some_and(u8::is_ascii_whitespace)
        && !b.last().is_some_and(|c| c.is_ascii_whitespace() || *c == b'.')
        && !b.starts_with(b"[")
        && !b.iter().any(u8::is_ascii_uppercase);
    if clean {
        return host;
    }
    let trimmed = host.trim().trim_end_matches('.');
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .filter(|s| s.parse::<Ipv6Addr>().is_ok())
        .unwrap_or(trimmed);
    bare.to_ascii_lowercase().into_boxed_str()
}

/// 常见的两段式国家和地区公共后缀。
/// 只收公共注册局后缀，不含 `github.io` 等私人托管平台后缀，因此 `x.github.io` 归到 `github.io`。
fn is_two_part_suffix(sld: &str, tld: &str) -> bool {
    let g = matches!(sld, "com" | "net" | "org" | "gov" | "edu");
    let co_net = matches!(sld, "co" | "net" | "org" | "gov" | "ac");
    match tld {
        "uk" => co_net || matches!(sld, "me" | "ltd" | "plc" | "nhs" | "sch"),
        "cn" => g || matches!(sld, "ac" | "mil"),
        "hk" | "tw" => g || sld == "idv",
        "jp" => matches!(sld, "co" | "ne" | "or" | "go" | "ac" | "ed" | "ad" | "gr" | "lg"),
        "kr" => matches!(sld, "co" | "or" | "ne" | "go" | "ac" | "re" | "pe"),
        "au" => g || matches!(sld, "asn" | "id"),
        "nz" => matches!(sld, "co" | "net" | "org" | "govt" | "ac" | "school"),
        "sg" | "my" | "br" | "vn" | "ph" | "pl" => g,
        "in" => co_net || matches!(sld, "nic" | "res"),
        "mx" | "ar" => matches!(sld, "com" | "org" | "gob" | "edu" | "net"),
        "tr" => g || sld == "gen",
        "za" | "il" => co_net,
        "th" => matches!(sld, "co" | "or" | "in" | "go" | "ac"),
        "id" => matches!(sld, "co" | "or" | "web" | "go" | "ac" | "my"),
        "ru" => matches!(sld, "com" | "net" | "org" | "pp"),
        "ua" => matches!(sld, "com" | "net" | "org" | "gov" | "kiev"),
        "es" => matches!(sld, "com" | "nom" | "org" | "gob" | "edu"),
        "fr" => matches!(sld, "asso" | "gouv" | "tm"),
        "at" => matches!(sld, "co" | "or" | "gv" | "ac"),
        "org" => sld == "eu",
        "com" => matches!(sld, "uk" | "us" | "de" | "jpn"),
        _ => false,
    }
}

/// 从已规范化的 `host` 提炼网站名（`domain`）。IPv4 / IPv6 返回自身。
fn site_of(host: &str) -> &str {
    if host.is_empty() || host.contains(':') || host.parse::<IpAddr>().is_ok() {
        return host;
    }
    let Some((before_tld, tld)) = host.rsplit_once('.') else { return host };
    let Some((before_sld, sld)) = before_tld.rsplit_once('.') else { return host };
    if is_two_part_suffix(sld, tld) {
        before_sld.rsplit_once('.').map_or(host, |(h, _)| host.get(h.len() + 1..).unwrap_or(host))
    } else {
        host.get(before_sld.len() + 1..).unwrap_or(host)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    const T0: u64 = 1_798_767_000_000;

    fn row(ms: u64, app: &str, host: &str, up: u64, down: u64) -> Ended {
        let at = SystemTime::UNIX_EPOCH + Duration::from_millis(ms);
        Ended { at, app: app.into(), host: host.into(), node: "us".into(), direct: false, up, down }
    }

    fn sum(batch: &Batch) -> (u64, u64) {
        batch.entries.iter().fold((0, 0), |(u, d), e| (u + e.up, d + e.down))
    }

    #[test]
    fn site_and_host_normalization() {
        for (input, want) in [
            ("a.b.example.co.uk", "example.co.uk"),
            ("example.co.uk", "example.co.uk"),
            ("co.uk", "co.uk"),
            ("sub.news.sina.com.cn", "sina.com.cn"),
            ("a.b.example.com", "example.com"),
            ("x.github.io", "github.io"),
            ("a.b.foo.eu.org", "foo.eu.org"),
            ("localhost", "localhost"),
            ("192.0.2.7", "192.0.2.7"),
            ("2001:db8::1", "2001:db8::1"),
            ("", ""),
        ] {
            assert_eq!(site_of(input), want, "{input}");
        }
        assert_eq!(&*normalize_host("Example.COM.".into()), "example.com");
        assert_eq!(&*normalize_host("[2001:DB8::1]".into()), "2001:db8::1");
    }

    #[test]
    fn lifecycle_inactive_redelivery_confirm_and_stop() {
        let ledger = Ledger::default();
        ledger.add(row(T0 + 123_000, "curl", "example.org", 10, 20));
        assert_eq!(ledger.take(), Batch::default());

        ledger.add(row(T0 + 1, "curl", "Example.ORG.", 10, 20));
        ledger.add(row(T0 + SLOT_MS - 1, "curl", "example.org", 30, 40));
        let first = ledger.take();
        assert!(first.id > 0 && first.entries.len() == 1);
        let e = &first.entries[0];
        assert_eq!((e.slot, &*e.domain, e.up, e.down), (T0, "example.org", 40, 60));

        ledger.add(row(T0 + 500, "curl", "a.b.example.co.uk", 5, 6));
        assert_eq!(ledger.take(), first);
        ledger.confirm(first.id + 99);
        assert_eq!(ledger.take(), first);

        ledger.confirm(first.id);
        let second = ledger.take();
        assert!(second.id > first.id);
        assert_eq!(
            (&*second.entries[0].domain, &*second.entries[0].host),
            ("example.co.uk", "a.b.example.co.uk")
        );

        ledger.add(row(T0 + 500, "curl", "after.example", 1, 2));
        ledger.stop();
        ledger.add(row(T0 + 500, "curl", "ignored.example", 1, 2));
        assert_eq!(ledger.take(), Batch::default());
        ledger.add(row(T0 + 500, "curl", "again.example", 7, 8));
        let third = ledger.take();
        assert!(third.id > second.id && third.entries.len() == 1);
        assert_eq!(serde_json::to_string(&Batch::default()).unwrap(), r#"{"id":0,"entries":[]}"#);
    }

    #[test]
    fn overflow_and_uncollected_growth_stay_bounded() {
        let ledger = Ledger::default();
        assert_eq!(ledger.take(), Batch::default());
        for i in 0..(MAX_ENTRIES + 1_500) {
            ledger.add(row(T0 + 100, "app1", &format!("h{i}.example.com"), 3, 7));
        }
        for i in 0..500 {
            let mut item = row(T0 + SLOT_MS + 100, "app2", &format!("y{i}.example.com"), 5, 9);
            item.direct = true;
            ledger.add(item);
        }
        let batch = ledger.take();
        assert!(batch.entries.len() <= MAX_ENTRIES);
        let empty = |a| {
            batch.entries.iter().any(|e| &*e.app == a && e.host.is_empty() && e.domain.is_empty())
        };
        assert!(empty("app1") && empty("app2"));
        assert_eq!(
            sum(&batch),
            ((MAX_ENTRIES + 1_500) as u64 * 3 + 2_500, (MAX_ENTRIES + 1_500) as u64 * 7 + 4_500)
        );

        // 无人取走且不同分组超过上限时也严格封顶且不丢流量。
        ledger.confirm(batch.id);
        let total = MAX_ENTRIES + 500;
        for i in 0..total {
            ledger.add(row(T0 + (i as u64) * SLOT_MS, "app", "x.example", 11, 13));
        }
        let batch2 = ledger.take();
        assert!(batch2.entries.len() <= MAX_ENTRIES);
        assert_eq!(sum(&batch2), (total as u64 * 11, total as u64 * 13));
    }

    #[test]
    fn one_million_concurrent_adds_are_fast_and_exact() {
        let ledger = Ledger::default();
        assert_eq!(ledger.take(), Batch::default());
        let hosts: Vec<Box<str>> = (0..64).map(|i| format!("s{i}.example.com").into()).collect();
        let apps: Vec<Box<str>> = (0..4).map(|i| format!("app{i}").into()).collect();
        let node: Box<str> = "node-1".into();
        let when = SystemTime::UNIX_EPOCH + Duration::from_millis(T0 + 100_000);
        let started = Instant::now();
        std::thread::scope(|scope| {
            for t in 0..4usize {
                let (l, h, a, n) = (&ledger, &hosts, &apps, &node);
                scope.spawn(move || {
                    for i in 0..250_000usize {
                        let (app, host, node) = (a[t].clone(), h[i & 63].clone(), n.clone());
                        l.add(Ended { at: when, app, host, node, direct: false, up: 1, down: 2 });
                    }
                });
            }
        });
        let elapsed = started.elapsed();
        let batch = ledger.take();
        assert_eq!((batch.entries.len(), sum(&batch)), (256, (1_000_000, 2_000_000)));
        assert!(elapsed < Duration::from_secs(5), "1M add took {elapsed:?}");
        ledger.confirm(batch.id);
    }

    #[test]
    fn concurrent_add_and_take_never_lose_or_duplicate() {
        let (ledger, done) = (Ledger::default(), AtomicBool::new(false));
        assert_eq!(ledger.take(), Batch::default());
        let (l, d) = (&ledger, &done);
        let (got_up, got_down) = std::thread::scope(|scope| {
            let reader = scope.spawn(move || {
                let (mut u, mut dn) = (0, 0);
                while !d.load(Ordering::Acquire) {
                    let b = l.take();
                    if b.id != 0 {
                        let (bu, bd) = sum(&b);
                        (u, dn) = (u + bu, dn + bd);
                        l.confirm(b.id);
                    }
                    std::thread::yield_now();
                }
                (u, dn)
            });
            std::thread::scope(|writers| {
                for t in 0..4usize {
                    writers.spawn(move || {
                        let node: Box<str> = if t % 2 == 0 { "n1" } else { "n2" }.into();
                        for i in 0..10_000usize {
                            let host = if i % 2 == 0 { "a.example.com" } else { "b.example.co.uk" };
                            let mut item = row(T0 + 100_000, "w", host, 2, 3);
                            item.node = node.clone();
                            l.add(item);
                        }
                    });
                }
            });
            d.store(true, Ordering::Release);
            reader.join().unwrap()
        });
        let (lu, ld) = sum(&ledger.take());
        assert_eq!((got_up + lu, got_down + ld), (80_000, 120_000));
    }
}
