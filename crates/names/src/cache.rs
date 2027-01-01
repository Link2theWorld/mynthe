//! 解析结果的 LRU 缓存，支持否定缓存（RFC 2308）和过期兜底（RFC 8767）。
//!
//! 管：按 `(域名, 策略)` 存查正反结果、满上限淘汰最久未用、过期不到一天的旧答案读取。
//! 不管：怎么去问服务器、后台刷新何时发起。

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use crate::NameError;

/// 默认缓存条数上限。
pub(crate) const DEFAULT_CAP: usize = 4096;
/// RFC 8767：过期不到一天的旧答案可以在服务器全无回应时临时兜底。
pub(crate) const MAX_STALE: Duration = Duration::from_secs(86_400);
/// RFC 8767 第 4 节建议给客户端的兜底短 TTL。
pub(crate) const STALE_TTL: u32 = 30;

/// 区分不同的查询组，防止直连组、线路组和可信组的缓存互相污染。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum PolicyKey {
    Target,
    Direct,
    Line,
    Only(usize),
    Doubt,
    DoubtOnly,
    First,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct CacheKey {
    pub(crate) name: Box<str>,
    pub(crate) policy: PolicyKey,
}

/// 零分配查表用的视图。
trait KeyView {
    fn view(&self) -> (&str, PolicyKey);
}

impl KeyView for CacheKey {
    fn view(&self) -> (&str, PolicyKey) {
        (&self.name, self.policy)
    }
}

impl KeyView for (&str, PolicyKey) {
    fn view(&self) -> (&str, PolicyKey) {
        *self
    }
}

impl<'a> Borrow<dyn KeyView + 'a> for CacheKey {
    fn borrow(&self) -> &(dyn KeyView + 'a) {
        self
    }
}

impl PartialEq for dyn KeyView + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.view() == other.view()
    }
}

impl Eq for dyn KeyView + '_ {}

impl Hash for dyn KeyView + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let (name, policy) = self.view();
        name.hash(state);
        policy.hash(state);
    }
}

impl Hash for CacheKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // 与 `dyn KeyView` 的哈希保持完全一致，保证零分配查表正确命中。
        let name: &str = &self.name;
        name.hash(state);
        self.policy.hash(state);
    }
}

#[derive(Clone)]
pub(crate) enum Value {
    Ips(Arc<[IpAddr]>),
    Negative(NameError),
}

#[derive(Clone)]
pub(crate) struct Entry {
    pub(crate) value: Value,
    pub(crate) expires: Instant,
}

pub(crate) enum Hit {
    FreshIps(Arc<[IpAddr]>, u32),
    FreshErr(NameError),
    Miss,
}

struct Node {
    key: CacheKey,
    entry: Entry,
    prev: Option<usize>,
    next: Option<usize>,
}

/// 索引式双向链表 LRU，命中时不分配堆内存，淘汰最久未用为 O(1)。
pub(crate) struct Cache {
    cap: usize,
    map: HashMap<CacheKey, usize>,
    nodes: Vec<Option<Node>>,
    free: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    /// 每次 `clear` 递增，防止清空前发出的在途查询回来把旧数据写回缓存。
    generation: u64,
}

impl Cache {
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            map: HashMap::new(),
            nodes: Vec::new(),
            free: Vec::new(),
            head: None,
            tail: None,
            generation: 0,
        }
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn clear(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.map.clear();
        self.nodes.clear();
        self.free.clear();
        self.head = None;
        self.tail = None;
    }

    /// 查未过期的缓存。命中后移到链表头。
    pub(crate) fn get_fresh(&mut self, name: &str, policy: PolicyKey, now: Instant) -> Hit {
        let lookup: &(dyn KeyView + '_) = &(name, policy);
        let Some(&idx) = self.map.get(lookup) else {
            return Hit::Miss;
        };
        let Some(node) = self.nodes.get(idx).and_then(Option::as_ref) else {
            return Hit::Miss;
        };
        if now >= node.entry.expires {
            return Hit::Miss;
        }
        let left = node.entry.expires.saturating_duration_since(now).as_secs().max(1);
        let ttl = u32::try_from(left).unwrap_or(u32::MAX);
        let out = match &node.entry.value {
            Value::Ips(ips) => Hit::FreshIps(ips.clone(), ttl),
            Value::Negative(err) => Hit::FreshErr(*err),
        };
        self.move_to_front(idx);
        out
    }

    /// 查过期不到一天的旧正答案（RFC 8767），只在所有服务器都没回答时调用。
    pub(crate) fn get_stale(
        &mut self,
        name: &str,
        policy: PolicyKey,
        now: Instant,
    ) -> Option<Arc<[IpAddr]>> {
        let lookup: &(dyn KeyView + '_) = &(name, policy);
        let &idx = self.map.get(lookup)?;
        let node = self.nodes.get(idx).and_then(Option::as_ref)?;
        let Value::Ips(ips) = &node.entry.value else { return None };
        let age = now.saturating_duration_since(node.entry.expires);
        if age < MAX_STALE { Some(ips.clone()) } else { None }
    }

    pub(crate) fn insert(
        &mut self,
        name: &str,
        policy: PolicyKey,
        value: Value,
        ttl: Duration,
        now: Instant,
        epoch: u64,
    ) {
        if epoch != self.generation {
            return;
        }
        let entry = Entry { value, expires: now + ttl };
        let lookup: &(dyn KeyView + '_) = &(name, policy);
        if let Some(&idx) = self.map.get(lookup) {
            if let Some(Some(node)) = self.nodes.get_mut(idx) {
                node.entry = entry;
            }
            self.move_to_front(idx);
            return;
        }
        if self.map.len() >= self.cap {
            self.evict_tail();
        }
        let key = CacheKey { name: name.into(), policy };
        let node = Node { key: key.clone(), entry, prev: None, next: None };
        let idx = if let Some(slot) = self.free.pop() {
            if let Some(cell) = self.nodes.get_mut(slot) {
                *cell = Some(node);
            }
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(Some(node));
            slot
        };
        self.map.insert(key, idx);
        self.push_front(idx);
    }

    fn detach(&mut self, idx: usize) {
        let Some((prev, next)) =
            self.nodes.get(idx).and_then(Option::as_ref).map(|n| (n.prev, n.next))
        else {
            return;
        };
        if let Some(p) = prev {
            if let Some(Some(pn)) = self.nodes.get_mut(p) {
                pn.next = next;
            }
        } else {
            self.head = next;
        }
        if let Some(n) = next {
            if let Some(Some(nn)) = self.nodes.get_mut(n) {
                nn.prev = prev;
            }
        } else {
            self.tail = prev;
        }
        if let Some(Some(node)) = self.nodes.get_mut(idx) {
            node.prev = None;
            node.next = None;
        }
    }

    fn push_front(&mut self, idx: usize) {
        let old_head = self.head;
        if let Some(Some(node)) = self.nodes.get_mut(idx) {
            node.prev = None;
            node.next = old_head;
        }
        if let Some(h) = old_head {
            if let Some(Some(hn)) = self.nodes.get_mut(h) {
                hn.prev = Some(idx);
            }
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
    }

    fn move_to_front(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        self.detach(idx);
        self.push_front(idx);
    }

    fn evict_tail(&mut self) {
        let Some(idx) = self.tail else { return };
        self.detach(idx);
        if let Some(cell) = self.nodes.get_mut(idx)
            && let Some(node) = cell.take()
        {
            self.map.remove(&node.key);
            self.free.push(idx);
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }
}
