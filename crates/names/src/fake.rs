//! 假地址分配表：省内存、O(1) 反查、满上限按最久未用回收、换计划时平滑移交。
//!
//! 管：IPv4/IPv6 各自独立的假地址池、`except`/`only_these` 判定、`is_fake`/`real_name`、
//! 以及 `Kept` 的保存和继承。
//! 不管：DNS 报文拼装和外部解析。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use model::{Fake, Net};
use tokio::sync::broadcast;

use crate::watch::Asked;
use crate::{NameCheck, NameError, NamesError};

/// 假地址从哪里接着发。重启以后接着上次的往后发，旧的假地址就不会对到别的名字上。
pub trait Marks: Send + Sync {
    /// 上次发到哪里。
    fn from(&self, v6: bool) -> u32;
    /// 这次最多发到这里，先记下来。拿着锁的时候叫，要马上回来。
    fn upto(&self, v6: bool, at: u32);
}

/// 一次先记下这么多个，用到一半再记下一批。突然没了的话，最多跳过这么多。
const STEP: u32 = 256;

/// 每个地址族最多分配多少条假地址，保证槽位下标用 `u16` 即可表示，`u16::MAX` 留作空哨兵。
pub(crate) const MAX_FAKE: u16 = u16::MAX;
const NONE: u16 = u16::MAX;

/// 换计划时保留的对应表与查询订阅通道；地址段变了就作废，订阅通道一直沿用。
#[derive(Default)]
pub struct Kept {
    pub(crate) v4: Option<Arc<Mutex<Pool>>>,
    pub(crate) v6: Option<Arc<Mutex<Pool>>>,
    pub(crate) asked: Option<broadcast::Sender<Arc<Asked>>>,
}

pub(crate) struct FakeSet {
    v4_net: Net,
    v4: Arc<Mutex<Pool>>,
    v6_net: Option<Net>,
    v6: Option<Arc<Mutex<Pool>>>,
    except: Option<NameCheck>,
    only_these: bool,
}

/// 单条记录只占 24 字节，且与反向哈希表共享同一份 `Arc<str>`，不重复存域名文字。
struct Slot {
    name: Arc<str>,
    prev: u16,
    next: u16,
}

pub(crate) struct Pool {
    net: Net,
    /// 可用条数（去掉网络地址和广播地址，上限 65535）。
    cap: u16,
    /// 下标 `i` 对应从 `start` 数起的第 `i` 个地址（到头了绕回来），反查直接按偏移取数组。
    slots: Vec<Slot>,
    by_name: HashMap<Arc<str>, u16>,
    head: u16,
    tail: u16,
    /// 不能发的那几个。它们的槽位空着，名字是空的，也不排队。
    own: Vec<u16>,
    marks: Option<Arc<dyn Marks>>,
    /// 第 0 个槽位是从哪个地址开始的。
    start: u32,
    /// 新发了几个，记下过几个。
    given: u32,
    marked: u32,
}

impl FakeSet {
    pub(crate) fn build(
        spec: &Fake,
        except: Option<NameCheck>,
        own: &[IpAddr],
        marks: Option<&Arc<dyn Marks>>,
        kept: Option<Kept>,
    ) -> Result<Self, NamesError> {
        let bad = |why| NamesError { at: 0, why };
        let v4_net = Net::parse(&spec.v4).map_err(|_| bad("假地址 IPv4 段写得不对"))?;
        if !v4_net.base.is_ipv4() {
            return Err(bad("假地址 v4 必须是 IPv4 段"));
        }
        let v4_cap = usable_count(v4_net).ok_or_else(|| bad("假地址 IPv4 段太小"))?;

        let v6_net = match &spec.v6 {
            Some(text) => {
                let net = Net::parse(text).map_err(|_| bad("假地址 IPv6 段写得不对"))?;
                if !net.base.is_ipv6() {
                    return Err(bad("假地址 v6 必须是 IPv6 段"));
                }
                if usable_count(net).is_none() {
                    return Err(bad("假地址 IPv6 段太小"));
                }
                Some(net)
            }
            None => None,
        };

        let (kept_v4, kept_v6) = match kept {
            Some(k) => (k.v4, k.v6),
            None => (None, None),
        };
        let full = || bad("假地址段里除了网卡自己的地址，没有别的可用");
        let v4 = reuse_or_new(kept_v4, v4_net, v4_cap, own, marks).ok_or_else(full)?;
        let v6 = match v6_net.and_then(|net| Some((net, usable_count(net)?))) {
            Some((net, cap)) => Some(reuse_or_new(kept_v6, net, cap, own, marks).ok_or_else(full)?),
            None => None,
        };
        Ok(Self { v4_net, v4, v6_net, v6, except, only_these: spec.only_these })
    }

    /// 判断一个域名是否应当分配假地址。
    pub(crate) fn should_fake(&self, lower_name: &str) -> bool {
        let matched = self.except.as_ref().is_some_and(|check| check(lower_name));
        matched == self.only_these
    }

    pub(crate) fn is_fake(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(_) => self.v4_net.contains(ip),
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    return self.v4_net.contains(IpAddr::V4(mapped));
                }
                self.v6_net.is_some_and(|net| net.contains(ip))
            }
        }
    }

    pub(crate) fn assign_v4(&self, lower_name: &str) -> Ipv4Addr {
        let mut pool = lock_pool(&self.v4);
        match pool.assign(lower_name) {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
        }
    }

    pub(crate) fn assign_v6(&self, lower_name: &str) -> Option<Ipv6Addr> {
        let pool = self.v6.as_ref()?;
        let mut guard = lock_pool(pool);
        match guard.assign(lower_name) {
            IpAddr::V6(ip) => Some(ip),
            IpAddr::V4(_) => None,
        }
    }

    pub(crate) fn real_name(&self, ip: IpAddr) -> Result<Arc<str>, NameError> {
        match ip {
            IpAddr::V4(_) if self.v4_net.contains(ip) => {
                lock_pool(&self.v4).lookup(ip).ok_or(NameError::UnknownFake)
            }
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    let ip4 = IpAddr::V4(mapped);
                    if self.v4_net.contains(ip4) {
                        return lock_pool(&self.v4).lookup(ip4).ok_or(NameError::UnknownFake);
                    }
                }
                if let (Some(net), Some(pool)) = (self.v6_net, &self.v6)
                    && net.contains(ip)
                {
                    return lock_pool(pool).lookup(ip).ok_or(NameError::UnknownFake);
                }
                Err(NameError::UnknownFake)
            }
            IpAddr::V4(_) => Err(NameError::UnknownFake),
        }
    }

    pub(crate) fn avoid(&self, own: &[IpAddr]) {
        for pool in [Some(&self.v4), self.v6.as_ref()].into_iter().flatten() {
            lock_pool(pool).avoid(own);
        }
    }

    pub(crate) fn keep(&self) -> Kept {
        Kept { v4: Some(self.v4.clone()), v6: self.v6.clone(), asked: None }
    }

    #[cfg(test)]
    pub(crate) fn v4_memory_bytes(&self) -> usize {
        lock_pool(&self.v4).memory_bytes()
    }
}

/// 段没变就接着用原来的。除了 `own` 一个都不剩时是空的。
fn reuse_or_new(
    prev: Option<Arc<Mutex<Pool>>>,
    net: Net,
    cap: u16,
    own: &[IpAddr],
    marks: Option<&Arc<dyn Marks>>,
) -> Option<Arc<Mutex<Pool>>> {
    let pool = prev.filter(|pool| lock_pool(pool).net == net);
    let pool = pool.unwrap_or_else(|| Arc::new(Mutex::new(Pool::new(net, cap, marks.cloned()))));
    let some = lock_pool(&pool).avoid(own);
    some.then_some(pool)
}

fn lock_pool(m: &Mutex<Pool>) -> MutexGuard<'_, Pool> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// 算一段 CIDR 里去掉网络地址和广播地址后可用的个数，上限 65535。
fn usable_count(net: Net) -> Option<u16> {
    let usable = match net.base {
        IpAddr::V4(_) => {
            let host_bits = 32u32.checked_sub(u32::from(net.bits))?;
            let total = 1u64.checked_shl(host_bits)?;
            total.saturating_sub(2).min(u64::from(MAX_FAKE)) as u16
        }
        IpAddr::V6(_) => {
            let host_bits = 128u32.checked_sub(u32::from(net.bits))?;
            if host_bits >= 17 {
                MAX_FAKE
            } else {
                let total = 1u32 << host_bits;
                total.saturating_sub(2).min(u32::from(MAX_FAKE)) as u16
            }
        }
    };
    (usable > 0).then_some(usable)
}

impl Pool {
    fn new(net: Net, cap: u16, marks: Option<Arc<dyn Marks>>) -> Self {
        let (slots, by_name, own) = (Vec::new(), HashMap::new(), Vec::new());
        let from = marks.as_ref().map_or(0, |m| m.from(net.base.is_ipv6()));
        let start = from % u32::from(cap).max(1);
        let (given, marked) = (0, 0);
        Self { net, cap, slots, by_name, head: NONE, tail: NONE, own, marks, start, given, marked }
    }

    /// 又要新发一个。
    fn count(&mut self) {
        self.given = self.given.saturating_add(1);
        if let Some(marks) = &self.marks
            && self.marked.saturating_sub(self.given) < STEP / 2
        {
            self.marked = self.given.saturating_add(STEP);
            marks.upto(self.net.base.is_ipv6(), self.start.wrapping_add(self.marked));
        }
    }

    /// 以后不发这几个，已经发出去的收回来。回还有没有别的可发。
    fn avoid(&mut self, own: &[IpAddr]) -> bool {
        let mut own: Vec<u16> = own.iter().filter_map(|ip| self.idx_of(*ip)).collect();
        own.sort_unstable();
        own.dedup();
        for &idx in &own {
            let Some(slot) = self.slots.get_mut(usize::from(idx)) else { continue };
            let name = std::mem::take(&mut slot.name);
            if !name.is_empty() {
                self.by_name.remove(&name);
                self.unlink(idx);
            }
        }
        self.own = own;
        self.own.len() < usize::from(self.cap)
    }

    fn ip_at(&self, idx: u16) -> IpAddr {
        // 加 1，永远跳过偏移 0（网络地址）且不超过 cap（避开广播地址）。
        let offset = (u32::from(idx) + self.start) % u32::from(self.cap) + 1;
        match self.net.base {
            IpAddr::V4(base) => IpAddr::V4(Ipv4Addr::from(u32::from(base).wrapping_add(offset))),
            IpAddr::V6(base) => {
                IpAddr::V6(Ipv6Addr::from(u128::from(base).wrapping_add(u128::from(offset))))
            }
        }
    }

    fn idx_of(&self, ip: IpAddr) -> Option<u16> {
        let diff: u128 = match (self.net.base, ip) {
            (IpAddr::V4(base), IpAddr::V4(addr)) => {
                u128::from(u32::from(addr).checked_sub(u32::from(base))?)
            }
            (IpAddr::V6(base), IpAddr::V6(addr)) => {
                u128::from(addr).checked_sub(u128::from(base))?
            }
            _ => return None,
        };
        if diff == 0 || diff > u128::from(self.cap) {
            return None;
        }
        let (at, cap) = (u32::try_from(diff - 1).ok()?, u32::from(self.cap));
        u16::try_from((at + cap - self.start) % cap).ok()
    }

    fn assign(&mut self, lower_name: &str) -> IpAddr {
        if let Some(&idx) = self.by_name.get(lower_name) {
            self.move_to_front(idx);
            return self.ip_at(idx);
        }
        let name: Arc<str> = Arc::from(lower_name);
        self.count();
        while self.slots.len() < usize::from(self.cap)
            && self.own.iter().any(|&own| usize::from(own) == self.slots.len())
        {
            self.slots.push(Slot { name: Arc::default(), prev: NONE, next: NONE });
        }
        if self.slots.len() < usize::from(self.cap) {
            let idx = u16::try_from(self.slots.len()).unwrap_or(0);
            self.slots.push(Slot { name: name.clone(), prev: NONE, next: NONE });
            self.by_name.insert(name, idx);
            self.push_front(idx);
            return self.ip_at(idx);
        }
        // 池满：回收最久没用的尾部槽位。
        let idx = self.tail;
        if let Some(slot) = self.slots.get_mut(usize::from(idx)) {
            let old = std::mem::replace(&mut slot.name, name.clone());
            self.by_name.remove(&old);
            self.by_name.insert(name, idx);
            self.move_to_front(idx);
        }
        self.ip_at(idx)
    }

    fn lookup(&mut self, ip: IpAddr) -> Option<Arc<str>> {
        let idx = self.idx_of(ip)?;
        let name = self.slots.get(usize::from(idx))?.name.clone();
        if name.is_empty() {
            return None;
        }
        self.move_to_front(idx);
        Some(name)
    }

    fn push_front(&mut self, idx: u16) {
        let old = self.head;
        if let Some(slot) = self.slots.get_mut(usize::from(idx)) {
            slot.prev = NONE;
            slot.next = old;
        }
        if old != NONE {
            if let Some(h) = self.slots.get_mut(usize::from(old)) {
                h.prev = idx;
            }
        } else {
            self.tail = idx;
        }
        self.head = idx;
    }

    fn move_to_front(&mut self, idx: u16) {
        if self.head != idx {
            self.unlink(idx);
            self.push_front(idx);
        }
    }

    fn unlink(&mut self, idx: u16) {
        let Some((prev, next)) = self.slots.get(usize::from(idx)).map(|s| (s.prev, s.next)) else {
            return;
        };
        if prev != NONE {
            if let Some(p) = self.slots.get_mut(usize::from(prev)) {
                p.next = next;
            }
        } else {
            self.head = next;
        }
        if next != NONE {
            if let Some(n) = self.slots.get_mut(usize::from(next)) {
                n.prev = prev;
            }
        } else {
            self.tail = prev;
        }
    }

    /// 估算本池实际占用内存（结构体、槽位数组、哈希表桶与每条 `Arc<str>` 堆块）。
    #[cfg(test)]
    fn memory_bytes(&self) -> usize {
        let slot_vec = self.slots.capacity() * std::mem::size_of::<Slot>();
        // std HashMap (hashbrown) 桶数 = (cap * 8 / 7).next_power_of_two()，每桶含 KV 与 1 字节控制位。
        let buckets = if self.by_name.capacity() == 0 {
            0
        } else {
            (self.by_name.capacity() * 8 / 7).max(4).next_power_of_two()
        };
        let map_table = buckets * (std::mem::size_of::<(Arc<str>, u16)>() + 1);
        let strings: usize = self
            .slots
            .iter()
            .map(|s| {
                // ArcInner = 2 个 AtomicUsize + 字符串字节，按 8 字节对齐。
                let raw = 2 * std::mem::size_of::<usize>() + s.name.len();
                (raw + 7) & !7
            })
            .sum();
        std::mem::size_of::<Self>() + slot_vec + map_table + strings
    }
}
