//! 防重放：现在几点，和最近见过哪些一次性的数。
//!
//! 管：记住、到点忘掉、满了就不收新的。
//! 不管：时间差多少算过期（各协议自己定）。

use std::collections::{HashSet, VecDeque};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::time::Instant;

/// 挂钟时间（秒）：正式运行读系统时钟，测试里可绑定到暂停的 tokio 时钟。
#[derive(Clone)]
pub(crate) struct Clock {
    #[cfg(test)]
    paused: Option<(u64, Instant)>,
}

impl Clock {
    pub(crate) fn system() -> Self {
        Self {
            #[cfg(test)]
            paused: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn paused(base_unix: u64) -> Self {
        Self { paused: Some((base_unix, Instant::now())) }
    }

    pub(crate) fn unix_secs(&self) -> u64 {
        #[cfg(test)]
        if let Some((base, start)) = self.paused {
            return base.saturating_add(start.elapsed().as_secs());
        }
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
    }
}

/// 有时限、有上限的防重放表：过期才清理，表满拒新不挤旧，无需后台任务。
pub(crate) struct SaltTable {
    max: usize,
    /// 一个要记多久。
    ttl: Duration,
    inner: Mutex<SaltInner>,
}

#[derive(Default)]
struct SaltInner {
    seen: HashSet<[u8; 32]>,
    order: VecDeque<([u8; 32], Instant)>,
}

impl SaltTable {
    pub(crate) fn new(max: usize, ttl: Duration) -> Self {
        Self { max, ttl, inner: Mutex::default() }
    }

    fn lock(&self) -> MutexGuard<'_, SaltInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn normalize(salt: &[u8]) -> [u8; 32] {
        let mut key = [0u8; 32];
        let take = salt.len().min(32);
        if let (Some(dst), Some(src)) = (key.get_mut(..take), salt.get(..take)) {
            dst.copy_from_slice(src);
        }
        key
    }

    fn purge(inner: &mut SaltInner, now: Instant) {
        while let Some(&(_, expires)) = inner.order.front() {
            if now >= expires {
                if let Some((old, _)) = inner.order.pop_front() {
                    inner.seen.remove(&old);
                }
            } else {
                break;
            }
        }
    }

    /// 只读检查：看盐是不是已经在表里，不往里写。
    pub(crate) fn seen(&self, salt: &[u8], now: Instant) -> bool {
        let key = Self::normalize(salt);
        let mut inner = self.lock();
        Self::purge(&mut inner, now);
        inner.seen.contains(&key)
    }

    /// 认证通过后再登记：重复或表已满返回 `false`，表满时不挤掉未过期的旧盐。
    pub(crate) fn check_and_insert(&self, salt: &[u8], now: Instant) -> bool {
        let key = Self::normalize(salt);
        let mut inner = self.lock();
        Self::purge(&mut inner, now);
        if inner.seen.contains(&key) || inner.seen.len() >= self.max {
            return false;
        }
        inner.seen.insert(key);
        inner.order.push_back((key, now + self.ttl));
        true
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.lock().seen.len()
    }
}
