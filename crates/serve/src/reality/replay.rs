//! REALITY 防重放表：同一个 ClientHello 随机数在时间窗内只认一次，总条目有上限。
//!
//! 管：按过期时间淘汰旧项、限制内存上界、线程安全查重登记。
//! 不管：暗号解密和时间窗核对（只有核对通过的随机数才会登记，免得外人用垃圾包把表填满）。

use std::collections::{HashSet, VecDeque};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

/// 最多记这么多条随机数（每条约几十字节，总体占内存不过几 MB）。
pub const MAX_ENTRIES: usize = 65_536;

pub struct Replay {
    window: Duration,
    max: usize,
    inner: Mutex<State>,
}

#[derive(Default)]
struct State {
    queue: VecDeque<([u8; 32], Instant)>,
    seen: HashSet<[u8; 32]>,
}

impl Replay {
    pub fn new(skew_s: u64) -> Self {
        // 一个时间戳在 `[t - skew, t + skew]` 内有效，保留 `2 * skew + 1` 秒后时间核对就会拒掉它。
        let window = Duration::from_secs(skew_s.saturating_mul(2).saturating_add(1).max(1));
        Self::with_limit(window, MAX_ENTRIES)
    }

    pub fn with_limit(window: Duration, max: usize) -> Self {
        Self { window, max: max.max(1), inner: Mutex::new(State::default()) }
    }

    /// 首次见到返回 `true` 并记下；时间窗内重复出现返回 `false`。
    pub fn check_and_insert(&self, random: [u8; 32]) -> bool {
        let now = Instant::now();
        let mut state = lock(&self.inner);
        while let Some(&(_, expires)) = state.queue.front() {
            if now < expires {
                break;
            }
            if let Some((old, _)) = state.queue.pop_front() {
                state.seen.remove(&old);
            }
        }
        if state.seen.contains(&random) {
            return false;
        }
        while state.seen.len() >= self.max {
            if let Some((old, _)) = state.queue.pop_front() {
                state.seen.remove(&old);
            }
        }
        state.seen.insert(random);
        state.queue.push_back((random, now + self.window));
        true
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rejects_replays_expires_after_window_and_caps_size() {
        tokio::time::pause();
        let replay = Replay::with_limit(Duration::from_secs(10), 2);
        assert!(replay.check_and_insert([1; 32]));
        assert!(!replay.check_and_insert([1; 32]), "时间窗内重复必须拒");
        assert!(replay.check_and_insert([2; 32]));
        // 超过上限 2 时淘汰最早一条。
        assert!(replay.check_and_insert([3; 32]));
        assert_eq!(lock(&replay.inner).seen.len(), 2);

        tokio::time::advance(Duration::from_secs(11)).await;
        assert!(replay.check_and_insert([2; 32]), "过期后允许再记");
    }
}
