//! 大家共用的缓冲。
//!
//! 管：借出和收回固定大小的缓冲，数清楚借出去多少，闲置的定期还给系统。
//! 不管：缓冲里装什么。
//!
//! 用法上的约定：**没有数据在传的连接不许攥着缓冲。** 每次轮询时借，等不到数据就还回来。
//! 一千条空闲连接因此不占缓冲，这是“每条空闲连接不超过 16 KB”的前提。

mod flow;
pub mod steps;
mod wire;

use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard, PoisonError};

pub use flow::{Bare, BoxFuture, Duplex, Stream};
pub use wire::Wire;

/// 一次能装下几条最大的 TLS 记录（RFC 8446 第 5.2 节：密文最长 16384 + 256，另加 5 字节头）。
pub const LARGE: usize = 4 * RECORD;
/// 刚好装下一条最大的 TLS 记录。
pub const RECORD: usize = 16384 + 256 + 5;

static LARGE_SHELF: Shelf = Shelf::new(LARGE, 64);
static RECORD_SHELF: Shelf = Shelf::new(RECORD, 128);

struct Shelf {
    size: usize,
    /// 最多留多少块闲着的，多出来的直接还给系统。
    keep: usize,
    free: Mutex<Free>,
    lent: AtomicUsize,
}

struct Free {
    blocks: Vec<Box<[u8]>>,
    /// 上次整理以来，闲着的最少有几块。这几块一直没人用，可以还掉。
    unused: usize,
}

impl Shelf {
    const fn new(size: usize, keep: usize) -> Self {
        let free = Mutex::new(Free { blocks: Vec::new(), unused: 0 });
        Self { size, keep, free, lent: AtomicUsize::new(0) }
    }

    fn lock(&self) -> MutexGuard<'_, Free> {
        // 持锁的几行不会崩溃；万一别处崩溃过，里面的数据也仍然完整。
        self.free.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn take(&'static self) -> Buf {
        self.lent.fetch_add(1, Relaxed);
        let mut free = self.lock();
        let block = free.blocks.pop();
        free.unused = free.unused.min(free.blocks.len());
        drop(free);
        Buf { block: block.unwrap_or_else(|| vec![0; self.size].into()), home: self }
    }

    fn put(&self, block: Box<[u8]>) {
        self.lent.fetch_sub(1, Relaxed);
        let mut free = self.lock();
        if free.blocks.len() < self.keep {
            free.blocks.push(block);
        }
    }

    /// 还掉了几块。
    fn trim(&self) -> usize {
        let mut free = self.lock();
        let left = free.blocks.len().saturating_sub(free.unused);
        let old = free.blocks.split_off(left);
        free.blocks.shrink_to(left);
        free.unused = left;
        drop(free);
        old.len()
    }
}

/// 借来的一块缓冲，丢掉就自动归还。
///
/// 里面可能留着上一位用户的数据，只许读自己写过的部分。
pub struct Buf {
    block: Box<[u8]>,
    home: &'static Shelf,
}

impl Buf {
    pub fn large() -> Self {
        LARGE_SHELF.take()
    }

    pub fn record() -> Self {
        RECORD_SHELF.take()
    }
}

impl Deref for Buf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.block
    }
}

impl DerefMut for Buf {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.block
    }
}

impl Drop for Buf {
    fn drop(&mut self) {
        self.home.put(std::mem::take(&mut self.block));
    }
}

/// 现在借出去的字节数，用来判断要不要拒绝新连接。
pub fn lent() -> usize {
    [&LARGE_SHELF, &RECORD_SHELF].iter().map(|s| s.lent.load(Relaxed) * s.size).sum()
}

/// 把上次整理以来一直没人用的缓冲还掉，回还了几块。由 `run` 定时调用。
pub fn trim() -> usize {
    LARGE_SHELF.trim() + RECORD_SHELF.trim()
}

/// 一段在缓冲里还没用完的数据：`start..end`。空了就自动把缓冲还掉。
#[derive(Default)]
pub struct Held {
    buf: Option<Buf>,
    start: usize,
    end: usize,
}

impl Held {
    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }

    pub fn len(&self) -> usize {
        self.end - self.start
    }

    pub fn data(&self) -> &[u8] {
        self.buf.as_ref().and_then(|b| b.get(self.start..self.end)).unwrap_or(&[])
    }

    pub fn data_mut(&mut self) -> &mut [u8] {
        self.buf.as_mut().and_then(|b| b.get_mut(self.start..self.end)).unwrap_or(&mut [])
    }

    /// 前面用掉了 `n` 个字节。
    pub fn eat(&mut self, n: usize) {
        self.start = (self.start + n).min(self.end);
        self.release_if_empty();
    }

    /// 后面的空位，没有缓冲就先借一块。放进数据后要调用 `fill`。
    pub fn room(&mut self) -> &mut [u8] {
        let end = self.end;
        let buf = self.buf.get_or_insert_with(Buf::large);
        buf.get_mut(end..).unwrap_or(&mut [])
    }

    pub fn fill(&mut self, n: usize) {
        self.end = (self.end + n).min(LARGE);
    }

    /// 把剩下的数据挪到最前面，腾出后面的空位。
    pub fn compact(&mut self) {
        if self.start > 0 {
            if let Some(buf) = &mut self.buf {
                buf.copy_within(self.start..self.end, 0);
            }
            self.end -= self.start;
            self.start = 0;
        }
    }

    pub fn release_if_empty(&mut self) {
        if self.is_empty() {
            *self = Self::default();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_come_back_and_get_trimmed() {
        // 用一个单独的架子，免得和别的测试互相影响。
        static SHELF: Shelf = Shelf::new(8, 2);
        let (a, b, c) = (SHELF.take(), SHELF.take(), SHELF.take());
        assert_eq!(SHELF.lent.load(Relaxed), 3);
        drop((a, b, c));
        assert_eq!(SHELF.lent.load(Relaxed), 0);
        assert_eq!(SHELF.lock().blocks.len(), 2, "多出来的一块直接还给系统");
        SHELF.trim();
        drop(SHELF.take());
        SHELF.trim();
        assert_eq!(SHELF.lock().blocks.len(), 1, "一直没用到的那块要还掉");
        SHELF.trim();
        assert_eq!(SHELF.lock().blocks.len(), 0);
    }

    #[test]
    fn held_gives_the_block_back_when_empty() {
        let mut held = Held::default();
        assert!(held.buf.is_none());
        held.room()[..3].copy_from_slice(b"abc");
        held.fill(3);
        held.eat(1);
        assert_eq!(held.data(), b"bc");
        held.compact();
        assert_eq!((held.start, held.data()), (0, &b"bc"[..]));
        held.eat(9);
        assert!(held.buf.is_none());
    }
}
