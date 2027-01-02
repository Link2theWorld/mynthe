//! 手机上快满了就先让步：内存超了线会被系统直接杀掉，描述符用完了什么都开不了。
//!
//! 管：看还剩多少，说能不能再收新的连接。
//! 不管：每条线路、每条连接各用多大的缓冲（手机上一开始就给得小，见 `Dial::sparing`）。

use std::fs::File;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

use crate::hub::{Hub, MB};

/// 手机上借出去的缓冲和连接数，计划里写得再大也不超过这么多。
const BUFFERS: usize = 16;
const CONNECTIONS: usize = 2048;
/// iPhone 的隧道扩展到 50 MB 左右就被杀掉，没有警告。到这里就不收新的。
const MOST: usize = if cfg!(target_os = "ios") { 40 * MB } else { usize::MAX };

/// 计划里写的上限，手机上再压一压。
pub(crate) fn squeeze(limits: &mut model::Limits) {
    limits.buffers_mb = limits.buffers_mb.min(BUFFERS);
    limits.connections = limits.connections.min(CONNECTIONS);
}

pub(crate) struct Room {
    most: AtomicUsize,
    /// 已经在让步了，不用再做一遍、再说一遍。
    easing: AtomicBool,
    full: AtomicBool,
    /// 拿它多开一个描述符，看排到了第几号。
    probe: OnceLock<Option<File>>,
}

impl Default for Room {
    fn default() -> Self {
        let (easing, full, probe) = Default::default();
        Self { most: AtomicUsize::new(MOST), easing, full, probe }
    }
}

/// 还有多少地方。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Left {
    Plenty,
    /// 快满了：能扔的先扔掉。
    Little,
    None,
}

/// 用到八成五就开始让步。
fn left(used: usize, most: usize) -> Left {
    match used {
        _ if used >= most => Left::None,
        _ if used >= most / 20 * 17 => Left::Little,
        _ => Left::Plenty,
    }
}

impl Room {
    /// 内存最多用多少字节。
    #[cfg(test)]
    pub fn keep_under(&self, most: usize) {
        self.most.store(most, Relaxed);
    }

    /// 能不能再收一条新的。已经在用的不受影响。
    pub fn has_some(&self, hub: &Hub) -> bool {
        let most = self.most.load(Relaxed);
        let memory = if most == usize::MAX { Left::Plenty } else { left(used(), most) };
        if memory == Left::Plenty {
            self.easing.store(false, Relaxed);
        } else if !self.easing.swap(true, Relaxed) {
            ease(hub);
        }
        let why = match memory {
            Left::None => Some("内存"),
            _ if self.short_of_files() => Some("文件描述符"),
            _ => None,
        };
        match why {
            Some(why) if !self.full.swap(true, Relaxed) => {
                tracing::warn!("{why}快用完了，先不收新的连接");
            }
            None => self.full.store(false, Relaxed),
            Some(_) => {}
        }
        why.is_none()
    }

    /// 描述符用掉了四分之三。系统总是给最小的空号，所以新开一个看它是几号就知道。
    fn short_of_files(&self) -> bool {
        let Some(most) = crate::files::most() else { return false };
        let probe = self.probe.get_or_init(|| File::open("/dev/null").ok());
        let Some(probe) = probe else { return true };
        crate::files::number(probe).is_none_or(|at| at >= most / 4 * 3)
    }
}

fn used() -> usize {
    usize::try_from(system::memory()).unwrap_or(usize::MAX)
}

/// 把扔了也能再要回来的先扔掉：查过的域名、闲着的缓冲、分配器手里攒着的。
fn ease(hub: &Hub) {
    if let Some(resolver) = hub.now.get().as_ref().and_then(|now| now.resolver.as_ref()) {
        resolver.clear();
    }
    // 头一次只是数一数哪些没人用，第二次才还。
    pool::trim();
    pool::trim();
    tokio::task::spawn_blocking(system::tidy);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_gives_way_before_it_is_full() {
        let most = 40 * MB;
        assert_eq!(left(20 * MB, most), Left::Plenty);
        assert_eq!(left(35 * MB, most), Left::Little);
        assert_eq!(left(40 * MB, most), Left::None);
    }

    #[test]
    fn the_plan_cannot_ask_for_more_than_a_phone_has() {
        let mut big = model::Limits::default();
        squeeze(&mut big);
        assert_eq!((big.buffers_mb, big.connections), (BUFFERS, CONNECTIONS));
        let mut small = model::Limits { buffers_mb: 4, connections: 10 };
        squeeze(&mut small);
        assert_eq!((small.buffers_mb, small.connections), (4, 10));
    }
}
