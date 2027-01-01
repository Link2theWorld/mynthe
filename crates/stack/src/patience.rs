//! 一条连接等多久才算断，路通了怎么马上接上。
//!
//! 对方多久没有任何回音算断，看当时在等什么。对方停着不收（窗口是 0）不是断线：
//! 程序暂停多久都行，只要它还答应我们的探问。

use std::time::Duration;

use tokio::time::Instant;

use crate::tcp::{Phase, TcpConn};

/// 握手。
const HANDSHAKE: Duration = Duration::from_secs(10);
/// 发了数据，对方一直没有回音。短时间断网（电梯、换网）熬得过去。
const UNANSWERED: Duration = Duration::from_secs(60);
/// 对方停着不收。
const STALLED: Duration = Duration::from_secs(150);
/// 谁都不说话，隔一阵问一次也没有回音。
const IDLE: Duration = Duration::from_secs(300);
/// 谁都不说话，隔多久问一次。
const ASK: Duration = Duration::from_secs(75);
/// 程序已经走了，剩下的替它送完。这么久没有一点进展就算了。
const LEAVING: Duration = Duration::from_secs(60);

impl TcpConn {
    /// 有没有发出去、还没得到确认的东西。
    fn is_waiting(&self) -> bool {
        !self.send.is_empty() || self.send.blocked
    }

    /// 从空闲变成有东西要等，从这时候起算。
    pub(crate) fn note_waiting(&mut self, now: Instant) {
        if !self.is_waiting() {
            self.waiting_since = None;
        } else if self.waiting_since.is_none() {
            self.waiting_since = Some(now);
        }
    }

    /// 到这时候还没有回音，就算断了。
    pub(crate) fn dead_at(&self) -> Instant {
        let since = self.waiting_since.map_or(self.heard_at, |at| at.max(self.heard_at));
        if self.phase != Phase::Open {
            self.heard_at + HANDSHAKE
        } else if let Some(left) = self.left_at {
            left.max(self.moved_at) + LEAVING
        } else if self.waiting_since.is_none() {
            since + IDLE
        } else if self.send.shut {
            since + STALLED
        } else {
            since + UNANSWERED
        }
    }

    /// 谁都不说话时，什么时候该问一下对方还在不在。
    pub(crate) fn ask_at(&self) -> Option<Instant> {
        (self.phase == Phase::Open && self.waiting_since.is_none())
            .then(|| self.heard_at.max(self.asked_at) + ASK)
    }

    /// 断了一阵的路又通了。重发的间隔越拉越长，可能还要干等好几秒：马上重发。
    pub(crate) fn hurry(&mut self, now: Instant) {
        if self.is_waiting() {
            self.ask |= self.send.restart(now);
        }
    }
}
