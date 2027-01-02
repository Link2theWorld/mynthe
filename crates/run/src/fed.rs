//! 没有描述符的网卡：报文由界面一批一批交进来，我们的也一批一批叫它拿走。
//!
//! iPhone 的系统只公开了“收一批、发一批”的办法，平时用的描述符哪天拿不到了，就改走这里。
//! 不管：报文怎么变成连接（在 `stack`）。

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bytes::BytesMut;
use pool::BoxFuture;
use stack::Packets;
use system::tun::refuse_v6;
use tokio::sync::Notify;

use crate::phone::Keeper;

/// 来不及收的最多攒这么多字节，再来就丢，和真网卡一样。
const MOST: usize = 1 << 20;
const AT_ONCE: usize = 64;

pub(crate) struct Fed {
    keeper: Arc<dyn Keeper>,
    has_v6: bool,
    waiting: Mutex<Waiting>,
    /// 有东西来了，或者不用了。
    news: Notify,
}

#[derive(Default)]
struct Waiting {
    packets: VecDeque<BytesMut>,
    bytes: usize,
    closed: bool,
}

impl Fed {
    pub fn new(keeper: Arc<dyn Keeper>, has_v6: bool) -> Self {
        Self { keeper, has_v6, waiting: Mutex::default(), news: Notify::new() }
    }

    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 界面交来一批。回收下了几个，剩下的是装不下、丢掉的。
    pub fn feed<'a>(&self, packets: impl Iterator<Item = &'a [u8]>) -> usize {
        let (mut taken, mut refused) = (0, Vec::new());
        {
            let mut waiting = self.waiting();
            if waiting.closed {
                return 0;
            }
            for packet in packets {
                // 没给 IPv6 地址的，来的 IPv6 马上回绝，软件会立刻改用 IPv4。
                if !self.has_v6 && packet.first().is_some_and(|b| b >> 4 == 6) {
                    refused.extend(refuse_v6(packet));
                } else if waiting.bytes + packet.len() > MOST {
                    break;
                } else if !packet.is_empty() {
                    waiting.bytes += packet.len();
                    waiting.packets.push_back(packet.into());
                }
                taken += 1;
            }
        }
        self.news.notify_one();
        if !refused.is_empty() {
            self.keeper.send(&refused);
        }
        taken
    }
}

impl Packets for Fed {
    fn recv<'a>(&'a self, into: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            loop {
                {
                    let mut waiting = self.waiting();
                    if waiting.closed {
                        return Err(io::ErrorKind::BrokenPipe.into());
                    }
                    let some = waiting.packets.len().min(AT_ONCE);
                    into.extend(waiting.packets.drain(..some));
                    if some > 0 {
                        waiting.bytes -= into.iter().map(BytesMut::len).sum::<usize>();
                        return Ok(());
                    }
                }
                self.news.notified().await;
            }
        })
    }

    fn send<'a>(&'a self, from: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            if self.waiting().closed {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.keeper.send(from);
            from.clear();
            Ok(())
        })
    }

    fn close(&self) {
        *self.waiting() = Waiting { closed: true, ..Waiting::default() };
        self.news.notify_one();
    }
}
