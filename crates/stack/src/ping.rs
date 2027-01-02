//! `ping`：ICMP 回显（RFC 792、RFC 4443 第 4 节）。
//!
//! 管：认出问的和答的，拼好报文，问我们自己的马上回，自己问出去的等回音。
//! 不管：问别人的该不该回、什么时候回（在 `run`）。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use bytes::{Bytes, BytesMut};
use tokio::sync::oneshot;

use crate::engine::random_seed;
use crate::packet::{
    DEFAULT_TTL, IpHead, PROTO_ICMPV4, PROTO_ICMPV6, checksum_add, checksum_finish,
    emit_ipv4_payload, emit_ipv6_payload, pseudo_sum, read_u16, verify_transport_checksum,
    write_u16,
};
use crate::udp::UdpShared;
use crate::{Ask, Ping, Pong, StackInner};

/// 回显头长。
const HEAD: usize = 8;
/// 最多同时等几个回音。
const WAITING: usize = 1024;

/// 一个问或者一个答。
pub struct Echo<'a> {
    pub asks: bool,
    pub id: u16,
    pub seq: u16,
    pub data: &'a [u8],
}

impl<'a> Echo<'a> {
    pub fn parse(head: &IpHead, body: &'a [u8]) -> Option<Self> {
        let (right, asks) = match (head.proto, head.dst) {
            (PROTO_ICMPV4, IpAddr::V4(_)) => (checksum_finish(checksum_add(0, body)) == 0, 8),
            (PROTO_ICMPV6, IpAddr::V6(_)) => {
                (verify_transport_checksum(head.src, head.dst, PROTO_ICMPV6, body), 128)
            }
            _ => return None,
        };
        let [kind, 0, ..] = *body else { return None };
        let answers = if asks == 8 { 0 } else { 129 };
        if !right || (kind != asks && kind != answers) {
            return None;
        }
        let (id, seq) = (read_u16(body, 4)?, read_u16(body, 6)?);
        Some(Self { asks: kind == asks, id, seq, data: body.get(HEAD..)? })
    }

    /// IP 头后面的部分，校验和还空着。
    fn body(&self, v6: bool) -> Vec<u8> {
        let kind = match (v6, self.asks) {
            (false, true) => 8,
            (false, false) => 0,
            (true, true) => 128,
            (true, false) => 129,
        };
        let mut body = Vec::with_capacity(HEAD + self.data.len());
        body.extend_from_slice(&[kind, 0, 0, 0]);
        body.extend_from_slice(&self.id.to_be_bytes());
        body.extend_from_slice(&self.seq.to_be_bytes());
        body.extend_from_slice(self.data);
        body
    }

    /// 拼成一个或几个 IP 报文。
    pub fn build(
        &self,
        from: IpAddr,
        to: IpAddr,
        mtu: usize,
        packet: u16,
        out: &mut Vec<BytesMut>,
    ) -> bool {
        let mut body = self.body(from.is_ipv6());
        let start = match (from, to) {
            (IpAddr::V4(_), IpAddr::V4(_)) => 0,
            _ => match pseudo_sum(from, to, PROTO_ICMPV6, body.len()) {
                Some(sum) => sum,
                None => return false,
            },
        };
        let sum = checksum_finish(checksum_add(start, &body));
        write_u16(&mut body, 2, sum);
        match (from, to) {
            (IpAddr::V4(from), IpAddr::V4(to)) => {
                let mut packet = packet;
                emit_ipv4_payload(from, to, PROTO_ICMPV4, &body, mtu, &mut packet, out)
            }
            (IpAddr::V6(from), IpAddr::V6(to)) => {
                // 前一半每次都不一样，别人猜不到下一个。
                let packet = (random_seed() as u32) << 16 | u32::from(packet);
                emit_ipv6_payload((from, to), PROTO_ICMPV6, &body, mtu, packet, out)
            }
            _ => false,
        }
    }
}

/// 拼好一个问，交给系统去发。
pub fn message(v6: bool, id: u16, ask: &Ask) -> Vec<u8> {
    by_system(v6, &Echo { asks: true, id, seq: ask.seq, data: &ask.data })
}

/// 拼好一个答，交给系统去发。
pub fn reply(v6: bool, id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    by_system(v6, &Echo { asks: false, id, seq, data })
}

/// IPv6 的校验和要看从哪里出去，由系统填。
fn by_system(v6: bool, echo: &Echo<'_>) -> Vec<u8> {
    let mut body = echo.body(v6);
    if !v6 {
        let sum = checksum_finish(checksum_add(0, &body));
        write_u16(&mut body, 2, sum);
    }
    body
}

/// 认出系统交来的一个问，`body` 是 IP 头后面的部分。给出编号和问的什么。
pub fn asked(from: IpAddr, to: IpAddr, hops: u8, body: &[u8]) -> Option<(u16, Ask)> {
    let proto = if to.is_ipv6() { PROTO_ICMPV6 } else { PROTO_ICMPV4 };
    let total_len = body.len();
    let head = IpHead { src: from, dst: to, proto, hops, header_len: 0, total_len };
    let echo = Echo::parse(&head, body).filter(|echo| echo.asks)?;
    Some((echo.id, Ask { hops, seq: echo.seq, data: Bytes::copy_from_slice(echo.data) }))
}

/// 来了一个 ICMP 报文。问我们自己的马上回，答我们的交给等着的，问别人的拿出来。
pub fn take(udp: &UdpShared, head: &IpHead, body: &[u8], owner: &Weak<StackInner>) -> Option<Ping> {
    let echo = Echo::parse(head, body)?;
    let ours = udp.owns(head.dst);
    if !echo.asks {
        if ours {
            udp.pings.hear(head, &echo);
        }
        return None;
    }
    if ours {
        udp.send_echo(head.dst, head.src, DEFAULT_TTL, &Echo { asks: false, ..echo });
        return None;
    }
    let ask = Ask { hops: head.hops, seq: echo.seq, data: Bytes::copy_from_slice(echo.data) };
    Some(Ping { from: head.src, to: head.dst, ask, id: echo.id, owner: owner.clone() })
}

/// 问出去还没回音的，按我们挑的编号记。
#[derive(Default, Clone)]
pub struct Pings(Arc<Mutex<HashMap<u16, Asked>>>);

struct Asked {
    who: IpAddr,
    seq: u16,
    tell: oneshot::Sender<Pong>,
}

/// 等一个回音。丢掉就不等了。
pub struct Waiting {
    pub id: u16,
    answer: oneshot::Receiver<Pong>,
    home: Pings,
}

impl Pings {
    fn lock(&self) -> MutexGuard<'_, HashMap<u16, Asked>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 准备问 `who`。同时在等的太多就不问。
    pub fn wait(&self, who: IpAddr, seq: u16) -> Option<Waiting> {
        let mut all = self.lock();
        if all.len() >= WAITING {
            return None;
        }
        let mut id = random_seed() as u16;
        while all.contains_key(&id) {
            id = id.wrapping_add(1);
        }
        let (tell, answer) = oneshot::channel();
        all.insert(id, Asked { who, seq, tell });
        Some(Waiting { id, answer, home: self.clone() })
    }

    fn hear(&self, head: &IpHead, echo: &Echo<'_>) {
        let mut all = self.lock();
        if all.get(&echo.id).is_some_and(|a| a.who == head.src && a.seq == echo.seq)
            && let Some(asked) = all.remove(&echo.id)
        {
            let data = Bytes::copy_from_slice(echo.data);
            let _ = asked.tell.send(Pong { hops: Some(head.hops), data });
        }
    }

    pub fn clear(&self) {
        self.lock().clear();
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.lock().len()
    }
}

impl Waiting {
    /// 网络栈停了就是空的。
    pub async fn answer(mut self) -> Option<Pong> {
        (&mut self.answer).await.ok()
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.answer.close();
        // 有了回音的早就拿掉了，编号可能已经给了下一个，那个还在等，不能动它。
        let mut all = self.home.lock();
        if all.get(&self.id).is_some_and(|a| a.tell.is_closed()) {
            all.remove(&self.id);
        }
    }
}
