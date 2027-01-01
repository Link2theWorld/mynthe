//! HY2 服务端的 UDP 数据报：按会话分流、分片拆包与受限拼包，底层走 QUIC 数据报。
//!
//! 管：每个 UDP 会话对应一份 `Guests::seat` 与一个 `Datagrams` 通道，限制拼一半的包数量与总内存。
//! 不管：QUIC 连接建立、目标 UDP 套接字收发（由 `run` 负责）。

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use line::parts::hy2::wire::Packet;
use line::{BoxFuture, Datagrams, LineError};
use model::Dest;
use quinn::{Connection, SendDatagramError};
use tokio::sync::mpsc;

use crate::guests::Guests;
use crate::{Arrival, Inbox};

type Arrived = (Dest, Bytes);

/// 单个会话来不及取走的完整包最多排这么多个，满了按 UDP 语义丢弃。
const QUEUE: usize = 256;
/// 单条 QUIC 连接上最多同时维护多少个 UDP 会话。
const MAX_SESSIONS: usize = 1024;
/// 单个会话最多保留多少个没拼齐的包。
const MAX_PENDING_PIECES: usize = 4;
/// 整条 QUIC 连接上所有没拼齐的分片合计最多占多少字节，防恶意半包占满内存。
const MAX_PENDING_BYTES: usize = 256 << 10;
/// 单个拼回来的 UDP 载荷上限（IPv4/IPv6 标准 UDP 载荷最大 65535 字节）。
const MAX_REASSEMBLED: usize = 65_535;
/// 没拼齐的包最多等这么久。
const PATIENCE: Duration = Duration::from_secs(5);

/// 一条已登录 HY2 连接上的全部 UDP 会话表。
#[derive(Default)]
pub struct ServerSessions(Mutex<Table>);

#[derive(Default)]
struct Table {
    closed: bool,
    pending_bytes: usize,
    open: HashMap<u32, Entry>,
}

struct Entry {
    to: mpsc::Sender<Arrived>,
    pieces: Pieces,
}

impl ServerSessions {
    fn lock(&self) -> MutexGuard<'_, Table> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn leave(&self, session: u32) {
        let mut table = self.lock();
        if let Some(entry) = table.open.remove(&session) {
            table.pending_bytes = table.pending_bytes.saturating_sub(entry.pieces.total_bytes);
        }
    }

    pub fn close(&self) {
        let mut table = self.lock();
        table.closed = true;
        table.open.clear();
        table.pending_bytes = 0;
    }

    /// 收到一个 QUIC 数据报：拆解并交给对应会话；新会话按 `guests.seat` 占位置后交到 `inbox`。
    pub async fn receive(
        self: &Arc<Self>,
        raw: Bytes,
        quic: &Connection,
        user: usize,
        from: SocketAddr,
        guests: &Guests,
        inbox: &Inbox,
    ) {
        let Some(packet) = Packet::read(&raw) else { return };
        if packet.parts == 0 || packet.part >= packet.parts {
            return;
        }
        let Ok(addr_str) = std::str::from_utf8(packet.address) else { return };
        let Ok(dest) = Dest::parse(addr_str) else { return };

        let need_new = {
            let mut guard = self.lock();
            let table = &mut *guard;
            if table.closed {
                return;
            }
            if let Some(entry) = table.open.get_mut(&packet.session) {
                if let Some(whole) = entry.pieces.add(&packet, dest, &raw, &mut table.pending_bytes)
                {
                    let _ = entry.to.try_send(whole);
                }
                return;
            }
            table.open.len() < MAX_SESSIONS
        };
        if !need_new {
            return;
        }

        let Some(seat) = guests.seat(user) else { return };
        let (to, rx) = mpsc::channel(QUEUE);
        let mut pieces = Pieces::default();
        let inserted = {
            let mut guard = self.lock();
            let table = &mut *guard;
            if table.closed || table.open.len() >= MAX_SESSIONS {
                false
            } else if let Some(entry) = table.open.get_mut(&packet.session) {
                if let Some(whole) = entry.pieces.add(&packet, dest, &raw, &mut table.pending_bytes)
                {
                    let _ = entry.to.try_send(whole);
                }
                false
            } else {
                if let Some(whole) = pieces.add(&packet, dest, &raw, &mut table.pending_bytes) {
                    let _ = to.try_send(whole);
                }
                table.open.insert(packet.session, Entry { to, pieces });
                true
            }
        };
        if !inserted {
            return;
        }
        let channel: Arc<dyn Datagrams> = Arc::new(HyServerDatagrams {
            session: packet.session,
            quic: quic.clone(),
            sessions: self.clone(),
            arrived: tokio::sync::Mutex::new(rx),
            count: AtomicU16::new(1),
        });
        if inbox.send(Arrival::Datagrams { seat, from, channel }).await.is_err() {
            self.leave(packet.session);
        }
    }
}

/// 单个会话内还没拼齐的分片队列。
#[derive(Default)]
struct Pieces {
    queue: VecDeque<Piece>,
    total_bytes: usize,
}

struct Piece {
    id: u16,
    dest: Dest,
    born: Instant,
    parts: Vec<Option<Bytes>>,
    bytes: usize,
}

impl Pieces {
    fn expire(&mut self, global: &mut usize) {
        while let Some(front) = self.queue.front() {
            if front.born.elapsed() >= PATIENCE {
                if let Some(old) = self.queue.pop_front() {
                    self.total_bytes = self.total_bytes.saturating_sub(old.bytes);
                    *global = global.saturating_sub(old.bytes);
                }
            } else {
                break;
            }
        }
    }

    fn evict_one(&mut self, global: &mut usize) {
        if let Some(old) = self.queue.pop_front() {
            self.total_bytes = self.total_bytes.saturating_sub(old.bytes);
            *global = global.saturating_sub(old.bytes);
        }
    }

    /// 放进一片；拼齐时返回完整包，超限时丢弃而不撑爆内存。
    fn add(
        &mut self,
        packet: &Packet<'_>,
        dest: Dest,
        raw: &Bytes,
        global: &mut usize,
    ) -> Option<Arrived> {
        let data = raw.slice_ref(packet.data);
        if packet.parts == 1 {
            return (data.len() <= MAX_REASSEMBLED).then_some((dest, data));
        }
        self.expire(global);
        let parts_len = usize::from(packet.parts);
        let part_idx = usize::from(packet.part);
        let same = |p: &Piece| p.id == packet.id && p.parts.len() == parts_len && p.dest == dest;
        let at = match self.queue.iter().position(same) {
            Some(at) => at,
            None => {
                if self.queue.len() >= MAX_PENDING_PIECES {
                    self.evict_one(global);
                }
                self.queue.push_back(Piece {
                    id: packet.id,
                    dest,
                    born: Instant::now(),
                    parts: vec![None; parts_len],
                    bytes: 0,
                });
                self.queue.len() - 1
            }
        };
        let piece = self.queue.get_mut(at)?;
        let prev = piece.parts.get(part_idx).and_then(|s| s.as_ref()).map_or(0, Bytes::len);
        let new_piece_bytes = piece.bytes.saturating_sub(prev).saturating_add(data.len());
        let new_global = global.saturating_sub(prev).saturating_add(data.len());
        if new_piece_bytes > MAX_REASSEMBLED || new_global > MAX_PENDING_BYTES {
            return None;
        }
        let slot = piece.parts.get_mut(part_idx)?;
        *slot = Some(data);
        piece.bytes = new_piece_bytes;
        self.total_bytes = self
            .total_bytes
            .saturating_sub(prev)
            .saturating_add(slot.as_ref().map_or(0, Bytes::len));
        *global = new_global;

        if piece.parts.iter().any(Option::is_none) {
            return None;
        }
        let done = self.queue.remove(at)?;
        self.total_bytes = self.total_bytes.saturating_sub(done.bytes);
        *global = global.saturating_sub(done.bytes);
        let mut whole = Vec::with_capacity(done.bytes);
        for chunk in done.parts.into_iter().flatten() {
            whole.extend_from_slice(&chunk);
        }
        Some((done.dest, whole.into()))
    }
}

struct HyServerDatagrams {
    session: u32,
    quic: Connection,
    sessions: Arc<ServerSessions>,
    arrived: tokio::sync::Mutex<mpsc::Receiver<Arrived>>,
    count: AtomicU16,
}

impl HyServerDatagrams {
    fn next_id(&self) -> u16 {
        loop {
            let id = self.count.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    fn send_now(&self, from: &Dest, data: &[u8]) -> Result<(), LineError> {
        let addr_text = from.to_string();
        let address = addr_text.as_bytes();
        let most = self.quic.max_datagram_size().unwrap_or(0);
        let overhead = Packet::overhead(address);
        if data.is_empty() {
            if overhead > most {
                return Ok(());
            }
            let pkt = Packet { session: self.session, id: 0, part: 0, parts: 1, address, data };
            return send_one(&self.quic, pkt);
        }
        let Some(room) = most.checked_sub(overhead).filter(|r| *r > 0) else {
            return Ok(());
        };
        let Ok(parts) = u8::try_from(data.len().div_ceil(room)) else {
            return Ok(());
        };
        let id = if parts > 1 { self.next_id() } else { 0 };
        for (part, slice) in (0..parts).zip(data.chunks(room)) {
            let pkt = Packet { session: self.session, id, part, parts, address, data: slice };
            send_one(&self.quic, pkt)?;
        }
        Ok(())
    }
}

fn send_one(quic: &Connection, pkt: Packet<'_>) -> Result<(), LineError> {
    match quic.send_datagram(pkt.write().into()) {
        Err(SendDatagramError::ConnectionLost(_)) => Err(LineError::Closed),
        _ => Ok(()),
    }
}

impl Datagrams for HyServerDatagrams {
    fn send<'a>(&'a self, to: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(async move { self.send_now(to, &data) })
    }

    fn recv(&self) -> BoxFuture<'_, Result<Arrived, LineError>> {
        Box::pin(async move { self.arrived.lock().await.recv().await.ok_or(LineError::Closed) })
    }
}

impl Drop for HyServerDatagrams {
    fn drop(&mut self) {
        self.sessions.leave(self.session);
    }
}

pub fn fuzz(data: &[u8]) {
    let Some((size, body)) = data.split_first() else { return };
    let mut pieces = Pieces::default();
    let mut global = 0usize;
    for raw in body.chunks(usize::from(*size).max(1)) {
        let raw = Bytes::copy_from_slice(raw);
        if let Some(pkt) = Packet::read(&raw)
            && pkt.parts > 0
            && pkt.part < pkt.parts
            && let Ok(text) = std::str::from_utf8(pkt.address)
            && let Ok(dest) = Dest::parse(text)
        {
            let _ = pieces.add(&pkt, dest, &raw, &mut global);
            debug_assert_eq!(global, pieces.total_bytes);
            debug_assert!(global <= MAX_PENDING_BYTES);
        }
    }
}
