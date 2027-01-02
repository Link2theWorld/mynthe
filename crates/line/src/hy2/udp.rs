//! 数据报：装在 QUIC 的数据报里，不重发。太大的拆成几片，收的时候拼回来。

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use model::Dest;
use quinn::SendDatagramError;
use tokio::sync::mpsc;

use super::wire::Packet;
use crate::quic::Conn;
use crate::{BoxFuture, Datagrams, LineError};

type Arrived = (Dest, Bytes);

/// 程序来不及收的最多排这么多个，再来就丢掉。
const QUEUE: usize = 256;
/// 没拼齐的包最多留这么几个、这么久。
const PIECES: usize = 4;
const PATIENCE: Duration = Duration::from_secs(5);

/// 一条底层连接上的所有数据报通道，按编号分。
#[derive(Default)]
pub struct Sessions(Mutex<Table>);

#[derive(Default)]
struct Table {
    last: u32,
    closed: bool,
    open: HashMap<u32, Session>,
}

struct Session {
    to: mpsc::Sender<Arrived>,
    pieces: Pieces,
}

impl Sessions {
    fn lock(&self) -> MutexGuard<'_, Table> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn join(&self) -> Result<(u32, mpsc::Receiver<Arrived>), LineError> {
        let mut table = self.lock();
        if table.closed {
            return Err(LineError::Closed);
        }
        table.last = table.last.wrapping_add(1);
        while table.open.contains_key(&table.last) {
            table.last = table.last.wrapping_add(1);
        }
        let (id, (to, from)) = (table.last, mpsc::channel(QUEUE));
        table.open.insert(id, Session { to, pieces: Pieces::default() });
        Ok((id, from))
    }

    fn leave(&self, id: u32) {
        self.lock().open.remove(&id);
    }

    /// 读不懂的、不知道给谁的、排不下的都丢掉。
    pub fn deliver(&self, raw: &Bytes) {
        let Some(packet) = Packet::read(raw) else { return };
        if let Some(session) = self.lock().open.get_mut(&packet.session)
            && let Some(whole) = session.pieces.add(&packet, raw)
        {
            let _ = session.to.try_send(whole);
        }
    }

    /// 底层连接断了，让所有通道都知道。
    pub fn close(&self) {
        let mut table = self.lock();
        table.closed = true;
        table.open.clear();
    }
}

/// 没拼齐的包。
#[derive(Default)]
struct Pieces(VecDeque<Piece>);

struct Piece {
    id: u16,
    from: Dest,
    born: Instant,
    parts: Vec<Option<Bytes>>,
}

impl Pieces {
    /// 收下一片。拼齐了就给出整个包。
    fn add(&mut self, packet: &Packet<'_>, raw: &Bytes) -> Option<Arrived> {
        let from = Dest::parse(std::str::from_utf8(packet.address).ok()?).ok()?;
        let data = raw.slice_ref(packet.data);
        if packet.parts <= 1 {
            return Some((from, data));
        }
        self.0.retain(|p| p.born.elapsed() < PATIENCE);
        let same =
            |p: &Piece| p.id == packet.id && p.parts.len() == packet.parts.into() && p.from == from;
        let at = self.0.iter().position(same).unwrap_or_else(|| {
            if self.0.len() == PIECES {
                self.0.pop_front();
            }
            let parts = vec![None; packet.parts.into()];
            self.0.push_back(Piece { id: packet.id, from, born: Instant::now(), parts });
            self.0.len() - 1
        });
        let piece = self.0.get_mut(at)?;
        *piece.parts.get_mut(usize::from(packet.part))? = Some(data);
        if piece.parts.iter().any(Option::is_none) {
            return None;
        }
        let piece = self.0.remove(at)?;
        let parts: Vec<Bytes> = piece.parts.into_iter().flatten().collect();
        Some((piece.from, parts.concat().into()))
    }
}

pub fn fuzz(data: &[u8]) {
    // 头一个字节说每个包多长，后面切成几个包依次收下。
    let Some((size, data)) = data.split_first() else { return };
    let mut pieces = Pieces::default();
    for raw in data.chunks(usize::from(*size).max(1)) {
        let raw = Bytes::copy_from_slice(raw);
        if let Some(packet) = Packet::read(&raw) {
            assert_eq!(Packet::read(&packet.write()), Some(packet));
            pieces.add(&packet, &raw);
        }
    }
}

/// 一个数据报通道。
pub struct Channel {
    id: u32,
    conn: Arc<Conn>,
    arrived: tokio::sync::Mutex<mpsc::Receiver<Arrived>>,
    count: AtomicU16,
}

impl Channel {
    pub fn new(conn: Arc<Conn>) -> Result<Self, LineError> {
        let (id, arrived) = conn.sessions.join()?;
        Ok(Self { id, conn, arrived: arrived.into(), count: AtomicU16::new(0) })
    }

    fn send_now(&self, to: &Dest, data: &[u8]) -> Result<(), LineError> {
        let address = to.to_string();
        let address = address.as_bytes();
        // 拆不开的（装完地址就没地方了、片数超过 255）只能丢掉。
        let most = self.conn.client.quic.max_datagram_size().unwrap_or(0);
        let room = most.saturating_sub(Packet::overhead(address)).max(1);
        let Ok(parts) = u8::try_from(data.len().div_ceil(room)) else { return Ok(()) };
        let id = if parts > 1 { self.count.fetch_add(1, Ordering::Relaxed) } else { 0 };
        for (part, data) in (0..parts).zip(data.chunks(room)) {
            let packet = Packet { session: self.id, id, part, parts, address, data };
            // 只有连接断了才算错，别的当丢包。
            if let Err(SendDatagramError::ConnectionLost(_)) =
                self.conn.client.quic.send_datagram(packet.write().into())
            {
                return Err(LineError::Closed);
            }
        }
        Ok(())
    }
}

impl Datagrams for Channel {
    fn send<'a>(&'a self, to: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(async move { self.send_now(to, &data) })
    }

    fn recv(&self) -> BoxFuture<'_, Result<Arrived, LineError>> {
        Box::pin(async move { self.arrived.lock().await.recv().await.ok_or(LineError::Closed) })
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.conn.sessions.leave(self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn puts_pieces_back_together() {
        let (sessions, from) = (Sessions::default(), "[2001:db8::1]:53");
        let (id, mut mine) = sessions.join().unwrap();
        let (other, mut others) = sessions.join().unwrap();
        assert_ne!(id, other);
        let send = |session, id, part, parts, data: &[u8]| {
            let address = from.as_bytes();
            let packet = Packet { session, id, part, parts, address, data };
            sessions.deliver(&packet.write().into());
        };
        // 顺序乱了、重复了、和别的包混在一起都能拼好。
        send(id, 7, 2, 3, b"three");
        send(id, 8, 0, 2, b"a");
        send(id, 7, 0, 3, b"one");
        send(id, 7, 0, 3, b"one");
        send(id, 9, 0, 1, b"whole");
        send(id, 7, 1, 3, b"two");
        send(id, 8, 1, 2, b"b");
        send(id, 9, 5, 2, b"no such part");
        let from = Dest::parse(from).unwrap();
        for want in ["whole", "onetwothree", "ab"] {
            assert_eq!(mine.try_recv().unwrap(), (from.clone(), want.into()));
        }
        assert!(mine.try_recv().is_err() && others.try_recv().is_err());

        // 总也拼不齐的不会越攒越多，来不及收的也不会。
        for n in 0..600 {
            send(other, n, 0, 2, b"half");
            send(other, 0, 0, 1, b"full");
        }
        assert_eq!(sessions.lock().open[&other].pieces.0.len(), PIECES);
        assert_eq!(others.len(), QUEUE);

        sessions.leave(id);
        send(id, 0, 0, 1, b"late");
        sessions.close();
        assert!(mine.try_recv().is_err() && sessions.join().is_err());
    }
}
