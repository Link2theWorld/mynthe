//! Shadowsocks 服务端 UDP 会话表与 `Datagrams` 通道。
//!
//! 管：按 `(访客编号, 会话)` 维护会话（2022 版看客户端给的会话编号，旧版看来源地址）、2048 包滑动窗口防重放（复用客户端实现）、
//! 认证并入窗后跟随来源地址迁移、5 分钟空闲回收、总会话数与单访客会话数上限、
//! 以及 `Door::udp` 被丢掉时立刻全停。
//! 不管：UDP 报文编解码细节（在 `packet`）和目标外网转发（在 `run`）。

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use line::parts::ss::crypto::{Aead, KeyBuf, Method, SaltFilter, TAG_LEN, udp_aead_2022};
use line::parts::ss::packet::ReplayWindow;
use line::{BoxFuture, Datagrams, LineError};
use model::Dest;
use pool::Buf;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::time::Instant;

use super::packet::{
    RecvCiphers, ServerUdpSend, open_aes_head, open_xchacha_packet, parse_client_body,
};
use super::{Auth, Clock, SALT_TTL, old};
use crate::{Arrival, Guests, Inbox};

/// 会话空闲超时：5 分钟（任务书第 4 条）。
pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// 定期清扫空闲会话的间隔。
const SWEEP_INTERVAL: Duration = Duration::from_secs(10);
/// 全局最大并发 UDP 会话数。
pub(crate) const MAX_SESSIONS: usize = 4096;
/// 单个访客最大并发 UDP 会话数（同时受 `Guests::seat` 约束）。
pub(crate) const MAX_PER_USER: usize = 1024;
/// 单个会话待 `run` 取走的队列上限，满了按 UDP 语义丢包。
const SESSION_QUEUE: usize = 256;
/// 单个 UDP 载荷上限，给头、填充与认证标签留足余量。
const MAX_UDP_PAYLOAD: usize = 64_500;
/// 提前关闭的会话保留防重放窗口的条数上限（至少 60 秒，SIP022）。
const MAX_RETIRED: usize = 4096;

#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub(crate) max_total: usize,
    pub(crate) max_per_user: usize,
    pub(crate) idle_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_total: MAX_SESSIONS, max_per_user: MAX_PER_USER, idle_timeout: IDLE_TIMEOUT }
    }
}

type SessionKey = (usize, Sid);
/// 2022 版是客户端给的会话编号，旧版是它的来源地址。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Sid {
    New([u8; 8]),
    Old(SocketAddr),
}
type Arrived = (Dest, Bytes);

struct State {
    origin: Instant,
    limits: Limits,
    inner: StdMutex<Table>,
}

struct Table {
    closed: bool,
    next_id: u64,
    sessions: HashMap<SessionKey, SessionEntry>,
    per_user: Box<[usize]>,
    /// `run` 提前丢掉通道后短期保留的防重放窗口，防 60 秒内重放旧包。
    retired: HashMap<SessionKey, (ReplayWindow, Instant)>,
    retired_order: VecDeque<(SessionKey, Instant)>,
}

struct SessionEntry {
    id: u64,
    window: ReplayWindow,
    recv_aead: Option<Aead>,
    peer: Arc<StdMutex<SocketAddr>>,
    last_active_ms: Arc<AtomicU64>,
    alive: Arc<AtomicBool>,
    to: mpsc::Sender<Arrived>,
}

impl State {
    fn new(user_count: usize, limits: Limits) -> Self {
        Self {
            origin: Instant::now(),
            limits,
            inner: StdMutex::new(Table {
                closed: false,
                next_id: 1,
                sessions: HashMap::new(),
                per_user: vec![0; user_count].into_boxed_slice(),
                retired: HashMap::new(),
                retired_order: VecDeque::new(),
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Table> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn sweep(&self) {
        let now = Instant::now();
        let now_ms = self.now_ms();
        let timeout_ms = u64::try_from(self.limits.idle_timeout.as_millis()).unwrap_or(u64::MAX);
        let mut table = self.lock();
        purge_retired(&mut table, now);
        let expired: Vec<SessionKey> = table
            .sessions
            .iter()
            .filter_map(|(&key, entry)| {
                let last = entry.last_active_ms.load(Ordering::Relaxed);
                (now_ms.saturating_sub(last) >= timeout_ms).then_some(key)
            })
            .collect();
        for key in expired {
            if let Some(entry) = table.sessions.remove(&key) {
                entry.alive.store(false, Ordering::Release);
                if let Some(cnt) = table.per_user.get_mut(key.0) {
                    *cnt = cnt.saturating_sub(1);
                }
            }
        }
    }

    fn leave(&self, key: SessionKey, id: u64) {
        let now = Instant::now();
        let mut table = self.lock();
        purge_retired(&mut table, now);
        if table.sessions.get(&key).is_some_and(|e| e.id == id)
            && let Some(entry) = table.sessions.remove(&key)
        {
            entry.alive.store(false, Ordering::Release);
            if let Some(cnt) = table.per_user.get_mut(key.0) {
                *cnt = cnt.saturating_sub(1);
            }
            if !table.closed && table.retired.len() < MAX_RETIRED {
                let expires = now + SALT_TTL;
                table.retired.insert(key, (entry.window, expires));
                table.retired_order.push_back((key, expires));
            }
        }
    }

    fn close_all(&self) {
        let mut table = self.lock();
        table.closed = true;
        for entry in table.sessions.values() {
            entry.alive.store(false, Ordering::Release);
        }
        table.sessions.clear();
        table.retired.clear();
        table.retired_order.clear();
        table.per_user.fill(0);
    }
}

fn purge_retired(table: &mut Table, now: Instant) {
    while let Some(&(key, expires)) = table.retired_order.front() {
        if now >= expires {
            table.retired_order.pop_front();
            if table.retired.get(&key).is_some_and(|&(_, e)| e <= now) {
                table.retired.remove(&key);
            }
        } else {
            break;
        }
    }
}

/// 保证 `Door::udp` 的 future 被丢掉时立刻关闭全部 UDP 会话，唤醒并终止所有 `Datagrams`。
struct DropGuard(Arc<State>);

impl Drop for DropGuard {
    fn drop(&mut self) {
        self.0.close_all();
    }
}

/// 收到的包怎么解。
enum Opener {
    New(Box<RecvCiphers>),
    Old(Arc<SaltFilter>),
}

/// 回去的包怎么封。
enum Sealer {
    New(ServerUdpSend),
    Old(KeyBuf, Arc<SaltFilter>),
}

impl Sealer {
    fn new(shared: Shared<'_>, (user, sid): SessionKey) -> Option<Self> {
        let (method, key) = (shared.auth.method, shared.auth.users.get(user)?);
        Some(match sid {
            Sid::New(sid) => Self::New(ServerUdpSend::new(method, key, sid).ok()?),
            Sid::Old(_) => Self::Old(key.clone(), shared.used.clone()),
        })
    }
}

#[derive(Clone, Copy)]
struct Shared<'a> {
    auth: &'a Auth,
    used: &'a Arc<SaltFilter>,
    guests: &'a Guests,
    clock: &'a Clock,
}

struct NewSession {
    key: SessionKey,
    packet_id: u64,
    from: SocketAddr,
    dest: Dest,
    payload: Bytes,
    recv_aead: Option<Aead>,
}

pub(crate) async fn serve(
    auth: Arc<Auth>,
    guests: Arc<Guests>,
    used: Arc<SaltFilter>,
    clock: Clock,
    limits: Limits,
    socket: UdpSocket,
    inbox: Inbox,
) {
    let ciphers = auth.method.is_2022().then(|| RecvCiphers::new(&auth)).transpose();
    let Ok(ciphers) = ciphers else { return };
    let mut opener = match ciphers {
        Some(ciphers) => Opener::New(Box::new(ciphers)),
        None => Opener::Old(used.clone()),
    };
    let socket = Arc::new(socket);
    let state = Arc::new(State::new(auth.users.len(), limits));
    let _guard = DropGuard(state.clone());
    let mut sweep = tokio::time::interval(SWEEP_INTERVAL);
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    sweep.tick().await;

    loop {
        tokio::select! {
            _ = inbox.closed() => break,
            _ = sweep.tick() => state.sweep(),
            res = socket.readable() => {
                if res.is_err() {
                    break;
                }
                match recv_one(&socket, &auth, &state, &mut opener, &clock) {
                    Ok(Some(new_sess)) => {
                        let shared = Shared { auth: &auth, used: &used, guests: &guests, clock: &clock };
                        if !open_session(shared, &socket, &state, &inbox, new_sess).await {
                            break;
                        }
                    }
                    Ok(None) => {}
                    Err(()) => break,
                }
            }
        }
    }
}

fn recv_one(
    socket: &UdpSocket,
    auth: &Auth,
    state: &State,
    opener: &mut Opener,
    clock: &Clock,
) -> Result<Option<NewSession>, ()> {
    let mut buf = Buf::large();
    let (n, from) = match socket.try_recv_from(&mut buf) {
        Ok(got) => got,
        // 有访客走了、端口关了，Windows 会从这里报“被重置”，不能因为这个把口子关了。
        Err(e)
            if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::ConnectionReset) =>
        {
            return Ok(None);
        }
        Err(_) => return Err(()),
    };
    let Some(pkt) = buf.get_mut(..n) else { return Ok(None) };
    let now = clock.unix_secs();
    let ciphers = match opener {
        Opener::New(ciphers) => ciphers,
        Opener::Old(used) => return Ok(dispatch_old(pkt, from, auth, used, state)),
    };
    if let Some(aead) = ciphers.xchacha.as_mut() {
        Ok(dispatch_xchacha(pkt, from, now, state, aead))
    } else if let Some(ecb) = ciphers.sep_ecb.as_mut() {
        Ok(dispatch_aes(pkt, from, now, auth, state, ecb))
    } else {
        Ok(None)
    }
}

fn dispatch_xchacha(
    pkt: &mut [u8],
    from: SocketAddr,
    now: u64,
    state: &State,
    aead: &mut Aead,
) -> Option<NewSession> {
    let (sid, packet_id, dest, range) = open_xchacha_packet(pkt, now, aead)?;
    let payload = Bytes::copy_from_slice(pkt.get(range)?);
    let key = (0, Sid::New(sid));
    let now_ms = state.now_ms();
    let mut table = state.lock();
    if let Some(entry) = table.sessions.get_mut(&key) {
        if !entry.window.accept(packet_id) {
            return None;
        }
        update_peer(entry, from, now_ms);
        let _ = entry.to.try_send((dest, payload));
        return None;
    }
    if table.retired.get(&key).is_some_and(|(w, _)| !w.would_accept(packet_id)) {
        return None;
    }
    Some(NewSession { key, packet_id, from, dest, payload, recv_aead: None })
}

fn dispatch_aes(
    pkt: &mut [u8],
    from: SocketAddr,
    now: u64,
    auth: &Auth,
    state: &State,
    sep_ecb: &mut line::parts::ss::crypto::AesEcb,
) -> Option<NewSession> {
    let head = open_aes_head(pkt, auth, sep_ecb)?;
    let rest = pkt.get_mut(head.body_offset..)?;
    let body_len = rest.len().checked_sub(TAG_LEN)?;
    let (body, tag_s) = rest.split_at_mut_checked(body_len)?;
    let tag = tag_s.first_chunk::<TAG_LEN>().copied()?;
    let key = (head.user_idx, Sid::New(head.sid));
    let now_ms = state.now_ms();

    {
        let mut table = state.lock();
        if let Some(entry) = table.sessions.get_mut(&key) {
            if !entry.window.would_accept(head.packet_id) {
                return None;
            }
            entry.recv_aead.as_mut()?.open_in_place(&head.nonce, body, &tag).ok()?;
            let (dest, offset) = parse_client_body(body, now)?;
            if !entry.window.accept(head.packet_id) {
                return None;
            }
            update_peer(entry, from, now_ms);
            let payload = Bytes::copy_from_slice(body.get(offset..)?);
            let _ = entry.to.try_send((dest, payload));
            return None;
        }
        if table.retired.get(&key).is_some_and(|(w, _)| !w.would_accept(head.packet_id)) {
            return None;
        }
    }

    let user_key = auth.users.get(head.user_idx)?;
    let mut aead = udp_aead_2022(auth.method, user_key, &head.sid).ok()?;
    aead.open_in_place(&head.nonce, body, &tag).ok()?;
    let (dest, offset) = parse_client_body(body, now)?;
    let payload = Bytes::copy_from_slice(body.get(offset..)?);
    Some(NewSession { key, packet_id: head.packet_id, from, dest, payload, recv_aead: Some(aead) })
}

/// 旧版的包没有编号，重复的靠盐认；会话就是来源地址。
fn dispatch_old(
    pkt: &mut [u8],
    from: SocketAddr,
    auth: &Auth,
    used: &SaltFilter,
    state: &State,
) -> Option<NewSession> {
    let sid = Sid::Old(from);
    let known = |user| state.lock().sessions.contains_key(&(user, sid));
    let got = old::open_packet(auth, used, known, pkt)?;
    let payload = Bytes::copy_from_slice(pkt.get(got.payload)?);
    let (key, now_ms) = ((got.user, sid), state.now_ms());
    if let Some(entry) = state.lock().sessions.get_mut(&key) {
        update_peer(entry, from, now_ms);
        let _ = entry.to.try_send((got.dest, payload));
        return None;
    }
    Some(NewSession { key, packet_id: 0, from, dest: got.dest, payload, recv_aead: None })
}

fn update_peer(entry: &SessionEntry, from: SocketAddr, now_ms: u64) {
    let mut peer = entry.peer.lock().unwrap_or_else(PoisonError::into_inner);
    *peer = from;
    entry.last_active_ms.store(now_ms, Ordering::Relaxed);
}

/// 开一个新的 UDP 会话并交给 `inbox`。返回 `false` 仅表示 `inbox` 已关闭。
async fn open_session(
    shared: Shared<'_>,
    socket: &Arc<UdpSocket>,
    state: &Arc<State>,
    inbox: &Inbox,
    new: NewSession,
) -> bool {
    let (user_idx, _) = new.key;
    let at_limit = {
        let t = state.lock();
        t.sessions.len() >= state.limits.max_total
            || t.per_user.get(user_idx).copied().unwrap_or(usize::MAX) >= state.limits.max_per_user
    };
    if at_limit {
        state.sweep();
    }
    let Some(send) = Sealer::new(shared, new.key) else { return true };
    let Some(seat) = shared.guests.seat(user_idx) else { return true };

    let (to, rx) = mpsc::channel(SESSION_QUEUE);
    let peer = Arc::new(StdMutex::new(new.from));
    let last_active_ms = Arc::new(AtomicU64::new(state.now_ms()));
    let alive = Arc::new(AtomicBool::new(true));

    let id = {
        let now = Instant::now();
        let mut table = state.lock();
        purge_retired(&mut table, now);
        if table.closed
            || table.sessions.len() >= state.limits.max_total
            || table.per_user.get(user_idx).copied().unwrap_or(usize::MAX)
                >= state.limits.max_per_user
        {
            return true;
        }
        let mut window = table.retired.remove(&new.key).map_or_else(ReplayWindow::default, |r| r.0);
        if !window.accept(new.packet_id) {
            return true;
        }
        let id = table.next_id;
        table.next_id = id.wrapping_add(1);
        let _ = to.try_send((new.dest, new.payload));
        if let Some(cnt) = table.per_user.get_mut(user_idx) {
            *cnt += 1;
        }
        table.sessions.insert(
            new.key,
            SessionEntry {
                id,
                window,
                recv_aead: new.recv_aead,
                peer: peer.clone(),
                last_active_ms: last_active_ms.clone(),
                alive: alive.clone(),
                to,
            },
        );
        id
    };

    let channel: Arc<dyn Datagrams> = Arc::new(SsServerDatagrams {
        key: new.key,
        id,
        socket: socket.clone(),
        state: state.clone(),
        clock: shared.clock.clone(),
        method: shared.auth.method,
        peer,
        last_active_ms,
        alive,
        send: AsyncMutex::new(send),
        arrived: AsyncMutex::new(rx),
    });
    if inbox.send(Arrival::Datagrams { seat, from: new.from, channel }).await.is_err() {
        state.leave(new.key, id);
        return false;
    }
    true
}

struct SsServerDatagrams {
    key: SessionKey,
    id: u64,
    socket: Arc<UdpSocket>,
    state: Arc<State>,
    clock: Clock,
    method: Method,
    peer: Arc<StdMutex<SocketAddr>>,
    last_active_ms: Arc<AtomicU64>,
    alive: Arc<AtomicBool>,
    send: AsyncMutex<Sealer>,
    arrived: AsyncMutex<mpsc::Receiver<Arrived>>,
}

impl Datagrams for SsServerDatagrams {
    fn send<'a>(&'a self, from: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(async move {
            if !self.alive.load(Ordering::Acquire) {
                return Err(LineError::Closed);
            }
            if data.len() > MAX_UDP_PAYLOAD {
                return Ok(());
            }
            let mut sender = self.send.lock().await;
            let now = self.clock.unix_secs();
            self.last_active_ms.store(self.state.now_ms(), Ordering::Relaxed);
            loop {
                if !self.alive.load(Ordering::Acquire) {
                    return Err(LineError::Closed);
                }
                self.socket.writable().await.map_err(|_| LineError::Closed)?;
                let peer = *self.peer.lock().unwrap_or_else(PoisonError::into_inner);
                let mut buf = Buf::large();
                let sealed = match &mut *sender {
                    Sealer::New(send) => send.encode(from, &data, now, &mut buf),
                    Sealer::Old(key, used) => {
                        old::seal_packet(self.method, key, used, from, &data, &mut buf)
                    }
                };
                let Ok(len) = sealed else { return Ok(()) };
                match self.socket.try_send_to(buf.get(..len).unwrap_or(&[]), peer) {
                    Ok(_) => return Ok(()),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(_) => return Ok(()),
                }
            }
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<Arrived, LineError>> {
        Box::pin(async move { self.arrived.lock().await.recv().await.ok_or(LineError::Closed) })
    }
}

impl Drop for SsServerDatagrams {
    fn drop(&mut self) {
        self.state.leave(self.key, self.id);
    }
}

const _: fn(Arc<SsServerDatagrams>) -> Arc<dyn Datagrams> = |x| x;
