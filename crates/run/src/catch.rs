//! 截下来的连接：程序以为自己直接连到了目标，其实连的是我们。虚拟网卡和透明代理都走这里。
//!
//! 管：把截下来的 TCP、数据报和 ping 交给总控，域名查询自己回答。
//! 不管：怎么截下来的。

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use model::{Dest, Transport};
use stack::Ping;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, interval_at, timeout};

use crate::caller::Caller;
use crate::decide::{Door, Say, Seen};
use crate::finder::Ends;
use crate::hub::Hub;
use crate::ping::Asked;
use crate::udp::{Back, Session, TIDY};

const DNS: u16 = 53;
/// 同时最多回答几个域名查询。
const QUESTIONS: usize = 1024;
/// 用 TCP 来问域名的，这么久不问下一个就断开。
const NEXT_QUESTION: Duration = Duration::from_secs(20);
/// 一个程序的一个口子最多先攒几个包。
const WAITING: usize = 256;

pub(crate) struct Catch {
    hub: Arc<Hub>,
    door: Arc<Door>,
    take_names: bool,
    sessions: Arc<Sessions>,
    questions: Arc<Semaphore>,
    busy: JoinSet<()>,
}

/// 每个程序口子一场，按程序那头的地址记。回答要装成它发去的那个地址的，连那个地址一起记。
#[derive(Default)]
struct Sessions(Mutex<HashMap<Key, mpsc::Sender<Packet>>>);

type Key = (SocketAddr, Option<SocketAddr>);

/// 去哪里，什么内容。
type Packet = (SocketAddr, Bytes);

impl Sessions {
    fn lock(&self) -> MutexGuard<'_, HashMap<Key, mpsc::Sender<Packet>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// 能当目标的地址。组播和广播只在本地网络里有意义，送进线路没有用。
fn is_reachable(ip: IpAddr) -> bool {
    !ip.is_multicast() && !ip.is_unspecified() && ip != IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
}

impl Catch {
    pub fn new(hub: Arc<Hub>, kind: &str, name: &str, take_names: bool) -> Self {
        let door = Arc::new(Door { name: name.into(), kind: kind.into(), port: 0, at: None });
        let questions = Arc::new(Semaphore::new(QUESTIONS));
        let (sessions, busy) = (Arc::default(), JoinSet::new());
        Self { hub, door, take_names, sessions, questions, busy }
    }

    /// 做完的收走。一直等到有一个做完；没有在做的就一直等。
    pub async fn tidy(&mut self) {
        if self.busy.join_next().await.is_none() {
            std::future::pending().await
        }
    }

    fn seen(&self, how: Transport, from: SocketAddr, to: SocketAddr) -> Seen {
        Seen {
            transport: how,
            host: to.ip().into(),
            port: to.port(),
            called: None,
            from: Some(from),
            at: Some(to),
            came_by: how,
            door: self.door.clone(),
            user: Box::default(),
            addresses: None,
            asked_at: None,
            program: None,
            // ping 没有端口，查不出是谁。
            naming: (from.port() != 0)
                .then(|| self.hub.name(how, Ends { from, to: Some(to) }))
                .flatten(),
            say: Say::Rules,
        }
    }

    /// 有程序来连 `to`。太多了就不理它，丢掉就是拒绝。
    pub fn tcp(&mut self, caller: impl Caller, from: SocketAddr, to: SocketAddr) {
        if !is_reachable(to.ip()) {
            return;
        }
        if !self.take_names || to.port() != DNS {
            return self.carry(caller, self.seen(Transport::Tcp, from, to));
        }
        let Some(guest) = self.hub.enter() else { return };
        let hub = self.hub.clone();
        self.busy.spawn(async move {
            let _guest = guest;
            answer_stream(&hub, caller).await;
        });
    }

    /// 来历已经写清楚的一条连接。
    pub fn carry(&mut self, caller: impl Caller, seen: Seen) {
        let Some(guest) = self.hub.enter() else { return };
        let hub = self.hub.clone();
        self.busy.spawn(async move {
            let _guest = guest;
            if let Err(e) = hub.connect(caller, seen).await {
                tracing::debug!("{e}");
            }
        });
    }

    /// 有程序发来一个数据报。`back` 是怎么把回答送还给它。
    pub fn udp(&mut self, from: SocketAddr, to: SocketAddr, data: Bytes, back: Arc<dyn Back>) {
        if !is_reachable(to.ip()) || to.port() == 0 {
            return;
        }
        if self.take_names && to.port() == DNS {
            let Ok(turn) = self.questions.clone().try_acquire_owned() else { return };
            self.busy.spawn(answer(self.hub.clone(), data, to.into(), back, turn));
            return;
        }
        let seen = self.seen(Transport::Udp, from, to);
        self.deliver((from, None), (to, data), seen, back);
    }

    /// 本机的程序 ping 一个地址。
    pub fn ping(&mut self, ping: Ping) {
        // 我们自己替程序去 ping 时，Windows 万一把它送回了虚拟网卡，不能再接，不然会绕圈。
        if cfg!(windows) && !self.hub.exit.is_from_card(ping.from) {
            return;
        }
        let seen = self.seen_ping(ping.from, ping.to);
        self.echo(ping, seen);
    }

    /// 别的设备 ping 一个地址。
    pub fn ping_from_afar(&mut self, from: IpAddr, ping: impl Asked) {
        let mut seen = self.seen_ping(from, ping.to());
        // 不是本机的程序，不用去查是哪个。
        seen.program = Some(None);
        self.echo(ping, seen);
    }

    /// ping 没有端口。
    fn seen_ping(&self, from: IpAddr, to: IpAddr) -> Seen {
        self.seen(Transport::Udp, SocketAddr::new(from, 0), SocketAddr::new(to, 0))
    }

    fn echo(&mut self, ping: impl Asked, seen: Seen) {
        let Some(turn) = self.hub.pings.enter() else { return };
        let hub = self.hub.clone();
        self.busy.spawn(async move {
            let _turn = turn;
            hub.pinged(ping, seen).await;
        });
    }

    /// 来历已经写清楚的一个数据报。同一个 `key` 的算一场，`seen` 和 `back` 用头一个的。
    pub fn deliver(&mut self, key: Key, packet: Packet, seen: Seen, back: Arc<dyn Back>) {
        let mut sessions = self.sessions.lock();
        let packet = match sessions.get(&key) {
            None => packet,
            Some(queue) => match queue.try_send(packet) {
                // 来不及送的丢掉，和网卡忙不过来时一样。
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => return,
                Err(mpsc::error::TrySendError::Closed(packet)) => packet,
            },
        };
        let Some(guest) = self.hub.enter() else { return };
        let (queue, packets) = mpsc::channel(WAITING);
        let _ = queue.try_send(packet);
        sessions.insert(key, queue);
        drop(sessions);
        let session = Session::new(self.hub.clone(), seen, back);
        let home = self.sessions.clone();
        self.busy.spawn(async move {
            let _guest = guest;
            attend(session, packets, key, &home).await;
        });
    }
}

/// 伺候一个程序口子，直到很久没有动静。
async fn attend(
    mut session: Session,
    mut packets: mpsc::Receiver<Packet>,
    key: Key,
    home: &Sessions,
) {
    let mut tidy = interval_at(Instant::now() + TIDY, TIDY);
    tidy.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            packet = packets.recv() => match packet {
                Some((to, data)) => session.send(&to.into(), data).await,
                None => return,
            },
            _ = tidy.tick() => {
                session.tidy();
                if session.is_quiet() {
                    // 拿着锁看：刚好又来了包的话就接着伺候，一个也不漏。
                    let mut all = home.lock();
                    if packets.is_empty() {
                        all.remove(&key);
                        return;
                    }
                }
            }
        }
    }
}

async fn answer(
    hub: Arc<Hub>,
    query: Bytes,
    asked: Dest,
    back: Arc<dyn Back>,
    _turn: OwnedSemaphorePermit,
) {
    let Some(setup) = hub.now.get() else { return };
    let Some(resolver) = &setup.resolver else { return };
    if let Some(answer) = resolver.answer(&query).await {
        back.give(&asked, Some(&asked), &answer);
    }
}

/// 用 TCP 来问域名的：每条前面两个字节写长度，一条连接可以问好几次（RFC 7766）。
async fn answer_stream(hub: &Hub, caller: impl Caller) {
    let Ok((conn, early)) = caller.accept().await else { return };
    let (from, mut to) = tokio::io::split(conn);
    let mut from = (&early[..]).chain(from);
    while let Ok(Ok(length)) = timeout(NEXT_QUESTION, from.read_u16()).await {
        let mut query = vec![0; length.into()];
        if !matches!(timeout(NEXT_QUESTION, from.read_exact(&mut query)).await, Ok(Ok(_))) {
            return;
        }
        let Some(setup) = hub.now.get() else { return };
        let Some(resolver) = &setup.resolver else { return };
        let Some(answer) = resolver.answer_stream(&query).await else { return };
        let Ok(length) = u16::try_from(answer.len()) else { return };
        let whole = [&length.to_be_bytes()[..], &answer].concat();
        if to.write_all(&whole).await.is_err() || to.flush().await.is_err() {
            return;
        }
    }
}
