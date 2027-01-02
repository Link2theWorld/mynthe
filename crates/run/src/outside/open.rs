//! 独立版：真的开口子收人。
//!
//! 设置没变的口子原样接着用，上面的访客不受影响；变了的关掉重开。

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use intake::No;
use line::Datagrams;
use model::{Dest, ServeSpec, Transport};
use serve::{Answer, Arrival};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{MissedTickBehavior, interval};

use crate::caller::Caller;
use crate::decide::{Door, Say, Seen};
use crate::dial::tune;
use crate::engine::{StartError, next_conn};
use crate::hub::Hub;
use crate::ports::{Now, Ports, Ready, Spec, listen};
use crate::udp::{self, Back, Session, TIDY};

/// 访客要的东西最多先攒几个，满了就让他等。
const ARRIVALS: usize = 256;
/// 一个通道回来的包最多先攒几个，满了就丢。
const WAITING: usize = 256;

pub(crate) struct Outside {
    hub: Arc<Hub>,
    ports: Ports<ServeSpec>,
}

impl Spec for ServeSpec {
    fn clashes(&self, other: &Self) -> bool {
        ServeSpec::clashes(self, other)
    }
}

/// 设置查过了的一个口子。端口还被旧的占着时，套接字先空着。
type Checked = (Arc<dyn serve::Door>, Option<Sockets>);

impl Outside {
    pub fn new(hub: Arc<Hub>) -> Self {
        Self { hub, ports: Ports::new() }
    }

    /// 先查设置、占端口，出了错旧的原样接着用。
    pub async fn prepare(
        &self,
        wanted: &[ServeSpec],
    ) -> Result<Ready<ServeSpec, Checked>, StartError> {
        let mut ready = Vec::with_capacity(wanted.len());
        for (at, spec) in wanted.iter().enumerate() {
            let now = self.ports.look(spec).await;
            let checked = if let Now::Same = now {
                None
            } else {
                let parts = serve::Parts { spec: spec.clone(), dial: self.hub.tools.dial.clone() };
                let door = serve::build(parts).map_err(|e| StartError::Serve(at + 1, e))?;
                let sockets = match now {
                    Now::Free => Some(
                        open(spec.address, door.needs())
                            .map_err(|e| StartError::ServePort(at + 1, e))?,
                    ),
                    _ => None,
                };
                Some((door, sockets))
            };
            ready.push((spec.clone(), checked));
        }
        Ok(ready)
    }

    pub async fn switch(&self, ready: Ready<ServeSpec, Checked>) {
        let start = |spec: &ServeSpec, (door, sockets): Checked| {
            let sockets = match sockets {
                Some(sockets) => sockets,
                None => open(spec.address, door.needs())?,
            };
            let at = sockets.address().unwrap_or(spec.address);
            let visitors = Visitors::new(self.hub.clone(), spec, at);
            Ok((at, tokio::spawn(run(visitors, door, sockets))))
        };
        self.ports.switch(ready, start).await;
    }

    pub async fn close(&self) {
        self.ports.close().await;
    }

    pub async fn addresses(&self) -> Vec<SocketAddr> {
        self.ports.addresses().await
    }
}

/// 一个口子的两种套接字，用到哪种开哪种。
pub(crate) struct Sockets {
    tcp: Option<TcpListener>,
    udp: Option<UdpSocket>,
}

impl Sockets {
    fn address(&self) -> Option<SocketAddr> {
        let tcp = self.tcp.as_ref().and_then(|s| s.local_addr().ok());
        tcp.or_else(|| self.udp.as_ref()?.local_addr().ok())
    }
}

fn open(mut at: SocketAddr, needs: serve::Needs) -> io::Result<Sockets> {
    let tcp = if needs.tcp { Some(listen(at)?) } else { None };
    // 端口写 0 时，两种用同一个。
    if let Some(tcp) = &tcp {
        at = tcp.local_addr()?;
    }
    let udp = if needs.udp { Some(udp::listen(at)?) } else { None };
    Ok(Sockets { tcp, udp })
}

async fn run(visitors: Visitors, door: Arc<dyn serve::Door>, sockets: Sockets) {
    let (inbox, arrivals) = mpsc::channel(ARRIVALS);
    let tcp = async {
        let Some(listener) = sockets.tcp else { return std::future::pending().await };
        let mut busy = JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = busy.join_next() => {}
                (conn, from) = next_conn(&listener) => {
                    if tune(&conn).is_ok() {
                        let (door, inbox) = (door.clone(), inbox.clone());
                        busy.spawn(async move { door.tcp(conn, from, inbox).await });
                    }
                }
            }
        }
    };
    let udp = async {
        match sockets.udp {
            Some(socket) => door.udp(socket, inbox.clone()).await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        () = visitors.receive(arrivals) => {}
        () = tcp => {}
        () = udp => tracing::error!("一个对外口子的 UDP 那一半停了"),
    }
}

/// 一个口子上的访客。
pub(crate) struct Visitors {
    hub: Arc<Hub>,
    door: Arc<Door>,
    say: Say,
}

impl Visitors {
    pub fn new(hub: Arc<Hub>, spec: &ServeSpec, at: SocketAddr) -> Self {
        let door =
            Door { name: spec.name.clone(), kind: spec.kind.clone(), port: at.port(), at: None };
        let say = if spec.allow_private { Say::Rules } else { Say::Fenced };
        Self { hub, door: Arc::new(door), say }
    }

    fn seen(&self, transport: Transport, seat: &serve::Seat, from: SocketAddr, to: Dest) -> Seen {
        Seen {
            transport,
            host: to.host,
            port: to.port,
            called: None,
            from: Some(from),
            at: None,
            came_by: transport,
            door: self.door.clone(),
            user: seat.name().into(),
            addresses: None,
            asked_at: None,
            // 不是本机的程序，不用去查。
            program: Some(None),
            naming: None,
            say: self.say,
        }
    }

    pub async fn receive(&self, mut arrivals: mpsc::Receiver<Arrival>) {
        let mut busy = JoinSet::new();
        loop {
            let arrival = tokio::select! {
                Some(_) = busy.join_next() => continue,
                arrival = arrivals.recv() => arrival,
            };
            let Some(arrival) = arrival else { return };
            // 满了就不理新来的，丢掉就是告诉他没连上。
            let Some(guest) = self.hub.enter() else { continue };
            let hub = self.hub.clone();
            match arrival {
                Arrival::Stream { seat, from, to, stream, answer } => {
                    let seen = self.seen(Transport::Tcp, &seat, from, to);
                    busy.spawn(async move {
                        let _held = (guest, seat);
                        if let Err(e) = hub.connect(Visitor { stream, answer }, seen).await {
                            tracing::debug!("{e}");
                        }
                    });
                }
                Arrival::Ping { seat, from, ping } => {
                    let Some(turn) = self.hub.pings.enter() else { continue };
                    let seen = self.seen(Transport::Udp, &seat, from, Dest::new(ping.to.into(), 0));
                    busy.spawn(async move {
                        let _held = (guest, seat, turn);
                        hub.pinged(ping, seen).await;
                    });
                }
                Arrival::Datagrams { seat, from, channel } => {
                    let seen = self.seen(Transport::Udp, &seat, from, from.into());
                    busy.spawn(async move {
                        let _held = (guest, seat);
                        talk(hub, seen, &*channel).await;
                    });
                }
            }
        }
    }
}

struct Visitor {
    stream: pool::Stream,
    answer: Answer,
}

impl Caller for Visitor {
    type Conn = pool::Stream;

    async fn accept(self) -> io::Result<(pool::Stream, Bytes)> {
        self.answer.tell(true);
        Ok((self.stream, Bytes::new()))
    }

    async fn refuse(self, _: No) -> io::Result<()> {
        self.answer.tell(false);
        Ok(())
    }
}

/// 回答先放进队里，由 `talk` 送出去。
struct ToVisitor(mpsc::Sender<(Dest, Bytes)>);

impl Back for ToVisitor {
    fn give(&self, from: &Dest, _: Option<&Dest>, data: &[u8]) {
        let _ = self.0.try_send((from.clone(), Bytes::copy_from_slice(data)));
    }
}

/// 伺候访客的一个数据报通道，直到他关掉，或者很久没有动静。
async fn talk(hub: Arc<Hub>, seen: Seen, channel: &dyn Datagrams) {
    let (back, mut answers) = mpsc::channel(WAITING);
    let mut session = Session::new(hub, seen, Arc::new(ToVisitor(back)));
    let give = async {
        while let Some((from, data)) = answers.recv().await {
            if channel.send(&from, data).await.is_err() {
                return;
            }
        }
    };
    let take = async {
        let mut tidy = interval(TIDY);
        tidy.set_missed_tick_behavior(MissedTickBehavior::Delay);
        tidy.tick().await;
        loop {
            tokio::select! {
                got = channel.recv() => match got {
                    Ok((to, data)) => session.send(&to, data).await,
                    Err(_) => return,
                },
                _ = tidy.tick() => {
                    session.tidy();
                    if session.is_quiet() {
                        return;
                    }
                }
            }
        }
    };
    tokio::select! {
        () = give => {}
        () = take => {}
    }
}
