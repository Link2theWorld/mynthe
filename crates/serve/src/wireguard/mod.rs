//! WireGuard 服务端：普通的 WireGuard 客户端都能连，里面的每条连接交给 `run` 分流。
//!
//! 管：读设置、收发外层的 UDP、按公钥认人、定时驱动每个访客的会话。
//! 不管：一个访客里面的事（在 `guest`）；设备之间互相连通（那是 `mesh`）。
//!
//! 每个访客各用一个网络栈，里面的地址随他自己定，几个人写成一样也不要紧，谁也碰不到谁。
//! 认不出来的包一律不回，外人看不出这里有没有东西。

mod guest;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use line::burst::Burst;
use line::parts::wireguard::{DEFAULT_MTU, MIN_MTU, WipeKey, decode_base64_32};
use model::Secret;
use pool::BoxFuture;
use serde::Deserialize;
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::{MissedTickBehavior, interval, sleep};

use self::guest::{Guest, SCRATCH};
use crate::{Door, Guests, Inbox, Kind, Needs, Parts, ServeError};

pub const KIND: Kind = Kind { name: "wireguard", build, fuzz: &[("wireguard-serve", fuzz)] };

/// 多久驱动一次会话的定时器。
const TICK: Duration = Duration::from_millis(250);
/// 收包出错后歇多久。
const PAUSE: Duration = Duration::from_millis(50);
/// 一秒最多来握几次手，再多的要先证明地址是真的（白皮书第 5.3 节）。
const HANDSHAKES: u64 = 100;
/// 最大的 MTU，再大外面那层就要拆开发了。
const MAX_MTU: u16 = 1500;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    private_key: Secret,
    #[serde(default = "default_mtu")]
    mtu: u16,
    /// 哪个访客另外约好了一把共用的钥匙。
    #[serde(default)]
    shared_keys: HashMap<Box<str>, Secret>,
}

const fn default_mtu() -> u16 {
    DEFAULT_MTU
}

struct WireGuardDoor {
    private: WipeKey,
    peers: Vec<Peer>,
    mtu: u16,
    connections: usize,
    guests: Arc<Guests>,
}

struct Peer {
    public: [u8; 32],
    shared: Option<WipeKey>,
}

fn build(parts: Parts) -> Result<Arc<dyn Door>, ServeError> {
    let spec = parts.spec;
    let s: Settings = spec.settings.try_into().map_err(|_| ServeError::Field("settings"))?;
    let private =
        decode_base64_32(s.private_key.reveal()).ok_or(ServeError::Field("private_key"))?;
    if !(MIN_MTU..=MAX_MTU).contains(&s.mtu) {
        return Err(ServeError::Field("mtu"));
    }
    if s.shared_keys.keys().any(|name| spec.users.iter().all(|user| user.name != *name)) {
        return Err(ServeError::Field("shared_keys"));
    }
    let own = PublicKey::from(&StaticSecret::from(*private.bytes()));
    let mut peers: Vec<Peer> = Vec::with_capacity(spec.users.len());
    for user in &spec.users {
        let public =
            *decode_base64_32(user.password.reveal()).ok_or(ServeError::Field("users"))?.bytes();
        // 把服务器自己的公钥填进来，是两头填反了。
        if public == *own.as_bytes() || peers.iter().any(|peer| peer.public == public) {
            return Err(ServeError::Field("users"));
        }
        let shared = s.shared_keys.get(&user.name).map(|key| decode_base64_32(key.reveal()));
        let shared = shared.map(|key| key.ok_or(ServeError::Field("shared_keys"))).transpose()?;
        peers.push(Peer { public, shared });
    }
    let guests = Arc::new(Guests::new(&spec.users, spec.connections));
    let (mtu, connections) = (s.mtu, spec.connections);
    Ok(Arc::new(WireGuardDoor { private, peers, mtu, connections, guests }))
}

impl Door for WireGuardDoor {
    fn tcp<'a>(&'a self, _conn: TcpStream, _: SocketAddr, _inbox: Inbox) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    fn udp<'a>(&'a self, socket: UdpSocket, inbox: Inbox) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let Ok(running) = self.start(socket, inbox) else { return };
            tokio::select! {
                () = running.receive() => {}
                () = running.keep_time() => {}
            }
        })
    }

    fn needs(&self) -> Needs {
        Needs { tcp: false, udp: true }
    }
}

/// 外层的 UDP 口子。
pub(crate) struct Outer {
    burst: Burst,
    v6: bool,
}

impl Outer {
    async fn send(&self, to: SocketAddr, packets: &[Vec<u8>]) {
        // 两种地址都收的口子，发给 IPv4 要套上外壳。
        let to = match to {
            SocketAddr::V4(v4) if self.v6 => (v4.ip().to_ipv6_mapped(), v4.port()).into(),
            to => to,
        };
        self.burst.send(to, packets).await;
    }
}

/// 开着的口子。
struct Running {
    outer: Arc<Outer>,
    own: (StaticSecret, PublicKey),
    limiter: RateLimiter,
    guests: Vec<Arc<Guest>>,
    /// 会话编号的前三个字节是谁。
    ids: HashMap<u32, usize>,
}

impl WireGuardDoor {
    fn start(&self, socket: UdpSocket, inbox: Inbox) -> Result<Running, ()> {
        let v6 = socket.local_addr().map_err(drop)?.is_ipv6();
        let outer = Arc::new(Outer { burst: Burst::new(socket).map_err(drop)?, v6 });
        let secret = StaticSecret::from(*self.private.bytes());
        let public = PublicKey::from(&secret);
        // 外面已经统一限过了，里面不再限。
        let free = Arc::new(RateLimiter::new(&public, u64::MAX));
        let (mut guests, mut ids) = (Vec::new(), HashMap::new());
        for (at, peer) in self.peers.iter().enumerate() {
            let id = fresh_id(&ids)?;
            ids.insert(id, at);
            let shared = peer.shared.as_ref().map(|key| *key.bytes());
            let theirs = PublicKey::from(peer.public);
            let tunn = Tunn::new(secret.clone(), theirs, shared, None, id, Some(free.clone()));
            guests.push(Arc::new(Guest::new(
                (theirs, tunn),
                outer.clone(),
                (self.mtu, self.connections),
                (at, self.guests.clone(), inbox.clone()),
            )));
        }
        let limiter = RateLimiter::new(&public, HANDSHAKES);
        Ok(Running { outer, own: (secret, public), limiter, guests, ids })
    }
}

/// 会话编号写在明面上，随便挑一个，不让人数得出有几个访客。
fn fresh_id(used: &HashMap<u32, usize>) -> Result<u32, ()> {
    loop {
        let mut raw = [0; 4];
        hello::random(&mut raw).map_err(drop)?;
        let id = u32::from_be_bytes(raw) >> 8;
        if !used.contains_key(&id) {
            return Ok(id);
        }
    }
}

impl Running {
    async fn receive(&self) {
        let mut bag = self.outer.burst.bag();
        let mut scratch = vec![0; SCRATCH];
        // 访客里面的事都在这里跑，口子关了就一起停。
        let mut busy = JoinSet::new();
        let mut replies = Vec::new();
        loop {
            if self.outer.burst.recv(&mut bag).await.is_err() {
                sleep(PAUSE).await;
                continue;
            }
            bag.each(|from, packet| {
                let Some(guest) = self.take(from, packet, &mut scratch, &mut replies) else {
                    return;
                };
                if let Some(work) = guest.wake() {
                    busy.spawn(work);
                }
            });
            for (to, packet) in replies.drain(..) {
                self.outer.send(to, &[packet]).await;
            }
        }
    }

    /// 收下一个包。里面有东西要交给网络栈的，返回是哪个访客。
    fn take(
        &self,
        from: SocketAddr,
        packet: &[u8],
        scratch: &mut [u8],
        replies: &mut Vec<(SocketAddr, Vec<u8>)>,
    ) -> Option<&Arc<Guest>> {
        let parsed = match self.limiter.verify_packet(Some(from.ip()), packet, scratch) {
            Ok(parsed) => parsed,
            Err(TunnResult::WriteToNetwork(cookie)) => {
                replies.push((from, cookie.to_vec()));
                return None;
            }
            Err(_) => return None,
        };
        let guest = self.guests.get(self.who(&parsed)?)?;
        // 空的数据包只有他自己发得出来。别的知道我们的公钥就造得出，不能因此改他的地址。
        let proves = matches!(parsed, Packet::PacketData(_));
        guest.take(from, (packet, proves), scratch, replies).then_some(guest)
    }

    fn who(&self, packet: &Packet<'_>) -> Option<usize> {
        let id = match packet {
            Packet::HandshakeInit(init) => {
                let half = parse_handshake_anon(&self.own.0, &self.own.1, init).ok()?;
                return self.guests.iter().position(|one| one.is(&half.peer_static_public));
            }
            Packet::HandshakeResponse(p) => p.receiver_idx,
            Packet::PacketCookieReply(p) => p.receiver_idx,
            Packet::PacketData(p) => p.receiver_idx,
        };
        self.ids.get(&(id >> 8)).copied()
    }

    async fn keep_time(&self) {
        let mut tick = interval(TICK);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut scratch = vec![0; SCRATCH];
        loop {
            tick.tick().await;
            // 它自己会看过了一秒没有。
            self.limiter.reset_count();
            for guest in &self.guests {
                if let Some((to, packet)) = guest.on_time(&mut scratch) {
                    self.outer.send(to, &[packet]).await;
                }
            }
        }
    }
}

/// 乱数据：不认识的人发来什么都不会出事，也得不到一个字节。
fn fuzz(data: &[u8]) {
    let (secret, guest) = (StaticSecret::from([1; 32]), StaticSecret::from([2; 32]));
    let public = PublicKey::from(&secret);
    let limiter = Arc::new(RateLimiter::new(&public, HANDSHAKES));
    let mut scratch = [0; SCRATCH];
    if let Ok(Packet::HandshakeInit(init)) = limiter.verify_packet(None, data, &mut scratch) {
        let _ = parse_handshake_anon(&secret, &public, &init);
    }
    let mut tunn = Tunn::new(secret, PublicKey::from(&guest), None, None, 1, Some(limiter));
    let said = tunn.decapsulate(None, data, &mut scratch);
    assert!(data.is_empty() || !matches!(said, TunnResult::WriteToTunnelV4(..)));
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
