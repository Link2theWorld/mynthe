//! Shadowsocks 服务端：2022 版（SIP022 / SIP023）和旧版三种 AEAD，同端口收 TCP 和 UDP。
//!
//! 管：配置与密钥校验、单用户/多用户（SIP023 身份头）索引、60 秒防重放盐表、
//! 登录前门卫与访客名额控制，以及把连接和 UDP 会话交进 `inbox`。
//! 不管：目标能不能连、怎么往外拨号（那些在 `run`），也不收没有防篡改的老流式加密。

mod header;
mod old;
mod packet;
mod stream;
#[cfg(test)]
mod tests;
mod udp;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use line::parts::ss::crypto::{
    BLOCK_LEN, KeyBuf, Method, SaltFilter, decode_base64, evp_bytes_to_key, key_hash, wipe,
};
use model::{Secret, User};
use pool::{BoxFuture, Duplex, Stream};
use serde::Deserialize;
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::Instant;

use self::stream::{Opening, SsServerStream};
use crate::gate::Gate;
use crate::{Answer, Arrival, Door, Guests, Inbox, Kind, Needs, Parts, ServeError};

/// TCP 盐防重放保留时长：61 秒覆盖时间戳前后 30 秒再加 1 秒秒级取整余量（SIP022）。
pub(crate) const SALT_TTL: Duration = Duration::from_secs(61);
/// 盐表容量上限：满了只拒新连接，绝不挤掉 60 秒内尚未过期的旧盐。
pub(crate) const MAX_SALTS: usize = 131_072;

pub const KIND: Kind = Kind {
    name: "ss",
    build,
    fuzz: &[
        ("ss-serve-tcp", header::fuzz),
        ("ss-serve-udp", packet::fuzz),
        ("ss-serve-old", old::fuzz),
    ],
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    method: Box<str>,
    #[serde(default)]
    key: Option<Secret>,
}

/// 已校验的服务端密钥与访客表。多用户模式用哈希表 O(1) 找访客，不逐个试。
pub(crate) struct Auth {
    pub(crate) method: Method,
    /// 写了 `key` 才启用 SIP023 身份头；单用户时为 `None`。
    pub(crate) server_key: Option<KeyBuf>,
    /// 按配置次序存放的访客密钥，下标与 `Guests` 一致。
    pub(crate) users: Box<[KeyBuf]>,
    /// `blake3(uPSK)[..16] -> 访客编号`（SIP023）。
    pub(crate) by_hash: HashMap<[u8; BLOCK_LEN], usize>,
}

impl Auth {
    pub(crate) fn parse(
        method: Method,
        server_key: Option<&str>,
        users: &[User],
    ) -> Result<Self, ServeError> {
        if method.is_plain() {
            return Err(ServeError::Field("method"));
        }
        let server_key = match server_key {
            Some(raw) => {
                // SIP023 身份头依赖 AES 分组加密，ChaCha20 不支持。
                if !method.supports_eih() {
                    return Err(ServeError::Field("method"));
                }
                Some(decode_key(method, raw).ok_or(ServeError::Field("key"))?)
            }
            // 旧版没有身份头，几个人也不用总密钥，来了挨个试。
            None => {
                if method.is_2022() && users.len() != 1 {
                    return Err(ServeError::Field("key"));
                }
                None
            }
        };
        let mut parsed = Vec::with_capacity(users.len());
        let mut by_hash =
            HashMap::with_capacity(if server_key.is_some() { users.len() } else { 0 });
        for (idx, user) in users.iter().enumerate() {
            let key = user_key(method, user.password.reveal()).ok_or(ServeError::Field("users"))?;
            let hash = key_hash(key.as_slice());
            if by_hash.insert(hash, idx).is_some() {
                return Err(ServeError::Field("users"));
            }
            parsed.push(key);
        }
        if server_key.is_none() {
            by_hash.clear();
        }
        Ok(Self { method, server_key, users: parsed.into_boxed_slice(), by_hash })
    }
}

/// 2022 版的密码就是密钥本身；旧版的是随便一句话，算出密钥来。
fn user_key(method: Method, password: &str) -> Option<KeyBuf> {
    if method.is_2022() {
        return decode_key(method, password);
    }
    let some = !password.is_empty();
    some.then(|| evp_bytes_to_key(password.as_bytes(), method.key_len()).ok()).flatten()
}

fn decode_key(method: Method, raw: &str) -> Option<KeyBuf> {
    let mut bytes = decode_base64(raw)?;
    let key = if bytes.len() == method.key_len() { KeyBuf::from_slice(&bytes) } else { None };
    wipe(&mut bytes);
    key
}

/// 挂钟时间（秒）：正式运行读系统时钟，测试里可绑定到暂停的 tokio 时钟。
#[derive(Clone)]
pub(crate) struct Clock {
    #[cfg(test)]
    paused: Option<(u64, Instant)>,
}

impl Clock {
    pub(crate) fn system() -> Self {
        Self {
            #[cfg(test)]
            paused: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn paused(base_unix: u64) -> Self {
        Self { paused: Some((base_unix, Instant::now())) }
    }

    pub(crate) fn unix_secs(&self) -> u64 {
        #[cfg(test)]
        if let Some((base, start)) = self.paused {
            return base.saturating_add(start.elapsed().as_secs());
        }
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
    }
}

/// 60 秒有上限防重放盐表：过期才清理，表满拒新不挤旧，无需后台任务。
pub(crate) struct SaltTable {
    max: usize,
    inner: Mutex<SaltInner>,
}

#[derive(Default)]
struct SaltInner {
    seen: HashSet<[u8; 32]>,
    order: VecDeque<([u8; 32], Instant)>,
}

impl SaltTable {
    pub(crate) fn new(max: usize) -> Self {
        Self { max, inner: Mutex::default() }
    }

    fn lock(&self) -> MutexGuard<'_, SaltInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn normalize(salt: &[u8]) -> [u8; 32] {
        let mut key = [0u8; 32];
        let take = salt.len().min(32);
        if let (Some(dst), Some(src)) = (key.get_mut(..take), salt.get(..take)) {
            dst.copy_from_slice(src);
        }
        key
    }

    fn purge(inner: &mut SaltInner, now: Instant) {
        while let Some(&(_, expires)) = inner.order.front() {
            if now >= expires {
                if let Some((old, _)) = inner.order.pop_front() {
                    inner.seen.remove(&old);
                }
            } else {
                break;
            }
        }
    }

    /// 只读检查：看盐是不是已经在表里，不往里写。
    pub(crate) fn seen(&self, salt: &[u8], now: Instant) -> bool {
        let key = Self::normalize(salt);
        let mut inner = self.lock();
        Self::purge(&mut inner, now);
        inner.seen.contains(&key)
    }

    /// 认证通过后再登记：重复或表已满返回 `false`，表满时不挤掉未过期的旧盐。
    pub(crate) fn check_and_insert(&self, salt: &[u8], now: Instant) -> bool {
        let key = Self::normalize(salt);
        let mut inner = self.lock();
        Self::purge(&mut inner, now);
        if inner.seen.contains(&key) || inner.seen.len() >= self.max {
            return false;
        }
        inner.seen.insert(key);
        inner.order.push_back((key, now + SALT_TTL));
        true
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.lock().seen.len()
    }
}

pub(crate) struct SsDoor {
    pub(crate) auth: Arc<Auth>,
    pub(crate) guests: Arc<Guests>,
    pub(crate) gate: Gate,
    pub(crate) salts: Arc<SaltTable>,
    /// 旧版用过的盐。没有时间戳可看，所以记最近的十来万个。
    pub(crate) used: Arc<SaltFilter>,
    pub(crate) clock: Clock,
    pub(crate) udp_limits: udp::Limits,
}

fn build(parts: Parts) -> Result<Arc<dyn Door>, ServeError> {
    build_with(parts, Clock::system(), MAX_SALTS, udp::Limits::default())
}

pub(crate) fn build_with(
    parts: Parts,
    clock: Clock,
    max_salts: usize,
    udp_limits: udp::Limits,
) -> Result<Arc<dyn Door>, ServeError> {
    let settings: Settings =
        parts.spec.settings.try_into().map_err(|_| ServeError::Field("settings"))?;
    let method = Method::parse(&settings.method).map_err(|_| ServeError::Field("method"))?;
    let auth = Auth::parse(method, settings.key.as_ref().map(Secret::reveal), &parts.spec.users)?;
    let guests = Guests::new(&parts.spec.users, parts.spec.connections);
    Ok(Arc::new(SsDoor {
        auth: Arc::new(auth),
        guests: Arc::new(guests),
        gate: Gate::new(),
        salts: Arc::new(SaltTable::new(max_salts)),
        used: Arc::default(),
        clock,
        udp_limits,
    }))
}

impl Door for SsDoor {
    fn tcp<'a>(&'a self, mut conn: TcpStream, from: SocketAddr, inbox: Inbox) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let _ = conn.set_nodelay(true);
            let Some(permit) = self.gate.admit(from.ip()) else {
                return;
            };
            let talk = async {
                if self.auth.method.is_2022() {
                    header::read_handshake(&mut conn, &self.auth, &self.salts, &self.clock).await
                } else {
                    old::read_handshake(&mut conn, &self.auth, &self.used).await
                }
            };
            let outcome = permit.listen(talk).await;
            let Some((Some(ok), permit)) = outcome else {
                return;
            };
            let Some(seat) = self.guests.seat(ok.user_idx) else {
                return;
            };
            drop(permit);
            let Some(user_key) = self.auth.users.get(ok.user_idx).cloned() else {
                return;
            };
            let opening = if self.auth.method.is_2022() {
                Opening::New(ok.init.request_salt)
            } else {
                Opening::Old(self.used.clone())
            };
            let method = self.auth.method;
            let clock = self.clock.clone();
            let s = SsServerStream::new(conn, method, user_key, ok.init, opening, clock);
            let boxed: Stream = Box::new(s) as Box<dyn Duplex>;
            let arrival =
                Arrival::Stream { seat, from, to: ok.dest, stream: boxed, answer: Answer::none() };
            let _ = inbox.send(arrival).await;
        })
    }

    fn udp<'a>(&'a self, socket: UdpSocket, inbox: Inbox) -> BoxFuture<'a, ()> {
        Box::pin(udp::serve(
            self.auth.clone(),
            self.guests.clone(),
            self.used.clone(),
            self.clock.clone(),
            self.udp_limits,
            socket,
            inbox,
        ))
    }

    fn needs(&self) -> Needs {
        Needs { tcp: true, udp: true }
    }
}
