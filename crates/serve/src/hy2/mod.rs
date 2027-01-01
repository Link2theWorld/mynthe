//! HY2 服务端：收 QUIC/HTTP3 连接，走 `/auth` 登录，放行 TCP 流与 UDP 数据报，其余转给后备网站。
//!
//! 管：配置解析、定长哈希的恒定时间认证、QUIC 端点与传输上限、每连接独立限速、生命周期清理。
//! 不管：UDP 套接字绑定、出站路由（在 `run`）。

mod h3;
mod socket;
mod tcp;
mod tls;
mod udp;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use boring::sha::sha256;
use hello::tls13::handshake::same;
use line::Dial;
use line::parts::hy2::cover::SALT;
use line::parts::hy2::pace::Rate;
use model::{Host, Secret, User};
use pool::{BoxFuture, Stream};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{
    Connecting, Connection, Endpoint, EndpointConfig, MtuDiscoveryConfig, ServerConfig,
    TokioRuntime, TransportConfig, VarInt,
};
use serde::Deserialize;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::cover::{Cover, fuzz as cover_fuzz};
use crate::gate::{Gate, Permit, TIMEOUT};
use crate::guests::Guests;
use crate::{Answer, Arrival, Door, Inbox, Kind, Needs, Parts, ServeError};

/// 一兆比特每秒折合的字节每秒。
const MEGABIT: u64 = 1_000_000 / 8;

/// 以下 QUIC 上限均取自 Hysteria 2 官方服务端默认值
/// （`apernet/hysteria` `core/server/config.go` 与官方服务端配置文档）：
/// 单流接收窗口 8 MiB、整连接接收窗口 20 MiB、空闲超时 30 秒、最大并发双向流 1024。
const STREAM_WINDOW: u32 = 8 << 20;
const CONN_WINDOW: u32 = 20 << 20;
const MAX_IDLE: Duration = Duration::from_secs(30);
/// 计划里许一个访客开得更多的，照计划的来：不然卡在这里，多出来的就一直等。
const BIDI_STREAMS: u32 = 1024;
/// RFC 9114 第 6.2 节：HTTP/3 客户端最多需要控制流与 QPACK 编解码共 3 条单向流。
const MAX_UNI_STREAMS: u32 = 3;
/// QUIC 数据报接收缓冲上限（RFC 9221）。
const DATAGRAM_RECV_BUF: usize = 256 << 10;
/// QUIC 包最大长度，加上 salamander 的 8 字节盐刚好落进普通 MTU。
const MAX_MTU: u16 = 1452;

pub const KIND: Kind = Kind {
    name: "hy2",
    build,
    fuzz: &[
        ("serve-hy2-h3", h3::fuzz),
        ("serve-hy2-tcp-req", tcp::fuzz),
        ("serve-hy2-udp", udp::fuzz),
        ("serve-cover", cover_fuzz),
    ],
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    name: Box<str>,
    cert: PathBuf,
    key: PathBuf,
    gate: Option<Secret>,
    #[serde(default)]
    up_mbps: u64,
    #[serde(default)]
    down_mbps: u64,
    cover: Option<Box<str>>,
}

struct AuthEntry {
    password_hash: [u8; 32],
    userpass_hash: [u8; 32],
}

/// 访客凭据表：只存 SHA-256 摘要，验证时固定遍历全部访客，不从耗时泄漏对错与顺序。
struct AuthTable(Box<[AuthEntry]>);

impl AuthTable {
    fn new(users: &[User]) -> Self {
        let entries = users
            .iter()
            .map(|u| {
                let password_hash = sha256(u.password.reveal().as_bytes());
                let pair = Secret::new(format!("{}:{}", u.name, u.password.reveal()));
                let userpass_hash = sha256(pair.reveal().as_bytes());
                AuthEntry { password_hash, userpass_hash }
            })
            .collect();
        Self(entries)
    }

    fn verify(&self, offered: &[u8]) -> Option<usize> {
        let digest = sha256(offered);
        let mut matched = None;
        for (idx, entry) in self.0.iter().enumerate() {
            let hit = same(&digest, &entry.password_hash) | same(&digest, &entry.userpass_hash);
            if hit && matched.is_none() {
                matched = Some(idx);
            }
        }
        matched
    }
}

struct Hy2Door {
    quic_tls: Arc<QuicServerConfig>,
    obfs: Option<Secret>,
    /// 一条底层连接里最多同时开几条。
    streams: u32,
    up_bytes: u64,
    down_bytes: u64,
    auth: Arc<AuthTable>,
    guests: Arc<Guests>,
    gate: Gate,
    cover: Cover,
    dial: Arc<dyn Dial>,
}

fn build(parts: Parts) -> Result<Arc<dyn Door>, ServeError> {
    let s: Settings = parts.spec.settings.try_into().map_err(|_| ServeError::Field("settings"))?;
    if !matches!(Host::parse(&s.name), Ok(Host::Name(_))) {
        return Err(ServeError::Field("name"));
    }
    if s.gate.as_ref().is_some_and(|g| g.reveal().is_empty()) {
        return Err(ServeError::Field("gate"));
    }
    let up_bytes = s.up_mbps.checked_mul(MEGABIT).ok_or(ServeError::Field("up_mbps"))?;
    let down_bytes = s.down_mbps.checked_mul(MEGABIT).ok_or(ServeError::Field("down_mbps"))?;
    let cover = Cover::parse(s.cover.as_deref())?;
    let quic_tls = tls::config(s.cert, s.key, s.name)?;
    Ok(Arc::new(Hy2Door {
        quic_tls,
        obfs: s.gate,
        streams: u32::try_from(parts.spec.connections).unwrap_or(u32::MAX).max(BIDI_STREAMS),
        up_bytes,
        down_bytes,
        auth: Arc::new(AuthTable::new(&parts.spec.users)),
        guests: Arc::new(Guests::new(&parts.spec.users, parts.spec.connections)),
        gate: Gate::new(),
        cover,
        dial: parts.dial,
    }))
}

impl Hy2Door {
    fn server_config(&self, rate: Rate) -> ServerConfig {
        let mut config = ServerConfig::with_crypto(self.quic_tls.clone());
        config.transport_config(Arc::new(transport(rate, self.obfs.is_some(), self.streams)));
        config
    }
}

fn transport(rate: Rate, obfuscated: bool, streams: u32) -> TransportConfig {
    let mut cfg = TransportConfig::default();
    let mut mtu = MtuDiscoveryConfig::default();
    mtu.upper_bound(if obfuscated { MAX_MTU - SALT as u16 } else { MAX_MTU });
    cfg.max_idle_timeout(Some(VarInt::from_u32(MAX_IDLE.as_millis() as u32).into()))
        .max_concurrent_bidi_streams(VarInt::from_u32(streams))
        .max_concurrent_uni_streams(VarInt::from_u32(MAX_UNI_STREAMS))
        .stream_receive_window(VarInt::from_u32(STREAM_WINDOW))
        .receive_window(VarInt::from_u32(CONN_WINDOW))
        .datagram_receive_buffer_size(Some(DATAGRAM_RECV_BUF))
        .mtu_discovery_config(Some(mtu))
        .congestion_controller_factory(Arc::new(rate));
    cfg
}

/// 保证 `Door::udp` 的 future 被丢掉时立刻关闭 QUIC 端点，不留悬空连接。
struct EndpointGuard(Endpoint);

impl Drop for EndpointGuard {
    fn drop(&mut self) {
        self.0.close(VarInt::from_u32(0), b"");
    }
}

impl Door for Hy2Door {
    fn tcp<'a>(&'a self, _conn: TcpStream, _from: SocketAddr, _inbox: Inbox) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    fn udp<'a>(&'a self, socket: UdpSocket, inbox: Inbox) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let Ok(wrapped) = socket::ObfsUdp::new(socket, self.obfs.clone()) else { return };
            let base = self.server_config(Rate::default());
            let Ok(endpoint) = Endpoint::new_with_abstract_socket(
                EndpointConfig::default(),
                Some(base),
                Arc::new(wrapped),
                Arc::new(TokioRuntime),
            ) else {
                return;
            };
            let guard = EndpointGuard(endpoint);
            let mut conns = JoinSet::new();
            while let Some(incoming) = guard.0.accept().await {
                while conns.try_join_next().is_some() {}
                let from = incoming.remote_address();
                if self.gate.is_crowded(from.ip()) && !incoming.remote_address_validated() {
                    let _ = incoming.retry();
                    continue;
                }
                let Some(permit) = self.gate.admit(from.ip()) else {
                    incoming.ignore();
                    continue;
                };
                let rate = Rate::default();
                let speed = rate.0.clone();
                let cfg = Arc::new(self.server_config(rate));
                let Ok(connecting) = incoming.accept_with(cfg) else { continue };
                let ctx = ConnCtx {
                    from,
                    speed,
                    up_bytes: self.up_bytes,
                    down_bytes: self.down_bytes,
                    auth: self.auth.clone(),
                    guests: self.guests.clone(),
                    cover: self.cover.clone(),
                    dial: self.dial.clone(),
                    inbox: inbox.clone(),
                };
                conns.spawn(handle_conn(connecting, permit, ctx));
            }
        })
    }

    fn needs(&self) -> Needs {
        Needs { tcp: false, udp: true }
    }
}

struct ConnCtx {
    from: SocketAddr,
    speed: Arc<std::sync::atomic::AtomicU64>,
    up_bytes: u64,
    down_bytes: u64,
    auth: Arc<AuthTable>,
    guests: Arc<Guests>,
    cover: Cover,
    dial: Arc<dyn Dial>,
    inbox: Inbox,
}

async fn handle_conn(connecting: Connecting, permit: Permit, ctx: ConnCtx) {
    let Ok(Ok(quic)) = timeout(TIMEOUT, connecting).await else { return };
    let Ok(_control) = h3::open_control(&quic).await else { return };

    let mut helpers = JoinSet::new();
    helpers.spawn(h3::drain_uni(quic.clone()));

    let Some(user) = pre_auth(&quic, permit, &ctx, &mut helpers).await else {
        quic.close(VarInt::from_u32(0), b"");
        return;
    };
    serve_authed(quic, user, ctx, &mut helpers).await;
}

/// 登录前阶段：只收 HTTP/3 请求。合法 `/auth` 通过后返回访客编号；其余全部转给 `cover`。
///
/// 过了时限还没登录，或者来要网页的，当成逛网站的人：换一份名额接着伺候，
/// 什么时候断由 QUIC 自己的空闲时限决定，和普通网站一样。
async fn pre_auth(
    quic: &Connection,
    permit: Permit,
    ctx: &ConnCtx,
    helpers: &mut JoinSet<()>,
) -> Option<usize> {
    let mut auth_locked = false;
    let mut permit = permit;
    loop {
        while helpers.try_join_next().is_some() {}
        let (mut send, mut recv) = match timeout(TIMEOUT, quic.accept_bi()).await {
            Ok(got) => got.ok()?,
            Err(_) => {
                permit = permit.stay()?;
                continue;
            }
        };
        let Ok(Some(req)) = timeout(TIMEOUT, h3::read_request(&mut recv)).await else {
            h3::refuse(send, recv);
            permit = permit.stay()?;
            continue;
        };
        if !auth_locked && req.is_hy2_auth() {
            if let Some(offered) = req.header(b"hysteria-auth")
                && let Some(user) = ctx.auth.verify(offered)
            {
                let rx = req.cc_rx();
                let target_rate = if rx == 0 {
                    0
                } else if ctx.up_bytes == 0 {
                    rx
                } else {
                    rx.min(ctx.up_bytes)
                };
                ctx.speed.store(target_rate, Ordering::Relaxed);
                let reply = h3::encode_auth_ok(ctx.down_bytes)?;
                send.write_all(&reply).await.ok()?;
                let _ = send.finish();
                return Some(user);
            }
            // 同条连接认证失败后不再允许反复试密码，只当普通网站回应。
            auth_locked = true;
        }
        permit = permit.stay()?;
        let (cover, dial) = (ctx.cover.clone(), ctx.dial.clone());
        helpers.spawn(async move {
            h3::serve_cover(send, req, &cover, &dial).await;
        });
    }
}

/// 退出时关闭整条连接上的全部 UDP 会话，唤醒正在等的 `recv`。
struct SessionsGuard(Arc<udp::ServerSessions>);

impl Drop for SessionsGuard {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// 已登录连接：并发接收 `0x401` TCP 流与 QUIC UDP 数据报，交给 `inbox`。
async fn serve_authed(quic: Connection, user: usize, ctx: ConnCtx, helpers: &mut JoinSet<()>) {
    let sessions = Arc::new(udp::ServerSessions::default());
    let _guard = SessionsGuard(sessions.clone());
    loop {
        tokio::select! {
            bi = quic.accept_bi() => {
                let Ok((send, recv)) = bi else { break };
                while helpers.try_join_next().is_some() {}
                let guests = ctx.guests.clone();
                let inbox = ctx.inbox.clone();
                let from = ctx.from;
                helpers.spawn(handle_tcp_stream(send, recv, user, from, guests, inbox));
            }
            dgram = quic.read_datagram() => {
                let Ok(raw) = dgram else { break };
                sessions.receive(raw, &quic, user, ctx.from, &ctx.guests, &ctx.inbox).await;
            }
        }
    }
}

async fn handle_tcp_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    user: usize,
    from: SocketAddr,
    guests: Arc<Guests>,
    inbox: Inbox,
) {
    let Some((dest, early)) = tcp::read_request(&mut recv).await else {
        let _ = send.reset(VarInt::from_u32(0));
        let _ = recv.stop(VarInt::from_u32(0));
        return;
    };
    let Some(seat) = guests.seat(user) else {
        if let Some(reply) = tcp::encode_reply(false) {
            let _ = send.write_all(&reply).await;
        }
        let _ = send.finish();
        return;
    };
    let (ans_tx, ans_rx) = oneshot::channel::<bool>();
    let (send_tx, send_rx) = oneshot::channel::<quinn::SendStream>();
    let stream: Stream = Box::new(tcp::HyServerStream::new(recv, early, send_rx));
    let arrival = Arrival::Stream {
        seat,
        from,
        to: dest,
        stream,
        answer: Answer::new(move |ok| {
            let _ = ans_tx.send(ok);
        }),
    };
    if inbox.send(arrival).await.is_err() {
        let _ = send.reset(VarInt::from_u32(0));
        return;
    }
    let ok = ans_rx.await.unwrap_or(false);
    if let Some(reply) = tcp::encode_reply(ok) {
        let _ = send.write_all(&reply).await;
    }
    if ok {
        let _ = send_tx.send(send);
    } else {
        let _ = send.finish();
    }
}
