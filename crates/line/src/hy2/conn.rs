//! 底下那条 QUIC 连接：连上、登录、收数据报、没人用了就关。

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use hello::HelloError;
use hello::trust::Trust;
use model::{Dest, Secret};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{
    ClientConfig, Connection, ConnectionError, Endpoint, EndpointConfig, MtuDiscoveryConfig,
    SendStream, TokioRuntime, TransportConfig, VarInt,
};
use tokio::sync::Mutex;
use tokio::time::{Instant, interval, sleep, timeout};

use super::cover::SALT;
use super::gate::{Gate, Hop};
use super::login::{Limit, NUDGE, login};
use super::pace::Rate;
use super::tls::{self, Refusal};
use super::udp::Sessions;
use crate::{Dial, LineError};

/// 还没量过来回时间时先当作这么多。零件自带的值大得多，头一个包丢了要等一秒才重发。
const FIRST_GUESS: Duration = Duration::from_millis(100);
/// 连上并登录最多等多久。
const CONNECT: Duration = Duration::from_secs(10);
/// 每隔这么久问对方一声，好让路上的设备别忘了这条连接。
const KEEP_ALIVE: Duration = Duration::from_secs(10);
/// 对方这么久没有一点声音，就当连接断了。
const SILENCE: Duration = Duration::from_secs(30);
/// 平时最多安静 `KEEP_ALIVE` 这么久。比它还久，多半是电脑刚睡醒，或者网络断过。
const SUSPICIOUS: Duration = Duration::from_secs(12);
/// 发了东西，这么久没有一点回音，也值得问一声。正常时一个来回就有回音。
const DOUBT: Duration = Duration::from_secs(2);
/// 没有回音时隔这么久再问。QUIC 自己重发会越等越久，网络刚恢复时不能指望它。
const AGAIN: Duration = Duration::from_millis(500);
/// 没有人用的连接，查到这么多次就关掉。
const CHECK: Duration = Duration::from_secs(60);
const CHECKS: u32 = 5;

/// 一条流、整条连接最多先收多少还没被取走的内容。和官方客户端一样，
/// 来回 200 毫秒时一条流也能跑到每秒 40 兆字节。
const STREAM_WINDOW: u32 = 8 << 20;
const WINDOW: u32 = 20 << 20;
/// QUIC 包最大多少字节，加上混淆的 8 字节正好装进普通网络。
const LARGEST: u16 = 1452;

/// 从计划里读出来的设置。
pub struct Setup {
    pub server: Dest,
    pub dial: Arc<dyn Dial>,
    pub trust: Arc<Trust>,
    pub sni: Box<str>,
    pub password: Secret,
    pub cover: Option<Secret>,
    pub hop: Option<Hop>,
    /// 上下行带宽，字节每秒，零是没写。
    pub up: u64,
    pub down: u64,
    pub pin: Option<[u8; 32]>,
}

pub struct Conn {
    pub quic: Connection,
    pub sessions: Sessions,
    pub datagrams: bool,
    /// 上次查过以后有没有人用过。
    pub used: AtomicBool,
    gate: Arc<Gate>,
    control: Mutex<SendStream>,
}

pub async fn connect(setup: &Setup) -> Result<Arc<Conn>, LineError> {
    timeout(CONNECT, dial(setup)).await.unwrap_or(Err(LineError::Timeout))
}

async fn dial(setup: &Setup) -> Result<Arc<Conn>, LineError> {
    let ip = setup.dial.resolve(&setup.server.host).await.map_err(LineError::dial)?;
    let server = SocketAddr::new(ip, setup.server.port);
    let gate = Gate::new(setup.dial.clone(), server, setup.cover.clone(), setup.hop.clone());
    let gate = Arc::new(gate.map_err(LineError::dial)?);

    let wrong = |_| LineError::Protocol("QUIC 的参数不对");
    let (rate, refusal) = (Rate::default(), Refusal::default());
    let speed = rate.0.clone();
    let crypto = tls::config(setup.trust.clone(), setup.pin, refusal.clone())?;
    let crypto = QuicClientConfig::try_from(crypto).map_err(|_| HelloError::Crypto)?;
    let mut config = ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(transport(rate, setup.cover.is_some())));

    let runtime = Arc::new(TokioRuntime);
    let endpoint =
        Endpoint::new_with_abstract_socket(EndpointConfig::default(), None, gate.clone(), runtime);
    let endpoint = endpoint.map_err(LineError::dial)?;
    let connecting = endpoint.connect_with(config, server, &setup.sni).map_err(wrong)?;
    let quic = connecting.await.map_err(|e| reason(&e, &refusal))?;

    let (answer, control) = login(&quic, &setup.password, setup.down).await?;
    // 写了上行带宽才照着发，但不超过服务器肯收的。
    speed.store(
        match answer.limit {
            Limit::Bytes(0) => setup.up,
            Limit::Bytes(most) => setup.up.min(most),
            Limit::Unknown => 0,
        },
        Ordering::Relaxed,
    );
    let conn = Arc::new(Conn {
        quic,
        sessions: Sessions::default(),
        datagrams: answer.datagrams,
        used: AtomicBool::new(true),
        gate,
        control: Mutex::new(control),
    });
    tokio::spawn(tend(Arc::downgrade(&conn), conn.quic.clone()));
    Ok(conn)
}

fn transport(rate: Rate, covered: bool) -> TransportConfig {
    let mut config = TransportConfig::default();
    let mut sizes = MtuDiscoveryConfig::default();
    sizes.upper_bound(if covered { LARGEST - SALT as u16 } else { LARGEST });
    config
        .max_idle_timeout(Some(VarInt::from_u32(SILENCE.as_millis() as u32).into()))
        .keep_alive_interval(Some(KEEP_ALIVE))
        .initial_rtt(FIRST_GUESS)
        // 服务器只会开几条单向流说说自己的设置，放着不读也不会满。
        .max_concurrent_bidi_streams(VarInt::from_u32(0))
        .max_concurrent_uni_streams(VarInt::from_u32(3))
        .stream_receive_window(VarInt::from_u32(STREAM_WINDOW))
        .receive_window(VarInt::from_u32(WINDOW))
        .mtu_discovery_config(Some(sizes))
        .congestion_controller_factory(Arc::new(rate));
    config
}

fn reason(e: &ConnectionError, refusal: &Refusal) -> LineError {
    if let Some(why) = refusal.get() {
        return HelloError::Cert(*why).into();
    }
    match e {
        ConnectionError::TimedOut => LineError::Timeout,
        // TLS 的报警代号放在 0x100 以上（RFC 9001 第 4.8 节）。
        ConnectionError::TransportError(e) => match u64::from(e.code) {
            code @ 0x100..0x200 => HelloError::Alert(code as u8).into(),
            _ => LineError::Protocol("QUIC 握手没成"),
        },
        ConnectionError::ConnectionClosed(_) => LineError::Protocol("服务器不肯握手"),
        _ => LineError::Closed,
    }
}

impl Conn {
    pub fn open(&self) -> bool {
        self.quic.close_reason().is_none()
    }

    /// 还连着，而且没什么可疑的，可以放心用。
    pub fn fresh(&self) -> bool {
        let pulse = &self.gate.pulse;
        self.open() && pulse.silence() < SUSPICIOUS && pulse.waiting() < DOUBT
    }

    /// 一直问还在不在，有回音就是真，连接断了就是假。等多久由叫它的人定。
    pub async fn answers(&self) -> bool {
        // 数的是解开了的“收到”，别人冒充不了。
        let acks = || self.quic.stats().frame_rx.acks;
        let before = acks();
        while self.open() && self.control.lock().await.write_all(&NUDGE).await.is_ok() {
            let next = Instant::now() + AGAIN;
            while Instant::now() < next {
                if acks() != before {
                    return true;
                }
                sleep(Duration::from_millis(5)).await;
            }
        }
        false
    }

    pub fn moved(&self) {
        self.gate.moved();
    }

    /// 装作已经这么久没收到包。
    #[cfg(test)]
    pub fn asleep(&self, long: Duration) {
        self.gate.pulse.rewind(long);
    }

    pub fn close(&self) {
        self.quic.close(VarInt::from_u32(0), b"");
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        self.close();
    }
}

/// 陪着一条连接：分发数据报，太久没人用就关掉，直到它断开。
async fn tend(conn: Weak<Conn>, quic: Connection) {
    let (mut check, mut idle) = (interval(CHECK), 0);
    loop {
        tokio::select! {
            datagram = quic.read_datagram() => match (datagram, conn.upgrade()) {
                (Ok(datagram), Some(conn)) => conn.sessions.deliver(&datagram),
                _ => break,
            },
            _ = check.tick() => {
                let Some(conn) = conn.upgrade() else { break };
                // 没有流在用时，只剩线路自己手里和这里两份。
                let busy = conn.used.swap(false, Ordering::Relaxed) || Arc::strong_count(&conn) > 2;
                idle = if busy { 0 } else { idle + 1 };
                if idle == CHECKS {
                    break;
                }
            }
        }
    }
    if let Some(conn) = conn.upgrade() {
        conn.close();
        conn.sessions.close();
    }
}
