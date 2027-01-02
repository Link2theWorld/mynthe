//! 底下那条 QUIC 连接：连上、收数据报、没人用了就关。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use hello::trust::Trust;
use model::{Dest, Secret};
use pool::steps::{Step, time};
use quinn::{Connection, MtuDiscoveryConfig, TransportConfig, VarInt};
use three::{Client, Refusal};
use tokio::time::{Instant, interval, sleep, timeout};

use super::gate::{Gate, Hop};
use crate::hy2::cover::SALT;
use crate::hy2::pace::Rate;
use crate::hy2::udp::Sessions;
use crate::pulse::Pulse;
use crate::{Dial, LineError};

/// 还没量过来回时间时先当作这么多。零件自带的值大得多，头一个包丢了要等一秒才重发。
const FIRST_GUESS: Duration = Duration::from_millis(100);
/// 连上并登录最多等多久。
const CONNECT: Duration = Duration::from_secs(10);
/// 每隔这么久问对方一声，好让路上的设备别忘了这条连接。
const KEEP_ALIVE: Duration = Duration::from_secs(10);
/// 手机上少问几声。服务器大多安静三十秒就不要了，不能更久。
const KEEP_ALIVE_SPARING: Duration = Duration::from_secs(25);
/// 对方这么久没有一点声音，就当连接断了。
const SILENCE: Duration = Duration::from_secs(30);
/// 平时最多安静到下一次问它。再加这么久还没有声音，多半是刚睡醒，或者网络断过。
const SUSPICIOUS: Duration = Duration::from_secs(2);
/// 发了东西，这么久没有一点回音，也值得问一声。正常时一个来回就有回音。
const DOUBT: Duration = Duration::from_secs(2);
/// 没有回音时隔这么久再问。QUIC 自己重发会越等越久，网络刚恢复时不能指望它。
const AGAIN: Duration = Duration::from_millis(500);
/// 没有人用的连接，查到这么多次就关掉。
const CHECK: Duration = Duration::from_secs(60);
const CHECKS: u32 = 5;
const CHECKS_SPARING: u32 = 1;

/// 一条流、整条连接最多先收多少还没被取走的内容。和官方客户端一样，
/// 来回 200 毫秒时一条流也能跑到每秒 40 兆字节。
const STREAM_WINDOW: u32 = 8 << 20;
const WINDOW: u32 = 20 << 20;
/// 内存紧时，和 Chrome 一模一样。
const WINDOWS_SPARING: [u32; 2] = [6 << 20, 15 << 20];
/// QUIC 包最大多少字节，加上混淆的 8 字节正好装进普通网络。
const LARGEST: u16 = 1452;

/// 去哪里、怎么去。
pub struct Setup {
    pub server: Dest,
    pub dial: Arc<dyn Dial>,
    pub trust: Arc<Trust>,
    pub sni: Box<str>,
    /// 混淆用的密码。
    pub cover: Option<Secret>,
    pub hop: Option<Hop>,
    pub pin: Option<[u8; 32]>,
}

pub struct Conn {
    pub client: Client,
    pub sessions: Sessions,
    pub datagrams: bool,
    /// 上次查过以后有没有人用过。
    pub used: AtomicBool,
    /// 平时最多安静多久。
    quiet: Duration,
    gate: Arc<Gate>,
}

/// 连上、握好手，再用 `login` 登录。`login` 回能不能传数据报。等多久也管在里面。
pub async fn connect<F>(setup: &Setup, rate: Rate, login: F) -> Result<Arc<Conn>, LineError>
where
    F: AsyncFnOnce(&Client) -> Result<bool, LineError>,
{
    let work = async {
        let server = setup.dial.locate(&setup.server).await.map_err(LineError::dial)?;
        let gate = Gate::new(setup.dial.clone(), server, setup.cover.clone(), setup.hop.clone());
        let gate = Arc::new(gate.map_err(LineError::dial)?);
        let refusal = Refusal::default();
        let crypto = three::config(setup.trust.clone(), setup.pin, b"h3", refusal.clone())?;
        let transport = transport(rate, setup.cover.is_some(), setup.dial.sparing());
        let quic = three::connect(gate.clone(), gate.at, &setup.sni, (crypto, &refusal), transport);
        let client = Client::start(time(Step::Secure, quic).await?).await?;
        let datagrams = login(&client).await?;
        let (sessions, used) = (Sessions::default(), AtomicBool::new(true));
        let quiet = quiet(setup.dial.sparing());
        Ok(Arc::new(Conn { client, sessions, datagrams, used, quiet, gate }))
    };
    let conn: Arc<Conn> = timeout(CONNECT, work).await.unwrap_or(Err(LineError::Timeout))?;
    let checks = if setup.dial.sparing() { CHECKS_SPARING } else { CHECKS };
    tokio::spawn(tend(Arc::downgrade(&conn), conn.client.quic.clone(), checks));
    Ok(conn)
}

fn quiet(sparing: bool) -> Duration {
    if sparing { KEEP_ALIVE_SPARING } else { KEEP_ALIVE }
}

fn transport(rate: Rate, covered: bool, sparing: bool) -> TransportConfig {
    let [one, all] = if sparing { WINDOWS_SPARING } else { [STREAM_WINDOW, WINDOW] };
    let mut config = TransportConfig::default();
    let mut sizes = MtuDiscoveryConfig::default();
    sizes.upper_bound(if covered { LARGEST - SALT as u16 } else { LARGEST });
    config
        .max_idle_timeout(Some(VarInt::from_u32(SILENCE.as_millis() as u32).into()))
        .keep_alive_interval(Some(quiet(sparing)))
        .initial_rtt(FIRST_GUESS)
        // 服务器只会开几条单向流说说自己的设置，放着不读也不会满。
        .max_concurrent_bidi_streams(VarInt::from_u32(0))
        .max_concurrent_uni_streams(VarInt::from_u32(3))
        .stream_receive_window(VarInt::from_u32(one))
        .receive_window(VarInt::from_u32(all))
        .mtu_discovery_config(Some(sizes))
        .congestion_controller_factory(Arc::new(rate));
    config
}

impl Conn {
    /// 还连着。
    pub fn alive(&self) -> bool {
        self.client.quic.close_reason().is_none()
    }

    /// 还连着，也还收新的请求。
    pub fn open(&self) -> bool {
        self.client.open()
    }

    /// 还连着，而且没什么可疑的，可以放心用。
    pub fn fresh(&self) -> bool {
        let pulse = &self.gate.pulse;
        self.open() && pulse.silence() < self.quiet + SUSPICIOUS && pulse.waiting() < DOUBT
    }

    pub fn pulse(&self) -> Arc<Pulse> {
        self.gate.pulse.clone()
    }

    /// 一直问还在不在，有回音就是真，连接断了就是假。等多久由叫它的人定。
    pub async fn answers(&self) -> bool {
        // 数的是解开了的“收到”，别人冒充不了。
        let acks = || self.client.quic.stats().frame_rx.acks;
        let before = acks();
        while self.alive() && self.client.nudge().await.is_ok() {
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
        self.client.quic.close(VarInt::from_u32(0), b"");
    }
}

/// 陪着一条连接：分发数据报，太久没人用就关掉，直到它断开。
async fn tend(conn: Weak<Conn>, quic: Connection, checks: u32) {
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
                if idle >= checks {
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
