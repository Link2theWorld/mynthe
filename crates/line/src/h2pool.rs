//! 大家共用的 HTTP/2 连接池和流工具。
//!
//! 管：一条底层连接上复用很多条 HTTP/2 流、空闲回收、发现死连接并换掉。
//! 不管：怎么拨号和握手（由调用方传进来的连接器负责）、各协议自己的请求头和报文格式。

pub use hello::wire::{base64, base64url};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use h2::client::{Builder, Connection, ResponseFuture, SendRequest};
use h2::{Ping, PingPong, SendStream};
use http::Request;
use http::header::HeaderValue;
use tokio::sync::{Notify, watch};
use tokio::time::{Instant, sleep, sleep_until, timeout};

use crate::pulse::Pulse;
use crate::shell::Above;
use crate::single::Single;
use crate::{BoxFuture, Dial, LineError, Stream};

/// HTTP/2 设置（RFC 9113 第 6.5.2 节）。顺序和种类和 Chrome 一样，窗口调大免得跨洋限速。
const HEADER_TABLE: u32 = 65_536;
const MAX_HEADER_LIST: u32 = 262_144;
/// 一条流最多能攒多少没取走的内容。
pub const STREAM_WINDOW: u32 = 16 << 20;
/// 一条连接上所有的流合计。
pub const CONNECTION_WINDOW: u32 = 64 << 20;
/// 内存紧时这两样和 Chrome 一模一样。
const SPARING: [u32; 2] = [6 << 20, 15 << 20];
/// 还没收到服务器的设置时，先按能放这么多条流算（RFC 9113 第 5.1.2 节建议不低于 100）。
const FIRST_STREAMS: usize = 100;
/// 每次最多发这么多。加上 HTTP/2 的九字节帧头，正好装满一条 16 KB 的加密记录。
pub const CHUNK: usize = 16 * 1024 - 9;
/// 旧连接刚好断掉时，换一条再试，最多试几条。请求没发出去过才会重试，所以是安全的。
const TRIES: usize = 3;
/// 发出去的东西，对方的系统这么久没确认收到，这条路多半断了：新的流不往上放，已经开着的接着等。
pub const STUCK: Duration = Duration::from_secs(2);
/// 这么久还没确认，就去连新的。新的连得上，说明是旧的那条路断了，叫它散掉，等着的好马上重来；
/// 新的也连不上，是整个断网了，旧的接着等。
const DEAD: Duration = Duration::from_secs(4);
/// 正常关闭时，给最后几个字节一点时间发出去。
const GOODBYE: Duration = Duration::from_secs(1);

/// 拨号并做好握手，返回可以跑 HTTP/2 的字节流和它的脉搏。
pub type Connector =
    Arc<dyn Fn() -> BoxFuture<'static, Result<(Stream, Arc<Pulse>), LineError>> + Send + Sync>;

/// 几个时限。测试时改短。
#[derive(Clone, Copy)]
pub struct Timing {
    /// 一条流都没有的连接留多久。
    pub idle: Duration,
    /// 这么久没收到过任何东西，放新的流时就要问一声对方还在不在；
    /// 发了东西，这么久没有回音，也要问。
    pub stale: Duration,
    /// 问了以后最多等多久。
    pub patience: Duration,
    /// 内存紧：窗口不放大。
    pub sparing: bool,
}

impl Timing {
    pub fn on(dial: &dyn Dial) -> Self {
        Self { sparing: dial.sparing(), ..Self::default() }
    }

    fn windows(&self) -> [u32; 2] {
        if self.sparing { SPARING } else { [STREAM_WINDOW, CONNECTION_WINDOW] }
    }
}

impl Default for Timing {
    /// 前两个和 Chrome 一样；加上等回音的时间合计 15 秒内发现死连接。
    fn default() -> Self {
        let [idle, stale, patience] = [300, 10, 5].map(Duration::from_secs);
        Self { idle, stale, patience, sparing: false }
    }
}

pub type Wire = Connection<Above<Stream>, Bytes>;

pub struct Conn {
    send: SendRequest<Bytes>,
    streams: AtomicUsize,
    /// 放了新的流，或者流都关完了：叫后台任务来看一眼。
    changed: Notify,
    pub pulse: Arc<Pulse>,
}

/// 一条流在连接上占的位子，丢掉就让出来。
pub struct Seat(pub Arc<Conn>);

impl Drop for Seat {
    fn drop(&mut self) {
        if self.0.streams.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.changed.notify_one();
        }
    }
}

impl Conn {
    /// 还有空位就占一个。只在连接池的锁里调用，所以不会和空闲关闭撞上。
    pub fn seat(self: &Arc<Self>) -> Option<Seat> {
        let free = self.streams.load(Ordering::Acquire) < self.send.current_max_send_streams();
        free.then(|| {
            self.streams.fetch_add(1, Ordering::AcqRel);
            self.changed.notify_one();
            Seat(self.clone())
        })
    }

    pub fn is_empty(&self) -> bool {
        self.streams.load(Ordering::Acquire) == 0
    }

    /// 发请求。出错说明连接已经不能用了，请求还没有发出去。
    pub async fn request(
        &self,
        request: Request<()>,
        end_of_stream: bool,
    ) -> Result<(ResponseFuture, SendStream<Bytes>), LineError> {
        let mut ready = self.send.clone().ready().await.map_err(failure)?;
        ready.send_request(request, end_of_stream).map_err(failure)
    }
}

pub fn failure(e: h2::Error) -> LineError {
    if e.is_io() || e.is_reset() || e.is_go_away() {
        LineError::Closed
    } else {
        LineError::Protocol("HTTP/2 报文不对")
    }
}

/// 一条线路留着的一组 HTTP/2 连接：新的流放进还有空位的那条，都满了才开新的。
pub struct Pool {
    connector: Connector,
    pub timing: Timing,
    pub conns: Mutex<Vec<Arc<Conn>>>,
    single: Single,
    /// 关掉以后变成真。整个丢掉时，后台任务也会从这里知道。
    stop: watch::Sender<bool>,
}

/// 一条开好的流：服务器的回应还没到，但已经可以写了。
pub struct Opened {
    pub response: ResponseFuture,
    pub send: SendStream<Bytes>,
    pub seat: Seat,
}

impl Pool {
    pub fn new(connector: Connector, timing: Timing) -> Arc<Self> {
        Arc::new(Self {
            connector,
            timing,
            conns: Mutex::default(),
            single: Single::default(),
            stop: watch::Sender::new(false),
        })
    }

    pub async fn open(
        self: &Arc<Self>,
        end_of_stream: bool,
        request: impl Fn() -> Result<Request<()>, LineError>,
    ) -> Result<Opened, LineError> {
        let mut last = LineError::Closed;
        for _ in 0..TRIES {
            let seat = self.single.get(|| self.seat(STUCK), self.renew()).await?;
            match seat.0.request(request()?, end_of_stream).await {
                Ok((response, send)) => return Ok(Opened { response, send, seat }),
                Err(e) => last = e,
            }
            self.retire(&seat.0);
        }
        Err(last)
    }

    fn seat(&self, stuck: Duration) -> Option<Seat> {
        self.lock().iter().filter(|c| c.pulse.stuck() < stuck).find_map(Conn::seat)
    }

    /// 连一条新的。连不上时，路断了的那条说不定过一会儿就通，还放到它上面去等。
    async fn renew(self: &Arc<Self>) -> Result<Seat, LineError> {
        match self.connect().await {
            Err(e) => self.seat(Duration::MAX).ok_or(e),
            seat => seat,
        }
    }

    async fn connect(self: &Arc<Self>) -> Result<Seat, LineError> {
        if *self.stop.borrow() {
            return Err(LineError::Closed);
        }
        let (io, pulse) = (self.connector)().await?;
        let [one, all] = self.timing.windows();
        let (send, wire) = Builder::new()
            .header_table_size(HEADER_TABLE)
            .enable_push(false)
            .initial_window_size(one)
            .max_header_list_size(MAX_HEADER_LIST)
            .initial_connection_window_size(all)
            .initial_max_send_streams(FIRST_STREAMS)
            .handshake(Above::new(io))
            .await
            .map_err(failure)?;
        let conn =
            Arc::new(Conn { send, streams: AtomicUsize::new(0), changed: Notify::new(), pulse });
        let seat = conn.seat().ok_or(LineError::Protocol("服务器一条流也不让开"))?;
        let mut conns = self.lock();
        // 拨号的时候线路可能已经关了。
        if *self.stop.borrow() {
            return Err(LineError::Closed);
        }
        conns.push(conn.clone());
        let stop = self.stop.subscribe();
        tokio::spawn(drive(wire, conn, Arc::downgrade(self), stop, self.timing));
        Ok(seat)
    }

    /// 不再往这条连接上放新的流。已经开着的不受影响。
    pub fn retire(&self, conn: &Arc<Conn>) {
        self.lock().retain(|c| !Arc::ptr_eq(c, conn));
    }

    /// 真的没有流了才撤下来。占位子也要拿同一把锁，所以不会撤掉刚放上流的。
    pub fn retire_if_empty(&self, conn: &Arc<Conn>) -> bool {
        let mut conns = self.lock();
        let empty = conn.is_empty();
        if empty {
            conns.retain(|c| !Arc::ptr_eq(c, conn));
        }
        empty
    }

    /// 网络换了：新的流都开在新连接上。旧连接上没有流了，它自己会关。
    pub fn leave(&self) {
        self.lock().clear();
    }

    pub fn close(&self) {
        let mut conns = self.lock();
        self.stop.send_replace(true);
        conns.clear();
    }

    fn lock(&self) -> MutexGuard<'_, Vec<Arc<Conn>>> {
        self.conns.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    pub fn count(&self) -> usize {
        self.lock().len()
    }
}

/// 问对方还在不在。返回什么时候问的，和那时一共收到过几次东西。
fn ask(ping: &mut Option<PingPong>, pulse: &Pulse) -> (Instant, u64) {
    if let Some(ping) = ping {
        let _ = ping.send_ping(Ping::opaque());
    }
    (Instant::now(), pulse.count())
}

/// 等到新的连好了，旧的还是没有一点进展，返回真；旧的又通了，返回假。
/// 连新的又会起一个后台任务，自己套着自己，所以装进盒子里返回。
fn replaced(pool: Weak<Pool>, conn: Arc<Conn>) -> BoxFuture<'static, bool> {
    Box::pin(async move {
        while conn.pulse.stuck() >= DEAD {
            if let Some(pool) = pool.upgrade()
                && pool.single.get(|| pool.seat(STUCK), pool.connect()).await.is_ok()
            {
                return conn.pulse.stuck() >= DEAD;
            }
            sleep(Duration::from_secs(1)).await;
        }
        false
    })
}

/// 连接的后台任务：收发数据，直到断开、线路关闭、空闲太久，或者发现对方早就不在了。
async fn drive(
    mut wire: Wire,
    conn: Arc<Conn>,
    pool: Weak<Pool>,
    mut stop: watch::Receiver<bool>,
    timing: Timing,
) {
    let mut ping = wire.ping_pong();
    let mut asked: Option<(Instant, u64)> = None;
    let mut empty_since = Instant::now();
    let mut replacing: Option<BoxFuture<'static, bool>> = None;
    let finished = loop {
        let deadline = next_deadline(asked, &conn, empty_since, timing, replacing.is_some());
        // 有流开着，可是谁都不在等：没有什么可定时看的，睡到又发了东西再说。
        let calm = asked.is_none()
            && replacing.is_none()
            && !conn.is_empty()
            && conn.pulse.waiting().is_zero()
            && conn.pulse.stuck().is_zero();
        let pong = std::future::poll_fn(|cx| match &mut ping {
            Some(p) if asked.is_some() => p.poll_pong(cx).map(drop),
            _ => Poll::Pending,
        });
        let dead = std::future::poll_fn(|cx| match &mut replacing {
            Some(replacing) => replacing.as_mut().poll(cx),
            None => Poll::Pending,
        });
        tokio::select! {
            biased;
            _ = stop.changed() => break false,
            _ = &mut wire => break false,
            () = pong => asked = None,
            dead = dead => {
                if dead {
                    break false;
                }
                replacing = None;
            }
            () = conn.changed.notified() => {
                if conn.is_empty() {
                    empty_since = Instant::now();
                } else if asked.is_none() && conn.pulse.silence() > timing.stale {
                    asked = Some(ask(&mut ping, &conn.pulse));
                }
            }
            () = conn.pulse.stirred(), if calm => {}
            () = sleep_until(deadline), if !calm => match asked {
                Some((_, count)) if conn.pulse.count() == count => break false,
                Some(_) => asked = Some((Instant::now(), conn.pulse.count())),
                None if conn.is_empty() => {
                    if pool.upgrade().is_none_or(|p| p.retire_if_empty(&conn)) {
                        break true;
                    }
                }
                None if conn.pulse.waiting() >= timing.stale => {
                    asked = Some(ask(&mut ping, &conn.pulse));
                }
                None if replacing.is_none() && conn.pulse.stuck() >= DEAD => {
                    replacing = Some(replaced(pool.clone(), conn.clone()));
                }
                None => {}
            },
        }
    };
    if let Some(pool) = pool.upgrade() {
        pool.retire(&conn);
    }
    if finished {
        drop(conn);
        let _ = timeout(GOODBYE, wire).await;
    }
}

fn next_deadline(
    asked: Option<(Instant, u64)>,
    conn: &Conn,
    empty_since: Instant,
    timing: Timing,
    replacing: bool,
) -> Instant {
    match asked {
        Some((at, _)) => at + timing.patience,
        None if conn.is_empty() => empty_since + timing.idle,
        None => {
            let (waiting, stuck) = (conn.pulse.waiting(), conn.pulse.stuck());
            let mut left = timing.stale.saturating_sub(waiting);
            if !replacing {
                // 还有没确认的就等到它该算断的时候；没有也要隔一阵来看一眼。
                left = left.min(DEAD.saturating_sub(if waiting < DEAD { waiting } else { stuck }));
            }
            Instant::now() + left.max(Duration::from_millis(1))
        }
    }
}

/// 和 Chrome 一样只写大版本号，后面都是零。版本号只从 `hello.shape.version` 来。
pub fn user_agent_string(chrome: &str) -> Option<String> {
    let major: u16 = chrome.split('.').next()?.parse().ok()?;
    let system = if cfg!(target_os = "macos") {
        "Macintosh; Intel Mac OS X 10_15_7"
    } else if cfg!(target_os = "windows") {
        "Windows NT 10.0; Win64; x64"
    } else {
        "X11; Linux x86_64"
    };
    Some(format!(
        "Mozilla/5.0 ({system}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36"
    ))
}

pub fn user_agent(chrome: &str) -> Option<HeaderValue> {
    HeaderValue::from_str(&user_agent_string(chrome)?).ok()
}
