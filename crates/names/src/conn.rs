//! 持久连接复用：TCP/DoT（RFC 1035 第 4.2.2 节、RFC 7858）与 DoH（RFC 8484）。
//!
//! 管：单条长连接的多路复用、断线自动重连、空闲不攥大缓冲、丢弃时停止后台任务。
//! 不管：UDP 重试和服务器地址解析。

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use bytes::Bytes;
use hello::Hello;
use hello::browser::{Alpn, Want};
use hickory_proto::op::{Message, Query};
use model::{Dest, To};
use pool::Stream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout_at};
use web::{Ask, Session, Url, WebError};

use crate::Road;
use crate::wire::{MIN_DNS_LEN, build_query, decode_reply, random_id};

/// DNS 报文最大长度（RFC 1035 第 4.2.2 节：2 字节长度前缀）。
pub(crate) const MAX_DNS_MSG: usize = u16::MAX as usize;
/// DoH 媒体类型（RFC 8484 第 4.1 节）。
pub(crate) const DOH_MIME: &str = "application/dns-message";
/// 单条长连接待写出队列上限。
const WRITE_QUEUE: usize = 64;

/// 发起单次查询共用的拨号上下文，避免参数过多。
pub(crate) struct DialEnv<'a> {
    pub(crate) road: &'a Arc<dyn Road>,
    pub(crate) hello: &'a Arc<Hello>,
    pub(crate) via: To,
    pub(crate) targets: &'a [Dest],
    pub(crate) deadline: Instant,
}

/// TCP 和 DoT 共用的长连接池：保持一条连接反复用，断了自动重连。
pub(crate) struct StreamPool {
    conn: AsyncMutex<Option<Arc<FramedConn>>>,
}

impl StreamPool {
    pub(crate) fn new() -> Self {
        Self { conn: AsyncMutex::new(None) }
    }

    pub(crate) async fn ask_tcp(&self, env: &DialEnv<'_>, query: Query) -> Option<Message> {
        self.ask_with(query, env.deadline, || open_any(env.road, env.via, env.targets)).await
    }

    pub(crate) async fn ask_tls(
        &self,
        env: &DialEnv<'_>,
        sni: &str,
        query: Query,
    ) -> Option<Message> {
        let sni = sni.to_owned();
        let hello = env.hello.clone();
        self.ask_with(query, env.deadline, move || {
            let sni = sni.clone();
            let hello = hello.clone();
            async move {
                let tcp = open_any(env.road, env.via, env.targets).await?;
                // RFC 7858 / IANA：DoT 的 ALPN 为 "dot"，不附带 HTTP/2 扩展。
                let want = Want { name: &sni, alpn: Alpn::Only(&[b"dot"]), pin: None, ech: None };
                let tls = hello.browser().ok()?.connect_as(&want, tcp).await.ok()?;
                Some(Box::new(tls) as Stream)
            }
        })
        .await
    }

    async fn ask_with<F, Fut>(
        &self,
        query: Query,
        deadline: Instant,
        mut dial: F,
    ) -> Option<Message>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Option<Stream>>,
    {
        for attempt in 0..2 {
            let (conn, reused) = self.get_or_open(&mut dial, deadline).await?;
            match conn.exchange(&query, deadline).await {
                Ok(msg) => return Some(msg),
                Err(ExchangeErr::Broken) if reused && attempt == 0 => {
                    self.clear_if(&conn).await;
                }
                Err(_) => {
                    if !conn.is_alive() {
                        self.clear_if(&conn).await;
                    }
                    return None;
                }
            }
        }
        None
    }

    async fn get_or_open<F, Fut>(
        &self,
        dial: &mut F,
        deadline: Instant,
    ) -> Option<(Arc<FramedConn>, bool)>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Option<Stream>>,
    {
        let mut guard = timeout_at(deadline, self.conn.lock()).await.ok()?;
        if let Some(c) = guard.as_ref()
            && c.is_alive()
        {
            return Some((c.clone(), true));
        }
        let stream = timeout_at(deadline, dial()).await.ok()??;
        let fresh = Arc::new(FramedConn::spawn(stream));
        *guard = Some(fresh.clone());
        Some((fresh, false))
    }

    async fn clear_if(&self, dead: &Arc<FramedConn>) {
        let mut guard = self.conn.lock().await;
        if let Some(cur) = guard.as_ref()
            && Arc::ptr_eq(cur, dead)
        {
            *guard = None;
        }
    }
}

enum ExchangeErr {
    Broken,
    Timeout,
}

/// 一条按 2 字节长度前缀多路复用的 DNS 流连接（RFC 1035 第 4.2.2 节、RFC 7858）。
/// 空闲等回应时只留栈上 2 字节数组，不攥大缓冲；丢弃时后台任务立刻停止。
struct FramedConn {
    tx: mpsc::Sender<Bytes>,
    pending: Arc<StdMutex<HashMap<u16, oneshot::Sender<Bytes>>>>,
    alive: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

impl Drop for FramedConn {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
        self.task.abort();
    }
}

struct PendingGuard {
    pending: Arc<StdMutex<HashMap<u16, oneshot::Sender<Bytes>>>>,
    id: u16,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        lock_map(&self.pending).remove(&self.id);
    }
}

impl FramedConn {
    fn spawn(stream: Stream) -> Self {
        let (tx, mut rx) = mpsc::channel::<Bytes>(WRITE_QUEUE);
        let pending = Arc::new(StdMutex::new(HashMap::<u16, oneshot::Sender<Bytes>>::new()));
        let alive = Arc::new(AtomicBool::new(true));
        let p_bg = pending.clone();
        let a_bg = alive.clone();
        let task = tokio::spawn(async move {
            let (mut reader, mut writer) = tokio::io::split(stream);
            let write_loop = async {
                while let Some(frame) = rx.recv().await {
                    if writer.write_all(&frame).await.is_err() || writer.flush().await.is_err() {
                        break;
                    }
                }
            };
            let read_loop = async {
                while let Some(msg) = read_tcp_frame(&mut reader).await {
                    let Some(pair) = msg.get(..2).and_then(|s| <[u8; 2]>::try_from(s).ok()) else {
                        continue;
                    };
                    let id = u16::from_be_bytes(pair);
                    if let Some(waiter) = lock_map(&p_bg).remove(&id) {
                        let _ = waiter.send(msg);
                    }
                }
            };
            tokio::select! {
                () = write_loop => {}
                () = read_loop => {}
            }
            a_bg.store(false, Ordering::Release);
            lock_map(&p_bg).clear();
        });
        Self { tx, pending, alive, task }
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire) && !self.task.is_finished()
    }

    async fn exchange(&self, query: &Query, deadline: Instant) -> Result<Message, ExchangeErr> {
        let (id, rx) = self.register().ok_or(ExchangeErr::Broken)?;
        let _guard = PendingGuard { pending: self.pending.clone(), id };
        let raw = build_query(id, query.clone()).ok_or(ExchangeErr::Broken)?;
        let frame = tcp_frame(&raw).ok_or(ExchangeErr::Broken)?;
        timeout_at(deadline, self.tx.send(frame))
            .await
            .map_err(|_| ExchangeErr::Timeout)?
            .map_err(|_| ExchangeErr::Broken)?;
        let reply = timeout_at(deadline, rx)
            .await
            .map_err(|_| ExchangeErr::Timeout)?
            .map_err(|_| ExchangeErr::Broken)?;
        decode_reply(&reply, id, query).ok_or(ExchangeErr::Broken)
    }

    fn register(&self) -> Option<(u16, oneshot::Receiver<Bytes>)> {
        if !self.is_alive() {
            return None;
        }
        let mut map = lock_map(&self.pending);
        for _ in 0..32 {
            let id = random_id();
            if let std::collections::hash_map::Entry::Vacant(slot) = map.entry(id) {
                let (tx, rx) = oneshot::channel();
                slot.insert(tx);
                return Some((id, rx));
            }
        }
        None
    }
}

/// DoH 会话池（RFC 8484）：复用一条 `web::Session`，断了自动重连。
pub(crate) struct DohPool {
    sess: AsyncMutex<Option<Arc<Session>>>,
}

impl DohPool {
    pub(crate) fn new() -> Self {
        Self { sess: AsyncMutex::new(None) }
    }

    pub(crate) async fn ask(&self, env: &DialEnv<'_>, url: &Url, query: Query) -> Option<Message> {
        // RFC 8484 第 4.1 节：POST 查询报文编号填 0。
        let body = build_query(0, query.clone())?;
        let headers = [("content-type", DOH_MIME), ("accept", DOH_MIME)];
        let ask =
            Ask { method: "POST", url, headers: &headers, body, most: MAX_DNS_MSG, clip: false };
        for attempt in 0..2 {
            let (sess, reused) = self.get_or_open(env, url).await?;
            match timeout_at(env.deadline, sess.send(&ask)).await {
                Ok(Ok(ans)) if (200..=299).contains(&ans.status) => {
                    return decode_reply(&ans.body, 0, &query);
                }
                Ok(Err(WebError::Closed)) if reused && attempt == 0 => {
                    self.clear_if(&sess).await;
                }
                _ => {
                    if !sess.alive() {
                        self.clear_if(&sess).await;
                    }
                    return None;
                }
            }
        }
        None
    }

    async fn get_or_open(&self, env: &DialEnv<'_>, url: &Url) -> Option<(Arc<Session>, bool)> {
        let mut guard = timeout_at(env.deadline, self.sess.lock()).await.ok()?;
        if let Some(s) = guard.as_ref()
            && s.alive()
        {
            return Some((s.clone(), true));
        }
        let work = async {
            let stream = open_any(env.road, env.via, env.targets).await?;
            Session::open(stream, env.hello, url).await.ok()
        };
        let sess = Arc::new(timeout_at(env.deadline, work).await.ok()??);
        *guard = Some(sess.clone());
        Some((sess, false))
    }

    async fn clear_if(&self, dead: &Arc<Session>) {
        let mut guard = self.sess.lock().await;
        if let Some(cur) = guard.as_ref()
            && Arc::ptr_eq(cur, dead)
        {
            *guard = None;
        }
    }
}

pub(crate) async fn open_any(road: &Arc<dyn Road>, via: To, targets: &[Dest]) -> Option<Stream> {
    for dest in targets {
        if let Ok(stream) = road.open(via, dest).await {
            return Some(stream);
        }
    }
    None
}

pub(crate) fn tcp_frame(body: &[u8]) -> Option<Bytes> {
    let len = u16::try_from(body.len()).ok()?;
    let mut out = Vec::with_capacity(2 + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    Some(out.into())
}

pub(crate) async fn read_tcp_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> Option<Bytes> {
    let mut len_buf = [0u8; 2];
    reader.read_exact(&mut len_buf).await.ok()?;
    let len = usize::from(u16::from_be_bytes(len_buf));
    if len < MIN_DNS_LEN {
        return None;
    }
    let mut msg = vec![0u8; len];
    reader.read_exact(&mut msg).await.ok()?;
    Some(msg.into())
}

fn lock_map<K, V>(m: &StdMutex<HashMap<K, V>>) -> std::sync::MutexGuard<'_, HashMap<K, V>> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
