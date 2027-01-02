//! 去解析服务器的路：照计划写明的去处走，和别的连接用同一套规矩。

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::Duration;

use bytes::Bytes;
use line::{BoxFuture, Datagrams, Line, Through};
use model::{Dest, Host, LineId, To, Transport, Way};
use names::Road;
use pool::{Buf, Stream};
use three::Path;
use tokio::sync::oneshot;
use tokio::task::AbortHandle;
use tokio::time::Instant;

use crate::decide::Seen;
use crate::hub::Hub;
use crate::setup::Setup;

/// 同一条通道用多久就换新的：本机端口老不变，冒充回答会容易一点。
const RENEW: Duration = Duration::from_secs(60);
/// 问了这么久一点回音都没有，就当这条通道死了，再问时换新的。
const QUIET: Duration = Duration::from_secs(2);
/// 一条通道上最多同时等多少个回答。
const WAITING: usize = 512;

/// 建计划时总控还没建好，所以先空着，建好了再填。
#[derive(Default)]
pub(crate) struct Paths {
    pub hub: OnceLock<Weak<Hub>>,
    channels: Mutex<HashMap<LineId, Arc<Slot>>>,
}

/// 一条线路的通道放在这里。正在开的时候，别的问题等它开好一起用。
type Slot = tokio::sync::Mutex<Option<Arc<Channel>>>;

/// 走线路问 DNS 用的通道，很多个问题一起用：每问一次就握一次手太慢。
struct Channel {
    /// 从哪条线路开的。线路换了新的就不能再用。
    line: Weak<dyn Line>,
    send: Arc<dyn Datagrams>,
    waiting: Arc<Waiting>,
    since: Instant,
    reader: AbortHandle,
}

/// 问的是谁、报文编号是多少。
type Asked = (Dest, [u8; 2]);

/// 哪个问题是谁在等。
#[derive(Default)]
struct Waiting {
    asks: Mutex<HashMap<Asked, oneshot::Sender<Bytes>>>,
    /// 上次有回音以后，头一次问是什么时候。
    quiet: Mutex<Option<Instant>>,
}

/// 把用旧了的通道拿出来。
async fn leave(slot: Weak<Slot>) {
    let Some(slot) = slot.upgrade() else { return };
    let mut slot = slot.lock().await;
    if slot.as_ref().is_some_and(|c| c.since.elapsed() >= RENEW) {
        *slot = None;
    }
}

impl Waiting {
    /// 收到一个回答，交给等着它的人。没人等的扔掉。
    fn take(&self, who: Dest, data: Bytes) {
        *lock(&self.quiet) = None;
        let Some(id) = data.first_chunk().copied() else { return };
        let mut waiting = lock(&self.asks);
        let key = (who, id);
        // 有的线路回来的地址和问的写法不一样，只有一个在等这个编号时也认。
        let key = if waiting.contains_key(&key) {
            Some(key)
        } else {
            let mut same = waiting.keys().filter(|k| k.1 == id && k.0.port == key.0.port);
            same.next().filter(|_| same.next().is_none()).cloned()
        };
        if let Some(asked) = key.and_then(|k| waiting.remove(&k)) {
            let _ = asked.send(data);
        }
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Channel {
    /// 到时间了自己从 `slot` 里出来，等着的都等完才真的关掉。
    async fn open(line: &Arc<dyn Line>, slot: &Arc<Slot>) -> io::Result<Self> {
        let send = line.datagrams().await.map_err(failed)?;
        let waiting = Arc::new(Waiting::default());
        let (from, to, slot) = (send.clone(), waiting.clone(), Arc::downgrade(slot));
        let reader = tokio::spawn(async move {
            let old = tokio::time::sleep(RENEW);
            tokio::pin!(old);
            loop {
                let (who, data) = tokio::select! {
                    got = from.recv() => match got {
                        Ok(got) => got,
                        Err(_) => break,
                    },
                    () = &mut old, if !old.is_elapsed() => {
                        tokio::spawn(leave(slot.clone()));
                        continue;
                    }
                };
                to.take(who, data);
            }
            lock(&to.asks).clear();
        });
        let (line, since) = (Arc::downgrade(line), Instant::now());
        Ok(Self { line, send, waiting, since, reader: reader.abort_handle() })
    }

    fn usable(&self, line: &Arc<dyn Line>) -> bool {
        self.line.upgrade().is_some_and(|l| Arc::ptr_eq(&l, line))
            && self.since.elapsed() < RENEW
            && !self.reader.is_finished()
            && lock(&self.waiting.quiet).is_none_or(|since| since.elapsed() < QUIET)
    }

    async fn ask(&self, to: &Dest, query: Bytes) -> io::Result<Bytes> {
        let id = *query.first_chunk().ok_or(io::ErrorKind::InvalidInput)?;
        let key = (to.clone(), id);
        let (tell, answer) = oneshot::channel();
        {
            let mut waiting = lock(&self.waiting.asks);
            waiting.retain(|_, asked| !asked.is_closed());
            // 编号撞上了别人正在等的：当作没问成，调用的人会换个编号再问。
            if waiting.len() >= WAITING || waiting.contains_key(&key) {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            waiting.insert(key, tell);
        }
        lock(&self.waiting.quiet).get_or_insert_with(Instant::now);
        self.send.send(to, query).await.map_err(failed)?;
        answer.await.map_err(|_| io::ErrorKind::ConnectionAborted.into())
    }
}

fn failed(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

impl Paths {
    pub fn hub(&self) -> io::Result<(Arc<Hub>, Arc<Setup>)> {
        let hub = self.hub.get().and_then(Weak::upgrade);
        let setup = hub.as_ref().and_then(|h| h.now.get());
        hub.zip(setup).ok_or_else(|| io::ErrorKind::NotConnected.into())
    }

    async fn shared(&self, id: LineId, line: &Arc<dyn Line>) -> io::Result<Arc<Channel>> {
        let slot = lock(&self.channels).entry(id).or_default().clone();
        let mut slot_now = slot.lock().await;
        if let Some(channel) = slot_now.as_ref().filter(|c| c.usable(line)) {
            return Ok(channel.clone());
        }
        let channel = Arc::new(Channel::open(line, &slot).await?);
        *slot_now = Some(channel.clone());
        Ok(channel)
    }

    /// 换了网络：搬不过去的线路，它开着的通道也不能再用。
    pub fn moved(&self, stays: &HashSet<LineId>) {
        lock(&self.channels).retain(|id, _| stays.contains(id));
    }

    async fn way(
        &self,
        via: To,
        to: &Dest,
        how: Transport,
    ) -> io::Result<(Arc<Hub>, Arc<Setup>, Way)> {
        let (hub, setup) = self.hub()?;
        let seen = Seen::ours(how, to);
        let (way, _) = hub.settle(&setup, via.into(), &seen).await;
        Ok((hub, setup, way))
    }
}

async fn ask_direct(hub: &Hub, to: SocketAddr, query: &[u8]) -> io::Result<Bytes> {
    let socket = hub.tools.dial.udp(to)?;
    // 定死对方：别处发来的包系统直接丢掉，冒充的难度就大得多。
    socket.connect(to).await?;
    socket.send(query).await?;
    let mut buf = Buf::record();
    let n = socket.recv(&mut buf).await?;
    Ok(Bytes::copy_from_slice(buf.get(..n).unwrap_or(&[])))
}

impl Road for Paths {
    fn open<'a>(&'a self, via: To, to: &'a Dest) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async move {
            let (hub, setup, way) = self.way(via, to, Transport::Tcp).await?;
            // 直连必须已经是地址：再去解析就绕回解析自己了。
            if way == Way::Direct && matches!(to.host, Host::Name(_)) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            hub.raw(&setup, way, to).await.map_err(failed)
        })
    }

    fn ask<'a>(&'a self, via: To, to: &'a Dest, query: Bytes) -> BoxFuture<'a, io::Result<Bytes>> {
        Box::pin(async move {
            let (hub, setup, way) = self.way(via, to, Transport::Udp).await?;
            match setup.for_datagrams(way) {
                Way::Refuse(why) => Err(failed(why)),
                Way::Direct => {
                    let ip = to.host.ip().ok_or(io::ErrorKind::InvalidInput)?;
                    let to = SocketAddr::new(ip, to.port);
                    hub.exit.redo(|| ask_direct(&hub, to, &query)).await
                }
                Way::Line(id) => {
                    let line = setup.line(id).ok_or(io::ErrorKind::NotFound)?;
                    let ask =
                        || async { self.shared(id, line).await?.ask(to, query.clone()).await };
                    hub.exit.redo(ask).await
                }
            }
        })
    }

    fn packets<'a>(&'a self, via: To, to: &'a Dest) -> BoxFuture<'a, io::Result<Path>> {
        Box::pin(async move {
            let (hub, setup, way) = self.way(via, to, Transport::Udp).await?;
            match setup.for_datagrams(way) {
                Way::Refuse(why) => Err(failed(why)),
                Way::Direct => {
                    let ip = to.host.ip().ok_or(io::ErrorKind::InvalidInput)?;
                    let to = SocketAddr::new(ip, to.port);
                    Path::own(hub.tools.dial.udp(to)?, to)
                }
                Way::Line(id) => {
                    let line = setup.line(id).ok_or(io::ErrorKind::NotFound)?.clone();
                    let to = to.clone();
                    let open = async move { Ok((line.datagrams().await.map_err(failed)?, to)) };
                    Ok(Path::Over(Box::new(Through::new(Box::pin(open)))))
                }
            }
        })
    }

    fn system(&self) -> Vec<SocketAddr> {
        self.hub().map_or_else(|_| system::net::resolvers(None), |(hub, _)| hub.exit.resolvers())
    }
}
