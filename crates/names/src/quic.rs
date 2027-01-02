//! 走 QUIC 的加密解析：HTTP/3 上的 DoH（RFC 8484）和 DoQ（RFC 9250）。
//!
//! 管：一条 QUIC 连接反复用，断了、没有回音了就换一条。
//! 不管：包从哪条路出去（由 `Road` 给）、服务器地址解析。

use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, Query};
use three::{Client, Door, Refusal, ThreeError, data_head};
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::{Instant, timeout_at};
use web::Url;

use crate::conn::{DOH_MIME, DialEnv, MAX_DNS_MSG, tcp_frame};
use crate::wire::{build_query, decode_reply};

/// 旧连接这么久没有回答，就当它断了，换一条新的再问。
const QUIET: Duration = Duration::from_millis(1500);
/// 连一个地址最多等多久，后面还有别的地址要试。
const EACH: Duration = Duration::from_secs(2);
/// 问完了（RFC 9250 第 8.4 节的 `DOQ_NO_ERROR`）。
const DONE: u32 = 0;

/// 怎么在 QUIC 里问。
pub(crate) enum Speak {
    /// `h3://`，网址里的路径照用。
    Http(Url),
    /// `quic://`，一个问题一条流。后面是证书上的名字。
    Plain(Box<str>),
}

enum Link {
    Http(Client),
    Plain(quinn::Connection),
}

impl Link {
    fn open(&self) -> bool {
        match self {
            Self::Http(client) => client.open(),
            Self::Plain(quic) => quic.close_reason().is_none(),
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        if let Self::Plain(quic) = self {
            quic.close(DONE.into(), b"");
        }
    }
}

pub(crate) struct QuicPool {
    pub(crate) speak: Speak,
    link: AsyncMutex<Option<Arc<Link>>>,
}

impl QuicPool {
    pub(crate) fn new(speak: Speak) -> Self {
        Self { speak, link: AsyncMutex::new(None) }
    }

    pub(crate) async fn ask(&self, env: &DialEnv<'_>, query: Query) -> Option<Message> {
        // 两种协议都规定编号填 0。
        let body = build_query(0, query.clone())?;
        for _ in 0..2 {
            let (link, reused) = self.get_or_open(env).await?;
            let until =
                if reused { env.deadline.min(Instant::now() + QUIET) } else { env.deadline };
            match timeout_at(until, self.exchange(&link, &body)).await {
                Ok(Ok(reply)) => return decode_reply(&reply, 0, &query),
                // 连接好好的，是服务器不肯答。
                Ok(Err(_)) if link.open() => return None,
                _ => self.clear_if(&link).await,
            }
            if !reused {
                return None;
            }
        }
        None
    }

    async fn exchange(&self, link: &Link, body: &[u8]) -> Result<Vec<u8>, ThreeError> {
        match (link, &self.speak) {
            (Link::Http(client), Speak::Http(url)) => {
                let (authority, length) = (url.authority(), body.len().to_string());
                let head: [(&str, &[u8]); 7] = [
                    (":method", b"POST"),
                    (":scheme", b"https"),
                    (":authority", authority.as_bytes()),
                    (":path", url.path.as_bytes()),
                    ("content-type", DOH_MIME.as_bytes()),
                    ("accept", DOH_MIME.as_bytes()),
                    ("content-length", length.as_bytes()),
                ];
                let (mut send, mut frames) = client.call(&head).await?;
                let closed = |_| ThreeError::Closed;
                send.write_all(&[&data_head(body.len()), body].concat()).await.map_err(closed)?;
                let _ = send.finish();
                match frames.head().await? {
                    (200..=299, _) => frames.rest(MAX_DNS_MSG).await,
                    _ => Err(ThreeError::Protocol("服务器不肯答")),
                }
            }
            (Link::Plain(quic), _) => {
                let frame = tcp_frame(body).ok_or(ThreeError::Protocol("问题太长"))?;
                let (mut send, mut recv) = quic.open_bi().await.map_err(|_| ThreeError::Closed)?;
                send.write_all(&frame).await.map_err(|_| ThreeError::Closed)?;
                let _ = send.finish();
                let all = recv.read_to_end(MAX_DNS_MSG + 2).await;
                let all = all.map_err(|_| ThreeError::Closed)?;
                let (length, reply) =
                    all.split_first_chunk().ok_or(ThreeError::Protocol("回答不完整"))?;
                let whole = reply.len() == usize::from(u16::from_be_bytes(*length));
                whole.then(|| reply.to_vec()).ok_or(ThreeError::Protocol("回答不完整"))
            }
            (Link::Http(_), Speak::Plain(_)) => Err(ThreeError::Closed),
        }
    }

    async fn get_or_open(&self, env: &DialEnv<'_>) -> Option<(Arc<Link>, bool)> {
        let mut slot = timeout_at(env.deadline, self.link.lock()).await.ok()?;
        if let Some(link) = slot.as_ref().filter(|link| link.open()) {
            return Some((link.clone(), true));
        }
        for (at, _) in env.targets.iter().enumerate() {
            let until = match env.targets.get(at + 1) {
                Some(_) => env.deadline.min(Instant::now() + EACH),
                None => env.deadline,
            };
            if let Ok(Ok(link)) = timeout_at(until, self.open(env, at)).await {
                let link = Arc::new(link);
                *slot = Some(link.clone());
                return Some((link, false));
            }
        }
        None
    }

    async fn open(&self, env: &DialEnv<'_>, at: usize) -> Result<Link, ThreeError> {
        let to = env.targets.get(at).ok_or(ThreeError::Closed)?;
        let (name, alpn) = match &self.speak {
            Speak::Http(url) => (url.cert_name(), &b"h3"[..]),
            Speak::Plain(name) => (name.to_string(), &b"doq"[..]),
        };
        let door = Door::new(env.road.packets(env.via, to).await?, to.port);
        let refusal = Refusal::default();
        let trust = env.hello.trust().map_err(hello::HelloError::from)?;
        let crypto = three::config(trust, None, alpn, refusal.clone())?;
        let at = door.at();
        let quic =
            three::connect(door, at, &name, (crypto, &refusal), quinn::TransportConfig::default());
        let quic = quic.await?;
        Ok(match &self.speak {
            Speak::Http(_) => Link::Http(Client::start(quic).await?),
            Speak::Plain(_) => Link::Plain(quic),
        })
    }

    async fn clear_if(&self, dead: &Arc<Link>) {
        let mut slot = self.link.lock().await;
        if slot.as_ref().is_some_and(|now| Arc::ptr_eq(now, dead)) {
            *slot = None;
        }
    }
}
