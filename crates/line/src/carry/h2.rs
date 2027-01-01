//! HTTP/2 传输（`carry = { h2 = ... }`）和共用的双工 HTTP/2 流包装（`H2Stream`）。
//!
//! 管：在共享的 `h2pool::Pool` 上发起 `PUT` 流并做流量控制。
//! 不管：底层连接池和死连接探测（在 `crate::h2pool`）。

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker, ready};

use bytes::{Buf as _, Bytes};
use h2::client::ResponseFuture;
use h2::{Reason, RecvStream, SendStream};
use http::header::{HeaderValue, USER_AGENT};
use http::{Method, Request, StatusCode, Uri, Version};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::http::{pick, valid_header_value, valid_path};
use crate::h2pool::{CHUNK, Opened, Pool, Seat, failure};
use crate::{BuildError, LineError, Stream};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct H2Spec {
    #[serde(default = "default_path")]
    pub path: Box<str>,
    #[serde(default)]
    pub host: Vec<Box<str>>,
}

fn default_path() -> Box<str> {
    "/".into()
}

pub struct H2Transport {
    pool: Arc<Pool>,
    scheme: &'static str,
    path: Box<str>,
    hosts: Vec<Box<str>>,
    user_agent: HeaderValue,
}

impl H2Transport {
    pub fn new(
        spec: H2Spec,
        pool: Arc<Pool>,
        secure: bool,
        default_host: &str,
        ua: HeaderValue,
    ) -> Result<Self, BuildError> {
        if !valid_path(&spec.path) {
            return Err(BuildError::Field("path"));
        }
        let hosts = if spec.host.is_empty() { vec![default_host.into()] } else { spec.host };
        if !hosts.iter().all(|h| !h.is_empty() && valid_header_value(h)) {
            return Err(BuildError::Field("host"));
        }
        let scheme = if secure { "https" } else { "http" };
        Ok(Self { pool, scheme, path: spec.path, hosts, user_agent: ua })
    }

    pub async fn connect(&self) -> Result<Stream, LineError> {
        let opened = self.pool.open(false, || self.build_request()).await?;
        Ok(Box::new(H2Stream::new(opened)) as Stream)
    }

    pub fn moved(&self) {
        self.pool.leave();
    }

    pub fn close(&self) {
        self.pool.close();
    }

    fn build_request(&self) -> Result<Request<()>, LineError> {
        const BAD: LineError = LineError::Protocol("HTTP/2 请求头写不出来");
        let host = pick(&self.hosts)?;
        let uri = Uri::builder()
            .scheme(self.scheme)
            .authority(host.as_ref())
            .path_and_query(self.path.as_ref())
            .build()
            .map_err(|_| BAD)?;
        let mut req = Request::new(());
        *req.method_mut() = Method::PUT;
        *req.version_mut() = Version::HTTP_2;
        *req.uri_mut() = uri;
        req.headers_mut().insert(USER_AGENT, self.user_agent.clone());
        Ok(req)
    }
}

/// 把一条双工 HTTP/2 流包装成普通字节流，给 `h2` 和 `xhttp`（`stream-one`）用。
pub struct H2Stream {
    send: SendStream<Bytes>,
    incoming: Incoming,
    held: Bytes,
    waiting: Option<Waker>,
    error: Option<LineError>,
    ended: bool,
    /// 丢掉时先收拾流，再让出位子。
    _seat: Seat,
}

enum Incoming {
    Waiting(ResponseFuture),
    Open(RecvStream),
    Finished,
}

impl H2Stream {
    pub fn new(opened: Opened) -> Self {
        Self {
            send: opened.send,
            incoming: Incoming::Waiting(opened.response),
            held: Bytes::new(),
            waiting: None,
            error: None,
            ended: false,
            _seat: opened.seat,
        }
    }

    fn check(&self) -> io::Result<()> {
        self.error.clone().map_or(Ok(()), |e| Err(e.into()))
    }

    fn fail<T>(&mut self, e: LineError) -> Poll<io::Result<T>> {
        self.error = Some(e.clone());
        self.incoming = Incoming::Finished;
        self.held = Bytes::new();
        self.send.send_reset(Reason::CANCEL);
        if let Some(w) = self.waiting.take() {
            w.wake();
        }
        Poll::Ready(Err(e.into()))
    }

    fn poll_response(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Incoming::Waiting(response) = &mut self.incoming else {
            return Poll::Ready(Ok(()));
        };
        let response = match Pin::new(response).poll(cx) {
            Poll::Ready(Ok(response)) => response,
            Poll::Ready(Err(e)) => return self.fail(failure(e)),
            Poll::Pending => {
                self.waiting = Some(cx.waker().clone());
                return Poll::Pending;
            }
        };
        if response.status() != StatusCode::OK {
            return self.fail(LineError::Protocol("HTTP/2 服务器拒绝了请求"));
        }
        self.incoming = Incoming::Open(response.into_body());
        if let Some(w) = self.waiting.take() {
            w.wake();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for H2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        me.check()?;
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        ready!(me.poll_response(cx))?;
        let before = out.filled().len();
        while out.remaining() > 0 {
            let Incoming::Open(incoming) = &mut me.incoming else { break };
            if !me.held.is_empty() {
                let n = me.held.len().min(out.remaining());
                out.put_slice(me.held.get(..n).unwrap_or_default());
                let _ = incoming.flow_control().release_capacity(n);
                me.held.advance(n);
                if me.held.is_empty() {
                    me.held = Bytes::new();
                }
                continue;
            }
            let got = out.filled().len() > before;
            match incoming.poll_data(cx) {
                Poll::Ready(Some(Ok(data))) => me.held = data,
                Poll::Ready(None) => {
                    me.incoming = Incoming::Finished;
                    break;
                }
                Poll::Pending if got => break,
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Err(e))) => {
                    let failed = me.fail(failure(e));
                    return if got { Poll::Ready(Ok(())) } else { failed };
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        me.check()?;
        if me.ended {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let most = data.len().min(CHUNK);
        me.send.reserve_capacity(most);
        loop {
            let room = me.send.capacity();
            if room > 0 {
                let take = room.min(most);
                let piece = Bytes::copy_from_slice(data.get(..take).unwrap_or(data));
                return match me.send.send_data(piece, false) {
                    Ok(()) => Poll::Ready(Ok(take)),
                    Err(e) => me.fail(failure(e)),
                };
            }
            match ready!(me.send.poll_capacity(cx)) {
                Some(Ok(_)) => {}
                Some(Err(e)) => return me.fail(failure(e)),
                None => return me.fail(LineError::Closed),
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.check())
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check()?;
        if !self.ended {
            if let Err(e) = self.send.send_data(Bytes::new(), true) {
                return self.fail(failure(e));
            }
            self.ended = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for H2Stream {
    fn drop(&mut self) {
        if !(self.ended && matches!(self.incoming, Incoming::Finished)) {
            self.send.send_reset(Reason::CANCEL);
        }
    }
}
