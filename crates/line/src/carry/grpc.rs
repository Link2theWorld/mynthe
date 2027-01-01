//! gRPC 传输（`carry = { grpc = ... }`）。
//!
//! 管：在共享的 `h2pool::Pool` 上发起 `POST /{service}/Tun` 流，
//! 按 gRPC over HTTP/2（PROTOCOL-HTTP2.md）5 字节帧头 + protobuf 字节字段（标签 `0x0a`）收发数据。
//! 不管：底层 HTTP/2 连接池（在 `crate::h2pool`）。

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker, ready};

use bytes::{Buf as _, Bytes};
use h2::client::ResponseFuture;
use h2::{Reason, RecvStream, SendStream};
use http::header::{CONTENT_TYPE, HeaderName, HeaderValue, TE, USER_AGENT};
use http::{HeaderMap, Method, Request, StatusCode, Uri, Version};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::h2pool::{CHUNK, Opened, Pool, Seat, failure};
use crate::{BuildError, LineError, Stream};

/// 单条 gRPC 消息上限（4 MiB，和 gRPC 默认上限一致），超过直接断开。
const MAX_GRPC_MSG: usize = 4 << 20;
/// 写一帧时留出 5 字节 gRPC 头 + 1 字节 protobuf 标签 + 最多 4 字节变长整数，保证整帧不超 `CHUNK`。
const MAX_WRITE_PAYLOAD: usize = CHUNK - 10;
/// protobuf 字段 1、wire type 2（length-delimited bytes）：`1 << 3 | 2 = 0x0a`。
const PROTO_DATA_TAG: u8 = 0x0a;
const GRPC_STATUS: HeaderName = HeaderName::from_static("grpc-status");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrpcSpec {
    #[serde(default)]
    pub service: Box<str>,
}

pub struct GrpcTransport {
    pool: Arc<Pool>,
    uri: Uri,
    user_agent: HeaderValue,
}

impl GrpcTransport {
    pub fn new(
        spec: GrpcSpec,
        pool: Arc<Pool>,
        secure: bool,
        host: &str,
        ua: HeaderValue,
    ) -> Result<Self, BuildError> {
        let clean = spec.service.trim_start_matches('/');
        if !clean.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(BuildError::Field("service"));
        }
        let path = format!("/{clean}/Tun");
        let scheme = if secure { "https" } else { "http" };
        let uri = Uri::builder()
            .scheme(scheme)
            .authority(host)
            .path_and_query(path.as_str())
            .build()
            .map_err(|_| BuildError::Field("service"))?;
        Ok(Self { pool, uri, user_agent: ua })
    }

    pub async fn connect(&self) -> Result<Stream, LineError> {
        let opened = self.pool.open(false, || Ok(self.build_request())).await?;
        Ok(Box::new(GrpcStream::new(opened)) as Stream)
    }

    pub fn moved(&self) {
        self.pool.leave();
    }

    pub fn close(&self) {
        self.pool.close();
    }

    fn build_request(&self) -> Request<()> {
        let mut req = Request::new(());
        *req.method_mut() = Method::POST;
        *req.version_mut() = Version::HTTP_2;
        *req.uri_mut() = self.uri.clone();
        let headers = req.headers_mut();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
        headers.insert(TE, HeaderValue::from_static("trailers"));
        headers.insert(USER_AGENT, self.user_agent.clone());
        req
    }
}

enum Incoming {
    Waiting(ResponseFuture),
    Open(RecvStream),
    Trailers(RecvStream),
    Finished,
}

pub struct GrpcStream {
    send: SendStream<Bytes>,
    incoming: Incoming,
    held: Bytes,
    decoder: GrpcDecoder,
    waiting: Option<Waker>,
    error: Option<LineError>,
    ended: bool,
    _seat: Seat,
}

impl GrpcStream {
    fn new(opened: Opened) -> Self {
        Self {
            send: opened.send,
            incoming: Incoming::Waiting(opened.response),
            held: Bytes::new(),
            decoder: GrpcDecoder::default(),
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
        if response.status() != StatusCode::OK || !grpc_status_ok(response.headers()) {
            return self.fail(LineError::Protocol("gRPC 服务器拒绝了请求"));
        }
        self.incoming = Incoming::Open(response.into_body());
        if let Some(w) = self.waiting.take() {
            w.wake();
        }
        Poll::Ready(Ok(()))
    }
}

fn grpc_status_ok(headers: &HeaderMap) -> bool {
    headers.get(&GRPC_STATUS).is_none_or(|v| v.as_bytes() == b"0")
}

impl AsyncRead for GrpcStream {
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
        loop {
            if let Incoming::Trailers(incoming) = &mut me.incoming {
                match ready!(incoming.poll_trailers(cx)) {
                    Ok(Some(tr)) if !grpc_status_ok(&tr) => {
                        return me.fail(LineError::Closed);
                    }
                    Ok(_) => {
                        me.incoming = Incoming::Finished;
                        return Poll::Ready(Ok(()));
                    }
                    Err(e) => return me.fail(failure(e)),
                }
            }
            let Incoming::Open(incoming) = &mut me.incoming else { break };
            if !me.held.is_empty() {
                match me.decoder.next(&me.held, out.remaining()) {
                    Ok(GrpcStep::Data { skip, take }) => {
                        out.put_slice(me.held.get(skip..skip + take).unwrap_or(&[]));
                        let used = skip + take;
                        let _ = incoming.flow_control().release_capacity(used);
                        me.held.advance(used);
                        if me.held.is_empty() {
                            me.held = Bytes::new();
                        }
                        if out.remaining() == 0 {
                            break;
                        }
                        continue;
                    }
                    Ok(GrpcStep::NeedMore { used }) => {
                        let _ = incoming.flow_control().release_capacity(used);
                        me.held.advance(used);
                        if me.held.is_empty() {
                            me.held = Bytes::new();
                        }
                    }
                    Err(why) => {
                        let failed = me.fail(LineError::Protocol(why));
                        return if out.filled().len() > before {
                            Poll::Ready(Ok(()))
                        } else {
                            failed
                        };
                    }
                }
            }
            let got = out.filled().len() > before;
            match incoming.poll_data(cx) {
                Poll::Ready(Some(Ok(data))) => me.held = data,
                Poll::Ready(None) => {
                    if !me.decoder.at_boundary() {
                        let failed = me.fail(LineError::Protocol("gRPC 帧没收完就结束了"));
                        return if got { Poll::Ready(Ok(())) } else { failed };
                    }
                    let Incoming::Open(stream) =
                        std::mem::replace(&mut me.incoming, Incoming::Finished)
                    else {
                        break;
                    };
                    me.incoming = Incoming::Trailers(stream);
                    if got {
                        return Poll::Ready(Ok(()));
                    }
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

impl AsyncWrite for GrpcStream {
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
        let max_payload = data.len().min(MAX_WRITE_PAYLOAD);
        let max_wire = encoded_len(max_payload);
        let min_wire = encoded_len(1);
        me.send.reserve_capacity(max_wire);
        loop {
            let room = me.send.capacity();
            if room >= min_wire {
                // 在当前流控窗口内尽量一次多装，整帧（头 + 内容）放进同一条 DATA 帧。
                let payload_room = if room >= max_wire {
                    max_payload
                } else {
                    room.saturating_sub(9).max(1).min(max_payload)
                };
                let piece = data.get(..payload_room).unwrap_or(data);
                let frame = encode_grpc_frame(piece);
                return match me.send.send_data(frame, false) {
                    Ok(()) => Poll::Ready(Ok(piece.len())),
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

impl Drop for GrpcStream {
    fn drop(&mut self) {
        if !(self.ended && matches!(self.incoming, Incoming::Finished)) {
            self.send.send_reset(Reason::CANCEL);
        }
    }
}

fn varint_len(mut n: usize) -> usize {
    let mut len = 1;
    while n >= 0x80 {
        n >>= 7;
        len += 1;
    }
    len
}

fn encoded_len(payload_len: usize) -> usize {
    5 + 1 + varint_len(payload_len) + payload_len
}

/// 写一条 gRPC 帧：`[0x00 压缩位 1B][消息总长 4B BE][0x0a][变长长度][内容]`。
pub fn encode_grpc_frame(payload: &[u8]) -> Bytes {
    let msg_len = 1 + varint_len(payload.len()) + payload.len();
    let mut buf = Vec::with_capacity(5 + msg_len);
    buf.push(0);
    buf.extend_from_slice(&u32::try_from(msg_len).unwrap_or(0).to_be_bytes());
    buf.push(PROTO_DATA_TAG);
    let mut n = payload.len();
    loop {
        let mut byte = (n & 0x7f) as u8;
        n >>= 7;
        if n > 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if n == 0 {
            break;
        }
    }
    buf.extend_from_slice(payload);
    buf.into()
}

/// gRPC 帧 + protobuf `Hunk { bytes data = 1; }` 流式解码器。
#[derive(Default)]
pub struct GrpcDecoder {
    state: GrpcState,
}

#[derive(Default)]
enum GrpcState {
    #[default]
    Head0,
    Head {
        buf: [u8; 5],
        got: usize,
    },
    Tag(usize),
    Varint {
        left: usize,
        value: usize,
        shift: u32,
    },
    Payload {
        left: usize,
        skip_after: usize,
    },
    Skip(usize),
}

#[derive(Debug, PartialEq, Eq)]
pub enum GrpcStep {
    NeedMore { used: usize },
    Data { skip: usize, take: usize },
}

impl GrpcDecoder {
    pub fn at_boundary(&self) -> bool {
        matches!(self.state, GrpcState::Head0)
    }

    pub fn next(&mut self, data: &[u8], limit: usize) -> Result<GrpcStep, &'static str> {
        let mut at = 0;
        loop {
            match &mut self.state {
                GrpcState::Payload { left, skip_after } if *left > 0 => {
                    let take = (*left).min(data.len().saturating_sub(at)).min(limit);
                    if take == 0 {
                        return Ok(GrpcStep::NeedMore { used: at });
                    }
                    *left -= take;
                    if *left == 0 {
                        let skip = *skip_after;
                        self.state =
                            if skip == 0 { GrpcState::Head0 } else { GrpcState::Skip(skip) };
                    }
                    return Ok(GrpcStep::Data { skip: at, take });
                }
                GrpcState::Payload { skip_after, .. } => {
                    let skip = *skip_after;
                    self.state = if skip == 0 { GrpcState::Head0 } else { GrpcState::Skip(skip) };
                }
                GrpcState::Skip(left) => {
                    let n = (*left).min(data.len().saturating_sub(at));
                    at += n;
                    *left -= n;
                    if *left > 0 {
                        return Ok(GrpcStep::NeedMore { used: at });
                    }
                    self.state = GrpcState::Head0;
                }
                GrpcState::Head0 => {
                    let Some(&b) = data.get(at) else {
                        return Ok(GrpcStep::NeedMore { used: at });
                    };
                    if b != 0 {
                        return Err("gRPC 不支持压缩帧");
                    }
                    at += 1;
                    self.state = GrpcState::Head { buf: [0; 5], got: 1 };
                }
                GrpcState::Head { .. } => {
                    if !self.read_head(data, &mut at)? {
                        return Ok(GrpcStep::NeedMore { used: at });
                    }
                }
                GrpcState::Tag(left) => {
                    let Some(&b) = data.get(at) else {
                        return Ok(GrpcStep::NeedMore { used: at });
                    };
                    at += 1;
                    if b != PROTO_DATA_TAG {
                        return Err("gRPC protobuf 字段标签不对");
                    }
                    let rem = *left - 1;
                    if rem == 0 {
                        return Err("gRPC protobuf 缺少长度");
                    }
                    self.state = GrpcState::Varint { left: rem, value: 0, shift: 0 };
                }
                GrpcState::Varint { .. } => {
                    if !self.read_varint(data, &mut at)? {
                        return Ok(GrpcStep::NeedMore { used: at });
                    }
                }
            }
        }
    }

    fn read_head(&mut self, data: &[u8], at: &mut usize) -> Result<bool, &'static str> {
        let GrpcState::Head { buf, got } = &mut self.state else { return Ok(true) };
        while *got < 5 {
            let Some(&b) = data.get(*at) else { return Ok(false) };
            if let Some(slot) = buf.get_mut(*got) {
                *slot = b;
            }
            *got += 1;
            *at += 1;
        }
        let msg_len = usize::try_from(u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]))
            .map_err(|_| "gRPC 帧太长")?;
        if msg_len > MAX_GRPC_MSG {
            return Err("gRPC 帧太长");
        }
        self.state = if msg_len == 0 { GrpcState::Head0 } else { GrpcState::Tag(msg_len) };
        Ok(true)
    }

    fn read_varint(&mut self, data: &[u8], at: &mut usize) -> Result<bool, &'static str> {
        let GrpcState::Varint { left, value, shift } = &mut self.state else { return Ok(true) };
        let Some(&b) = data.get(*at) else { return Ok(false) };
        *at += 1;
        *left -= 1;
        if *shift >= 28 && b >= 0x10 {
            return Err("gRPC protobuf 长度溢出");
        }
        *value |= usize::from(b & 0x7f) << *shift;
        if b & 0x80 == 0 {
            let payload_len = *value;
            if payload_len > *left {
                return Err("gRPC protobuf 长度超过帧长");
            }
            let skip_after = *left - payload_len;
            self.state = GrpcState::Payload { left: payload_len, skip_after };
        } else {
            if *left == 0 {
                return Err("gRPC protobuf 长度不完整");
            }
            *shift += 7;
        }
        Ok(true)
    }
}

pub fn fuzz(data: &[u8]) {
    for step in [data.len().max(1), 1] {
        let mut dec = GrpcDecoder::default();
        let mut at = 0;
        while at < data.len() {
            let end = (at + step).min(data.len());
            let slice = data.get(at..end).unwrap_or(&[]);
            match dec.next(slice, 64) {
                Ok(GrpcStep::Data { skip, take }) => at += (skip + take).max(1),
                Ok(GrpcStep::NeedMore { used }) => at += used.max(slice.len()),
                Err(_) => break,
            }
        }
    }
}
