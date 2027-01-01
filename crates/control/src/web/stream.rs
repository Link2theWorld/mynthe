//! 网页接口的长连接流：HTTP 分行 JSON 流和 WebSocket 推送。
//!
//! 管：`/traffic`、`/memory`、`/logs` 的 HTTP 持续推送与 WebSocket 推送，
//! 以及 `/connections` 的 WebSocket 推送。没人看时不启定时器也不订日志；
//! 对端收得慢时丢旧的或限时断开，不让内存上涨。
//! 不管：端口监听、鉴权、普通请求分派（在 `mod.rs` 和 `paths.rs`）。

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Weak;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::header::{
    CONNECTION, CONTENT_TYPE, HeaderValue, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY,
    SEC_WEBSOCKET_VERSION, UPGRADE,
};
use http::{HeaderMap, Response, StatusCode};
use hyper::body::{Body, Frame, SizeHint};
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use run::Moved;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::{broadcast, watch};
use tokio::time::{Interval, MissedTickBehavior, interval, timeout};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};

use crate::desk::Desk;
use crate::logs::Line;

use super::shape;

/// 流量和内存每秒报一次。
const TICK: Duration = Duration::from_secs(1);
/// 对端如果卡住不收，写一条 WebSocket 消息最多等这么久就断开。
const WRITE_LIMIT: Duration = Duration::from_secs(10);
/// 限制单条入站 WebSocket 帧与消息大小（这些端点只推不收），防恶意大帧占内存。
const MAX_WS_FRAME: usize = 64 * 1024;
const MAX_WS_WRITE_BUF: usize = 256 * 1024;

/// 哪种实时流。
pub(crate) enum StreamKind {
    Connections {
        interval: Duration,
    },
    Traffic,
    Memory,
    /// 在回 `200`/`101` 之前先订好日志通道，客户端收到握手后立刻发生的日志不会漏。
    Logs {
        rx: broadcast::Receiver<Line>,
        max_level: u8,
        structured: bool,
    },
}

/// 推给 HTTP 响应体的一步状态，不额外 `tokio::spawn`，连接一断立刻跟着停。
enum StreamState {
    Traffic {
        desk: Weak<Desk>,
        prev: Moved,
        tick: Interval,
        stop: watch::Receiver<bool>,
    },
    Memory {
        desk: Weak<Desk>,
        tick: Interval,
        stop: watch::Receiver<bool>,
    },
    Connections {
        desk: Weak<Desk>,
        tick: Interval,
        stop: watch::Receiver<bool>,
    },
    Logs {
        rx: broadcast::Receiver<Line>,
        max_level: u8,
        structured: bool,
        stop: watch::Receiver<bool>,
    },
}

type StepFuture = Pin<Box<dyn Future<Output = Option<(Bytes, StreamState)>> + Send>>;

pub(crate) struct RespBody(Inner);

enum Inner {
    Full(Option<Bytes>),
    Stream(Option<StepFuture>),
}

impl RespBody {
    pub(crate) fn empty() -> Self {
        Self(Inner::Full(None))
    }

    pub(crate) fn full(bytes: Bytes) -> Self {
        if bytes.is_empty() { Self(Inner::Full(None)) } else { Self(Inner::Full(Some(bytes))) }
    }

    fn stream(state: Option<StreamState>) -> Self {
        Self(Inner::Stream(state.map(step_stream)))
    }
}

impl Body for RespBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match &mut self.get_mut().0 {
            Inner::Full(slot) => Poll::Ready(slot.take().map(|b| Ok(Frame::data(b)))),
            Inner::Stream(slot) => {
                let Some(fut) = slot.as_mut() else {
                    return Poll::Ready(None);
                };
                match fut.as_mut().poll(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Some((chunk, next))) => {
                        *slot = Some(step_stream(next));
                        Poll::Ready(Some(Ok(Frame::data(chunk))))
                    }
                    Poll::Ready(None) => {
                        *slot = None;
                        Poll::Ready(None)
                    }
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self.0, Inner::Full(None) | Inner::Stream(None))
    }

    fn size_hint(&self) -> SizeHint {
        match &self.0 {
            Inner::Full(Some(b)) => SizeHint::with_exact(b.len() as u64),
            Inner::Full(None) | Inner::Stream(None) => SizeHint::with_exact(0),
            Inner::Stream(Some(_)) => SizeHint::default(),
        }
    }
}

/// 按 RFC 6455 第 4.2.1 节判断是不是合法的 WebSocket 升级请求。
pub(crate) fn is_ws_upgrade(headers: &HeaderMap) -> bool {
    let upgrade_ws = headers
        .get_all(UPGRADE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case("websocket"));
    let conn_upgrade = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
    upgrade_ws && conn_upgrade
}

/// 构造 `101 Switching Protocols` 握手回应（RFC 6455 第 4.2.2 节）。
pub(crate) fn ws_response(headers: &HeaderMap) -> Result<Response<RespBody>, StatusCode> {
    let version = headers.get(SEC_WEBSOCKET_VERSION).and_then(|v| v.to_str().ok());
    if version != Some("13") {
        return Err(StatusCode::BAD_REQUEST);
    }
    let key = headers
        .get(SEC_WEBSOCKET_KEY)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|k| !k.is_empty() && k.len() <= 64)
        .ok_or(StatusCode::BAD_REQUEST)?;
    let accept = derive_accept_key(key.as_bytes());
    let accept = HeaderValue::from_str(&accept).map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut resp = Response::new(RespBody::empty());
    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let h = resp.headers_mut();
    h.insert(UPGRADE, HeaderValue::from_static("websocket"));
    h.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    h.insert(SEC_WEBSOCKET_ACCEPT, accept);
    Ok(resp)
}

/// 普通 HTTP 长流：一行一个 JSON，不攒旧数据。
pub(crate) fn http_stream(
    desk: Weak<Desk>,
    kind: StreamKind,
    stop: watch::Receiver<bool>,
) -> Response<RespBody> {
    let state = match kind {
        StreamKind::Traffic => {
            let prev = desk.upgrade().map(|d| shape::totals_sum(d.engine())).unwrap_or_default();
            Some(StreamState::Traffic { desk, prev, tick: make_interval(TICK), stop })
        }
        StreamKind::Memory => Some(StreamState::Memory { desk, tick: make_interval(TICK), stop }),
        StreamKind::Logs { rx, max_level, structured } => {
            Some(StreamState::Logs { rx, max_level, structured, stop })
        }
        StreamKind::Connections { interval: step } => {
            Some(StreamState::Connections { desk, tick: make_interval(step), stop })
        }
    };
    let mut resp = Response::new(RespBody::stream(state));
    resp.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

fn step_stream(state: StreamState) -> StepFuture {
    match state {
        StreamState::Traffic { desk, prev, tick, stop } => {
            Box::pin(next_traffic(desk, prev, tick, stop))
        }
        StreamState::Memory { desk, tick, stop } => Box::pin(next_memory(desk, tick, stop)),
        StreamState::Connections { desk, tick, stop } => {
            Box::pin(next_connections(desk, tick, stop))
        }
        StreamState::Logs { rx, max_level, structured, stop } => {
            Box::pin(next_log(rx, max_level, structured, stop))
        }
    }
}

fn make_interval(step: Duration) -> Interval {
    let mut tick = interval(step);
    // 消费端慢了就跳过错过的刻度，绝不补发积压。
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    tick
}

async fn next_traffic(
    desk: Weak<Desk>,
    prev: Moved,
    mut tick: Interval,
    mut stop: watch::Receiver<bool>,
) -> Option<(Bytes, StreamState)> {
    tokio::select! {
        _ = stop.changed() => return None,
        _ = tick.tick() => {}
    }
    let strong = desk.upgrade()?;
    let now = shape::totals_sum(strong.engine());
    let delta =
        Moved { up: now.up.saturating_sub(prev.up), down: now.down.saturating_sub(prev.down) };
    let mut text = shape::traffic_line(delta, now);
    text.push('\n');
    drop(strong);
    Some((Bytes::from(text), StreamState::Traffic { desk, prev: now, tick, stop }))
}

async fn next_memory(
    desk: Weak<Desk>,
    mut tick: Interval,
    mut stop: watch::Receiver<bool>,
) -> Option<(Bytes, StreamState)> {
    tokio::select! {
        _ = stop.changed() => return None,
        _ = tick.tick() => {}
    }
    let strong = desk.upgrade()?;
    let mut text = shape::memory_line(strong.engine().buffers());
    text.push('\n');
    drop(strong);
    Some((Bytes::from(text), StreamState::Memory { desk, tick, stop }))
}

async fn next_connections(
    desk: Weak<Desk>,
    mut tick: Interval,
    mut stop: watch::Receiver<bool>,
) -> Option<(Bytes, StreamState)> {
    tokio::select! {
        _ = stop.changed() => return None,
        _ = tick.tick() => {}
    }
    let strong = desk.upgrade()?;
    let mut text = shape::connections(&strong).to_string();
    text.push('\n');
    drop(strong);
    Some((Bytes::from(text), StreamState::Connections { desk, tick, stop }))
}

async fn next_log(
    mut rx: broadcast::Receiver<Line>,
    max_level: u8,
    structured: bool,
    mut stop: watch::Receiver<bool>,
) -> Option<(Bytes, StreamState)> {
    loop {
        tokio::select! {
            _ = stop.changed() => return None,
            got = rx.recv() => match got {
                Ok(line) if shape::log_rank(line.level) <= max_level => {
                    let mut text = shape::log_line(&line, structured);
                    text.push('\n');
                    return Some((
                        Bytes::from(text),
                        StreamState::Logs { rx, max_level, structured, stop },
                    ));
                }
                Ok(_) | Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => return None,
            }
        }
    }
}

/// 在升级后的同一条连接任务里跑 WebSocket，不留孤儿任务。
pub(crate) async fn run_ws(
    desk: Weak<Desk>,
    upgraded: Upgraded,
    kind: StreamKind,
    stop: watch::Receiver<bool>,
) {
    let mut cfg = WebSocketConfig::default();
    cfg.max_message_size = Some(MAX_WS_FRAME);
    cfg.max_frame_size = Some(MAX_WS_FRAME);
    cfg.max_write_buffer_size = MAX_WS_WRITE_BUF;
    let mut ws =
        WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, Some(cfg)).await;
    match kind {
        StreamKind::Logs { rx, max_level, structured } => {
            ws_logs(&mut ws, rx, max_level, structured, stop).await;
        }
        StreamKind::Traffic => ws_timed(&desk, &mut ws, kind, TICK, stop).await,
        StreamKind::Memory => ws_timed(&desk, &mut ws, kind, TICK, stop).await,
        StreamKind::Connections { interval: step } => {
            ws_timed(&desk, &mut ws, kind, step, stop).await;
        }
    }
    let _ = timeout(Duration::from_secs(1), ws.close(None)).await;
}

type Ws = WebSocketStream<TokioIo<Upgraded>>;

async fn ws_timed(
    desk: &Weak<Desk>,
    ws: &mut Ws,
    kind: StreamKind,
    step: Duration,
    mut stop: watch::Receiver<bool>,
) {
    let mut prev = desk.upgrade().map(|d| shape::totals_sum(d.engine())).unwrap_or_default();
    let mut tick = make_interval(step);
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            incoming = ws.next() => {
                if !handle_client_frame(ws, incoming).await {
                    break;
                }
            }
            _ = tick.tick() => {
                let Some(strong) = desk.upgrade() else { break };
                let text = match kind {
                    StreamKind::Traffic => {
                        let now = shape::totals_sum(strong.engine());
                        let delta = Moved {
                            up: now.up.saturating_sub(prev.up),
                            down: now.down.saturating_sub(prev.down),
                        };
                        prev = now;
                        shape::traffic_line(delta, now)
                    }
                    StreamKind::Memory => shape::memory_line(strong.engine().buffers()),
                    StreamKind::Connections { .. } => shape::connections(&strong).to_string(),
                    StreamKind::Logs { .. } => break,
                };
                drop(strong);
                if !ws_send(ws, Message::text(text)).await {
                    break;
                }
            }
        }
    }
}

async fn ws_logs(
    ws: &mut Ws,
    mut rx: broadcast::Receiver<Line>,
    max_level: u8,
    structured: bool,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            incoming = ws.next() => {
                if !handle_client_frame(ws, incoming).await {
                    break;
                }
            }
            got = rx.recv() => match got {
                Ok(line) if shape::log_rank(line.level) <= max_level => {
                    let text = shape::log_line(&line, structured);
                    if !ws_send(ws, Message::text(text)).await {
                        break;
                    }
                }
                Ok(_) | Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => break,
            }
        }
    }
}

async fn handle_client_frame(
    ws: &mut Ws,
    frame: Option<Result<Message, tokio_tungstenite::tungstenite::Error>>,
) -> bool {
    match frame {
        Some(Ok(Message::Ping(data))) => ws_send(ws, Message::Pong(data)).await,
        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => false,
        Some(Ok(_)) => true,
    }
}

async fn ws_send(ws: &mut Ws, msg: Message) -> bool {
    matches!(timeout(WRITE_LIMIT, ws.send(msg)).await, Ok(Ok(())))
}
