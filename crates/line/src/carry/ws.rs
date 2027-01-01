//! WebSocket 传输（RFC 6455，`carry = { ws = ... }`）。
//!
//! 管：按 Chrome 顺序发 HTTP/1.1 升级握手、核对 `Sec-WebSocket-Accept`、
//! `early` 首批数据放进指定头、并把帧编解码接到异步字节流上。
//! 不管：帧格式细节（在 `ws_frame.rs`）、外层加密（在 `secure`）。

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use pool::Held;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::http::{check_headers, parse_response, valid_header_value, valid_path, valid_token};
use super::ws_frame::{FrameDecoder, FrameEvent, OP_BIN, OP_CLOSE, OP_PONG, encode_frame};
use crate::h2pool::{base64, base64url};
use crate::{BuildError, LineError, Stream};

/// RFC 6455 第 1.3 节规定的握手魔串。
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// 一次发的二进制帧内容上限：加上 8 字节帧头刚好是一条 16 KB 的 TLS 记录。
const MAX_WRITE_CHUNK: usize = 16 * 1024 - 8;
/// `early` 上限（64 KB），HTTP 请求头不可能装得下更大的数据。
const MAX_EARLY: usize = 64 * 1024;
/// 等待发出的控制回应队列上限，防止对方狂发 ping 撑爆内存。
const MAX_CTRL_QUEUE: usize = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WsSpec {
    #[serde(default = "default_path")]
    pub path: Box<str>,
    pub host: Option<Box<str>>,
    #[serde(default)]
    pub headers: BTreeMap<Box<str>, Box<str>>,
    #[serde(default)]
    pub early: usize,
    #[serde(default = "default_early_header")]
    pub early_header: Box<str>,
}

fn default_path() -> Box<str> {
    "/".into()
}

fn default_early_header() -> Box<str> {
    "Sec-WebSocket-Protocol".into()
}

pub struct WsConfig {
    path: Box<str>,
    host: Box<str>,
    headers: Vec<(Box<str>, Box<str>)>,
    user_agent: Box<str>,
    /// 从哪个网页来的。浏览器一定会写，就当是同一个网站自己的网页。
    origin: Box<str>,
    pub early: usize,
    early_header: Box<str>,
}

impl WsConfig {
    pub fn parse(
        spec: WsSpec,
        default_host: &str,
        ua: &str,
        secure: bool,
    ) -> Result<Self, BuildError> {
        if !valid_path(&spec.path) {
            return Err(BuildError::Field("path"));
        }
        let host = spec.host.as_deref().unwrap_or(default_host);
        if host.is_empty() || !valid_header_value(host) {
            return Err(BuildError::Field("host"));
        }
        check_headers(&spec.headers)?;
        if spec.early > MAX_EARLY {
            return Err(BuildError::Field("early"));
        }
        if !valid_token(&spec.early_header) {
            return Err(BuildError::Field("early_header"));
        }
        Ok(Self {
            path: spec.path,
            host: host.into(),
            headers: spec.headers.into_iter().collect(),
            user_agent: ua.into(),
            origin: format!("{}://{host}", if secure { "https" } else { "http" }).into(),
            early: spec.early,
            early_header: spec.early_header,
        })
    }

    /// 构造 HTTP/1.1 升级请求，返回报文字节和期望的 `Sec-WebSocket-Accept`。
    /// 有哪些头、什么次序，照真的 Chrome 打开 WebSocket 时录下来的排。
    /// 只差一个压缩扩展：写上了，对方答应以后就得会解压。
    pub fn build_request(&self, early_data: &[u8]) -> Result<(Vec<u8>, String), LineError> {
        let mut nonce = [0u8; 16];
        hello::random(&mut nonce)?;
        let key = base64(&nonce);
        let accept = expected_accept(&key);
        let find = |name: &str| {
            self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| &**v)
        };
        let mut req = Vec::with_capacity(384 + early_data.len() * 4 / 3);
        req.extend_from_slice(b"GET ");
        req.extend_from_slice(self.path.as_bytes());
        req.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        req.extend_from_slice(self.host.as_bytes());
        req.extend_from_slice(b"\r\nConnection: Upgrade\r\nPragma: ");
        req.extend_from_slice(find("Pragma").unwrap_or("no-cache").as_bytes());
        req.extend_from_slice(b"\r\nCache-Control: ");
        req.extend_from_slice(find("Cache-Control").unwrap_or("no-cache").as_bytes());
        req.extend_from_slice(b"\r\nUser-Agent: ");
        req.extend_from_slice(find("User-Agent").unwrap_or(&self.user_agent).as_bytes());
        req.extend_from_slice(b"\r\nUpgrade: websocket\r\nOrigin: ");
        req.extend_from_slice(find("Origin").unwrap_or(&self.origin).as_bytes());
        req.extend_from_slice(b"\r\nSec-WebSocket-Version: 13\r\nAccept-Encoding: ");
        // 不加密时浏览器不提后两种压缩。
        let packs = if self.origin.starts_with("https") {
            "gzip, deflate, br, zstd"
        } else {
            "gzip, deflate"
        };
        req.extend_from_slice(find("Accept-Encoding").unwrap_or(packs).as_bytes());
        req.extend_from_slice(b"\r\nAccept-Language: ");
        req.extend_from_slice(find("Accept-Language").unwrap_or("en-US,en;q=0.9").as_bytes());
        req.extend_from_slice(b"\r\nSec-WebSocket-Key: ");
        req.extend_from_slice(key.as_bytes());
        req.extend_from_slice(b"\r\n");
        if !early_data.is_empty() {
            let encoded = base64url(early_data);
            req.extend_from_slice(self.early_header.as_bytes());
            req.extend_from_slice(b": ");
            req.extend_from_slice(encoded.as_bytes());
            req.extend_from_slice(b"\r\n");
        }
        self.append_extra_headers(&mut req, !early_data.is_empty());
        req.extend_from_slice(b"\r\n");
        Ok((req, accept))
    }

    fn append_extra_headers(&self, req: &mut Vec<u8>, has_early: bool) {
        const RESERVED: &[&str] = &[
            "Host",
            "Connection",
            "Pragma",
            "Cache-Control",
            "User-Agent",
            "Upgrade",
            "Origin",
            "Sec-WebSocket-Version",
            "Accept-Encoding",
            "Accept-Language",
            "Sec-WebSocket-Key",
        ];
        for (k, v) in &self.headers {
            if RESERVED.iter().any(|r| k.eq_ignore_ascii_case(r))
                || (has_early && k.eq_ignore_ascii_case(&self.early_header))
            {
                continue;
            }
            req.extend_from_slice(k.as_bytes());
            req.extend_from_slice(b": ");
            req.extend_from_slice(v.as_bytes());
            req.extend_from_slice(b"\r\n");
        }
    }

    /// `early == 0` 时在 `connect` 里立刻完成握手。
    pub async fn connect(&self, mut io: Stream) -> Result<Stream, LineError> {
        if self.early > 0 {
            return Ok(Box::new(WsStream::lazy(io, self)) as Stream);
        }
        let (req, accept) = self.build_request(&[])?;
        io.write_all(&req).await.map_err(|_| LineError::Closed)?;
        io.flush().await.map_err(|_| LineError::Closed)?;
        let mut down = Held::default();
        loop {
            if let Some(resp) = parse_response(down.data()).map_err(LineError::Protocol)? {
                verify_handshake(&resp, &accept)?;
                down.eat(resp.head_len);
                return Ok(Box::new(WsStream::open(io, down)) as Stream);
            }
            down.compact();
            let n = tokio::io::AsyncReadExt::read(&mut io, down.room())
                .await
                .map_err(|_| LineError::Closed)?;
            down.fill(n);
            down.release_if_empty();
            if n == 0 {
                return Err(LineError::Closed);
            }
        }
    }
}

pub fn expected_accept(key: &str) -> String {
    let mut hasher = boring::sha::Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WS_GUID.as_bytes());
    base64(&hasher.finish())
}

pub fn verify_handshake(resp: &super::http::ParsedResponse, accept: &str) -> Result<(), LineError> {
    let ok = resp.code == 101
        && resp.header("Upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
        && resp.has_token("Connection", "upgrade")
        && resp.header("Sec-WebSocket-Accept").is_some_and(|v| v.trim() == accept);
    if ok { Ok(()) } else { Err(LineError::Protocol("WebSocket 握手回应不对")) }
}

enum Handshake {
    /// `early > 0`：等第一批数据进来再拼进升级头里发出。
    WaitingWrite(Box<WsConfig>),
    /// 升级请求已发出，正在等 101 回应并核对 `Sec-WebSocket-Accept`。
    ReadingReply(String),
    Open,
}

pub struct WsStream {
    io: Stream,
    handshake: Handshake,
    down: Held,
    decoder: FrameDecoder,
    /// 待发送的字节（升级请求或单个已加掩码的帧）。发完释放。
    out: Vec<u8>,
    out_at: usize,
    /// 收到 ping/close 时排队的控制回应帧。
    ctrl_out: Vec<u8>,
    ctrl_at: usize,
    read_eof: bool,
    close_sent: bool,
    /// 我方说完了。
    done: bool,
}

impl WsStream {
    fn open(io: Stream, down: Held) -> Self {
        Self {
            io,
            handshake: Handshake::Open,
            down,
            decoder: FrameDecoder::default(),
            out: Vec::new(),
            out_at: 0,
            ctrl_out: Vec::new(),
            ctrl_at: 0,
            read_eof: false,
            close_sent: false,
            done: false,
        }
    }

    fn lazy(io: Stream, cfg: &WsConfig) -> Self {
        let copy = WsConfig {
            path: cfg.path.clone(),
            host: cfg.host.clone(),
            headers: cfg.headers.clone(),
            user_agent: cfg.user_agent.clone(),
            origin: cfg.origin.clone(),
            early: cfg.early,
            early_header: cfg.early_header.clone(),
        };
        Self {
            handshake: Handshake::WaitingWrite(Box::new(copy)),
            ..Self::open(io, Held::default())
        }
    }

    fn start_handshake(&mut self, early: &[u8]) -> io::Result<()> {
        let Handshake::WaitingWrite(cfg) = std::mem::replace(&mut self.handshake, Handshake::Open)
        else {
            return Ok(());
        };
        let (req, accept) = cfg.build_request(early)?;
        self.out = req;
        self.out_at = 0;
        self.handshake = Handshake::ReadingReply(accept);
        Ok(())
    }

    fn poll_drain_buf(
        io: &mut Stream,
        buf: &mut Vec<u8>,
        at: &mut usize,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while *at < buf.len() {
            let slice = buf.get(*at..).unwrap_or(&[]);
            let n = ready!(Pin::new(&mut *io).poll_write(cx, slice))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            *at += n;
        }
        if !buf.is_empty() {
            *buf = Vec::new();
            *at = 0;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Self::poll_drain_buf(&mut self.io, &mut self.out, &mut self.out_at, cx))?;
        Self::poll_drain_buf(&mut self.io, &mut self.ctrl_out, &mut self.ctrl_at, cx)
    }

    /// 确保升级请求已发出，且收到了合法的 `101` 和 `Sec-WebSocket-Accept`。
    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.handshake, Handshake::WaitingWrite(_)) {
            self.start_handshake(&[])?;
        }
        if matches!(self.handshake, Handshake::Open) {
            return Poll::Ready(Ok(()));
        }
        ready!(Self::poll_drain_buf(&mut self.io, &mut self.out, &mut self.out_at, cx))?;
        loop {
            let Handshake::ReadingReply(accept) = &self.handshake else {
                return Poll::Ready(Ok(()));
            };
            if let Some(resp) = parse_response(self.down.data())
                .map_err(|e| io::Error::other(LineError::Protocol(e)))?
            {
                verify_handshake(&resp, accept)?;
                self.down.eat(resp.head_len);
                self.handshake = Handshake::Open;
                return Poll::Ready(Ok(()));
            }
            self.down.compact();
            let mut room = ReadBuf::new(self.down.room());
            let polled = Pin::new(&mut self.io).poll_read(cx, &mut room);
            let n = room.filled().len();
            self.down.fill(n);
            self.down.release_if_empty();
            ready!(polled)?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
        }
    }

    fn queue_ctrl(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        if self.ctrl_out.len() + payload.len() + 14 > MAX_CTRL_QUEUE {
            return Ok(());
        }
        encode_frame(&mut self.ctrl_out, opcode, payload).map_err(io::Error::other)
    }
}

impl AsyncRead for WsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if out.remaining() == 0 || me.read_eof {
            return Poll::Ready(Ok(()));
        }
        ready!(me.poll_handshake(cx))?;
        loop {
            if !me.ctrl_out.is_empty() {
                let _ = Self::poll_drain_buf(&mut me.io, &mut me.ctrl_out, &mut me.ctrl_at, cx)?;
            }
            let event = me
                .decoder
                .next(me.down.data(), out.remaining())
                .map_err(|e| io::Error::other(LineError::Protocol(e)))?;
            match event {
                FrameEvent::Data { skip, take } => {
                    out.put_slice(me.down.data().get(skip..skip + take).unwrap_or(&[]));
                    me.down.eat(skip + take);
                    return Poll::Ready(Ok(()));
                }
                FrameEvent::Ping { used, payload } => {
                    me.down.eat(used);
                    me.queue_ctrl(OP_PONG, &payload)?;
                }
                FrameEvent::Pong { used } => me.down.eat(used),
                FrameEvent::Close { used } => {
                    me.down.eat(used);
                    if !me.close_sent {
                        let _ = me.queue_ctrl(OP_CLOSE, &1000u16.to_be_bytes());
                        me.close_sent = true;
                        let _ =
                            Self::poll_drain_buf(&mut me.io, &mut me.ctrl_out, &mut me.ctrl_at, cx);
                    }
                    me.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                FrameEvent::NeedMore { used } => {
                    me.down.eat(used);
                    me.down.compact();
                    let mut room = ReadBuf::new(me.down.room());
                    let polled = Pin::new(&mut me.io).poll_read(cx, &mut room);
                    let n = room.filled().len();
                    me.down.fill(n);
                    me.down.release_if_empty();
                    ready!(polled)?;
                    if n == 0 {
                        if me.decoder.at_boundary() {
                            me.read_eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                }
            }
        }
    }
}

impl AsyncWrite for WsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Handshake::WaitingWrite(cfg) = &me.handshake {
            let take = data.len().min(cfg.early);
            me.start_handshake(data.get(..take).unwrap_or(data))?;
            if let Poll::Ready(Err(e)) =
                Self::poll_drain_buf(&mut me.io, &mut me.out, &mut me.out_at, cx)
            {
                return Poll::Ready(Err(e));
            }
            return Poll::Ready(Ok(take));
        }
        ready!(me.poll_handshake(cx))?;
        ready!(me.poll_drain_pending(cx))?;
        if me.done || me.close_sent {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let take = data.len().min(MAX_WRITE_CHUNK);
        let piece = data.get(..take).unwrap_or(data);
        encode_frame(&mut me.out, OP_BIN, piece).map_err(io::Error::other)?;
        me.out_at = 0;
        if let Poll::Ready(Err(e)) =
            Self::poll_drain_buf(&mut me.io, &mut me.out, &mut me.out_at, cx)
        {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if matches!(me.handshake, Handshake::WaitingWrite(_)) {
            me.start_handshake(&[])?;
        }
        ready!(me.poll_drain_pending(cx))?;
        Pin::new(&mut me.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        me.done = true;
        if !me.read_eof {
            // WebSocket 没有“只关一半”：一说关闭，对方还没说完的就收不到了。等对方也说完再关。
            return self.poll_flush(cx);
        }
        if matches!(me.handshake, Handshake::Open) && !me.close_sent {
            ready!(me.poll_drain_pending(cx))?;
            encode_frame(&mut me.out, OP_CLOSE, &1000u16.to_be_bytes())
                .map_err(io::Error::other)?;
            me.out_at = 0;
            me.close_sent = true;
        }
        ready!(me.poll_drain_pending(cx))?;
        Pin::new(&mut me.io).poll_shutdown(cx)
    }
}
