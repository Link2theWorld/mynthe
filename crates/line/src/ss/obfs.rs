//! simple-obfs 插件（HTTP 与 TLS 两种伪装，SIP003）。
//!
//! 管：按 simple-obfs 的公开说明把 TCP 首包伪装成 HTTP/1.1 Upgrade 或 TLS 1.2 ClientHello，
//! 解析并剥离服务器回的伪装头（以及 TLS 模式的 Application Data 分帧），并登记乱数据入口。
//! 不管：Shadowsocks 本身的加密（套在它里面）和真实的 TLS 证书校验（simple-obfs 不做加密）。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use hello::wire::{Put, Reader};
use pool::Held;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::Clock;
use super::crypto::encode_base64;

/// HTTP 回应头上限：防止恶意对端一直不发 `\r\n\r\n` 耗尽内存。
const MAX_HTTP_HEAD: usize = 8192;
/// TLS Application Data 单条记录最大载荷（RFC 5246 第 6.2.1 节）。
const MAX_TLS_PLAIN: usize = 16_384;
/// 首包塞进 ClientHello session_ticket 的最大字节数，确保整条握手记录不超过 16 KB。
const MAX_TLS_FIRST: usize = 15_500;
/// 接收侧允许的最大 TLS 记录长度（含少量余量），超限即拒收。
const MAX_TLS_RECORD: usize = 16_384 + 2048;
/// 服务端伪握手阶段最多允许多少条 Handshake 记录。
const MAX_HANDSHAKE_RECORDS: u8 = 8;

const TLS_CHANGE_CIPHER: u8 = 0x14;
const TLS_HANDSHAKE: u8 = 0x16;
const TLS_APP_DATA: u8 = 0x17;
const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SESSION_TICKET: u16 = 0x0023;

/// simple-obfs 常用的一组 TLS 1.2 密码套件列表。
const CIPHER_SUITES: &[u16] = &[
    0xc02c, 0xc030, 0x009f, 0xcca9, 0xcca8, 0xccaa, 0xc02b, 0xc02f, 0x009e, 0xc024, 0xc028, 0x006b,
    0xc023, 0xc027, 0x0067, 0xc00a, 0xc014, 0x0039, 0xc009, 0xc013, 0x0033, 0x009d, 0x009c, 0x003d,
    0x003c, 0x0035, 0x002f, 0x00ff,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObfsMode {
    Http,
    Tls,
}

#[derive(Clone)]
pub struct ObfsConfig {
    pub mode: ObfsMode,
    pub host: Box<str>,
}

/// 拼 simple-obfs HTTP 模式的伪造请求头（只套在连接头一批数据前）。
pub fn build_http_request(host: &str, initial_len: usize) -> Result<Vec<u8>, &'static str> {
    let mut key_raw = [0u8; 16];
    hello::random(&mut key_raw).map_err(|_| "随机数失败")?;
    let ws_key = encode_base64(&key_raw);
    let head = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/7.88.1\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nContent-Length: {initial_len}\r\n\r\n"
    );
    Ok(head.into_bytes())
}

/// 校验并定位 simple-obfs HTTP 回应头结束位置（`\r\n\r\n` 之后）。
pub fn parse_http_response(buf: &[u8]) -> Result<Option<usize>, &'static str> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut resp = httparse::Response::new(&mut headers);
    let window = buf.get(..buf.len().min(MAX_HTTP_HEAD)).unwrap_or(buf);
    match resp.parse(window) {
        Ok(httparse::Status::Complete(end)) => {
            if resp.version != Some(1) || resp.code.is_none() {
                return Err("HTTP 伪装回应不对");
            }
            Ok(Some(end))
        }
        Ok(httparse::Status::Partial) => {
            if buf.len() >= MAX_HTTP_HEAD {
                Err("HTTP 伪装头太长")
            } else {
                Ok(None)
            }
        }
        Err(_) => Err("HTTP 伪装回应格式不对"),
    }
}

/// 拼 simple-obfs TLS 模式的伪造 ClientHello：把首包塞进 `session_ticket`（0x0023）扩展。
pub fn build_tls_client_hello(
    host: &str,
    payload: &[u8],
    now: u64,
) -> Result<Vec<u8>, &'static str> {
    if payload.len() > MAX_TLS_FIRST {
        return Err("TLS 伪装首包太大");
    }
    let mut rand_tail = [0u8; 28];
    let mut session_id = [0u8; 32];
    hello::random(&mut rand_tail).map_err(|_| "随机数失败")?;
    hello::random(&mut session_id).map_err(|_| "随机数失败")?;

    let mut out = Vec::with_capacity(256 + host.len() + payload.len());
    out.bytes(&[TLS_HANDSHAKE, 0x03, 0x01]);
    out.sized(2, |rec| {
        rec.u8(0x01); // ClientHello
        rec.sized(3, |hello| {
            hello.bytes(&[0x03, 0x03]); // TLS 1.2
            hello.bytes(&(now as u32).to_be_bytes());
            hello.bytes(&rand_tail);
            hello.sized(1, |s| s.bytes(&session_id));
            hello.sized(2, |cs| {
                for &suite in CIPHER_SUITES {
                    cs.u16(suite);
                }
            });
            hello.bytes(&[0x01, 0x00]); // 压缩方式：无
            hello.sized(2, |ext| {
                // session_ticket (0x0023)：simple-obfs 用来夹带首批数据。
                ext.u16(EXT_SESSION_TICKET);
                ext.sized(2, |t| t.bytes(payload));
                // server_name (0x0000)：SNI 域名。
                ext.u16(EXT_SERVER_NAME);
                ext.sized(2, |sni| {
                    sni.sized(2, |list| {
                        list.u8(0x00);
                        list.sized(2, |name| name.bytes(host.as_bytes()));
                    });
                });
                // extended_master_secret / supported_groups / ec_point_formats
                ext.bytes(&[0x00, 0x17, 0x00, 0x00]);
                ext.bytes(&[
                    0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18,
                ]);
                ext.bytes(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
            });
        });
    });
    Ok(out)
}

/// 校验一个 5 字节 TLS 记录头，返回 `(记录类型, 载荷长度)`。
pub fn parse_tls_record_header(head: [u8; 5]) -> Result<(u8, usize), &'static str> {
    let mut r = Reader::new(&head);
    let kind = r.u8().ok_or("TLS 头不完整")?;
    let major = r.u8().ok_or("TLS 头不完整")?;
    let minor = r.u8().ok_or("TLS 头不完整")?;
    let len = usize::from(r.u16().ok_or("TLS 头不完整")?);
    if major != 0x03 || minor > 0x04 || len == 0 || len > MAX_TLS_RECORD {
        return Err("TLS 伪装记录头不对");
    }
    Ok((kind, len))
}

/// 把 `obfs` 伪装层包在底层 TCP 连接外面。
pub enum ObfsStream<T> {
    Http(ObfsHttp<T>),
    Tls(ObfsTls<T>),
}

impl<T> ObfsStream<T> {
    pub fn new(io: T, config: &ObfsConfig, clock: Clock) -> Self {
        match config.mode {
            ObfsMode::Http => Self::Http(ObfsHttp::new(io, config.host.clone())),
            ObfsMode::Tls => Self::Tls(ObfsTls::new(io, config.host.clone(), clock)),
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ObfsStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Http(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ObfsStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Http(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Http(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Http(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

fn poll_flush_held<T: AsyncWrite + Unpin>(
    io: &mut T,
    out: &mut Held,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    while !out.is_empty() {
        let n = ready!(Pin::new(&mut *io).poll_write(cx, out.data()))?;
        if n == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        out.eat(n);
    }
    Poll::Ready(Ok(()))
}

fn take_held(raw: &mut Held, out: &mut ReadBuf<'_>) {
    let take = raw.len().min(out.remaining());
    out.put_slice(raw.data().get(..take).unwrap_or(&[]));
    raw.eat(take);
}

/// simple-obfs HTTP 模式流：头一批写加伪装请求头，头一批读剥伪装回应头，之后直通。
pub struct ObfsHttp<T> {
    io: T,
    host: Box<str>,
    head_sent: bool,
    head_recv: bool,
    out: Held,
    raw: Held,
}

impl<T> ObfsHttp<T> {
    fn new(io: T, host: Box<str>) -> Self {
        Self {
            io,
            host,
            head_sent: false,
            head_recv: false,
            out: Held::default(),
            raw: Held::default(),
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ObfsHttp<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if me.head_recv {
            if !me.raw.is_empty() {
                take_held(&mut me.raw, out);
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut me.io).poll_read(cx, out);
        }
        loop {
            match parse_http_response(me.raw.data()) {
                Ok(Some(end)) => {
                    me.raw.eat(end);
                    me.head_recv = true;
                    if !me.raw.is_empty() {
                        take_held(&mut me.raw, out);
                        return Poll::Ready(Ok(()));
                    }
                    return Pin::new(&mut me.io).poll_read(cx, out);
                }
                Ok(None) => {}
                Err(msg) => {
                    me.raw = Held::default();
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, msg)));
                }
            }
            me.raw.compact();
            let mut room = ReadBuf::new(me.raw.room());
            let polled = Pin::new(&mut me.io).poll_read(cx, &mut room);
            let n = room.filled().len();
            me.raw.fill(n);
            me.raw.release_if_empty();
            ready!(polled)?;
            if n == 0 {
                return if me.raw.is_empty() {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
                };
            }
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ObfsHttp<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(poll_flush_held(&mut me.io, &mut me.out, cx))?;
        if me.head_sent {
            return Pin::new(&mut me.io).poll_write(cx, data);
        }
        let head = build_http_request(&me.host, data.len())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let take = data.len().min(me.out.room().len().saturating_sub(head.len()));
        let head = if take == data.len() {
            head
        } else {
            build_http_request(&me.host, take)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        };
        let total = head.len() + take;
        if let Some(slot) = me.out.room().get_mut(..total)
            && let Some((h_dst, d_dst)) = slot.split_at_mut_checked(head.len())
            && let Some(src) = data.get(..take)
        {
            h_dst.copy_from_slice(&head);
            d_dst.copy_from_slice(src);
        }
        me.out.fill(total);
        me.head_sent = true;
        if let Poll::Ready(Err(e)) = poll_flush_held(&mut me.io, &mut me.out, cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        ready!(poll_flush_held(&mut me.io, &mut me.out, cx))?;
        Pin::new(&mut me.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[derive(Clone, Copy)]
enum TlsReadStage {
    Handshake { seen: u8 },
    Skip { remaining: usize, to_data: bool, seen: u8 },
    DataHead,
    DataBody(usize),
}

/// simple-obfs TLS 模式流：首包塞进伪 ClientHello，后续包分装成 TLS Application Data 记录。
pub struct ObfsTls<T> {
    io: T,
    host: Box<str>,
    clock: Clock,
    sent_hello: bool,
    out: Held,
    hdr: [u8; 5],
    hdr_filled: usize,
    stage: TlsReadStage,
}

impl<T> ObfsTls<T> {
    fn new(io: T, host: Box<str>, clock: Clock) -> Self {
        Self {
            io,
            host,
            clock,
            sent_hello: false,
            out: Held::default(),
            hdr: [0; 5],
            hdr_filled: 0,
            stage: TlsReadStage::Handshake { seen: 0 },
        }
    }
}

impl<T: AsyncRead + Unpin> ObfsTls<T> {
    fn poll_read_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<[u8; 5]>>> {
        while self.hdr_filled < 5 {
            let mut rb = ReadBuf::new(self.hdr.get_mut(self.hdr_filled..).unwrap_or(&mut []));
            ready!(Pin::new(&mut self.io).poll_read(cx, &mut rb))?;
            let n = rb.filled().len();
            if n == 0 {
                return if self.hdr_filled == 0 {
                    Poll::Ready(Ok(None))
                } else {
                    Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
                };
            }
            self.hdr_filled += n;
        }
        self.hdr_filled = 0;
        Poll::Ready(Ok(Some(self.hdr)))
    }

    fn poll_handshake(&mut self, cx: &mut Context<'_>, seen: u8) -> Poll<io::Result<bool>> {
        let Some(hdr) = ready!(self.poll_read_header(cx))? else {
            return if seen == 0 {
                Poll::Ready(Ok(false))
            } else {
                Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
            };
        };
        let (kind, len) = parse_tls_record_header(hdr)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        self.stage = match kind {
            TLS_HANDSHAKE if seen < MAX_HANDSHAKE_RECORDS => {
                TlsReadStage::Skip { remaining: len, to_data: false, seen: seen + 1 }
            }
            TLS_CHANGE_CIPHER if seen > 0 && len <= 256 => {
                TlsReadStage::Skip { remaining: len, to_data: true, seen }
            }
            _ => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS 伪握手记录顺序不对",
                )));
            }
        };
        Poll::Ready(Ok(true))
    }

    fn poll_skip(
        &mut self,
        cx: &mut Context<'_>,
        mut remaining: usize,
        to_data: bool,
        seen: u8,
    ) -> Poll<io::Result<()>> {
        let mut trash = [0u8; 512];
        while remaining > 0 {
            let take = remaining.min(trash.len());
            let mut rb = ReadBuf::new(trash.get_mut(..take).unwrap_or(&mut []));
            ready!(Pin::new(&mut self.io).poll_read(cx, &mut rb))?;
            let n = rb.filled().len();
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            remaining -= n;
            self.stage = TlsReadStage::Skip { remaining, to_data, seen };
        }
        self.stage =
            if to_data { TlsReadStage::DataHead } else { TlsReadStage::Handshake { seen } };
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ObfsTls<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            match me.stage {
                TlsReadStage::Handshake { seen } => {
                    if !ready!(me.poll_handshake(cx, seen))? {
                        return Poll::Ready(Ok(()));
                    }
                }
                TlsReadStage::Skip { remaining, to_data, seen } => {
                    ready!(me.poll_skip(cx, remaining, to_data, seen))?;
                }
                TlsReadStage::DataHead => {
                    let Some(hdr) = ready!(me.poll_read_header(cx))? else {
                        return Poll::Ready(Ok(()));
                    };
                    let (kind, len) = parse_tls_record_header(hdr)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    if kind != TLS_APP_DATA {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "TLS 伪装数据记录类型不对",
                        )));
                    }
                    me.stage = TlsReadStage::DataBody(len);
                }
                TlsReadStage::DataBody(remaining) => {
                    let mut limited = out.take(remaining.min(out.remaining()));
                    ready!(Pin::new(&mut me.io).poll_read(cx, &mut limited))?;
                    let n = limited.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    out.advance(n);
                    me.stage = if n == remaining {
                        TlsReadStage::DataHead
                    } else {
                        TlsReadStage::DataBody(remaining - n)
                    };
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl<T: AsyncWrite + Unpin> ObfsTls<T> {
    fn queue_app_records(&mut self, data: &[u8]) -> usize {
        let mut used = 0;
        while used < data.len() {
            let room = self.out.room().len();
            if room <= 5 {
                break;
            }
            let take = (data.len() - used).min(MAX_TLS_PLAIN).min(room - 5);
            let Ok(len) = u16::try_from(take) else { break };
            let [hi, lo] = len.to_be_bytes();
            if let Some(slot) = self.out.room().get_mut(..5 + take)
                && let Some((head, body)) = slot.split_at_mut_checked(5)
                && let Some(src) = data.get(used..used + take)
            {
                head.copy_from_slice(&[TLS_APP_DATA, 0x03, 0x03, hi, lo]);
                body.copy_from_slice(src);
            }
            self.out.fill(5 + take);
            used += take;
        }
        used
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ObfsTls<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(poll_flush_held(&mut me.io, &mut me.out, cx))?;
        let mut used = 0;
        if !me.sent_hello {
            let first = data.len().min(MAX_TLS_FIRST);
            let hello =
                build_tls_client_hello(&me.host, data.get(..first).unwrap_or(&[]), me.clock.now())
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            let slot = me.out.room().get_mut(..hello.len()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "TLS 伪装首包超出缓冲")
            })?;
            slot.copy_from_slice(&hello);
            me.out.fill(hello.len());
            me.sent_hello = true;
            used += first;
        }
        if used < data.len() {
            used += me.queue_app_records(data.get(used..).unwrap_or(&[]));
        }
        if let Poll::Ready(Err(e)) = poll_flush_held(&mut me.io, &mut me.out, cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(used))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        ready!(poll_flush_held(&mut me.io, &mut me.out, cx))?;
        Pin::new(&mut me.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// 乱数据测试入口：检查 HTTP 回应解析与 TLS 记录头解析对任意字节都不会崩溃。
pub fn fuzz(data: &[u8]) {
    let _ = parse_http_response(data);
    let mut r = Reader::new(data);
    while let Some(head) = r.array::<5>() {
        let Ok((_, len)) = parse_tls_record_header(head) else { break };
        if r.take(len).is_none() {
            break;
        }
    }
}
