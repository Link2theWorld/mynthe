//! 底下的加密连接抽象：把 boring TLS 和 REALITY 的 `TlsStream` 统一成一套读写与脱壳接口。
//!
//! 管：TLS 模式的单记录分步投喂（防止 boring 提前读走脱壳后的原始字节）、登录前字节额度限制、
//! 以及两个方向都脱壳后立即释放 boring 的 `SslStream`。
//! 不管：握手流程本身和上层的报文。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use hello::tls13::TlsStream;
use pool::Held;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_boring::SslStream;

/// 外层 TLS 连接。两种加密实现都支持两方向各自脱壳，脱壳后直接读写 `TcpStream`。
pub enum Transport {
    Tls(BoringTransport),
    Reality(Box<TlsStream>),
}

impl Transport {
    pub fn from_tls(ssl: SslStream<RecordGate>) -> Self {
        Self::Tls(BoringTransport::new(ssl))
    }

    pub fn from_reality(tls: Box<TlsStream>) -> Self {
        Self::Reality(tls)
    }

    /// 什么都没套的。
    pub fn from_tcp(io: TcpStream) -> Self {
        Self::Tls(BoringTransport(BoringState::Raw { io, raw: Held::default() }))
    }

    /// 哪个方向已经脱壳，剩下的就是套接字里的原样字节。
    pub fn bare(&self) -> pool::Bare<'_> {
        match self {
            // 两个方向都脱了才会放掉加密那一层，只脱了一个的不算。
            Self::Tls(BoringTransport(BoringState::Raw { io, raw })) => {
                pool::Bare { read: raw.is_empty().then_some(io), write: Some(io) }
            }
            Self::Tls(_) => pool::Bare::default(),
            Self::Reality(t) => t.bare(),
        }
    }

    /// 解除登录前的读字节上限（登录成功或转给后备网站后调用）。
    pub fn unlimit(&mut self) {
        if let Self::Tls(t) = self {
            t.unlimit();
        }
    }

    /// 打开后，每次最多只解密一条外层 TLS 记录，避免提前读走紧跟在后面的脱壳字节。
    pub fn stepwise(&mut self, on: bool) {
        match self {
            Self::Tls(t) => t.stepwise(on),
            Self::Reality(t) => t.stepwise(on),
        }
    }

    /// 读方向不再解密，直接交出原始字节。
    pub fn read_raw(&mut self) {
        match self {
            Self::Tls(t) => t.read_raw(),
            Self::Reality(t) => t.read_raw(),
        }
    }

    /// 写方向不再加密，直接发原始字节。
    pub fn write_raw(&mut self) {
        match self {
            Self::Tls(t) => t.write_raw(),
            Self::Reality(t) => t.write_raw(),
        }
    }

    /// 等到之前写进外层的密文全部送出。
    pub fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Tls(t) => t.poll_ready(cx),
            Self::Reality(t) => t.poll_ready(cx),
        }
    }
}

impl AsyncRead for Transport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tls(t) => Pin::new(t).poll_read(cx, buf),
            Self::Reality(t) => Pin::new(t).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Transport {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Tls(t) => Pin::new(t).poll_write(cx, buf),
            Self::Reality(t) => Pin::new(t).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tls(t) => Pin::new(t).poll_flush(cx),
            Self::Reality(t) => Pin::new(t).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tls(t) => Pin::new(t).poll_shutdown(cx),
            Self::Reality(t) => Pin::new(t).poll_shutdown(cx),
        }
    }
}

/// 垫在 boring 底下的 TCP 包装：控制登录前字节上限，以及按单条 TLS 记录喂给 boring。
pub struct RecordGate {
    io: Option<TcpStream>,
    raw: Held,
    budget: Option<usize>,
    stepwise: bool,
    record_left: usize,
}

impl RecordGate {
    pub fn new(io: TcpStream, budget: usize, stepwise: bool) -> Self {
        Self { io: Some(io), raw: Held::default(), budget: Some(budget), stepwise, record_left: 0 }
    }

    pub fn unlimit(&mut self) {
        self.budget = None;
    }

    pub fn set_stepwise(&mut self, on: bool) {
        self.stepwise = on;
        if !on {
            self.record_left = 0;
        }
    }

    fn take_parts(&mut self) -> Option<(TcpStream, Held)> {
        let io = self.io.take()?;
        let raw = std::mem::take(&mut self.raw);
        Some((io, raw))
    }

    fn read_more(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        if let Some(0) = self.budget {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "登录前内容太多")));
        }
        let Some(io) = self.io.as_mut() else {
            return Poll::Ready(Ok(0));
        };
        self.raw.compact();
        let room = self.raw.room();
        let cap = self.budget.map_or(room.len(), |b| b.min(room.len()));
        let mut buf = ReadBuf::new(room.get_mut(..cap).unwrap_or(&mut []));
        let polled = Pin::new(io).poll_read(cx, &mut buf);
        let n = buf.filled().len();
        self.raw.fill(n);
        self.raw.release_if_empty();
        if let Some(left) = &mut self.budget {
            *left = left.saturating_sub(n);
        }
        ready!(polled)?;
        Poll::Ready(Ok(n))
    }

    fn read_raw_into(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.raw.is_empty() {
            let n = self.raw.len().min(out.remaining());
            out.put_slice(self.raw.data().get(..n).unwrap_or(&[]));
            self.raw.eat(n);
            return Poll::Ready(Ok(()));
        }
        let Some(io) = self.io.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(io).poll_read(cx, out)
    }
}

impl AsyncRead for RecordGate {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !self.stepwise {
            if !self.raw.is_empty() {
                let n = self.raw.len().min(out.remaining());
                out.put_slice(self.raw.data().get(..n).unwrap_or(&[]));
                self.raw.eat(n);
                return Poll::Ready(Ok(()));
            }
            if let Some(0) = self.budget {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "登录前内容太多",
                )));
            }
            let cap = self.budget.map_or(out.remaining(), |b| b.min(out.remaining()));
            let Some(io) = self.io.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            let mut sub = out.take(cap);
            ready!(Pin::new(io).poll_read(cx, &mut sub))?;
            let n = sub.filled().len();
            out.advance(n);
            if let Some(left) = &mut self.budget {
                *left = left.saturating_sub(n);
            }
            return Poll::Ready(Ok(()));
        }
        if self.record_left == 0 {
            while self.raw.len() < 5 {
                let n = ready!(self.read_more(cx))?;
                if n == 0 {
                    // 对端提前断开，把手里不到 5 字节交出去收尾。
                    let n = self.raw.len().min(out.remaining());
                    out.put_slice(self.raw.data().get(..n).unwrap_or(&[]));
                    self.raw.eat(n);
                    return Poll::Ready(Ok(()));
                }
            }
            if let Some(&[kind, major, _, hi, lo]) = self.raw.data().first_chunk::<5>()
                && (20..=23).contains(&kind)
                && major == 3
            {
                self.record_left = 5 + usize::from(u16::from_be_bytes([hi, lo]));
            } else {
                // 不是合法 TLS 记录头，交回给 boring 报错。
                self.stepwise = false;
                let n = self.raw.len().min(out.remaining());
                out.put_slice(self.raw.data().get(..n).unwrap_or(&[]));
                self.raw.eat(n);
                return Poll::Ready(Ok(()));
            }
        }
        if self.raw.is_empty() {
            let n = ready!(self.read_more(cx))?;
            if n == 0 {
                return Poll::Ready(Ok(()));
            }
        }
        let take = out.remaining().min(self.record_left).min(self.raw.len());
        out.put_slice(self.raw.data().get(..take).unwrap_or(&[]));
        self.raw.eat(take);
        self.record_left -= take;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for RecordGate {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(io) = self.io.as_mut() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        Pin::new(io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(io) = self.io.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(io) = self.io.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(io).poll_shutdown(cx)
    }
}

/// boring 服务端连接，支持各自脱壳并在双方向脱壳后丢弃 `SslStream`。
pub struct BoringTransport(BoringState);

enum BoringState {
    Tls { ssl: Box<SslStream<RecordGate>>, read_raw: bool, write_raw: bool },
    Raw { io: TcpStream, raw: Held },
}

impl BoringTransport {
    fn new(ssl: SslStream<RecordGate>) -> Self {
        Self(BoringState::Tls { ssl: Box::new(ssl), read_raw: false, write_raw: false })
    }

    fn unlimit(&mut self) {
        if let BoringState::Tls { ssl, .. } = &mut self.0 {
            ssl.get_mut().unlimit();
        }
    }

    fn stepwise(&mut self, on: bool) {
        if let BoringState::Tls { ssl, read_raw: false, .. } = &mut self.0 {
            ssl.get_mut().set_stepwise(on);
        }
    }

    fn read_raw(&mut self) {
        if let BoringState::Tls { ssl, read_raw, .. } = &mut self.0 {
            *read_raw = true;
            ssl.get_mut().set_stepwise(false);
        }
        self.maybe_drop_ssl();
    }

    fn write_raw(&mut self) {
        if let BoringState::Tls { write_raw, .. } = &mut self.0 {
            *write_raw = true;
        }
        self.maybe_drop_ssl();
    }

    fn maybe_drop_ssl(&mut self) {
        let both = matches!(self.0, BoringState::Tls { read_raw: true, write_raw: true, .. });
        if !both {
            return;
        }
        if let BoringState::Tls { ssl, .. } = &mut self.0
            && let Some((io, raw)) = ssl.get_mut().take_parts()
        {
            self.0 = BoringState::Raw { io, raw };
        }
    }

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            BoringState::Tls { ssl, write_raw: false, .. } => Pin::new(&mut **ssl).poll_flush(cx),
            BoringState::Tls { ssl, write_raw: true, .. } => Pin::new(ssl.get_mut()).poll_flush(cx),
            BoringState::Raw { io, .. } => Pin::new(io).poll_flush(cx),
        }
    }
}

impl AsyncRead for BoringTransport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.0 {
            BoringState::Tls { ssl, read_raw: false, .. } => {
                Pin::new(&mut **ssl).poll_read(cx, out)
            }
            BoringState::Tls { ssl, read_raw: true, .. } => ssl.get_mut().read_raw_into(cx, out),
            BoringState::Raw { io, raw } => {
                if !raw.is_empty() {
                    let n = raw.len().min(out.remaining());
                    out.put_slice(raw.data().get(..n).unwrap_or(&[]));
                    raw.eat(n);
                    return Poll::Ready(Ok(()));
                }
                Pin::new(io).poll_read(cx, out)
            }
        }
    }
}

impl AsyncWrite for BoringTransport {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.0 {
            BoringState::Tls { ssl, write_raw: false, .. } => {
                Pin::new(&mut **ssl).poll_write(cx, buf)
            }
            BoringState::Tls { ssl, write_raw: true, .. } => {
                Pin::new(ssl.get_mut()).poll_write(cx, buf)
            }
            BoringState::Raw { io, .. } => Pin::new(io).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            BoringState::Tls { ssl, write_raw: false, .. } => Pin::new(&mut **ssl).poll_flush(cx),
            BoringState::Tls { ssl, write_raw: true, .. } => Pin::new(ssl.get_mut()).poll_flush(cx),
            BoringState::Raw { io, .. } => Pin::new(io).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            BoringState::Tls { ssl, write_raw: false, .. } => {
                Pin::new(&mut **ssl).poll_shutdown(cx)
            }
            BoringState::Tls { ssl, write_raw: true, .. } => {
                Pin::new(ssl.get_mut()).poll_shutdown(cx)
            }
            BoringState::Raw { io, .. } => Pin::new(io).poll_shutdown(cx),
        }
    }
}
