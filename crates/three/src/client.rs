//! 一条 HTTP/3 连接：发请求，读回应的头和内容。

use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};

use hello::HelloError;
use hello::wire::Reader;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{
    AsyncUdpSocket, ClientConfig, Connection, ConnectionError, Endpoint, EndpointConfig, ReadError,
    RecvStream, SendStream, TokioRuntime, TransportConfig, VarInt, WriteError,
};
use tokio::io::ReadBuf;
use tokio::sync::Mutex;
use tokio::task::AbortHandle;

use crate::qpack::{Field, pack, unpack};
use crate::tls::Refusal;
use crate::wire::{number, put_number, put_sized};
use crate::{ThreeError, tls};

const DATA: u64 = 0;
const HEADERS: u64 = 1;
const CANCEL_PUSH: u64 = 3;
const SETTINGS: u64 = 4;
const GOAWAY: u64 = 7;
const MAX_PUSH: u64 = 13;
/// 一组头最大多少，写在设置里（编号 6）告诉对方。
const MOST_HEAD: u32 = 64 << 10;
/// 留给以后用的帧编号，对方必须当没看见（RFC 9114 第 7.2.8 节）。
const NUDGE: [u8; 2] = [0x21, 0];
/// 不想要了（RFC 9114 第 8.1 节的 `H3_REQUEST_CANCELLED`）。
const CANCELLED: VarInt = VarInt::from_u32(0x10c);

/// 连上服务器并握好手。`at` 是 QUIC 以为服务器在哪里，`socket` 自己知道真的往哪里发。
pub async fn connect(
    socket: Arc<dyn AsyncUdpSocket>,
    at: SocketAddr,
    sni: &str,
    (crypto, refusal): (rustls::ClientConfig, &Refusal),
    transport: TransportConfig,
) -> Result<Connection, ThreeError> {
    let crypto = QuicClientConfig::try_from(crypto).map_err(|_| HelloError::Crypto)?;
    let mut config = ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(transport));
    let runtime = Arc::new(TokioRuntime);
    let endpoint =
        Endpoint::new_with_abstract_socket(EndpointConfig::default(), None, socket, runtime)?;
    let connecting = endpoint.connect_with(config, at, sni);
    let connecting = connecting.map_err(|_| ThreeError::Protocol("QUIC 的参数不对"))?;
    connecting.await.map_err(|e| reason(&e, refusal))
}

fn reason(e: &ConnectionError, refusal: &tls::Refusal) -> ThreeError {
    if let Some(why) = refusal.get() {
        return HelloError::Cert(*why).into();
    }
    match e {
        ConnectionError::TimedOut => ThreeError::Timeout,
        // TLS 的报警代号放在 0x100 以上（RFC 9001 第 4.8 节）。
        ConnectionError::TransportError(e) => match u64::from(e.code) {
            code @ 0x100..0x200 => HelloError::Alert(code as u8).into(),
            _ => ThreeError::Protocol("QUIC 握手没成"),
        },
        ConnectionError::ConnectionClosed(_) => ThreeError::Protocol("服务器不肯握手"),
        _ => ThreeError::Closed,
    }
}

/// 丢掉就关。
pub struct Client {
    pub quic: Connection,
    /// 关了服务器会断开连接（RFC 9114 第 6.2.1 节），所以要留着。
    control: Mutex<SendStream>,
    /// 服务器说它要走了，不再收新的请求。
    leaving: Arc<AtomicBool>,
    listener: AbortHandle,
}

impl Drop for Client {
    fn drop(&mut self) {
        self.listener.abort();
        self.quic.close(VarInt::from_u32(0), b"");
    }
}

/// 一个发出去的请求：接着发内容用的，和读回应用的。
pub type Call = (SendStream, Frames);

impl Client {
    pub async fn start(quic: Connection) -> Result<Self, ThreeError> {
        let mut control = quic.open_uni().await.map_err(|_| ThreeError::Closed)?;
        // 流的种类是 0（控制流），接着是设置。两张表的大小默认就是零，不用写。
        let (mut hello, mut settings) = (vec![0], Vec::new());
        put_number(&mut settings, 6);
        put_number(&mut settings, MOST_HEAD.into());
        put_number(&mut hello, SETTINGS);
        put_sized(&mut hello, &settings);
        control.write_all(&hello).await.map_err(|_| ThreeError::Closed)?;
        let leaving = Arc::new(AtomicBool::new(false));
        let listener = tokio::spawn(listen(quic.clone(), leaving.clone())).abort_handle();
        Ok(Self { quic, control: Mutex::new(control), leaving, listener })
    }

    /// 还能放新的请求。
    pub fn open(&self) -> bool {
        self.quic.close_reason().is_none() && !self.leaving.load(Ordering::Relaxed)
    }

    /// 发一点没有意义的东西，只为让对方回一个“收到”。
    pub async fn nudge(&self) -> Result<(), ThreeError> {
        self.control.lock().await.write_all(&NUDGE).await.map_err(|_| ThreeError::Closed)
    }

    /// 发请求的头。名字要是小写的，带冒号的排在前面。
    pub async fn call(&self, head: &[(&str, &[u8])]) -> Result<Call, ThreeError> {
        let (mut send, recv) = self.quic.open_bi().await.map_err(|_| ThreeError::Closed)?;
        let block = pack(head);
        let mut out = Vec::with_capacity(block.len() + 8);
        put_number(&mut out, HEADERS);
        put_sized(&mut out, &block);
        send.write_all(&out).await.map_err(|e| broken(&e))?;
        Ok((send, Frames::new(recv)))
    }
}

/// 听服务器开的几条流。只有“我要走了”有用，别的读过去就算。
async fn listen(quic: Connection, leaving: Arc<AtomicBool>) {
    while let Ok(mut stream) = quic.accept_uni().await {
        let leaving = leaving.clone();
        tokio::spawn(async move {
            let mut kind = [0];
            if stream.read_exact(&mut kind).await.is_err() {
                return;
            }
            if kind != [0] {
                while let Ok(Some(_)) = stream.read_chunk(usize::MAX, true).await {}
                return;
            }
            let mut frames = Frames::new(stream);
            while let Ok(Some((kind, _))) = poll_fn(|cx| frames.poll_begin(cx)).await {
                if kind == GOAWAY {
                    leaving.store(true, Ordering::Relaxed);
                }
                frames.skip = true;
            }
        });
    }
}

fn broken(e: &WriteError) -> ThreeError {
    match e {
        WriteError::Stopped(_) => ThreeError::Protocol("服务器不收这个请求"),
        _ => ThreeError::Closed,
    }
}

/// 一帧内容的开头。后面紧跟着 `len` 字节内容。
pub fn data_head(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    put_number(&mut out, DATA);
    put_number(&mut out, len as u64);
    out
}

/// 一条流上收到的帧。自己不留缓冲：几千条闲着的流也不占地方。
pub struct Frames {
    recv: RecvStream,
    /// 还没收全的帧头。
    part: [u8; 16],
    have: usize,
    /// 现在这一帧还有多少没读。
    left: u64,
    /// 现在这一帧不要，读过去就算。
    skip: bool,
}

impl Frames {
    fn new(recv: RecvStream) -> Self {
        Self { recv, part: [0; 16], have: 0, left: 0, skip: false }
    }

    /// 等回应的头。前面的“请稍等”跳过去。
    pub async fn head(&mut self) -> Result<(u16, Vec<Field>), ThreeError> {
        const BAD: ThreeError = ThreeError::Protocol("回应头读不懂");
        loop {
            let (kind, len) = poll_fn(|cx| self.poll_begin(cx)).await?.ok_or(ThreeError::Closed)?;
            match kind {
                HEADERS => {}
                DATA => return Err(ThreeError::Protocol("还没有回应头就来了内容")),
                _ => {
                    self.skip = true;
                    continue;
                }
            }
            let len = usize::try_from(len).ok().filter(|n| *n <= MOST_HEAD as usize);
            let mut block = vec![0; len.ok_or(ThreeError::Protocol("回应头太长"))?];
            self.recv.read_exact(&mut block).await.map_err(|_| ThreeError::Closed)?;
            self.left = 0;
            let fields = unpack(&block).ok_or(BAD)?;
            let status = fields.iter().find(|(name, _)| **name == *b":status").ok_or(BAD)?;
            let status = std::str::from_utf8(&status.1).ok().and_then(|s| s.parse().ok());
            match status.ok_or(BAD)? {
                100..200 => {}
                status => return Ok((status, fields)),
            }
        }
    }

    /// 读到下一帧的开头为止，回种类和长度。对方说完了是空的。
    fn poll_begin(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<(u64, u64)>, ThreeError>> {
        loop {
            while self.left > 0 {
                if !self.skip {
                    return Poll::Ready(Err(ThreeError::Protocol("上一帧还没读完")));
                }
                let mut waste = [0; 2048];
                let mut waste = ReadBuf::new(&mut waste);
                if ready!(self.poll_body(cx, &mut waste))? == 0 {
                    return Poll::Ready(Err(ThreeError::Closed));
                }
            }
            self.skip = false;
            // 一个字节一个字节地要，帧头以外的一点也不多拿。
            let mut one = [0];
            let mut one = ReadBuf::new(&mut one);
            ready!(self.recv.poll_read_buf(cx, &mut one)).map_err(|e| lost(&e))?;
            let Some(byte) = one.filled().first() else {
                let whole = self.have == 0;
                return Poll::Ready(whole.then_some(None).ok_or(ThreeError::Closed));
            };
            if let Some(slot) = self.part.get_mut(self.have) {
                *slot = *byte;
            }
            self.have += 1;
            let mut r = Reader::new(self.part.get(..self.have).unwrap_or_default());
            if let (Some(kind), Some(len)) = (number(&mut r), number(&mut r)) {
                (self.have, self.left) = (0, len);
                return Poll::Ready(Ok(Some((kind, len))));
            }
        }
    }

    /// 现在这一帧里的内容，回读到几个字节。
    fn poll_body(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<Result<usize, ThreeError>> {
        let most = usize::try_from(self.left).unwrap_or(usize::MAX).min(out.remaining());
        let mut room = ReadBuf::new(out.initialize_unfilled_to(most));
        ready!(self.recv.poll_read_buf(cx, &mut room)).map_err(|e| lost(&e))?;
        let got = room.filled().len();
        out.advance(got);
        self.left -= got as u64;
        Poll::Ready(Ok(got))
    }

    /// 读内容。一点没读到又没出错，就是对方说完了。
    pub fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<Result<(), ThreeError>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.left == 0 || self.skip {
            match ready!(self.poll_begin(cx))? {
                None => return Poll::Ready(Ok(())),
                Some((DATA, _)) => {}
                // 这几种不许出现在请求的流上（RFC 9114 第 7.2 节）。
                Some((CANCEL_PUSH | SETTINGS | GOAWAY | MAX_PUSH, _)) => {
                    return Poll::Ready(Err(ThreeError::Protocol("帧放错了地方")));
                }
                Some(_) => self.skip = true,
            }
        }
        match ready!(self.poll_body(cx, out))? {
            0 => Poll::Ready(Err(ThreeError::Closed)),
            _ => Poll::Ready(Ok(())),
        }
    }

    /// 读完整的内容，最多这么多字节。
    pub async fn rest(&mut self, most: usize) -> Result<Vec<u8>, ThreeError> {
        let (mut all, mut room) = (Vec::new(), vec![0; 4096]);
        loop {
            let mut buf = ReadBuf::new(&mut room);
            poll_fn(|cx| self.poll_read(cx, &mut buf)).await?;
            if buf.filled().is_empty() {
                return Ok(all);
            }
            if all.len() + buf.filled().len() > most {
                return Err(ThreeError::Protocol("回应太大"));
            }
            all.extend_from_slice(buf.filled());
        }
    }

    /// 不要了，告诉对方不用再发。
    pub fn cancel(&mut self) {
        let _ = self.recv.stop(CANCELLED);
    }
}

fn lost(e: &ReadError) -> ThreeError {
    match e {
        ReadError::Reset(_) => ThreeError::Protocol("服务器中断了回应"),
        _ => ThreeError::Closed,
    }
}

/// 发到一半不要了。
pub fn abandon(send: &mut SendStream) {
    let _ = send.reset(CANCELLED);
}

/// 出错时交给读写的人。
impl From<ThreeError> for io::Error {
    fn from(e: ThreeError) -> Self {
        Self::other(e)
    }
}
