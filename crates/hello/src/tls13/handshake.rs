//! TLS 1.3 客户端握手（RFC 8446 第 2 节的一个来回）。
//!
//! 只认 TLS 1.3，不做会话恢复、不做客户端证书、不接受重来一次的请求：
//! 走这里的只有 REALITY 服务器，它用不到这些。对方是谁由调用者传进来的 `check` 判断。

use pool::{Held, Wire};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::keys::{Keys, Schedule, SecretBytes, Suite, kind};
use super::records;
use super::share::Shares;
use super::stream::TlsStream;
use crate::HelloError;
use crate::compose::SESSION_ID_AT;
use crate::shape::ext;
use crate::wire::{Put, Reader};

mod message {
    pub const SERVER_HELLO: u8 = 2;
    pub const ENCRYPTED_EXTENSIONS: u8 = 8;
    pub const CERTIFICATE: u8 = 11;
    pub const CERTIFICATE_VERIFY: u8 = 15;
    pub const FINISHED: u8 = 20;
}

/// 第 4.1.3 节：随机数是这个值时，其实是“请重来一次”。
const RETRY: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];
/// 服务器整段握手最长允许多少。真的证书链一般几千字节。
const MAX_FLIGHT: usize = 1 << 17;

/// 我们打的招呼。
pub struct Offer {
    /// 整条 ClientHello，不含记录头。
    pub message: Vec<u8>,
    pub ciphers: Vec<u16>,
    pub shares: Shares,
}

/// 服务器用来证明身份的东西。
pub struct Proof<'a> {
    /// 头一张证书的 DER。
    pub leaf: &'a [u8],
    pub scheme: u16,
    pub signature: &'a [u8],
    /// 签名签的内容（第 4.4.3 节）。
    pub signed: Vec<u8>,
}

struct Greeting {
    suite: Suite,
    shared: SecretBytes,
}

pub async fn handshake(
    mut io: Wire,
    offer: Offer,
    check: impl FnOnce(&Proof<'_>) -> Result<(), HelloError>,
) -> Result<TlsStream, HelloError> {
    let mut first = Vec::with_capacity(offer.message.len() + 5);
    // 头一条记录写 TLS 1.0，和 Chrome 一样。
    first.bytes(&[kind::HANDSHAKE, 3, 1]);
    first.sized(2, |v| v.bytes(&offer.message));
    io.write_all(&first).await?;
    io.flush().await?;

    let mut inbox = Inbox { io: &mut io, raw: Held::default(), pending: Vec::new(), total: 0 };
    let mut log = offer.message.clone();
    let hello = inbox.message(None, message::SERVER_HELLO).await?;
    let greeting = server_hello(&hello, &offer)?;
    let suite = greeting.suite;
    log.extend_from_slice(&hello);
    if !inbox.pending.is_empty() {
        return Err(HelloError::Peer("加密前多出了内容"));
    }

    let schedule = Schedule::new(suite, &greeting.shared)?;
    let so_far = suite.hash(&log)?;
    let ours = schedule.traffic("c hs traffic", &so_far)?;
    let theirs = schedule.traffic("s hs traffic", &so_far)?;
    let mut open = Keys::new(suite, theirs.clone())?;

    flight(&mut inbox, &mut open, &mut log, suite, &theirs, check).await?;
    let raw = inbox.raw;

    let done = suite.hash(&log)?;
    let master = schedule.into_master()?;
    let mut seal = Keys::new(suite, ours.clone())?;
    let mut last = vec![kind::CHANGE_CIPHER, 3, 3, 0, 1, 1]; // 兼容老设备的空动作，Chrome 也发
    let mut finished = vec![message::FINISHED];
    let mac = suite.finished(&ours, &done)?;
    finished.sized(3, |v| v.bytes(&mac));
    let at = last.len();
    last.resize(at + super::keys::sealed_len(finished.len()), 0);
    seal.seal(kind::HANDSHAKE, &finished, last.get_mut(at..).unwrap_or(&mut []))?;
    io.write_all(&last).await?;
    io.flush().await?;

    let open = Keys::new(suite, master.traffic("s ap traffic", &done)?)?;
    let seal = Keys::new(suite, master.traffic("c ap traffic", &done)?)?;
    Ok(TlsStream::new(io, raw, open, seal))
}

/// 服务器加密的那几条：扩展、证书、证书签名、结束。
async fn flight(
    inbox: &mut Inbox<'_>,
    open: &mut Keys,
    log: &mut Vec<u8>,
    suite: Suite,
    theirs: &SecretBytes,
    check: impl FnOnce(&Proof<'_>) -> Result<(), HelloError>,
) -> Result<(), HelloError> {
    log.extend(inbox.message(Some(open), message::ENCRYPTED_EXTENSIONS).await?);
    let certificate = inbox.message(Some(open), message::CERTIFICATE).await?;
    log.extend_from_slice(&certificate);
    let transcript = suite.hash(log)?;
    let verify = inbox.message(Some(open), message::CERTIFICATE_VERIFY).await?;
    log.extend_from_slice(&verify);
    let leaf = leaf(&certificate).ok_or(HelloError::Peer("证书报文读不懂"))?;
    let bad = HelloError::Peer("证书签名报文读不懂");
    let (scheme, signature) = signature(&verify).ok_or(bad)?;
    let mut signed = vec![b' '; 64];
    signed.bytes(b"TLS 1.3, server CertificateVerify\0");
    signed.bytes(&transcript);
    check(&Proof { leaf, scheme, signature, signed })?;

    let expected = suite.finished(theirs, &suite.hash(log)?)?;
    let finished = inbox.message(Some(open), message::FINISHED).await?;
    if !same(finished.get(4..).unwrap_or(&[]), &expected) {
        return Err(HelloError::Peer("握手校验不对"));
    }
    log.extend_from_slice(&finished);
    if inbox.pending.is_empty() {
        Ok(())
    } else {
        Err(HelloError::Peer("握手末尾多出了内容"))
    }
}

/// 固定时间的比较，长度不同直接算不等。
pub fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && boring::memcmp::eq(a, b)
}

struct Inbox<'a> {
    io: &'a mut Wire,
    raw: Held,
    /// 已解密、还没读走的握手报文。
    pending: Vec<u8>,
    total: usize,
}

impl Inbox<'_> {
    /// 等下一条握手报文，必须是 `want` 这一种。返回整条，含 4 字节头。
    async fn message(
        &mut self,
        mut keys: Option<&mut Keys>,
        want: u8,
    ) -> Result<Vec<u8>, HelloError> {
        loop {
            let mut r = Reader::new(&self.pending);
            if let Some(kind) = r.u8()
                && kind != want
            {
                return Err(HelloError::Peer("握手报文的顺序不对"));
            }
            if r.vec24().is_some() {
                let len = self.pending.len() - r.rest().len();
                let rest = self.pending.split_off(len);
                return Ok(std::mem::replace(&mut self.pending, rest));
            }
            self.fill(keys.as_deref_mut()).await?;
        }
    }

    async fn fill(&mut self, mut keys: Option<&mut Keys>) -> Result<(), HelloError> {
        loop {
            if let Some(record) = records::next(&mut self.raw, keys.as_deref_mut())? {
                let body = self.raw.data().get(..record.len).unwrap_or(&[]);
                self.total += record.len;
                if self.total > MAX_FLIGHT {
                    return Err(HelloError::Peer("握手太长"));
                }
                let got = match record.kind {
                    kind::HANDSHAKE => {
                        self.pending.extend_from_slice(body);
                        true
                    }
                    kind::CHANGE_CIPHER if body == [1] => false,
                    kind::ALERT => return Err(HelloError::Alert(records::alert(body))),
                    _ => return Err(HelloError::Peer("握手里混进了别的记录")),
                };
                self.raw.eat(record.len + record.tail);
                if got {
                    return Ok(());
                }
                continue;
            }
            self.raw.compact();
            let n = self.io.read(self.raw.room()).await?;
            self.raw.fill(n);
            if n == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
            }
        }
    }
}

fn server_hello(message: &[u8], offer: &Offer) -> Result<Greeting, HelloError> {
    let unread = || HelloError::Peer("ServerHello 读不懂");
    let mut r = Reader::new(message);
    r.take(4).ok_or_else(unread)?;
    let version = r.u16().ok_or_else(unread)?;
    let random = r.array::<32>().ok_or_else(unread)?;
    let echo = r.vec8().ok_or_else(unread)?.rest();
    let cipher = r.u16().ok_or_else(unread)?;
    let compression = r.u8().ok_or_else(unread)?;
    if random == RETRY {
        return Err(HelloError::Peer("要求重新打招呼"));
    }
    let sent = offer.message.get(SESSION_ID_AT..).and_then(|m| m.get(..echo.len()));
    if version != 0x0303 || compression != 0 || echo.len() != 32 || sent != Some(echo) {
        return Err(HelloError::Peer("不是 TLS 1.3"));
    }
    let suite = Suite::find(cipher).filter(|_| offer.ciphers.contains(&cipher));
    let suite = suite.ok_or(HelloError::Peer("选了我们没给的密码套件"))?;

    let mut list = r.vec16().ok_or_else(unread)?;
    let (mut tls13, mut share) = (false, None);
    while !list.is_empty() {
        let id = list.u16().ok_or_else(unread)?;
        let mut body = list.vec16().ok_or_else(unread)?;
        match id {
            ext::VERSIONS => tls13 = body.rest() == [3, 4],
            ext::KEY_SHARE => {
                let group = body.u16().ok_or_else(unread)?;
                share = Some((group, body.vec16().ok_or_else(unread)?.rest()));
            }
            _ => return Err(HelloError::Peer("ServerHello 里有多余的扩展")),
        }
    }
    let (group, key) = share.filter(|_| tls13).ok_or(HelloError::Peer("不是 TLS 1.3"))?;
    Ok(Greeting { suite, shared: offer.shares.agree(group, key)? })
}

/// 证书报文里的头一张证书（第 4.4.2 节）。
fn leaf(message: &[u8]) -> Option<&[u8]> {
    let mut r = Reader::new(message);
    r.take(4)?;
    r.vec8()?.is_empty().then_some(())?;
    Some(r.vec24()?.vec24()?.rest())
}

fn signature(message: &[u8]) -> Option<(u16, &[u8])> {
    let mut r = Reader::new(message);
    r.take(4)?;
    let scheme = r.u16()?;
    Some((scheme, r.vec16()?.rest()))
}

/// 乱数据测试的入口：当成服务器发来的各种报文去读。
pub fn fuzz(data: &[u8]) {
    let _ = leaf(data);
    let _ = signature(data);
    if let Ok(shares) = Shares::generate() {
        let offer = Offer { message: vec![0; 80], ciphers: vec![0x1301, 0x1302], shares };
        let _ = server_hello(data, &offer);
    }
    let mut raw = Held::default();
    let n = data.len().min(raw.room().len());
    raw.room().iter_mut().zip(data).for_each(|(to, from)| *to = *from);
    raw.fill(n);
    while let Ok(Some(record)) = records::next(&mut raw, None) {
        raw.eat(record.len + record.tail);
    }
}
