//! 传输层的加密段：不加密、TLS（经 `hello::browser`）、REALITY（经 `hello::reality`）。
//!
//! 管：读 `secure` 设置、拨号并完成 TLS/REALITY 握手、给需要脱壳或复用 HTTP/2 的上层交出流。
//! 不管：证书核对本身（全在 `hello`）、上层传输帧格式。

use std::sync::Arc;

use boring::ssl::SslMode;
use hello::HelloError;
use hello::browser::{Alpn, SslStream, Want};
use hello::reality::Reality;
use hello::template::hex;
use hello::tls13::TlsStream;
use model::{Dest, Host};
use serde::Deserialize;

use super::hide::{Hide, HideSpec};
use crate::h2pool::Connector;
use crate::pulse::Pulse;
use crate::shell::{Below, Tracked, watch};
use crate::{BuildError, Dial, LineError, Stream, Wire};

/// 原始的外层加密连接，专供 `vless` 的 `xtls-rprx-vision` 脱壳用。
pub enum RawTls {
    Reality(Box<TlsStream>),
    Tls(SslStream<Wire>),
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecureSpec {
    Tls(TlsSpec),
    Reality(RealitySpec),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsSpec {
    pub sni: Box<str>,
    pub alpn: Option<Vec<Box<str>>>,
    pub pin_sha256: Option<Box<str>>,
    /// 写了就隐藏网站名。
    pub ech: Option<HideSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealitySpec {
    pub sni: Box<str>,
    pub public_key: Box<str>,
    #[serde(default)]
    pub short_id: Box<str>,
}

pub enum Secure {
    None,
    Tls(TlsConfig),
    Reality(Reality),
}

pub struct TlsConfig {
    pub sni: Box<str>,
    pub alpn: Option<Vec<Vec<u8>>>,
    pub pin: Option<[u8; 32]>,
    pub hide: Option<Hide>,
}

impl Secure {
    pub fn parse(spec: Option<SecureSpec>, force_http1: bool) -> Result<Self, BuildError> {
        match spec {
            None => Ok(Self::None),
            Some(SecureSpec::Tls(t)) => Ok(Self::Tls(parse_tls(t, force_http1)?)),
            Some(SecureSpec::Reality(r)) => Ok(Self::Reality(parse_reality(r)?)),
        }
    }

    pub fn is_secure(&self) -> bool {
        !matches!(self, Self::None)
    }

    pub fn is_reality(&self) -> bool {
        matches!(self, Self::Reality(_))
    }

    pub fn sni(&self) -> Option<&str> {
        match self {
            Self::None => None,
            Self::Tls(t) => Some(&t.sni),
            Self::Reality(r) => Some(&r.server_name),
        }
    }

    /// 显式只允许 HTTP/1.1（没有 `h2`）时返回真。
    pub fn http1_only(&self) -> bool {
        match self {
            Self::Tls(t) => t.alpn.as_ref().is_some_and(|list| !list.iter().any(|p| p == b"h2")),
            _ => false,
        }
    }

    /// 建一条普通字节流：底下的连接上按设置套 TLS（带读缓冲壳）或 REALITY。
    pub async fn connect(
        &self,
        dial: &dyn Dial,
        hello: &hello::Hello,
        server: &Dest,
    ) -> Result<Stream, LineError> {
        match self {
            Self::None => Ok(wire(dial, server).await?.into_stream()),
            Self::Tls(t) => {
                let below = |wire| Below::new(wire, None);
                Ok(Box::new(open_tls(hello, t, dial, server, below).await?) as Stream)
            }
            Self::Reality(r) => {
                let tls = r.connect(wire(dial, server).await?, &hello.shape).await?;
                Ok(Box::new(tls) as Stream)
            }
        }
    }

    /// 给 `vless` + `xtls-rprx-vision` 用：TLS 下不垫 `Below`，免得脱壳前多读出明文后面的字节。
    pub async fn connect_raw_tls(
        &self,
        dial: &dyn Dial,
        hello: &hello::Hello,
        server: &Dest,
    ) -> Result<RawTls, LineError> {
        match self {
            Self::Reality(r) => {
                let tls = r.connect(wire(dial, server).await?, &hello.shape).await?;
                Ok(RawTls::Reality(Box::new(tls)))
            }
            Self::Tls(t) => Ok(RawTls::Tls(open_tls(hello, t, dial, server, |wire| wire).await?)),
            Self::None => Err(LineError::Protocol("flow 需要外层加密")),
        }
    }

    /// 给共享 HTTP/2 连接池用的连接器。
    pub fn h2_connector(
        self: &Arc<Self>,
        dial: Arc<dyn Dial>,
        hello: Arc<hello::Hello>,
        server: Dest,
    ) -> Connector {
        let secure = self.clone();
        Arc::new(move || {
            let (secure, dial, hello, server) =
                (secure.clone(), dial.clone(), hello.clone(), server.clone());
            Box::pin(async move {
                let pulse = Arc::new(Pulse::new());
                let below = |wire| Below::watched(wire, pulse.clone(), &*dial);
                match &*secure {
                    Self::None => {
                        let plain = below(wire(&*dial, &server).await?);
                        Ok((Box::new(plain) as Stream, pulse))
                    }
                    Self::Tls(t) => {
                        let tls = open_tls(&hello, t, &*dial, &server, below).await?;
                        if tls.ssl().selected_alpn_protocol() != Some(b"h2") {
                            return Err(LineError::Protocol("服务器不支持 HTTP/2"));
                        }
                        Ok((Box::new(tls) as Stream, pulse))
                    }
                    Self::Reality(r) => {
                        let wire = wire(&*dial, &server).await?;
                        watch(&pulse, &wire, &*dial);
                        let tls = r.connect(wire, &hello.shape).await?;
                        Ok((Box::new(Tracked::new(tls, pulse.clone())) as Stream, pulse))
                    }
                }
            })
        })
    }
}

async fn wire(dial: &dyn Dial, server: &Dest) -> Result<Wire, LineError> {
    dial.wire(server).await.map_err(LineError::dial)
}

/// 拨通，再握手。隐藏网站名的公钥旧了，就换成新的再来一次。
async fn open_tls<S>(
    hello: &hello::Hello,
    t: &TlsConfig,
    dial: &dyn Dial,
    server: &Dest,
    wrap: impl Fn(Wire) -> S,
) -> Result<SslStream<S>, LineError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let Some(hide) = &t.hide else {
        return connect_tls(hello, t, None, wrap(wire(dial, server).await?)).await;
    };
    let list = hide.list(dial).await?;
    match connect_tls(hello, t, Some(&list), wrap(wire(dial, server).await?)).await {
        Err(LineError::Hello(HelloError::Hidden(fresh))) if hide.replace(&list, fresh.clone()) => {
            let list = hide.list(dial).await?;
            connect_tls(hello, t, Some(&list), wrap(wire(dial, server).await?)).await
        }
        done => done,
    }
}

async fn connect_tls<S>(
    hello: &hello::Hello,
    t: &TlsConfig,
    ech: Option<&[u8]>,
    io: S,
) -> Result<SslStream<S>, LineError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let refs: Option<Vec<&[u8]>> =
        t.alpn.as_ref().map(|list| list.iter().map(Vec::as_slice).collect());
    let alpn = match &refs {
        Some(list) => Alpn::Only(list),
        None => Alpn::Chrome,
    };
    let want = Want { name: &t.sni, alpn, pin: t.pin.as_ref(), ech };
    let mut tls = hello.browser()?.connect_as(&want, io).await?;
    // 允许异步写入在 WANT_WRITE 后使用移动后的缓冲、允许部分写入，并在空闲时释放内部 TLS 缓冲。
    tls.ssl_mut().set_mode(
        SslMode::AUTO_RETRY
            | SslMode::ACCEPT_MOVING_WRITE_BUFFER
            | SslMode::ENABLE_PARTIAL_WRITE
            | SslMode::RELEASE_BUFFERS,
    );
    Ok(tls)
}

fn parse_tls(t: TlsSpec, force_http1: bool) -> Result<TlsConfig, BuildError> {
    if Host::parse(&t.sni).is_err() {
        return Err(BuildError::Field("sni"));
    }
    let pin = match t.pin_sha256.as_deref().map(|s| hex(s)?.try_into().ok()) {
        Some(None) => return Err(BuildError::Field("pin_sha256")),
        found => found.flatten(),
    };
    let alpn = if force_http1 {
        Some(vec![b"http/1.1".to_vec()])
    } else if let Some(list) = t.alpn {
        let mut out = Vec::with_capacity(list.len());
        for item in list {
            let bytes = item.as_bytes();
            if bytes.is_empty()
                || bytes.len() > 255
                || !bytes.iter().all(|b| (0x21..=0x7e).contains(b))
            {
                return Err(BuildError::Field("alpn"));
            }
            out.push(bytes.to_vec());
        }
        Some(out)
    } else {
        None
    };
    let hide = t.ech.map(|spec| Hide::parse(spec, &t.sni)).transpose()?;
    // 对方是地址时本来就不写网站名，没有可藏的。
    if hide.is_some() && !matches!(Host::parse(&t.sni), Ok(Host::Name(_))) {
        return Err(BuildError::Field("sni"));
    }
    Ok(TlsConfig { sni: t.sni, alpn, pin, hide })
}

fn parse_reality(r: RealitySpec) -> Result<Reality, BuildError> {
    if !matches!(Host::parse(&r.sni), Ok(Host::Name(_))) {
        return Err(BuildError::Field("sni"));
    }
    let public_key = decode_base64url(&r.public_key).ok_or(BuildError::Field("public_key"))?;
    let id = hex(&r.short_id).filter(|id| id.len() <= 8).ok_or(BuildError::Field("short_id"))?;
    let mut short_id = [0; 8];
    short_id.iter_mut().zip(id).for_each(|(to, from)| *to = from);
    Ok(Reality { public_key, short_id, server_name: r.sni })
}

/// 不带补位的 base64url（RFC 4648 第 5 节）解成 32 字节。
pub fn decode_base64url(text: &str) -> Option<[u8; 32]> {
    decode_base64(text)?.try_into().ok()
}

/// 两种字母表都认，带不带补位都行。
pub(super) fn decode_base64(text: &str) -> Option<Vec<u8>> {
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let (mut out, mut bits, mut have) = (Vec::with_capacity(text.len() / 4 * 3 + 3), 0u32, 0);
    for c in text.trim_end_matches('=').bytes() {
        let c = match c {
            b'+' => b'-',
            b'/' => b'_',
            c => c,
        };
        let value = LETTERS.iter().position(|l| *l == c)?;
        bits = bits << 6 | u32::try_from(value).ok()?;
        have += 6;
        if have >= 8 {
            have -= 8;
            out.push(u8::try_from(bits >> have & 0xff).ok()?);
        }
    }
    Some(out)
}
