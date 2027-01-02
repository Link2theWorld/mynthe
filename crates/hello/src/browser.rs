//! 用浏览器的样子握手，加密由 boring（Chrome 同款组件）负责。走 Naive 时用。
//!
//! 样子全部来自数据文件：这里只把每一项翻译成 boring 的设置。

use std::ffi::{c_int, c_uint};
use std::io::{self, Write};
use std::net::IpAddr;
use std::sync::Arc;

use boring::ssl::{
    CertificateCompressionAlgorithm, CertificateCompressor, Ssl, SslAlert, SslContext, SslMethod,
    SslOptions, SslSignatureAlgorithm, SslVerifyError, SslVerifyMode, SslVersion,
};
use foreign_types::ForeignTypeRef;
use pool::steps::{Step, time};
use tokio::io::{AsyncRead, AsyncWrite};
pub use tokio_boring::SslStream;

use crate::shape::{Shape, ext};
use crate::template::Part;
use crate::trust::{Trust, verify_pinned};
use crate::{CertError, HelloError};

/// brotli 在证书压缩里的编号（RFC 8879 第 7.3 节）。
const BROTLI: u16 = 2;
/// 解压后的证书链最长允许多少。
const MAX_CERTIFICATES: usize = 1 << 17;

/// 一次握手有什么要求。
pub struct Want<'a> {
    /// 要找的域名：写进握手，也用来核对证书。
    pub name: &'a str,
    pub alpn: Alpn<'a>,
    /// 写了就只认指纹（SHA-256）是它的那一张证书。
    pub pin: Option<&'a [u8; 32]>,
    /// 写了就用里面的公钥（`ECHConfigList`）把 `name` 加密，明着写的是公钥里带的那个名字。
    /// 对方解不开就失败，绝不改成明着写。
    pub ech: Option<&'a [u8]>,
}

/// 说明自己会哪几种上层协议。
#[derive(Clone, Copy)]
pub enum Alpn<'a> {
    /// 和浏览器打开网页时一样。
    Chrome,
    /// 只写这几种。没有 `h2` 时，只给 `h2` 用的附加设置也不带，浏览器开 WebSocket 时就是这样。
    Only(&'a [&'a [u8]]),
}

/// 按数据文件设好的 TLS 环境。建一次，之后每条连接共用。
pub struct Browser {
    context: SslContext,
    shares: Vec<u16>,
    alps: Vec<Vec<u8>>,
    ech: bool,
}

impl Browser {
    pub fn new(shape: &Shape, trust: Arc<Trust>) -> Result<Self, HelloError> {
        let mut c = SslContext::builder(SslMethod::tls())?;
        c.set_grease_enabled(shape.ciphers.0.iter().any(|p| matches!(p, Part::Grease(_))));
        c.set_permute_extensions(shape.shuffle);
        let versions = shape.codes(ext::VERSIONS, 1);
        c.set_min_proto_version(version(versions.iter().min())?)?;
        c.set_max_proto_version(version(versions.iter().max())?)?;
        let ciphers = cipher_names(shape)?;
        c.set_strict_cipher_list(&ciphers)?;
        c.set_curves_list(&group_names(shape)?)?;
        let signatures: Vec<_> =
            shape.codes(ext::SIGNATURES, 2).into_iter().map(SslSignatureAlgorithm::from).collect();
        c.set_verify_algorithm_prefs(&signatures)?;
        if shape.body(ext::STATUS).is_some() {
            c.enable_ocsp_stapling();
        }
        if shape.body(ext::SCT).is_some() {
            c.enable_signed_cert_timestamps();
        }
        if shape.body(ext::TICKET).is_none() {
            c.set_options(SslOptions::NO_TICKET);
        }
        match *shape.codes(ext::CERT_COMPRESSION, 1).as_slice() {
            [] => {}
            [BROTLI] => c.add_certificate_compression_algorithm(Brotli)?,
            _ => return Err(HelloError::Shape("证书压缩多了不会的种类")),
        }
        let anchors: Vec<u8> = with_len8(&shape.strings(ext::TRUST_ANCHORS));
        if !anchors.is_empty() {
            c.set_requested_trust_anchors_bytes(&anchors)?;
        }
        c.set_alpn_protos(&with_len8(&shape.strings(ext::ALPN)))?;
        c.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
            verify(ssl, &trust).map_err(|e| {
                SslVerifyError::Invalid(match e {
                    CertError::Expired => SslAlert::CERTIFICATE_EXPIRED,
                    CertError::Untrusted => SslAlert::UNKNOWN_CA,
                    _ => SslAlert::BAD_CERTIFICATE,
                })
            })
        });
        Ok(Self {
            context: c.build(),
            shares: shape.shares(),
            alps: shape.strings(ext::ALPS),
            ech: shape.body(ext::ECH).is_some(),
        })
    }

    /// 握手并核对证书。返回时已经确认对方就是 `name`。
    pub async fn connect<S>(&self, name: &str, io: S) -> Result<SslStream<S>, HelloError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.connect_as(&Want { name, alpn: Alpn::Chrome, pin: None, ech: None }, io).await
    }

    /// 只说 HTTP/1.1。
    pub async fn connect_http1<S>(&self, name: &str, io: S) -> Result<SslStream<S>, HelloError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let alpn = Alpn::Only(&[b"http/1.1"]);
        self.connect_as(&Want { name, alpn, pin: None, ech: None }, io).await
    }

    pub async fn connect_as<S>(&self, want: &Want<'_>, io: S) -> Result<SslStream<S>, HelloError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut ssl = Ssl::new(&self.context)?;
        let mut alps: &[Vec<u8>] = &self.alps;
        if let Alpn::Only(protocols) = want.alpn {
            ssl.set_alpn_protos(&with_len8(protocols))?;
            if !protocols.contains(&b"h2".as_slice()) {
                alps = &[];
            }
        }
        // RFC 6066 第 3 节：这里只许写域名。对方是地址时不写，和 Chrome 一样。
        if want.name.parse::<IpAddr>().is_err() {
            ssl.set_hostname(want.name)?;
        }
        ssl.set_ex_data(
            expected_slot()?,
            Expected { name: want.name.into(), pin: want.pin.copied() },
        );
        match want.ech {
            Some(list) => {
                let bad = |_| HelloError::Shape("隐藏网站名用的公钥读不懂，或者里面没有会用的");
                ssl.set_ech_config_list(list).map_err(bad)?;
            }
            None => ssl.set_enable_ech_grease(self.ech),
        }
        apply_raw(&mut ssl, &self.shares, alps)?;
        let connecting = tokio_boring::SslStreamBuilder::new(ssl, io).connect();
        time(Step::Secure, connecting).await.map_err(|e| failure(&e))
    }
}

/// 这条连接应当找到谁，核对证书时用。
struct Expected {
    name: Box<str>,
    pin: Option<[u8; 32]>,
}

fn expected_slot() -> Result<boring::ex_data::Index<Ssl, Expected>, HelloError> {
    static SLOT: std::sync::OnceLock<Option<boring::ex_data::Index<Ssl, Expected>>> =
        std::sync::OnceLock::new();
    let slot = SLOT.get_or_init(|| Ssl::new_ex_index().ok());
    slot.ok_or(HelloError::Crypto)
}

fn verify(ssl: &mut boring::ssl::SslRef, trust: &Trust) -> Result<(), CertError> {
    let result = check(ssl, trust);
    if let Err(e) = result {
        LAST.set(Some(e));
    }
    result
}

fn check(ssl: &boring::ssl::SslRef, trust: &Trust) -> Result<(), CertError> {
    let slot = expected_slot().map_err(|_| CertError::Broken)?;
    let expected = ssl.ex_data(slot).ok_or(CertError::WrongName)?;
    let chain = ssl.peer_cert_chain().ok_or(CertError::Broken)?;
    let ders: Result<Vec<Vec<u8>>, _> = chain.iter().map(boring::x509::X509Ref::to_der).collect();
    let ders = ders.map_err(|_| CertError::Broken)?;
    // 对方没解开加密的名字：它只能证明自己是明着写的那个，证明了才信它给的新公钥。
    // 握手接着还是会失败。
    if let Some(public) = ssl.get_ech_name_override() {
        let public = std::str::from_utf8(public).map_err(|_| CertError::WrongName)?;
        return trust.verify(&ders, public);
    }
    match &expected.pin {
        Some(pin) => verify_pinned(ders.first().ok_or(CertError::Broken)?, pin, &expected.name),
        None => trust.verify(&ders, &expected.name),
    }
}

thread_local! {
    /// 核对证书失败的原因。boring 的报错只剩一个代号，这里留下具体是哪一种。
    static LAST: std::cell::Cell<Option<CertError>> = const { std::cell::Cell::new(None) };
}

fn failure<S>(e: &tokio_boring::HandshakeError<S>) -> HelloError {
    let cert = LAST.take();
    if let Some(ssl) = e.ssl().filter(|ssl| ssl.get_ech_name_override().is_some()) {
        // 只有这一种错时，BoringSSL 才准许去拿新公钥。
        let sure = cert.is_none() && e.to_string().contains("ECH_REJECTED");
        let fresh = sure.then(|| ssl.get_ech_retry_configs()).flatten();
        return HelloError::Hidden(fresh.map(Into::into));
    }
    if let Some(cert) = cert {
        return HelloError::Cert(cert);
    }
    match e.as_io_error() {
        Some(io) => io::Error::new(io.kind(), "握手时断开").into(),
        None => HelloError::Peer("浏览器式握手失败"),
    }
}

/// boring 没有包好的两个设置：附带哪几份密钥、ALPS 协议设置。
#[allow(unsafe_code)] // 只有直接调 BoringSSL 才能设，指针都来自活着的 `ssl` 和切片
fn apply_raw(ssl: &mut Ssl, shares: &[u16], alps: &[Vec<u8>]) -> Result<(), HelloError> {
    let done = |code: c_int| if code == 1 { Ok(()) } else { Err(HelloError::Crypto) };
    let raw = ssl.as_ptr();
    // SAFETY: `raw` 在整个函数里有效；BoringSSL 会复制传进去的内容，不留指针。
    unsafe {
        done(boring_sys::SSL_set1_client_key_shares(raw, shares.as_ptr(), shares.len()))?;
        for proto in alps {
            done(boring_sys::SSL_add_application_settings(
                raw,
                proto.as_ptr(),
                proto.len(),
                std::ptr::null(),
                0,
            ))?;
        }
    }
    Ok(())
}

fn with_len8(items: &[impl AsRef<[u8]>]) -> Vec<u8> {
    let mut out = Vec::new();
    for item in items.iter().map(AsRef::as_ref) {
        out.push(u8::try_from(item.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(item);
    }
    out
}

/// TLS 1.2 的套件要按名字设。1.3 的由 boring 决定，顺序由测试去核对。
fn cipher_names(shape: &Shape) -> Result<String, HelloError> {
    let old = shape.cipher_codes().into_iter().filter(|c| c >> 8 != 0x13);
    let name = |c| boring::ssl::SslCipher::from_value(c).map(|c| c.name());
    let names: Option<Vec<_>> = old.map(name).collect();
    Ok(names.ok_or(HelloError::Shape("有不会的密码套件"))?.join(":"))
}

fn version(code: Option<&u16>) -> Result<Option<SslVersion>, HelloError> {
    match code {
        Some(0x0303) => Ok(Some(SslVersion::TLS1_2)),
        Some(0x0304) => Ok(Some(SslVersion::TLS1_3)),
        _ => Err(HelloError::Shape("有不会的 TLS 版本")),
    }
}

fn group_names(shape: &Shape) -> Result<String, HelloError> {
    let name = |code| match code {
        0x11ec => Some("X25519MLKEM768"),
        0x001d => Some("X25519"),
        0x0017 => Some("P-256"),
        0x0018 => Some("P-384"),
        0x0019 => Some("P-521"),
        _ => None,
    };
    let names: Option<Vec<_>> = shape.codes(ext::GROUPS, 2).into_iter().map(name).collect();
    Ok(names.ok_or(HelloError::Shape("有不会的密钥交换"))?.join(":"))
}

struct Brotli;

impl CertificateCompressor for Brotli {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W: Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        // 限制解压后的大小，防止小小一段撑爆内存。
        let mut plain = io::Read::take(
            brotli_decompressor::Decompressor::new(input, 4096),
            MAX_CERTIFICATES as u64,
        );
        io::copy(&mut plain, output).map(|_| ())
    }
}

// 让编译器核对：BoringSSL 的编号类型和我们用的一致。
const _: fn(u16) -> c_uint = |v| v as c_uint;
