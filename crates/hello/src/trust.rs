//! 证书核对。Naive 和 HY2 都用这一处，没有“跳过核对”的开关。
//!
//! 信任名单取自当前这一版 Chrome，和握手数据放在一起（`hello/*.certs`）。
//! 名单里还带着 Chrome 自带的中间证书：我们在握手里声明了认识它们，
//! 服务器就可能只发自己那一张，缺的由这里补上。

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use boring::x509::X509;
use std::net::IpAddr;

use pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
use webpki::{EndEntityCert, Error, KeyUsage, anchor_from_trusted_cert};

use crate::wire::Reader;
use crate::{CertError, algorithms};

/// 名单文件里每一张的种类。
const ROOT: u8 = 0;
const HELPER: u8 = 1;

pub struct Trust {
    anchors: Vec<TrustAnchor<'static>>,
    /// 和 `anchors` 一一对应：晚于这个时间签发的证书不认。Chrome 用它逐步淘汰一些机构。
    limits: Vec<u64>,
    helpers: Vec<CertificateDer<'static>>,
}

impl Trust {
    /// 读名单文件。格式：1 字节种类、8 字节期限、2 字节长度、DER，一张接一张。
    pub fn load(file: &'static [u8]) -> Result<Self, CertError> {
        let mut out = Self { anchors: Vec::new(), limits: Vec::new(), helpers: Vec::new() };
        let mut r = Reader::new(file);
        while !r.is_empty() {
            let kind = r.u8().ok_or(CertError::Broken)?;
            let limit = r.array().map(u64::from_be_bytes).ok_or(CertError::Broken)?;
            let der = r.vec16().ok_or(CertError::Broken)?.rest();
            match kind {
                ROOT => out.add_root(der, limit)?,
                HELPER => out.helpers.push(CertificateDer::from_slice(der)),
                _ => return Err(CertError::Broken),
            }
        }
        Ok(out)
    }

    fn add_root(&mut self, der: &'static [u8], limit: u64) -> Result<(), CertError> {
        let cert = CertificateDer::from_slice(der);
        let anchor = anchor_from_trusted_cert(&cert).map_err(|_| CertError::Broken)?.to_owned();
        self.anchors.push(anchor);
        self.limits.push(limit);
        Ok(())
    }

    /// 额外信任一张根证书（PEM）。只用于自己搭的服务器和测试。
    pub fn add_pem(&mut self, pem: &[u8]) -> Result<(), CertError> {
        for cert in X509::stack_from_pem(pem).map_err(|_| CertError::Broken)? {
            let der = cert.to_der().map_err(|_| CertError::Broken)?;
            // 只在读计划时发生，张数有限，留到程序结束。
            self.add_root(Box::leak(der.into_boxed_slice()), u64::MAX)?;
        }
        Ok(())
    }

    /// 核对一条证书链，`chain` 的头一张是服务器自己的。
    pub fn verify(&self, chain: &[Vec<u8>], name: &str) -> Result<(), CertError> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
        self.verify_at(chain, name, now)
    }

    pub fn verify_at(&self, chain: &[Vec<u8>], name: &str, now: Duration) -> Result<(), CertError> {
        let (leaf, rest) = chain.split_first().ok_or(CertError::Broken)?;
        let der = CertificateDer::from(leaf.as_slice());
        let leaf = EndEntityCert::try_from(&der).map_err(|_| CertError::Broken)?;
        let name = ServerName::try_from(name).map_err(|_| CertError::WrongName)?;
        let sent = rest.iter().map(|c| CertificateDer::from(c.as_slice()));
        let between: Vec<_> = sent.chain(self.helpers.iter().cloned()).collect();
        let path = leaf
            .verify_for_usage(
                algorithms::ALL,
                &self.anchors,
                &between,
                UnixTime::since_unix_epoch(now),
                KeyUsage::server_auth(),
                None,
                None,
            )
            .map_err(|e| reason(&e))?;
        leaf.verify_is_valid_for_subject_name(&name).map_err(|_| CertError::WrongName)?;
        let used = self.anchors.iter().position(|a| a == path.anchor());
        let limit = used.and_then(|at| self.limits.get(at)).copied().unwrap_or(0);
        if limit == u64::MAX || issued_at(&der).is_some_and(|t| t <= limit) {
            Ok(())
        } else {
            Err(CertError::Untrusted)
        }
    }

    pub fn root_count(&self) -> usize {
        self.anchors.len()
    }

    pub fn helpers(&self) -> &[CertificateDer<'static>] {
        &self.helpers
    }
}

fn reason(e: &Error) -> CertError {
    match e {
        Error::CertExpired { .. } | Error::CertNotValidYet { .. } => CertError::Expired,
        Error::BadDer | Error::BadDerTime | Error::MalformedExtensions | Error::TrailingData(_) => {
            CertError::Broken
        }
        _ => CertError::Untrusted,
    }
}

/// 证书从什么时候起生效（Unix 秒）。
fn issued_at(der: &[u8]) -> Option<u64> {
    let cert = X509::from_der(der).ok()?;
    unix(cert.not_before())
}

/// 证书上的时间换成 Unix 秒。
pub fn unix(time: &boring::asn1::Asn1TimeRef) -> Option<u64> {
    let zero = boring::asn1::Asn1Time::from_unix(0).ok()?;
    let diff = zero.diff(time).ok()?;
    let seconds = i64::from(diff.days) * 86_400 + i64::from(diff.secs);
    u64::try_from(seconds).ok()
}

/// 有的服务器用固定的一张证书，客户端只认它的指纹（SHA-256）。
/// 这比核对签发者更严：换一张就不认。过期和域名照样核对。
pub fn verify_pinned(leaf: &[u8], pin: &[u8; 32], name: &str) -> Result<(), CertError> {
    if !crate::tls13::handshake::same(&boring::sha::sha256(leaf), pin) {
        return Err(CertError::WrongPin);
    }
    let cert = X509::from_der(leaf).map_err(|_| CertError::Broken)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let live = unix(cert.not_before()).is_some_and(|t| t <= now)
        && unix(cert.not_after()).is_some_and(|t| now <= t);
    if !live {
        return Err(CertError::Expired);
    }
    let same = match name.parse::<IpAddr>() {
        Ok(_) => cert.check_ip_asc(name),
        Err(_) => cert.check_host(name),
    };
    if same.unwrap_or(false) { Ok(()) } else { Err(CertError::WrongName) }
}

pub fn fuzz(data: &[u8]) {
    static TRUST: std::sync::OnceLock<Option<Trust>> = std::sync::OnceLock::new();
    if let Some(t) = TRUST.get_or_init(|| Trust::load(crate::data::CERTS).ok()) {
        let _ = t.verify(&[data.to_vec()], "a.example");
        let _ = issued_at(data);
    }
}
