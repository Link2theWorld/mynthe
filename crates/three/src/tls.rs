//! QUIC 里的 TLS：证书用我们自己的核对，密钥交换把抗量子的那种排在第一位。

use std::sync::{Arc, OnceLock};

use hello::tls13::share::{Shares, X25519, X25519_MLKEM768};
use hello::trust::{Trust, verify_pinned};
use hello::{CertError, HelloError};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    ActiveKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup, ring,
    verify_tls12_signature, verify_tls13_signature,
};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, NamedGroup, SignatureScheme};

/// 证书为什么没通过。QUIC 的报错里只剩一句话，所以另外记下来。
pub type Refusal = Arc<OnceLock<CertError>>;

/// `alpn` 是要说的协议，比如 `h3`。
pub fn config(
    trust: Arc<Trust>,
    pin: Option<[u8; 32]>,
    alpn: &[u8],
    refusal: Refusal,
) -> Result<ClientConfig, HelloError> {
    #[expect(deprecated, reason = "嫌 ring 没有抗量子的密钥交换才不推荐，下一行就补上了")]
    let mut provider = ring::default_provider();
    provider.kx_groups = vec![&Hybrid, ring::kx_group::X25519];
    let provider = Arc::new(provider);
    let check = Check { trust, pin, refusal, provider: provider.clone() };
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| HelloError::Crypto)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(check))
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(config)
}

struct Check {
    trust: Arc<Trust>,
    pin: Option<[u8; 32]>,
    refusal: Refusal,
    provider: Arc<CryptoProvider>,
}

impl std::fmt::Debug for Check {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Check")
    }
}

impl ServerCertVerifier for Check {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        rest: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let name = name.to_str();
        let result = if let Some(pin) = &self.pin {
            verify_pinned(leaf, pin, &name)
        } else {
            let chain: Vec<_> = std::iter::once(leaf).chain(rest).map(|c| c.to_vec()).collect();
            self.trust.verify(&chain, &name)
        };
        result.map(|()| ServerCertVerified::assertion()).map_err(|e| {
            let _ = self.refusal.set(e);
            Error::General("证书通不过".into())
        })
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // 只开了 TLS 1.3，走不到这里。
        verify_tls12_signature(
            message,
            cert,
            signed,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            signed,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// ring 没有抗量子的密钥交换，用 `hello` 里现成的。
#[derive(Debug)]
struct Hybrid;

struct Keys {
    shares: Shares,
    hybrid: Vec<u8>,
    plain: Vec<u8>,
}

fn broken<E>(_: E) -> Error {
    Error::General("密钥交换失败".into())
}

impl SupportedKxGroup for Hybrid {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let shares = Shares::generate().map_err(broken)?;
        let public = |group| shares.public(group).ok_or(()).map_err(broken);
        let (hybrid, plain) = (public(X25519_MLKEM768)?, public(X25519)?);
        Ok(Box::new(Keys { shares, hybrid, plain }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

impl Keys {
    fn agree(&self, group: u16, peer: &[u8]) -> Result<SharedSecret, Error> {
        self.shares.agree(group, peer).map(|s| SharedSecret::from(s.as_slice())).map_err(broken)
    }
}

impl ActiveKeyExchange for Keys {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        self.agree(X25519_MLKEM768, peer)
    }

    /// 服务器不会抗量子的那种时，可以只用后一份公钥，省得重来一趟。
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((NamedGroup::X25519, &self.plain))
    }

    fn complete_hybrid_component(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        self.agree(X25519, peer)
    }

    fn pub_key(&self) -> &[u8] {
        &self.hybrid
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}
