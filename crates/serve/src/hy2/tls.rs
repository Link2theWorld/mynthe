//! HY2 服务端的 QUIC TLS 配置：只开 TLS 1.3，抗量子密钥交换排在第一位，证书按次现取。
//!
//! 管：构建 `QuicServerConfig`、X25519MLKEM768 服务端密钥协商、每次握手现取最新的证书。
//! 不管：QUIC 传输参数、混淆、HTTP/3 报文。

use std::path::PathBuf;
use std::sync::Arc;

use boring::mlkem::{Algorithm, MlKemPublicKey};
use quinn::crypto::rustls::QuicServerConfig;
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup, ring,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{Error, NamedGroup, ProtocolVersion, ServerConfig};
use zeroize::Zeroizing;

use crate::ServeError;
use crate::cert::{CertWatch, Loaded};

/// X25519 公钥长度（RFC 7748 第 5 节）。
const X25519_PUBLIC: usize = 32;

/// 构造给 `quinn` 用的 TLS 服务端配置，设置和客户端保持一致：
/// 仅允许 TLS 1.3（RFC 9001 第 4.2 节），ALPN 只开 `h3`，密钥交换优先 X25519MLKEM768。
pub fn config(
    cert: PathBuf,
    key: PathBuf,
    name: Box<str>,
) -> Result<Arc<QuicServerConfig>, ServeError> {
    let certs = CertWatch::load(cert, key, name, certified)?;
    #[expect(
        deprecated,
        reason = "ring 默认不含抗量子密钥交换，下一行立即把 X25519MLKEM768 排在首位"
    )]
    let mut provider = ring::default_provider();
    provider.kx_groups =
        vec![&Hybrid, ring::kx_group::X25519, ring::kx_group::SECP256R1, ring::kx_group::SECP384R1];
    let mut server = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| ServeError::Cert("TLS 参数不支持"))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Resolver(certs)));
    server.alpn_protocols = vec![b"h3".to_vec()];
    let quic = QuicServerConfig::try_from(server).map_err(|_| ServeError::Cert("QUIC TLS 失败"))?;
    Ok(Arc::new(quic))
}

/// 换成 rustls 要的样子。
fn certified(loaded: &Loaded) -> Result<CertifiedKey, ServeError> {
    let key = loaded.key_der_pkcs8()?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.as_slice()));
    let signing =
        ring::sign::any_supported_type(&key).map_err(|_| ServeError::Cert("私钥算法不支持"))?;
    let chain = loaded.chain_der()?.into_iter().map(CertificateDer::from).collect();
    Ok(CertifiedKey::new(chain, signing))
}

struct Resolver(CertWatch<CertifiedKey>);

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Resolver")
    }
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.current())
    }
}

/// 服务端抗量子混合密钥交换（draft-ietf-tls-ecdhe-mlkem）：
/// 客户端发来 `ML-KEM-768 公钥 (1184B) || X25519 公钥 (32B)`，
/// 服务端回 `ML-KEM-768 密文 (1088B) || X25519 公钥 (32B)`，共享密钥为两份拼在一起（64B）。
#[derive(Debug)]
struct Hybrid;

impl SupportedKxGroup for Hybrid {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Err(Error::General("仅服务端密钥交换".into()))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let kem_len = Algorithm::MlKem768.public_key_bytes();
        if client_share.len() != kem_len + X25519_PUBLIC {
            return Err(Error::General("密钥交换长度不对".into()));
        }
        let Some((kem_bytes, x25519_bytes)) = client_share.split_at_checked(kem_len) else {
            return Err(Error::General("密钥交换长度不对".into()));
        };
        let kem_pub = MlKemPublicKey::from_slice(Algorithm::MlKem768, kem_bytes)
            .map_err(|_| Error::General("抗量子公钥无效".into()))?;
        let (kem_ct, kem_secret) =
            kem_pub.encapsulate().map_err(|_| Error::General("抗量子封装失败".into()))?;
        let classical = ring::kx_group::X25519.start_and_complete(x25519_bytes)?;

        let mut pub_key = Vec::with_capacity(kem_ct.len() + classical.pub_key.len());
        pub_key.extend_from_slice(&kem_ct);
        pub_key.extend_from_slice(&classical.pub_key);

        let mut secret = Zeroizing::new(Vec::with_capacity(
            kem_secret.as_ref().len() + classical.secret.secret_bytes().len(),
        ));
        secret.extend_from_slice(kem_secret.as_ref());
        secret.extend_from_slice(classical.secret.secret_bytes());

        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret: SharedSecret::from(secret.as_slice()),
        })
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}
