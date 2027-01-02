//! REALITY 客户端。
//!
//! 按公开说明（https://github.com/XTLS/REALITY）和对官方服务端的实测写的，没有照搬它的代码。
//!
//! 原理：我们的 X25519 私钥和服务器的长期公钥算出一把只有双方知道的钥匙。
//! 会话编号里放用它加密的暗号，外人看只是 32 个随机字节；服务器认出暗号，
//! 就现做一张证书，证书的签名换成用同一把钥匙算的校验码。我们核对得上才算找对人。

use std::time::{SystemTime, UNIX_EPOCH};

use boring::aead::{AeadCtx, Algorithm};
use boring::hash::{MessageDigest, hmac_sha512};
use boring::hkdf::HkdfSuite;
use boring::pkey::Id;
use boring::sign::Verifier;
use boring::x509::X509;
use pool::Wire;
use pool::steps::{Step, time};
use zeroize::Zeroizing;

use crate::compose::{self, Fresh, SESSION_ID_AT, SESSION_ID_LEN};
use crate::shape::Shape;
use crate::tls13::TlsStream;
use crate::tls13::handshake::{Offer, Proof, handshake, same};
use crate::tls13::share::Shares;
use crate::{HelloError, random};

/// 暗号开头 4 个字节：客户端版本号和一个保留的零。服务器可以按版本限制，一般不限。
const VERSION: [u8; 4] = [26, 3, 27, 0];
const ED25519: u16 = 0x0807;

/// 一台 REALITY 服务器的设置。
pub struct Reality {
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
    pub server_name: Box<str>,
}

impl Reality {
    pub async fn connect(&self, io: Wire, shape: &Shape) -> Result<TlsStream, HelloError> {
        let (offer, key) = self.offer(shape)?;
        time(Step::Secure, handshake(io, offer, |proof| check(proof, &key))).await
    }

    fn offer(&self, shape: &Shape) -> Result<(Offer, Zeroizing<[u8; 32]>), HelloError> {
        let shares = Shares::generate()?;
        let mut nonce = [0; 32];
        random(&mut nonce)?;
        let fresh = Fresh {
            random: nonce,
            server_name: &self.server_name,
            share: &|group| shares.public(group),
        };
        let mut message = compose::client_hello(shape, &fresh)?;
        // 服务器用我们单独附带的那份 X25519 公钥来算，抗量子那份里的不算。
        let key = self.auth_key(&shares.plain.agree(&self.public_key)?, &nonce)?;
        self.sign_in(&mut message, &nonce, &key)?;
        Ok((Offer { message, ciphers: shape.cipher_codes(), shares }, key))
    }

    fn auth_key(&self, shared: &[u8], nonce: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, HelloError> {
        let salt = nonce.first_chunk::<20>().ok_or(HelloError::Crypto)?;
        let hkdf = HkdfSuite::new(MessageDigest::sha256());
        let mut key = Zeroizing::new([0; 32]);
        hkdf.expand(&hkdf.extract(salt, shared)?, b"REALITY", &mut *key)?;
        Ok(key)
    }

    /// 把暗号写进会话编号：版本、时间、短编号，加密后正好 32 字节。
    /// 附加校验的内容是会话编号还是全零时的整条报文，所以报文别处被改过也认得出来。
    fn sign_in(
        &self,
        message: &mut [u8],
        nonce: &[u8; 32],
        key: &[u8; 32],
    ) -> Result<(), HelloError> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let mut plain = [0; 16];
        let time = u32::try_from(now).unwrap_or(u32::MAX).to_be_bytes();
        let parts = VERSION.into_iter().chain(time).chain(self.short_id);
        plain.iter_mut().zip(parts).for_each(|(to, from)| *to = from);

        let mut ctx = AeadCtx::new_default_tag(&Algorithm::aes_256_gcm(), key)?;
        let mut tag = [0; 16];
        let iv = nonce.get(20..).ok_or(HelloError::Crypto)?;
        ctx.seal_in_place_mut(iv, &mut plain, &mut tag, message)?;
        let slot = message.get_mut(SESSION_ID_AT..SESSION_ID_AT + SESSION_ID_LEN);
        let sealed = plain.into_iter().chain(tag);
        slot.ok_or(HelloError::Crypto)?.iter_mut().zip(sealed).for_each(|(to, from)| *to = from);
        Ok(())
    }
}

/// 证书的公钥是临时的 Ed25519，签名那 64 字节应当等于用暗号钥匙算的校验码。
/// 另外还要核对它对这次握手的签名，防止有人把别处看到的证书搬过来用。
fn check(proof: &Proof<'_>, key: &[u8; 32]) -> Result<(), HelloError> {
    let not_ours = |_| HelloError::NotReality;
    let cert = X509::from_der(proof.leaf).map_err(not_ours)?;
    let public = cert.public_key().map_err(not_ours)?;
    if public.id() != Id::ED25519 {
        return Err(HelloError::NotReality);
    }
    let mut raw = [0; 32];
    public.raw_public_key(&mut raw).map_err(not_ours)?;
    if !same(cert.signature().as_slice(), &hmac_sha512(key, &raw)?) {
        return Err(HelloError::NotReality);
    }
    let mut verifier = Verifier::new_without_digest(&public)?;
    let good = proof.scheme == ED25519
        && verifier.verify_oneshot(proof.signature, &proof.signed).unwrap_or(false);
    if good { Ok(()) } else { Err(HelloError::NotReality) }
}
