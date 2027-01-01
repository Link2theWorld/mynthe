//! 证书签名的核对算法：接口是 webpki 的，计算交给 boring。

use boring::bn::BigNumContext;
use boring::ec::{EcGroup, EcKey, EcPoint};
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkey::{PKey, Public};
use boring::rsa::{Padding, Rsa};
use boring::sign::{RsaPssSaltlen, Verifier};
use pki_types::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id};

#[derive(Debug, Clone, Copy)]
enum Key {
    Rsa { pss: bool },
    P256,
    P384,
}

#[derive(Debug)]
struct Check {
    key: Key,
    digest: fn() -> MessageDigest,
    key_id: AlgorithmIdentifier,
    id: AlgorithmIdentifier,
}

const fn check(
    key: Key,
    digest: fn() -> MessageDigest,
    key_id: AlgorithmIdentifier,
    id: AlgorithmIdentifier,
) -> Check {
    Check { key, digest, key_id, id }
}

const RSA: Key = Key::Rsa { pss: false };
const PSS: Key = Key::Rsa { pss: true };
const SHA256: fn() -> MessageDigest = MessageDigest::sha256;
const SHA384: fn() -> MessageDigest = MessageDigest::sha384;
const SHA512: fn() -> MessageDigest = MessageDigest::sha512;

/// 公开网站的证书只会用到这几种。SHA-1 一律不收。
pub static ALL: &[&dyn SignatureVerificationAlgorithm] = &[
    &check(Key::P256, SHA256, alg_id::ECDSA_P256, alg_id::ECDSA_SHA256),
    &check(Key::P256, SHA384, alg_id::ECDSA_P256, alg_id::ECDSA_SHA384),
    &check(Key::P384, SHA256, alg_id::ECDSA_P384, alg_id::ECDSA_SHA256),
    &check(Key::P384, SHA384, alg_id::ECDSA_P384, alg_id::ECDSA_SHA384),
    &check(RSA, SHA256, alg_id::RSA_ENCRYPTION, alg_id::RSA_PKCS1_SHA256),
    &check(RSA, SHA384, alg_id::RSA_ENCRYPTION, alg_id::RSA_PKCS1_SHA384),
    &check(RSA, SHA512, alg_id::RSA_ENCRYPTION, alg_id::RSA_PKCS1_SHA512),
    &check(PSS, SHA256, alg_id::RSA_ENCRYPTION, alg_id::RSA_PSS_SHA256),
    &check(PSS, SHA384, alg_id::RSA_ENCRYPTION, alg_id::RSA_PSS_SHA384),
    &check(PSS, SHA512, alg_id::RSA_ENCRYPTION, alg_id::RSA_PSS_SHA512),
];

impl Check {
    fn run(&self, key: &[u8], message: &[u8], signature: &[u8]) -> Option<bool> {
        let key = self.load(key)?;
        let mut v = Verifier::new((self.digest)(), &key).ok()?;
        if let Key::Rsa { pss: true } = self.key {
            v.set_rsa_padding(Padding::PKCS1_PSS).ok()?;
            v.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH).ok()?;
        }
        v.verify_oneshot(signature, message).ok()
    }

    fn load(&self, key: &[u8]) -> Option<PKey<Public>> {
        let curve = match self.key {
            Key::Rsa { .. } => {
                let rsa = Rsa::public_key_from_der_pkcs1(key).ok()?;
                // 公开网站的证书规定 RSA 至少 2048 位；上限防止拿超长的钥匙拖慢我们。
                let ok = (2048 / 8..=8192 / 8).contains(&rsa.size());
                return ok.then(|| PKey::from_rsa(rsa).ok()).flatten();
            }
            Key::P256 => Nid::X9_62_PRIME256V1,
            Key::P384 => Nid::SECP384R1,
        };
        let group = EcGroup::from_curve_name(curve).ok()?;
        let mut room = BigNumContext::new().ok()?;
        let point = EcPoint::from_bytes(&group, key, &mut room).ok()?;
        PKey::from_ec_key(EcKey::from_public_key(&group, &point).ok()?).ok()
    }
}

impl SignatureVerificationAlgorithm for Check {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        match self.run(public_key, message, signature) {
            Some(true) => Ok(()),
            _ => Err(InvalidSignature),
        }
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.key_id
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.id
    }
}
