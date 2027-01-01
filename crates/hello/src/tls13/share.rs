//! 密钥交换：X25519，和 X25519 加 ML-KEM-768（抗量子，draft-ietf-tls-ecdhe-mlkem）。

use boring::mlkem::{Algorithm, MlKemPrivateKey, MlKemPublicKey};
use boring::pkey::{Id, PKey, Private, Public};
use zeroize::Zeroizing;

use super::keys::SecretBytes;
use crate::HelloError;

pub const X25519: u16 = 0x001d;
pub const X25519_MLKEM768: u16 = 0x11ec;
/// ML-KEM-768 公钥长度（FIPS 203 第 8 节）。
pub const MLKEM_PUBLIC: usize = 1184;
const MLKEM_CIPHERTEXT: usize = 1088;
/// X25519 公钥的 DER 写法里，钥匙前面固定的 12 个字节（RFC 8410 第 4 节）。
const X25519_DER: [u8; 12] = [0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x6e, 3, 0x21, 0];
/// X25519 私钥的 PKCS#8 DER 写法里，32 字节原钥前面固定的 16 个字节（RFC 8410 第 7 节）。
const X25519_PRIV_DER: [u8; 16] =
    [0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x6e, 4, 0x22, 4, 0x20];

pub struct X25519Key(PKey<Private>);

impl X25519Key {
    pub fn generate() -> Result<Self, HelloError> {
        Ok(Self(PKey::generate(Id::X25519)?))
    }

    /// 从 32 字节原始私钥装入，给 REALITY 服务端读长期私钥用。
    pub fn from_raw(raw: &[u8; 32]) -> Result<Self, HelloError> {
        let mut der = Zeroizing::new([0u8; 48]);
        let (head, tail) = der.split_at_mut_checked(16).ok_or(HelloError::Crypto)?;
        head.copy_from_slice(&X25519_PRIV_DER);
        tail.copy_from_slice(raw);
        Ok(Self(PKey::private_key_from_pkcs8(&*der)?))
    }

    pub fn public(&self) -> Result<[u8; 32], HelloError> {
        let mut out = [0; 32];
        let len = self.0.raw_public_key(&mut out)?.len();
        if len == 32 { Ok(out) } else { Err(HelloError::Crypto) }
    }

    /// 算共享密钥。对方给的是无效公钥（结果全零）时，加密组件会报错。
    pub fn agree(&self, peer: &[u8]) -> Result<SecretBytes, HelloError> {
        let peer: PKey<Public> = PKey::public_key_from_der(&[&X25519_DER, peer].concat())?;
        let mut deriver = boring::derive::Deriver::new(&self.0)?;
        deriver.set_peer(&peer)?;
        let mut out = Zeroizing::new(vec![0; 32]);
        let len = deriver.derive(&mut out)?;
        if len == 32 && out.iter().any(|b| *b != 0) { Ok(out) } else { Err(HelloError::Crypto) }
    }
}

/// 一次握手用的全部私钥。握手完就丢。
pub struct Shares {
    pub plain: X25519Key,
    hybrid: X25519Key,
    kem_public: MlKemPublicKey,
    kem_private: MlKemPrivateKey,
}

impl Shares {
    /// Chrome 的两份 X25519 公钥是各自生成的，不能图省事用同一把。
    pub fn generate() -> Result<Self, HelloError> {
        let (kem_public, kem_private) = MlKemPrivateKey::generate(Algorithm::MlKem768)?;
        Ok(Self {
            plain: X25519Key::generate()?,
            hybrid: X25519Key::generate()?,
            kem_public,
            kem_private,
        })
    }

    pub fn public(&self, group: u16) -> Option<Vec<u8>> {
        match group {
            X25519 => self.plain.public().ok().map(|k| k.to_vec()),
            X25519_MLKEM768 => {
                let mut out = self.kem_public.as_bytes().to_vec();
                out.extend_from_slice(&self.hybrid.public().ok()?);
                Some(out)
            }
            _ => None,
        }
    }

    pub fn agree(&self, group: u16, peer: &[u8]) -> Result<SecretBytes, HelloError> {
        match group {
            X25519 => self.plain.agree(peer),
            X25519_MLKEM768 => {
                let bad = HelloError::Peer("密钥交换的长度不对");
                let (sealed, point) = peer.split_at_checked(MLKEM_CIPHERTEXT).ok_or(bad)?;
                let kem = self.kem_private.decapsulate(sealed)?;
                let mut out = Zeroizing::new(Vec::with_capacity(64));
                out.extend_from_slice(kem.as_ref());
                out.extend_from_slice(&self.hybrid.agree(point)?);
                Ok(out)
            }
            _ => Err(HelloError::Peer("选了我们没给的密钥交换")),
        }
    }
}

/// 服务端响应一次密钥交换：根据对方给的公钥算出要回传的公钥/密文，以及共享密钥。
pub fn respond(group: u16, client_share: &[u8]) -> Result<(Vec<u8>, SecretBytes), HelloError> {
    match group {
        X25519 => {
            if client_share.len() != 32 {
                return Err(HelloError::Peer("密钥交换的长度不对"));
            }
            let own = X25519Key::generate()?;
            let shared = own.agree(client_share)?;
            Ok((own.public()?.to_vec(), shared))
        }
        X25519_MLKEM768 => {
            let bad = HelloError::Peer("密钥交换的长度不对");
            if client_share.len() != MLKEM_PUBLIC + 32 {
                return Err(bad);
            }
            let (kem_pub, x_pub) = client_share.split_at_checked(MLKEM_PUBLIC).ok_or(bad)?;
            let pk = MlKemPublicKey::from_slice(Algorithm::MlKem768, kem_pub)?;
            let (ct, kem_ss) = pk.encapsulate()?;
            let kem_ss = Zeroizing::new(kem_ss);
            let own = X25519Key::generate()?;
            let x_ss = own.agree(x_pub)?;
            let mut reply = Vec::with_capacity(MLKEM_CIPHERTEXT + 32);
            reply.extend_from_slice(&ct);
            reply.extend_from_slice(&own.public()?);
            let mut shared = Zeroizing::new(Vec::with_capacity(64));
            shared.extend_from_slice(kem_ss.as_ref());
            shared.extend_from_slice(&x_ss);
            Ok((reply, shared))
        }
        _ => Err(HelloError::Peer("不支持的密钥交换")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_respond_matches_client_agree_for_x25519_and_mlkem() {
        let client = Shares::generate().unwrap();
        for group in [X25519, X25519_MLKEM768] {
            let c_pub = client.public(group).unwrap();
            let (s_pub, s_shared) = respond(group, &c_pub).unwrap();
            let c_shared = client.agree(group, &s_pub).unwrap();
            assert_eq!(*s_shared, *c_shared, "group={group:#06x}");
        }
        let raw = [7u8; 32];
        let k1 = X25519Key::from_raw(&raw).unwrap();
        let k2 = X25519Key::generate().unwrap();
        assert_eq!(
            *k1.agree(&k2.public().unwrap()).unwrap(),
            *k2.agree(&k1.public().unwrap()).unwrap()
        );
    }
}
