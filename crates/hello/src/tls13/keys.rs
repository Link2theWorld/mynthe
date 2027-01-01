//! TLS 1.3 的密钥推导（RFC 8446 第 7 节）和记录的加密解密（第 5 节）。
//!
//! 加密本身由 boring 做，这里只管用哪把钥匙、第几条。

use boring::aead::{AeadCtx, Algorithm};
use boring::hash::{MessageDigest, hash, hmac_sha256};
use boring::hkdf::HkdfSuite;
use zeroize::Zeroizing;

use crate::HelloError;
use crate::wire::Put;

pub const TAG: usize = 16;
/// 记录头：1 类型 + 2 版本 + 2 长度。
pub const HEAD: usize = 5;
/// 一条记录最多装多少明文（第 5.1 节）。
pub const MAX_PLAIN: usize = 1 << 14;
/// 密文最多比明文长这么多（第 5.2 节）。
pub const MAX_CIPHER: usize = MAX_PLAIN + 256;
/// 一把 AES-GCM 钥匙最多加密约 2^24.5 条满的记录（第 5.5 节），到这个数就换新的。
pub const REKEY_AFTER: u64 = 1 << 24;

pub mod kind {
    pub const CHANGE_CIPHER: u8 = 20;
    pub const ALERT: u8 = 21;
    pub const HANDSHAKE: u8 = 22;
    pub const DATA: u8 = 23;
}

pub type SecretBytes = Zeroizing<Vec<u8>>;

#[derive(Clone, Copy)]
pub struct Suite {
    pub code: u16,
    key: usize,
    aead: fn() -> Algorithm,
    digest: fn() -> MessageDigest,
}

/// 第 B.4 节。
const SUITES: &[Suite] = &[
    Suite { code: 0x1301, key: 16, aead: Algorithm::aes_128_gcm, digest: MessageDigest::sha256 },
    Suite { code: 0x1302, key: 32, aead: Algorithm::aes_256_gcm, digest: MessageDigest::sha384 },
    Suite {
        code: 0x1303,
        key: 32,
        aead: Algorithm::chacha20_poly1305,
        digest: MessageDigest::sha256,
    },
];

impl Suite {
    pub fn find(code: u16) -> Option<Self> {
        SUITES.iter().find(|s| s.code == code).copied()
    }

    pub fn hash(self, data: &[u8]) -> Result<Vec<u8>, HelloError> {
        Ok(hash((self.digest)(), data)?.to_vec())
    }

    pub fn hash_len(self) -> usize {
        (self.digest)().size()
    }

    fn extract(self, salt: &[u8], input: &[u8]) -> Result<SecretBytes, HelloError> {
        Ok(Zeroizing::new(HkdfSuite::new((self.digest)()).extract(salt, input)?.to_vec()))
    }

    /// HKDF-Expand-Label，第 7.1 节。
    pub fn expand(
        self,
        secret: &[u8],
        label: &str,
        context: &[u8],
        len: usize,
    ) -> Result<SecretBytes, HelloError> {
        let mut info = Vec::with_capacity(80);
        info.u16(u16::try_from(len).map_err(|_| HelloError::Crypto)?);
        info.sized(1, |v| {
            v.bytes(b"tls13 ");
            v.bytes(label.as_bytes());
        });
        info.sized(1, |v| v.bytes(context));
        let mut out = Zeroizing::new(vec![0; len]);
        HkdfSuite::new((self.digest)()).expand(secret, &info, &mut out)?;
        Ok(out)
    }

    /// 第 4.4.4 节的 `verify_data`。
    pub fn finished(self, secret: &[u8], transcript: &[u8]) -> Result<Vec<u8>, HelloError> {
        let key = self.expand(secret, "finished", &[], self.hash_len())?;
        if self.hash_len() == 32 {
            return Ok(hmac_sha256(&key, transcript)?.to_vec());
        }
        let mut mac = boring::hmac::Hmac::init(&key, &(self.digest)())?;
        mac.update(transcript)?;
        Ok(mac.finalize()?)
    }
}

/// 第 7.1 节那张图：一步步往下推。
pub struct Schedule {
    suite: Suite,
    secret: SecretBytes,
}

impl Schedule {
    pub fn new(suite: Suite, shared: &[u8]) -> Result<Self, HelloError> {
        let zeros = vec![0; suite.hash_len()];
        let early = suite.extract(&zeros, &zeros)?;
        let mut out = Self { suite, secret: early };
        out.step(shared)?;
        Ok(out)
    }

    fn step(&mut self, input: &[u8]) -> Result<(), HelloError> {
        let empty = self.suite.hash(&[])?;
        let salt = self.suite.expand(&self.secret, "derived", &empty, self.suite.hash_len())?;
        self.secret = self.suite.extract(&salt, input)?;
        Ok(())
    }

    pub fn traffic(&self, label: &str, transcript: &[u8]) -> Result<SecretBytes, HelloError> {
        self.suite.expand(&self.secret, label, transcript, self.suite.hash_len())
    }

    /// 握手阶段结束，推到应用数据阶段。
    pub fn into_master(mut self) -> Result<Self, HelloError> {
        let zeros = vec![0; self.suite.hash_len()];
        self.step(&zeros)?;
        Ok(self)
    }
}

/// 一个方向的钥匙和计数。
pub struct Keys {
    suite: Suite,
    secret: SecretBytes,
    ctx: AeadCtx,
    iv: [u8; 12],
    count: u64,
}

impl Keys {
    pub fn new(suite: Suite, secret: SecretBytes) -> Result<Self, HelloError> {
        let key = suite.expand(&secret, "key", &[], suite.key)?;
        let raw = suite.expand(&secret, "iv", &[], 12)?;
        let iv = raw.first_chunk::<12>().copied().ok_or(HelloError::Crypto)?;
        let ctx = AeadCtx::new_default_tag(&(suite.aead)(), &key)?;
        Ok(Self { suite, secret, ctx, iv, count: 0 })
    }

    /// 换下一把钥匙（第 7.2 节）。
    pub(crate) fn next(&mut self) -> Result<(), HelloError> {
        let next = self.suite.expand(&self.secret, "traffic upd", &[], self.suite.hash_len())?;
        *self = Self::new(self.suite, next)?;
        Ok(())
    }

    pub fn worn_out(&self) -> bool {
        self.count >= REKEY_AFTER
    }

    /// 每条记录的一次性数：计数和固定值异或（第 5.3 节）。
    fn nonce(&mut self) -> Result<[u8; 12], HelloError> {
        let mut nonce = self.iv;
        let count = self.count.to_be_bytes();
        nonce.iter_mut().skip(4).zip(count).for_each(|(n, c)| *n ^= c);
        self.count = self.count.checked_add(1).ok_or(HelloError::Crypto)?;
        Ok(nonce)
    }

    /// 加密一条记录写进 `out`，返回写了多少字节。`out` 要放得下 `sealed_len(plain.len())`。
    pub fn seal(&mut self, kind: u8, plain: &[u8], out: &mut [u8]) -> Result<usize, HelloError> {
        self.seal_padded(kind, plain, 0, out)
    }

    /// 加密一条带尾部零填充的记录（RFC 8446 第 5.4 节），REALITY 服务端用来对齐后备网站的记录长度。
    pub fn seal_padded(
        &mut self,
        kind: u8,
        plain: &[u8],
        pad: usize,
        out: &mut [u8],
    ) -> Result<usize, HelloError> {
        if plain.len().checked_add(pad).is_none_or(|n| n > MAX_PLAIN) {
            return Err(HelloError::Crypto);
        }
        let total = sealed_len_padded(plain.len(), pad);
        let nonce = self.nonce()?;
        let body = u16::try_from(total - HEAD).map_err(|_| HelloError::Crypto)?;
        let (head, rest) = out.split_first_chunk_mut::<HEAD>().ok_or(HelloError::Crypto)?;
        let [hi, lo] = body.to_be_bytes();
        *head = [kind::DATA, 3, 3, hi, lo];
        let inner_len = plain.len() + 1 + pad;
        let (inner, rest) = rest.split_at_mut_checked(inner_len).ok_or(HelloError::Crypto)?;
        let tag = rest.get_mut(..TAG).ok_or(HelloError::Crypto)?;
        if let Some(slot) = inner.get_mut(..plain.len()) {
            slot.copy_from_slice(plain);
        }
        if let Some(slot) = inner.get_mut(plain.len()) {
            *slot = kind;
        }
        if let Some(zeros) = inner.get_mut(plain.len() + 1..) {
            zeros.fill(0);
        }
        self.ctx.seal_in_place_mut(&nonce, inner, tag, head)?;
        Ok(total)
    }

    /// 就地解开一条记录的内容。成功后返回真正的类型和明文长度，明文就在 `body` 开头。
    pub fn open(&mut self, body: &mut [u8]) -> Result<(u8, usize), HelloError> {
        let bad = HelloError::Peer("记录解不开");
        let len = u16::try_from(body.len()).map_err(|_| HelloError::Crypto)?;
        let [hi, lo] = len.to_be_bytes();
        let nonce = self.nonce()?;
        let at = body.len().checked_sub(TAG).filter(|n| *n > 0).ok_or(bad)?;
        let (text, tag) = body.split_at_mut(at);
        self.ctx
            .open_gather_mut(&nonce, text, tag, &[kind::DATA, 3, 3, hi, lo])
            .map_err(|_| HelloError::Peer("记录解不开"))?;
        // 类型后面可能补了零（第 5.4 节）。全是零说明对方违规。
        let end = text.iter().rposition(|b| *b != 0).ok_or(HelloError::Peer("空记录"))?;
        let kind = text.get(end).copied().unwrap_or(0);
        Ok((kind, end))
    }
}

pub fn sealed_len(plain: usize) -> usize {
    sealed_len_padded(plain, 0)
}

pub fn sealed_len_padded(plain: usize, pad: usize) -> usize {
    HEAD + plain + 1 + pad + TAG
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padded_records_round_trip_with_exact_length() {
        let suite = Suite::find(0x1301).unwrap();
        let secret = Zeroizing::new(vec![3; suite.hash_len()]);
        let mut seal = Keys::new(suite, secret.clone()).unwrap();
        let mut open = Keys::new(suite, secret).unwrap();
        let mut wire = vec![0u8; sealed_len_padded(5, 100)];
        let n = seal.seal_padded(kind::HANDSHAKE, b"hello", 100, &mut wire).unwrap();
        assert_eq!(n, 5 + 5 + 1 + 100 + TAG);
        let (k, plain_len) = open.open(&mut wire[5..n]).unwrap();
        assert_eq!((k, &wire[5..5 + plain_len]), (kind::HANDSHAKE, &b"hello"[..]));
    }
}
