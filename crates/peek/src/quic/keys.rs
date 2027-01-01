//! QUIC 第一版和第二版 Initial 包的密钥推导、头保护与 AEAD 加解密。
//!
//! 管：按 RFC 9001 第 5 节和 RFC 9369 第 3.3 节用 `boring` 计算 Initial 密钥、去头保护和解包；
//! 也提供给乱数据入口和测试用的加密函数。
//! 不管：QUIC 帧解析、握手流重组或连接状态机。

use boring::aead::{AeadCtx, Algorithm};
use boring::hash::MessageDigest;
use boring::hkdf::HkdfSuite;
use boring::symm::{Cipher, Crypter, Mode};

/// QUIC v1 版本号（RFC 9000 第 15 节）。
pub(crate) const VERSION_V1: u32 = 0x0000_0001;
/// QUIC v2 版本号（RFC 9369 第 3.1 节）。
pub(crate) const VERSION_V2: u32 = 0x6b33_43cf;
/// AES-128-GCM 认证标签字节数（RFC 9001 第 5.3 节）。
pub(crate) const TAG_LEN: usize = 16;
/// 头保护采样字节数（RFC 9001 第 5.4.2 节）。
pub(crate) const SAMPLE_LEN: usize = 16;

/// QUIC v1 Initial 盐值（RFC 9001 第 5.2 节）。
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
/// QUIC v2 Initial 盐值（RFC 9369 第 3.3.1 节）。
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Version {
    V1,
    V2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PacketKind {
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
}

impl Version {
    pub(crate) fn from_wire(raw: u32) -> Option<Self> {
        match raw {
            VERSION_V1 => Some(Self::V1),
            VERSION_V2 => Some(Self::V2),
            _ => None,
        }
    }

    pub(crate) fn to_wire(self) -> u32 {
        match self {
            Self::V1 => VERSION_V1,
            Self::V2 => VERSION_V2,
        }
    }

    /// 长包头第 5..4 位的包类型编码：v2 为防网络僵化做了轮转（RFC 9000 第 17.2 节、RFC 9369 第 3.2 节）。
    pub(crate) fn packet_kind(self, bits: u8) -> PacketKind {
        match (self, bits) {
            (Self::V1, 0) | (Self::V2, 1) => PacketKind::Initial,
            (Self::V1, 1) | (Self::V2, 2) => PacketKind::ZeroRtt,
            (Self::V1, 2) | (Self::V2, 3) => PacketKind::Handshake,
            _ => PacketKind::Retry,
        }
    }

    /// 构造 Initial 长包头首字节的高 4 位（Header Form = 1，Fixed Bit = 1，外加版本对应的 Initial 类型）。
    pub(crate) fn initial_first_bits(self) -> u8 {
        match self {
            Self::V1 => 0xc0,
            Self::V2 => 0xd0,
        }
    }

    fn salt(self) -> &'static [u8; 20] {
        match self {
            Self::V1 => &SALT_V1,
            Self::V2 => &SALT_V2,
        }
    }

    fn key_label(self) -> &'static [u8] {
        match self {
            Self::V1 => b"quic key",
            Self::V2 => b"quicv2 key",
        }
    }

    fn iv_label(self) -> &'static [u8] {
        match self {
            Self::V1 => b"quic iv",
            Self::V2 => b"quicv2 iv",
        }
    }

    fn hp_label(self) -> &'static [u8] {
        match self {
            Self::V1 => b"quic hp",
            Self::V2 => b"quicv2 hp",
        }
    }
}

/// 客户端 Initial 包的原始派生密钥材料。
pub(crate) struct RawKeys {
    #[cfg(test)]
    pub(crate) initial_secret: [u8; 32],
    #[cfg(test)]
    pub(crate) client_secret: [u8; 32],
    pub(crate) key: [u8; 16],
    pub(crate) iv: [u8; 12],
    pub(crate) hp: [u8; 16],
}

/// 客户端方向的 QUIC Initial 密钥上下文。
pub(crate) struct InitialKeys {
    aead: AeadCtx,
    iv: [u8; 12],
    hp: Crypter,
}

impl InitialKeys {
    /// 按 RFC 9001 第 5.2 节与 RFC 9369 第 3.3 节，从版本和客户端 DCID 派生客户端 Initial 密钥。
    pub(crate) fn derive_raw(version: Version, dcid: &[u8]) -> Option<RawKeys> {
        let hkdf = HkdfSuite::new(MessageDigest::sha256());
        let extracted = hkdf.extract(version.salt(), dcid).ok()?;
        let initial_secret = *extracted.first_chunk::<32>()?;

        let mut client_secret = [0u8; 32];
        hkdf_expand_label(hkdf, &initial_secret, b"client in", &mut client_secret)?;

        let mut key = [0u8; 16];
        let mut iv = [0u8; 12];
        let mut hp = [0u8; 16];
        hkdf_expand_label(hkdf, &client_secret, version.key_label(), &mut key)?;
        hkdf_expand_label(hkdf, &client_secret, version.iv_label(), &mut iv)?;
        hkdf_expand_label(hkdf, &client_secret, version.hp_label(), &mut hp)?;
        Some(RawKeys {
            #[cfg(test)]
            initial_secret,
            #[cfg(test)]
            client_secret,
            key,
            iv,
            hp,
        })
    }

    pub(crate) fn derive(version: Version, dcid: &[u8]) -> Option<Self> {
        let raw = Self::derive_raw(version, dcid)?;
        let aead = AeadCtx::new_default_tag(&Algorithm::aes_128_gcm(), &raw.key).ok()?;
        // AES-128-ECB 无填充，每个 16 字节采样块彼此独立，可反复复用上下文（RFC 9001 第 5.4.3 节）。
        let mut hp = Crypter::new(Cipher::aes_128_ecb(), Mode::Encrypt, &raw.hp, None).ok()?;
        hp.pad(false);
        Some(Self { aead, iv: raw.iv, hp })
    }

    /// 用 AES-128-ECB 加密 16 字节密文采样，取前 5 字节作为头保护掩码（RFC 9001 第 5.4.3 节）。
    pub(crate) fn header_mask(&mut self, sample: [u8; SAMPLE_LEN]) -> Option<[u8; 5]> {
        // BoringSSL 的 max_next_update 可能大于 16，给 32 字节栈缓冲避免报错且零堆分配。
        let mut block = [0u8; 32];
        let written = self.hp.update(&sample, &mut block).ok()?;
        if written < 5 {
            return None;
        }
        block.first_chunk::<5>().copied()
    }

    /// 就地解密载荷并验证 16 字节 GCM 标签，成功时返回明文长度（RFC 9001 第 5.3 节）。
    pub(crate) fn open(&mut self, pn: u64, aad: &[u8], payload: &mut [u8]) -> Option<usize> {
        let plain_len = payload.len().checked_sub(TAG_LEN)?;
        let (text, tag) = payload.split_at_mut_checked(plain_len)?;
        let nonce = self.nonce(pn);
        self.aead.open_in_place_mut(&nonce, text, tag, aad).ok()?;
        Some(plain_len)
    }

    /// 就地加密载荷并返回 16 字节 GCM 标签（供乱数据入口和测试构造合法 Initial 包）。
    pub(crate) fn seal(&mut self, pn: u64, aad: &[u8], plain: &mut [u8]) -> Option<[u8; TAG_LEN]> {
        let nonce = self.nonce(pn);
        let mut tag = [0u8; TAG_LEN];
        self.aead.seal_in_place_mut(&nonce, plain, &mut tag, aad).ok()?;
        Some(tag)
    }

    /// 62 位包号高位补零成 12 字节后与 IV 异或（RFC 9001 第 5.3 节）。
    fn nonce(&self, pn: u64) -> [u8; 12] {
        let mut out = self.iv;
        for (dst, byte) in out.iter_mut().skip(4).zip(pn.to_be_bytes()) {
            *dst ^= byte;
        }
        out
    }
}

/// TLS 1.3 的 `HKDF-Expand-Label`（RFC 8446 第 7.1 节），上下文为空，全程在栈上拼接。
fn hkdf_expand_label(hkdf: HkdfSuite, secret: &[u8], label: &[u8], out: &mut [u8]) -> Option<()> {
    let out_len = u16::try_from(out.len()).ok()?;
    let full_label_len = u8::try_from(6usize.checked_add(label.len())?).ok()?;
    let info_len = 2 + 1 + usize::from(full_label_len) + 1;
    let mut info = [0u8; 32];
    if info_len > info.len() {
        return None;
    }
    let [len_hi, len_lo] = out_len.to_be_bytes();
    info.get_mut(..9)?.copy_from_slice(&[
        len_hi,
        len_lo,
        full_label_len,
        b't',
        b'l',
        b's',
        b'1',
        b'3',
        b' ',
    ]);
    info.get_mut(9..9 + label.len())?.copy_from_slice(label);
    *info.get_mut(9 + label.len())? = 0;
    hkdf.expand(secret, info.get(..info_len)?, out).ok()
}
