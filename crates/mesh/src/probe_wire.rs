//! 探路报文加密与编解码（`0x41`）：HKDF-SHA256 密钥派生、ChaCha20-Poly1305 与防放大填充。
//!
//! 管：从静态 X25519 共享密钥派生探路专用 AEAD 密钥、随机 nonce 加解密、
//!     `Ping`（带时间和填充，59 字节）和 `Pong`（IPv4 46 字节 / IPv6 58 字节）编解码以及乱数据入口。
//! 不管：候选地址表、选路滞回与定时探路（在 `probe`）。

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use boring::aead::{AeadCtx, Algorithm};
use boring::hash::MessageDigest;
use boring::hkdf::HkdfSuite;
use boringtun::x25519::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// 探路报文首字节标识。
pub const TAG_PROBE: u8 = 0x41;
const PROBE_VERSION: u8 = 1;
/// 明文头：1 字节 `0x41` + 1 字节版本 + 12 字节随机 nonce。
///
/// 头里不写是谁发的：写了固定的标签，路上的人就能认出同一台设备换了哪些网络。
/// 收的人先按来源地址猜，猜不中再逐个试着解（次数有限制，见 `probing`）。
const PROBE_HDR_LEN: usize = 14;
/// ChaCha20-Poly1305 认证标签长度（RFC 8439 第 2.8 节）。
const AEAD_TAG_LEN: usize = 16;
const KIND_PING: u8 = 1;
const KIND_PONG: u8 = 2;
/// 问（Ping）明文固定 29 字节（1 类型 + 8 随机号 + 8 时间 + 12 零填充，总报 59 字节），
/// 保证任何答（Pong：IPv4 总报 46 字节，IPv6 总报 58 字节）严格短于问，彻底堵死放大攻击。
const PING_PLAIN_LEN: usize = 29;
const MAX_PROBE_WIRE: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeMsg {
    /// `at` 是对方发出时的钟点（毫秒），只和它自己以前的比，用来认出重放。
    Ping {
        token: [u8; 8],
        at: u64,
    },
    Pong {
        token: [u8; 8],
        observed: SocketAddr,
    },
}

/// 长短、开头对不对。不对的不用费力去解。
pub fn looks_like_probe(pkt: &[u8]) -> bool {
    (PROBE_HDR_LEN + 9 + AEAD_TAG_LEN..=MAX_PROBE_WIRE).contains(&pkt.len())
        && pkt.starts_with(&[TAG_PROBE, PROBE_VERSION])
}

/// 专用于探路的对称 AEAD 密钥（经 HKDF-SHA256 与 WireGuard 密钥域完全隔离）。
pub struct ProbeKey {
    ctx: AeadCtx,
}

impl fmt::Debug for ProbeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<探路密钥>")
    }
}

impl ProbeKey {
    /// 用两台设备的静态 X25519 密钥和可选预共享密钥通过 HKDF-SHA256（RFC 5869）派生探路密钥。
    pub fn derive(
        own_private: &[u8; 32],
        own_public: &[u8; 32],
        peer_public: &[u8; 32],
        preshared: Option<&[u8; 32]>,
    ) -> Option<Self> {
        let sec = StaticSecret::from(*own_private);
        let shared = Zeroizing::new(sec.diffie_hellman(&PublicKey::from(*peer_public)).to_bytes());
        // RFC 7748 第 6.1 节：拒绝全零共享密钥（低阶点攻击）。
        if shared.iter().all(|&b| b == 0) {
            return None;
        }
        let salt = Zeroizing::new(preshared.copied().unwrap_or([0u8; 32]));
        let (lo, hi) = if own_public <= peer_public {
            (own_public, peer_public)
        } else {
            (peer_public, own_public)
        };
        let mut info = [0u8; 18 + 64];
        info.get_mut(..18)?.copy_from_slice(b"mesh-probe-key-v1:");
        info.get_mut(18..50)?.copy_from_slice(lo);
        info.get_mut(50..82)?.copy_from_slice(hi);

        let hkdf = HkdfSuite::new(MessageDigest::sha256());
        let prk = Zeroizing::new(hkdf.extract(&*salt, &*shared).ok()?.to_vec());
        let mut key = Zeroizing::new([0u8; 32]);
        hkdf.expand(&prk, &info, &mut *key).ok()?;
        let ctx = AeadCtx::new_default_tag(&Algorithm::chacha20_poly1305(), &*key).ok()?;
        Some(Self { ctx })
    }

    pub fn seal_ping(&mut self, token: [u8; 8], at: u64) -> Option<Vec<u8>> {
        let mut plain = [0u8; PING_PLAIN_LEN];
        *plain.first_mut()? = KIND_PING;
        plain.get_mut(1..9)?.copy_from_slice(&token);
        plain.get_mut(9..17)?.copy_from_slice(&at.to_be_bytes());
        self.seal(&plain)
    }

    pub fn seal_pong(&mut self, token: [u8; 8], observed: SocketAddr) -> Option<Vec<u8>> {
        let mut plain = Vec::with_capacity(28);
        plain.push(KIND_PONG);
        plain.extend_from_slice(&token);
        match observed {
            SocketAddr::V4(v4) => {
                plain.push(4);
                plain.extend_from_slice(&v4.ip().octets());
                plain.extend_from_slice(&v4.port().to_be_bytes());
            }
            SocketAddr::V6(v6) => {
                plain.push(6);
                plain.extend_from_slice(&v6.ip().octets());
                plain.extend_from_slice(&v6.port().to_be_bytes());
            }
        }
        self.seal(&plain)
    }

    fn seal(&mut self, plain: &[u8]) -> Option<Vec<u8>> {
        let mut nonce = [0u8; 12];
        boring::rand::rand_bytes(&mut nonce).ok()?;
        let total = PROBE_HDR_LEN + plain.len() + AEAD_TAG_LEN;
        let mut out = vec![0u8; total];
        *out.first_mut()? = TAG_PROBE;
        *out.get_mut(1)? = PROBE_VERSION;
        out.get_mut(2..PROBE_HDR_LEN)?.copy_from_slice(&nonce);

        let (aad, body) = out.split_at_mut_checked(PROBE_HDR_LEN)?;
        let (cipher, tag) = body.split_at_mut_checked(plain.len())?;
        cipher.copy_from_slice(plain);
        self.ctx.seal_in_place_mut(&nonce, cipher, tag, aad).ok()?;
        Some(out)
    }

    /// 验证并解开一条探路报文，返回 `(nonce, 解密载荷)`；解不开返回 `None`。
    pub fn open(&mut self, pkt: &[u8]) -> Option<([u8; 12], ProbeMsg)> {
        if !looks_like_probe(pkt) {
            return None;
        }
        let aad = pkt.get(..PROBE_HDR_LEN)?;
        let nonce = *pkt.get(2..PROBE_HDR_LEN)?.first_chunk::<12>()?;
        let body = pkt.get(PROBE_HDR_LEN..)?;
        let plain_len = body.len().checked_sub(AEAD_TAG_LEN)?;
        let (cipher, tag) = body.split_at_checked(plain_len)?;
        let mut plain = cipher.to_vec();
        self.ctx.open_gather_mut(&nonce, &mut plain, tag, aad).ok()?;
        let msg = parse_probe_plain(&plain)?;
        Some((nonce, msg))
    }
}

fn parse_probe_plain(plain: &[u8]) -> Option<ProbeMsg> {
    let kind = *plain.first()?;
    let token = *plain.get(1..9)?.first_chunk::<8>()?;
    match kind {
        KIND_PING if plain.len() == PING_PLAIN_LEN => {
            let at = u64::from_be_bytes(*plain.get(9..17)?.first_chunk::<8>()?);
            Some(ProbeMsg::Ping { token, at })
        }
        KIND_PONG => {
            let family = *plain.get(9)?;
            let observed = match family {
                4 if plain.len() == 16 => {
                    let ip = Ipv4Addr::from(*plain.get(10..14)?.first_chunk::<4>()?);
                    let port = u16::from_be_bytes(*plain.get(14..16)?.first_chunk::<2>()?);
                    SocketAddr::new(IpAddr::V4(ip), port)
                }
                6 if plain.len() == 28 => {
                    let ip = Ipv6Addr::from(*plain.get(10..26)?.first_chunk::<16>()?);
                    let port = u16::from_be_bytes(*plain.get(26..28)?.first_chunk::<2>()?);
                    SocketAddr::new(IpAddr::V6(ip), port)
                }
                _ => return None,
            };
            Some(ProbeMsg::Pong { token, observed })
        }
        _ => None,
    }
}

/// 乱数据入口：把任意字节交给 `0x41` 探路包解析与 AEAD 解密。
pub fn fuzz_probe(data: &[u8]) {
    let priv_a = [11u8; 32];
    let priv_b = [22u8; 32];
    let pub_a = PublicKey::from(&StaticSecret::from(priv_a)).to_bytes();
    let pub_b = PublicKey::from(&StaticSecret::from(priv_b)).to_bytes();
    if let Some(mut key) = ProbeKey::derive(&priv_a, &pub_a, &pub_b, None) {
        let _ = key.open(data);
    }
}
