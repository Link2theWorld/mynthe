//! VMess 数据体分块编解码：支持 AES-128-GCM、ChaCha20-Poly1305、none、zero，
//! 以及 SHAKE128 长度遮盖、全局填充和 `authenticated_length`。
//!
//! 管：单个分块的加密打包与逐字节流式解包，以及乱数据入口。
//! 不管：请求头和回应头（见 `header.rs`）、异步流读写（见 `stream.rs`）。

use boring::aead::{AeadCtx, Algorithm};

use super::crypto::{Shake128, chacha_key, kdf16};
use super::header::{CipherKind, ResponseHeaderDecoder, Session, Side};
use crate::LineError;

/// 单块最大明文负载（含 16B 标签 + 最多 63B 填充 + 18B 长度头后仍不超过 16 KB）。
pub const MAX_CHUNK_PLAIN: usize = 16 * 1024 - 128;
/// 收到的单个分块体（密文 + 标签 + 填充）上限，超过直接断开。
const MAX_WIRE_BODY: usize = 64 * 1024;
const TAG_LEN: usize = 16;
const SALT_AUTH_LEN: &[u8] = b"auth_len";

struct AeadState {
    ctx: AeadCtx,
    iv_tail: [u8; 10],
    count: u16,
}

impl AeadState {
    fn new(cipher: CipherKind, key16: &[u8; 16], iv: &[u8; 16]) -> Result<Self, LineError> {
        let ctx = match cipher {
            CipherKind::Aes128Gcm => AeadCtx::new_default_tag(&Algorithm::aes_128_gcm(), key16)
                .map_err(|_| LineError::Protocol("AES-GCM 初始化失败"))?,
            CipherKind::ChaCha20Poly1305 => {
                let key32 = chacha_key(key16)?;
                AeadCtx::new_default_tag(&Algorithm::chacha20_poly1305(), &key32)
                    .map_err(|_| LineError::Protocol("ChaCha20 初始化失败"))?
            }
            CipherKind::None | CipherKind::Zero => {
                return Err(LineError::Protocol("非 AEAD 套件不能建 AEAD 上下文"));
            }
        };
        let iv_tail = iv.get(2..12).and_then(|s| s.try_into().ok()).unwrap_or([0; 10]);
        Ok(Self { ctx, iv_tail, count: 0 })
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        let c = self.count.to_be_bytes();
        self.count = self.count.wrapping_add(1);
        nonce[0] = c[0];
        nonce[1] = c[1];
        if let Some(tail) = nonce.get_mut(2..12) {
            tail.copy_from_slice(&self.iv_tail);
        }
        nonce
    }

    fn seal(&mut self, buf: &mut [u8]) -> Result<[u8; TAG_LEN], LineError> {
        let nonce = self.next_nonce();
        let mut tag = [0u8; TAG_LEN];
        self.ctx
            .seal_in_place_mut(&nonce, buf, &mut tag, &[])
            .map_err(|_| LineError::Protocol("VMess 块加密失败"))?;
        Ok(tag)
    }

    fn open(&mut self, buf: &mut [u8], tag: &[u8]) -> Result<(), &'static str> {
        let nonce = self.next_nonce();
        self.ctx.open_in_place_mut(&nonce, buf, tag, &[]).map_err(|_| "VMess 块解密校验失败")
    }
}

enum LengthCoder {
    Plain,
    Shake {
        shake: Shake128,
        padding: bool,
    },
    /// 长度自己也加密。和全局填充一起开时，填充长度还从遮盖那一串里抽。
    Auth(AeadState, Option<Shake128>),
}

impl LengthCoder {
    fn new(session: &Session, iv: &[u8; 16]) -> Result<Self, LineError> {
        if session.auth_len {
            // 两个方向都用请求那把密钥算，套件和正文一样。
            let key = kdf16(&session.req_key, &[SALT_AUTH_LEN]);
            let aead = AeadState::new(session.cipher, &key, &session.req_iv)?;
            return Ok(Self::Auth(aead, session.padding.then(|| Shake128::new(iv))));
        }
        Ok(if session.masked {
            Self::Shake { shake: Shake128::new(iv), padding: session.padding }
        } else {
            Self::Plain
        })
    }
}

/// 往外写分块。
pub struct ChunkEncoder {
    cipher: CipherKind,
    aead: Option<AeadState>,
    length: Option<LengthCoder>,
}

impl ChunkEncoder {
    pub fn new(session: &Session, side: Side) -> Result<Self, LineError> {
        let (key, iv) = session.sends(side);
        if session.cipher == CipherKind::Zero {
            return Ok(Self { cipher: CipherKind::Zero, aead: None, length: None });
        }
        let aead = match session.cipher {
            CipherKind::Aes128Gcm | CipherKind::ChaCha20Poly1305 => {
                Some(AeadState::new(session.cipher, key, iv)?)
            }
            CipherKind::None | CipherKind::Zero => None,
        };
        let length = Some(LengthCoder::new(session, iv)?);
        Ok(Self { cipher: session.cipher, aead, length })
    }

    /// 把 `payload` 编成一个 VMess 分块追加到 `out`。`payload` 为空表示 EOF 结束块。
    pub fn encode(&mut self, out: &mut Vec<u8>, payload: &[u8]) -> Result<(), LineError> {
        if self.cipher == CipherKind::Zero {
            out.extend_from_slice(payload);
            return Ok(());
        }
        let overhead = if self.aead.is_some() { TAG_LEN } else { 0 };
        let Some(length) = &mut self.length else { return Ok(()) };
        let (pad_len, len_bytes) = match length {
            LengthCoder::Plain => {
                let size = u16::try_from(payload.len() + overhead)
                    .map_err(|_| LineError::Protocol("VMess 块太长"))?;
                (0, size.to_be_bytes().to_vec())
            }
            LengthCoder::Shake { shake, padding } => {
                // V2Ray/Xray 顺序：先抽填充长度，再抽长度掩码。
                let pad_len = if *padding { shake.next_padding() } else { 0 };
                let wire_size = u16::try_from(payload.len() + overhead + pad_len)
                    .map_err(|_| LineError::Protocol("VMess 块太长"))?;
                let masked = wire_size ^ shake.next_u16();
                (pad_len, masked.to_be_bytes().to_vec())
            }
            LengthCoder::Auth(auth_len, pad) => {
                let pad_len = pad.as_mut().map_or(0, Shake128::next_padding);
                // 长度块里加密的是 `wire_size - TAG_LEN`（即明文加填充的长度）。
                let plain_len = u16::try_from(payload.len() + pad_len)
                    .map_err(|_| LineError::Protocol("VMess 块太长"))?;
                let mut buf = plain_len.to_be_bytes();
                let tag = auth_len.seal(&mut buf)?;
                let mut enc = Vec::with_capacity(2 + TAG_LEN);
                enc.extend_from_slice(&buf);
                enc.extend_from_slice(&tag);
                (pad_len, enc)
            }
        };
        out.reserve(len_bytes.len() + payload.len() + overhead + pad_len);
        out.extend_from_slice(&len_bytes);
        if let Some(aead) = &mut self.aead {
            let start = out.len();
            out.extend_from_slice(payload);
            let tag = aead.seal(out.get_mut(start..).unwrap_or(&mut []))?;
            out.extend_from_slice(&tag);
        } else {
            out.extend_from_slice(payload);
        }
        if pad_len > 0 {
            let mut pad = [0u8; 64];
            let slice = pad.get_mut(..pad_len).unwrap_or(&mut []);
            hello::random(slice)?;
            out.extend_from_slice(slice);
        }
        Ok(())
    }
}

/// 从对方收到的分块结果。
pub enum DecodedChunk {
    NeedMore,
    Data { consumed: usize, plain: Vec<u8> },
    Eof { consumed: usize },
}

/// 收分块的解码器。
pub struct ChunkDecoder {
    cipher: CipherKind,
    aead: Option<AeadState>,
    length: Option<LengthCoder>,
    /// 已经解出但还没等齐正文的当前块参数：`(长度头字节数, 块体总字节数, 尾部填充字节数)`。
    pending: Option<(usize, usize, usize)>,
}

impl ChunkDecoder {
    pub fn new(session: &Session, side: Side) -> Result<Self, LineError> {
        let (key, iv) = session.receives(side);
        if session.cipher == CipherKind::Zero {
            return Ok(Self { cipher: CipherKind::Zero, aead: None, length: None, pending: None });
        }
        let aead = match session.cipher {
            CipherKind::Aes128Gcm | CipherKind::ChaCha20Poly1305 => {
                Some(AeadState::new(session.cipher, key, iv)?)
            }
            CipherKind::None | CipherKind::Zero => None,
        };
        let length = Some(LengthCoder::new(session, iv)?);
        Ok(Self { cipher: session.cipher, aead, length, pending: None })
    }

    pub fn is_zero(&self) -> bool {
        self.cipher == CipherKind::Zero
    }

    /// 尝试从 `buf` 开头解出一个完整分块。长度头只消耗一次，正文不够时会记住长度等下次。
    pub fn decode(&mut self, buf: &[u8]) -> Result<DecodedChunk, &'static str> {
        let (head_len, body_len, pad_len) = match self.pending {
            Some(info) => info,
            None => {
                let Some(info) = self.decode_length(buf)? else {
                    return Ok(DecodedChunk::NeedMore);
                };
                self.pending = Some(info);
                info
            }
        };
        let total = head_len + body_len;
        if buf.len() < total {
            return Ok(DecodedChunk::NeedMore);
        }
        self.pending = None;
        let payload_with_tag = body_len.checked_sub(pad_len).ok_or("VMess 块长度小于填充长度")?;
        if let Some(aead) = &mut self.aead {
            let plain_len =
                payload_with_tag.checked_sub(TAG_LEN).ok_or("VMess AEAD 块长度小于校验码")?;
            let ct_slice = buf.get(head_len..head_len + plain_len).ok_or("VMess 块越界")?;
            let tag = buf
                .get(head_len + plain_len..head_len + payload_with_tag)
                .ok_or("VMess 校验码越界")?;
            let mut plain = ct_slice.to_vec();
            aead.open(&mut plain, tag)?;
            if plain.is_empty() {
                Ok(DecodedChunk::Eof { consumed: total })
            } else {
                Ok(DecodedChunk::Data { consumed: total, plain })
            }
        } else {
            let plain = buf.get(head_len..head_len + payload_with_tag).ok_or("VMess 块越界")?;
            if plain.is_empty() {
                Ok(DecodedChunk::Eof { consumed: total })
            } else {
                Ok(DecodedChunk::Data { consumed: total, plain: plain.to_vec() })
            }
        }
    }

    fn decode_length(&mut self, buf: &[u8]) -> Result<Option<(usize, usize, usize)>, &'static str> {
        let Some(length) = &mut self.length else { return Err("无长度解码器") };
        match length {
            LengthCoder::Plain => {
                let Some(&raw) = buf.first_chunk::<2>() else { return Ok(None) };
                Ok(Some((2, usize::from(u16::from_be_bytes(raw)), 0)))
            }
            LengthCoder::Shake { shake, padding } => {
                if buf.len() < 2 {
                    return Ok(None);
                }
                let pad_len = if *padding { shake.next_padding() } else { 0 };
                let raw = u16::from_be_bytes([
                    buf.first().copied().unwrap_or(0),
                    buf.get(1).copied().unwrap_or(0),
                ]);
                let body_len = usize::from(raw ^ shake.next_u16());
                if body_len > MAX_WIRE_BODY {
                    return Err("VMess 分块长度离谱");
                }
                Ok(Some((2, body_len, pad_len)))
            }
            LengthCoder::Auth(auth_len, pad) => {
                let head_len = 2 + TAG_LEN;
                if buf.len() < head_len {
                    return Ok(None);
                }
                let mut plain =
                    [buf.first().copied().unwrap_or(0), buf.get(1).copied().unwrap_or(0)];
                let tag = buf.get(2..head_len).ok_or("VMess 长度校验码不够")?;
                auth_len.open(&mut plain, tag).map_err(|_| "VMess 长度块解密校验失败")?;
                let body_len = usize::from(u16::from_be_bytes(plain)) + TAG_LEN;
                if body_len > MAX_WIRE_BODY {
                    return Err("VMess 分块长度离谱");
                }
                let pad_len = pad.as_mut().map_or(0, Shake128::next_padding);
                Ok(Some((head_len, body_len, pad_len)))
            }
        }
    }
}

/// 乱数据入口：覆盖 VMess AEAD 回应头与全部模式的分块解码，任何字节进去都不崩溃。
pub fn fuzz(data: &[u8]) {
    let cases = [
        (CipherKind::Aes128Gcm, false, false),
        (CipherKind::Aes128Gcm, true, false),
        (CipherKind::Aes128Gcm, false, true),
        (CipherKind::ChaCha20Poly1305, false, false),
        (CipherKind::Aes128Gcm, true, true),
        (CipherKind::None, true, false),
    ];
    for (cipher, padding, auth_len) in cases {
        let session = Session {
            req_key: [1; 16],
            req_iv: [2; 16],
            resp_key: [3; 16],
            resp_iv: [4; 16],
            resp_v: 0x5a,
            cipher,
            masked: true,
            padding,
            auth_len,
        };
        let mut head = ResponseHeaderDecoder::new(&session);
        let _ = head.parse(data);
        for side in [Side::Client, Side::Server] {
            let Ok(mut dec) = ChunkDecoder::new(&session, side) else { continue };
            let mut at = 0;
            while let Some(rest) = data.get(at..).filter(|r| !r.is_empty()) {
                match dec.decode(rest) {
                    Ok(DecodedChunk::Data { consumed, .. }) => at += consumed.max(1),
                    _ => break,
                }
            }
        }
    }
}
