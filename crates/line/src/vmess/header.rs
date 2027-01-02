//! VMess AEAD 请求头的封装与回应头的解密核对（https://xtls.github.io/development/protocols/vmess.html）。
//!
//! 管：AuthID（时间戳 + 随机数 + CRC32 + AES-128-ECB）、请求头长度与正文的 AES-128-GCM 封包、
//! 以及服务端 AEAD 回应头的流式解密与校验（核对随机响应字节 V 与指令长度）。
//! 不管：数据分块加解密（见 `chunk.rs`）。

use std::time::{SystemTime, UNIX_EPOCH};

use boring::aead::{AeadCtx, Algorithm};
use boring::sha::sha256;
use hello::wire::Put;
use model::{Dest, Host};

use super::crypto::{aes128_ecb_encrypt, crc32, fnv1a32, kdf12, kdf16};
use crate::LineError;

/// VMess 协议版本，固定为 1。
pub const VERSION: u8 = 1;
/// 请求选项位（VMess 公开说明）。
pub const OPT_CHUNK_STREAM: u8 = 0x01;
pub const OPT_CHUNK_MASKING: u8 = 0x04;
pub const OPT_GLOBAL_PADDING: u8 = 0x08;
pub const OPT_AUTHENTICATED_LENGTH: u8 = 0x10;

/// 套件编号（请求头里低 4 位）。
pub const SEC_AES_128_GCM: u8 = 0x03;
pub const SEC_CHACHA20_POLY1305: u8 = 0x04;
pub const SEC_NONE: u8 = 0x05;

/// 回应头最大合理明文长度，防止恶意服务器报离谱长度撑爆内存。
const MAX_RESP_HEADER: usize = 1024;
pub const TAG_LEN: usize = 16;

/// VMess AEAD 密钥派生路径盐（V2Fly VMess AEAD 说明）。
pub const SALT_AUTH_ID: &[u8] = b"AES Auth ID Encryption";
pub const SALT_REQ_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
pub const SALT_REQ_LEN_NONCE: &[u8] = b"VMess Header AEAD Nonce_Length";
pub const SALT_REQ_KEY: &[u8] = b"VMess Header AEAD Key";
pub const SALT_REQ_NONCE: &[u8] = b"VMess Header AEAD Nonce";
pub const SALT_RESP_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
pub const SALT_RESP_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
pub const SALT_RESP_KEY: &[u8] = b"AEAD Resp Header Key";
pub const SALT_RESP_IV: &[u8] = b"AEAD Resp Header IV";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CipherKind {
    Aes128Gcm,
    ChaCha20Poly1305,
    None,
    Zero,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Tcp = 1,
    Udp = 2,
}

/// 一次 VMess 连接协商出的会话参数。
#[derive(Clone)]
pub struct Session {
    pub req_key: [u8; 16],
    pub req_iv: [u8; 16],
    pub resp_key: [u8; 16],
    pub resp_iv: [u8; 16],
    pub resp_v: u8,
    pub cipher: CipherKind,
    /// 块的长度有没有遮盖。
    pub masked: bool,
    pub padding: bool,
    pub auth_len: bool,
}

/// 站在哪一头。
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Client,
    Server,
}

impl Session {
    /// 这一头发出去的内容用哪把密钥和起始值。
    pub(super) fn sends(&self, side: Side) -> (&[u8; 16], &[u8; 16]) {
        match side {
            Side::Client => (&self.req_key, &self.req_iv),
            Side::Server => (&self.resp_key, &self.resp_iv),
        }
    }

    /// 这一头收到的内容用哪把。
    pub(super) fn receives(&self, side: Side) -> (&[u8; 16], &[u8; 16]) {
        self.sends(match side {
            Side::Client => Side::Server,
            Side::Server => Side::Client,
        })
    }
}

/// 回应的密钥（起始值也一样）是请求的那把算出来的。
pub fn answer_key(asked: &[u8; 16]) -> [u8; 16] {
    sha256(asked).first_chunk::<16>().copied().unwrap_or([0; 16])
}

/// 构造 AuthID（16 字节）：`AES-128-ECB(KDF16(cmd_key, "AES Auth ID Encryption"), [ts 8B][rand 4B][crc32 4B])`。
pub fn build_auth_id(
    cmd_key: &[u8; 16],
    timestamp: i64,
    rand: [u8; 4],
) -> Result<[u8; 16], LineError> {
    let mut plain = [0u8; 16];
    if let Some(a) = plain.get_mut(..8) {
        a.copy_from_slice(&timestamp.to_be_bytes());
    }
    if let Some(b) = plain.get_mut(8..12) {
        b.copy_from_slice(&rand);
    }
    let check = crc32(plain.get(..12).unwrap_or(&[]));
    if let Some(c) = plain.get_mut(12..16) {
        c.copy_from_slice(&check.to_be_bytes());
    }
    let key = kdf16(cmd_key, &[SALT_AUTH_ID]);
    aes128_ecb_encrypt(&key, &plain)
}

/// 生成完整的 VMess AEAD 请求头及对应的会话参数。
pub fn seal_request(
    cmd_key: &[u8; 16],
    dest: &Dest,
    cmd: Command,
    cipher: CipherKind,
    padding: bool,
    auth_len: bool,
) -> Result<(Vec<u8>, Session), LineError> {
    let mut req_iv = [0u8; 16];
    let mut req_key = [0u8; 16];
    let mut misc = [0u8; 14]; // resp_v(1) + pad_seed(1) + auth_rand(4) + conn_nonce(8)
    hello::random(&mut req_iv)?;
    hello::random(&mut req_key)?;
    hello::random(&mut misc)?;
    let resp_v = misc[0];
    let p_len = usize::from(misc[1] & 0x0f);
    let auth_rand = [misc[2], misc[3], misc[4], misc[5]];
    let conn_nonce = [misc[6], misc[7], misc[8], misc[9], misc[10], misc[11], misc[12], misc[13]];

    // UDP 必须保留分块边界，不能走无分块的 zero。
    let effective_cipher = if matches!((cmd, cipher), (Command::Udp, CipherKind::Zero)) {
        CipherKind::None
    } else {
        cipher
    };
    let use_auth_len = auth_len
        && matches!(effective_cipher, CipherKind::Aes128Gcm | CipherKind::ChaCha20Poly1305);
    // Xray 里 AuthenticatedLength 与 GlobalPadding 不叠加，打开前者时按前者格式。
    let use_padding = padding && !matches!(effective_cipher, CipherKind::Zero) && !use_auth_len;

    let opt = match effective_cipher {
        CipherKind::Zero => 0,
        _ => {
            let mut flags = OPT_CHUNK_STREAM | OPT_CHUNK_MASKING;
            if use_padding {
                flags |= OPT_GLOBAL_PADDING;
            }
            if use_auth_len {
                flags |= OPT_AUTHENTICATED_LENGTH;
            }
            flags
        }
    };
    let sec = match effective_cipher {
        CipherKind::Aes128Gcm => SEC_AES_128_GCM,
        CipherKind::ChaCha20Poly1305 => SEC_CHACHA20_POLY1305,
        CipherKind::None | CipherKind::Zero => SEC_NONE,
    };

    let mut plain = Vec::with_capacity(64 + p_len);
    plain.u8(VERSION);
    plain.bytes(&req_iv);
    plain.bytes(&req_key);
    plain.u8(resp_v);
    plain.u8(opt);
    plain.u8(((p_len as u8) << 4) | sec);
    plain.u8(0);
    plain.u8(cmd as u8);
    put_address(&mut plain, dest);
    if p_len > 0 {
        let mut pad = [0u8; 15];
        hello::random(pad.get_mut(..p_len).unwrap_or(&mut []))?;
        plain.bytes(pad.get(..p_len).unwrap_or(&[]));
    }
    let checksum = fnv1a32(&plain);
    plain.bytes(&checksum.to_be_bytes());

    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()) as i64;
    let auth_id = build_auth_id(cmd_key, now, auth_rand)?;
    let wire = seal_aead_header(cmd_key, &auth_id, &conn_nonce, &plain)?;

    // AEAD 模式下，回应体密钥和 IV 是请求体密钥和 IV 的 SHA-256 前 16 字节。
    let (resp_key, resp_iv) = (answer_key(&req_key), answer_key(&req_iv));
    let session = Session {
        req_key,
        req_iv,
        resp_key,
        resp_iv,
        resp_v,
        cipher: effective_cipher,
        masked: true,
        padding: use_padding,
        auth_len: use_auth_len,
    };
    Ok((wire, session))
}

fn seal_aead_header(
    cmd_key: &[u8; 16],
    auth_id: &[u8; 16],
    nonce: &[u8; 8],
    plain: &[u8],
) -> Result<Vec<u8>, LineError> {
    let len_u16 = u16::try_from(plain.len()).map_err(|_| LineError::Protocol("请求头太长"))?;
    let mut len_buf = len_u16.to_be_bytes();
    let len_key = kdf16(cmd_key, &[SALT_REQ_LEN_KEY, auth_id, nonce]);
    let len_iv = kdf12(cmd_key, &[SALT_REQ_LEN_NONCE, auth_id, nonce]);
    let len_tag = seal_gcm(&len_key, &len_iv, auth_id, &mut len_buf)?;

    let body_key = kdf16(cmd_key, &[SALT_REQ_KEY, auth_id, nonce]);
    let body_iv = kdf12(cmd_key, &[SALT_REQ_NONCE, auth_id, nonce]);
    let mut body = plain.to_vec();
    let body_tag = seal_gcm(&body_key, &body_iv, auth_id, &mut body)?;

    let mut out = Vec::with_capacity(16 + 2 + TAG_LEN + 8 + body.len() + TAG_LEN);
    out.extend_from_slice(auth_id);
    out.extend_from_slice(&len_buf);
    out.extend_from_slice(&len_tag);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&body);
    out.extend_from_slice(&body_tag);
    Ok(out)
}

pub fn seal_gcm(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; 16], LineError> {
    let mut ctx = AeadCtx::new_default_tag(&Algorithm::aes_128_gcm(), key)
        .map_err(|_| LineError::Protocol("AEAD 初始化失败"))?;
    let mut tag = [0u8; TAG_LEN];
    ctx.seal_in_place_mut(nonce, buf, &mut tag, aad)
        .map_err(|_| LineError::Protocol("AEAD 加密失败"))?;
    Ok(tag)
}

pub fn open_gcm(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8],
) -> Result<(), &'static str> {
    let mut ctx =
        AeadCtx::new_default_tag(&Algorithm::aes_128_gcm(), key).map_err(|_| "AEAD 初始化失败")?;
    ctx.open_in_place_mut(nonce, buf, tag, aad).map_err(|_| "VMess 头校验失败")
}

/// 端口在前，地址在后；地址种类：1=IPv4、2=域名、3=IPv6。
fn put_address(out: &mut Vec<u8>, dest: &Dest) {
    out.u16(dest.port);
    match &dest.host {
        Host::V4(ip) => {
            out.u8(1);
            out.bytes(&ip.octets());
        }
        Host::Name(name) => {
            out.u8(2);
            out.sized(1, |v| v.bytes(name.as_bytes()));
        }
        Host::V6(ip) => {
            out.u8(3);
            out.bytes(&ip.octets());
        }
    }
}

/// VMess AEAD 回应头流式解析器。
pub struct ResponseHeaderDecoder {
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    resp_v: u8,
    body_len: Option<usize>,
}

impl ResponseHeaderDecoder {
    pub fn new(session: &Session) -> Self {
        Self {
            resp_key: session.resp_key,
            resp_iv: session.resp_iv,
            resp_v: session.resp_v,
            body_len: None,
        }
    }

    /// 喂入收到的字节。返回 `Ok(Some(consumed))` 表示回应头核对通过且共吃掉 `consumed` 字节；
    /// 返回 `Ok(None)` 表示还没收齐。
    pub fn parse(&mut self, data: &[u8]) -> Result<Option<usize>, &'static str> {
        let len_wire = 2 + TAG_LEN;
        let body_len = match self.body_len {
            Some(n) => n,
            None => {
                if data.len() < len_wire {
                    return Ok(None);
                }
                let key = kdf16(&self.resp_key, &[SALT_RESP_LEN_KEY]);
                let iv = kdf12(&self.resp_iv, &[SALT_RESP_LEN_IV]);
                let mut plain = [0u8; 2];
                plain.copy_from_slice(data.get(..2).ok_or("回应头长度不够")?);
                let tag = data.get(2..len_wire).ok_or("回应头校验码不够")?;
                open_gcm(&key, &iv, &[], &mut plain, tag)?;
                let n = usize::from(u16::from_be_bytes(plain));
                if !(4..=MAX_RESP_HEADER).contains(&n) {
                    return Err("VMess 回应头长度离谱");
                }
                self.body_len = Some(n);
                n
            }
        };
        let total = len_wire + body_len + TAG_LEN;
        if data.len() < total {
            return Ok(None);
        }
        let key = kdf16(&self.resp_key, &[SALT_RESP_KEY]);
        let iv = kdf12(&self.resp_iv, &[SALT_RESP_IV]);
        let mut body = data.get(len_wire..len_wire + body_len).ok_or("回应头不够长")?.to_vec();
        let tag = data.get(len_wire + body_len..total).ok_or("回应头校验码不够")?;
        open_gcm(&key, &iv, &[], &mut body, tag)?;
        if body.first().copied() != Some(self.resp_v) {
            return Err("VMess 回应头随机字节对不上");
        }
        let cmd_len = usize::from(body.get(3).copied().unwrap_or(0));
        if 4 + cmd_len != body_len {
            return Err("VMess 回应头指令长度不对");
        }
        Ok(Some(total))
    }
}
