//! 认出 VMess（AEAD）的开头是谁发的、要去哪里，封好回应的头。
//!
//! 管：认人的编号、请求头的两层加密和各个选项。
//! 不管：内容的分块（在 `line` 的 `vmess::chunk`）、重放（在上一层）。

use hello::wire::Reader;
use line::parts::vmess::crypto::{aes128_ecb_decrypt, cmd_key, crc32, fnv1a32, kdf12, kdf16};
use line::parts::vmess::header::{
    CipherKind, OPT_AUTHENTICATED_LENGTH, OPT_CHUNK_MASKING, OPT_CHUNK_STREAM, OPT_GLOBAL_PADDING,
    SALT_AUTH_ID, SALT_REQ_KEY, SALT_REQ_LEN_KEY, SALT_REQ_LEN_NONCE, SALT_REQ_NONCE, SALT_RESP_IV,
    SALT_RESP_KEY, SALT_RESP_LEN_IV, SALT_RESP_LEN_KEY, SEC_AES_128_GCM, SEC_CHACHA20_POLY1305,
    SEC_NONE, Session, TAG_LEN, VERSION, answer_key, open_gcm, seal_gcm,
};
use model::Dest;

use crate::vless::header::parse_address;

/// 两边的钟最多差多少秒。
pub(super) const MAX_SKEW: u64 = 120;
/// 编号、加密的长度、一次性的数。
const LEN_AT: usize = 16;
const NONCE_AT: usize = LEN_AT + 2 + TAG_LEN;
const BODY_AT: usize = NONCE_AT + 8;
/// 请求头最长：固定部分、255 个字节的域名、15 个字节的填充，宽裕一点。
const MAX_HEADER: usize = 512;

/// 命令编号。
const CMD_TCP: u8 = 1;
const CMD_UDP: u8 = 2;
const CMD_MUX: u8 = 3;

/// 一个访客的两把密钥，先算好。
pub(super) struct Keys {
    command: [u8; 16],
    id: [u8; 16],
}

impl Keys {
    pub fn new(uuid: &[u8; 16]) -> Option<Self> {
        let command = cmd_key(uuid).ok()?;
        Some(Self { command, id: kdf16(&command, &[SALT_AUTH_ID]) })
    }

    /// 编号是不是这个人在这个时候写的。
    fn wrote(&self, id: &[u8; 16], now: u64) -> bool {
        let Ok(plain) = aes128_ecb_decrypt(&self.id, id) else { return false };
        let mut r = Reader::new(&plain);
        let (Some(time), Some(_), Some(check)) = (r.array::<8>(), r.array::<4>(), r.array::<4>())
        else {
            return false;
        };
        let told = plain.get(..12).is_some_and(|said| crc32(said) == u32::from_be_bytes(check));
        told && u64::from_be_bytes(time).abs_diff(now) <= MAX_SKEW
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Command {
    Tcp(Dest),
    Udp(Dest),
    /// 一条流里走很多个目标的 UDP。
    Mux,
}

pub(super) struct Request {
    pub session: Session,
    pub command: Command,
    /// 一共占了多少字节，后面就是内容。
    pub len: usize,
}

/// 编号是谁写的。
pub(super) fn who(users: &[Keys], id: &[u8; 16], now: u64) -> Option<usize> {
    users.iter().position(|keys| keys.wrote(id, now))
}

/// 读请求头。没收齐是 `Ok(None)`，解不开、写得不对是 `Err`。
pub(super) fn read_request(data: &[u8], keys: &Keys) -> Result<Option<Request>, &'static str> {
    let (Some(id), Some(nonce)) = (data.get(..LEN_AT), data.get(NONCE_AT..BODY_AT)) else {
        return Ok(None);
    };
    let path = |salt| [salt, id, nonce];
    let mut len = [0; 2];
    let (sealed, tag) = data
        .get(LEN_AT..NONCE_AT)
        .and_then(|part| part.split_at_checked(2))
        .ok_or("请求头不够长")?;
    len.copy_from_slice(sealed);
    let key = kdf16(&keys.command, &path(SALT_REQ_LEN_KEY));
    let iv = kdf12(&keys.command, &path(SALT_REQ_LEN_NONCE));
    open_gcm(&key, &iv, id, &mut len, tag)?;
    let len = usize::from(u16::from_be_bytes(len));
    if len > MAX_HEADER {
        return Err("请求头太长");
    }
    let total = BODY_AT + len + TAG_LEN;
    let Some(sealed) = data.get(BODY_AT..total) else { return Ok(None) };
    let (body, tag) = sealed.split_at_checked(len).ok_or("请求头不够长")?;
    let mut body = body.to_vec();
    let key = kdf16(&keys.command, &path(SALT_REQ_KEY));
    let iv = kdf12(&keys.command, &path(SALT_REQ_NONCE));
    open_gcm(&key, &iv, id, &mut body, tag)?;
    let (session, command) = parse_body(&body)?;
    Ok(Some(Request { session, command, len: total }))
}

fn parse_body(body: &[u8]) -> Result<(Session, Command), &'static str> {
    const SHORT: &str = "请求头不完整";
    let (said, check) = body.split_last_chunk::<4>().ok_or(SHORT)?;
    if fnv1a32(said) != u32::from_be_bytes(*check) {
        return Err("请求头校验不对");
    }
    let mut r = Reader::new(said);
    if r.u8() != Some(VERSION) {
        return Err("版本不对");
    }
    let (req_iv, req_key) = (r.array::<16>().ok_or(SHORT)?, r.array::<16>().ok_or(SHORT)?);
    let (resp_v, option) = (r.u8().ok_or(SHORT)?, r.u8().ok_or(SHORT)?);
    let cipher = r.u8().ok_or(SHORT)?;
    let (pad, _) = (usize::from(cipher >> 4), r.u8().ok_or(SHORT)?);
    let address = |r: &mut Reader<'_>| parse_address(r)?.ok_or(SHORT);
    let command = match r.u8().ok_or(SHORT)? {
        CMD_TCP => Command::Tcp(address(&mut r)?),
        CMD_UDP => Command::Udp(address(&mut r)?),
        CMD_MUX => Command::Mux,
        _ => return Err("命令不认识"),
    };
    if r.rest().len() != pad {
        return Err("请求头长度不对");
    }
    let on = |flag| option & flag != 0;
    let cipher = match cipher & 0x0f {
        SEC_AES_128_GCM => CipherKind::Aes128Gcm,
        SEC_CHACHA20_POLY1305 => CipherKind::ChaCha20Poly1305,
        SEC_NONE if on(OPT_CHUNK_STREAM) => CipherKind::None,
        SEC_NONE => CipherKind::Zero,
        _ => return Err("加密方式不认识"),
    };
    let (masked, padding) = (on(OPT_CHUNK_MASKING), on(OPT_GLOBAL_PADDING));
    if padding && !masked {
        return Err("填充要和遮盖一起用");
    }
    let sealed = matches!(cipher, CipherKind::Aes128Gcm | CipherKind::ChaCha20Poly1305);
    let session = Session {
        resp_key: answer_key(&req_key),
        resp_iv: answer_key(&req_iv),
        req_key,
        req_iv,
        resp_v,
        cipher,
        masked,
        padding,
        auth_len: sealed && on(OPT_AUTHENTICATED_LENGTH),
    };
    Ok((session, command))
}

/// 回应的头：带回请求里的那个随机字节，没有别的话要说。
pub(super) fn seal_answer(session: &Session) -> Option<Vec<u8>> {
    let mut body = [session.resp_v, 0, 0, 0];
    let mut len = u16::try_from(body.len()).ok()?.to_be_bytes();
    let mut out = Vec::with_capacity(len.len() + body.len() + 2 * TAG_LEN);
    for (part, key, iv) in [
        (&mut len[..], SALT_RESP_LEN_KEY, SALT_RESP_LEN_IV),
        (&mut body[..], SALT_RESP_KEY, SALT_RESP_IV),
    ] {
        let (key, iv) = (kdf16(&session.resp_key, &[key]), kdf12(&session.resp_iv, &[iv]));
        let tag = seal_gcm(&key, &iv, &[], part).ok()?;
        out.extend_from_slice(part);
        out.extend_from_slice(&tag);
    }
    Some(out)
}

pub(super) fn fuzz(data: &[u8]) {
    let Some(keys) = Keys::new(&[1; 16]) else { return };
    let _ = read_request(data, &keys);
    // 外面两层加密乱猜是猜不开的，里面这层单独喂。
    let _ = parse_body(data);
    let mut whole = data.to_vec();
    whole.extend_from_slice(&fnv1a32(data).to_be_bytes());
    if let Ok((session, _)) = parse_body(&whole) {
        let _ = seal_answer(&session);
    }
}
