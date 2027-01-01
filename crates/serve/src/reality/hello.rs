//! REALITY 服务端解析 ClientHello、核对暗号，以及构造发给后备网站的探针 ClientHello。
//!
//! 管：读取并保留访客原始字节、解析 ClientHello 字段、按 X25519 或 X25519MLKEM768 的 X25519 分量
//! 核对会话编号里的暗号（时间窗、短编号、SNI），以及替换随机值与公钥生成探针报文。
//! 不管：防重放缓存和后续的握手记录编排（那些在 `reality::replay` 和 `reality::mod`）。

use std::io;
use std::time::Duration;

use boring::aead::{AeadCtx, Algorithm};
use boring::hash::MessageDigest;
use boring::hkdf::HkdfSuite;
use hello::HelloError;
use hello::shape::ext;
use hello::tls13::handshake::same;
use hello::tls13::keys::kind;
use hello::tls13::share::{MLKEM_PUBLIC, Shares, X25519, X25519_MLKEM768, X25519Key};
use hello::wire::Reader;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};
use zeroize::Zeroizing;

use crate::gate::MAX_BYTES;

const CLIENT_HELLO: u8 = 1;
/// ClientHello 里随机数的位置：1 类型 + 3 长度 + 2 版本（RFC 8446 第 4.1.2 节）。
const RANDOM_AT: usize = 6;
/// 会话编号在 ClientHello 里的位置：随机数后面紧跟 1 字节长度。
const SESSION_ID_AT: usize = 39;
const SESSION_ID_LEN: usize = 32;

/// 从连接开头读到的结果。
pub enum Initial {
    /// 合法的 TLS ClientHello；`raw` 是收到的全部原始字节（回落时原样送给 cover），
    /// `extra` 是 ClientHello 记录之后紧跟着的多余字节。
    Hello { raw: Vec<u8>, hello: ClientHello, extra: Vec<u8> },
    /// 不是完整的 TLS ClientHello（比如明文 HTTP 或垃圾字节），原样转给 cover。
    Passthrough(Vec<u8>),
}

/// 拆出来的 ClientHello，记录各密钥交换在报文里的偏移，方便替换发给 cover。
pub struct ClientHello {
    pub message: Vec<u8>,
    pub random: [u8; 32],
    pub session_id: [u8; 32],
    pub ciphers: Vec<u16>,
    pub sni: Option<Box<str>>,
    pub tls13: bool,
    pub shares: Vec<KeyShare>,
    pub alpn_offered: bool,
}

#[derive(Clone, Copy)]
pub struct KeyShare {
    pub group: u16,
    pub offset: usize,
    pub len: usize,
}

impl ClientHello {
    /// 取出某个密钥交换组对应的客户端公钥切片。
    pub fn share(&self, group: u16) -> Option<&[u8]> {
        let s = self.shares.iter().find(|s| s.group == group)?;
        self.message.get(s.offset..s.offset + s.len)
    }
}

/// 从连接开头读出一条完整的 ClientHello（支持跨多条 TLS 记录分片），总字节不超过 32 KB。
/// 过了 `patience` 还没说完（哪怕一个字没说），也交给 cover：什么时候断开由真网站决定，
/// 不然“十秒就断”本身会让人认出来。
pub async fn read_initial(conn: &mut TcpStream, patience: Duration) -> io::Result<Initial> {
    let deadline = Instant::now() + patience;
    let mut raw = Vec::with_capacity(2048);
    let mut assembled = Vec::new();
    let mut cursor = 0usize;
    let mut want_msg: Option<usize> = None;

    loop {
        // 先尽量把已经收到的完整记录拆进 `assembled`。
        while let Some(&[rec_type, major, _, hi, lo]) = raw.get(cursor..cursor + 5) {
            let rec_len = usize::from(u16::from_be_bytes([hi, lo]));
            if rec_type != kind::HANDSHAKE || major != 3 || rec_len == 0 || rec_len > 16384 {
                return Ok(Initial::Passthrough(raw));
            }
            if cursor + 5 + rec_len > MAX_BYTES {
                return Ok(Initial::Passthrough(raw));
            }
            if raw.len() < cursor + 5 + rec_len {
                break;
            }
            let payload = raw.get(cursor + 5..cursor + 5 + rec_len).unwrap_or(&[]);
            assembled.extend_from_slice(payload);
            cursor += 5 + rec_len;

            if want_msg.is_none() && assembled.len() >= 4 {
                let mut r = Reader::new(&assembled);
                if r.u8() != Some(CLIENT_HELLO) {
                    return Ok(Initial::Passthrough(raw));
                }
                let Some(body_len) = r.u24() else {
                    return Ok(Initial::Passthrough(raw));
                };
                if 4 + body_len > MAX_BYTES {
                    return Ok(Initial::Passthrough(raw));
                }
                want_msg = Some(4 + body_len);
            }
            if let Some(need) = want_msg
                && assembled.len() >= need
            {
                let msg = assembled.get(..need).unwrap_or(&[]);
                return match parse_client_hello(msg) {
                    Some(hello) => {
                        let extra = raw.get(cursor..).unwrap_or(&[]).to_vec();
                        Ok(Initial::Hello { raw, hello, extra })
                    }
                    None => Ok(Initial::Passthrough(raw)),
                };
            }
        }

        if raw.len() >= MAX_BYTES {
            return Ok(Initial::Passthrough(raw));
        }
        let mut chunk = [0u8; 2048];
        let cap = chunk.len().min(MAX_BYTES - raw.len());
        let reading = conn.read(chunk.get_mut(..cap).unwrap_or(&mut []));
        let Ok(got) = timeout_at(deadline, reading).await else {
            return Ok(Initial::Passthrough(raw));
        };
        let n = got?;
        if n == 0 {
            // 一个字没说就走的，不必惊动 cover。
            let silent = || io::ErrorKind::UnexpectedEof.into();
            return (!raw.is_empty()).then_some(Initial::Passthrough(raw)).ok_or_else(silent);
        }
        raw.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
        // 第一个字节就不是 TLS 握手（22）时立刻回落，不等更多字节。
        if raw.first().is_some_and(|b| *b != kind::HANDSHAKE) {
            return Ok(Initial::Passthrough(raw));
        }
    }
}

/// 解析整条 ClientHello 握手报文（不含记录头）。
pub fn parse_client_hello(message: &[u8]) -> Option<ClientHello> {
    let mut r = Reader::new(message);
    (r.u8()? == CLIENT_HELLO).then_some(())?;
    let mut body = r.vec24()?;
    if !r.is_empty() {
        return None;
    }
    let _legacy_version = body.u16()?;
    let random = body.array::<32>()?;
    let session_id: [u8; 32] = body.vec8()?.rest().try_into().ok()?;
    let ciphers = body.vec16()?.codes()?;
    let compression = body.vec8()?.rest();
    if !compression.contains(&0) {
        return None;
    }
    let mut exts = body.vec16()?;
    if !body.is_empty() {
        return None;
    }
    let mut sni = None;
    let mut tls13 = false;
    let mut shares = Vec::new();
    let mut alpn_offered = false;

    while !exts.is_empty() {
        let id = exts.u16()?;
        let ext_body = exts.vec16()?;
        let ext_end = message.len().checked_sub(exts.rest().len())?;
        let ext_start = ext_end.checked_sub(ext_body.rest().len())?;
        match id {
            ext::NAMES => sni = parse_sni(ext_body),
            ext::VERSIONS => tls13 = has_tls13(ext_body),
            ext::KEY_SHARE => parse_key_shares(ext_start, ext_body, &mut shares)?,
            ext::ALPN => alpn_offered = !ext_body.is_empty(),
            _ => {}
        }
    }
    Some(ClientHello {
        message: message.to_vec(),
        random,
        session_id,
        ciphers,
        sni,
        tls13,
        shares,
        alpn_offered,
    })
}

fn parse_sni(mut body: Reader<'_>) -> Option<Box<str>> {
    let mut list = body.vec16()?;
    while !list.is_empty() {
        let kind = list.u8()?;
        let raw = list.vec16()?.rest();
        if kind == 0 {
            let name = std::str::from_utf8(raw).ok()?;
            return Some(name.to_ascii_lowercase().into_boxed_str());
        }
    }
    None
}

fn has_tls13(mut body: Reader<'_>) -> bool {
    let Some(list) = body.vec8() else { return false };
    list.codes().is_some_and(|v| v.contains(&0x0304))
}

fn parse_key_shares(ext_start: usize, mut body: Reader<'_>, out: &mut Vec<KeyShare>) -> Option<()> {
    let body_len = body.rest().len();
    let mut list = body.vec16()?;
    let list_len = list.rest().len();
    let list_start = ext_start + body_len.checked_sub(body.rest().len())?.checked_sub(list_len)?;
    while !list.is_empty() {
        let group = list.u16()?;
        let share = list.vec16()?.rest();
        let share_end = list_start + list_len.checked_sub(list.rest().len())?;
        let offset = share_end.checked_sub(share.len())?;
        out.push(KeyShare { group, offset, len: share.len() });
    }
    Some(())
}

/// 核对 ClientHello 里的 REALITY 暗号；通过后返回 32 字节认证密钥 `AuthKey`。
pub fn verify_auth(
    hello: &ClientHello,
    server_key: &X25519Key,
    names: &[Box<str>],
    short_ids: &[[u8; 8]],
    skew_s: u64,
    now: u64,
) -> Option<Zeroizing<[u8; 32]>> {
    if !hello.tls13 {
        return None;
    }
    // 收集候选的客户端 X25519 公钥：单独的 X25519，以及混合交换 X25519MLKEM768 尾部的 X25519。
    let mut candidates = Vec::with_capacity(2);
    if let Some(plain) = hello.share(X25519).filter(|s| s.len() == 32) {
        candidates.push(plain);
    }
    if let Some(hybrid) = hello.share(X25519_MLKEM768)
        && hybrid.len() == MLKEM_PUBLIC + 32
        && let Some(x_part) = hybrid.get(MLKEM_PUBLIC..)
    {
        candidates.push(x_part);
    }
    if candidates.is_empty() {
        return None;
    }
    let mut aad = hello.message.clone();
    aad.get_mut(SESSION_ID_AT..SESSION_ID_AT + SESSION_ID_LEN)?.fill(0);
    let salt = hello.random.first_chunk::<20>()?;
    let iv = hello.random.get(20..)?;
    let (cipher_text, tag) = hello.session_id.split_at_checked(16)?;

    for pub_key in candidates {
        let Ok(shared) = server_key.agree(pub_key) else { continue };
        let Ok(auth_key) = derive_auth_key(&shared, salt) else { continue };
        let Ok(mut ctx) = AeadCtx::new_default_tag(&Algorithm::aes_256_gcm(), &*auth_key) else {
            continue;
        };
        let mut plain = [0u8; 16];
        plain.copy_from_slice(cipher_text);
        if ctx.open_gather_mut(iv, &mut plain, tag, &aad).is_err() {
            continue;
        }
        let client_time = u64::from(u32::from_be_bytes(*plain.get(4..8)?.first_chunk::<4>()?));
        let got_sid = plain.get(8..16)?;
        let time_ok = now.abs_diff(client_time) <= skew_s;
        let sid_ok = match_short_id(short_ids, got_sid);
        let sni_ok = match_sni(names, hello.sni.as_deref());
        if time_ok && sid_ok && sni_ok {
            return Some(auth_key);
        }
    }
    None
}

fn derive_auth_key(shared: &[u8], salt: &[u8; 20]) -> Result<Zeroizing<[u8; 32]>, HelloError> {
    let hkdf = HkdfSuite::new(MessageDigest::sha256());
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf.expand(&hkdf.extract(salt, shared)?, b"REALITY", &mut *key)?;
    Ok(key)
}

/// 遍历全部短编号做固定时间比对，不提前退出。
fn match_short_id(short_ids: &[[u8; 8]], got: &[u8]) -> bool {
    let mut ok = false;
    for id in short_ids {
        ok |= same(id, got);
    }
    ok
}

fn match_sni(names: &[Box<str>], sni: Option<&str>) -> bool {
    let got = sni.unwrap_or("");
    names.iter().any(|allowed| {
        if let Some(suffix) = allowed.strip_prefix("*.") {
            // 通配符只匹配一级子域名，不匹配裸域或多级。
            got.strip_suffix(suffix)
                .and_then(|head| head.strip_suffix('.'))
                .is_some_and(|label| !label.is_empty() && !label.contains('.'))
        } else {
            &**allowed == got
        }
    })
}

/// 复制一份 ClientHello 发给后备网站：换掉随机数、会话编号和密钥交换公钥，长度完全不变。
pub fn build_probe_hello(hello: &ClientHello, shares: &Shares) -> Result<Vec<u8>, HelloError> {
    let mut msg = hello.message.clone();
    hello::random(msg.get_mut(RANDOM_AT..RANDOM_AT + 32).ok_or(HelloError::Crypto)?)?;
    hello::random(
        msg.get_mut(SESSION_ID_AT..SESSION_ID_AT + SESSION_ID_LEN).ok_or(HelloError::Crypto)?,
    )?;
    for ks in &hello.shares {
        if matches!(ks.group, X25519 | X25519_MLKEM768)
            && let Some(fresh) = shares.public(ks.group)
            && fresh.len() == ks.len
            && let Some(slot) = msg.get_mut(ks.offset..ks.offset + ks.len)
        {
            slot.copy_from_slice(&fresh);
        }
    }
    Ok(msg)
}

/// 乱数据测试入口。
pub fn fuzz(data: &[u8]) {
    if let Some(ch) = parse_client_hello(data)
        && let Ok(key) = X25519Key::generate()
    {
        let _ = verify_auth(&ch, &key, &["example.com".into()], &[[0; 8]], 60, 1_700_000_000);
        if let Ok(shares) = Shares::generate() {
            let _ = build_probe_hello(&ch, &shares);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_share_offsets_stay_exact_across_shuffled_extensions() {
        let h = ::hello::Hello::load(None).unwrap();
        for _ in 0..30 {
            let msg = h.sample("www.example.com").unwrap();
            let ch = parse_client_hello(&msg).unwrap();
            assert!(ch.tls13);
            assert_eq!(ch.sni.as_deref(), Some("www.example.com"));
            assert_eq!(ch.share(X25519).unwrap().len(), 32);
            assert_eq!(ch.share(X25519_MLKEM768).unwrap().len(), MLKEM_PUBLIC + 32);

            let fresh = Shares::generate().unwrap();
            let probe = build_probe_hello(&ch, &fresh).unwrap();
            assert_eq!(probe.len(), msg.len());
            let parsed_probe = parse_client_hello(&probe).unwrap();
            assert_eq!(parsed_probe.share(X25519).unwrap(), fresh.public(X25519).unwrap());
            assert_eq!(
                parsed_probe.share(X25519_MLKEM768).unwrap(),
                fresh.public(X25519_MLKEM768).unwrap()
            );
        }
    }
}
