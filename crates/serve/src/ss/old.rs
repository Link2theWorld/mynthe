//! 旧版三种加密（aes-128-gcm、aes-256-gcm、chacha20-ietf-poly1305）的服务端。
//!
//! 管：一条 TCP 连接、一个 UDP 包是哪个访客的，解出他要去哪里；发回去的 UDP 包。
//! 不管：开头以后的数据块（在 `stream`）、UDP 会话（在 `udp`）。
//!
//! 报文里没有写是谁，只能拿每个人的密钥试。收到过的和自己发出去的盐都记着，
//! 别人录下一段再放一遍、或者把我们的回答送回来，都当作认不出来。

use std::ops::Range;

use hello::wire::Reader;
use line::parts::ss::addr::{addr_len, read_addr, write_addr_into};
use line::parts::ss::crypto::{Aead, KeyBuf, Method, Nonce, SaltFilter, TAG_LEN, legacy_aead};
use line::parts::ss::frame::{LEN_CHUNK_LEN, MAX_CHUNK_LEGACY, open_tail};
use model::Dest;
use pool::Held;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

use super::Auth;
use super::header::{HandshakeOk, StreamInit};
use crate::gate::drain;

/// 最长的目标地址：种类、域名长度、255 个字节的域名、端口。
const MAX_ADDR: usize = 1 + 1 + 255 + 2;
/// 每个 UDP 包自己一把密钥，计数从零开始，只用一次。
const ZERO: [u8; 12] = [0; 12];

/// 读开头，认出是谁、要去哪里。认不出来的一直静静地收着，由外层管最长多久。
pub(crate) async fn read_handshake(
    conn: &mut TcpStream,
    auth: &Auth,
    used: &SaltFilter,
) -> Option<HandshakeOk> {
    let mut head = [0; 32 + LEN_CHUNK_LEN];
    let head = head.get_mut(..auth.method.salt_len() + LEN_CHUNK_LEN)?;
    conn.read_exact(head).await.ok()?;
    let Some(mut opened) = open_head(auth, used, head) else {
        drain(conn, head.len()).await;
        return None;
    };
    let mut plain = Vec::new();
    loop {
        // 长度是验过的，不会骗我们多要内存。
        let mut chunk = vec![0; opened.len + TAG_LEN];
        conn.read_exact(&mut chunk).await.ok()?;
        let Ok(body) = open_tail(&mut opened.dec, &mut opened.nonce, &mut chunk) else { break };
        plain.extend_from_slice(body);
        let mut r = Reader::new(&plain);
        if let Some(dest) = read_addr(&mut r) {
            if dest.port == 0 {
                break;
            }
            let init = StreamInit {
                request_salt: [0; 32],
                dec: opened.dec,
                dec_nonce: opened.nonce,
                initial: r.rest().to_vec(),
                leftover: Held::default(),
            };
            return Some(HandshakeOk { user_idx: opened.user, dest, init });
        }
        if plain.len() >= MAX_ADDR {
            break;
        }
        // 地址没说完：有的客户端会分几块说。
        let mut next = [0; LEN_CHUNK_LEN];
        conn.read_exact(&mut next).await.ok()?;
        match open_len(&mut opened.dec, &mut opened.nonce, &mut next) {
            Some(len) => opened.len = len,
            None => break,
        }
    }
    drain(conn, 0).await;
    None
}

struct Opened {
    user: usize,
    dec: Aead,
    nonce: Nonce,
    /// 头一块有多长。
    len: usize,
}

/// `head` 是盐和头一块的长度。
fn open_head(auth: &Auth, used: &SaltFilter, head: &[u8]) -> Option<Opened> {
    let (salt, sealed) = head.split_at_checked(auth.method.salt_len())?;
    if used.seen(salt) {
        return None;
    }
    let mut found = None;
    for (user, key) in auth.users.iter().enumerate() {
        let mut len = sealed.first_chunk::<LEN_CHUNK_LEN>().copied()?;
        let (mut dec, mut nonce) = (legacy_aead(auth.method, key, salt).ok()?, Nonce::default());
        if let Some(len) = open_len(&mut dec, &mut nonce, &mut len) {
            found = Some(Opened { user, dec, nonce, len });
            break;
        }
    }
    found.filter(|_| used.check_and_insert(salt))
}

fn open_len(dec: &mut Aead, nonce: &mut Nonce, sealed: &mut [u8]) -> Option<usize> {
    let plain = open_tail(dec, nonce, sealed).ok()?;
    let len = usize::from(u16::from_be_bytes(plain.first_chunk::<2>().copied()?));
    (1..=MAX_CHUNK_LEGACY).contains(&len).then_some(len)
}

/// 解出来的一个 UDP 包。
pub(crate) struct Packet {
    pub(crate) user: usize,
    pub(crate) dest: Dest,
    pub(crate) payload: Range<usize>,
}

/// 就地解开一个 UDP 包。`first` 是先试谁：同一个来源多半还是上次那个人。
pub(crate) fn open_packet(
    auth: &Auth,
    used: &SaltFilter,
    first: impl Fn(usize) -> bool,
    pkt: &mut [u8],
) -> Option<Packet> {
    let salt_len = auth.method.salt_len();
    let (salt, sealed) = pkt.split_at_mut_checked(salt_len)?;
    if sealed.len() < 7 + TAG_LEN || used.seen(salt) {
        return None;
    }
    let everyone = || auth.users.iter().enumerate();
    let order = everyone().filter(|(at, _)| first(*at));
    let order = order.chain(everyone().filter(|(at, _)| !first(*at)));
    let body_len = sealed.len() - TAG_LEN;
    let (body, tag) = sealed.split_at_mut_checked(body_len)?;
    let tag = tag.first_chunk::<TAG_LEN>()?;
    // 验不过的时候内容会被抹掉，还有下一个人要试就得留一份。
    let kept = (auth.users.len() > 1).then(|| body.to_vec());
    for (user, key) in order {
        let mut dec = legacy_aead(auth.method, key, salt).ok()?;
        if dec.open_in_place(&ZERO, body, tag).is_err() {
            if let Some(kept) = &kept {
                body.copy_from_slice(kept);
            }
            continue;
        }
        if !used.check_and_insert(salt) {
            return None;
        }
        let mut r = Reader::new(body);
        let dest = read_addr(&mut r).filter(|dest| dest.port != 0)?;
        let start = salt_len + body_len - r.rest().len();
        return Some(Packet { user, dest, payload: start..salt_len + body_len });
    }
    None
}

/// 封一个发回去的 UDP 包，回一共多长。
pub(crate) fn seal_packet(
    method: Method,
    key: &KeyBuf,
    used: &SaltFilter,
    from: &Dest,
    data: &[u8],
    buf: &mut [u8],
) -> Result<usize, &'static str> {
    let body_len = addr_len(from)? + data.len();
    let total = method.salt_len() + body_len + TAG_LEN;
    let packet = buf.get_mut(..total).ok_or("数据报太大")?;
    let (salt, rest) = packet.split_at_mut_checked(method.salt_len()).ok_or("数据报太大")?;
    hello::random(salt).map_err(|_| "随机数失败")?;
    used.check_and_insert(salt);
    let (body, tag) = rest.split_at_mut_checked(body_len).ok_or("数据报太大")?;
    let at = write_addr_into(body, from)?;
    body.get_mut(at..).ok_or("数据报太大")?.copy_from_slice(data);
    let tag = tag.first_chunk_mut::<TAG_LEN>().ok_or("数据报太大")?;
    legacy_aead(method, key, salt)?.seal_in_place(&ZERO, body, tag)?;
    Ok(total)
}

/// 乱数据测试入口：TCP 的开头，和一个 UDP 包。
pub(crate) fn fuzz(data: &[u8]) {
    let user =
        |name: &str| model::User { name: name.into(), password: model::Secret::new(name.into()) };
    for method in [Method::Aes128Gcm, Method::ChaCha20IetfPoly1305] {
        let Ok(auth) = Auth::parse(method, None, &[user("a"), user("b")]) else { continue };
        let used = SaltFilter::default();
        let _ = open_head(&auth, &used, data);
        let _ = open_packet(&auth, &used, |user| user == 1, &mut data.to_vec());
    }
}
