//! Shadowsocks 2022 TCP 请求头解析与防乱连（SIP022 第 3.1 节、SIP023）。
//!
//! 管：按序解出盐、可选 SIP023 身份头、固定请求头、变长请求头与首批载荷；
//! 任何解不开、时间不对、身份不对或盐重复都静默把对方后续字节吃掉直到 EOF 或门卫超时，
//! 不回任何字节，不暴露读取位置与失败原因；且只在全部验完后才把盐记进表。
//! 不管：握手之后的数据块传输（在 `stream`）和 UDP（在 `udp`）。

use std::io;

use hello::wire::Reader;
use line::parts::ss::addr::read_addr;
use line::parts::ss::crypto::{
    Aead, AesEcb, BLOCK_LEN, CTX_IDENTITY_SUBKEY, Method, Nonce, TAG_LEN, blake3_subkey,
    tcp_aead_2022,
};
use line::parts::ss::frame::{
    HEADER_CLIENT_STREAM, MAX_PADDING, MAX_TIME_DIFF, REQ_FIXED_LEN, open_tail,
};
use model::Dest;
use pool::{Buf, Held};
use tokio::net::TcpStream;
use tokio::time::Instant;

use super::{Auth, Clock, SaltTable};

/// 最长固定头：32 字节盐 + 16 字节身份头 + 11 字节固定头 + 16 字节标签（SIP022 / SIP023）。
const MAX_FIXED_WIRE: usize = 32 + BLOCK_LEN + REQ_FIXED_LEN + TAG_LEN;
/// 最短变长头明文：7 字节 IPv4 地址 + 2 字节填充长度（SIP022）。
const MIN_VAR_LEN: usize = 7 + 2;
/// 静默吸收乱数据的上限（1 MiB），超过后不再耗带宽，等门卫到点断开。
const MAX_DRAIN: usize = 1 << 20;

/// 交给 `SsServerStream` 的握手后状态。
pub(crate) struct StreamInit {
    pub(crate) request_salt: [u8; 32],
    pub(crate) dec: Aead,
    pub(crate) dec_nonce: Nonce,
    pub(crate) initial: Vec<u8>,
    pub(crate) leftover: Held,
}

/// 请求头验完后的结果。
pub(crate) struct HandshakeOk {
    pub(crate) user_idx: usize,
    pub(crate) dest: Dest,
    pub(crate) init: StreamInit,
}

struct FixedParsed {
    user_idx: usize,
    request_salt: [u8; 32],
    dec: Aead,
    dec_nonce: Nonce,
    var_len: usize,
}

enum FixedStep {
    NeedMore(usize),
    Ok(HandshakeOk),
    NeedVar { fixed: FixedParsed, partial: Vec<u8>, read_so_far: usize },
    Reject(usize),
}

fn fixed_wire_len(auth: &Auth) -> usize {
    let eih = if auth.server_key.is_some() { BLOCK_LEN } else { 0 };
    auth.method.salt_len() + eih + REQ_FIXED_LEN + TAG_LEN
}

/// 读并校验 2022 TCP 请求头。任何说不清楚的情况都静默耗着，由外层 `Permit::listen` 管最长多久。
pub(crate) async fn read_handshake(
    conn: &mut TcpStream,
    auth: &Auth,
    salts: &SaltTable,
    clock: &Clock,
) -> Option<HandshakeOk> {
    let fixed_len = fixed_wire_len(auth);
    let mut fixed_acc = [0u8; MAX_FIXED_WIRE];
    let mut fixed_got = 0usize;

    loop {
        if conn.readable().await.is_err() {
            return None;
        }
        let step = try_read_fixed(conn, auth, salts, clock, fixed_len, &mut fixed_acc, fixed_got);
        match step {
            Ok(Some(FixedStep::NeedMore(got))) => fixed_got = got,
            Ok(Some(FixedStep::Ok(ok))) => return Some(ok),
            Ok(Some(FixedStep::NeedVar { fixed, partial, read_so_far })) => {
                return finish_var(conn, fixed, partial, read_so_far, auth.method, salts).await;
            }
            Ok(Some(FixedStep::Reject(drained))) => {
                drain(conn, drained).await;
                return None;
            }
            Ok(None) => continue,
            Err(()) => return None,
        }
    }
}

/// 单次非阻塞读并尽量在一块 `Buf::large` 里直接解完固定头和变长头，不跨 `.await` 攥着缓冲。
fn try_read_fixed(
    conn: &TcpStream,
    auth: &Auth,
    salts: &SaltTable,
    clock: &Clock,
    fixed_len: usize,
    fixed_acc: &mut [u8; MAX_FIXED_WIRE],
    fixed_got: usize,
) -> Result<Option<FixedStep>, ()> {
    let mut buf = Buf::large();
    if let (Some(dst), Some(src)) = (buf.get_mut(..fixed_got), fixed_acc.get(..fixed_got)) {
        dst.copy_from_slice(src);
    }
    let read_slice = buf.get_mut(fixed_got..).ok_or(())?;
    let n = match conn.try_read(read_slice) {
        Ok(0) => return Err(()),
        Ok(n) => n,
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
        Err(_) => return Err(()),
    };
    let total = fixed_got + n;
    if total < fixed_len {
        if let (Some(dst), Some(src)) =
            (fixed_acc.get_mut(fixed_got..total), buf.get(fixed_got..total))
        {
            dst.copy_from_slice(src);
        }
        return Ok(Some(FixedStep::NeedMore(total)));
    }

    let Some(fixed_slot) = buf.get_mut(..fixed_len) else {
        return Ok(Some(FixedStep::Reject(total)));
    };
    let Ok(mut fixed) = parse_fixed(auth, salts, clock, fixed_slot) else {
        return Ok(Some(FixedStep::Reject(total)));
    };
    let var_wire = fixed.var_len + TAG_LEN;
    let var_end = fixed_len + var_wire;
    if total < var_end {
        let partial = buf.get(fixed_len..total).unwrap_or(&[]).to_vec();
        return Ok(Some(FixedStep::NeedVar { fixed, partial, read_so_far: total }));
    }

    let Some(var_slot) = buf.get_mut(fixed_len..var_end) else {
        return Ok(Some(FixedStep::Reject(total)));
    };
    let Ok((dest, initial)) = parse_var(&mut fixed.dec, &mut fixed.dec_nonce, var_slot) else {
        return Ok(Some(FixedStep::Reject(total)));
    };
    let salt_slice = fixed.request_salt.get(..auth.method.salt_len()).unwrap_or(&[]);
    if !salts.check_and_insert(salt_slice, Instant::now()) {
        return Ok(Some(FixedStep::Reject(total)));
    }

    let mut leftover = Held::default();
    if total > var_end {
        let tail = buf.get(var_end..total).unwrap_or(&[]);
        let take = tail.len().min(leftover.room().len());
        if let (Some(dst), Some(src)) = (leftover.room().get_mut(..take), tail.get(..take)) {
            dst.copy_from_slice(src);
        }
        leftover.fill(take);
    }
    Ok(Some(FixedStep::Ok(HandshakeOk {
        user_idx: fixed.user_idx,
        dest,
        init: StreamInit {
            request_salt: fixed.request_salt,
            dec: fixed.dec,
            dec_nonce: fixed.dec_nonce,
            initial,
            leftover,
        },
    })))
}

async fn finish_var(
    conn: &mut TcpStream,
    mut fixed: FixedParsed,
    mut var_buf: Vec<u8>,
    mut read_so_far: usize,
    method: Method,
    salts: &SaltTable,
) -> Option<HandshakeOk> {
    let var_wire = fixed.var_len + TAG_LEN;
    while var_buf.len() < var_wire {
        if conn.readable().await.is_err() {
            return None;
        }
        let remain = var_wire - var_buf.len();
        let mut tmp = [0u8; 4096];
        let want = remain.min(tmp.len());
        let slot = tmp.get_mut(..want)?;
        match conn.try_read(slot) {
            Ok(0) => return None,
            Ok(n) => {
                var_buf.extend_from_slice(slot.get(..n).unwrap_or(&[]));
                read_so_far = read_so_far.saturating_add(n);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(_) => return None,
        }
    }
    let Ok((dest, initial)) = parse_var(&mut fixed.dec, &mut fixed.dec_nonce, &mut var_buf) else {
        drop(var_buf);
        drain(conn, read_so_far).await;
        return None;
    };
    let salt_slice = fixed.request_salt.get(..method.salt_len()).unwrap_or(&[]);
    if !salts.check_and_insert(salt_slice, Instant::now()) {
        drop(var_buf);
        drain(conn, read_so_far).await;
        return None;
    }
    Some(HandshakeOk {
        user_idx: fixed.user_idx,
        dest,
        init: StreamInit {
            request_salt: fixed.request_salt,
            dec: fixed.dec,
            dec_nonce: fixed.dec_nonce,
            initial,
            leftover: Held::default(),
        },
    })
}

/// 静默吃掉对方后续字节直到对方关写端（EOF），确保关闭时不因接收缓冲残留触发 RST（SIP022 3.1）。
pub(crate) async fn drain(conn: &mut TcpStream, mut drained: usize) {
    while drained < MAX_DRAIN {
        if conn.readable().await.is_err() {
            return;
        }
        let mut sink = [0u8; 2048];
        match conn.try_read(&mut sink) {
            Ok(0) => return,
            Ok(n) => drained = drained.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(_) => return,
        }
    }
    std::future::pending::<()>().await;
}

fn parse_fixed(
    auth: &Auth,
    salts: &SaltTable,
    clock: &Clock,
    buf: &mut [u8],
) -> Result<FixedParsed, &'static str> {
    let salt_len = auth.method.salt_len();
    let (salt_part, rest) = buf.split_at_mut_checked(salt_len).ok_or("盐不完整")?;
    let mut request_salt = [0u8; 32];
    if let Some(dst) = request_salt.get_mut(..salt_len) {
        dst.copy_from_slice(salt_part);
    }
    let salt = request_salt.get(..salt_len).unwrap_or(&[]);

    let (user_idx, fixed_slot) = match &auth.server_key {
        Some(server_key) => {
            let (eih_part, fixed_slot) = rest.split_at_mut_checked(BLOCK_LEN).ok_or("缺身份头")?;
            let eih = eih_part.first_chunk::<BLOCK_LEN>().ok_or("缺身份头")?;
            let id_subkey = blake3_subkey(
                CTX_IDENTITY_SUBKEY,
                server_key.as_slice(),
                salt,
                auth.method.key_len(),
            )?;
            let mut ecb = AesEcb::decryptor(auth.method, id_subkey.as_slice())?;
            let hash = ecb.process(eih)?;
            let idx = *auth.by_hash.get(&hash).ok_or("访客不对")?;
            (idx, fixed_slot)
        }
        None => (0, rest),
    };

    let user_key = auth.users.get(user_idx).ok_or("访客不对")?;
    let mut dec = tcp_aead_2022(auth.method, user_key, salt)?;
    let mut dec_nonce = Nonce::default();
    let plain = open_tail(&mut dec, &mut dec_nonce, fixed_slot)?;

    let mut r = Reader::new(plain);
    let kind = r.u8().ok_or("固定头不完整")?;
    let ts = u64::from_be_bytes(r.array::<8>().ok_or("固定头不完整")?);
    let var_len = usize::from(r.u16().ok_or("固定头不完整")?);
    if kind != HEADER_CLIENT_STREAM {
        return Err("请求头类型不对");
    }
    if clock.unix_secs().abs_diff(ts) > MAX_TIME_DIFF {
        return Err("时间戳超出范围");
    }
    if var_len < MIN_VAR_LEN {
        return Err("变长头太短");
    }
    if salts.seen(salt, Instant::now()) {
        return Err("重复的盐");
    }
    Ok(FixedParsed { user_idx, request_salt, dec, dec_nonce, var_len })
}

fn parse_var(
    dec: &mut Aead,
    nonce: &mut Nonce,
    buf: &mut [u8],
) -> Result<(Dest, Vec<u8>), &'static str> {
    let plain = open_tail(dec, nonce, buf)?;
    let mut r = Reader::new(plain);
    let dest = read_addr(&mut r).ok_or("目标地址不对")?;
    if dest.port == 0 {
        return Err("端口不能为零");
    }
    let pad_len = usize::from(r.u16().ok_or("缺少填充长度")?);
    if pad_len > MAX_PADDING {
        return Err("填充超长");
    }
    let _ = r.take(pad_len).ok_or("填充不完整")?;
    let initial = r.rest();
    if pad_len == 0 && initial.is_empty() {
        return Err("缺少随机填充");
    }
    Ok((dest, initial.to_vec()))
}

/// 乱数据测试入口：覆盖单用户三种算法与多用户 SIP023 身份头的 TCP 请求头解析。
pub fn fuzz(data: &[u8]) {
    let u16 = model::User {
        name: "a".into(),
        password: model::Secret::new("AQEBAQEBAQEBAQEBAQEBAQ==".into()),
    };
    let u32 = model::User {
        name: "b".into(),
        password: model::Secret::new("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into()),
    };
    let cases = [
        (Method::Blake3Aes128Gcm, None, &u16),
        (Method::Blake3Aes128Gcm, Some("AAAAAAAAAAAAAAAAAAAAAA=="), &u16),
        (Method::Blake3Aes256Gcm, None, &u32),
        (Method::Blake3Aes256Gcm, Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="), &u32),
        (Method::Blake3ChaCha20Poly1305, None, &u32),
    ];
    let salts = SaltTable::new(16);
    let clock = Clock::system();
    for (method, sk, user) in cases {
        let Ok(auth) = Auth::parse(method, sk, std::slice::from_ref(user)) else { continue };
        let flen = fixed_wire_len(&auth);
        let mut copy = data.to_vec();
        let Some(fixed_slot) = copy.get_mut(..flen) else { continue };
        let Ok(mut parsed) = parse_fixed(&auth, &salts, &clock, fixed_slot) else { continue };
        let end = flen.saturating_add(parsed.var_len).saturating_add(TAG_LEN);
        if let Some(var_slot) = copy.get_mut(flen..end) {
            let _ = parse_var(&mut parsed.dec, &mut parsed.dec_nonce, var_slot);
        }
    }
}
