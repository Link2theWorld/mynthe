//! Shadowsocks TCP 报文的读写（旧版 AEAD、2022 版 SIP022、扩展身份头 SIP023、明文）。
//!
//! 管：SOCKS5 地址编码与解码、请求头/回应头/数据块的加解密状态机、以及供乱数据测试调用的入口。
//! 不管：异步流调度、缓冲池借还（在 `stream`）和拨号（在 `mod`）。
//! 客户端和未来的服务端共用这里；测试里的最小服务端也直接调用这里的读写函数。

use std::sync::Arc;

use hello::wire::Reader;
use model::Dest;
use pool::Held;

use super::addr::{addr_len, read_addr, write_addr_into};
use super::crypto::{
    Aead, AesEcb, BLOCK_LEN, CTX_IDENTITY_SUBKEY, KeyBuf, Keys, Method, Nonce, SaltFilter, TAG_LEN,
    blake3_subkey, tcp_aead_2022,
};

/// 2022 版 TCP 请求头类型（SIP022 "TCP" 一节）。
pub const HEADER_CLIENT_STREAM: u8 = 0;
/// 2022 版 TCP 回应头类型（SIP022 "TCP" 一节）。
pub const HEADER_SERVER_STREAM: u8 = 1;
/// 旧版 AEAD 单个数据块最大明文长度：14 位（https://shadowsocks.org/doc/aead.html）。
pub const MAX_CHUNK_LEGACY: usize = 0x3FFF;
/// 2022 版单个数据块最大明文长度：16 位（SIP022）。
pub const MAX_CHUNK_2022: usize = 0xFFFF;
/// 2022 版头填充上限（SIP022：`MaxPaddingLength = 900`）。
pub const MAX_PADDING: usize = 900;
/// 2022 版时间戳允许误差（秒，SIP022）。
pub const MAX_TIME_DIFF: u64 = 30;
/// 长度块密文大小：2 字节大端长度 + 16 字节认证标签。
pub const LEN_CHUNK_LEN: usize = 2 + TAG_LEN;
/// 2022 版请求固定头明文大小：1 类型 + 8 时间戳 + 2 变长头长度。
pub const REQ_FIXED_LEN: usize = 1 + 8 + 2;

/// 就地加密 `slot`（末尾 16 字节放认证标签）。
fn seal_tail(aead: &mut Aead, nonce: &mut Nonce, slot: &mut [u8]) -> Result<(), &'static str> {
    let body_len = slot.len().checked_sub(TAG_LEN).ok_or("发送缓冲不够")?;
    let (plain, tag_slice) = slot.split_at_mut_checked(body_len).ok_or("发送缓冲不够")?;
    let tag = tag_slice.first_chunk_mut::<TAG_LEN>().ok_or("发送缓冲不够")?;
    let n = nonce.take()?;
    aead.seal_in_place(&n, plain, tag)
}

/// 就地加密一个 `[2B 长度 + 16B 标签][明文 + 16B 标签]` 数据块，返回写入总字节数。
pub fn seal_chunk_into(
    aead: &mut Aead,
    nonce: &mut Nonce,
    plain: &[u8],
    out: &mut [u8],
) -> Result<usize, &'static str> {
    let len = u16::try_from(plain.len()).map_err(|_| "块太大")?;
    let total = LEN_CHUNK_LEN + plain.len() + TAG_LEN;
    let frame = out.get_mut(..total).ok_or("发送缓冲不够")?;
    let (len_part, body_part) = frame.split_at_mut_checked(LEN_CHUNK_LEN).ok_or("发送缓冲不够")?;
    if let Some(dst) = len_part.get_mut(..2) {
        dst.copy_from_slice(&len.to_be_bytes());
    }
    seal_tail(aead, nonce, len_part)?;
    if let Some(dst) = body_part.get_mut(..plain.len()) {
        dst.copy_from_slice(plain);
    }
    seal_tail(aead, nonce, body_part)?;
    Ok(total)
}

/// 按 SIP022 选客户端 TCP 请求头的随机填充长度：无首批数据时必须非零（1..=900）。
fn choose_request_padding(initial_len: usize) -> Result<usize, &'static str> {
    if initial_len >= MAX_PADDING {
        return Ok(0);
    }
    let mut rnd = [0u8; 2];
    hello::random(&mut rnd).map_err(|_| "随机数失败")?;
    let r = usize::from(u16::from_be_bytes(rnd));
    if initial_len == 0 {
        Ok(1 + (r % MAX_PADDING))
    } else {
        let max_pad = MAX_PADDING - initial_len;
        Ok(r % (max_pad + 1))
    }
}

/// 写入 SIP023 TCP 扩展身份头（每级 16 字节），返回写入的字节数。
fn write_tcp_identity_headers(
    keys: &Keys,
    salt: &[u8],
    out: &mut [u8],
) -> Result<usize, &'static str> {
    let mut at = 0;
    for (ipsk, next_hash) in keys.identity_keys.iter().zip(&keys.next_key_hashes) {
        let id_subkey =
            blake3_subkey(CTX_IDENTITY_SUBKEY, ipsk.as_slice(), salt, keys.method.key_len())?;
        let mut ecb = AesEcb::encryptor(keys.method, id_subkey.as_slice())?;
        let encrypted = ecb.process(next_hash)?;
        let slot = out.get_mut(at..at + BLOCK_LEN).ok_or("身份头缓冲不够")?;
        slot.copy_from_slice(&encrypted);
        at += BLOCK_LEN;
    }
    Ok(at)
}

/// TCP 发送端编码器。头发出后，后续块全走同一套 `encode_chunks`。
pub struct TcpEncoder {
    method: Method,
    aead: Option<Aead>,
    nonce: Nonce,
}

impl TcpEncoder {
    /// 把请求头和首批数据合在一块写进 `out`，返回 `(编码器, 写了多少密文字节, 用了多少明文字节)`。
    pub fn start_request(
        keys: &Keys,
        client_salt: &[u8],
        dest: &Dest,
        initial: &[u8],
        now: u64,
        out: &mut [u8],
    ) -> Result<(Self, usize, usize), &'static str> {
        if keys.method.is_plain() {
            let n = write_addr_into(out, dest)?;
            let take = initial.len().min(out.len().saturating_sub(n));
            if let (Some(dst), Some(src)) = (out.get_mut(n..n + take), initial.get(..take)) {
                dst.copy_from_slice(src);
            }
            return Ok((
                Self { method: Method::Plain, aead: None, nonce: Nonce::default() },
                n + take,
                take,
            ));
        }
        let salt_len = keys.method.salt_len();
        if client_salt.len() != salt_len {
            return Err("盐长度不对");
        }
        let salt_slot = out.get_mut(..salt_len).ok_or("发送缓冲不够")?;
        salt_slot.copy_from_slice(client_salt);
        let mut aead = keys.tcp_aead(client_salt)?;
        let mut nonce = Nonce::default();
        let (written, used) = if keys.method.is_2022() {
            let head = RequestHead { keys, client_salt, dest, initial, now };
            seal_2022_request_head(&head, &mut aead, &mut nonce, out)?
        } else {
            seal_legacy_request_head(salt_len, &mut aead, &mut nonce, dest, initial, out)?
        };
        Ok((Self { method: keys.method, aead: Some(aead), nonce }, written, used))
    }

    /// 把 2022 版 TCP 回应头和首批数据合在一块写进 `out`，避免露出固定长度的回应头。
    /// 返回 `(编码器, 写了多少密文字节, 用了多少明文字节)`。`initial` 必须非空（SIP022）。
    pub fn start_2022_response(
        method: Method,
        key: &KeyBuf,
        server_salt: &[u8],
        request_salt: &[u8],
        initial: &[u8],
        now: u64,
        out: &mut [u8],
    ) -> Result<(Self, usize, usize), &'static str> {
        let sl = method.salt_len();
        if !method.is_2022() || server_salt.len() != sl || request_salt.len() != sl {
            return Err("盐长度不对");
        }
        let fixed_wire = 1 + 8 + sl + 2 + TAG_LEN;
        let room = out.len().checked_sub(sl + fixed_wire + TAG_LEN).ok_or("发送缓冲不够")?;
        let take = initial.len().min(MAX_CHUNK_2022).min(room);
        if take == 0 {
            return Err("回应首块不能为空");
        }
        let mut aead = tcp_aead_2022(method, key, server_salt)?;
        let mut nonce = Nonce::default();
        let total = sl + fixed_wire + take + TAG_LEN;
        let pkt = out.get_mut(..total).ok_or("发送缓冲不够")?;
        let (salt_slot, rest) = pkt.split_at_mut_checked(sl).ok_or("发送缓冲不够")?;
        salt_slot.copy_from_slice(server_salt);
        let (fixed_slot, body_slot) =
            rest.split_at_mut_checked(fixed_wire).ok_or("发送缓冲不够")?;
        if let Some(b) = fixed_slot.first_mut() {
            *b = HEADER_SERVER_STREAM;
        }
        if let Some(s) = fixed_slot.get_mut(1..9) {
            s.copy_from_slice(&now.to_be_bytes());
        }
        if let Some(s) = fixed_slot.get_mut(9..9 + sl) {
            s.copy_from_slice(request_salt);
        }
        if let Some(s) = fixed_slot.get_mut(9 + sl..11 + sl) {
            s.copy_from_slice(&u16::try_from(take).map_err(|_| "块太大")?.to_be_bytes());
        }
        seal_tail(&mut aead, &mut nonce, fixed_slot)?;
        if let Some(s) = body_slot.get_mut(..take) {
            s.copy_from_slice(initial.get(..take).unwrap_or(&[]));
        }
        seal_tail(&mut aead, &mut nonce, body_slot)?;
        Ok((Self { method, aead: Some(aead), nonce }, total, take))
    }

    /// 把 `plain` 尽可能多地封成块写进 `out`，一次可处理多块。返回 `(写入密文, 消耗明文)`。
    pub fn encode_chunks(
        &mut self,
        plain: &[u8],
        out: &mut [u8],
    ) -> Result<(usize, usize), &'static str> {
        if self.method.is_plain() {
            let take = plain.len().min(out.len());
            if let (Some(dst), Some(src)) = (out.get_mut(..take), plain.get(..take)) {
                dst.copy_from_slice(src);
            }
            return Ok((take, take));
        }
        let aead = self.aead.as_mut().ok_or("缺少加密器")?;
        let max_chunk = if self.method.is_2022() { MAX_CHUNK_2022 } else { MAX_CHUNK_LEGACY };
        let (mut written, mut used) = (0, 0);
        while used < plain.len() {
            let room = out.len().saturating_sub(written);
            let overhead = LEN_CHUNK_LEN + TAG_LEN;
            if room <= overhead {
                break;
            }
            let take = (plain.len() - used).min(max_chunk).min(room - overhead);
            let slice = plain.get(used..used + take).unwrap_or(&[]);
            let dst = out.get_mut(written..).unwrap_or(&mut []);
            let n = seal_chunk_into(aead, &mut self.nonce, slice, dst)?;
            written += n;
            used += take;
        }
        Ok((written, used))
    }
}

fn seal_legacy_request_head(
    salt_len: usize,
    aead: &mut Aead,
    nonce: &mut Nonce,
    dest: &Dest,
    initial: &[u8],
    out: &mut [u8],
) -> Result<(usize, usize), &'static str> {
    let a_len = addr_len(dest)?;
    let room = out.len().checked_sub(salt_len + LEN_CHUNK_LEN + TAG_LEN).ok_or("发送缓冲不够")?;
    let max_body = MAX_CHUNK_LEGACY.min(room);
    if a_len > max_body {
        return Err("目标地址太长");
    }
    let take = initial.len().min(max_body - a_len);
    let body_len = a_len + take;
    let total = salt_len + LEN_CHUNK_LEN + body_len + TAG_LEN;
    let rest = out.get_mut(salt_len..total).ok_or("发送缓冲不够")?;
    let (len_part, body_part) = rest.split_at_mut_checked(LEN_CHUNK_LEN).ok_or("发送缓冲不够")?;
    if let Some(dst) = len_part.get_mut(..2) {
        dst.copy_from_slice(&u16::try_from(body_len).map_err(|_| "块太大")?.to_be_bytes());
    }
    seal_tail(aead, nonce, len_part)?;
    let wrote_addr = write_addr_into(body_part, dest)?;
    if let (Some(dst), Some(src)) =
        (body_part.get_mut(wrote_addr..wrote_addr + take), initial.get(..take))
    {
        dst.copy_from_slice(src);
    }
    seal_tail(aead, nonce, body_part)?;
    Ok((total, take))
}

struct RequestHead<'a> {
    keys: &'a Keys,
    client_salt: &'a [u8],
    dest: &'a Dest,
    initial: &'a [u8],
    now: u64,
}

fn seal_2022_request_head(
    head: &RequestHead<'_>,
    aead: &mut Aead,
    nonce: &mut Nonce,
    out: &mut [u8],
) -> Result<(usize, usize), &'static str> {
    let salt_len = head.keys.method.salt_len();
    let eih_len = write_tcp_identity_headers(
        head.keys,
        head.client_salt,
        out.get_mut(salt_len..).ok_or("发送缓冲不够")?,
    )?;
    let fixed_at = salt_len + eih_len;
    let var_at = fixed_at + REQ_FIXED_LEN + TAG_LEN;
    let a_len = addr_len(head.dest)?;
    let pad_len = choose_request_padding(head.initial.len())?;
    let max_var =
        MAX_CHUNK_2022.min(out.len().checked_sub(var_at + TAG_LEN).ok_or("发送缓冲不够")?);
    let fixed_var = a_len + 2 + pad_len;
    if fixed_var > max_var {
        return Err("请求头超出缓冲");
    }
    let take = head.initial.len().min(max_var - fixed_var);
    let var_len = fixed_var + take;
    seal_2022_fixed(
        out.get_mut(fixed_at..var_at).ok_or("发送缓冲不够")?,
        head.now,
        var_len,
        aead,
        nonce,
    )?;
    let var_end = var_at + var_len + TAG_LEN;
    seal_2022_var(
        out.get_mut(var_at..var_end).ok_or("发送缓冲不够")?,
        head.dest,
        pad_len,
        head.initial.get(..take).unwrap_or(&[]),
        aead,
        nonce,
    )?;
    Ok((var_end, take))
}

fn seal_2022_fixed(
    slot: &mut [u8],
    now: u64,
    var_len: usize,
    aead: &mut Aead,
    nonce: &mut Nonce,
) -> Result<(), &'static str> {
    if let Some(b) = slot.first_mut() {
        *b = HEADER_CLIENT_STREAM;
    }
    if let Some(s) = slot.get_mut(1..9) {
        s.copy_from_slice(&now.to_be_bytes());
    }
    if let Some(s) = slot.get_mut(9..REQ_FIXED_LEN) {
        s.copy_from_slice(&u16::try_from(var_len).map_err(|_| "变长头太大")?.to_be_bytes());
    }
    seal_tail(aead, nonce, slot)
}

fn seal_2022_var(
    slot: &mut [u8],
    dest: &Dest,
    pad_len: usize,
    initial: &[u8],
    aead: &mut Aead,
    nonce: &mut Nonce,
) -> Result<(), &'static str> {
    let plain_len = slot.len().checked_sub(TAG_LEN).ok_or("发送缓冲不够")?;
    let plain = slot.get_mut(..plain_len).ok_or("发送缓冲不够")?;
    let wrote_addr = write_addr_into(plain, dest)?;
    let (plen_slot, rest) = plain
        .get_mut(wrote_addr..)
        .and_then(|s| s.split_at_mut_checked(2))
        .ok_or("变长头缓冲不够")?;
    plen_slot.copy_from_slice(&u16::try_from(pad_len).map_err(|_| "填充太长")?.to_be_bytes());
    let (pad_slot, data_slot) = rest.split_at_mut_checked(pad_len).ok_or("变长头缓冲不够")?;
    if pad_len > 0 {
        hello::random(pad_slot).map_err(|_| "随机数失败")?;
    }
    data_slot.copy_from_slice(initial);
    seal_tail(aead, nonce, slot)
}

/// 解出的一个明文块：内容在 `raw.data()[..plain]`，用完要连同后面的 `tail`（认证标签）一起跳过。
pub struct DecodedChunk {
    pub plain: usize,
    pub tail: usize,
}

enum DecodeState {
    Plain,
    NeedSalt,
    NeedResp2022 { server_salt: [u8; 32] },
    NeedLength { pending_salt: Option<[u8; 32]> },
    NeedPayload(usize),
}

/// 客户端 TCP 接收端解码器：严格按顺序校验盐、回应头、长度和密文。
pub struct TcpDecoder {
    keys: Arc<Keys>,
    salts: Arc<SaltFilter>,
    client_salt: [u8; 32],
    aead: Option<Aead>,
    nonce: Nonce,
    state: DecodeState,
}

impl TcpDecoder {
    pub fn new(keys: Arc<Keys>, salts: Arc<SaltFilter>, client_salt: [u8; 32]) -> Self {
        let state = if keys.method.is_plain() { DecodeState::Plain } else { DecodeState::NeedSalt };
        Self { keys, salts, client_salt, aead: None, nonce: Nonce::default(), state }
    }

    /// 对方断开时是否处于合法的块边界（半截盐、半截头、半截数据块都算异常断开）。
    pub fn is_clean_eof(&self, raw: &Held) -> bool {
        raw.is_empty()
            && matches!(
                self.state,
                DecodeState::Plain | DecodeState::NeedSalt | DecodeState::NeedLength { .. }
            )
    }

    /// 尝试从 `raw` 里就地解出下一块明文；字节还不够时返回 `Ok(None)`。
    pub fn step(&mut self, raw: &mut Held, now: u64) -> Result<Option<DecodedChunk>, &'static str> {
        loop {
            match self.state {
                DecodeState::Plain => {
                    return if raw.is_empty() {
                        Ok(None)
                    } else {
                        Ok(Some(DecodedChunk { plain: raw.len(), tail: 0 }))
                    };
                }
                DecodeState::NeedSalt => {
                    if !self.step_salt(raw)? {
                        return Ok(None);
                    }
                }
                DecodeState::NeedResp2022 { server_salt } => {
                    if !self.step_resp_2022(raw, server_salt, now)? {
                        return Ok(None);
                    }
                }
                DecodeState::NeedLength { pending_salt } => {
                    if !self.step_length(raw, pending_salt)? {
                        return Ok(None);
                    }
                }
                DecodeState::NeedPayload(len) => return self.step_payload(raw, len),
            }
        }
    }

    fn step_salt(&mut self, raw: &mut Held) -> Result<bool, &'static str> {
        let salt_len = self.keys.method.salt_len();
        let Some(slice) = raw.data().get(..salt_len) else { return Ok(false) };
        let client = self.client_salt.get(..salt_len).unwrap_or(&[]);
        if boring::memcmp::eq(slice, client) {
            return Err("回应盐和请求盐相同");
        }
        if self.salts.seen(slice) {
            return Err("收到重复的盐");
        }
        let mut server_salt = [0u8; 32];
        if let Some(dst) = server_salt.get_mut(..salt_len) {
            dst.copy_from_slice(slice);
        }
        let aead = self.keys.tcp_aead(slice)?;
        raw.eat(salt_len);
        self.aead = Some(aead);
        self.state = if self.keys.method.is_2022() {
            DecodeState::NeedResp2022 { server_salt }
        } else {
            DecodeState::NeedLength { pending_salt: Some(server_salt) }
        };
        Ok(true)
    }

    fn step_resp_2022(
        &mut self,
        raw: &mut Held,
        server_salt: [u8; 32],
        now: u64,
    ) -> Result<bool, &'static str> {
        let salt_len = self.keys.method.salt_len();
        // 回应固定头明文：type(1) + timestamp(8) + request_salt(salt_len) + length(2)（SIP022）
        let plain_len = 1 + 8 + salt_len + 2;
        let wire_len = plain_len + TAG_LEN;
        if raw.len() < wire_len {
            return Ok(false);
        }
        let aead = self.aead.as_mut().ok_or("缺少解密器")?;
        let chunk = raw.data_mut().get_mut(..wire_len).ok_or("回应头不完整")?;
        let body = open_tail(aead, &mut self.nonce, chunk)?;

        let mut r = Reader::new(body);
        let kind = r.u8().ok_or("回应头不完整")?;
        let ts_bytes = r.array::<8>().ok_or("回应头不完整")?;
        let req_salt = r.take(salt_len).ok_or("回应头不完整")?;
        let first_len = usize::from(r.u16().ok_or("回应头不完整")?);
        if kind != HEADER_SERVER_STREAM {
            return Err("回应头类型不对");
        }
        let ts = u64::from_be_bytes(ts_bytes);
        if now.abs_diff(ts) > MAX_TIME_DIFF {
            return Err("回应时间戳超出范围");
        }
        let expected_salt = self.client_salt.get(..salt_len).unwrap_or(&[]);
        if !boring::memcmp::eq(req_salt, expected_salt) {
            return Err("回应里的请求盐对不上");
        }
        if first_len == 0 {
            return Err("回应首块长度为零");
        }
        let salt_slice = server_salt.get(..salt_len).unwrap_or(&[]);
        if !self.salts.check_and_insert(salt_slice) {
            return Err("收到重复的盐");
        }
        raw.eat(wire_len);
        self.state = DecodeState::NeedPayload(first_len);
        Ok(true)
    }

    fn step_length(
        &mut self,
        raw: &mut Held,
        pending_salt: Option<[u8; 32]>,
    ) -> Result<bool, &'static str> {
        let aead = self.aead.as_mut().ok_or("缺少解密器")?;
        let max_len = if self.keys.method.is_2022() { MAX_CHUNK_2022 } else { MAX_CHUNK_LEGACY };
        let Some(len) = open_chunk_len(aead, &mut self.nonce, max_len, raw)? else {
            return Ok(false);
        };
        if let Some(salt) = pending_salt {
            let salt_slice = salt.get(..self.keys.method.salt_len()).unwrap_or(&[]);
            if !self.salts.check_and_insert(salt_slice) {
                return Err("收到重复的盐");
            }
        }
        self.state = DecodeState::NeedPayload(len);
        Ok(true)
    }

    fn step_payload(
        &mut self,
        raw: &mut Held,
        len: usize,
    ) -> Result<Option<DecodedChunk>, &'static str> {
        let aead = self.aead.as_mut().ok_or("缺少解密器")?;
        let chunk = open_chunk_body(aead, &mut self.nonce, len, raw)?;
        if chunk.is_some() {
            self.state = DecodeState::NeedLength { pending_salt: None };
        }
        Ok(chunk)
    }
}

/// 就地解密 `slot`（末尾 16 字节是认证标签），返回明文切片。
pub fn open_tail<'a>(
    aead: &mut Aead,
    nonce: &mut Nonce,
    slot: &'a mut [u8],
) -> Result<&'a mut [u8], &'static str> {
    let body_len = slot.len().checked_sub(TAG_LEN).ok_or("密文不完整")?;
    let (body, tag_slice) = slot.split_at_mut_checked(body_len).ok_or("密文不完整")?;
    let tag = tag_slice.first_chunk::<TAG_LEN>().copied().ok_or("密文不完整")?;
    let n = nonce.take()?;
    aead.open_in_place(&n, body, &tag)?;
    Ok(body)
}

/// 就地解出一个数据块的 2 字节长度头并消费 `LEN_CHUNK_LEN`；字节不够返回 `Ok(None)`。
pub fn open_chunk_len(
    aead: &mut Aead,
    nonce: &mut Nonce,
    max_len: usize,
    raw: &mut Held,
) -> Result<Option<usize>, &'static str> {
    let Some(chunk) = raw.data_mut().get_mut(..LEN_CHUNK_LEN) else { return Ok(None) };
    let body = open_tail(aead, nonce, chunk)?;
    let len = usize::from(u16::from_be_bytes(body.first_chunk::<2>().copied().ok_or("长度不对")?));
    if len == 0 || len > max_len {
        return Err("数据块长度越界");
    }
    raw.eat(LEN_CHUNK_LEN);
    Ok(Some(len))
}

/// 就地解出 `len` 字节数据块密文；字节不够返回 `Ok(None)`。
pub fn open_chunk_body(
    aead: &mut Aead,
    nonce: &mut Nonce,
    len: usize,
    raw: &mut Held,
) -> Result<Option<DecodedChunk>, &'static str> {
    let Some(chunk) = raw.data_mut().get_mut(..len + TAG_LEN) else { return Ok(None) };
    let _ = open_tail(aead, nonce, chunk)?;
    Ok(Some(DecodedChunk { plain: len, tail: TAG_LEN }))
}

/// 乱数据测试入口：把任意字节分别喂给 SOCKS5 地址解析、旧版 AEAD 解码、2022 版解码。
pub fn fuzz(data: &[u8]) {
    let mut r = Reader::new(data);
    let _ = read_addr(&mut r);

    let cases = [
        (Method::Aes128Gcm, "fuzz-password"),
        (Method::Blake3Aes128Gcm, "AAAAAAAAAAAAAAAAAAAAAA=="),
        (Method::Blake3ChaCha20Poly1305, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
    ];
    for (method, pass) in cases {
        let Ok(keys) = Keys::parse(method, pass) else { continue };
        let salts = Arc::new(SaltFilter::default());
        let mut decoder = TcpDecoder::new(Arc::new(keys), salts, [1; 32]);
        let mut raw = Held::default();
        let take = data.len().min(raw.room().len());
        if let (Some(dst), Some(src)) = (raw.room().get_mut(..take), data.get(..take)) {
            dst.copy_from_slice(src);
        }
        raw.fill(take);
        while let Ok(Some(chunk)) = decoder.step(&mut raw, 1_700_000_000) {
            raw.eat(chunk.plain + chunk.tail);
        }
    }
}
