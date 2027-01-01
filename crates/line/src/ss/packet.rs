//! Shadowsocks UDP 报文的读写与滑动窗口防重放（旧版 AEAD、2022 版 AES-GCM 与 XChaCha20、SIP023）。
//!
//! 管：单包就地加密/解密（零多余复制）、2048 包滑动防重放窗口、多远端会话跟踪与服务器换会话处理、
//! 以及乱数据测试入口。
//! 不管：UDP 套接字调度和 `pool::Buf` 借还（在 `udp`）。

use std::ops::Range;
use std::sync::Arc;

use hello::wire::Reader;
use model::Dest;

use super::addr::{addr_len, read_addr, write_addr_into};
use super::crypto::{
    Aead, AesEcb, BLOCK_LEN, Keys, Method, NONCE_LEN, SaltFilter, TAG_LEN, XCHACHA_NONCE_LEN,
};
use super::frame::{MAX_PADDING, MAX_TIME_DIFF};

/// 2022 版 UDP 客户端包类型（SIP022 "UDP" 一节）。
pub const HEADER_CLIENT_PACKET: u8 = 0;
/// 2022 版 UDP 服务端包类型（SIP022 "UDP" 一节）。
pub const HEADER_SERVER_PACKET: u8 = 1;
/// 2022 版 UDP 分离头大小：8 字节会话编号 + 8 字节大端包编号。
pub const SEPARATE_HEADER_LEN: usize = 16;
/// 滑动防重放窗口大小：32 个 u64，共 2048 个包编号（SIP022 建议参考 WireGuard）。
const WINDOW_WORDS: usize = 32;
const WINDOW_SIZE: u64 = (WINDOW_WORDS as u64) * 64;
/// 客户端同时记住多少个远端服务器会话（用于服务器重启或换会话时的在途包与防重放）。
const MAX_REMOTE_SESSIONS: usize = 8;
/// 远端会话至少保留 60 秒（SIP022）。
const REMOTE_SESSION_TTL: u64 = 60;
/// DNS 目标端口：按 SIP022 惯例对较短的 DNS UDP 包加随机填充。
const DNS_PORT: u16 = 53;

/// 2048 包位图滑动防重放窗口。只读预检与认证后提交分开，防止伪造包污染窗口。
#[derive(Clone, Default)]
pub struct ReplayWindow {
    initialized: bool,
    max_id: u64,
    /// 第 0 位表示 `max_id`，第 d 位表示 `max_id - d`（0 <= d < 2048）。
    bits: [u64; WINDOW_WORDS],
}

impl ReplayWindow {
    /// 只读检查：该包编号在当前窗口里是否允许收下（不修改状态）。
    pub fn would_accept(&self, id: u64) -> bool {
        if !self.initialized || id > self.max_id {
            return true;
        }
        let diff = self.max_id - id;
        if diff >= WINDOW_SIZE {
            return false;
        }
        let word = (diff / 64) as usize;
        let bit = (diff % 64) as u32;
        self.bits.get(word).is_some_and(|w| (w >> bit) & 1 == 0)
    }

    /// 认证与时间戳校验都通过后调用：登记该包编号；若重复或太旧返回 `false`。
    pub fn accept(&mut self, id: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.max_id = id;
            self.bits = [0; WINDOW_WORDS];
            if let Some(first) = self.bits.first_mut() {
                *first = 1;
            }
            return true;
        }
        if id > self.max_id {
            let shift = id - self.max_id;
            if shift >= WINDOW_SIZE {
                self.bits = [0; WINDOW_WORDS];
            } else {
                self.shift_left(shift as usize);
            }
            if let Some(first) = self.bits.first_mut() {
                *first |= 1;
            }
            self.max_id = id;
            return true;
        }
        let diff = self.max_id - id;
        if diff >= WINDOW_SIZE {
            return false;
        }
        let word = (diff / 64) as usize;
        let bit = (diff % 64) as u32;
        let Some(slot) = self.bits.get_mut(word) else { return false };
        let mask = 1u64 << bit;
        if *slot & mask != 0 {
            return false;
        }
        *slot |= mask;
        true
    }

    fn shift_left(&mut self, shift: usize) {
        let word_shift = shift / 64;
        let bit_shift = shift % 64;
        for i in (0..WINDOW_WORDS).rev() {
            let high = i.checked_sub(word_shift).and_then(|idx| self.bits.get(idx).copied());
            let mut val = high.map_or(0, |w| w << bit_shift);
            if bit_shift > 0
                && let Some(low) =
                    i.checked_sub(word_shift + 1).and_then(|idx| self.bits.get(idx).copied())
            {
                val |= low >> (64 - bit_shift);
            }
            if let Some(slot) = self.bits.get_mut(i) {
                *slot = val;
            }
        }
    }
}

struct SendCiphers {
    aead: Option<Aead>,
    sep_ecb: Option<AesEcb>,
    eih_ecbs: Vec<AesEcb>,
}

/// 客户端 UDP 发送端状态：缓存会话密钥与 AES-ECB 上下文，每包零堆分配。
pub struct UdpSend {
    keys: Arc<Keys>,
    client_session_id: [u8; 8],
    next_packet_id: u64,
    exhausted: bool,
    ciphers: SendCiphers,
}

impl UdpSend {
    pub fn new(keys: Arc<Keys>) -> Result<Self, &'static str> {
        let mut client_session_id = [0u8; 8];
        hello::random(&mut client_session_id).map_err(|_| "随机数失败")?;
        let ciphers = build_send_ciphers(&keys, &client_session_id)?;
        Ok(Self { keys, client_session_id, next_packet_id: 0, exhausted: false, ciphers })
    }

    pub fn client_session_id(&self) -> [u8; 8] {
        self.client_session_id
    }

    fn take_packet_id(&mut self) -> Result<([u8; 8], u64), &'static str> {
        if self.exhausted {
            // 64 位包编号用尽时切到新的随机客户端会话编号（SIP022）。
            let mut sid = [0u8; 8];
            hello::random(&mut sid).map_err(|_| "随机数失败")?;
            let ciphers = build_send_ciphers(&self.keys, &sid)?;
            self.client_session_id = sid;
            self.next_packet_id = 0;
            self.exhausted = false;
            self.ciphers = ciphers;
        }
        let id = self.next_packet_id;
        match id.checked_add(1) {
            Some(next) => self.next_packet_id = next,
            None => self.exhausted = true,
        }
        Ok((self.client_session_id, id))
    }

    /// 把一个目标数据报就地编进 `buf`，`payload` 最多复制一次。返回写入总字节数。
    pub fn encode(
        &mut self,
        dest: &Dest,
        payload: &[u8],
        now: u64,
        buf: &mut [u8],
    ) -> Result<usize, &'static str> {
        match self.keys.method {
            Method::Plain => encode_plain(dest, payload, buf),
            Method::Aes128Gcm | Method::Aes256Gcm | Method::ChaCha20IetfPoly1305 => {
                encode_legacy(&self.keys, dest, payload, buf)
            }
            Method::Blake3Aes128Gcm | Method::Blake3Aes256Gcm => {
                self.encode_2022_aes(dest, payload, now, buf)
            }
            Method::Blake3ChaCha20Poly1305 => self.encode_2022_xchacha(dest, payload, now, buf),
        }
    }

    fn encode_2022_aes(
        &mut self,
        dest: &Dest,
        payload: &[u8],
        now: u64,
        buf: &mut [u8],
    ) -> Result<usize, &'static str> {
        let (sid, pid) = self.take_packet_id()?;
        let mut sep = [0u8; SEPARATE_HEADER_LEN];
        let (sep_sid, sep_pid) = sep.split_at_mut(8);
        sep_sid.copy_from_slice(&sid);
        sep_pid.copy_from_slice(&pid.to_be_bytes());
        let eih_count = self.keys.identity_keys.len();
        let prefix_len = SEPARATE_HEADER_LEN + eih_count * BLOCK_LEN;
        let pad_len = choose_udp_padding(dest, payload.len())?;
        let a_len = addr_len(dest)?;
        let body_len = 1 + 8 + 2 + pad_len + a_len + payload.len();
        let total = prefix_len + body_len + TAG_LEN;
        let packet = buf.get_mut(..total).ok_or("数据报太大")?;

        let (prefix, body_and_tag) = packet.split_at_mut_checked(prefix_len).ok_or("数据报太大")?;
        let (sep_slot, eih_slot) =
            prefix.split_at_mut_checked(SEPARATE_HEADER_LEN).ok_or("数据报太大")?;
        let sep_ecb = self.ciphers.sep_ecb.as_mut().ok_or("缺少分离头加密器")?;
        sep_slot.copy_from_slice(&sep_ecb.process(&sep)?);

        // SIP023 UDP 身份头：plaintext = blake3(next_key)[..16] ^ separate_header，用 iPSK_i 直接 AES-ECB 加密。
        for (i, (ecb, next_hash)) in
            self.ciphers.eih_ecbs.iter_mut().zip(&self.keys.next_key_hashes).enumerate()
        {
            let mut plain = [0u8; BLOCK_LEN];
            for (dst, (&h, &s)) in plain.iter_mut().zip(next_hash.iter().zip(&sep)) {
                *dst = h ^ s;
            }
            let enc = ecb.process(&plain)?;
            let slot =
                eih_slot.get_mut(i * BLOCK_LEN..(i + 1) * BLOCK_LEN).ok_or("身份头缓冲不够")?;
            slot.copy_from_slice(&enc);
        }

        let (body, tag_slice) = body_and_tag.split_at_mut_checked(body_len).ok_or("数据报太大")?;
        write_2022_client_body(body, now, pad_len, dest, payload)?;
        let nonce = sep.get(4..16).ok_or("分离头长度不对")?;
        let tag = tag_slice.first_chunk_mut::<TAG_LEN>().ok_or("数据报太大")?;
        let aead = self.ciphers.aead.as_mut().ok_or("缺少 AEAD")?;
        aead.seal_in_place(nonce, body, tag)?;
        Ok(total)
    }

    fn encode_2022_xchacha(
        &mut self,
        dest: &Dest,
        payload: &[u8],
        now: u64,
        buf: &mut [u8],
    ) -> Result<usize, &'static str> {
        let (sid, pid) = self.take_packet_id()?;
        let pad_len = choose_udp_padding(dest, payload.len())?;
        let a_len = addr_len(dest)?;
        let body_len = SEPARATE_HEADER_LEN + 1 + 8 + 2 + pad_len + a_len + payload.len();
        let total = XCHACHA_NONCE_LEN + body_len + TAG_LEN;
        let packet = buf.get_mut(..total).ok_or("数据报太大")?;
        let (nonce_slot, body_and_tag) =
            packet.split_at_mut_checked(XCHACHA_NONCE_LEN).ok_or("数据报太大")?;
        hello::random(nonce_slot).map_err(|_| "随机数失败")?;
        let (body, tag_slice) = body_and_tag.split_at_mut_checked(body_len).ok_or("数据报太大")?;
        let (sep_slot, rest) =
            body.split_at_mut_checked(SEPARATE_HEADER_LEN).ok_or("数据报太大")?;
        let (sep_sid, sep_pid) = sep_slot.split_at_mut_checked(8).ok_or("数据报太大")?;
        sep_sid.copy_from_slice(&sid);
        sep_pid.copy_from_slice(&pid.to_be_bytes());
        write_2022_client_body(rest, now, pad_len, dest, payload)?;
        let tag = tag_slice.first_chunk_mut::<TAG_LEN>().ok_or("数据报太大")?;
        let aead = self.ciphers.aead.as_mut().ok_or("缺少 AEAD")?;
        aead.seal_in_place(nonce_slot, body, tag)?;
        Ok(total)
    }
}

fn build_send_ciphers(keys: &Keys, sid: &[u8; 8]) -> Result<SendCiphers, &'static str> {
    if !keys.method.is_2022() {
        return Ok(SendCiphers { aead: None, sep_ecb: None, eih_ecbs: Vec::new() });
    }
    let aead = Some(keys.udp_aead(sid)?);
    if keys.method.is_xchacha_udp() {
        return Ok(SendCiphers { aead, sep_ecb: None, eih_ecbs: Vec::new() });
    }
    let sep_ecb = Some(AesEcb::encryptor(keys.method, keys.udp_separate_key().as_slice())?);
    let mut eih_ecbs = Vec::with_capacity(keys.identity_keys.len());
    for ipsk in &keys.identity_keys {
        eih_ecbs.push(AesEcb::encryptor(keys.method, ipsk.as_slice())?);
    }
    Ok(SendCiphers { aead, sep_ecb, eih_ecbs })
}

pub fn choose_udp_padding(dest: &Dest, payload_len: usize) -> Result<usize, &'static str> {
    if dest.port != DNS_PORT || payload_len >= MAX_PADDING {
        return Ok(0);
    }
    let mut rnd = [0u8; 2];
    hello::random(&mut rnd).map_err(|_| "随机数失败")?;
    let max_pad = MAX_PADDING - payload_len;
    Ok(1 + (usize::from(u16::from_be_bytes(rnd)) % max_pad))
}

fn write_2022_client_body(
    body: &mut [u8],
    now: u64,
    pad_len: usize,
    dest: &Dest,
    payload: &[u8],
) -> Result<(), &'static str> {
    let (head, rest) = body.split_at_mut_checked(11).ok_or("数据报头缓冲不够")?;
    if let Some(h) = head.first_chunk_mut::<11>() {
        let (kind, after_kind) = h.split_at_mut(1);
        let (ts, plen) = after_kind.split_at_mut(8);
        if let Some(b) = kind.first_mut() {
            *b = HEADER_CLIENT_PACKET;
        }
        ts.copy_from_slice(&now.to_be_bytes());
        plen.copy_from_slice(&u16::try_from(pad_len).map_err(|_| "填充太长")?.to_be_bytes());
    }
    let (pad_slot, addr_and_data) = rest.split_at_mut_checked(pad_len).ok_or("填充缓冲不够")?;
    if pad_len > 0 {
        hello::random(pad_slot).map_err(|_| "随机数失败")?;
    }
    let a_len = write_addr_into(addr_and_data, dest)?;
    let data_slot = addr_and_data.get_mut(a_len..).ok_or("载荷缓冲不够")?;
    if data_slot.len() != payload.len() {
        return Err("载荷长度对不上");
    }
    data_slot.copy_from_slice(payload);
    Ok(())
}

fn encode_plain(dest: &Dest, payload: &[u8], buf: &mut [u8]) -> Result<usize, &'static str> {
    let a_len = write_addr_into(buf, dest)?;
    let slot = buf.get_mut(a_len..a_len + payload.len()).ok_or("数据报太大")?;
    slot.copy_from_slice(payload);
    Ok(a_len + payload.len())
}

fn encode_legacy(
    keys: &Keys,
    dest: &Dest,
    payload: &[u8],
    buf: &mut [u8],
) -> Result<usize, &'static str> {
    let salt_len = keys.method.salt_len();
    let a_len = addr_len(dest)?;
    let body_len = a_len + payload.len();
    let total = salt_len + body_len + TAG_LEN;
    let packet = buf.get_mut(..total).ok_or("数据报太大")?;
    let (salt, rest) = packet.split_at_mut_checked(salt_len).ok_or("数据报太大")?;
    hello::random(salt).map_err(|_| "随机数失败")?;
    let mut aead = keys.udp_aead(salt)?;
    let (body, tag_slice) = rest.split_at_mut_checked(body_len).ok_or("数据报太大")?;
    let wrote = write_addr_into(body, dest)?;
    if let Some(dst) = body.get_mut(wrote..) {
        dst.copy_from_slice(payload);
    }
    let tag = tag_slice.first_chunk_mut::<TAG_LEN>().ok_or("数据报太大")?;
    aead.seal_in_place(&[0u8; NONCE_LEN], body, tag)?;
    Ok(total)
}

struct RemoteSession {
    session_id: [u8; 8],
    window: ReplayWindow,
    aead: Option<Aead>,
    last_seen: u64,
}

/// 客户端 UDP 接收端状态：跟踪服务器会话（支持服务器换会话和在途旧包），防重放。
pub struct UdpRecv {
    keys: Arc<Keys>,
    salts: Arc<SaltFilter>,
    sep_ecb: Option<AesEcb>,
    xchacha: Option<Aead>,
    remotes: Vec<RemoteSession>,
}

impl UdpRecv {
    pub fn new(keys: Arc<Keys>, salts: Arc<SaltFilter>) -> Result<Self, &'static str> {
        let sep_ecb = if keys.method.is_2022() && !keys.method.is_xchacha_udp() {
            // 服务端发回的 UDP 包不带身份头，分离头一律用 uPSK 加密（SIP023）。
            Some(AesEcb::decryptor(keys.method, keys.main_key.as_slice())?)
        } else {
            None
        };
        let xchacha = if keys.method.is_xchacha_udp() { Some(keys.udp_aead(&[])?) } else { None };
        Ok(Self { keys, salts, sep_ecb, xchacha, remotes: Vec::new() })
    }

    /// 就地解密服务端发回的一个 UDP 包，返回 `(来源地址, 载荷在 pkt 中的范围)`。
    pub fn decode(
        &mut self,
        expected_client_sid: [u8; 8],
        now: u64,
        pkt: &mut [u8],
    ) -> Result<(Dest, Range<usize>), &'static str> {
        match self.keys.method {
            Method::Plain => decode_plain(pkt),
            Method::Aes128Gcm | Method::Aes256Gcm | Method::ChaCha20IetfPoly1305 => {
                decode_legacy(&self.keys, &self.salts, pkt)
            }
            Method::Blake3Aes128Gcm | Method::Blake3Aes256Gcm => {
                self.decode_2022_aes(expected_client_sid, now, pkt)
            }
            Method::Blake3ChaCha20Poly1305 => {
                self.decode_2022_xchacha(expected_client_sid, now, pkt)
            }
        }
    }

    fn decode_2022_aes(
        &mut self,
        expected_client_sid: [u8; 8],
        now: u64,
        pkt: &mut [u8],
    ) -> Result<(Dest, Range<usize>), &'static str> {
        // 最小合法回包：16 分离头 + 1 类型 + 8 时间戳 + 8 客户端会话 + 2 填充长 + 7 最短地址 + 16 标签 = 58
        if pkt.len() < SEPARATE_HEADER_LEN + 19 + 7 + TAG_LEN {
            return Err("UDP 包太短");
        }
        let (sep_enc, rest) = pkt.split_at_mut_checked(SEPARATE_HEADER_LEN).ok_or("UDP 包太短")?;
        let sep_block = sep_enc.first_chunk::<BLOCK_LEN>().copied().ok_or("UDP 包太短")?;
        let sep = self.sep_ecb.as_mut().ok_or("缺少分离头解密器")?.process(&sep_block)?;
        let server_sid = sep.first_chunk::<8>().copied().ok_or("分离头长度不对")?;
        let pid_bytes =
            sep.get(8..16).and_then(|s| s.first_chunk::<8>()).copied().ok_or("分离头长度不对")?;
        let packet_id = u64::from_be_bytes(pid_bytes);
        let nonce = sep.get(4..16).ok_or("分离头长度不对")?;

        let existing = self.remotes.iter().position(|s| s.session_id == server_sid);
        if let Some(idx) = existing
            && let Some(sess) = self.remotes.get(idx)
            && !sess.window.would_accept(packet_id)
        {
            return Err("UDP 重放包");
        }

        let body_len = rest.len().checked_sub(TAG_LEN).ok_or("UDP 包太短")?;
        let (body, tag_slice) = rest.split_at_mut_checked(body_len).ok_or("UDP 包太短")?;
        let tag = tag_slice.first_chunk::<TAG_LEN>().copied().ok_or("UDP 包太短")?;

        let fresh_aead = if let Some(idx) = existing {
            let sess = self.remotes.get_mut(idx).ok_or("会话丢失")?;
            sess.aead.as_mut().ok_or("缺少 AEAD")?.open_in_place(nonce, body, &tag)?;
            None
        } else {
            let mut aead = self.keys.udp_aead(&server_sid)?;
            aead.open_in_place(nonce, body, &tag)?;
            Some(aead)
        };

        let (dest, body_payload_offset) = parse_2022_server_body(body, expected_client_sid, now)?;
        self.commit_remote(server_sid, packet_id, fresh_aead, now)?;
        let start = SEPARATE_HEADER_LEN + body_payload_offset;
        Ok((dest, start..SEPARATE_HEADER_LEN + body_len))
    }

    fn decode_2022_xchacha(
        &mut self,
        expected_client_sid: [u8; 8],
        now: u64,
        pkt: &mut [u8],
    ) -> Result<(Dest, Range<usize>), &'static str> {
        // 最小合法回包：24 nonce + 16 会话与包号 + 19 主头 + 7 最短地址 + 16 标签 = 82
        if pkt.len() < XCHACHA_NONCE_LEN + SEPARATE_HEADER_LEN + 19 + 7 + TAG_LEN {
            return Err("UDP 包太短");
        }
        let (nonce, rest) = pkt.split_at_mut_checked(XCHACHA_NONCE_LEN).ok_or("UDP 包太短")?;
        let body_len = rest.len().checked_sub(TAG_LEN).ok_or("UDP 包太短")?;
        let (body, tag_slice) = rest.split_at_mut_checked(body_len).ok_or("UDP 包太短")?;
        let tag = tag_slice.first_chunk::<TAG_LEN>().copied().ok_or("UDP 包太短")?;
        self.xchacha.as_mut().ok_or("缺少 AEAD")?.open_in_place(nonce, body, &tag)?;

        let mut r = Reader::new(body);
        let server_sid = r.array::<8>().ok_or("UDP 头不完整")?;
        let packet_id = u64::from_be_bytes(r.array::<8>().ok_or("UDP 头不完整")?);
        let (dest, inner_offset) = parse_2022_server_body(r.rest(), expected_client_sid, now)?;
        self.commit_remote(server_sid, packet_id, None, now)?;
        let start = XCHACHA_NONCE_LEN + SEPARATE_HEADER_LEN + inner_offset;
        Ok((dest, start..XCHACHA_NONCE_LEN + body_len))
    }

    /// 认证与头校验全部通过后再更新远端会话与防重放窗口；保留近期旧会话以容忍换会话时的在途包。
    fn commit_remote(
        &mut self,
        server_sid: [u8; 8],
        packet_id: u64,
        new_aead: Option<Aead>,
        now: u64,
    ) -> Result<(), &'static str> {
        if let Some(pos) = self.remotes.iter().position(|s| s.session_id == server_sid) {
            let Some(sess) = self.remotes.get_mut(pos) else { return Err("会话丢失") };
            if !sess.window.accept(packet_id) {
                return Err("UDP 重放包");
            }
            sess.last_seen = now;
            if pos > 0 {
                let sess = self.remotes.remove(pos);
                self.remotes.insert(0, sess);
            }
            return Ok(());
        }
        // 清理超过 60 秒无动静的旧会话，再把新会话放到最前面。
        self.remotes.retain(|s| now.abs_diff(s.last_seen) <= REMOTE_SESSION_TTL);
        if self.remotes.len() >= MAX_REMOTE_SESSIONS {
            self.remotes.pop();
        }
        let mut window = ReplayWindow::default();
        window.accept(packet_id);
        self.remotes.insert(
            0,
            RemoteSession { session_id: server_sid, window, aead: new_aead, last_seen: now },
        );
        Ok(())
    }
}

fn parse_2022_server_body(
    body: &[u8],
    expected_client_sid: [u8; 8],
    now: u64,
) -> Result<(Dest, usize), &'static str> {
    let mut r = Reader::new(body);
    let kind = r.u8().ok_or("UDP 头不完整")?;
    let ts = u64::from_be_bytes(r.array::<8>().ok_or("UDP 头不完整")?);
    let client_sid = r.array::<8>().ok_or("UDP 头不完整")?;
    let pad_len = usize::from(r.u16().ok_or("UDP 头不完整")?);
    if kind != HEADER_SERVER_PACKET {
        return Err("UDP 包类型不对");
    }
    if now.abs_diff(ts) > MAX_TIME_DIFF {
        return Err("UDP 时间戳超出范围");
    }
    if !boring::memcmp::eq(&client_sid, &expected_client_sid) {
        return Err("UDP 客户端会话编号不对");
    }
    if pad_len > MAX_PADDING {
        return Err("UDP 填充超长");
    }
    let _ = r.take(pad_len).ok_or("UDP 填充不完整")?;
    let dest = read_addr(&mut r).ok_or("UDP 地址不对")?;
    let offset = body.len() - r.rest().len();
    Ok((dest, offset))
}

fn decode_plain(pkt: &[u8]) -> Result<(Dest, Range<usize>), &'static str> {
    let mut r = Reader::new(pkt);
    let dest = read_addr(&mut r).ok_or("UDP 地址不对")?;
    let start = pkt.len() - r.rest().len();
    Ok((dest, start..pkt.len()))
}

fn decode_legacy(
    keys: &Keys,
    salts: &SaltFilter,
    pkt: &mut [u8],
) -> Result<(Dest, Range<usize>), &'static str> {
    let salt_len = keys.method.salt_len();
    if pkt.len() < salt_len + 7 + TAG_LEN {
        return Err("UDP 包太短");
    }
    let (salt, rest) = pkt.split_at_mut_checked(salt_len).ok_or("UDP 包太短")?;
    if salts.seen(salt) {
        return Err("UDP 重复的盐");
    }
    let mut aead = keys.udp_aead(salt)?;
    let body_len = rest.len().checked_sub(TAG_LEN).ok_or("UDP 包太短")?;
    let (body, tag_slice) = rest.split_at_mut_checked(body_len).ok_or("UDP 包太短")?;
    let tag = tag_slice.first_chunk::<TAG_LEN>().copied().ok_or("UDP 包太短")?;
    aead.open_in_place(&[0u8; NONCE_LEN], body, &tag)?;
    let mut r = Reader::new(body);
    let dest = read_addr(&mut r).ok_or("UDP 地址不对")?;
    if !salts.check_and_insert(salt) {
        return Err("UDP 重复的盐");
    }
    let start = salt_len + (body.len() - r.rest().len());
    Ok((dest, start..salt_len + body_len))
}

/// 乱数据测试入口：把任意字节分别喂给旧版 AEAD、2022 AES-GCM、2022 XChaCha20 的 UDP 解码器。
pub fn fuzz(data: &[u8]) {
    let cases = [
        (Method::Aes128Gcm, "fuzz-password"),
        (Method::Blake3Aes128Gcm, "AAAAAAAAAAAAAAAAAAAAAA=="),
        (Method::Blake3ChaCha20Poly1305, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
    ];
    for (method, pass) in cases {
        let Ok(keys) = Keys::parse(method, pass) else { continue };
        let Ok(mut recv) = UdpRecv::new(Arc::new(keys), Arc::new(SaltFilter::default())) else {
            continue;
        };
        let mut copy = data.to_vec();
        let _ = recv.decode([1; 8], 1_700_000_000, &mut copy);
    }
}
