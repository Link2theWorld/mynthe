//! Shadowsocks 2022 服务端 UDP 报文编解码（SIP022 / SIP023）。
//!
//! 管：收包分离头/身份头/载荷拆解、回包就地编码（随机且会话内不变的服务端会话编号），
//! 以及 UDP 乱数据测试入口。
//! 不管：UDP 会话表、超时回收、名额上限和异步套接字调度（那些在 `udp`）。

use hello::wire::Reader;
use line::parts::ss::addr::{addr_len, read_addr, write_addr_into};
use line::parts::ss::crypto::{
    Aead, AesEcb, BLOCK_LEN, KeyBuf, Method, TAG_LEN, XCHACHA_NONCE_LEN, udp_aead_2022,
};
use line::parts::ss::frame::{MAX_PADDING, MAX_TIME_DIFF};
use line::parts::ss::packet::{
    HEADER_CLIENT_PACKET, HEADER_SERVER_PACKET, SEPARATE_HEADER_LEN, choose_udp_padding,
};
use model::Dest;

use super::Auth;

/// 收包端常驻密码器：XChaCha20 全程复用一个 AEAD，AES-GCM 复用一个分离头/身份头 ECB。
pub(crate) struct RecvCiphers {
    pub(crate) sep_ecb: Option<AesEcb>,
    pub(crate) xchacha: Option<Aead>,
}

impl RecvCiphers {
    pub(crate) fn new(auth: &Auth) -> Result<Self, &'static str> {
        if auth.method.is_xchacha_udp() {
            let key = auth.users.first().ok_or("缺少密钥")?;
            return Ok(Self {
                sep_ecb: None,
                xchacha: Some(udp_aead_2022(auth.method, key, &[])?),
            });
        }
        let sep_key = auth.server_key.as_ref().or_else(|| auth.users.first()).ok_or("缺少密钥")?;
        let sep_ecb = AesEcb::decryptor(auth.method, sep_key.as_slice())?;
        Ok(Self { sep_ecb: Some(sep_ecb), xchacha: None })
    }
}

/// 解出 AES-2022 UDP 包的分离头与可选 SIP023 身份头，尚未验证 AEAD 正文。
pub(crate) struct AesHead {
    pub(crate) user_idx: usize,
    pub(crate) sid: [u8; 8],
    pub(crate) packet_id: u64,
    pub(crate) nonce: [u8; 12],
    pub(crate) body_offset: usize,
}

pub(crate) fn open_aes_head(pkt: &[u8], auth: &Auth, sep_ecb: &mut AesEcb) -> Option<AesHead> {
    let eih_len = if auth.server_key.is_some() { BLOCK_LEN } else { 0 };
    let prefix = SEPARATE_HEADER_LEN + eih_len;
    // 最小合法包：分离头 + 可选身份头 + 11 字节主头 + 7 字节最短地址 + 16 字节标签（SIP022）。
    if pkt.len() < prefix + 11 + 7 + TAG_LEN {
        return None;
    }
    let sep_block = pkt.first_chunk::<BLOCK_LEN>().copied()?;
    let sep = sep_ecb.process(&sep_block).ok()?;
    let sid = sep.first_chunk::<8>().copied()?;
    let packet_id = u64::from_be_bytes(sep.get(8..16)?.first_chunk::<8>().copied()?);
    let nonce = sep.get(4..16)?.first_chunk::<12>().copied()?;
    let user_idx = if auth.server_key.is_some() {
        let eih = pkt.get(SEPARATE_HEADER_LEN..prefix)?.first_chunk::<BLOCK_LEN>().copied()?;
        let mut plain = sep_ecb.process(&eih).ok()?;
        for (p, s) in plain.iter_mut().zip(&sep) {
            *p ^= *s;
        }
        *auth.by_hash.get(&plain)?
    } else {
        0
    };
    Some(AesHead { user_idx, sid, packet_id, nonce, body_offset: prefix })
}

/// 就地解密 XChaCha20-2022 客户端 UDP 包，返回 `(会话编号, 包编号, 目标地址, 载荷范围)`。
pub(crate) fn open_xchacha_packet(
    pkt: &mut [u8],
    now: u64,
    aead: &mut Aead,
) -> Option<([u8; 8], u64, Dest, std::ops::Range<usize>)> {
    // 最小包：24 nonce + 16 会话与包号 + 11 主头 + 7 最短地址 + 16 标签 = 74（SIP022）。
    if pkt.len() < XCHACHA_NONCE_LEN + SEPARATE_HEADER_LEN + 11 + 7 + TAG_LEN {
        return None;
    }
    let (nonce, rest) = pkt.split_at_mut_checked(XCHACHA_NONCE_LEN)?;
    let body_len = rest.len().checked_sub(TAG_LEN)?;
    let (body, tag_slice) = rest.split_at_mut_checked(body_len)?;
    let tag = tag_slice.first_chunk::<TAG_LEN>().copied()?;
    aead.open_in_place(nonce, body, &tag).ok()?;

    let mut r = Reader::new(body);
    let sid = r.array::<8>()?;
    let packet_id = u64::from_be_bytes(r.array::<8>()?);
    let (dest, offset) = parse_client_body(r.rest(), now)?;
    let start = XCHACHA_NONCE_LEN + SEPARATE_HEADER_LEN + offset;
    Some((sid, packet_id, dest, start..XCHACHA_NONCE_LEN + body_len))
}

/// 校验 2022 客户端 UDP 明文正文，返回 `(目标地址, 载荷在 body 内的起始偏移)`。
pub(crate) fn parse_client_body(body: &[u8], now: u64) -> Option<(Dest, usize)> {
    let mut r = Reader::new(body);
    let kind = r.u8()?;
    let ts = u64::from_be_bytes(r.array::<8>()?);
    let pad_len = usize::from(r.u16()?);
    if kind != HEADER_CLIENT_PACKET || now.abs_diff(ts) > MAX_TIME_DIFF || pad_len > MAX_PADDING {
        return None;
    }
    let _ = r.take(pad_len)?;
    let dest = read_addr(&mut r)?;
    if dest.port == 0 {
        return None;
    }
    Some((dest, body.len() - r.rest().len()))
}

/// 单个 UDP 会话的回程发送编码器：会话编号随机生成并在整个会话内不变。
pub(crate) struct ServerUdpSend {
    method: Method,
    client_sid: [u8; 8],
    server_sid: [u8; 8],
    next_packet_id: u64,
    exhausted: bool,
    aead: Aead,
    sep_ecb: Option<AesEcb>,
}

impl ServerUdpSend {
    pub(crate) fn new(
        method: Method,
        user_key: &KeyBuf,
        client_sid: [u8; 8],
    ) -> Result<Self, &'static str> {
        let mut server_sid = [0u8; 8];
        hello::random(&mut server_sid).map_err(|_| "随机数失败")?;
        let aead = udp_aead_2022(method, user_key, &server_sid)?;
        // SIP023：服务端回程 UDP 包不带身份头，分离头一律用该访客的 uPSK 加密。
        let sep_ecb = if method.is_xchacha_udp() {
            None
        } else {
            Some(AesEcb::encryptor(method, user_key.as_slice())?)
        };
        Ok(Self {
            method,
            client_sid,
            server_sid,
            next_packet_id: 0,
            exhausted: false,
            aead,
            sep_ecb,
        })
    }

    fn take_packet_id(&mut self) -> Result<u64, &'static str> {
        if self.exhausted {
            return Err("包编号用尽");
        }
        let id = self.next_packet_id;
        match id.checked_add(1) {
            Some(next) => self.next_packet_id = next,
            None => self.exhausted = true,
        }
        Ok(id)
    }

    pub(crate) fn encode(
        &mut self,
        from: &Dest,
        payload: &[u8],
        now: u64,
        buf: &mut [u8],
    ) -> Result<usize, &'static str> {
        let pid = self.take_packet_id()?;
        let pad_len = choose_udp_padding(from, payload.len())?;
        let inner_len = 1 + 8 + 8 + 2 + pad_len + addr_len(from)? + payload.len();
        let mut sep = [0u8; SEPARATE_HEADER_LEN];
        if let Some(s) = sep.get_mut(..8) {
            s.copy_from_slice(&self.server_sid);
        }
        if let Some(p) = sep.get_mut(8..16) {
            p.copy_from_slice(&pid.to_be_bytes());
        }
        if self.method.is_xchacha_udp() {
            let body_len = SEPARATE_HEADER_LEN + inner_len;
            let total = XCHACHA_NONCE_LEN + body_len + TAG_LEN;
            let pkt = buf.get_mut(..total).ok_or("数据报太大")?;
            let (nonce, rest) = pkt.split_at_mut_checked(XCHACHA_NONCE_LEN).ok_or("数据报太大")?;
            hello::random(nonce).map_err(|_| "随机数失败")?;
            let (body, tag_s) = rest.split_at_mut_checked(body_len).ok_or("数据报太大")?;
            let (sep_slot, inner) =
                body.split_at_mut_checked(SEPARATE_HEADER_LEN).ok_or("数据报太大")?;
            sep_slot.copy_from_slice(&sep);
            write_server_body(inner, now, self.client_sid, pad_len, from, payload)?;
            let tag = tag_s.first_chunk_mut::<TAG_LEN>().ok_or("数据报太大")?;
            self.aead.seal_in_place(nonce, body, tag)?;
            return Ok(total);
        }
        let total = SEPARATE_HEADER_LEN + inner_len + TAG_LEN;
        let pkt = buf.get_mut(..total).ok_or("数据报太大")?;
        let (sep_slot, rest) = pkt.split_at_mut_checked(SEPARATE_HEADER_LEN).ok_or("数据报太大")?;
        sep_slot.copy_from_slice(&self.sep_ecb.as_mut().ok_or("缺少加密器")?.process(&sep)?);
        let (body, tag_s) = rest.split_at_mut_checked(inner_len).ok_or("数据报太大")?;
        write_server_body(body, now, self.client_sid, pad_len, from, payload)?;
        let nonce = sep.get(4..16).ok_or("分离头长度不对")?;
        let tag = tag_s.first_chunk_mut::<TAG_LEN>().ok_or("数据报太大")?;
        self.aead.seal_in_place(nonce, body, tag)?;
        Ok(total)
    }
}

fn write_server_body(
    body: &mut [u8],
    now: u64,
    client_sid: [u8; 8],
    pad_len: usize,
    from: &Dest,
    payload: &[u8],
) -> Result<(), &'static str> {
    let (head, rest) = body.split_at_mut_checked(19).ok_or("数据报头缓冲不够")?;
    if let Some(b) = head.first_mut() {
        *b = HEADER_SERVER_PACKET;
    }
    if let Some(s) = head.get_mut(1..9) {
        s.copy_from_slice(&now.to_be_bytes());
    }
    if let Some(s) = head.get_mut(9..17) {
        s.copy_from_slice(&client_sid);
    }
    if let Some(s) = head.get_mut(17..19) {
        s.copy_from_slice(&u16::try_from(pad_len).map_err(|_| "填充太长")?.to_be_bytes());
    }
    let (pad_slot, addr_and_data) = rest.split_at_mut_checked(pad_len).ok_or("填充缓冲不够")?;
    if pad_len > 0 {
        hello::random(pad_slot).map_err(|_| "随机数失败")?;
    }
    let a_len = write_addr_into(addr_and_data, from)?;
    let data_slot = addr_and_data.get_mut(a_len..).ok_or("载荷缓冲不够")?;
    if data_slot.len() != payload.len() {
        return Err("载荷长度对不上");
    }
    data_slot.copy_from_slice(payload);
    Ok(())
}

/// 乱数据测试入口：覆盖单用户三种算法与多用户 SIP023 身份头的 UDP 收包拆解。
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
    for (method, sk, user) in cases {
        let Ok(auth) = Auth::parse(method, sk, std::slice::from_ref(user)) else { continue };
        let Ok(mut ciphers) = RecvCiphers::new(&auth) else { continue };
        let mut copy = data.to_vec();
        if let Some(aead) = ciphers.xchacha.as_mut() {
            let _ = open_xchacha_packet(&mut copy, 1_700_000_000, aead);
        } else if let Some(ecb) = ciphers.sep_ecb.as_mut()
            && let Some(head) = open_aes_head(&copy, &auth, ecb)
            && let Some(uk) = auth.users.get(head.user_idx)
            && let Ok(mut aead) = udp_aead_2022(method, uk, &head.sid)
            && let Some(rest) = copy.get_mut(head.body_offset..)
            && let Some(body_len) = rest.len().checked_sub(TAG_LEN)
            && let Some((body, tag_s)) = rest.split_at_mut_checked(body_len)
            && let Some(tag) = tag_s.first_chunk::<TAG_LEN>().copied()
            && aead.open_in_place(&head.nonce, body, &tag).is_ok()
        {
            let _ = parse_client_body(body, 1_700_000_000);
        }
    }
}
