//! Shadowsocks 的加密原语、密钥管理与防盐重放表。
//!
//! 管：算法选择、密钥解析（2022 版严格 Base64、旧 AEAD 的 EVP_BytesToKey）、
//! 子密钥推导（BLAKE3 / HKDF-SHA1）、AES-ECB 分组加解密、AEAD 加解密、96 位小端计数器、
//! 已见盐过滤表，以及密钥离开作用域时的内存擦除。
//! 不管：TCP/UDP 报文格式、网络连接和插件。

use std::collections::HashSet;
use std::fmt;
use std::sync::atomic::{Ordering, compiler_fence};
use std::sync::{Mutex, MutexGuard, PoisonError};

use boring::aead::{AeadCtx, Algorithm};
use boring::hash::{Hasher, MessageDigest};
use boring::hkdf::HkdfSuite;
use boring::symm::{Cipher as SymmCipher, Crypter, Mode as SymmMode};

use crate::BuildError;

pub const TAG_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const XCHACHA_NONCE_LEN: usize = 24;
pub const BLOCK_LEN: usize = 16;
/// 身份头最多级数上限，防止异常配置占用过多内存（SIP023）。
pub const MAX_IDENTITY_DEPTH: usize = 16;
/// 2022 版会话子密钥推导上下文（SIP022）。
pub const CTX_SESSION_SUBKEY: &str = "shadowsocks 2022 session subkey";
/// 2022 版身份头子密钥推导上下文（SIP023）。
pub const CTX_IDENTITY_SUBKEY: &str = "shadowsocks 2022 identity subkey";
/// 旧版 AEAD 会话子密钥的 HKDF info（https://shadowsocks.org/doc/aead.html）。
const LEGACY_SUBKEY_INFO: &[u8] = b"ss-subkey";
/// 防重放盐表每一代最多记住的盐数量，两代合计不超过约十万条，内存可控。
const MAX_SALT_GEN: usize = 65_536;

/// 擦除敏感字节，防止编译器当作死存储消掉。
/// `crates/line/Cargo.toml` 未引入 `zeroize`，且本任务只动 `ss/` 和 `lib.rs`，
/// 故在安全代码里用写零 + `black_box` + 内存栅栏实现擦除。
pub fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    let _ = std::hint::black_box(bytes);
    compiler_fence(Ordering::SeqCst);
}

/// 固定长度栈上敏感缓冲，丢掉时自动抹零。
pub struct WipeArray<const N: usize>(pub [u8; N]);

impl<const N: usize> WipeArray<N> {
    pub const fn zero() -> Self {
        Self([0; N])
    }
}

impl<const N: usize> Drop for WipeArray<N> {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// 变长敏感字节（16 或 32 字节密钥），不实现 Copy，打印不泄密，丢掉时抹零。
#[derive(Clone)]
pub struct KeyBuf {
    bytes: [u8; 32],
    len: usize,
}

impl KeyBuf {
    pub fn from_slice(src: &[u8]) -> Option<Self> {
        let mut bytes = [0u8; 32];
        let slot = bytes.get_mut(..src.len())?;
        slot.copy_from_slice(src);
        Some(Self { bytes, len: src.len() })
    }

    pub fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }
}

impl fmt::Debug for KeyBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<密钥>")
    }
}

impl Drop for KeyBuf {
    fn drop(&mut self) {
        wipe(&mut self.bytes);
        self.len = 0;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Blake3Aes128Gcm,
    Blake3Aes256Gcm,
    Blake3ChaCha20Poly1305,
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20IetfPoly1305,
    Plain,
}

impl Method {
    /// 只收六种 AEAD 以及 `none`/`plain`；流加密和未知名字一律拒收。
    pub fn parse(name: &str) -> Result<Self, BuildError> {
        match name {
            "2022-blake3-aes-128-gcm" => Ok(Self::Blake3Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Blake3Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Blake3ChaCha20Poly1305),
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" => Ok(Self::ChaCha20IetfPoly1305),
            "none" | "plain" => Ok(Self::Plain),
            _ => Err(BuildError::Field("method")),
        }
    }

    pub const fn is_2022(self) -> bool {
        matches!(self, Self::Blake3Aes128Gcm | Self::Blake3Aes256Gcm | Self::Blake3ChaCha20Poly1305)
    }

    pub const fn is_xchacha_udp(self) -> bool {
        matches!(self, Self::Blake3ChaCha20Poly1305)
    }

    pub const fn is_plain(self) -> bool {
        matches!(self, Self::Plain)
    }

    /// SIP023 扩展身份头基于 AES 分组加密，只支持两种 AES-2022 算法。
    pub const fn supports_eih(self) -> bool {
        matches!(self, Self::Blake3Aes128Gcm | Self::Blake3Aes256Gcm)
    }

    pub const fn key_len(self) -> usize {
        match self {
            Self::Blake3Aes128Gcm | Self::Aes128Gcm => 16,
            Self::Blake3Aes256Gcm
            | Self::Blake3ChaCha20Poly1305
            | Self::Aes256Gcm
            | Self::ChaCha20IetfPoly1305 => 32,
            Self::Plain => 0,
        }
    }

    pub const fn salt_len(self) -> usize {
        self.key_len()
    }

    pub fn tcp_algorithm(self) -> Option<Algorithm> {
        match self {
            Self::Blake3Aes128Gcm | Self::Aes128Gcm => Some(Algorithm::aes_128_gcm()),
            Self::Blake3Aes256Gcm | Self::Aes256Gcm => Some(Algorithm::aes_256_gcm()),
            Self::Blake3ChaCha20Poly1305 | Self::ChaCha20IetfPoly1305 => {
                Some(Algorithm::chacha20_poly1305())
            }
            Self::Plain => None,
        }
    }

    pub fn udp_algorithm(self) -> Option<Algorithm> {
        match self {
            Self::Blake3ChaCha20Poly1305 => Some(Algorithm::xchacha20_poly1305()),
            _ => self.tcp_algorithm(),
        }
    }

    pub fn aes_ecb_cipher(self) -> Option<SymmCipher> {
        match self {
            Self::Blake3Aes128Gcm => Some(SymmCipher::aes_128_ecb()),
            Self::Blake3Aes256Gcm => Some(SymmCipher::aes_256_ecb()),
            _ => None,
        }
    }
}

/// 一条 Shadowsocks 线路解析好的密钥材料。
#[derive(Clone)]
pub struct Keys {
    pub method: Method,
    /// 2022 版是最后一级用户密钥（uPSK），旧版是 EVP_BytesToKey 派生的主密钥。
    pub main_key: KeyBuf,
    /// 2022 版身份头使用的各级密钥（iPSK_0..iPSK_{n-1}），单用户时为空。
    pub identity_keys: Vec<KeyBuf>,
    /// 每一级对应的下一级密钥的 BLAKE3 前 16 字节（SIP023），预先算好免得每次连接重算。
    pub next_key_hashes: Vec<[u8; BLOCK_LEN]>,
}

impl Keys {
    pub fn parse(method: Method, password: &str) -> Result<Self, BuildError> {
        if method.is_plain() {
            return Ok(Self {
                method,
                main_key: KeyBuf { bytes: [0; 32], len: 0 },
                identity_keys: Vec::new(),
                next_key_hashes: Vec::new(),
            });
        }
        if !method.is_2022() {
            if password.is_empty() {
                return Err(BuildError::Field("password"));
            }
            let main_key = evp_bytes_to_key(password.as_bytes(), method.key_len())?;
            return Ok(Self {
                method,
                main_key,
                identity_keys: Vec::new(),
                next_key_hashes: Vec::new(),
            });
        }
        parse_2022_keys(method, password)
    }

    /// 推导会话子密钥：2022 版用 BLAKE3，旧版用 HKDF-SHA1。
    pub fn session_subkey(&self, salt: &[u8]) -> Result<KeyBuf, &'static str> {
        if self.method.is_2022() {
            blake3_subkey(CTX_SESSION_SUBKEY, self.main_key.as_slice(), salt, self.method.key_len())
        } else {
            legacy_subkey(self.main_key.as_slice(), salt, self.method.key_len())
        }
    }

    /// 2022 版 UDP 分离头加解密用的第一级密钥：有多级身份头时用 iPSK_0，否则用 uPSK（SIP023）。
    pub fn udp_separate_key(&self) -> &KeyBuf {
        self.identity_keys.first().unwrap_or(&self.main_key)
    }

    /// 建一条 TCP 方向的 AEAD 上下文。
    pub fn tcp_aead(&self, salt: &[u8]) -> Result<Aead, &'static str> {
        let alg = self.method.tcp_algorithm().ok_or("明文没有加密器")?;
        let subkey = self.session_subkey(salt)?;
        Aead::new(alg, subkey.as_slice())
    }

    /// 建一个 UDP 方向的 AEAD 上下文（XChaCha20 直接用 uPSK，其余由 salt/session_id 派生子密钥）。
    pub fn udp_aead(&self, salt: &[u8]) -> Result<Aead, &'static str> {
        let alg = self.method.udp_algorithm().ok_or("明文没有加密器")?;
        if self.method.is_xchacha_udp() {
            return Aead::new(alg, self.main_key.as_slice());
        }
        let subkey = self.session_subkey(salt)?;
        Aead::new(alg, subkey.as_slice())
    }
}

fn parse_2022_keys(method: Method, password: &str) -> Result<Keys, BuildError> {
    if password.is_empty() {
        return Err(BuildError::Field("password"));
    }
    let parts: Vec<&str> = password.split(':').collect();
    if parts.len() > 1 && !method.supports_eih() {
        return Err(BuildError::Field("password"));
    }
    if parts.len() > MAX_IDENTITY_DEPTH + 1 {
        return Err(BuildError::Field("password"));
    }
    let mut parsed = Vec::with_capacity(parts.len());
    for part in parts {
        let mut raw = decode_base64(part).ok_or(BuildError::Field("password"))?;
        let ok = raw.len() == method.key_len();
        let key = if ok { KeyBuf::from_slice(&raw) } else { None };
        wipe(&mut raw);
        parsed.push(key.ok_or(BuildError::Field("password"))?);
    }
    let main_key = parsed.pop().ok_or(BuildError::Field("password"))?;
    let mut next_key_hashes = Vec::with_capacity(parsed.len());
    for i in 0..parsed.len() {
        let next = parsed.get(i + 1).unwrap_or(&main_key);
        next_key_hashes.push(key_hash(next.as_slice()));
    }
    Ok(Keys { method, main_key, identity_keys: parsed, next_key_hashes })
}

/// 严格按 RFC 4648 第 4 节解标准 Base64，拒绝非法字符、错位等号和非零尾位。
pub fn decode_base64(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() {
        return None;
    }
    let bytes = text.as_bytes();
    let pad = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if pad > 2 || (pad > 0 && !bytes.len().is_multiple_of(4)) {
        return None;
    }
    let body = bytes.get(..bytes.len() - pad)?;
    if body.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &c in body {
        let val = base64_val(c)?;
        acc = (acc << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
        }
    }
    // 末尾多余的比特必须全为零，防止非规范编码绕过长度或比对检查（RFC 4648 第 3.5 节）。
    if bits > 0 && (acc & ((1u32 << bits) - 1)) != 0 {
        wipe(&mut out);
        return None;
    }
    Some(out)
}

fn base64_val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// 编标准 Base64（RFC 4648 第 4 节），供 `obfs-http` 和测试用。
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for group in input.chunks(3) {
        let bits = (0..3).fold(0u32, |n, i| (n << 8) | group.get(i).map_or(0, |b| u32::from(*b)));
        for i in 0..4 {
            let ch = TABLE.get(((bits >> (18 - 6 * i)) & 63) as usize);
            out.push(ch.filter(|_| i <= group.len()).map_or('=', |b| char::from(*b)));
        }
    }
    out
}

/// 旧版 Shadowsocks 密码转主密钥：OpenSSL `EVP_BytesToKey`（MD5，无盐，1 轮）。
pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Result<KeyBuf, BuildError> {
    let mut raw = WipeArray::<32>::zero();
    let mut filled = 0;
    let mut prev = WipeArray::<16>::zero();
    let mut has_prev = false;
    while filled < key_len {
        let mut h = Hasher::new(MessageDigest::md5()).map_err(|_| BuildError::Crypto)?;
        if has_prev {
            h.update(&prev.0).map_err(|_| BuildError::Crypto)?;
        }
        h.update(password).map_err(|_| BuildError::Crypto)?;
        let digest = h.finish().map_err(|_| BuildError::Crypto)?;
        let take = (key_len - filled).min(digest.len());
        if let (Some(dst), Some(src)) = (raw.0.get_mut(filled..filled + take), digest.get(..take)) {
            dst.copy_from_slice(src);
        }
        if let Some(src) = digest.first_chunk::<16>() {
            prev.0 = *src;
            has_prev = true;
        }
        filled += take;
    }
    KeyBuf::from_slice(raw.0.get(..key_len).unwrap_or(&[])).ok_or(BuildError::Crypto)
}

/// 旧版 AEAD 会话子密钥：HKDF-SHA1(salt, master_key, "ss-subkey")（SIP004）。
pub fn legacy_subkey(master: &[u8], salt: &[u8], key_len: usize) -> Result<KeyBuf, &'static str> {
    let hkdf = HkdfSuite::new(MessageDigest::sha1());
    let mut prk = hkdf.extract(salt, master).map_err(|_| "密钥推导失败")?;
    let mut okm = WipeArray::<32>::zero();
    let dst = okm.0.get_mut(..key_len).ok_or("密钥长度不对")?;
    let res = hkdf.expand(&prk, LEGACY_SUBKEY_INFO, dst);
    wipe(&mut prk);
    res.map_err(|_| "密钥推导失败")?;
    KeyBuf::from_slice(okm.0.get(..key_len).unwrap_or(&[])).ok_or("密钥长度不对")
}

/// 建旧版的加密器，TCP 和 UDP 都是每条（每包）一把由盐推出来的密钥。
pub fn legacy_aead(method: Method, key: &KeyBuf, salt: &[u8]) -> Result<Aead, &'static str> {
    let alg = method.tcp_algorithm().filter(|_| !method.is_2022()).ok_or("不是旧版加密")?;
    Aead::new(alg, legacy_subkey(key.as_slice(), salt, method.key_len())?.as_slice())
}

/// 计算 2022 版密钥的 BLAKE3 摘要前 16 字节，用于 SIP023 身份头匹配。
pub fn key_hash(key: &[u8]) -> [u8; BLOCK_LEN] {
    let digest = blake3::hash(key);
    digest.as_bytes().first_chunk::<BLOCK_LEN>().copied().unwrap_or([0; BLOCK_LEN])
}

/// 建 2022 版 TCP AEAD 上下文（供客户端和服务端共用）。
pub fn tcp_aead_2022(method: Method, key: &KeyBuf, salt: &[u8]) -> Result<Aead, &'static str> {
    let alg = method.tcp_algorithm().ok_or("明文没有加密器")?;
    let subkey = blake3_subkey(CTX_SESSION_SUBKEY, key.as_slice(), salt, method.key_len())?;
    Aead::new(alg, subkey.as_slice())
}

/// 建 2022 版 UDP AEAD 上下文（XChaCha20 直接用密钥，AES-GCM 用会话编号派生子密钥）。
pub fn udp_aead_2022(method: Method, key: &KeyBuf, sid: &[u8]) -> Result<Aead, &'static str> {
    let alg = method.udp_algorithm().ok_or("明文没有加密器")?;
    if method.is_xchacha_udp() {
        return Aead::new(alg, key.as_slice());
    }
    let subkey = blake3_subkey(CTX_SESSION_SUBKEY, key.as_slice(), sid, method.key_len())?;
    Aead::new(alg, subkey.as_slice())
}

/// 2022 版 BLAKE3 子密钥推导：`derive_key(context, key || salt)[..key_len]`（SIP022 / SIP023）。
pub fn blake3_subkey(
    context: &str,
    key: &[u8],
    salt: &[u8],
    key_len: usize,
) -> Result<KeyBuf, &'static str> {
    let total = key.len() + salt.len();
    let mut material = WipeArray::<64>::zero();
    let (k_slot, rest) = material.0.split_at_mut_checked(key.len()).ok_or("密钥长度不对")?;
    let s_slot = rest.get_mut(..salt.len()).ok_or("盐长度不对")?;
    k_slot.copy_from_slice(key);
    s_slot.copy_from_slice(salt);
    let mut derived =
        WipeArray(blake3::derive_key(context, material.0.get(..total).unwrap_or(&[])));
    let out = KeyBuf::from_slice(derived.0.get(..key_len).unwrap_or(&[])).ok_or("密钥长度不对")?;
    wipe(&mut derived.0);
    Ok(out)
}

/// 单块 16 字节 AES-ECB 加解密，供 SIP022 UDP 分离头和 SIP023 身份头使用。
pub struct AesEcb {
    crypter: Crypter,
}

impl AesEcb {
    pub fn encryptor(method: Method, key: &[u8]) -> Result<Self, &'static str> {
        Self::new(method, key, SymmMode::Encrypt)
    }

    pub fn decryptor(method: Method, key: &[u8]) -> Result<Self, &'static str> {
        Self::new(method, key, SymmMode::Decrypt)
    }

    fn new(method: Method, key: &[u8], mode: SymmMode) -> Result<Self, &'static str> {
        let cipher = method.aes_ecb_cipher().ok_or("不支持 AES-ECB")?;
        if key.len() != cipher.key_len() {
            return Err("AES 密钥长度不对");
        }
        let mut crypter = Crypter::new(cipher, mode, key, None).map_err(|_| "AES 初始化失败")?;
        crypter.pad(false);
        Ok(Self { crypter })
    }

    /// 加密或解密单个 16 字节块。ECB 无链式状态，可反复调用。
    pub fn process(&mut self, block: &[u8; BLOCK_LEN]) -> Result<[u8; BLOCK_LEN], &'static str> {
        // boring 的 update 要求输出缓冲不小于 max_next_update，给 32 字节确保不会误报太小。
        let mut scratch = WipeArray::<32>::zero();
        let n = self.crypter.update(block, &mut scratch.0).map_err(|_| "AES 分组运算失败")?;
        if n != BLOCK_LEN {
            return Err("AES 输出长度不对");
        }
        scratch.0.first_chunk::<BLOCK_LEN>().copied().ok_or("AES 输出长度不对")
    }
}

/// 封装 boring 的 AEAD 上下文，就地加密/解密，无额外分配。
pub struct Aead {
    ctx: AeadCtx,
    nonce_len: usize,
}

impl Aead {
    pub fn new(algorithm: Algorithm, key: &[u8]) -> Result<Self, &'static str> {
        let ctx = AeadCtx::new_default_tag(&algorithm, key).map_err(|_| "AEAD 初始化失败")?;
        Ok(Self { ctx, nonce_len: algorithm.nonce_len() })
    }

    pub fn seal_in_place(
        &mut self,
        nonce: &[u8],
        data: &mut [u8],
        tag: &mut [u8; TAG_LEN],
    ) -> Result<(), &'static str> {
        if nonce.len() != self.nonce_len {
            return Err("一次性数长度不对");
        }
        let written =
            self.ctx.seal_in_place_mut(nonce, data, tag, &[]).map_err(|_| "AEAD 加密失败")?;
        if written.len() != TAG_LEN {
            return Err("认证标签长度不对");
        }
        Ok(())
    }

    pub fn open_in_place(
        &mut self,
        nonce: &[u8],
        data: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), &'static str> {
        if nonce.len() != self.nonce_len {
            return Err("一次性数长度不对");
        }
        self.ctx.open_in_place_mut(nonce, data, tag, &[]).map_err(|_| "密文解不开")
    }
}

/// 96 位小端递增一次性数（Shadowsocks AEAD / SIP022 TCP 共用）。用尽后拒绝回绕。
#[derive(Default)]
pub struct Nonce {
    bytes: [u8; NONCE_LEN],
    exhausted: bool,
}

impl Nonce {
    pub fn take(&mut self) -> Result<[u8; NONCE_LEN], &'static str> {
        if self.exhausted {
            return Err("计数器用尽");
        }
        let current = self.bytes;
        let mut carry = true;
        for b in &mut self.bytes {
            if carry {
                let (next, overflow) = b.overflowing_add(1);
                *b = next;
                carry = overflow;
            }
        }
        if carry {
            self.exhausted = true;
        }
        Ok(current)
    }
}

/// 盐防重放表：两代轮换，有内存上限，不靠后台任务。
#[derive(Default)]
pub struct SaltFilter {
    inner: Mutex<SaltTable>,
}

#[derive(Default)]
struct SaltTable {
    active: HashSet<[u8; 32]>,
    previous: HashSet<[u8; 32]>,
}

impl SaltFilter {
    fn lock(&self) -> MutexGuard<'_, SaltTable> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn normalize(salt: &[u8]) -> [u8; 32] {
        let mut key = [0u8; 32];
        let take = salt.len().min(32);
        if let (Some(dst), Some(src)) = (key.get_mut(..take), salt.get(..take)) {
            dst.copy_from_slice(src);
        }
        key
    }

    /// 只读预检：解密前先看盐是不是已经用过，避免被重放报文消耗 CPU，也不污染表。
    pub fn seen(&self, salt: &[u8]) -> bool {
        let key = Self::normalize(salt);
        let table = self.lock();
        table.active.contains(&key) || table.previous.contains(&key)
    }

    /// 认证通过后再登记；返回 `false` 表示并发下已被别的连接用过。
    pub fn check_and_insert(&self, salt: &[u8]) -> bool {
        let key = Self::normalize(salt);
        let mut table = self.lock();
        if table.active.contains(&key) || table.previous.contains(&key) {
            return false;
        }
        if table.active.len() >= MAX_SALT_GEN {
            table.previous = std::mem::take(&mut table.active);
        }
        table.active.insert(key);
        true
    }
}
