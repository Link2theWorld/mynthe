//! VMess AEAD 所需的密码原语：KDF、SHAKE128、CRC32、FNV-1a、MD5、AES-128-ECB 和硬件检测。
//!
//! 管：MD5、SHA-256、AES、AEAD 一律调用 `boring`；CRC32、FNV-1a 和 FIPS 202 SHAKE128 自己实现。
//! 不管：VMess 请求头和分块格式（见 `header.rs` 和 `chunk.rs`）。

use boring::hash::{MessageDigest, hash};
use boring::sha::Sha256;
use boring::symm::{Cipher, Crypter, Mode};

use crate::LineError;

/// VMess UUID 算 CmdKey 时拼接的固定后缀（VMess 公开说明）。
const CMD_KEY_SALT: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
/// VMess AEAD KDF 根盐（V2Fly VMess AEAD 说明）。
const KDF_BASE: &[u8] = b"VMess AEAD KDF";
/// SHA-256 的 HMAC 分组长度（RFC 2104）。
const HMAC_BLOCK: usize = 64;

/// 检测本机有没有 AES 硬件指令（苹果芯片有），供 `cipher = "auto"` 选用套件。
pub fn has_aes_hw() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::arch::is_x86_feature_detected!("aes")
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86", target_arch = "x86_64")))]
    {
        false
    }
}

pub fn md5(data: &[u8]) -> Result<[u8; 16], LineError> {
    let digest = hash(MessageDigest::md5(), data).map_err(|_| LineError::Protocol("MD5 失败"))?;
    digest.as_ref().try_into().map_err(|_| LineError::Protocol("MD5 长度不对"))
}

/// 从 16 字节 UUID 算出 VMess 的 16 字节主密钥 CmdKey。
pub fn cmd_key(uuid: &[u8; 16]) -> Result<[u8; 16], LineError> {
    let mut input = [0u8; 16 + 36];
    if let Some(a) = input.get_mut(..16) {
        a.copy_from_slice(uuid);
    }
    if let Some(b) = input.get_mut(16..) {
        b.copy_from_slice(CMD_KEY_SALT);
    }
    md5(&input)
}

/// 从 16 字节会话密钥派生 32 字节 ChaCha20-Poly1305 密钥：`MD5(k) || MD5(MD5(k))`。
pub fn chacha_key(key: &[u8; 16]) -> Result<[u8; 32], LineError> {
    let first = md5(key)?;
    let second = md5(&first)?;
    let mut out = [0u8; 32];
    if let Some(a) = out.get_mut(..16) {
        a.copy_from_slice(&first);
    }
    if let Some(b) = out.get_mut(16..) {
        b.copy_from_slice(&second);
    }
    Ok(out)
}

/// 单块 16 字节 AES-128-ECB，VMess AEAD 的 AuthID 用它。
pub fn aes128_ecb_encrypt(key: &[u8; 16], block: &[u8; 16]) -> Result<[u8; 16], LineError> {
    aes128_ecb(Mode::Encrypt, key, block)
}

pub fn aes128_ecb_decrypt(key: &[u8; 16], block: &[u8; 16]) -> Result<[u8; 16], LineError> {
    aes128_ecb(Mode::Decrypt, key, block)
}

fn aes128_ecb(mode: Mode, key: &[u8; 16], block: &[u8; 16]) -> Result<[u8; 16], LineError> {
    let mut crypter = Crypter::new(Cipher::aes_128_ecb(), mode, key, None)
        .map_err(|_| LineError::Protocol("AES 初始化失败"))?;
    crypter.pad(false);
    let mut out = [0u8; 32];
    let n = crypter.update(block, &mut out).map_err(|_| LineError::Protocol("AES 运算失败"))?;
    let rest = crypter
        .finalize(out.get_mut(n..).unwrap_or(&mut []))
        .map_err(|_| LineError::Protocol("AES 结束失败"))?;
    if n + rest != 16 {
        return Err(LineError::Protocol("AES 输出长度不对"));
    }
    out.first_chunk::<16>().copied().ok_or(LineError::Protocol("AES 输出长度不对"))
}

/// VMess AEAD 嵌套 HMAC-SHA256 密钥派生函数（V2Fly VMess AEAD 说明）。
pub fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut keys: Vec<&[u8]> = Vec::with_capacity(1 + path.len());
    keys.push(KDF_BASE);
    keys.extend_from_slice(path);
    nested_hmac(keys.len(), &keys, &[key])
}

pub fn kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let full = kdf(key, path);
    full.first_chunk::<16>().copied().unwrap_or([0; 16])
}

pub fn kdf12(key: &[u8], path: &[&[u8]]) -> [u8; 12] {
    let full = kdf(key, path);
    full.first_chunk::<12>().copied().unwrap_or([0; 12])
}

fn nested_hmac(depth: usize, keys: &[&[u8]], data: &[&[u8]]) -> [u8; 32] {
    if depth == 0 {
        let mut h = Sha256::new();
        for piece in data {
            h.update(piece);
        }
        return h.finish();
    }
    let layer_key = keys.get(depth - 1).copied().unwrap_or(&[]);
    let mut block = [0u8; HMAC_BLOCK];
    if layer_key.len() > HMAC_BLOCK {
        let hashed = nested_hmac(depth - 1, keys, &[layer_key]);
        if let Some(dst) = block.get_mut(..32) {
            dst.copy_from_slice(&hashed);
        }
    } else if let Some(dst) = block.get_mut(..layer_key.len()) {
        dst.copy_from_slice(layer_key);
    }
    let mut ipad = [0x36u8; HMAC_BLOCK];
    let mut opad = [0x5cu8; HMAC_BLOCK];
    for i in 0..HMAC_BLOCK {
        if let (Some(ip), Some(op), Some(&kb)) = (ipad.get_mut(i), opad.get_mut(i), block.get(i)) {
            *ip ^= kb;
            *op ^= kb;
        }
    }
    let mut inner_in: Vec<&[u8]> = Vec::with_capacity(1 + data.len());
    inner_in.push(&ipad);
    inner_in.extend_from_slice(data);
    let inner = nested_hmac(depth - 1, keys, &inner_in);
    nested_hmac(depth - 1, keys, &[&opad, &inner])
}

/// IEEE 802.3 CRC-32（多项式 `0xedb88320`），用于校验 VMess AEAD AuthID。
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// 32 位 FNV-1a 校验和（初值 `0x811c9dc5`，质数 `0x01000193`），用于 VMess 明文请求头末尾。
pub fn fnv1a32(data: &[u8]) -> u32 {
    let mut h = 0x811c_9dc5u32;
    for &b in data {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// FIPS 202 第 6.2 节 SHAKE128 可扩展输出函数，供 VMess 块长度遮盖和全局填充使用。
pub struct Shake128 {
    state: [u64; 25],
    /// 已从当前置换块挤出多少字节（`0..168`）。
    pos: usize,
}

/// SHAKE128 速率：1344 位 = 168 字节（FIPS 202 表 4）。
const SHAKE128_RATE: usize = 168;

impl Shake128 {
    /// 吸收种子并完成补位，准备好不断挤出伪随机字节。
    pub fn new(seed: &[u8]) -> Self {
        let mut state = [0u64; 25];
        let mut offset = 0;
        for &b in seed {
            xor_byte(&mut state, offset, b);
            offset += 1;
            if offset == SHAKE128_RATE {
                keccak_f1600(&mut state);
                offset = 0;
            }
        }
        // SHAKE 域分隔符 0x1f 与末位 0x80（FIPS 202 第 6.2 节）。
        xor_byte(&mut state, offset, 0x1f);
        xor_byte(&mut state, SHAKE128_RATE - 1, 0x80);
        keccak_f1600(&mut state);
        Self { state, pos: 0 }
    }

    pub fn next_u16(&mut self) -> u16 {
        let a = self.next_byte();
        let b = self.next_byte();
        u16::from_be_bytes([a, b])
    }

    /// 全局填充长度：取两字节模 64（V2Fly `ShakeSizeParser::NextPaddingLen`）。
    pub fn next_padding(&mut self) -> usize {
        usize::from(self.next_u16() % 64)
    }

    fn next_byte(&mut self) -> u8 {
        if self.pos >= SHAKE128_RATE {
            keccak_f1600(&mut self.state);
            self.pos = 0;
        }
        let lane = self.state.get(self.pos / 8).copied().unwrap_or(0);
        let shift = (self.pos % 8) * 8;
        self.pos += 1;
        (lane >> shift) as u8
    }
}

fn xor_byte(state: &mut [u64; 25], idx: usize, byte: u8) {
    if let Some(lane) = state.get_mut(idx / 8) {
        *lane ^= u64::from(byte) << ((idx % 8) * 8);
    }
}

/// Keccak-f[1600] 置换（FIPS 202 第 3.3 节，24 轮）。
fn keccak_f1600(a: &mut [u64; 25]) {
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001,
        0x0000_0000_0000_8082,
        0x8000_0000_0000_808a,
        0x8000_0000_8000_8000,
        0x0000_0000_0000_808b,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8009,
        0x0000_0000_0000_008a,
        0x0000_0000_0000_0088,
        0x0000_0000_8000_8009,
        0x0000_0000_8000_000a,
        0x0000_0000_8000_808b,
        0x8000_0000_0000_008b,
        0x8000_0000_0000_8089,
        0x8000_0000_0000_8003,
        0x8000_0000_0000_8002,
        0x8000_0000_0000_0080,
        0x0000_0000_0000_800a,
        0x8000_0000_8000_000a,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8080,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8008,
    ];
    const RHO: [u32; 25] = [
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56,
        14,
    ];
    const PI: [usize; 25] =
        [0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4];
    for rc in RC {
        let get = |arr: &[u64], i: usize| arr.get(i).copied().unwrap_or(0);
        let mut c = [0u64; 5];
        for (x, slot) in c.iter_mut().enumerate() {
            *slot = get(a, x) ^ get(a, x + 5) ^ get(a, x + 10) ^ get(a, x + 15) ^ get(a, x + 20);
        }
        for x in 0..5 {
            let d = get(&c, (x + 4) % 5) ^ get(&c, (x + 1) % 5).rotate_left(1);
            for y in 0..5 {
                if let Some(slot) = a.get_mut(x + y * 5) {
                    *slot ^= d;
                }
            }
        }
        let mut b = [0u64; 25];
        for i in 0..25 {
            if let (Some(&pi), Some(&rho)) = (PI.get(i), RHO.get(i))
                && let Some(slot) = b.get_mut(pi)
            {
                *slot = get(a, i).rotate_left(rho);
            }
        }
        for y in 0..5 {
            let row = y * 5;
            for x in 0..5 {
                if let Some(slot) = a.get_mut(row + x) {
                    *slot = get(&b, row + x)
                        ^ ((!get(&b, row + (x + 1) % 5)) & get(&b, row + (x + 2) % 5));
                }
            }
        }
        if let Some(slot) = a.first_mut() {
            *slot ^= rc;
        }
    }
}
