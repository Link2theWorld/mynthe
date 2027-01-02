//! 解 age 加密过的订阅（格式见 C2SP 的 age v1）。
//!
//! 管：文字和原样两种包装、X25519 钥匙、口令。
//! 不管：加密；抗量子的钥匙。

use boring::aead::{AeadCtx, Algorithm};
use boring::hash::{MessageDigest, hmac_sha256};
use boring::hkdf::HkdfSuite;
use hello::tls13::share::X25519Key;
use zeroize::Zeroizing;

const ARMOR: &str = "-----BEGIN AGE ENCRYPTED FILE-----";
const ARMOR_END: &str = "-----END AGE ENCRYPTED FILE-----";
const INTRO: &[u8] = b"age-encryption.org/v1\n";
const X25519_LABEL: &[u8] = b"age-encryption.org/v1/X25519";
const SCRYPT_LABEL: &[u8] = b"age-encryption.org/v1/scrypt";
/// 正文一段多长，后面跟 16 字节核对码。
const CHUNK: usize = 64 << 10;
const TAG: usize = 16;
/// 口令每次要算多久是加密的人定的：2 的这么多次方。18 要用 256 MB 内存，再大就不算了。
const MOST_WORK: u32 = 18;
/// 开头那几行最长多少，收件人最多几个。
const MOST_HEAD: usize = 1 << 20;
const MOST_STANZAS: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AgeError {
    #[error("加密的内容坏了，或者不完整")]
    Damaged,
    #[error("钥匙或口令不对，解不开")]
    WrongKey,
    #[error("没有给钥匙或口令")]
    NoKey,
    #[error("这种钥匙还不支持")]
    KeyKind,
    #[error("这份内容的口令要算太久，不算了")]
    TooHard,
}

impl AgeError {
    pub fn code(self) -> &'static str {
        match self {
            Self::Damaged => "encrypted_damaged",
            Self::WrongKey => "encrypted_wrong_key",
            Self::NoKey => "encrypted_no_key",
            Self::KeyKind => "encrypted_key_unsupported",
            Self::TooHard => "encrypted_too_hard",
        }
    }
}

type Secret<const N: usize> = Zeroizing<[u8; N]>;

/// 是不是 age 加密过的。
pub fn is_sealed(data: &[u8]) -> bool {
    let data = data.trim_ascii_start();
    data.starts_with(ARMOR.as_bytes()) || data.starts_with(b"age-encryption.org/")
}

/// 解开。`key` 是钥匙文件的内容（`AGE-SECRET-KEY-1…`，可以有好几行）或者口令。
pub fn open(data: &[u8], key: &str) -> Result<Zeroizing<Vec<u8>>, AgeError> {
    let unwrapped;
    let data = if data.trim_ascii_start().starts_with(ARMOR.as_bytes()) {
        unwrapped = unarmor(data).ok_or(AgeError::Damaged)?;
        &unwrapped
    } else {
        data
    };
    let head = Head::read(data).ok_or(AgeError::Damaged)?;
    let file_key = find_key(&head, key)?;
    let header_key = derive(&*file_key, &[], b"header")?;
    let mac = hmac_sha256(&*header_key, head.signed).map_err(|_| AgeError::Damaged)?;
    if !boring::memcmp::eq(&mac, &head.mac) {
        return Err(AgeError::Damaged);
    }
    body(&*file_key, head.body)
}

fn unarmor(data: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(data).ok()?.trim();
    let inner = text.strip_prefix(ARMOR)?.strip_suffix(ARMOR_END)?;
    let plain: String = inner.split_ascii_whitespace().collect();
    boring::base64::decode_block(&plain).ok().filter(|_| plain.len().is_multiple_of(4))
}

/// 一个收件人那一段。
struct Stanza<'a> {
    words: Vec<&'a str>,
    body: Vec<u8>,
}

struct Head<'a> {
    stanzas: Vec<Stanza<'a>>,
    /// 核对码管到的部分：从开头到三个短横。
    signed: &'a [u8],
    mac: [u8; 32],
    body: &'a [u8],
}

impl<'a> Head<'a> {
    fn read(data: &'a [u8]) -> Option<Self> {
        let mut rest = data.strip_prefix(INTRO)?;
        let mut line = || -> Option<&'a str> {
            let near = rest.get(..rest.len().min(MOST_HEAD))?;
            let end = near.iter().position(|b| *b == b'\n')?;
            let (line, after) = rest.split_at(end);
            rest = after.get(1..)?;
            std::str::from_utf8(line).ok()
        };
        let mut stanzas: Vec<Stanza<'a>> = Vec::new();
        loop {
            let first = line()?;
            if let Some(mac) = first.strip_prefix("--- ") {
                let used = data.len().checked_sub(rest.len() + 1 + first.len())?;
                let signed = data.get(..used + 3)?;
                let mac = unpadded(mac)?.try_into().ok()?;
                return Some(Self { stanzas, signed, mac, body: rest });
            }
            if stanzas.len() == MOST_STANZAS {
                return None;
            }
            let words: Vec<_> = first.strip_prefix("-> ")?.split(' ').collect();
            let mut text = String::new();
            loop {
                let more = line()?;
                text.push_str(more);
                // 最后一行一定不满 64 个字，正好满了就再跟一个空行。
                match more.len() {
                    64 if text.len() < MOST_HEAD => {}
                    0..64 => break,
                    _ => return None,
                }
            }
            stanzas.push(Stanza { words, body: unpadded(&text)? });
        }
    }
}

/// 不补等号的 base64。
fn unpadded(text: &str) -> Option<Vec<u8>> {
    if text.contains('=') {
        return None;
    }
    let pad = match text.len() % 4 {
        0 => "",
        2 => "==",
        3 => "=",
        _ => return None,
    };
    let mut out = boring::base64::decode_block(&format!("{text}{pad}")).ok()?;
    // 末尾多出来的位必须是零，换一种写法就不认。
    (boring::base64::encode_block(&out).trim_end_matches('=') == text).then(|| {
        out.shrink_to_fit();
        out
    })
}

fn derive(key: &[u8], salt: &[u8], what: &[u8]) -> Result<Secret<32>, AgeError> {
    let hkdf = HkdfSuite::new(MessageDigest::sha256());
    let mut out = Zeroizing::new([0; 32]);
    let first = hkdf.extract(salt, key).map_err(|_| AgeError::Damaged)?;
    hkdf.expand(&first, what, &mut *out).map_err(|_| AgeError::Damaged)?;
    Ok(out)
}

fn aead(key: &[u8]) -> Result<AeadCtx, AgeError> {
    AeadCtx::new_default_tag(&Algorithm::chacha20_poly1305(), key).map_err(|_| AgeError::Damaged)
}

/// 收件人那一段里包着的文件钥匙。
fn unwrap(key: &[u8], sealed: &[u8]) -> Option<Secret<16>> {
    let (text, tag) = sealed.split_last_chunk::<TAG>()?;
    let mut out = Zeroizing::new(<[u8; 16]>::try_from(text).ok()?);
    aead(key).ok()?.open_in_place_mut(&[0; 12], &mut *out, tag, &[]).ok()?;
    Some(out)
}

fn find_key(head: &Head<'_>, key: &str) -> Result<Secret<16>, AgeError> {
    let lines = key.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#'));
    let keys: Vec<_> = lines.filter(|l| l.to_ascii_uppercase().starts_with("AGE-")).collect();
    let by_word = |s: &&Stanza<'_>| s.words.first() == Some(&"scrypt");
    if let Some(stanza) = head.stanzas.iter().find(by_word) {
        // 用口令的只能有这一段，不然别人能借你的口令骗你解开他的东西。
        if head.stanzas.len() != 1 {
            return Err(AgeError::Damaged);
        }
        return match key.trim() {
            "" => Err(AgeError::NoKey),
            word => by_password(stanza, word),
        };
    }
    if key.trim().is_empty() {
        return Err(AgeError::NoKey);
    }
    let mut odd = false;
    for text in keys {
        let Some(own) = identity(text) else {
            odd = true;
            continue;
        };
        for stanza in &head.stanzas {
            if let Some(found) = by_key(stanza, &own) {
                return Ok(found);
            }
        }
    }
    Err(if odd { AgeError::KeyKind } else { AgeError::WrongKey })
}

fn by_key(stanza: &Stanza<'_>, own: &X25519Key) -> Option<Secret<16>> {
    let ["X25519", share] = stanza.words[..] else { return None };
    let share: [u8; 32] = unpadded(share)?.try_into().ok()?;
    let shared = own.agree(&share).ok()?;
    let salt = [share, own.public().ok()?].concat();
    unwrap(&*derive(&shared, &salt, X25519_LABEL).ok()?, &stanza.body)
}

fn by_password(stanza: &Stanza<'_>, word: &str) -> Result<Secret<16>, AgeError> {
    let [_, salt, work] = stanza.words[..] else { return Err(AgeError::Damaged) };
    let salt = unpadded(salt).filter(|s| s.len() == 16).ok_or(AgeError::Damaged)?;
    let work: u32 = match work.as_bytes() {
        [b'1'..=b'9', rest @ ..] if rest.iter().all(u8::is_ascii_digit) => {
            work.parse().map_err(|_| AgeError::TooHard)?
        }
        _ => return Err(AgeError::Damaged),
    };
    if work > MOST_WORK {
        return Err(AgeError::TooHard);
    }
    let salt = [SCRYPT_LABEL, &salt].concat();
    let mut key = Zeroizing::new([0; 32]);
    let (n, memory) = (1u64 << work, (1usize << work) * 1024 + (1 << 20));
    boring::pkcs5::scrypt(word.as_bytes(), &salt, n, 8, 1, memory, &mut *key)
        .map_err(|_| AgeError::TooHard)?;
    unwrap(&*key, &stanza.body).ok_or(AgeError::WrongKey)
}

/// 读 `AGE-SECRET-KEY-1…`（BIP 173 的写法）。
fn identity(text: &str) -> Option<X25519Key> {
    const LETTERS: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    const NAME: &str = "age-secret-key-";
    // 大小写不许混着写。
    if text.chars().any(char::is_lowercase) && text.chars().any(char::is_uppercase) {
        return None;
    }
    let text = Zeroizing::new(text.to_ascii_lowercase());
    let data = text.strip_prefix(NAME)?.strip_prefix('1')?;
    let digits = data.bytes().map(|b| LETTERS.iter().position(|l| *l == b));
    let digits: Option<Vec<u32>> = digits.map(|d| u32::try_from(d?).ok()).collect();
    let digits = Zeroizing::new(digits?);
    let high = NAME.bytes().map(|b| u32::from(b >> 5));
    let low = NAME.bytes().map(|b| u32::from(b & 31));
    let all = high.chain([0]).chain(low).chain(digits.iter().copied());
    let sum = all.fold(1u32, |sum, digit| {
        const STEPS: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
        let top = sum >> 25;
        let next = (sum & 0x01ff_ffff) << 5 ^ digit;
        let taps = STEPS.iter().enumerate().filter(|(at, _)| top >> at & 1 == 1);
        taps.fold(next, |next, (_, step)| next ^ step)
    });
    let body = digits.get(..digits.len().checked_sub(6)?).filter(|_| sum == 1)?;
    let mut raw = Zeroizing::new([0u8; 32]);
    // 52 个字一共 260 位，最后 4 位是补的零。
    if body.len() != 52 || body.last()? & 15 != 0 {
        return None;
    }
    for (at, digit) in body.iter().enumerate() {
        for bit in 0..5 {
            let place = at * 5 + bit;
            if let Some(byte) = raw.get_mut(place / 8) {
                *byte |= u8::try_from(digit >> (4 - bit) & 1).ok()? << (7 - place % 8);
            }
        }
    }
    X25519Key::from_raw(&raw).ok()
}

/// 正文：一段一段地解，每一段都核对过才算。
fn body(file_key: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>, AgeError> {
    let (nonce, mut rest) = data.split_first_chunk::<16>().ok_or(AgeError::Damaged)?;
    let mut aead = aead(&*derive(file_key, nonce, b"payload")?)?;
    let mut out = Zeroizing::new(Vec::with_capacity(rest.len()));
    for count in 0u64.. {
        let (one, after) = rest.split_at(rest.len().min(CHUNK + TAG));
        let last = after.is_empty();
        let (text, tag) = one.split_last_chunk::<TAG>().ok_or(AgeError::Damaged)?;
        // 只有整份都是空的，才许有空的一段。
        if text.is_empty() && count > 0 {
            return Err(AgeError::Damaged);
        }
        let mut nonce = [0; 12];
        nonce[3..11].copy_from_slice(&count.to_be_bytes());
        nonce[11] = u8::from(last);
        let from = out.len();
        out.extend_from_slice(text);
        let room = out.get_mut(from..).unwrap_or_default();
        aead.open_in_place_mut(&nonce, room, tag, &[]).map_err(|_| AgeError::Damaged)?;
        if last {
            break;
        }
        rest = after;
    }
    Ok(out)
}

pub fn fuzz(data: &[u8]) {
    let _ = Head::read(data);
    let _ = unarmor(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = identity(text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 样本是用别人写的现成工具加密的，这把钥匙只给它们用。
    const KEY: &str =
        "# 说明\nAGE-SECRET-KEY-1KS2P88R7UXE8F5WCM9G6LQ4G32LN7APN48CA4H75DXD7G3Z9CF0S9JXHYQ\n";
    const TWO: &[u8] = include_bytes!("age/two.age");
    const WORD: &[u8] = include_bytes!("age/word.age");
    const EMPTY: &[u8] = include_bytes!("age/empty.age");

    #[test]
    fn opens_what_other_tools_sealed() {
        // 两个收件人，还夹着一段看不懂的，要跳过去。
        assert_eq!(**open(TWO, KEY).unwrap(), *b"payload: [a.example]\n");
        assert_eq!(**open(WORD, " correct horse\n").unwrap(), *b"mixed-port: 1\n");
        assert_eq!(**open(EMPTY, KEY).unwrap(), *b"");
        assert!(is_sealed(TWO) && is_sealed(EMPTY) && !is_sealed(b"payload: []"));
    }

    #[test]
    fn says_why_it_cannot_be_opened() {
        assert_eq!(open(TWO, "").unwrap_err(), AgeError::NoKey);
        assert_eq!(open(WORD, "wrong").unwrap_err(), AgeError::WrongKey);
        assert_eq!(open(TWO, "a word").unwrap_err(), AgeError::WrongKey);
        let pq = "AGE-SECRET-KEY-PQ-1QQQQ";
        assert_eq!(open(TWO, pq).unwrap_err(), AgeError::KeyKind);
        // 钥匙抄错一个字。
        assert_eq!(open(TWO, &KEY.replace("S9JX", "S9JQ")).unwrap_err(), AgeError::KeyKind);
    }

    /// 哪里改了一位、少了一截，都要认得出来，不能给出半份。
    #[test]
    fn any_change_is_noticed() {
        for at in 0..EMPTY.len() {
            let mut bad = EMPTY.to_vec();
            bad[at] ^= 1;
            assert!(open(&bad, KEY).is_err(), "{at}");
            assert!(open(&EMPTY[..at], KEY).is_err(), "{at}");
        }
        let plain = unarmor(TWO).unwrap();
        assert!(open(&plain[..plain.len() - 1], KEY).is_err());
        assert!(open(&[&plain[..], b"x"].concat(), KEY).is_err());
    }
}
