//! 从收到的字节里一条条取出 TLS 记录。握手和传数据两个阶段共用。

use pool::Held;

use super::keys::{HEAD, Keys, MAX_CIPHER, kind};
use crate::HelloError;
use crate::wire::Reader;

/// `raw` 开头的一条记录。内容在 `raw.data()[..len]`，用完要连同后面的 `tail` 一起丢掉。
pub struct Record {
    pub kind: u8,
    pub len: usize,
    pub tail: usize,
}

/// 取下一条记录；还没收全就返回 `None`。`keys` 是空的表示还没开始加密。
pub fn next(raw: &mut Held, keys: Option<&mut Keys>) -> Result<Option<Record>, HelloError> {
    let mut r = Reader::new(raw.data());
    let (Some(outer), Some(_version), Some(len)) = (r.u8(), r.u16(), r.u16()) else {
        return Ok(None);
    };
    let len = usize::from(len);
    if len == 0 || len > MAX_CIPHER || !(kind::CHANGE_CIPHER..=kind::DATA).contains(&outer) {
        return Err(HelloError::Peer("不是 TLS 记录"));
    }
    if r.rest().len() < len {
        return Ok(None);
    }
    raw.eat(HEAD);
    match (keys, outer) {
        (Some(keys), kind::DATA) => {
            let body = raw.data_mut().get_mut(..len).unwrap_or(&mut []);
            let (kind, plain) = keys.open(body)?;
            Ok(Some(Record { kind, len: plain, tail: len - plain }))
        }
        // 加密以后，外面还能明着出现的只有这个兼容用的空记录（RFC 8446 第 5 节）。
        (Some(_), kind::CHANGE_CIPHER) | (None, _) => {
            Ok(Some(Record { kind: outer, len, tail: 0 }))
        }
        (Some(_), _) => Err(HelloError::Peer("该加密的没加密")),
    }
}

/// 警告的代号。0 是正常关闭（第 6.1 节）。
pub fn alert(body: &[u8]) -> u8 {
    body.get(1).copied().unwrap_or(u8::MAX)
}
