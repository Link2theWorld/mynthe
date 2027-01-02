//! 登录：连上以后装成一次 HTTP/3 请求，`POST https://hysteria/auth`，密码放在请求头里。
//!
//! 回应里只有状态码和两项设置有用，别的读过去就算。

use model::Secret;
use three::qpack::Field;
use three::{Client, abandon};

use super::wire::padding;
use crate::LineError;

/// 协议说明规定的“登录成功”。
const WELCOME: u16 = 233;

/// 服务器最多肯收多快（字节每秒）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Limit {
    /// 零是不限。
    Bytes(u64),
    /// 它也不知道，让我们自己摸索。
    Unknown,
}

#[derive(Debug, PartialEq)]
pub struct Answer {
    pub datagrams: bool,
    pub limit: Limit,
}

/// 登录。`down` 是我们的下行带宽（字节每秒，零是不知道）。
pub async fn login(client: &Client, password: &Secret, down: u64) -> Result<Answer, LineError> {
    let (padding, down) = (padding(256, 2048)?, down.to_string());
    let head: [(&str, &[u8]); 7] = [
        (":method", b"POST"),
        (":scheme", b"https"),
        (":path", b"/auth"),
        (":authority", b"hysteria"),
        ("hysteria-auth", password.reveal().as_bytes()),
        ("hysteria-cc-rx", down.as_bytes()),
        ("hysteria-padding", &padding),
    ];
    let (mut send, mut frames) = client.call(&head).await?;
    let _ = send.finish();
    let (status, fields) = frames.head().await?;
    frames.cancel();
    abandon(&mut send);
    // 密码不对时，服务器会装成普通网站，回别的状态码。
    if status != WELCOME {
        return Err(LineError::Auth);
    }
    answer(&fields).ok_or(LineError::Protocol("登录的回应读不懂"))
}

fn answer(fields: &[Field]) -> Option<Answer> {
    let mut out = Answer { datagrams: false, limit: Limit::Bytes(0) };
    for (name, value) in fields {
        match &**name {
            b"hysteria-udp" => out.datagrams = **value == *b"true",
            b"hysteria-cc-rx" if **value == *b"auto" => out.limit = Limit::Unknown,
            b"hysteria-cc-rx" => {
                out.limit = Limit::Bytes(std::str::from_utf8(value).ok()?.parse().ok()?);
            }
            _ => {}
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_answers() {
        let read = |fields: &[(&str, &str)]| {
            let fields = fields.iter().map(|(n, v)| (n.as_bytes().into(), v.as_bytes().into()));
            answer(&fields.collect::<Vec<_>>())
        };
        let all = [("hysteria-udp", "true"), ("hysteria-cc-rx", "auto"), ("date", "x")];
        assert_eq!(read(&all), Some(Answer { datagrams: true, limit: Limit::Unknown }));
        let some = [("hysteria-udp", "false"), ("hysteria-cc-rx", "25000000")];
        let want = Answer { datagrams: false, limit: Limit::Bytes(25_000_000) };
        assert_eq!(read(&some), Some(want));
        assert_eq!(read(&[]), Some(Answer { datagrams: false, limit: Limit::Bytes(0) }));
        assert_eq!(read(&[("hysteria-cc-rx", "快")]), None);
    }
}
