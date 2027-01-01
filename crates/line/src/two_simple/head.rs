//! 2Simple 的凭证计算与请求头模板。
//!
//! 管：HMAC-SHA256 令牌计算，按 Chrome 顺序组装 `POST /api/v1/sync` 的固定头和敏感 `cookie`。
//! 不管：证书核对（在 `hello`）、HTTP/2 帧编码（在 `h2_conn`）。

use std::fmt;

use boring::hash::hmac_sha256;
use model::Secret;

use super::hpack::Encoder;
use super::wire::Hello;
use crate::{BuildError, LineError};

/// 2Simple 隧道固定路径（2Simple `cmd/2simple/main.go`）。
pub const TUNNEL_PATH: &str = "/api/v1/sync";

/// 每条线路只算一次的固定请求头，顺序与 Chrome 及原版客户端一致。
pub struct Card {
    authority: Box<str>,
    authorization: Secret,
    user_agent: Box<str>,
    origin: Box<str>,
    referer: Box<str>,
}

/// 调试输出不带域名和密码。
impl fmt::Debug for Card {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Card(<隐去>)")
    }
}

impl Card {
    pub fn new(name: &str, password: &Secret, chrome: &str) -> Result<Self, BuildError> {
        if password.reveal().len() < 16 {
            return Err(BuildError::Field("password"));
        }
        let token = compute_token(password)?;
        let user_agent = crate::h2pool::user_agent_string(chrome).ok_or(BuildError::Settings)?;
        let origin = format!("https://{name}");
        let referer = format!("{origin}/");
        Ok(Self {
            authority: name.into(),
            authorization: Secret::new(format!("Bearer {}", token.reveal())),
            user_agent: user_agent.into(),
            origin: origin.into(),
            referer: referer.into(),
        })
    }

    /// 把一条隧道请求的全部头字段按 Chrome 次序编进 HPACK 块。
    /// 伪头顺序：`:method`、`:authority`、`:scheme`、`:path`。
    pub fn encode_request(
        &self,
        hello: &Hello,
        encoder: &mut Encoder,
        out: &mut Vec<u8>,
    ) -> Result<(), LineError> {
        let cookie = format!("s={}", hello.encode()?);
        let fields: [(&[u8], &[u8], bool); 17] = [
            (b":method", b"POST", false),
            (b":authority", self.authority.as_bytes(), false),
            (b":scheme", b"https", false),
            (b":path", TUNNEL_PATH.as_bytes(), false),
            (b"authorization", self.authorization.reveal().as_bytes(), false),
            (b"content-type", b"application/octet-stream", false),
            (b"user-agent", self.user_agent.as_bytes(), false),
            (b"accept", b"*/*", false),
            (b"origin", self.origin.as_bytes(), false),
            (b"sec-fetch-site", b"same-origin", false),
            (b"sec-fetch-mode", b"cors", false),
            (b"sec-fetch-dest", b"empty", false),
            (b"referer", self.referer.as_bytes(), false),
            (b"accept-encoding", b"gzip, deflate, br, zstd", false),
            (b"accept-language", b"en-US,en;q=0.9", false),
            (b"priority", b"u=1, i", false),
            // 每条隧道都不同，标记为敏感字段，避免塞进动态表。
            (b"cookie", cookie.as_bytes(), true),
        ];
        encoder.encode(fields, out);
        Ok(())
    }
}

/// 用共同密码和固定盐 `"2simple/0"` 算出 64 位小写十六进制令牌。
pub fn compute_token(password: &Secret) -> Result<Secret, BuildError> {
    let mac =
        hmac_sha256(password.reveal().as_bytes(), b"2simple/0").map_err(|_| BuildError::Crypto)?;
    Ok(Secret::new(to_hex(&mac)))
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        if let (Some(&hi), Some(&lo)) = (HEX.get(usize::from(b >> 4)), HEX.get(usize::from(b & 15)))
        {
            out.push(char::from(hi));
            out.push(char::from(lo));
        }
    }
    out
}
