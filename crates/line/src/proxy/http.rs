//! HTTP 代理：每条连接发一个 `CONNECT`（RFC 9110 第 9.3.6 节）。不能传数据报。

use std::sync::Arc;

use bytes::Bytes;
use model::{Dest, Secret};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{Ahead, Login, read};
use crate::carry::{Carry, check_headers, parse_response};
use crate::h2pool::{base64, user_agent_string};
use crate::{BoxFuture, BuildError, Line, LineError, Parts, Stream};

struct Http {
    carry: Carry,
    /// 每个请求都一样的那几行，里面有密码。
    lines: Secret,
}

pub fn build(mut parts: Parts) -> Result<Arc<dyn Line>, BuildError> {
    // 这里说的是 HTTP/1.1。让服务器挑的话，它可能挑 HTTP/2。
    let tls = parts.settings.get_mut("secure").and_then(|s| s.get_mut("tls"));
    if let Some(tls) = tls.and_then(toml::Value::as_table_mut) {
        tls.insert("alpn".into(), vec!["http/1.1"].into());
    }
    let agent = user_agent_string(&parts.hello.shape.version).ok_or(BuildError::Settings)?;
    let (carry, login, settings) = read(parts)?;
    check_headers(&settings.headers)?;
    // 这几样由我们写。
    let ours = ["host", "proxy-authorization", "content-length", "transfer-encoding"];
    let has = |name: &str| settings.headers.keys().any(|k| k.eq_ignore_ascii_case(name));
    let mut lines = String::from("Proxy-Connection: keep-alive\r\n");
    if !has("user-agent") {
        lines.push_str(&format!("User-Agent: {agent}\r\n"));
    }
    for (name, value) in &settings.headers {
        if !ours.iter().any(|o| name.eq_ignore_ascii_case(o)) {
            lines.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    if let Some(login) = authorization(&login)? {
        lines.push_str(login.reveal());
    }
    Ok(Arc::new(Http { carry, lines: Secret::new(lines) }))
}

fn authorization(login: &Login) -> Result<Option<Secret>, BuildError> {
    let Some((name, word)) = login else { return Ok(None) };
    // 冒号是账号和密码的分界（RFC 7617）。
    if name.reveal().contains(':') {
        return Err(BuildError::Field("username"));
    }
    let pair = Secret::new(format!("{}:{}", name.reveal(), word.reveal()));
    let text = base64(pair.reveal().as_bytes());
    Ok(Some(Secret::new(format!("Proxy-Authorization: Basic {text}\r\n"))))
}

impl Http {
    async fn connect(&self, dest: &Dest) -> Result<Stream, LineError> {
        let mut io = self.carry.connect().await?;
        let head =
            format!("CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n{}\r\n", self.lines.reveal());
        let head = Secret::new(head);
        let gone = |_| LineError::Closed;
        io.write_all(head.reveal().as_bytes()).await.map_err(gone)?;
        io.flush().await.map_err(gone)?;
        let mut got = Vec::with_capacity(512);
        loop {
            while let Some(answer) = parse_response(&got).map_err(LineError::Protocol)? {
                got.drain(..answer.head_len);
                match answer.code {
                    // 先打个招呼，真的回应在后面。
                    100..200 => {}
                    200..300 if got.is_empty() => return Ok(io),
                    200..300 => return Ok(Box::new(Ahead { first: Bytes::from(got), io })),
                    401 | 407 => return Err(LineError::Auth),
                    403 | 500..600 => return Err(LineError::Target),
                    _ => return Err(LineError::Protocol("代理不肯转")),
                }
            }
            if io.read_buf(&mut got).await.map_err(gone)? == 0 {
                return Err(LineError::Closed);
            }
        }
    }
}

impl Line for Http {
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Box::pin(self.connect(dest))
    }
}
