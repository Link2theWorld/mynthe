//! 收下本机程序的连接。
//!
//! 管：本机代理端口，SOCKS5 和 HTTP 代理共用一个端口，看头一个字节分辨。
//! 不管：这条连接该往哪里走、怎么发出去（那些在 `run`）。
//! 第 3 步的虚拟网卡也会放在这里。

mod http;
mod socks;

use std::io;
use std::time::Duration;

use bytes::Bytes;
use hello::tls13::handshake::same;
use model::{Dest, User};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::timeout;

pub use socks::{pack, unpack};

/// 本机程序说清楚要连谁，最多给它这么久。
const PATIENCE: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum BadAsk {
    #[error("读不懂程序发来的请求")]
    Garbled,
    #[error("程序要的功能不支持")]
    Unsupported,
    #[error("没有登录，或者密码不对")]
    Login,
    #[error("程序迟迟没有说要连谁")]
    Slow,
    #[error("程序断开了")]
    Gone(#[from] io::Error),
}

/// 本机程序想要什么。
pub enum Ask {
    /// 连到一个目标。
    Connect(Connect),
    /// 要一个收发数据报的口子。
    Datagrams(Associate),
}

/// 一次“连到某个目标”的请求。处理完要回话：`accept` 或 `refuse`。
pub struct Connect {
    pub dest: Dest,
    conn: TcpStream,
    how: How,
}

/// SOCKS5 的 UDP 请求。控制连接断开，口子就要关掉。
pub struct Associate {
    pub conn: TcpStream,
}

enum How {
    Socks,
    /// HTTP 的 `CONNECT`，和程序没等回话就跟着发来的内容。
    Tunnel(Bytes),
    /// 普通的 HTTP 请求，改写过的请求头要先发给目标。
    Plain(Bytes),
}

/// 乱数据测试的入口：收任意字节，不许崩溃。
pub const FUZZ: &[hello::Fuzz] = &[
    ("socks-packet", |data| {
        if let Some((dest, at)) = unpack(data) {
            assert_eq!(unpack(&pack(&dest, &[])).map(|(d, _)| d), Some(dest), "{at}");
        }
    }),
    ("http-head", http::fuzz),
];

/// 为什么没连成，用来挑回话的代号。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum No {
    /// 按规则拒绝。
    Refused,
    /// 线路连不上。
    Failed,
}

/// 来的是谁：用哪种方式连的，登录用的名字（没有要求登录就是空的）。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Guest {
    pub kind: &'static str,
    pub user: Box<str>,
}

/// 名字和密码对不对。对所有用户都比一遍，花的时间不透露是哪一步不对。
pub(crate) fn login(users: &[User], name: &[u8], password: &[u8]) -> Option<Box<str>> {
    let good =
        |u: &&User| same(u.name.as_bytes(), name) & same(u.password.reveal().as_bytes(), password);
    // 用 fold 从头比到尾；找到就停的话，快慢会透露排在第几个。
    let found = users.iter().fold(None, |found, u| if good(&u) { Some(u) } else { found });
    found.map(|u| u.name.clone())
}

/// 听程序说要连谁。`users` 不空就要先登录。
pub async fn greet(conn: TcpStream, users: &[User]) -> Result<(Ask, Guest), BadAsk> {
    let read = async {
        let mut first = [0; 1];
        if conn.peek(&mut first).await? == 0 {
            return Err(BadAsk::Gone(io::ErrorKind::UnexpectedEof.into()));
        }
        match first {
            [socks::VERSION] => socks::greet(conn, users).await,
            [b] if b.is_ascii_uppercase() => http::greet(conn, users).await,
            _ => Err(BadAsk::Garbled),
        }
    };
    timeout(PATIENCE, read).await.unwrap_or(Err(BadAsk::Slow))
}

impl Connect {
    /// 线路通了：回话，交出连接，和要先发给目标的内容。
    pub async fn accept(mut self) -> io::Result<(TcpStream, Bytes)> {
        let first = match self.how {
            How::Socks => {
                self.conn.write_all(&socks::reply(socks::OK)).await?;
                Bytes::new()
            }
            How::Tunnel(early) => {
                self.conn.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?;
                early
            }
            How::Plain(head) => head,
        };
        Ok((self.conn, first))
    }

    pub async fn refuse(mut self, no: No) -> io::Result<()> {
        let answer: &[u8] = match (&self.how, no) {
            (How::Socks, No::Refused) => &socks::reply(socks::NOT_ALLOWED),
            (How::Socks, No::Failed) => &socks::reply(socks::UNREACHABLE),
            (_, No::Refused) => {
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            }
            (_, No::Failed) => {
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            }
        };
        self.conn.write_all(answer).await?;
        self.conn.shutdown().await
    }
}
