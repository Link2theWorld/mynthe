//! HTTP/3（RFC 9114）客户端，和它底下那条 QUIC。
//!
//! 管：QUIC 里的 TLS 和证书核对、收发包的口子、请求和回应的头、分帧。
//! 不管：什么时候连、断了怎么换（各用各的），请求的意思。
//!
//! 给这几处用：Hysteria2 和走 QUIC 的 Naive 线路、走 QUIC 的域名服务器。

mod client;
mod path;
pub mod qpack;
#[cfg(test)]
mod tests;
mod tls;
pub mod wire;

use std::io;
use std::sync::Arc;

use hello::HelloError;

pub use client::{Call, Client, Frames, abandon, connect, data_head};
pub use path::{Door, Path, Room, Tunnel};
pub use tls::{Refusal, config};

/// 乱数据测试的入口。
pub const FUZZ: &[hello::Fuzz] = &[("three-head", qpack::fuzz)];

#[derive(Debug, Clone, thiserror::Error)]
pub enum ThreeError {
    #[error("连不上：{0}")]
    Io(Arc<io::Error>),
    #[error(transparent)]
    Hello(#[from] HelloError),
    #[error("等得太久")]
    Timeout,
    #[error("连接断了")]
    Closed,
    #[error("对方的报文不合规矩：{0}")]
    Protocol(&'static str),
}

impl From<io::Error> for ThreeError {
    fn from(e: io::Error) -> Self {
        Self::Io(Arc::new(e))
    }
}
