//! 各种协议。
//!
//! 管：把“我要连某个目标”变成某种协议的报文，发给那台服务器。
//! 不管：选哪条线路、往哪里拨号、统计流量（那些在 `run`）。
//!
//! 对上只有两个动作：开一条连接（`Line::open`）、开一个数据报通道（`Line::datagrams`）。
//! 每种协议一个文件夹。去掉一种协议：删掉它的文件夹，再删掉下面 `mod` 和 `KINDS` 里的两行。

pub mod burst;
mod carry;
mod error;
mod h2pool;
mod hy2;
mod naive;
mod proxy;
mod pulse;
mod quic;
mod shell;
mod single;
mod ss;
#[cfg(test)]
mod testing;
mod through;
mod traits;
mod trojan;
mod two_simple;
mod vless;
mod vmess;
mod wireguard;

pub use hello::Fuzz;

pub use carry::{Carry, FUZZ as CARRY_FUZZ};
pub use error::{BuildError, LineError};
pub use pool::{BoxFuture, Duplex, Stream, Wire};
pub use through::{Front, Through, UdpWire};
/// 这条连接哪个方向只剩套接字里的原样字节。不是这里的连接就是空的。
pub fn bare(conn: &dyn std::any::Any) -> Option<pool::Bare<'_>> {
    Some(conn.downcast_ref::<vless::VlessStream>()?.bare())
}

pub use stack::{Ask, Pong};
pub use traits::{Backlog, Datagrams, Dial, Families, Line, Parts};

/// 服务端共用的协议报文与组件，和客户端同一份代码，只露不改。
pub mod parts {
    pub mod vless {
        pub use crate::vless::{header, vision};
    }
    pub mod h2 {
        pub use crate::h2pool::base64;
        pub use crate::shell::Above;
    }
    pub mod hy2 {
        pub use crate::hy2::{cover, pace, wire};
    }
    pub mod naive {
        pub use crate::naive::padding;
    }
    pub mod ss {
        pub use crate::ss::{addr, crypto, frame, packet};
    }
    pub mod trojan {
        pub use crate::trojan::wire;
    }
    pub mod two_simple {
        pub use crate::two_simple::{head, lanes, pump, rhythm, stripe, stripe_tx, tunnel, wire};
    }
    pub mod wireguard {
        pub use crate::wireguard::config::{DEFAULT_MTU, MIN_MTU, WipeKey, decode_base64_32};
    }
    pub mod vmess {
        pub use crate::vmess::{chunk, crypto, header, stream};
    }
}

/// 一种协议的登记卡。
pub struct Kind {
    /// 计划文件里 `kind` 写的名字。
    pub name: &'static str,
    pub build: fn(Parts) -> Result<std::sync::Arc<dyn Line>, BuildError>,
    /// 乱数据测试的入口。
    pub fuzz: &'static [Fuzz],
}

pub const KINDS: &[Kind] = &[
    hy2::KIND,
    naive::KIND,
    proxy::HTTP,
    proxy::SOCKS5,
    ss::KIND,
    trojan::KIND,
    two_simple::KIND,
    vless::KIND,
    vmess::KIND,
    wireguard::KIND,
];

pub fn build(parts: Parts) -> Result<std::sync::Arc<dyn Line>, BuildError> {
    let kind = KINDS.iter().find(|k| *k.name == *parts.kind).ok_or(BuildError::UnknownKind)?;
    (kind.build)(parts)
}
