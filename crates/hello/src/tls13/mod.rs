//! 自己写的 TLS 1.3 客户端，只给 REALITY 用。
//!
//! 为什么不用 boring：REALITY 要改写会话编号、要拿到握手用的私钥、之后还要能脱掉加密层，
//! 这三样 boring 都不给。加密算法本身仍然用 boring 的。

pub mod handshake;
pub mod keys;
pub mod records;
pub mod share;
mod stream;

pub use stream::TlsStream;
