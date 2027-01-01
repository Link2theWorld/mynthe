//! 连接的共同约定：线路、本机口子、域名解析之间传来传去的都是这一种。

use std::any::Any;
use std::future::Future;
use std::pin::Pin;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// 能读能写的一条连接。
///
/// 除了标准的读写约定，还有两条：
/// 1. 等不到数据（`Pending`）时不许攥着缓冲。
/// 2. 协议可以把自己的请求头攒着，和第一批数据一起发。`run` 保证开好以后很快会调用一次
///    `poll_write` 或 `poll_flush`；收到 `poll_flush` 时即使还没有数据，也必须把请求头发出去。
pub trait Duplex: AsyncRead + AsyncWrite + Send + Unpin {
    /// 认出里面是哪一种。两头都只是搬原样字节的套接字时，`run` 有更省的搬法。
    fn as_any(&self) -> &dyn Any;
}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> Duplex for T {
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// 一条连接现在哪个方向是套接字里的原样字节：攒着的都交出去了，中间不再加密、不再拆包。
/// 一旦是了就一直是。
#[derive(Default, Clone, Copy)]
pub struct Bare<'a> {
    pub read: Option<&'a TcpStream>,
    pub write: Option<&'a TcpStream>,
}

pub type Stream = Box<dyn Duplex>;
