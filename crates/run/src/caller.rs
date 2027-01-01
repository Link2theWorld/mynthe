//! 来连的程序。定好去向、线路通了才答应它，它看到的成败就是真的。

use std::future::Future;
use std::io;

use bytes::Bytes;
use intake::{Connect, No};
use stack::Knock;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

pub(crate) trait Caller: Send + 'static {
    type Conn: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// 答应它，交出连接，和要先发给目标的内容。
    fn accept(self) -> impl Future<Output = io::Result<(Self::Conn, Bytes)>> + Send;
    fn refuse(self, no: No) -> impl Future<Output = io::Result<()>> + Send;
}

impl Caller for Connect {
    type Conn = TcpStream;

    async fn accept(self) -> io::Result<(TcpStream, Bytes)> {
        Connect::accept(self).await
    }

    async fn refuse(self, no: No) -> io::Result<()> {
        Connect::refuse(self, no).await
    }
}

/// 虚拟网卡上来的。不答应的话，丢掉就是回“拒绝”。
impl Caller for Knock {
    type Conn = pool::Stream;

    async fn accept(self) -> io::Result<(pool::Stream, Bytes)> {
        Ok((Knock::accept(self).await?, Bytes::new()))
    }

    async fn refuse(self, _: No) -> io::Result<()> {
        Ok(())
    }
}

/// 已经答应过的，和它先说的话。不该通的直接断开。
pub(crate) struct Accepted<C>(pub C, pub Bytes);

impl<C: AsyncRead + AsyncWrite + Unpin + Send + 'static> Caller for Accepted<C> {
    type Conn = C;

    async fn accept(self) -> io::Result<(C, Bytes)> {
        Ok((self.0, self.1))
    }

    async fn refuse(self, _: No) -> io::Result<()> {
        Ok(())
    }
}
