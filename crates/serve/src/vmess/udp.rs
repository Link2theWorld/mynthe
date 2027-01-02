//! VMess 的普通 UDP：一条流只去一个目标，一个分块就是一个包。

use bytes::Bytes;
use line::parts::vmess::chunk::MAX_CHUNK_PLAIN;
use line::parts::vmess::stream::{VmessUdpReader, VmessUdpWriter};
use line::{BoxFuture, Datagrams, LineError};
use model::Dest;
use tokio::sync::Mutex;

pub(super) struct OneTarget {
    to: Dest,
    write: Mutex<VmessUdpWriter>,
    read: Mutex<VmessUdpReader>,
}

impl OneTarget {
    pub fn new(to: Dest, write: VmessUdpWriter, read: VmessUdpReader) -> Self {
        Self { to, write: Mutex::new(write), read: Mutex::new(read) }
    }
}

impl Datagrams for OneTarget {
    fn send<'a>(&'a self, _from: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(async move {
            // 空的分块是“说完了”的意思，空包发不了；太大的也装不下。
            if data.is_empty() || data.len() > MAX_CHUNK_PLAIN {
                return Ok(());
            }
            self.write.lock().await.send_datagram(&data).await
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<(Dest, Bytes), LineError>> {
        Box::pin(async move {
            let data = self.read.lock().await.recv_datagram().await?.ok_or(LineError::Closed)?;
            Ok((self.to.clone(), data))
        })
    }
}
