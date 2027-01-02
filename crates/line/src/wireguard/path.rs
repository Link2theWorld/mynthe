//! 去一个对端的 UDP 口子：自己开的，或者从另一条线路里穿过去的。

use std::io;
use std::net::SocketAddr;

use bytes::BytesMut;
use model::Dest;
use three::Tunnel as _;

use crate::burst::{Bag, Burst};
use crate::{Dial, Through, UdpWire};

/// 去一个对端的 UDP 口子。
pub(super) enum UdpPath {
    Own(Burst, SocketAddr),
    /// 从另一条线路里穿过去。
    Over(Through),
}

impl UdpPath {
    pub async fn open(dial: &dyn Dial, endpoint: &Dest) -> io::Result<Self> {
        let server = dial.locate(endpoint).await?;
        Ok(match dial.udp_wire(&server)? {
            UdpWire::Own(socket, to) => Self::Own(Burst::new(socket)?, to),
            UdpWire::Over(through) => Self::Over(through),
        })
    }

    pub async fn send(&self, packets: &[Vec<u8>]) {
        match self {
            Self::Own(burst, to) => burst.send(*to, packets).await,
            Self::Over(through) => {
                for packet in packets {
                    if through.room().await.is_err() {
                        return;
                    }
                    let _ = through.try_send(packet);
                }
            }
        }
    }

    /// 收一批，一个一个交给 `see`。中途丢下不会丢包。
    pub async fn recv(&self, bag: &mut Bag, mut see: impl FnMut(&mut [u8])) -> io::Result<()> {
        match self {
            Self::Own(burst, _) => {
                burst.recv(bag).await?;
                bag.each(|_, packet| see(packet));
            }
            Self::Over(through) => see(&mut BytesMut::from(through.recv().await?)),
        }
        Ok(())
    }
}
