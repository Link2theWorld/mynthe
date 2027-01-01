//! Shadowsocks UDP 客户端通道（实现 `Datagrams`）。
//!
//! 管：收发、空闲时不攥着 `pool::Buf`、每包最多复制一次、忽略来源不对或解不开的杂包。
//! 不管：UDP 报文编解码与滑动窗口逻辑（在 `packet`）。

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use model::Dest;
use pool::Buf;
use tokio::sync::Mutex;

use super::Clock;
use super::crypto::{Keys, SaltFilter};
use super::packet::{UdpRecv, UdpSend};
use crate::{BoxFuture, Datagrams, LineError, UdpWire};

/// 单个 UDP 数据报允许的最大明文长度（给头、填充、认证标签留足余量）。
const MAX_UDP_PAYLOAD: usize = 64_500;

pub struct SsDatagrams {
    wire: UdpWire,
    clock: Clock,
    /// 当前客户端会话编号，收发两端各持一把锁互不阻塞，只靠这里同步会话切换。
    client_sid: AtomicU64,
    send: Mutex<UdpSend>,
    recv: Mutex<UdpRecv>,
}

impl SsDatagrams {
    pub fn new(
        wire: UdpWire,
        keys: Arc<Keys>,
        salts: Arc<SaltFilter>,
        clock: Clock,
    ) -> Result<Self, LineError> {
        let send = UdpSend::new(keys.clone()).map_err(|_| LineError::Protocol("UDP 初始化失败"))?;
        let sid = u64::from_be_bytes(send.client_session_id());
        let recv = UdpRecv::new(keys, salts).map_err(|_| LineError::Protocol("UDP 初始化失败"))?;
        Ok(Self {
            wire,
            clock,
            client_sid: AtomicU64::new(sid),
            send: Mutex::new(send),
            recv: Mutex::new(recv),
        })
    }
}

impl Datagrams for SsDatagrams {
    fn send<'a>(&'a self, to: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(async move {
            if data.len() > MAX_UDP_PAYLOAD {
                return Ok(());
            }
            let mut sender = self.send.lock().await;
            let now = self.clock.now();
            // 先等口子可写，再借缓冲；发完立刻归还，不跨 await 攥着缓冲。
            loop {
                self.wire.writable().await.map_err(|_| LineError::Closed)?;
                let mut buf = Buf::large();
                let Ok(len) = sender.encode(to, &data, now, &mut buf) else {
                    return Ok(());
                };
                self.client_sid
                    .store(u64::from_be_bytes(sender.client_session_id()), Ordering::Release);
                let packet = buf.get(..len).unwrap_or(&[]);
                match self.wire.try_send(packet) {
                    Ok(()) => return Ok(()),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    // 普通 UDP 语义：单包发不出去（如超 MTU）丢掉，不算整条线路断。
                    Err(_) => return Ok(()),
                }
            }
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<(Dest, Bytes), LineError>> {
        Box::pin(async move {
            let mut receiver = self.recv.lock().await;
            loop {
                // 等数据到来时不持任何缓冲。
                self.wire.readable().await.map_err(|_| LineError::Closed)?;
                let mut buf = Buf::large();
                let n = match self.wire.try_recv(&mut buf) {
                    Ok(got) => got,
                    // 服务器重启时端口关过，Windows 会从这里报“被重置”，不影响继续收。
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::ConnectionReset
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => return Err(LineError::Closed),
                };
                let expected_sid = self.client_sid.load(Ordering::Acquire).to_be_bytes();
                let now = self.clock.now();
                let Some(pkt) = buf.get_mut(..n) else { continue };
                let Ok((dest, range)) = receiver.decode(expected_sid, now, pkt) else {
                    continue;
                };
                // 唯一一次用户态复制：把就地解出的明文切片紧缩放进 Bytes，随即归还 pool::Buf。
                let payload = Bytes::copy_from_slice(buf.get(range).unwrap_or(&[]));
                return Ok((dest, payload));
            }
        })
    }
}

const _: fn(Arc<SsDatagrams>) -> Arc<dyn Datagrams> = |x| x;
