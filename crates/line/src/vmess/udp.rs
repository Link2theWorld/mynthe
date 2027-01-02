//! VMess 的 UDP 数据报通道：每个目标开一条 VMess UDP 命令流，目标数设上限并按最久未用淘汰。
//!
//! 管：按目标维护子流表、限制同时开着的目标个数、汇总收包并在丢掉通道时立刻停掉全部后台收包任务。
//! 不管：单个数据报的加解密（见 `stream.rs` 和 `chunk.rs`）。

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use model::Dest;
use tokio::sync::{Mutex, mpsc, watch};

use super::Vmess;
use super::chunk::MAX_CHUNK_PLAIN;
use super::header::{Command, Side, seal_request};
use super::stream::{VmessUdpReader, VmessUdpWriter, split_udp};
use crate::{BoxFuture, Datagrams, LineError};

/// 一个 UDP 通道里最多同时保留这么多条目标流，超出就淘汰最久没发过包的那条。
const MAX_TARGETS: usize = 64;
/// 汇总收包队列的容量。
const RECV_QUEUE: usize = 256;

pub struct VmessUdp {
    vmess: Arc<Vmess>,
    targets: Arc<Mutex<HashMap<Dest, Target>>>,
    rx: Mutex<mpsc::Receiver<(Dest, Bytes)>>,
    tx: mpsc::Sender<(Dest, Bytes)>,
    stop: watch::Sender<bool>,
    clock: AtomicU64,
}

struct Target {
    writer: Arc<Mutex<VmessUdpWriter>>,
    /// 淘汰该目标时发信号停掉它的读任务。
    cancel: watch::Sender<bool>,
    last_used: u64,
}

impl VmessUdp {
    pub fn new(vmess: Arc<Vmess>) -> Self {
        let (tx, rx) = mpsc::channel(RECV_QUEUE);
        Self {
            vmess,
            targets: Arc::new(Mutex::new(HashMap::new())),
            rx: Mutex::new(rx),
            tx,
            stop: watch::Sender::new(false),
            clock: AtomicU64::new(1),
        }
    }

    async fn get_or_open(&self, to: &Dest) -> Result<Arc<Mutex<VmessUdpWriter>>, LineError> {
        let tick = self.clock.fetch_add(1, Ordering::Relaxed);
        {
            let mut map = self.targets.lock().await;
            if let Some(entry) = map.get_mut(to) {
                entry.last_used = tick;
                return Ok(entry.writer.clone());
            }
        }
        let io = self.vmess.carry.connect().await?;
        let (head, session) = seal_request(
            &self.vmess.cmd_key,
            to,
            Command::Udp,
            self.vmess.cipher,
            self.vmess.padding,
            self.vmess.auth_len,
        )?;
        let (writer, reader) = split_udp(io, head, &session, Side::Client)?;
        let writer = Arc::new(Mutex::new(writer));
        let (cancel_tx, cancel_rx) = watch::channel(false);

        let mut map = self.targets.lock().await;
        if let Some(entry) = map.get_mut(to) {
            entry.last_used = tick;
            return Ok(entry.writer.clone());
        }
        if map.len() >= MAX_TARGETS
            && let Some(oldest) =
                map.iter().min_by_key(|(_, v)| v.last_used).map(|(k, _)| k.clone())
            && let Some(removed) = map.remove(&oldest)
        {
            let _ = removed.cancel.send(true);
        }
        map.insert(
            to.clone(),
            Target { writer: writer.clone(), cancel: cancel_tx, last_used: tick },
        );
        drop(map);

        let dest = to.clone();
        let tx = self.tx.clone();
        let targets = self.targets.clone();
        let mut global_stop = self.stop.subscribe();
        tokio::spawn(async move {
            drive_reader(dest.clone(), reader, tx, &mut global_stop, cancel_rx).await;
            let mut map = targets.lock().await;
            if map.get(&dest).is_some_and(|e| Arc::ptr_eq(&e.writer, &writer)) {
                map.remove(&dest);
            }
        });
        self.targets.lock().await.get(to).map(|e| e.writer.clone()).ok_or(LineError::Closed)
    }
}

async fn drive_reader(
    from: Dest,
    mut reader: VmessUdpReader,
    tx: mpsc::Sender<(Dest, Bytes)>,
    global_stop: &mut watch::Receiver<bool>,
    mut cancel: watch::Receiver<bool>,
) {
    loop {
        let got = tokio::select! {
            biased;
            _ = global_stop.changed() => break,
            _ = cancel.changed() => break,
            res = reader.recv_datagram() => res,
        };
        match got {
            Ok(Some(data)) => {
                if tx.try_send((from.clone(), data)).is_err() && tx.is_closed() {
                    break;
                }
            }
            Ok(None) | Err(_) => break,
        }
    }
}

impl Datagrams for VmessUdp {
    fn send<'a>(&'a self, to: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(async move {
            if data.len() > MAX_CHUNK_PLAIN {
                return Ok(());
            }
            let writer = self.get_or_open(to).await?;
            let res = writer.lock().await.send_datagram(&data).await;
            if res.is_err() {
                let mut map = self.targets.lock().await;
                if let Some(removed) = map.remove(to) {
                    let _ = removed.cancel.send(true);
                }
            }
            res
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<(Dest, Bytes), LineError>> {
        Box::pin(async move { self.rx.lock().await.recv().await.ok_or(LineError::Closed) })
    }
}

impl Drop for VmessUdp {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}
