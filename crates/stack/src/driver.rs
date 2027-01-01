//! 驱动网络栈的单后台事件循环：批收、批发、命令处理与统一睡眠定时。
//!
//! 管：把 `Packets` 批收批发的异步 I/O 接到纯同步的 `Engine` 上；最后一份 `Stack` 丢掉后立刻退出。
//! 不管：协议逻辑与连接状态表（在 `engine`）。

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use bytes::BytesMut;
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::Packets;
use crate::engine::{BATCH_LIMIT, Command, Engine};
use crate::stream::{ConnId, WakeHub};

pub struct Driver {
    engine: Engine,
    packets: Arc<dyn Packets>,
    hub: Arc<WakeHub>,
    cmds: Arc<Mutex<VecDeque<Command>>>,
    shutdown: Arc<AtomicBool>,
    woken: Vec<ConnId>,
}

impl Driver {
    pub fn new(
        engine: Engine,
        packets: Arc<dyn Packets>,
        hub: Arc<WakeHub>,
        cmds: Arc<Mutex<VecDeque<Command>>>,
        shutdown: Arc<AtomicBool>,
    ) -> Self {
        Self { engine, packets, hub, cmds, shutdown, woken: Vec::with_capacity(64) }
    }

    pub async fn run(mut self) {
        let (rx_tx, mut rx_rx) = mpsc::channel::<Vec<BytesMut>>(8);
        let packets_rx = Arc::clone(&self.packets);
        // 单独一小段收包泵保证 `Packets::recv` 不会被 `select!` 中途取消，退出时随守卫终止。
        let pump = tokio::spawn(async move {
            loop {
                let mut batch = Vec::with_capacity(BATCH_LIMIT);
                if packets_rx.recv(&mut batch).await.is_err() {
                    break;
                }
                if !batch.is_empty() && rx_tx.send(batch).await.is_err() {
                    break;
                }
            }
        });
        let _guard = AbortOnDrop(pump.abort_handle());

        loop {
            if self.shutdown.load(Ordering::Acquire) {
                break;
            }
            let now = Instant::now();
            self.drain_commands_and_wakes(now);
            self.engine.fire_timers(now);
            self.flush_tx().await;
            if !self.engine.tx_buf.is_empty() || self.engine.udp.has_pending_tx() {
                continue;
            }
            let deadline = self.engine.next_deadline();
            let sleep = async {
                match deadline {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                maybe_batch = rx_rx.recv() => match maybe_batch {
                    Some(batch) => {
                        let now = Instant::now();
                        self.engine.on_batch(batch, now);
                    }
                    None => break,
                },
                _ = self.hub.notified() => {}
                _ = sleep => {}
            }
        }
        self.engine.shutdown();
    }

    fn drain_commands_and_wakes(&mut self, now: Instant) {
        loop {
            let cmd = self.cmds.lock().unwrap_or_else(PoisonError::into_inner).pop_front();
            let Some(cmd) = cmd else {
                break;
            };
            self.engine.handle_command(cmd, now);
        }
        self.hub.take(&mut self.woken);
        for idx in 0..self.woken.len() {
            if let Some(&id) = self.woken.get(idx) {
                self.engine.wake_conn(id, now);
            }
        }
        self.woken.clear();
    }

    async fn flush_tx(&mut self) {
        let cap = BATCH_LIMIT.max(self.engine.tx_buf.len());
        self.engine.udp.drain_tx(&mut self.engine.tx_buf, cap);
        if self.engine.tx_buf.is_empty() {
            return;
        }
        let _ = self.packets.send(&mut self.engine.tx_buf).await;
        self.engine.tx_buf.clear();
    }
}

struct AbortOnDrop(tokio::task::AbortHandle);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}
