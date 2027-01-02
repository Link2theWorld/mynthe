//! 流量：一共走了多少，和给界面取走的流量账。

use run::{Flow, Moved};

use crate::faces::DIRECT;
use crate::flows::whither;
use crate::host::Host;
use crate::ledger::{Batch, Used};

/// 从哪里算起。界面可以清零，引擎里的数不动。
#[derive(Default)]
pub struct Zero {
    all: Moved,
    lines: Moved,
}

fn minus(a: Moved, b: Moved) -> Moved {
    Moved { up: a.up.saturating_sub(b.up), down: a.down.saturating_sub(b.down) }
}

/// 引擎启动以来的总数。`lines` 是只算走线路的。
fn total(host: &Host, lines: bool) -> Moved {
    let mut sum = Moved::default();
    for (aim, moved) in host.desk.engine().totals() {
        if !lines || matches!(aim, model::Aim::Line(_)) {
            sum.up += moved.up;
            sum.down += moved.down;
        }
    }
    sum
}

impl Host {
    pub fn traffic(&self, lines: bool) -> Moved {
        let zero = self.zero();
        minus(total(self, lines), if lines { zero.lines } else { zero.all })
    }

    pub fn reset_traffic(&self) {
        let now = Zero { all: total(self, false), lines: total(self, true) };
        *self.zero() = now;
    }

    /// 取一批流量账，正在用的连接也算到这一刻。
    /// 第一次取才开始记：用户没开这个功能时一条都不记，开之前走的也不补。
    pub fn take_usage(self: &std::sync::Arc<Self>) -> Batch {
        let live = self.desk.engine().flows();
        if !self.ledger.counting() {
            for flow in &live {
                let _ = flow.bill();
            }
        }
        let weak = std::sync::Arc::downgrade(self);
        self.desk.engine().on_end(Some(std::sync::Arc::new(move |flow: &Flow| {
            if let Some(host) = weak.upgrade() {
                host.bill(flow);
            }
        })));
        // 还没查到是哪个软件的先不记，查到了一起记。
        live.iter().filter(|flow| flow.settled()).for_each(|flow| self.bill(flow));
        self.ledger.take()
    }

    fn bill(&self, flow: &Flow) {
        let moved = flow.bill();
        if moved != Moved::default() {
            self.ledger.add(entry(self, flow, moved));
        }
    }

    pub fn stop_usage(&self) {
        self.desk.engine().on_end(None);
        self.ledger.stop();
    }
}

fn entry(host: &Host, flow: &Flow, Moved { up, down }: Moved) -> Used {
    let (name, address) = whither(flow);
    let chain = host.desk.engine().chain(flow);
    let node = host.now().zip(chain.last());
    let node = node.map_or_else(|| DIRECT.into(), |(now, last)| now.faces.name(last).into());
    Used {
        at: std::time::SystemTime::now(),
        app: flow.program().map(|p| p.name().into()).unwrap_or_default(),
        host: if name.is_empty() { address.into() } else { name.into() },
        node,
        direct: matches!(flow.way, model::Way::Direct),
        up,
        down,
    }
}
