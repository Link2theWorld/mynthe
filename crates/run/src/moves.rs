//! 换网络、重置连接、出口版本通知，以及连接失败类型的归类。
//!
//! 管：`Ways`、`Hub::moved`、`Hub::network_changed`、`Hub::reset_network`、自动组换人检查和失败分类。
//! 不管：单条连接的选路与转发（在 `decide.rs` 和 `hub.rs`）。

use std::collections::HashSet;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use line::LineError;
use model::{LineId, Way, Why};
use tokio::time::sleep;

use crate::flows::Flow;
use crate::hub::{Hub, Trouble};
use crate::setup::Setup;

/// 外部通知换网络时，走旧底层连接的流这么久没有任何回应才断开。
const STALE_CUT: Duration = Duration::from_secs(3);
/// 核心自己的网卡监听和外部 `network_changed` 之间的去重窗口。
pub(crate) const WATCH_DEDUP: Duration = Duration::from_secs(3);

/// 出口状态的版本号：换计划、换网络时两个都加一，选线路或自动组换人时只加 `version`。从 1 开始。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ways {
    pub epoch: u64,
    pub version: u64,
}

impl Hub {
    pub fn bump_epoch(&self) {
        self.ways.send_modify(|w| {
            w.epoch += 1;
            w.version += 1;
        });
    }

    pub fn bump_version(&self) {
        self.ways.send_modify(|w| {
            w.version += 1;
        });
    }

    /// 测速结果更新后检查自动组有没有换人，有就只加 `version`。
    pub fn check_auto(&self, setup: &Arc<Setup>) {
        if self.now.get().is_some_and(|cur| Arc::ptr_eq(&cur, setup)) && setup.groups.sync_auto() {
            self.bump_version();
        }
    }

    /// 网络变过。`real` 为真是换了网卡或者地址，老连接已经不通：能搬过去的搬过去，
    /// 搬不了的马上断开，程序才会立刻重连，不用干等。为假只是电脑睡了一觉，
    /// 老连接可能还通，留着，但新来的都走新连接。
    pub fn moved(&self, real: bool) {
        self.moved_with(real, true);
    }

    pub(crate) fn moved_without_bump(&self, real: bool) {
        self.moved_with(real, false);
    }

    fn moved_with(&self, real: bool, bump: bool) {
        let Some(setup) = self.now.get() else { return };
        if let Some(resolver) = &setup.resolver {
            resolver.clear();
        }
        let stays = notify_lines(&setup);
        self.tools.road.moved(&stays);
        self.pings.moved();
        self.exit.tell_moved();
        if real {
            self.flows
                .live()
                .iter()
                .filter(|f| !stays_across_move(f, &stays))
                .for_each(|f| f.close());
        }
        // 换了网络，哪条线路最快也可能变了。
        self.planned.notify_one();
        if bump {
            self.bump_epoch();
        }
    }

    /// 外部通知“网络变了”：清域名缓存、新连接走新底层、能搬的搬，旧底层连接约 3 秒内无回应才断。
    pub fn network_changed(&self) {
        let Some(setup) = self.now.get() else { return };
        if let Some(resolver) = &setup.resolver {
            resolver.clear();
        }
        let stays = notify_lines(&setup);
        self.tools.road.moved(&stays);
        self.pings.moved();
        self.exit.tell_moved();
        let watch_list: Vec<_> = self
            .flows
            .live()
            .into_iter()
            .filter(|f| !stays_across_move(f, &stays))
            .map(|f| (Arc::downgrade(&f), f.meter.read().down))
            .collect();
        if !watch_list.is_empty()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            let mut stop = self.stop.subscribe();
            rt.spawn(async move {
                tokio::select! {
                    biased;
                    _ = stop.changed() => return,
                    () = sleep(STALE_CUT) => {}
                }
                for (weak, down_before) in watch_list {
                    if let Some(flow) = weak.upgrade()
                        && flow.meter.read().down == down_before
                    {
                        flow.close();
                    }
                }
            });
        }
        self.planned.notify_one();
        self.bump_epoch();
    }

    /// 用户点击“重置连接”：全部连接断开，所有线路底层重建，清域名缓存和解析通道。
    pub fn reset_network(&self) {
        let Some(setup) = self.now.get() else { return };
        if let Some(resolver) = &setup.resolver {
            resolver.clear();
        }
        self.flows.live().iter().for_each(|f| f.close());
        let _ = notify_lines(&setup);
        self.tools.road.moved(&HashSet::new());
        self.exit.tell_moved();
        self.planned.notify_one();
        self.bump_epoch();
    }
}

fn notify_lines(setup: &Setup) -> HashSet<LineId> {
    setup.lines.iter().filter(|(_, e)| e.line.moved()).map(|(id, _)| *id).collect()
}

/// 送到本机程序的和能搬到新网络上的线路连接，换网络时不需要断开。
fn stays_across_move(flow: &Flow, stays: &HashSet<LineId>) -> bool {
    match flow.way {
        Way::Line(id) => stays.contains(&id),
        _ => flow.seen.host.ip().is_some_and(|ip| ip.is_loopback()),
    }
}

/// 把 `Trouble` 归到界面认识的几种失败类型。
pub(crate) fn failure_kind(error: &Trouble) -> &'static str {
    match error {
        Trouble::Refused(Why::NoAddress) => "dns",
        Trouble::Refused(_) => "rejected",
        Trouble::Ask(_) => "protocol",
        Trouble::Direct(io) => io_failure_kind(io),
        Trouble::Relay(io) => {
            if io.kind() == io::ErrorKind::TimedOut {
                "timeout"
            } else {
                "dial"
            }
        }
        Trouble::Line(e) => match e {
            LineError::Timeout | LineError::Hello(hello::HelloError::Timeout) => "timeout",
            LineError::Hello(_) => "tls",
            LineError::Dial(io) => io_failure_kind(io),
            LineError::Protocol(_) | LineError::Auth => "protocol",
            LineError::NoDatagram => "rejected",
            LineError::Target | LineError::Closed => "dial",
        },
    }
}

/// 用户自己能办的那几种，说清楚是哪一种。
pub(crate) fn failure_code(error: &Trouble) -> Option<&'static str> {
    use hello::{CertError, HelloError};
    let Trouble::Line(LineError::Hello(why)) = error else { return None };
    Some(match why {
        HelloError::Cert(CertError::Broken) => "certificate_broken",
        HelloError::Cert(CertError::Expired) => "certificate_expired",
        HelloError::Cert(CertError::WrongName) => "certificate_wrong_name",
        HelloError::Cert(CertError::Untrusted) => "certificate_untrusted",
        HelloError::Cert(CertError::WrongPin) => "certificate_wrong_pin",
        HelloError::Hidden(_) => "ech_key_rejected",
        _ => return None,
    })
}

fn io_failure_kind(io: &io::Error) -> &'static str {
    if io.kind() == io::ErrorKind::TimedOut {
        "timeout"
    } else if io.kind() == io::ErrorKind::NotFound
        || io.get_ref().is_some_and(|r| r.is::<names::NameError>())
    {
        "dns"
    } else {
        "dial"
    }
}
