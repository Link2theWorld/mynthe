//! 发多快。
//!
//! 平时用 quinn 自带的 BBR，自己摸索线路有多快。计划里写了上行带宽时照着这个速度发
//!（官方叫 Brutal）：丢了包也不慢下来，还按丢包率多发一点补上，最多多发四分之一。
//!
//! quinn 不许半路换算法，而服务器给的上限要登录以后才知道，所以两种放在一起，由 `rate` 切换。

use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use quinn::congestion::{BbrConfig, Controller, ControllerFactory};
use quinn_proto::RttEstimator;

/// 丢包率看最近几秒的，少于这么多个包时不作数。和官方程序一样。
const SECONDS: usize = 5;
const FEWEST: u64 = 50;
const LOWEST: f64 = 0.8;

/// 每秒发多少字节。零就是用 BBR。
#[derive(Default)]
pub struct Rate(pub Arc<AtomicU64>);

impl ControllerFactory for Rate {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(Pace {
            rate: self.0.clone(),
            bbr: Arc::new(BbrConfig::default()).build(now, mtu),
            mtu: mtu.into(),
            round_trip: Duration::ZERO,
            began: now,
            seen: [Second::default(); SECONDS],
        })
    }
}

struct Pace {
    rate: Arc<AtomicU64>,
    bbr: Box<dyn Controller>,
    mtu: u64,
    round_trip: Duration,
    began: Instant,
    seen: [Second; SECONDS],
}

/// 一秒里送到和丢掉的字节数。
#[derive(Clone, Copy, Default)]
struct Second {
    at: u64,
    arrived: u64,
    lost: u64,
}

impl Pace {
    fn second(&mut self, now: Instant) -> Option<&mut Second> {
        let at = now.saturating_duration_since(self.began).as_secs();
        let slot = self.seen.get_mut(at as usize % SECONDS)?;
        if slot.at != at {
            *slot = Second { at, ..Second::default() };
        }
        Some(slot)
    }

    /// 最近送到了几成，低于八成时按八成算。
    fn arrival(&self) -> f64 {
        let latest = self.seen.iter().map(|s| s.at).max().unwrap_or(0);
        let recent = self.seen.iter().filter(|s| s.at + SECONDS as u64 > latest);
        let (arrived, lost) = recent.fold((0, 0), |(a, l), s| (a + s.arrived, l + s.lost));
        if arrived + lost < FEWEST * self.mtu {
            return 1.0;
        }
        (arrived as f64 / (arrived + lost) as f64).max(LOWEST)
    }
}

impl Controller for Pace {
    fn on_sent(&mut self, now: Instant, bytes: u64, last: u64) {
        self.bbr.on_sent(now, bytes, last);
    }

    fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, idle: bool, rtt: &RttEstimator) {
        self.bbr.on_ack(now, sent, bytes, idle, rtt);
        self.round_trip = rtt.get();
        if let Some(second) = self.second(now) {
            second.arrived += bytes;
        }
    }

    fn on_end_acks(&mut self, now: Instant, in_flight: u64, idle: bool, largest: Option<u64>) {
        self.bbr.on_end_acks(now, in_flight, idle, largest);
    }

    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, lost: u64) {
        self.bbr.on_congestion_event(now, sent, persistent, lost);
        if let Some(second) = self.second(now) {
            second.lost += lost;
        }
    }

    fn on_mtu_update(&mut self, mtu: u16) {
        self.bbr.on_mtu_update(mtu);
        self.mtu = mtu.into();
    }

    /// 路上最多同时有多少字节。一个来回正好发完这么多，速度就是 `rate`；
    /// quinn 自己会把它们匀开了发。
    fn window(&self) -> u64 {
        match self.rate.load(Ordering::Relaxed) {
            0 => self.bbr.window(),
            rate => {
                let window = rate as f64 / self.arrival() * self.round_trip.as_secs_f64();
                (window as u64).max(10 * self.mtu)
            }
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self { rate: self.rate.clone(), bbr: self.bbr.clone_box(), ..*self })
    }

    fn initial_window(&self) -> u64 {
        self.bbr.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_rate_makes_up_for_loss() {
        let (rate, start) = (Rate::default(), Instant::now());
        let shared = rate.0.clone();
        let mut pace = Pace {
            rate: shared.clone(),
            bbr: Arc::new(BbrConfig::default()).build(start, 1200),
            mtu: 1200,
            round_trip: Duration::from_millis(100),
            began: start,
            seen: [Second::default(); SECONDS],
        };
        assert_eq!(pace.window(), pace.bbr.window());
        shared.store(10_000_000, Ordering::Relaxed);
        assert_eq!(pace.window(), 1_000_000);

        let add = |pace: &mut Pace, second, arrived, lost| {
            let slot = pace.second(start + Duration::from_secs(second)).unwrap();
            slot.arrived += arrived;
            slot.lost += lost;
        };
        // 包太少时不作数；丢一成就多发一成多；丢得再多也只当丢两成；五秒以后忘掉。
        add(&mut pace, 0, 100, 900);
        assert_eq!(pace.window(), 1_000_000);
        add(&mut pace, 1, 899_900, 99_100);
        assert_eq!(pace.window(), 1_111_111);
        add(&mut pace, 2, 0, 9_000_000);
        assert_eq!(pace.window(), 1_250_000);
        add(&mut pace, 9, 1_000_000, 0);
        assert_eq!(pace.window(), 1_000_000);
    }
}
