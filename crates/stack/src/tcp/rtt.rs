//! 一条连接的来回要多久。
//!
//! 管：平滑值、多久没回音算丢（RFC 6298）、最短的来回。

use std::time::Duration;

use tokio::time::Instant;

/// 还没量过来回时，多久没回音算丢（RFC 6298 第 2.1 节）。
const UNKNOWN: Duration = Duration::from_secs(1);
/// 比平时的来回再多等多少才算丢：对方可能攒着确认不马上发。
const PATIENCE: Duration = Duration::from_millis(200);
/// 重发的间隔最长拉到多少。断一阵又通了，最多再等这么久；来回本来就极长的另算。
const LONGEST: Duration = Duration::from_secs(5);
const CRAWL: Duration = Duration::from_secs(15);
/// 最短的来回隔多久重新量。路会变。
const FRESH: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy)]
pub struct Rtt {
    smooth: Option<Duration>,
    swing: Duration,
    /// 这一段和上一段里最短的。
    lows: [Duration; 2],
    since: Option<Instant>,
}

impl Rtt {
    pub const fn new() -> Self {
        Self { smooth: None, swing: Duration::ZERO, lows: [Duration::MAX; 2], since: None }
    }

    pub fn sample(&mut self, took: Duration, now: Instant) {
        match self.smooth {
            None => {
                self.smooth = Some(took);
                self.swing = took / 2;
            }
            Some(smooth) => {
                self.swing = (self.swing * 3 + smooth.abs_diff(took)) / 4;
                self.smooth = Some((smooth * 7 + took) / 8);
            }
        }
        if self.since.is_none_or(|at| now >= at + FRESH) {
            self.since = Some(now);
            self.lows = [took, self.lows[0]];
        }
        self.lows[0] = self.lows[0].min(took);
    }

    pub fn smooth(&self) -> Option<Duration> {
        self.smooth
    }

    /// 最短的来回，没量过是零。
    pub fn low(&self) -> Duration {
        if self.smooth.is_some() { self.lows[0].min(self.lows[1]) } else { Duration::ZERO }
    }

    /// 连着 `again` 次没回音以后，再等多久算丢。
    pub fn lost_after(&self, again: u32) -> Duration {
        let once = self.smooth.map_or(UNKNOWN, |s| s + (self.swing * 4).max(PATIENCE));
        once.saturating_mul(1 << again.min(10)).min(once.clamp(LONGEST, CRAWL))
    }
}
