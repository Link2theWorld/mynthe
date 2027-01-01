//! 网络变化防抖与休眠唤醒检测（三个系统共用同一份）。
//!
//! 管：把系统连续上报的变化事件攒成一次通知（安静 300 毫秒后响，一直不安静最多攒 2 秒），
//! 以及定时对比“墙上时间”和“单调时间”差值，差了 5 秒以上判定电脑睡醒过。
//! 不管：各系统的原始事件监听（在 `net/{mac,linux,windows}.rs`）。

use std::future::Future;
use std::time::{Duration, SystemTime};

use tokio::time::Instant;

/// 变化停下来这么久再响一次。
pub(crate) const QUIET: Duration = Duration::from_millis(300);
/// 一直不断来变化时，最多攒这么久也要响一次。
pub(crate) const MAX_BATCH: Duration = Duration::from_secs(2);
/// 检查“墙上时间”和“单调时间”是否脱节的间隔。
pub(crate) const WAKE_POLL: Duration = Duration::from_secs(2);
/// 两种时钟走得差了这么多就算电脑睡过一觉。
pub(crate) const WAKE_DRIFT: Duration = Duration::from_secs(5);

/// 平台底层事件源：每次有网络变化消息就完成一次 `recv`。
pub(crate) trait EventSource {
    fn recv(&mut self) -> impl Future<Output = ()> + Send;
}

/// 防抖加睡醒检测驱动。时间来源可替换，方便用假时间测试。
pub(crate) struct Driver<W = fn() -> SystemTime> {
    wall: W,
    last_mono: Instant,
    last_wall: SystemTime,
}

impl Driver<fn() -> SystemTime> {
    pub(crate) fn system() -> Self {
        Self::with_wall(SystemTime::now)
    }
}

impl<W: FnMut() -> SystemTime> Driver<W> {
    pub(crate) fn with_wall(mut wall: W) -> Self {
        let last_wall = wall();
        Self { wall, last_mono: Instant::now(), last_wall }
    }

    /// 等到下一次合并后的变化（系统事件或睡醒）。返回真表示睡过一觉。
    pub(crate) async fn changed<S: EventSource>(&mut self, source: &mut S) -> bool {
        let mut slept = self.check_wake();
        let mut triggered = slept;
        while !triggered {
            tokio::select! {
                () = source.recv() => triggered = true,
                () = tokio::time::sleep(WAKE_POLL) => {
                    slept = self.check_wake();
                    triggered = slept;
                }
            }
        }
        // 睡醒时网卡往往先报变化，攒到一半才看得出睡过。
        self.debounce(source).await || slept
    }

    async fn debounce<S: EventSource>(&mut self, source: &mut S) -> bool {
        let first = Instant::now();
        let max_deadline = first + MAX_BATCH;
        let mut quiet_deadline = (first + QUIET).min(max_deadline);

        loop {
            tokio::select! {
                // `biased` 保证到达截止时刻立刻返回，不会被连续涌入的事件饿死。
                biased;
                () = tokio::time::sleep_until(quiet_deadline) => {
                    return self.check_wake();
                }
                () = source.recv() => {
                    let now = Instant::now();
                    if now >= max_deadline {
                        return self.check_wake();
                    }
                    quiet_deadline = (now + QUIET).min(max_deadline);
                }
            }
        }
    }

    fn check_wake(&mut self) -> bool {
        let now_mono = Instant::now();
        let now_wall = (self.wall)();
        let mono_delta = now_mono.saturating_duration_since(self.last_mono);
        let drift = match now_wall.duration_since(self.last_wall) {
            Ok(wall_delta) => wall_delta.abs_diff(mono_delta),
            Err(err) => err.duration().saturating_add(mono_delta),
        };
        self.last_mono = now_mono;
        self.last_wall = now_wall;
        drift >= WAKE_DRIFT
    }
}
