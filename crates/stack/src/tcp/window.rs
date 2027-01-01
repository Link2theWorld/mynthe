//! 一条连接一次能有多少字节在路上，发多快。
//!
//! 管：开头翻倍地加（RFC 5681，快到顶时按 RFC 9406 收手）、之后按 CUBIC（RFC 9438）加、丢包时退到哪里。
//! 不管：哪些包丢了、什么时候重发（在 `send`）。
//!
//! 无线网和跨洋的路常常没有堵也丢包，一丢就退的话，再宽的路也跑不快。所以看两样：来回有没有变长
//! （路由器里排着队），一圈里丢得多不多。都没有就不退。要退也是退到这条路实际跑得动的量
//! （量过的最快速度 × 最短的来回，即 Westwood 的做法），不是一味打折。

use std::time::Duration;

use tokio::time::Instant;

use super::rtt::Rtt;

/// 刚开始能发几个包（RFC 6928）。
const FIRST: usize = 10;
/// 最多多少。
const MOST: f64 = (8 << 20) as f64;
/// CUBIC 退的时候留下几成、加得多快（RFC 9438 第 4.6、5.1 节）。
const KEEP: f64 = 0.7;
const STEEP: f64 = 0.4;
/// 退的时候最少留几成、最多留几成。
const KEEP_RANGE: (f64, f64) = (0.5, 0.85);
/// 一圈里丢到几分之一，没看到排队也算堵了。
const TOO_MANY: usize = 10;
/// 来回变长多少算快到顶了（RFC 9406 第 4.2 节），和至少看几个。
const RISE: (Duration, Duration) = (Duration::from_millis(4), Duration::from_millis(16));
const ENOUGH: u32 = 8;
/// 快到顶以后再慢慢加几圈。
const EASE_ROUNDS: u8 = 5;
/// 退过以后，隔几圈再试着快点加。
const QUIET: u32 = 8;
/// 量过的最快速度每圈打点折，路变窄了才跟得上。
const FADE: f64 = 0.97;
/// 来回比这还短的是本机和家里，不用匀着发。
const NEAR: Duration = Duration::from_millis(3);

/// 一圈：从发出一个包到它的回音回来。
#[derive(Debug, Clone, Copy)]
struct Round {
    begun: Instant,
    low: Option<Duration>,
    seen: u32,
    lost: usize,
    got: usize,
    /// 这一圈里最多有多少在路上。没用满就不加。
    used: usize,
}

impl Round {
    fn new(begun: Instant, used: usize) -> Self {
        Self { begun, low: None, seen: 0, lost: 0, got: 0, used }
    }
}

#[derive(Debug, Clone, Copy)]
struct Curve {
    since: Instant,
    flat: f64,
    peak: f64,
    /// 普通 TCP 会加到多少，不比它慢。
    plain: f64,
}

pub struct Window {
    size: f64,
    /// 没到这里之前翻倍地加。
    double_until: f64,
    mss: f64,
    peak: f64,
    curve: Option<Curve>,
    round: Round,
    last_low: Option<Duration>,
    easing: Option<(u8, Duration)>,
    /// 每秒送到多少字节，最快的一圈。
    fastest: f64,
    /// 上次退了以后过了几圈。
    quiet: u32,
    /// 这之前发的丢了，已经退过一次。
    settled: u64,
    before_timeout: Option<(f64, f64)>,
}

/// 收到一次确认。
pub struct Gain {
    /// 新送到多少字节。
    pub bytes: usize,
    pub took: Option<Duration>,
    /// 送到的里面最晚的那个是什么时候发的。
    pub sent: Option<Instant>,
}

impl Window {
    pub fn new(mss: usize, now: Instant) -> Self {
        Self {
            size: (FIRST * mss) as f64,
            double_until: f64::INFINITY,
            mss: mss as f64,
            peak: 0.0,
            curve: None,
            round: Round::new(now, 0),
            last_low: None,
            easing: None,
            fastest: 0.0,
            quiet: 0,
            settled: 0,
            before_timeout: None,
        }
    }

    pub fn size(&self) -> usize {
        self.size as usize
    }

    /// 发这么多要占多少时间。`None` 是不用匀着发。
    pub fn pace(&self, bytes: usize, rtt: &Rtt) -> Option<Duration> {
        let smooth = rtt.smooth().filter(|_| rtt.low() > NEAR)?;
        let faster = if self.size < self.double_until { 2.0 } else { 1.25 };
        Some(smooth.mul_f64(bytes as f64 / self.size / faster))
    }

    /// 刚发了一些，现在有这么多在路上。
    pub fn note_used(&mut self, flying: usize) {
        self.round.used = self.round.used.max(flying);
    }

    pub fn gained(&mut self, gain: &Gain, rtt: &Rtt, now: Instant) {
        self.round.got += gain.bytes;
        if let Some(took) = gain.took {
            self.round.low = Some(self.round.low.map_or(took, |low| low.min(took)));
            self.round.seen += 1;
        }
        if gain.bytes == 0 {
            return;
        }
        let (used, bytes) = (self.round.used as f64, gain.bytes as f64);
        if self.size < self.double_until {
            self.look_ahead();
            if used * 2.0 > self.size {
                self.size += if self.easing.is_some() { bytes / 4.0 } else { bytes };
            }
        } else if used + 3.0 * self.mss < self.size {
            self.curve = None;
        } else if self.quiet >= QUIET && !self.queueing(rtt) {
            self.size += bytes / 4.0;
            self.curve = None;
        } else {
            self.climb(bytes, rtt, now);
        }
        self.size = self.size.min(MOST);
        if gain.sent.is_some_and(|sent| sent >= self.round.begun) {
            self.turn(rtt, now);
        }
    }

    /// 转完一圈。
    fn turn(&mut self, rtt: &Rtt, now: Instant) {
        let took = (now - self.round.begun).max(rtt.low()).max(Duration::from_micros(10));
        let speed = self.round.got as f64 / took.as_secs_f64();
        self.fastest = (self.fastest * FADE).max(speed);
        self.last_low = self.round.low.or(self.last_low);
        self.round = Round::new(now, self.round.used / 2);
        self.quiet = self.quiet.saturating_add(1);
        if let Some((rounds, _)) = &mut self.easing {
            *rounds -= 1;
            if *rounds == 0 {
                self.easing = None;
                self.double_until = self.size;
            }
        }
    }

    /// 一整圈里最短的来回都明显变长了：路由器里一直排着队。
    fn queueing(&self, rtt: &Rtt) -> bool {
        let now = self.round.low.filter(|_| self.round.seen >= ENOUGH).or(self.last_low);
        let low = rtt.low();
        now.is_some_and(|now| now > low + (low / 16).max(NEAR))
    }

    /// 翻倍加的时候看来回有没有变长。变长了先慢慢加，又变回去就接着翻倍。
    fn look_ahead(&mut self) {
        let (Some(low), Some(last)) = (self.round.low, self.last_low) else { return };
        if self.round.seen < ENOUGH {
            return;
        }
        match self.easing {
            None if low >= last + (last / 8).clamp(RISE.0, RISE.1) => {
                self.easing = Some((EASE_ROUNDS, low));
            }
            Some((_, base)) if low < base => self.easing = None,
            _ => {}
        }
    }

    fn climb(&mut self, bytes: f64, rtt: &Rtt, now: Instant) {
        let (size, mss) = (self.size, self.mss);
        let curve = self.curve.get_or_insert_with(|| {
            let peak = self.peak.max(size);
            let flat = ((peak - size) / mss / STEEP).cbrt();
            Curve { since: now, flat, peak, plain: size }
        });
        let at = (now - curve.since + rtt.low()).as_secs_f64() - curve.flat;
        let aim = (curve.peak + STEEP * at.powi(3) * mss).clamp(size, size * 1.5);
        // RFC 9438 第 4.3 节。
        let gentle = if curve.plain < curve.peak { 3.0 * (1.0 - KEEP) / (1.0 + KEEP) } else { 1.0 };
        curve.plain += gentle * mss * bytes / size;
        self.size = (size + (aim - size) * bytes / size).max(curve.plain);
    }

    /// 丢了这么多，是 `at` 这里发的。`nxt` 是现在发到哪里。
    pub fn lost(&mut self, bytes: usize, at: u64, nxt: u64, rtt: &Rtt) {
        self.round.lost += bytes;
        if at < self.settled {
            return;
        }
        let seen = (self.round.got + self.round.lost).max(self.size as usize / 2);
        let many = self.round.lost > (seen / TOO_MANY).max(3 * self.mss as usize);
        if many || self.queueing(rtt) {
            self.settled = nxt;
            self.back_off(rtt);
            self.size = self.double_until;
        }
    }

    fn back_off(&mut self, rtt: &Rtt) {
        // 比上次退的时候还小：路上来了别人，多让一点。
        self.peak = if self.size < self.peak { self.size * (1.0 + KEEP) / 2.0 } else { self.size };
        let took = (self.round.begun.elapsed()).max(rtt.low()).as_secs_f64();
        let speed = self.fastest.max(self.round.got as f64 / took.max(1e-5));
        let holds = speed * rtt.low().as_secs_f64();
        let (least, most) = (self.size * KEEP_RANGE.0, self.size * KEEP_RANGE.1);
        self.double_until = holds.clamp(least, most).max(2.0 * self.mss);
        (self.curve, self.easing, self.quiet) = (None, None, 0);
    }

    /// 一直没有回音：从头慢慢来。
    pub fn timed_out(&mut self, nxt: u64, rtt: &Rtt) {
        if self.before_timeout.is_none() {
            self.before_timeout = Some((self.size, self.double_until));
            if self.queueing(rtt) {
                self.back_off(rtt);
            } else {
                self.double_until = self.double_until.min(self.size);
            }
        }
        self.settled = nxt;
        self.size = self.size.min(2.0 * self.mss);
    }

    /// 有回音了。`wrongly` 是说其实没丢，只是回音来得晚：当没退过。
    pub fn answered(&mut self, wrongly: bool) {
        if let Some((size, until)) = self.before_timeout.take()
            && wrongly
        {
            (self.size, self.double_until) = (size.max(self.size), until);
        }
    }

    /// 歇了一阵或者断了一阵，路上是什么情形已经不知道了，别一下子全发出去。
    pub fn rest(&mut self, share: f64) {
        let least = (FIRST as f64 * self.mss).min(self.size);
        self.double_until = self.double_until.max(self.size);
        self.size = (self.size * share).max(least);
        self.curve = None;
    }
}
