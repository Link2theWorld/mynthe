//! 没登录前的拦路关卡：各种对外协议共用。
//!
//! 管：未登录连接的总数上限、单来源地址上限、登录超时、以及登录前读取字节上限。
//! 来逛后备网站的人会一直没登录，而真网站不会十秒就赶人，所以这些连接另算一份名额，
//! 不占着等登录的位子，也不催。
//! 不管：具体协议的握手和鉴权，也不管登录之后每个访客的连接上限（那个在 `guests`）。

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::timeout;

/// 没登录成功之前，每条连接最多允许读入的字节数。
pub const MAX_BYTES: usize = 32 * 1024;
/// 没登录成功之前，超过这段时间没说清楚就断开。
pub const TIMEOUT: Duration = Duration::from_secs(10);
/// 过了登录时限还没说清楚的，当成逛网站的接着等这么久。合起来一分钟，和常见的网页服务差不多：
/// 到点就断得比别人都快，本身就会让人认出来。
const PATIENCE: Duration = Duration::from_secs(50);
/// 忙的时候，同一个来源地址同时最多允许这么多条未登录连接。
///
/// 未登录的总数不到 `TOTAL` 的四分之一时不看这一条：一个访客一下子打开很多网页，
/// 每条连接都要先登录，一两百条同时在路上很平常，不能当成捣乱的。
pub const PER_IP: usize = 64;
/// 整个口子同时最多允许这么多条未登录连接。
pub const TOTAL: usize = 4096;

/// 静默吸收乱数据的上限（1 MiB），超过后不再耗带宽，等门卫到点断开。
const MAX_DRAIN: usize = 1 << 20;

/// 未登录连接的准入与限额控制。可以克隆在多个任务间共用。
#[derive(Clone)]
pub struct Gate(Arc<Inner>);

struct Inner {
    max_total: usize,
    max_per_ip: usize,
    timeout: Duration,
    max_bytes: usize,
    /// 还没弄清楚是谁的。
    waiting: Mutex<Count>,
    /// 弄清楚了不是访客，在逛后备网站的。两份的上限一样。
    strangers: Mutex<Count>,
}

#[derive(Default)]
struct Count {
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
}

/// 占住一个未登录连接的名额；登录成功或者连接断开时丢掉它即归还。
pub struct Permit {
    gate: Arc<Inner>,
    ip: IpAddr,
    stranger: bool,
}

impl Gate {
    pub fn new() -> Self {
        Self::with_limits(TOTAL, PER_IP, TIMEOUT, MAX_BYTES)
    }

    pub fn with_limits(
        max_total: usize,
        max_per_ip: usize,
        timeout: Duration,
        max_bytes: usize,
    ) -> Self {
        Self(Arc::new(Inner {
            max_total,
            max_per_ip,
            timeout,
            max_bytes,
            waiting: Mutex::default(),
            strangers: Mutex::default(),
        }))
    }

    /// 申请一个未登录名额。满了就返回 `None`。
    pub fn admit(&self, from: IpAddr) -> Option<Permit> {
        self.0.clone().take(from.to_canonical(), false)
    }

    /// 等登录的名额（合计的，或者这个地址的）用掉一半以上了。UDP 的来源地址可以乱写，
    /// 这时该先让对方证明地址是真的，不然别人能冒名把位子占光。
    pub fn is_crowded(&self, from: IpAddr) -> bool {
        let waiting = lock(&self.0.waiting);
        let here = waiting.per_ip.get(&from.to_canonical()).copied().unwrap_or(0);
        waiting.total > self.0.max_total / 2 || here > self.0.max_per_ip / 2
    }

    pub fn timeout(&self) -> Duration {
        self.0.timeout
    }

    pub fn max_bytes(&self) -> usize {
        self.0.max_bytes
    }

    /// 在登录超时内跑完一段操作；超时返回 `None` 并丢掉原 future。
    pub async fn within<F: Future>(&self, future: F) -> Option<F::Output> {
        timeout(self.0.timeout, future).await.ok()
    }

    /// 当前等登录的连接总数。
    #[cfg(test)]
    pub fn open(&self) -> usize {
        lock(&self.0.waiting).total
    }
}

impl Default for Gate {
    fn default() -> Self {
        Self::new()
    }
}

impl Inner {
    fn count(&self, stranger: bool) -> &Mutex<Count> {
        if stranger { &self.strangers } else { &self.waiting }
    }

    fn take(self: Arc<Self>, ip: IpAddr, stranger: bool) -> Option<Permit> {
        {
            let mut count = lock(self.count(stranger));
            let here = count.per_ip.get(&ip).copied().unwrap_or(0);
            let busy = count.total >= self.max_total / 4;
            if count.total >= self.max_total || busy && here >= self.max_per_ip {
                return None;
            }
            count.total += 1;
            count.per_ip.insert(ip, here + 1);
        }
        Some(Permit { gate: self, ip, stranger })
    }
}

impl Permit {
    /// 弄清楚了不是访客，让出等登录的位子，换成逛后备网站的名额。那边也满了就没有，该断开。
    pub fn stay(self) -> Option<Self> {
        if self.stranger { Some(self) } else { self.gate.clone().take(self.ip, true) }
    }

    /// 等对方把话说完。先占着等登录的位子等，过了时限换成逛网站的名额再等，一分钟还没完就不等了。
    pub async fn listen<F: Future>(mut self, talk: F) -> Option<(F::Output, Self)> {
        let mut talk = pin!(talk);
        if !self.stranger {
            if let Ok(said) = timeout(self.gate.timeout, talk.as_mut()).await {
                return Some((said, self));
            }
            self = self.stay()?;
        }
        timeout(PATIENCE, talk).await.ok().map(|said| (said, self))
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut count = lock(self.gate.count(self.stranger));
        count.total = count.total.saturating_sub(1);
        match count.per_ip.get_mut(&self.ip) {
            Some(here) if *here > 1 => *here -= 1,
            _ => drop(count.per_ip.remove(&self.ip)),
        }
    }
}

/// 静默吃掉对方后续字节直到对方关写端（EOF），确保关闭时不因接收缓冲残留触发 RST（SIP022 3.1）。
pub async fn drain(conn: &mut TcpStream, mut drained: usize) {
    while drained < MAX_DRAIN {
        if conn.readable().await.is_err() {
            return;
        }
        let mut sink = [0u8; 2048];
        match conn.try_read(&mut sink) {
            Ok(0) => return,
            Ok(n) => drained = drained.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(_) => return,
        }
    }
    std::future::pending::<()>().await;
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn per_ip_and_total_limits_enforce_and_release() {
        let gate = Gate::with_limits(3, 2, TIMEOUT, MAX_BYTES);
        let a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let a_mapped = IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped());
        let b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let c = IpAddr::V6(Ipv6Addr::LOCALHOST);

        let p1 = gate.admit(a).unwrap();
        let p2 = gate.admit(a_mapped).unwrap();
        // 映射成 IPv6 的同一地址共用一份限额。
        assert!(gate.admit(a).is_none());
        let p3 = gate.admit(b).unwrap();
        assert_eq!(gate.open(), 3);
        // 达到总数上限，新地址也进不来。
        assert!(gate.admit(c).is_none());

        drop(p1);
        assert_eq!(gate.open(), 2);
        let p4 = gate.admit(c).unwrap();
        drop((p2, p3, p4));
        assert_eq!(gate.open(), 0);
        assert!(lock(&gate.0.waiting).per_ip.is_empty(), "空了以后不能留下地址记录");
    }

    /// 平时一个人开很多条都让进；总数多起来以后，占得多的不许再加，别人照样进得来。
    #[test]
    fn a_burst_from_one_place_is_fine_until_it_gets_busy() {
        let gate = Gate::with_limits(400, 20, TIMEOUT, MAX_BYTES);
        let [a, b] = [1, 2].map(|n| IpAddr::V4(Ipv4Addr::new(10, 0, 0, n)));
        let mut held: Vec<_> = (0..100).map(|_| gate.admit(a).unwrap()).collect();
        assert!(gate.admit(a).is_none());
        held.extend((0..20).map(|_| gate.admit(b).unwrap()));
        assert!(gate.admit(b).is_none());
        held.truncate(50);
        assert!(gate.admit(a).is_some());
    }

    #[test]
    fn strangers_leave_the_waiting_room() {
        let gate = Gate::with_limits(4, 2, TIMEOUT, MAX_BYTES);
        let a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let b = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let stranger = gate.admit(a).unwrap().stay().unwrap();
        // 逛网站的不占等登录的位子，同一个地址的访客照样能进来。
        assert_eq!(gate.open(), 0);
        let first = gate.admit(a).unwrap();
        assert!(!gate.is_crowded(a));
        let second = gate.admit(a).unwrap();
        assert!(gate.is_crowded(a) && !gate.is_crowded(b));
        // 逛网站的名额也有上限；没换成的，原来的位子也还回去。
        let another = first.stay().unwrap();
        assert!(second.stay().is_none());
        assert_eq!(gate.open(), 0);
        drop((stranger, another));
        assert!(gate.admit(a).unwrap().stay().unwrap().stay().is_some());
        assert!(lock(&gate.0.strangers).per_ip.is_empty() && gate.open() == 0);
    }

    #[tokio::test]
    async fn slow_talkers_get_a_minute_but_not_the_waiting_room() {
        tokio::time::pause();
        let gate = Gate::new();
        let permit = gate.admit(IpAddr::V6(Ipv6Addr::LOCALHOST)).unwrap();
        let begun = tokio::time::Instant::now();
        let slow = async {
            tokio::time::sleep(Duration::from_secs(30)).await;
            assert_eq!(gate.open(), 0);
            7
        };
        let (said, permit) = permit.listen(slow).await.unwrap();
        assert_eq!(said, 7);
        assert!(permit.listen(std::future::pending::<()>()).await.is_none());
        assert_eq!(begun.elapsed().as_secs(), 80);
    }

    #[tokio::test]
    async fn timeout_cancels_slow_peer() {
        tokio::time::pause();
        let gate = Gate::new();
        let res = gate.within(std::future::pending::<()>()).await;
        assert!(res.is_none());
    }
}
