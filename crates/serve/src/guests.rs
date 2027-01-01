//! 访客：谁登录了、每人同时能开多少条连接。

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use model::User;

/// 一个口子上的全部访客。
pub struct Guests(Box<[Arc<One>]>);

struct One {
    name: Box<str>,
    open: AtomicUsize,
    most: usize,
}

/// 某个访客占着的一个位置，丢掉就空出来。每条连接、每个数据报通道各占一个。
pub struct Seat(Arc<One>);

impl Guests {
    pub fn new(users: &[User], most: usize) -> Self {
        let one = |u: &User| Arc::new(One { name: u.name.clone(), open: 0.into(), most });
        Self(users.iter().map(one).collect())
    }

    /// 第 `at` 个访客（按设置里的次序）要一个位置。满了就没有。
    pub fn seat(&self, at: usize) -> Option<Seat> {
        let one = self.0.get(at)?;
        let free = |now| (now < one.most).then_some(now + 1);
        one.open.try_update(Ordering::AcqRel, Ordering::Acquire, free).ok()?;
        Some(Seat(one.clone()))
    }
}

impl Seat {
    pub fn name(&self) -> &str {
        &self.0.name
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::AcqRel);
    }
}

#[test]
fn seats_run_out_and_come_back() {
    let user = User { name: "甲".into(), password: model::Secret::new("a".into()) };
    let guests = Guests::new(&[user], 2);
    let (a, b) = (guests.seat(0), guests.seat(0));
    assert!(a.is_some() && b.is_some() && guests.seat(0).is_none() && guests.seat(1).is_none());
    drop(a);
    assert_eq!(guests.seat(0).map(|s| s.name().to_owned()), Some("甲".into()));
}
