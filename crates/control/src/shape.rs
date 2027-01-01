//! 几处都要用的小换算。

use std::time::Duration;

pub fn delay(took: Option<Duration>) -> Option<u32> {
    // 不到一毫秒也写成 1，免得界面当成没有。
    took.map(|t| u32::try_from(t.as_millis()).unwrap_or(u32::MAX).max(1))
}
