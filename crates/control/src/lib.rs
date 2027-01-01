//! 让外面的程序控制核心。
//!
//! 管：换计划、选线路（`Desk`），控制面板连的网页接口（`web`）。
//! 和 Myntra 说话的通道在 `myntra`，做的是同一些事，也经过 `Desk`，所以规矩只写一遍。
//! 不管：连接怎么走（在 `run`），计划对不对（在 `model`）。

mod desk;
mod logs;
mod rules;
mod shape;
#[cfg(test)]
mod tests;
mod web;

pub use desk::{Desk, DeskError, News, tidy_soon};
pub use logs::{Line, Tap, ours};

/// 乱数据测试的入口：网页路径/参数解析与 `/ui/` 路径校验，收任意字节都不许崩溃。
pub const FUZZ: &[hello::Fuzz] = &[("web-route", web::paths::fuzz), ("web-ui", web::files::fuzz)];
