//! 和 Myntra 说话：它怎么说，这里就怎么答，Myntra 那边不用改。
//!
//! 管：通道、口令核对、每一种请求、主动报告的各种变化。格式由 Myntra 定，例子见测试。
//! 不管：连接怎么走（在 `run`），配置怎么读（在 `import`）。

mod age;
mod bulk;
mod calls;
mod codes;
mod faces;
mod feed;
mod flows;
mod geo;
mod host;
pub mod ledger;
mod opening;
mod patch;
mod phone;
mod prepare;
mod quota;
mod rpc;
pub mod services;
mod talk;
mod tally;
#[cfg(test)]
mod tests;
mod watches;
mod wire;

pub use talk::{TalkError, attach, inside};

/// 乱数据测试的入口。
pub const FUZZ: &[hello::Fuzz] = &[("services", services::fuzz), ("age", age::fuzz)];
