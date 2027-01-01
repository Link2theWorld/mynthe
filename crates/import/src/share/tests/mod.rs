//! `import::share` 换算模块的测试集。
//!
//! 管：对照样例逐条验证 `decode_link` / `encode_link` / `outline` / `lines_of`，
//! 验证各协议来回换算、特殊名字与 IPv6/跳端口、`check_line`/`check_filter`/`dump_set` 以及乱数据入口。

mod ops;
mod roundtrip;
mod samples;
