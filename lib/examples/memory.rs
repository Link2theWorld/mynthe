//! 量一量核心占多少内存，照系统算账的那个数。只在苹果电脑上量：和 iPhone 是同一套算法。
//!
//!   cargo run --release -p mynthe-lib --example memory
//!
//! 核心在单独的进程里跑，网卡是一对描述符；这边装成别的软件和外面的服务器，不算在里面。
//! 不碰系统的网络设置。

#[cfg(target_os = "macos")]
#[path = "memory/mac.rs"]
mod mac;

fn main() {
    #[cfg(target_os = "macos")]
    mac::main();
}
