//! 和操作系统打交道：认出是哪个程序在联网，看默认网卡和网络变化，虚拟网卡，
//! 内存占用，以谁的身份做事。
//!
//! 管：进程识别（`who`）、默认出口网卡与变化监听（`net`）、`memory`、以用户的身份碰文件（`user`），
//! 以及解析系统字节块的乱数据测试入口。
//! 不管：连接往哪里走（在 `run`），报文怎么变成连接（在 `stack`）。
//!
//! 整个核心里只有这一块（和 `hello` 里接加密零件的一处）可以写 `unsafe`，
//! 每一处都要写明为什么安全。它不依赖加密零件，所以在 Mac 上就能替三个系统检查能不能编译。

#[cfg(unix)]
pub mod card;
pub mod echo;
#[cfg(target_os = "macos")]
mod mac_store;
pub mod net;
mod speech;
pub mod tproxy;
pub mod tun;
mod user;
pub mod who;

pub use speech::speaks_chinese;
pub use user::{as_user, give_up, is_admin};

/// 当前进程占用的内存（字节），口径与系统“活动监视器”/“任务管理器”一致。
pub fn memory() -> u64 {
    who::memory()
}

/// 各系统自带的分配器，读完一份很大的订阅后会攒着一两百兆不还，Mac 上还没有办法催。
/// 乱数据测试要用自己的分配器查越界，不能换。
#[cfg(not(fuzzing))]
#[global_allocator]
static MEMORY: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// 用完的内存缓多少毫秒才还给系统。零是马上还：Naive 每收一块都借一次还一次，还了又借，
/// 处理器多花一半。默认的要久得多，忙完以后会攒着不还。
const PURGE_AFTER: std::ffi::c_long = 10;

/// 让分配器省着用内存。程序一开始就叫，晚了前面开的那些还是老样子。
pub fn frugal() {
    mimalloc::option_set(mimalloc::sys::mi_option_purge_delay, PURGE_AFTER);
}

/// 把这条线程用完的内存还给系统。干完很费内存的事，就在干活的那条线程上叫一声。
pub fn tidy() {
    mimalloc::collect(true);
}

/// 乱数据测试入口：名字，和收任意字节、绝不崩溃的解析函数。
pub type Fuzz = (&'static str, fn(&[u8]));

/// 供乱数据测试工具登记的全部系统字节解析入口。
pub const FUZZ: &[Fuzz] = &[
    ("system-mac-tcp", who::mac_parse::fuzz_tcp),
    ("system-mac-udp", who::mac_parse::fuzz_udp),
    ("system-mac-fdinfo", who::mac_parse::fuzz_fdinfo),
    ("system-linux-diag", who::linux_parse::fuzz_inet_diag),
    ("system-linux-proc", who::linux_parse::fuzz_proc),
    ("system-win-table", who::windows_parse::fuzz_tables),
    ("system-bsd-net", net::parse::fuzz_bsd),
    ("system-linux-net", net::parse::fuzz_linux),
    ("system-resolv", net::parse::fuzz_resolv),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_reports_nonzero_and_reflects_allocation() {
        let before = memory();
        assert!(before > 0, "macOS/Linux/Windows 应读到非零物理内存");
        // 分配并逐页写入 16 MB，确保内核真正提交物理页。
        let mut big = vec![0u8; 16 << 20];
        for i in (0..big.len()).step_by(4096) {
            big[i] = (i & 0xff) as u8;
        }
        std::hint::black_box(&big);
        let after = memory();
        assert!(
            after >= before + (4 << 20),
            "写入 16 MB 物理页后内存应明显上升：before={before}, after={after}"
        );
        drop(big);
    }

    #[test]
    fn statm_parser_handles_valid_and_broken_input() {
        use crate::who::linux_parse::parse_statm_rss;
        assert_eq!(parse_statm_rss("1000 250 100 10 0 200 0\n", 4096), 250 * 4096);
        assert_eq!(parse_statm_rss("1000\t512\t0", 16384), 512 * 16384);
        assert_eq!(parse_statm_rss("", 4096), 0);
        assert_eq!(parse_statm_rss("1000", 4096), 0);
        assert_eq!(parse_statm_rss("1000 bad 0", 4096), 0);
        assert_eq!(parse_statm_rss(&format!("1 {} 0", u64::MAX), 4096), u64::MAX);
    }
}
