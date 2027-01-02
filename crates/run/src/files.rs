//! 能开多少个文件描述符。

/// 每条连接要占一到两个，系统默认只给 256 个，不够用。
#[cfg(unix)]
pub fn more_files() {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    // macOS 上再大就会被拒绝。
    const ENOUGH: u64 = 10240;
    let now = getrlimit(Resource::Nofile);
    let want = now.maximum.map_or(ENOUGH, |max| max.min(ENOUGH.max(now.current.unwrap_or(0))));
    if now.current.is_some_and(|c| c < want) {
        let _ = setrlimit(Resource::Nofile, Rlimit { current: Some(want), maximum: now.maximum });
    }
}

#[cfg(not(unix))]
pub fn more_files() {}

/// 现在最多能开多少个。没有上限、问不到就是空的。
#[cfg(unix)]
pub(crate) fn most() -> Option<u64> {
    use rustix::process::{Resource, getrlimit};
    getrlimit(Resource::Nofile).current
}

/// 照着 `file` 再开一个，排到第几号。开不了就是空的。
#[cfg(unix)]
pub(crate) fn number(file: &std::fs::File) -> Option<u64> {
    use std::os::fd::AsRawFd;
    u64::try_from(file.try_clone().ok()?.as_raw_fd()).ok()
}

#[cfg(not(unix))]
pub(crate) fn most() -> Option<u64> {
    None
}

#[cfg(not(unix))]
pub(crate) fn number(_: &std::fs::File) -> Option<u64> {
    None
}
