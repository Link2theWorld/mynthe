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
