//! 以谁的身份做事。
//!
//! Myntra 让核心以管理员的身份跑，可是配置、名单这些文件都是用户的。拿管理员的权限去碰它们，
//! 别的程序放一个链接、换一个文件夹，就能让核心替它读写系统文件。
//! 所以替用户碰文件时，这条线程先换回用户自己的身份，碰完再换回来。
//! Windows 上由系统服务开的核心也一样，见 `windows.rs`；用户自己开的没有这回事。

// 理由：看身份、按线程换身份都只有系统调用。
#![allow(unsafe_code)]

use std::cell::Cell;
use std::io;

thread_local! {
    /// 这条线程已经换了几层。
    static DEPTH: Cell<u32> = const { Cell::new(0) };
}

#[cfg(windows)]
#[path = "windows.rs"]
mod sys;

/// 管理员替谁跑：真正的用户和组。没有替谁就是空的。
#[cfg(unix)]
mod who {
    use std::io;

    #[derive(Clone, Copy)]
    pub struct Who {
        pub uid: u32,
        pub gid: u32,
    }

    pub fn behalf() -> io::Result<Option<Who>> {
        // SAFETY: 这三个调用没有参数，不会失败。
        let (uid, acting, gid) = unsafe { (libc::getuid(), libc::geteuid(), libc::getgid()) };
        Ok((uid != acting).then_some(Who { uid, gid }))
    }
}

#[cfg(windows)]
use sys::behalf;
#[cfg(unix)]
use who::behalf;

/// 用真正的用户的权限碰文件。`work` 里不能等别的事：换的只是这一条线程。
/// 换不过去就不做，报错。
pub fn as_user<T, E: From<io::Error>>(work: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
    let Some(who) = behalf()? else { return work() };
    let _back = Back::enter(|| sys::enter(who))?;
    work()
}

/// 以后都只用真正的用户的权限，回不来了。Windows 上整个程序换不了，只管得到 `as_user` 里面的。
pub fn give_up() -> io::Result<()> {
    #[cfg(unix)]
    if let Some(who) = behalf()? {
        // SAFETY: 参数就是这个进程真正的用户和组。先换组：换了用户就没权限换组了。
        let failed = unsafe { libc::setgid(who.gid) != 0 || libc::setuid(who.uid) != 0 };
        if failed || behalf()?.is_some() {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// 丢掉时换回来，`work` 里出了意外也一样。
struct Back;

impl Back {
    fn enter(enter: impl FnOnce() -> io::Result<()>) -> io::Result<Self> {
        if DEPTH.get() == 0 {
            enter()?;
        }
        DEPTH.set(DEPTH.get() + 1);
        Ok(Self)
    }
}

impl Drop for Back {
    fn drop(&mut self) {
        DEPTH.set(DEPTH.get() - 1);
        if DEPTH.get() == 0 {
            sys::leave();
        }
    }
}

#[cfg(target_os = "macos")]
mod sys {
    use std::io;

    unsafe extern "C" {
        /// 只给当前线程换身份。
        fn pthread_setugid_np(uid: libc::uid_t, gid: libc::gid_t) -> libc::c_int;
    }

    /// `sys/kauth.h` 的 `KAUTH_UID_NONE`、`KAUTH_GID_NONE`：换回进程自己的身份。
    const NONE: u32 = u32::MAX - 100;

    pub fn enter(who: super::who::Who) -> io::Result<()> {
        // SAFETY: 只有两个数字。失败时身份没变，报错。
        match unsafe { pthread_setugid_np(who.uid, who.gid) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub fn leave() {
        // SAFETY: 同上。失败时这条线程留在普通用户的身份，只会少权限。
        let _ = unsafe { pthread_setugid_np(NONE, NONE) };
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod sys {
    use std::io;

    /// 换碰文件用的身份。这两个调用从不报错，只回原来是谁，所以再问一遍才知道换成了没有。
    fn set(uid: u32, gid: u32) -> bool {
        // SAFETY: 只有数字。`-1` 不是合法的编号，只用来问现在是谁。
        unsafe {
            libc::setfsgid(gid);
            libc::setfsuid(uid);
            libc::setfsgid(u32::MAX).cast_unsigned() == gid
                && libc::setfsuid(u32::MAX).cast_unsigned() == uid
        }
    }

    pub fn enter(who: super::who::Who) -> io::Result<()> {
        if set(who.uid, who.gid) {
            return Ok(());
        }
        leave();
        Err(io::ErrorKind::PermissionDenied.into())
    }

    pub fn leave() {
        // SAFETY: 没有参数，不会失败。
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        // 先换用户：换回管理员以后才有权限换组。
        // SAFETY: 只有数字。失败时这条线程留在普通用户的身份，只会少权限。
        unsafe {
            libc::setfsuid(uid);
            libc::setfsgid(gid);
        }
    }
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux", target_os = "android"))))]
mod sys {
    use std::io;

    pub fn enter(_who: super::who::Who) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn leave() {}
}

/// 是不是以管理员的身份在跑。
#[cfg(unix)]
pub fn is_admin() -> bool {
    // SAFETY: 没有参数，不会失败。
    unsafe { libc::geteuid() == 0 }
}

/// 是不是以管理员的身份在跑。
#[cfg(windows)]
pub fn is_admin() -> bool {
    // SAFETY: 没有参数，不会失败。
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 平常没有替谁跑，就是直接做。真换身份的在 `e2e/user_files.sh`，要管理员权限。
    #[test]
    fn plain_runs_just_do_the_work() {
        let got: io::Result<u32> = as_user(|| as_user(|| Ok(7)));
        assert_eq!(got.unwrap(), 7);
        assert!(as_user(|| Err::<(), _>(io::Error::from(io::ErrorKind::NotFound))).is_err());
        give_up().unwrap();
    }
}
