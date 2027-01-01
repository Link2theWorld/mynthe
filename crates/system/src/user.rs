//! 以谁的身份做事。
//!
//! Myntra 让核心以管理员的身份跑，可是配置、名单这些文件都是用户的。拿管理员的权限去碰它们，
//! 别的程序放一个链接、换一个文件夹，就能让核心替它读写系统文件。
//! 所以替用户碰文件时，这条线程先换回用户自己的身份，碰完再换回来。
//! Windows 上核心由服务或者用户自己开，没有这回事。

// 理由：看身份、按线程换身份都只有系统调用。
#![allow(unsafe_code)]

use std::cell::Cell;
use std::io;

thread_local! {
    /// 这条线程已经换了几层。
    static DEPTH: Cell<u32> = const { Cell::new(0) };
}

/// 管理员替谁跑：真正的用户和组。没有替谁就是空的。
#[cfg(unix)]
fn behalf() -> Option<(u32, u32)> {
    // SAFETY: 这三个调用没有参数，不会失败。
    let (uid, acting, gid) = unsafe { (libc::getuid(), libc::geteuid(), libc::getgid()) };
    (uid != acting).then_some((uid, gid))
}

#[cfg(not(unix))]
fn behalf() -> Option<(u32, u32)> {
    None
}

/// 用真正的用户的权限碰文件。`work` 里不能等别的事：换的只是这一条线程。
/// 换不过去就不做，报错。
pub fn as_user<T, E: From<io::Error>>(work: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
    let Some((uid, gid)) = behalf() else { return work() };
    let _back = Back::new(uid, gid)?;
    work()
}

/// 以后都只用真正的用户的权限，回不来了。
pub fn give_up() -> io::Result<()> {
    let Some((uid, gid)) = behalf() else { return Ok(()) };
    #[cfg(unix)]
    // SAFETY: 参数就是这个进程真正的用户和组。先换组：换了用户就没权限换组了。
    if unsafe { libc::setgid(gid) != 0 || libc::setuid(uid) != 0 } || behalf().is_some() {
        return Err(io::Error::last_os_error());
    }
    let _ = (uid, gid);
    Ok(())
}

/// 丢掉时换回来，`work` 里出了意外也一样。
struct Back;

impl Back {
    fn new(uid: u32, gid: u32) -> io::Result<Self> {
        if DEPTH.get() == 0 {
            sys::enter(uid, gid)?;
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

    pub fn enter(uid: u32, gid: u32) -> io::Result<()> {
        // SAFETY: 只有两个数字。失败时身份没变，报错。
        match unsafe { pthread_setugid_np(uid, gid) } {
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

    pub fn enter(uid: u32, gid: u32) -> io::Result<()> {
        if set(uid, gid) {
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

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "android")))]
mod sys {
    use std::io;

    pub fn enter(_uid: u32, _gid: u32) -> io::Result<()> {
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
