//! Windows：系统服务开的核心，替登录着的用户碰文件。
//!
//! 管：认出自己是不是系统身份、按编号找到那个登录着的用户、这条线程换成用户再换回来。
//! 不管：什么时候该换（在上一层）。

use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null_mut, slice_from_raw_parts};
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{ERROR_PRIVILEGE_NOT_HELD, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetTokenInformation, ImpersonateLoggedOnUser, RevertToSelf, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::RemoteDesktop::{
    WTS_SESSION_INFOW, WTSEnumerateSessionsW, WTSFreeMemory, WTSQueryUserToken,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// 开核心的服务用它说明是替谁开的，内容是用户的编号（SID）。
const OWNER: &str = "CONCORD_HOME_OWNER_SID";
/// 系统自己的编号。
const SYSTEM: &str = "S-1-5-18";

/// 登录着的那个用户的凭据。用户中途注销了也还能用。
pub struct Token(OwnedHandle);

pub type Who = &'static Token;

fn done(ok: i32) -> io::Result<()> {
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// 系统替谁跑。自己本来就是那个用户，或者没说替谁，就是空的。
pub fn behalf() -> io::Result<Option<Who>> {
    static KNOWN: OnceLock<Option<Token>> = OnceLock::new();
    if let Some(known) = KNOWN.get() {
        return Ok(known.as_ref());
    }
    // 没找到不记下来：用户可能正在登录，下次再找。
    let found = look()?;
    Ok(KNOWN.get_or_init(|| found).as_ref())
}

fn look() -> io::Result<Option<Token>> {
    let Ok(owner) = std::env::var(OWNER) else { return Ok(None) };
    if owner_of(&own_token()?)? != SYSTEM {
        return Ok(None);
    }
    for session in sessions()? {
        let mut token: HANDLE = null_mut();
        // SAFETY: `token` 是可写的。
        if let Err(e) = done(unsafe { WTSQueryUserToken(session, &raw mut token) }) {
            // 没有这项权限的话问哪个会话都一样；别的错是那个会话没人登录。
            if e.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD.cast_signed()) {
                return Err(e);
            }
            continue;
        }
        // SAFETY: 刚拿到的句柄，只归这里管，丢掉时关闭。
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        if owner_of(&token).is_ok_and(|sid| sid.eq_ignore_ascii_case(owner.trim())) {
            return Ok(Some(Token(token)));
        }
    }
    Err(io::Error::new(io::ErrorKind::PermissionDenied, "核心要替它碰文件的用户没有登录"))
}

fn own_token() -> io::Result<OwnedHandle> {
    let mut token: HANDLE = null_mut();
    // SAFETY: 伪句柄不用关；`token` 是可写的。
    done(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) })?;
    // SAFETY: 刚拿到的句柄，只归这里管，丢掉时关闭。
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

fn sessions() -> io::Result<Vec<u32>> {
    let (mut list, mut count): (*mut WTS_SESSION_INFOW, u32) = (null_mut(), 0);
    // SAFETY: 空的服务器句柄就是本机，版本号只能写 1，另外两个都是可写的。
    done(unsafe { WTSEnumerateSessionsW(null_mut(), 0, 1, &raw mut list, &raw mut count) })?;
    if list.is_null() {
        return Ok(Vec::new());
    }
    // SAFETY: 成功时 `list` 指着 `count` 个，下面释放之前一直有效。
    let found = unsafe { &*slice_from_raw_parts(list, count as usize) };
    let ids = found.iter().map(|s| s.SessionId).collect();
    // SAFETY: 是它分配的，只放一次，上面的引用已经不用了。
    unsafe { WTSFreeMemory(list.cast::<c_void>()) };
    Ok(ids)
}

/// 一份凭据是谁的，写成 `S-1-5-…`。
fn owner_of(token: &OwnedHandle) -> io::Result<String> {
    // 编号最长 68 字节，加上前面的结构也用不完。用八字节的格子，对齐才对。
    let mut room = [0_u64; 32];
    let size = u32::try_from(size_of_val(&room)).unwrap_or(0);
    let mut used = 0;
    // SAFETY: `room` 有 `size` 字节可写。
    done(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            room.as_mut_ptr().cast(),
            size,
            &raw mut used,
        )
    })?;
    // SAFETY: 成功时开头就是 `TOKEN_USER`，对齐也够；它指的编号也在 `room` 里。
    let sid = unsafe { (*room.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text = null_mut();
    // SAFETY: `sid` 有效，`text` 可写。
    done(unsafe { ConvertSidToStringSidW(sid, &raw mut text) })?;
    // SAFETY: 成功时是以零结尾的文字。
    let len = (0..).take_while(|at| unsafe { *text.add(*at) } != 0).count();
    // SAFETY: 前面 `len` 个都读过了，释放之前有效。
    let out = String::from_utf16_lossy(unsafe { &*slice_from_raw_parts(text, len) });
    // SAFETY: 是系统用 `LocalAlloc` 分配的，只放一次。
    unsafe { LocalFree(text.cast()) };
    Ok(out)
}

pub fn enter(who: Who) -> io::Result<()> {
    // SAFETY: 句柄一直开着。失败时身份没变，报错。
    done(unsafe { ImpersonateLoggedOnUser(who.0.as_raw_handle()) })
}

pub fn leave() {
    // SAFETY: 没有参数。失败时这条线程留在普通用户的身份，只会少权限。
    let _ = unsafe { RevertToSelf() };
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试不是系统身份在跑，写了替谁也不算。
    #[test]
    fn only_the_system_acts_for_someone() {
        let me = owner_of(&own_token().unwrap()).unwrap();
        assert!(me.starts_with("S-1-5-") && me != SYSTEM, "{me}");
        assert!(behalf().unwrap().is_none());
        assert!(!sessions().unwrap().is_empty());
    }
}
