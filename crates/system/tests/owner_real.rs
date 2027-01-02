//! Windows 上由系统服务开的核心，替登录着的用户碰文件时用的是不是用户的权限：用户能写的写得进去，
//! 用户不能写的写不进去；写出来的，用户不用提升权限就能改、能删。
//!
//! 只在测试机上跑，要管理员，而且这个用户正登录着：
//!
//! `MYNTHE_TEST_MACHINE=1 cargo test -p system --test owner_real -- --ignored`
//!
//! 它自己建一个系统身份的计划任务，用那个身份再开一遍自己，做完把任务删掉。

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
// 理由：换成没有提升权限的身份只有系统调用。
#![allow(unsafe_code)]

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, ImpersonateLoggedOnUser, LUA_TOKEN, RevertToSelf, TOKEN_DUPLICATE,
    TOKEN_IMPERSONATE, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

const OWNER: &str = "CONCORD_HOME_OWNER_SID";
const FOLDER: &str = "MYNTHE_OWNER_FOLDER";
const TASK: &str = "mynthe-owner-test";
/// 系统自己，和管理员这一组。
const SYSTEM: &str = "S-1-5-18";
const ADMINS: &str = "S-1-5-32-544";
/// 系统身份那一遍留给用户改、用户删的。
const LEFT: &str = "left.txt";

fn said(program: &str, words: &[&str]) -> String {
    let done = Command::new(program).args(words).output().unwrap();
    let (out, trouble) =
        (String::from_utf8_lossy(&done.stdout), String::from_utf8_lossy(&done.stderr));
    assert!(done.status.success(), "{program} 没做成：{out}{trouble}");
    out.trim().to_owned()
}

fn powershell(ask: &str) -> String {
    said("powershell", &["-NoProfile", "-NonInteractive", "-Command", ask])
}

fn write(path: &Path) -> io::Result<()> {
    system::as_user(|| std::fs::write(path, b"ok"))
}

fn refused(done: io::Result<()>) -> bool {
    done.is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied)
}

/// 新建一个只有 `who` 能碰的文件夹。
fn only(who: &str, folder: PathBuf) -> PathBuf {
    std::fs::create_dir(&folder).unwrap();
    let grant = format!("*{who}:(OI)(CI)F");
    said("icacls", &[folder.to_str().unwrap(), "/inheritance:r", "/grant:r", &grant]);
    folder
}

/// 用这个用户平常的身份做：没有提升权限，管理员那一份不算数。
fn unelevated<T>(work: impl FnOnce() -> T) -> T {
    let (mut mine, mut plain): (HANDLE, HANDLE) = (null_mut(), null_mut());
    let need = TOKEN_DUPLICATE | TOKEN_IMPERSONATE | TOKEN_QUERY;
    // SAFETY: 伪句柄不用关；两个句柄都可写，用完各关一次；没有要另外去掉的权限，所以都是空的。
    unsafe {
        assert_ne!(OpenProcessToken(GetCurrentProcess(), need, &raw mut mine), 0);
        let (no_sid, no_right) = (null(), null());
        let made = CreateRestrictedToken(
            mine,
            LUA_TOKEN,
            0,
            no_sid,
            0,
            no_right,
            0,
            null(),
            &raw mut plain,
        );
        assert_ne!(made, 0, "{}", io::Error::last_os_error());
        assert_ne!(ImpersonateLoggedOnUser(plain), 0, "{}", io::Error::last_os_error());
    }
    let done = work();
    // SAFETY: 上面换成了别的身份，这里换回来；两个句柄都是刚拿到的。
    unsafe {
        assert_ne!(RevertToSelf(), 0);
        CloseHandle(plain);
        CloseHandle(mine);
    }
    done
}

#[test]
#[ignore = "要管理员，只在测试机上跑"]
fn files_belong_to_the_user() {
    match std::env::var_os(FOLDER) {
        Some(folder) => as_the_system(&PathBuf::from(folder)),
        None => ask_the_system(),
    }
}

/// 用系统身份把自己再开一遍，看它过没过。
fn ask_the_system() {
    assert!(std::env::var_os("MYNTHE_TEST_MACHINE").is_some(), "只许在测试机上跑");
    let user = powershell("[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value");
    let folder = std::env::temp_dir().join(format!("mynthe-owner-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    // 这一条有时单独跑，有时放在别的测试里跑，名字不一样。
    let name = module_path!().split_once("::").map_or(String::new(), |(_, m)| format!("{m}::"));
    let (exe, at) = (std::env::current_exe().unwrap(), folder.display());
    let (exe, script, told) = (exe.display(), folder.join("run.cmd"), folder.join("told.txt"));
    let text = format!(
        "@set {OWNER}={user}\r\n@set {FOLDER}={at}\r\n\
         @\"{exe}\" --ignored --exact {name}files_belong_to_the_user --nocapture > \"{at}\\said.txt\" 2>&1\r\n\
         @>\"{at}\\told.new\" echo %ERRORLEVEL%\r\n@ren \"{at}\\told.new\" told.txt\r\n"
    );
    std::fs::write(&script, text).unwrap();
    let run = format!("cmd.exe /d /c \"{}\"", script.display());
    let make = ["/create", "/f", "/tn", TASK, "/ru", "SYSTEM", "/sc", "once", "/st", "00:00"];
    said("schtasks", &[&make[..], &["/tr", &run]].concat());
    said("schtasks", &["/run", "/tn", TASK]);
    let start = Instant::now();
    while !told.exists() && start.elapsed() < Duration::from_secs(60) {
        std::thread::sleep(Duration::from_millis(100));
    }
    let code = std::fs::read_to_string(&told).unwrap_or_else(|_| "一分钟没做完".into());
    let words = std::fs::read(folder.join("said.txt")).unwrap_or_default();
    said("schtasks", &["/delete", "/f", "/tn", TASK]);
    // 一条都没跑也会说成功，所以还要看是不是真跑了。
    let words = String::from_utf8_lossy(&words);
    assert!(code.trim() == "0" && words.contains("1 passed"), "{code}{words}");

    // 核心替用户写的，用户不用提升权限就能改、能删。先看看这个身份是不是真的没有提升。
    let admins = only(ADMINS, folder.join("admins"));
    let left = folder.join(LEFT);
    std::fs::write(admins.join("a.txt"), b"ok").unwrap();
    let tried = unelevated(|| {
        let closed = refused(std::fs::write(admins.join("b.txt"), b"ok"));
        (closed, std::fs::write(&left, b"changed"), std::fs::remove_file(&left))
    });
    assert!(tried.0, "还是管理员的身份，这样测不出来");
    tried.1.unwrap();
    tried.2.unwrap();
    std::fs::remove_dir_all(&folder).unwrap();
}

fn as_the_system(folder: &Path) {
    // 不看文件的主人是谁：用户自己是管理员的话，他新建的和系统新建的，主人都是管理员这一组。
    // 一个只有用户能碰，一个只有系统能碰，写不写得进去就知道用的是谁的身份。
    let theirs = only(&std::env::var(OWNER).unwrap(), folder.join("theirs"));
    let ours = only(SYSTEM, folder.join("ours"));
    let plain = |path: PathBuf| std::fs::write(path, b"ok");
    assert!(refused(plain(theirs.join("a.txt"))), "没有用系统身份跑，这样测不出来");
    plain(ours.join("a.txt")).unwrap();

    write(&theirs.join("b.txt")).unwrap();
    assert!(refused(write(&ours.join("b.txt"))), "用户碰不了的也写进去了");
    write(&folder.join(LEFT)).unwrap();
    system::as_user(|| std::fs::remove_dir_all(&theirs)).unwrap();

    // 做完以后还是系统身份。到这里，前面每一步都走过了。
    plain(ours.join("c.txt")).unwrap();
    std::fs::remove_dir_all(ours).unwrap();
}
