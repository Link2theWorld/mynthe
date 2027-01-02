//! Windows 上由系统服务开的核心，替登录着的用户写的文件归不归用户、用户碰不了的它碰不碰得了。
//! 只在测试机上跑，要管理员，而且这个用户正登录着：
//!
//! `MYNTHE_TEST_MACHINE=1 cargo test -p system --test owner_real -- --ignored`
//!
//! 它自己建一个系统身份的计划任务，用那个身份再开一遍自己，做完把任务删掉。

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const OWNER: &str = "CONCORD_HOME_OWNER_SID";
const FOLDER: &str = "MYNTHE_OWNER_FOLDER";
const TASK: &str = "mynthe-owner-test";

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

fn owner(path: &Path) -> String {
    powershell(&format!(
        "(Get-Acl -LiteralPath '{}').GetOwner([System.Security.Principal.SecurityIdentifier]).Value",
        path.display()
    ))
}

fn write(path: &Path) -> io::Result<()> {
    system::as_user(|| std::fs::write(path, b"ok"))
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
    let _ = std::fs::remove_dir_all(&folder);
    assert_eq!(code.trim(), "0", "{}", String::from_utf8_lossy(&words));
}

fn as_the_system(folder: &Path) {
    let user = std::env::var(OWNER).unwrap();
    let plain = folder.join("mynthe-system.txt");
    std::fs::write(&plain, b"ok").unwrap();
    assert_ne!(owner(&plain), user, "没有用系统身份跑，这样测不出来");
    std::fs::remove_file(plain).unwrap();

    let theirs = folder.join("mynthe-user.txt");
    write(&theirs).unwrap();
    assert_eq!(owner(&theirs), user);
    system::as_user(|| std::fs::remove_file(&theirs)).unwrap();

    // 只有系统能碰的地方，替用户写也写不进去。测试机的用户常常自己就是管理员，
    // 写得进系统文件夹，所以另做一个。做完以后还是系统身份。
    let ours = folder.join("mynthe-closed");
    std::fs::create_dir(&ours).unwrap();
    let at = ours.to_str().unwrap();
    said("icacls", &[at, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F"]);
    let file = ours.join("a.txt");
    assert_eq!(write(&file).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    std::fs::write(&file, b"ok").unwrap();
    std::fs::remove_dir_all(ours).unwrap();
}
