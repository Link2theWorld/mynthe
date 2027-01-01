//! Windows 上由系统服务开的核心，替登录着的用户写的文件归不归用户、用户碰不了的它碰不碰得了。
//! 只在测试机上跑，要用系统身份（`S-1-5-18`），而且那个用户正登录着：
//!
//! `CONCORD_HOME_OWNER_SID=用户的编号 MYNTHE_OWNER_FOLDER=用户的一个文件夹`，
//! 然后 `owner_real.exe --ignored`，由系统身份的计划任务来开。

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

fn owner(path: &Path) -> String {
    let ask = format!(
        "(Get-Acl -LiteralPath '{}').GetOwner([System.Security.Principal.SecurityIdentifier]).Value",
        path.display()
    );
    let words = ["-NoProfile", "-NonInteractive", "-Command", &ask];
    let done = Command::new("powershell").args(words).output().unwrap();
    String::from_utf8_lossy(&done.stdout).trim().to_owned()
}

fn write(path: &Path) -> io::Result<()> {
    system::as_user(|| std::fs::write(path, b"ok"))
}

#[test]
#[ignore = "要用系统身份在测试机上跑"]
fn files_belong_to_the_user() {
    let user = std::env::var("CONCORD_HOME_OWNER_SID").unwrap();
    let folder = PathBuf::from(std::env::var("MYNTHE_OWNER_FOLDER").unwrap());

    let plain = folder.join("mynthe-system.txt");
    std::fs::write(&plain, b"ok").unwrap();
    assert_ne!(owner(&plain), user, "没有用系统身份跑，这样测不出来");
    std::fs::remove_file(plain).unwrap();

    let theirs = folder.join("mynthe-user.txt");
    write(&theirs).unwrap();
    assert_eq!(owner(&theirs), user);
    system::as_user(|| std::fs::remove_file(&theirs)).unwrap();

    // 用户自己写不进去的地方，替用户写也写不进去。做完以后还是系统身份。
    let system = PathBuf::from(std::env::var("SystemRoot").unwrap()).join("mynthe-owner.txt");
    assert_eq!(write(&system).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    std::fs::write(&system, b"ok").unwrap();
    std::fs::remove_file(system).unwrap();
}
