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

use std::ffi::c_void;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateRestrictedToken, CreateWellKnownSid, GetTokenInformation,
    ImpersonateLoggedOnUser, LUA_TOKEN, RevertToSelf, TOKEN_DUPLICATE, TOKEN_IMPERSONATE,
    TOKEN_QUERY, TOKEN_USER, TokenUser, WinBuiltinAdministratorsSid,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
};

const OWNER: &str = "CONCORD_HOME_OWNER_SID";
const FOLDER: &str = "MYNTHE_OWNER_FOLDER";
const TASK: &str = "mynthe-owner-test";
/// 系统自己。
const SYSTEM: &str = "S-1-5-18";
/// 系统身份那一遍留给用户改、用户删的。
const LEFT: &str = "left.txt";
/// 试着写一下的两种结果，别的照原样记。
const DONE: &str = "写进去了";
const REFUSED: &str = "没有权限";

/// 直接写出去：测试过了的话，`println!` 说的会被吞掉，日志里就看不到了。
fn tell(text: &str) {
    let _ = writeln!(io::stdout(), "{text}");
}

/// 跑一个命令，不管成没成，说了什么都给出来。
fn shown(program: &str, words: &[&str]) -> (bool, String) {
    match Command::new(program).args(words).output() {
        Ok(done) => {
            let out = [done.stdout, done.stderr].concat();
            (done.status.success(), String::from_utf8_lossy(&out).trim().to_owned())
        }
        Err(e) => (false, format!("{program} 没开起来：{e}")),
    }
}

fn said(program: &str, words: &[&str]) -> String {
    let (good, out) = shown(program, words);
    assert!(good, "{program} 没做成：{out}");
    out
}

fn attempt(place: &Path, name: &str) -> String {
    match std::fs::write(place.join(name), b"ok") {
        Ok(()) => DONE.into(),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => REFUSED.into(),
        Err(e) => format!("{e:?}"),
    }
}

/// 新建一个只有 `who` 能碰的文件夹。
fn only(who: &str, folder: PathBuf) -> PathBuf {
    std::fs::create_dir(&folder).unwrap();
    let grant = format!("*{who}:(OI)(CI)F");
    println!("{}", said("icacls", &[path(&folder), "/inheritance:r", "/grant:r", &grant]));
    folder
}

fn path(folder: &Path) -> &str {
    folder.to_str().unwrap()
}

/// 系统自己留着用的，管理员也写不进去，不用我们另外设。
fn vault() -> PathBuf {
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    PathBuf::from(format!("{drive}\\System Volume Information"))
}

/// 这条线程现在是谁，写成 `S-1-5-…`。没换过身份的话，就是这个程序是谁。
fn identity() -> String {
    let (mut token, mut text, mut used): (HANDLE, _, _) = (null_mut(), null_mut(), 0);
    // 八字节的格子，对齐才对；编号最长 68 字节，用不完。
    let mut room = [0_u64; 32];
    // SAFETY: 伪句柄不用关；`token`、`room`、`text` 都可写，拿到的句柄和文字各放一次；
    // `TokenUser` 成功时 `room` 开头就是 `TOKEN_USER`，文字以零结尾。
    unsafe {
        if OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &raw mut token) == 0 {
            assert_ne!(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token), 0);
        }
        let (at, size) = (room.as_mut_ptr().cast::<c_void>(), 256);
        let got = GetTokenInformation(token, TokenUser, at, size, &raw mut used);
        CloseHandle(token);
        assert_ne!(got, 0, "{}", io::Error::last_os_error());
        let sid = (*room.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        assert_ne!(ConvertSidToStringSidW(sid, &raw mut text), 0);
        let len = (0..).take_while(|at| *text.add(*at) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        sid
    }
}

/// 现在这条线程算不算管理员。
fn is_admin() -> bool {
    let (mut room, mut size, mut yes) = ([0_u64; 9], 72, 0);
    let sid = room.as_mut_ptr().cast::<c_void>();
    // SAFETY: `room` 有 `size` 字节可写，放得下任何编号；空的句柄就是问这条线程。
    unsafe {
        let made = CreateWellKnownSid(WinBuiltinAdministratorsSid, null_mut(), sid, &raw mut size);
        assert_ne!(made, 0, "{}", io::Error::last_os_error());
        assert_ne!(CheckTokenMembership(null_mut(), sid, &raw mut yes), 0);
    }
    yes != 0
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

/// 用系统身份把自己再开一遍。它只记下看到的，过没过在这里判断，所以一趟就能看全。
fn ask_the_system() {
    assert!(std::env::var_os("MYNTHE_TEST_MACHINE").is_some(), "只许在测试机上跑");
    let user = identity();
    let folder = std::env::temp_dir().join(format!("mynthe-owner-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let words = as_a_task(&user, &folder);
    tell(&format!("\n== 系统身份那一遍 ==\n{words}\n== 用户这边 =="));
    println!("{}", shown("whoami", &["/all"]).1);
    println!("{}", shown("query", &["session"]).1);

    let get = |what: &str| {
        let found =
            words.lines().find_map(|line| line.trim_end().strip_prefix(what)?.strip_prefix('='));
        found.unwrap_or("没有说").to_owned()
    };
    let mut bad = Vec::new();
    let mut must = |what: &str, got: String, want: &str| {
        tell(&format!("{what}：{got}"));
        if got != want {
            bad.push(format!("{what}：要“{want}”，是“{got}”"));
        }
    };
    must("计划任务是谁", get("自己"), SYSTEM);
    must("替用户时是谁", get("替用户时"), &user);
    must("做完以后是谁", get("做完以后"), SYSTEM);
    must("用户的地方，替用户写", get("用户的，替用户写"), DONE);
    must("平常的地方，替用户写", get("平常的，替用户写"), DONE);

    // 用户自己的程序写不进去、系统写得进去的，核心替用户写也要写不进去。
    let mut closed = 0;
    for (name, place) in [("系统的", folder.join("ours")), ("系统留着的", vault())] {
        let (mine, its) = (attempt(&place, "mine.txt"), get(&format!("{name}，系统写")));
        tell(&format!("{name}：用户自己{mine}，系统{its}"));
        if mine == REFUSED && its == DONE {
            closed += 1;
            must(&format!("{name}，替用户写"), get(&format!("{name}，替用户写")), REFUSED);
            must(&format!("{name}，做完系统写"), get(&format!("{name}，做完系统写")), DONE);
        }
    }
    must("有没有只有系统能写的地方", (closed > 0).to_string(), "true");

    // 核心替用户写的，用户不用提升权限就能改、能删。
    let left = folder.join(LEFT);
    println!("{}", shown("icacls", &[path(&left)]).1);
    let (admin, changed, removed) = unelevated(|| {
        let changed = attempt(&folder, LEFT);
        (is_admin(), changed, std::fs::remove_file(&left).map_err(|e| format!("{e:?}")))
    });
    must("没有提升权限时还算不算管理员", admin.to_string(), "false");
    must("没有提升权限，改", changed, DONE);
    must("没有提升权限，删", removed.map_or_else(|e| e, |()| "删掉了".into()), "删掉了");
    let _ = std::fs::remove_dir_all(&folder);
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 建一个系统身份的计划任务，跑完删掉，回它说了什么。
fn as_a_task(user: &str, folder: &Path) -> String {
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
    println!("{}", shown("schtasks", &["/query", "/tn", TASK, "/v", "/fo", "list"]).1);
    said("schtasks", &["/delete", "/f", "/tn", TASK]);
    format!("退出 {}\n{}", code.trim(), String::from_utf8_lossy(&words))
}

/// 系统身份的那一遍：什么都试一下，一样一行记下来，不判断。
fn as_the_system(folder: &Path) {
    // 测试程序自己先说了半行，另起一行。
    println!("\n自己={}", identity());
    let as_user = |work: &dyn Fn() -> String| {
        system::as_user(|| io::Result::Ok(work())).unwrap_or_else(|e| format!("换不过去：{e:?}"))
    };
    println!("替用户时={}", as_user(&identity));
    // 不看文件的主人是谁：用户自己是管理员的话，他新建的和系统新建的，主人都是管理员这一组。
    let theirs = only(&std::env::var(OWNER).unwrap(), folder.join("theirs"));
    let ours = only(SYSTEM, folder.join("ours"));
    let places = [("用户的", &theirs), ("系统的", &ours), ("系统留着的", &vault())];
    for (name, place) in places {
        println!("{name}，系统写={}", attempt(place, "mynthe-system.txt"));
        println!("{name}，替用户写={}", as_user(&|| attempt(place, "mynthe-user.txt")));
    }
    println!("平常的，替用户写={}", as_user(&|| attempt(folder, LEFT)));
    println!("做完以后={}", identity());
    for (name, place) in places {
        println!("{name}，做完系统写={}", attempt(place, "mynthe-again.txt"));
        println!("{}", shown("icacls", &[path(place)]).1);
        for file in ["mynthe-system.txt", "mynthe-user.txt", "mynthe-again.txt"] {
            println!("{}", shown("icacls", &[path(&place.join(file))]).1);
            let _ = std::fs::remove_file(place.join(file));
        }
    }
    println!("{}", shown("whoami", &["/all"]).1);
}
