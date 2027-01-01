//! 真开虚拟网卡、真改系统的域名设置：开着时系统先来问我们，关掉、被强行结束以后都不留下。
//! 只在测试机上跑，要管理员。没写 `MYNTHE_TEST_MACHINE=1` 就不肯跑，免得误伤谁的电脑。
//!
//! `MYNTHE_TEST_MACHINE=1 cargo test -p system --test names_real -- --ignored --test-threads=1`

#![cfg(any(target_os = "macos", windows))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use model::{Net, Own, Routes, TunSpec};
use system::tun::Tun;

const SERVER: &str = "198.18.0.2";
const CHILD: &str = "MYNTHE_NAMES_CHILD";

/// 系统现在会去问谁。
fn asked() -> String {
    let words: &[&str] = if cfg!(windows) {
        &["netsh", "interface", "ipv4", "show", "dnsservers"]
    } else {
        &["scutil", "--dns"]
    };
    let done = Command::new(words[0]).args(&words[1..]).output().unwrap();
    String::from_utf8_lossy(&done.stdout).into_owned()
}

fn wait(there: bool) {
    let start = Instant::now();
    while asked().contains(SERVER) != there {
        assert!(start.elapsed() < Duration::from_secs(3), "应该{}：{}", there, asked());
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// 别的程序指名去问系统原来那台服务器，问不问得到。Windows 查一次会把每张网卡的都问一遍，
/// 所以开着的时候要问不到，不然就漏了。Mac 只问排在最前的那台，不用拦。
#[cfg(windows)]
fn others_can_ask(old: &str) -> bool {
    let ip = |word: &&str| word.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| !ip.is_loopback());
    let server = old.split_whitespace().find(ip).expect("测试机没有域名服务器");
    let words = ["-type=a", "-timeout=2", "-retry=1", "github.com", server];
    let done = Command::new("nslookup").args(words).output().unwrap();
    String::from_utf8_lossy(&done.stdout).contains("Name:")
}

/// 只接管一小段没人用的地址，测试机自己的联网不受影响。
fn open() -> Tun {
    try_open().unwrap()
}

fn try_open() -> Result<Tun, system::tun::TunError> {
    let name = if cfg!(windows) { "mynthe-names" } else { "utun" };
    Tun::open(&TunSpec {
        name: name.into(),
        address: vec![Own { ip: "198.18.0.1".parse().unwrap(), bits: 16 }],
        mtu: 1500,
        routes: Routes::Only(vec![Net::new("192.0.2.0".parse().unwrap(), 24).unwrap()]),
        except: Vec::new(),
        take_names: true,
    })
}

#[tokio::test]
#[ignore = "要管理员，会真改系统设置，只在测试机上跑"]
async fn nothing_is_left_behind() {
    assert!(std::env::var_os("MYNTHE_TEST_MACHINE").is_some(), "只许在测试机上跑");
    if std::env::var_os(CHILD).is_some() {
        let tun = open();
        println!("开好了");
        std::future::pending::<()>().await;
        drop(tun);
    }
    wait(false);
    let before = asked();
    #[cfg(windows)]
    assert!(others_can_ask(&before), "测试机自己就查不了域名");
    let tun = open();
    wait(true);
    #[cfg(windows)]
    assert!(!others_can_ask(&before), "开着的时候还问得到原来那台");
    #[cfg(target_os = "macos")]
    {
        // 补充的那条排在最前，原来的一条不少。
        let now = asked();
        let first = now.split("resolver #2").next().unwrap();
        assert!(first.contains(SERVER) && first.contains("Supplemental"), "{now}");
        for line in before.lines().filter(|l| l.contains("nameserver")) {
            assert!(now.contains(line.trim_start()), "少了 {line}");
        }
    }
    tun.renew().unwrap();
    wait(true);
    drop(tun);
    wait(false);
    assert_eq!(asked(), before, "关掉以后和原来不一样");
    #[cfg(windows)]
    assert!(others_can_ask(&before), "关掉以后还拦着");

    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "nothing_is_left_behind", "--nocapture"])
        .env(CHILD, "1")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let out = BufReader::new(child.stdout.take().unwrap());
    assert!(out.lines().any(|l| l.unwrap().contains("开好了")));
    wait(true);
    child.kill().unwrap(); // 强行结束，它来不及收拾
    child.wait().unwrap();
    wait(false);
    assert_eq!(asked(), before, "被强行结束以后和原来不一样");
    #[cfg(windows)]
    assert!(others_can_ask(&before), "被强行结束以后还拦着");

    // 网卡没了，名字还登记在系统里，不能当成有人在用。
    let again = open();
    wait(true);
    // 真有人在用的，不能抢。
    #[cfg(windows)]
    assert!(matches!(try_open(), Err(system::tun::TunError::Taken)));
    drop(again);
    wait(false);
}
