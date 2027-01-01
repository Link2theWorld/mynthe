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
use system::tun::{Tun, TunError};

const SERVER: &str = "198.18.0.2";
/// 另开一个自己，开好网卡等着被强行结束。里面写网卡叫什么。
const CHILD: &str = "MYNTHE_NAMES_CHILD";
/// 写明名字的，和让我们自己挑的。
const CARDS: [&str; 2] = if cfg!(windows) { ["mynthe-names", ""] } else { ["utun", ""] };

fn said(words: &[&str]) -> String {
    let done = Command::new(words[0]).args(&words[1..]).output().unwrap();
    String::from_utf8_lossy(&done.stdout).into_owned()
}

/// 系统现在会去问谁。
fn asked() -> String {
    said(if cfg!(windows) {
        &["netsh", "interface", "ipv4", "show", "dnsservers"]
    } else {
        &["scutil", "--dns"]
    })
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
    said(&["nslookup", "-type=a", "-timeout=2", "-retry=1", "github.com", server]).contains("Name:")
}

/// 系统里记着几张这种网卡，连已经没了的也算。
#[cfg(windows)]
fn records() -> usize {
    let ask = "@(Get-PnpDevice -InstanceId 'SWD\\WINTUN\\*' -ErrorAction SilentlyContinue).Count";
    said(&["powershell", "-NoProfile", "-NonInteractive", "-Command", ask]).trim().parse().unwrap()
}

/// 只接管一小段没人用的地址，测试机自己的联网不受影响。
fn open(name: &str) -> Result<Tun, TunError> {
    Tun::open(&TunSpec {
        name: name.into(),
        address: vec![Own { ip: "198.18.0.1".parse().unwrap(), bits: 16 }],
        mtu: 1500,
        routes: Routes::Only(vec![Net::new("192.0.2.0".parse().unwrap(), 24).unwrap()]),
        except: Vec::new(),
        take_names: true,
    })
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "要管理员，会真改系统设置，只在测试机上跑"]
async fn nothing_is_left_behind() {
    assert!(std::env::var_os("MYNTHE_TEST_MACHINE").is_some(), "只许在测试机上跑");
    if let Ok(name) = std::env::var(CHILD) {
        let start = Instant::now();
        let tun = match open(&name) {
            Ok(tun) => tun,
            Err(e) => {
                println!("没开起来，用了 {:?}：{e}", start.elapsed());
                return;
            }
        };
        println!("开好了");
        std::future::pending::<()>().await;
        drop(tun);
    }
    wait(false);
    let before = asked();
    for name in CARDS {
        closed_politely(name, &before);
        // 放进任务里跑，和核心换设置时一样。
        tokio::spawn(changed_on_the_fly(name)).await.unwrap();
        wait(false);
        assert_eq!(asked(), before, "换过设置以后和原来不一样");
        killed_again_and_again(name, &before);
    }
}

fn closed_politely(name: &str, before: &str) {
    #[cfg(windows)]
    assert!(others_can_ask(before), "测试机自己就查不了域名");
    let tun = open(name).unwrap();
    wait(true);
    #[cfg(windows)]
    {
        assert!(!others_can_ask(before), "开着的时候还问得到原来那台");
        // 有人在用的名字不能抢。
        assert!(matches!(open(tun.name()), Err(TunError::Taken(_))));
    }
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
    assert!(others_can_ask(before), "关掉以后还拦着");
}

/// 换设置：旧的刚关，收发包的任务还没来得及放手，同名的新的马上就要开起来。
async fn changed_on_the_fly(name: &'static str) {
    let old = open(name).unwrap();
    let packets = old.packets();
    let pump = tokio::spawn(async move {
        let _held = packets;
        std::future::pending::<()>().await;
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    pump.abort();
    drop(old);
    drop(open(name).unwrap_or_else(|e| panic!("{name:?} 换设置以后没开起来：{e}")));
}

fn killed_again_and_again(name: &str, before: &str) {
    #[cfg(windows)]
    let at_first = records();
    for turn in 1..=3 {
        // 上一个刚被强行结束，同一个名字马上又要开得起来。
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "nothing_is_left_behind", "--nocapture"])
            .env(CHILD, name)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut said = String::new();
        let out = BufReader::new(child.stdout.take().unwrap());
        let opened = out.lines().map(Result::unwrap).any(|line| {
            said += &format!("{line}\n");
            line.contains("开好了")
        });
        assert!(opened, "{name:?} 第 {turn} 次没开起来：\n{said}");
        wait(true);
        child.kill().unwrap(); // 强行结束，它来不及收拾
        child.wait().unwrap();
    }
    wait(false);
    assert_eq!(asked(), before, "被强行结束以后和原来不一样");
    #[cfg(windows)]
    {
        assert!(others_can_ask(before), "被强行结束以后还拦着");
        let now = records();
        assert!(now <= at_first + 1, "记录越积越多：{at_first} 变成 {now}");
    }
    drop(open(name).unwrap());
    wait(false);
    #[cfg(windows)]
    assert!(records() <= at_first, "正常关掉以后还留着记录");
}
