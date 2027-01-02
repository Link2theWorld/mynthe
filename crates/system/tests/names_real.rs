//! 真开虚拟网卡、真改系统的域名设置：开着时系统先来问我们，关掉、被强行结束以后都不留下。
//! 只在测试机上跑，要管理员。没写 `MYNTHE_TEST_MACHINE=1` 就不肯跑，免得误伤谁的电脑。
//!
//! `MYNTHE_TEST_MACHINE=1 cargo test -p system --test names_real -- --ignored --test-threads=1`

#![cfg(any(target_os = "macos", windows))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use model::{Net, Own, Routes, TunSpec};
use system::tun::{Tun, TunError};

// 替用户碰文件的那一条，也在这里一起跑。
#[cfg(windows)]
#[path = "owner_real.rs"]
mod owner_real;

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

/// 直接写出去：测试过了的话，`println!` 说的会被吞掉，日志里就看不到了。
#[cfg(windows)]
fn tell(text: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stdout(), "{text}");
}

/// 系统照着查重名的登记，一张网卡一个文件夹。
#[cfg(windows)]
const CARDS_KEPT: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}";

/// 没过的时候，把系统记着的网卡全写进日志：叫什么、是什么设备、还在不在。
struct Look;

impl Drop for Look {
    fn drop(&mut self) {
        #[cfg(windows)]
        if std::thread::panicking() {
            let ask = r"Get-ChildItem -LiteralPath ('Registry::' + $args[0]) | ForEach-Object {
                $c = Get-ItemProperty -LiteralPath ($_.PSPath + '\Connection') -ErrorAction SilentlyContinue
                if ($c) {
                    $d = Get-PnpDevice -InstanceId $c.PnpInstanceID -ErrorAction SilentlyContinue
                    '{0} | {1} | {2} | {3} | {4}' -f $c.Name, $_.PSChildName, $c.PnpInstanceID, $d.FriendlyName, $d.Present
                }
            }
            Get-NetAdapter -IncludeHidden | Sort-Object Name |
                ForEach-Object { '{0} | {1} | {2} | {3}' -f $_.Name, $_.InterfaceGuid, $_.InterfaceDescription, $_.Status }";
            let ask = ask.replace("$args[0]", &format!("'{CARDS_KEPT}'"));
            let ask = ask.replace("HKLM\\", "HKEY_LOCAL_MACHINE\\");
            tell("== 登记着的：名字 | 编号 | 设备 | 描述 | 还在不在；下面是接口表里的 ==");
            tell(&said(&["powershell", "-NoProfile", "-NonInteractive", "-Command", &ask]));
        }
    }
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

fn only_on_test_machines() {
    assert!(std::env::var_os("MYNTHE_TEST_MACHINE").is_some(), "只许在测试机上跑");
}

/// 另开一个自己，网卡开好了才回来。没开起来的话，给出它说了什么。
fn start(name: &str, told: &[(&str, &str)]) -> Result<Child, String> {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "nothing_is_left_behind", "--nocapture"])
        .env(CHILD, name)
        .envs(told.iter().copied())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = String::new();
    let mut out = BufReader::new(child.stdout.take().unwrap()).lines().map(Result::unwrap);
    let opened = out.any(|line| {
        said += &format!("{line}\n");
        line.contains("开好了")
    });
    if opened {
        return Ok(child);
    }
    child.wait().unwrap();
    Err(said)
}

/// 强行结束，它来不及收拾。
fn kill(mut child: Child) {
    child.kill().unwrap();
    child.wait().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "要管理员，会真改系统设置，只在测试机上跑"]
async fn nothing_is_left_behind() {
    only_on_test_machines();
    let _look = Look;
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
        let child = start(name, &[]);
        let child = child.unwrap_or_else(|e| panic!("{name:?} 第 {turn} 次没开起来：\n{e}"));
        wait(true);
        kill(child);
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

/// 不接 IPv6 时：网卡上没有 IPv6 地址也开得起来，去 IPv6 的连接马上失败，软件好改用 IPv4。
/// IPv4 一段都不接，测试机自己的联网不受影响。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "要管理员，会真改系统设置，只在测试机上跑"]
async fn v6_fails_at_once_when_it_is_off() {
    only_on_test_machines();
    let _look = Look;
    for name in CARDS {
        let tun = Tun::open(&TunSpec {
            name: name.into(),
            address: vec![Own { ip: "198.18.0.1".parse().unwrap(), bits: 16 }],
            mtu: 1500,
            routes: Routes::All,
            except: vec![Net::new("0.0.0.0".parse().unwrap(), 0).unwrap()],
            take_names: false,
        });
        let tun = tun.unwrap_or_else(|e| panic!("{name:?} 没开起来：{e}"));
        let packets = tun.packets();
        let pump = tokio::spawn(async move {
            let mut got = Vec::new();
            while packets.recv(&mut got).await.is_ok() {}
            got.len()
        });
        #[cfg(target_os = "macos")]
        {
            let way = said(&["route", "-n", "get", "-inet6", "2606:4700::1111"]);
            assert!(way.contains(&format!("interface: {}", tun.name())), "没接过来：{way}");
        }
        let begin = Instant::now();
        let connect = tokio::net::TcpStream::connect("[2606:4700::1111]:443");
        let done = tokio::time::timeout(Duration::from_secs(10), connect).await;
        let (took, done) = (begin.elapsed(), done.map(|r| r.map(drop)));
        println!("{name:?}：{took:?} 后 {done:?}");
        assert!(took < Duration::from_millis(500), "要马上失败，用了 {took:?}：{done:?}");
        // Windows 是一开口就被拦下，Mac 是网卡里回了“没开”。是别的原因的话，说明没走到我们这里。
        let want = if cfg!(windows) { "PermissionDenied" } else { "ConnectionRefused" };
        let why = done.unwrap().unwrap_err();
        assert_eq!(format!("{:?}", why.kind()), want, "{why}");
        tun.renew().unwrap();
        drop(tun);
        assert_eq!(pump.await.unwrap(), 0, "IPv6 的报文不该交上去");
    }
}

/// 启动的程序给了编号、描述、锁的名字，就照着用；占着的时候不抢；这几样都不说出去。
#[cfg(windows)]
#[test]
#[ignore = "要管理员，会真改系统设置，只在测试机上跑"]
fn the_card_is_what_it_was_told_to_be() {
    only_on_test_machines();
    let _look = Look;
    const ID: &str = "6F0E4C52-93B1-4E0A-9D55-2B7C1A8E4F30";
    const OTHER_ID: &str = "1D2B7A94-5C08-4F6E-8E17-90A3C4D5B6F7";
    const LOCK: &str = "q7f3k9x2";
    const OTHER_LOCK: &str = "m4t8w1z6";
    const ABOUT: &str = "Plain Network Card";
    let told = |id: &'static str, lock: &'static str| {
        [("MYNTHE_CARD_ID", id), ("MYNTHE_CARD_ABOUT", ABOUT), ("MYNTHE_CARD_LOCK", lock)]
    };
    let card = |name: &str| {
        let ask = format!(
            "Get-NetAdapter -Name '{name}' -ErrorAction SilentlyContinue | \
             ForEach-Object {{ $_.InterfaceGuid + ' ' + $_.InterfaceDescription }}"
        );
        said(&["powershell", "-NoProfile", "-NonInteractive", "-Command", &ask]).trim().to_owned()
    };
    let is_ours = |name: &str| {
        let now = card(name);
        println!("{name}：{now}");
        assert!(now.to_uppercase().contains(ID) && now.contains(ABOUT), "{name}：{now}");
    };
    let at_first = records();
    let first = start("mynthe-one", &told(ID, LOCK)).unwrap_or_else(|e| panic!("没开起来：\n{e}"));
    is_ours("mynthe-one");
    for (id, lock) in [(OTHER_ID, LOCK), (ID, OTHER_LOCK)] {
        let said = start("mynthe-two", &told(id, lock)).map(kill).expect_err("占着的也抢过来了");
        assert!(said.contains("没开起来"), "{said}");
        for secret in [ID, OTHER_ID, LOCK, OTHER_LOCK, ABOUT] {
            let (said, secret) = (said.to_lowercase(), secret.to_lowercase());
            assert!(!said.contains(&secret), "说出去了：{said}");
        }
    }
    is_ours("mynthe-one");

    // 被强行结束以后，同一个编号换个名字接着用，旧名字不留。
    kill(first);
    let again = start("mynthe-two", &told(ID, LOCK)).unwrap_or_else(|e| panic!("没开起来：\n{e}"));
    is_ours("mynthe-two");
    assert_eq!(card("mynthe-one"), "");
    kill(again);
    for bad in [("MYNTHE_CARD_ID", "0123456789"), ("MYNTHE_CARD_LOCK", "a\\b")] {
        let said = start("mynthe-one", &[bad]).map(kill).expect_err("写错了也开起来了");
        assert!(said.contains(bad.0) && !said.contains(bad.1), "{said}");
    }
    wait(false);
    let now = records();
    assert!(now <= at_first + 1, "记录越积越多：{at_first} 变成 {now}");
}

/// 一张早就不在的网卡，接口表里没有它，只剩名字还登记着。丢掉就抹掉。
#[cfg(windows)]
struct Gone(String);

#[cfg(windows)]
impl Gone {
    fn new(id: &str, name: &str, device: &str) -> Self {
        let gone = Self(format!(r"{CARDS_KEPT}\{{{id}}}"));
        let at = gone.place();
        for (what, text) in [("Name", name), ("PnpInstanceID", device)] {
            said(&["reg", "add", &at, "/v", what, "/t", "REG_SZ", "/d", text, "/f"]);
        }
        assert!(gone.shown().contains(name), "没登记上：{}", gone.shown());
        gone
    }

    fn place(&self) -> String {
        format!(r"{}\Connection", self.0)
    }

    /// 现在登记的是什么。
    fn shown(&self) -> String {
        said(&["reg", "query", &self.place(), "/v", "Name"]).trim().to_owned()
    }
}

#[cfg(windows)]
impl Drop for Gone {
    fn drop(&mut self) {
        said(&["reg", "delete", &self.0, "/f"]);
    }
}

/// 名字被早就不在的网卡占着时，系统会悄悄在后面加个号码。没写名字的换一个，一定开得起来；
/// 写明名字的不许悄悄换；占着它的是没了的 Wintun 网卡（换过编号、升级以后），要能接着用这个名字。
#[cfg(windows)]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "要管理员，会真改系统设置，只在测试机上跑"]
async fn a_name_held_by_a_card_long_gone() {
    only_on_test_machines();
    let _look = Look;
    const OLD: &str = "5B8E2D10-7C43-4F19-A6D2-E0934B7F1C58";
    const MOVED: [&str; 2] =
        ["A41C7E93-0D52-4B86-9F3E-61D8B25C07FA", "C96F3B08-E2A7-4D15-8B40-7A15F9D3E624"];
    wait(false);
    let free = |when: &str| {
        let start = Instant::now();
        let tun = open("").unwrap_or_else(|e| panic!("{when}，没写名字也开不起来：{e}"));
        let (name, took) = (tun.name().to_owned(), start.elapsed());
        drop(tun);
        wait(false);
        tell(&format!("{when}，没写名字：{name}，用了 {took:?}"));
        name
    };
    let name = free("名字没人占");
    let old = Gone::new(OLD, &name, r"PCI\VEN_1AF4&DEV_1000&SUBSYS_00000000&REV_00\0");
    let others: Vec<_> = (0..3).map(|_| free("名字被占着")).collect();
    let strict = open(&name).map(|tun| tun.name().to_owned());
    wait(false);
    tell(&format!("名字被占着，写明要 {name}：{strict:?}，登记的是 {}", old.shown()));
    drop(old);

    let old = Gone::new(OLD, "mynthe-old", &format!(r"SWD\WINTUN\{{{OLD}}}"));
    let again = open("mynthe-old").map(|tun| tun.name().to_owned());
    wait(false);
    tell(&format!("没了的 Wintun 占着，写明要它：{again:?}，登记的变成 {}", old.shown()));
    drop(old);

    // 真的开一张、强行结束，再换个编号用同一个名字。
    let moved = MOVED.map(|id| {
        let child = start("mynthe-moved", &[("MYNTHE_CARD_ID", id)])?;
        wait(true);
        kill(child);
        Ok::<_, String>(())
    });
    wait(false);
    tell(&format!("强行结束以后换个编号，用同一个名字：{moved:?}"));

    // 都试完、都写进日志了再判断，一趟就看得全。
    for other in &others {
        let number = other.strip_prefix("Ethernet ").and_then(|n| n.parse::<u32>().ok());
        assert!(number.is_some() && *other != name, "不像系统自己起的，或者撞名了：{other}");
        assert_eq!(*other, others[0], "每次都换，会越攒越多");
    }
    assert_eq!(again.unwrap(), "mynthe-old");
    assert!(moved.iter().all(Result::is_ok), "换了编号就开不起来：{moved:?}");
    // 写明名字的，要么照着开，要么说开不了，不许悄悄换一个。
    match strict {
        Ok(got) => {
            assert_eq!(got.to_lowercase(), name.to_lowercase(), "悄悄换了名字");
            tell("假的旧记录没骗过系统：这一趟只看到挑名字时会绕开它，没试到系统真的改名");
        }
        Err(TunError::Renamed(got)) => tell(&format!("系统改成了 {got}，写明名字的照样不开")),
        Err(e) => panic!("不是名字的事：{e}"),
    }
}
