//! 转换出来的计划要直接能跑：有口子可连，查得过。
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::process::Command;

/// 转一份配置，返回屏幕上说的话和写出来的计划。
fn convert(name: &str, config: &str) -> (String, String) {
    let folder = std::env::temp_dir().join(format!("mynthe-convert-{name}-{}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    let (from, to) = (folder.join("config.yaml"), folder.join("plan"));
    fs::write(&from, config).unwrap();
    let core = |words: &[&std::ffi::OsStr]| {
        let mut run = Command::new(env!("CARGO_BIN_EXE_mynthe"));
        let done = run.args(words).env("LC_ALL", "C").output().unwrap();
        assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
        String::from_utf8(done.stdout).unwrap()
    };
    let said = core(&["convert".as_ref(), from.as_os_str(), to.as_os_str()]);
    let plan = to.join("plan.toml");
    core(&["check".as_ref(), plan.as_os_str()]);
    let text = fs::read_to_string(&plan).unwrap();
    fs::remove_dir_all(folder).unwrap();
    (said, text)
}

const LINES: &str = "proxies:
  - { name: a, type: ss, server: 192.0.2.1, port: 8388, cipher: aes-128-gcm, password: x }
rules:
  - MATCH,a
";

fn listens(plan: &str) -> Vec<(String, bool, usize)> {
    let plan: toml::Table = plan.parse().unwrap();
    let all = plan.get("listen").and_then(|l| l.as_array()).cloned().unwrap_or_default();
    let one = |l: &toml::Value| {
        let users = l.get("users").and_then(|u| u.as_array()).map_or(0, Vec::len);
        let open = l.get("open").and_then(toml::Value::as_bool).unwrap_or(false);
        (l["address"].as_str().unwrap().to_owned(), open, users)
    };
    all.iter().map(one).collect()
}

#[test]
fn ports_written_in_the_file_come_along() {
    let (said, plan) = convert("ports", &format!("mixed-port: 7891\nsocks-port: 7892\n{LINES}"));
    let want = ["127.0.0.1:7891", "127.0.0.1:7892"].map(|a| (a.to_owned(), false, 0));
    assert_eq!(listens(&plan), want);
    assert!(said.contains("Local port: 127.0.0.1:7891"), "{said}");

    let head = "port: 7893\nallow-lan: true\nbind-address: 192.0.2.9\nauthentication: ['me:pw']\n";
    let (said, plan) = convert("lan", &format!("{head}{LINES}"));
    assert_eq!(listens(&plan), [("192.0.2.9:7893".to_owned(), true, 1)]);
    assert!(!said.contains("Only this device"), "{said}");
    let (said, _) = convert("open", &format!("port: 7893\nallow-lan: true\n{LINES}"));
    assert!(said.contains("Only this device can use it"), "{said}");
}

#[test]
fn a_file_without_ports_gets_the_usual_one() {
    let (said, plan) = convert("none", LINES);
    assert_eq!(listens(&plan), [("127.0.0.1:7890".to_owned(), false, 0)]);
    assert!(said.contains("names no local port") && said.contains("127.0.0.1:7890"), "{said}");
}

#[test]
fn the_control_api_needs_a_secret() {
    let with =
        format!("external-controller: 127.0.0.1:9090\nsecret: abc\nexternal-ui: ui\n{LINES}");
    let (said, plan) = convert("web", &with);
    let plan: toml::Table = plan.parse().unwrap();
    assert_eq!(plan["web"]["token"].as_str(), Some("abc"));
    assert!(said.contains("Control API: 127.0.0.1:9090"), "{said}");

    let (said, plan) = convert("bare", &with.replace("secret: abc\n", ""));
    assert!(!plan.contains("[web]") && said.contains("needs an address and a secret"), "{said}");
}
