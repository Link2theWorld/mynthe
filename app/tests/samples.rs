//! 说明书里的例子都要真的能用：查得过，也开得起来。
#![cfg(all(unix, feature = "standalone"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const CORE: &str = env!("CARGO_BIN_EXE_mynthe");

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

use spare::port as free;

#[test]
fn every_sample_plan_is_good_and_starts() {
    let folder = std::env::temp_dir().join(format!("mynthe-examples-{}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    let certs = root().join("e2e/certs");
    let (one, two) = (free().to_string(), free().to_string());
    // 端口小于 1024 的要管理员，证书和域名用测试的，软路由的口子只有 Linux 上开得了。
    let swaps = [
        ("0.0.0.0:443\"", format!("127.0.0.1:{one}\"")),
        ("0.0.0.0:8443\"", format!("127.0.0.1:{two}\"")),
        ("0.0.0.0:8388\"", format!("127.0.0.1:{}\"", free())),
        ("0.0.0.0:8444\"", format!("127.0.0.1:{}\"", free())),
        ("0.0.0.0:8445\"", format!("127.0.0.1:{}\"", free())),
        ("0.0.0.0:8446\"", format!("127.0.0.1:{}\"", free())),
        ("0.0.0.0:51820\"", format!("127.0.0.1:{}\"", free())),
        ("192.168.1.1:9090", "127.0.0.1:0".into()),
        ("port = 51820", format!("port = {}", free())),
        ("127.0.0.1:7890", "127.0.0.1:0".into()),
        ("vpn.example.com\"\ncert", "test.example\"\ncert".into()),
        ("/etc/mynthe/cert.pem", certs.join("good.pem").display().to_string()),
        ("/etc/mynthe/cert.key", certs.join("good.key").display().to_string()),
    ];
    let mut seen = 0;
    for file in fs::read_dir(root().join("standalone/examples")).unwrap() {
        let file = file.unwrap().path();
        let name = file.file_name().unwrap().to_str().unwrap().to_owned();
        let check = Command::new(CORE).arg("check").arg(&file).output().unwrap();
        assert!(check.status.success(), "{name}：{}", String::from_utf8_lossy(&check.stderr));
        seen += 1;
        if name == "router.toml" {
            continue;
        }
        let mut text = fs::read_to_string(&file).unwrap();
        for (old, new) in &swaps {
            text = text.replace(old, new);
        }
        let plan = folder.join(&name);
        // 2Simple 只收受信任的机构签发的证书，测试用的那张它不收。单独试，看它是不是只嫌证书。
        if let Some((rest, strict)) = text.clone().split_once("# ⑧") {
            let said = start(&plan, &format!("format = 2\n# {strict}"));
            assert!(said.contains("签发的证书") && !said.contains("Started"), "2simple：{said}");
            text.truncate(rest.len());
        }
        let said = start(&plan, &text);
        assert!(said.contains("Started"), "{name}：{said}");
    }
    assert_eq!(seen, 4);
    fs::remove_dir_all(folder).unwrap();
}

/// 开起来，看它说什么：开好了，或者为什么开不了。
fn start(plan: &Path, text: &str) -> String {
    fs::write(plan, text).unwrap();
    let mut core = Command::new(CORE)
        .arg("run")
        .arg(plan)
        .arg("--trust")
        .arg(root().join("e2e/certs/root.pem"))
        .env("LC_ALL", "C")
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = String::new();
    for line in BufReader::new(core.stderr.take().unwrap()).lines() {
        said += &line.unwrap();
        if said.contains("Started") {
            break;
        }
    }
    let _ = core.kill();
    let _ = core.wait();
    said
}
