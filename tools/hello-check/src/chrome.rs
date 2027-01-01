//! 开一个干净的 Chrome，让它连本机的端口，把它打的招呼录下来。

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::time::timeout;

use crate::Outcome;

/// 只在本机用的假域名，不会去查。
pub const NAME: &str = "hello.example";

fn program() -> PathBuf {
    let guess = if cfg!(target_os = "macos") {
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    } else if cfg!(windows) {
        r"C:\Program Files\Google\Chrome\Application\chrome.exe"
    } else {
        "/usr/bin/google-chrome"
    };
    std::env::var_os("CHROME").map_or_else(|| guess.into(), PathBuf::from)
}

pub fn version() -> Outcome<String> {
    let out = std::process::Command::new(program()).arg("--version").output();
    let out = out.map_err(|e| format!("找不到 Chrome：{e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let last = text.rsplit(' ').next().filter(|v| v.starts_with(|c: char| c.is_ascii_digit()));
    last.map(String::from).ok_or_else(|| "看不出 Chrome 的版本".into())
}

pub async fn record(times: usize) -> Outcome<Vec<Vec<u8>>> {
    let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let mut out = Vec::new();
    // 连不上时 Chrome 只重试几次，所以要多开几回。
    for _ in 0..times {
        let profile = std::env::temp_dir().join(format!("hello-check-{port}"));
        let mut chrome = Command::new(program())
            .arg("--headless=new")
            .arg(format!("--user-data-dir={}", profile.display()))
            .args(["--no-first-run", "--no-default-browser-check", "--no-proxy-server"])
            .args(["--disable-background-networking", "--disable-component-update"])
            // 除了我们的假域名，别的一律解析失败：保证它不会连到外面去。
            .arg(format!("--host-resolver-rules=MAP {NAME} 127.0.0.1, MAP * ~NOTFOUND"))
            .arg(format!("https://{NAME}:{port}/"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("开不了 Chrome：{e}"))?;
        while out.len() < times {
            let next = timeout(Duration::from_secs(4), listener.accept()).await;
            let Ok(Ok((mut conn, _))) = next else { break };
            if let Some(record) = first_record(&mut conn).await {
                out.push(record);
            }
        }
        let _ = chrome.kill().await;
        let _ = std::fs::remove_dir_all(&profile);
        if out.len() >= times {
            break;
        }
    }
    if out.is_empty() { Err("Chrome 没有连过来".into()) } else { Ok(out) }
}

/// 收下头一条 TLS 记录。
pub async fn first_record(conn: &mut TcpStream) -> Option<Vec<u8>> {
    let read = async {
        let mut head = [0; 5];
        conn.read_exact(&mut head).await.ok()?;
        let len = usize::from(u16::from_be_bytes([head[3], head[4]]));
        let mut out = head.to_vec();
        out.resize(5 + len, 0);
        conn.read_exact(&mut out[5..]).await.ok()?;
        Some(out)
    };
    timeout(Duration::from_secs(5), read).await.ok()?
}
