//! 检查工具：真 Chrome 的握手长什么样，我们发的一不一样。全程不出本机。
//!
//! ```text
//! hello-check compare                     录一次真 Chrome，和现在的数据、和我们发的逐项比
//! hello-check update <证书数据文件夹>     写出新版本的数据文件，并列出和上一版的差别
//! hello-check self                        只比我们自己发的（不需要 Chrome，自动检查用）
//! ```
//! 环境变量 `CHROME` 可以指定浏览器程序的位置。用法见根目录的 `docs/follow-chrome_zh.md`。

mod certs;
mod chrome;
mod ours;
mod report;

use std::path::Path;
use std::process::ExitCode;

use hello::normal::{Seen, differences, merge};
use hello::shape::Shape;

/// 录几次。假 ECH 的长度有四种，录够次数才能都见到。
const TIMES: usize = 24;

type Outcome<T> = Result<T, String>;

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args.as_slice() {
        ["compare"] => compare().await,
        ["update", certs] => update(Path::new(certs)).await,
        ["self"] => ours_match(&current()).await,
        _ => Err("用法：hello-check compare | update <证书数据文件夹> | self".into()),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn current() -> Shape {
    hello::Hello::load(None).expect("编进程序的握手数据是坏的").shape
}

async fn record() -> Outcome<(String, Vec<Seen>, Vec<Vec<u8>>)> {
    let version = chrome::version()?;
    println!("正在录 Chrome {version} 的握手……");
    let raw = chrome::record(TIMES).await?;
    let seen = raw.iter().map(|r| Seen::from_record(r).map_err(|e| e.to_string()));
    let seen = seen.collect::<Outcome<Vec<_>>>()?;
    println!("录到 {} 次", seen.len());
    Ok((version, seen, raw))
}

async fn compare() -> Outcome<()> {
    let shape = current();
    let (version, seen, _) = record().await?;
    if version != shape.version {
        println!("注意：数据文件是 {}，这台电脑上是 {version}", shape.version);
    }
    let bad: Vec<String> = seen.iter().flat_map(|s| differences(s, &shape)).collect();
    verdict("真 Chrome 和数据文件", &bad)?;
    ours_match(&shape).await
}

async fn ours_match(shape: &Shape) -> Outcome<()> {
    for (name, records) in [
        ("REALITY 用的握手", ours::reality(TIMES).await?),
        ("Naive 用的握手", ours::browser(TIMES).await?),
    ] {
        let mut bad = Vec::new();
        for record in &records {
            let seen = Seen::from_record(record).map_err(|e| format!("{name}：{e}"))?;
            bad.extend(differences(&seen, shape));
        }
        verdict(&format!("{name}和数据文件"), &bad)?;
    }
    Ok(())
}

fn verdict(what: &str, bad: &[String]) -> Outcome<()> {
    if bad.is_empty() {
        println!("✓ {what}：逐项一致");
        return Ok(());
    }
    let mut unique: Vec<&String> = bad.iter().collect();
    unique.sort();
    unique.dedup();
    unique.iter().for_each(|d| println!("  - {d}"));
    Err(format!("✗ {what}：有 {} 处不一样", unique.len()))
}

async fn update(source: &Path) -> Outcome<()> {
    let old = current();
    let (version, seen, raw) = record().await?;
    let (shuffle, merged) = merge(&seen)?;
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../hello");
    let major = version.split('.').next().unwrap_or("0");
    let base = folder.join(format!("chrome-{major}"));

    let text = report::toml(&version, shuffle, &merged);
    let shape = Shape::parse(&text).map_err(|e| format!("写出来的数据自己读不回去：{e}"))?;
    let ids = shape.strings(hello::shape::ext::TRUST_ANCHORS);
    let certs = certs::collect(source, &ids)?;
    let save = |ext: &str, data: &[u8]| {
        let path = base.with_extension(ext);
        std::fs::write(&path, data).map_err(|e| format!("写不了 {}：{e}", path.display()))
    };
    save("toml", text.as_bytes())?;
    save("certs", &certs.packed)?;
    save("certs.txt", certs.listing.as_bytes())?;
    save("sample", &report::scrub(raw.first().ok_or("没有录像")?)?)?;

    println!("已写出 {}", base.with_extension("toml").display());
    let changes = report::changes(&old, &shape);
    if changes.is_empty() {
        println!("和 {} {} 比，握手没有变化。", old.browser, old.version);
    } else {
        println!("和 {} {} 比，变了这些：", old.browser, old.version);
        changes.iter().for_each(|c| println!("  - {c}"));
    }
    println!("接下来运行 ./check.sh，会用新数据重新编译并核对我们发的握手。");
    Ok(())
}
