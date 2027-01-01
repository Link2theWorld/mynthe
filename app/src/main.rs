//! 命令行外壳：读计划、启动、等停止信号。真正的活都在 `run`。

mod convert;
#[cfg(feature = "standalone")]
mod keys;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, LazyLock};

use control::{Desk, Tap};
use hello::Hello;
use model::{Draft, Secret};
use tracing::Level;
use zeroize::Zeroizing;

const USAGE: &str =
    "Usage: mynthe run <plan> [--memory <file>] [--trust <root certificate>] [--verbose]
       mynthe check <plan>
       mynthe convert <subscription> <folder>
       mynthe <channel> [--trust <root certificate>]

  run        run the plan until told to stop
  check      only check that the plan is correct
  convert    turn a Clash subscription into a plan, rule sets included
  <channel>  driven by a graphical client: connect to the channel it opened,
             reading one line with the token from standard input
  --memory   keep the chosen proxies in this file across restarts
  --trust    also trust this root certificate, for testing only
  --verbose  log what went wrong with each connection (never the destination)";

const USAGE_ZH: &str =
    "用法：mynthe run <计划文件> [--memory <文件>] [--trust <根证书>] [--verbose]
      mynthe check <计划文件>
      mynthe convert <订阅文件> <文件夹>
      mynthe <通道> [--trust <根证书>]

  run       按计划跑起来，直到收到停止信号
  check     只检查计划文件对不对
  convert   把订阅转成计划，连同规则集一起写进那个文件夹
  <通道>    由图形界面控制：连到它开好的通道，从标准输入读一行口令
  --memory  把选过的线路记在这个文件里，下次启动接着用
  --trust   额外信任一张根证书，只给测试用
  --verbose 每条连接出了什么问题也写出来（不含目标和地址）";

/// 系统说中文就给普通话，别的、认不出的都给英文。
fn say(en: &'static str, zh: &'static str) -> &'static str {
    static ZH: LazyLock<bool> = LazyLock::new(run::speaks_chinese);
    if *ZH { zh } else { en }
}

#[derive(Debug, thiserror::Error)]
enum Failed {
    #[error("{}", say(USAGE, USAGE_ZH))]
    Usage,
    #[error("{what}: {0}", what = say("Cannot read a file", "读不了文件"))]
    File(#[from] std::io::Error),
    #[error(transparent)]
    Plan(#[from] model::PlanError),
    #[error(transparent)]
    Hello(#[from] hello::HelloError),
    #[error("{what}: {0}", what = say("Cannot start", "启动失败"))]
    Start(#[from] control::DeskError),
    #[error(transparent)]
    Convert(#[from] convert::ConvertError),
    #[error(transparent)]
    Pipe(#[from] myntra::TalkError),
}

enum What {
    Run,
    Check,
    Convert(PathBuf),
    Attach,
}

struct Args {
    what: What,
    /// 计划文件，或者通道。
    at: PathBuf,
    memory: Option<PathBuf>,
    trust: Option<PathBuf>,
    verbose: bool,
}

fn main() -> ExitCode {
    match start() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn args() -> Option<Args> {
    let mut words = std::env::args_os().skip(1);
    let what = words.next()?;
    let (what, at) = match what.to_str()? {
        "run" => (What::Run, words.next()?.into()),
        "check" => (What::Check, words.next()?.into()),
        "convert" => {
            let at = words.next()?.into();
            (What::Convert(words.next()?.into()), at)
        }
        // 直接写一个完整路径的是通道的地址，Myntra 就是这样启动核心的。
        _ => (Path::new(&what).is_absolute().then_some(What::Attach)?, what.into()),
    };
    let mut args = Args { what, at, memory: None, trust: None, verbose: false };
    while let Some(word) = words.next() {
        match word.to_str()? {
            "--memory" => args.memory = Some(words.next()?.into()),
            "--trust" => args.trust = Some(words.next()?.into()),
            "--verbose" => args.verbose = true,
            _ => return None,
        }
    }
    Some(args)
}

fn start() -> Result<(), Failed> {
    run::frugal();
    #[cfg(feature = "standalone")]
    if std::env::args_os().skip(1).eq(["keys"]) {
        return Ok(keys::keys()?);
    }
    let args = args().ok_or(Failed::Usage)?;
    if !matches!(args.what, What::Attach) {
        // 只有 Myntra 接着用的时候才需要借管理员的权限。
        run::give_up()?;
    }
    if let What::Check = args.what {
        let plan = read_plan(&args.at)?.check()?;
        println!(
            "{}: {}",
            say("The plan is fine. Proxies", "计划文件没有问题，线路条数"),
            plan.lines.len()
        );
        return Ok(());
    }
    let trust = args.trust.map(|at| run::as_user(|| std::fs::read(at))).transpose()?;
    let hello = Arc::new(Hello::load(trust)?);
    if let What::Convert(folder) = &args.what {
        let said = convert::convert(&args.at, folder, run::fits(&hello))?;
        said.iter().for_each(|line| println!("{line}"));
        return Ok(());
    }
    let tap = Tap::default();
    watch_logs(&tap, args.verbose);
    more_files();
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let result = runtime.block_on(async {
        let desk = Arc::new(Desk::open(hello, tap, args.memory).await?);
        let result = if let What::Attach = args.what {
            attach(&desk, &args.at).await
        } else {
            desk.apply(read_plan(&args.at)?).await?;
            let ports: Vec<_> = desk.engine().addresses().iter().map(|a| a.port()).collect();
            tracing::info!("{} {ports:?}", say("Started, local ports", "已启动，本机端口"));
            stopped().await;
            Ok(())
        };
        tracing::info!("{}", say("Stopping", "正在停止"));
        desk.stop().await;
        result
    });
    // 查地址可能卡在系统里，不等它。
    runtime.shutdown_background();
    result
}

async fn attach(desk: &Arc<Desk>, at: &Path) -> Result<(), Failed> {
    // 口令不放命令行：别的程序看得到命令行。
    let mut line = Zeroizing::new(String::new());
    std::io::stdin().read_line(&mut line)?;
    let token = Secret::new(line.trim_end().to_owned());
    tokio::select! {
        result = myntra::attach(desk.clone(), at, &token) => Ok(result?),
        () = stopped() => Ok(()),
    }
}

fn watch_logs(tap: &Tap, verbose: bool) {
    use tracing_subscriber::prelude::*;
    // 只收自己的日志：零件的日志里可能有域名和地址。
    let ours = |most: Level| {
        tracing_subscriber::filter::FilterFn::new(move |m| {
            let ours = ["run", "control", "myntra", "mynthe", "mesh"]
                .iter()
                .any(|t| m.target().starts_with(t));
            ours && *m.level() <= most
        })
    };
    let most = if verbose { Level::DEBUG } else { Level::INFO };
    let print = tracing_subscriber::fmt::layer().with_target(false).with_writer(std::io::stderr);
    tracing_subscriber::registry()
        .with(print.with_filter(ours(most)))
        .with(tap.clone().with_filter(ours(Level::DEBUG)))
        .init();
}

fn read_plan(path: &Path) -> Result<Draft, Failed> {
    // 计划里有密码，读完就从内存里抹掉。
    let text = Zeroizing::new(std::fs::read_to_string(path)?);
    Ok(Draft::read(&text)?)
}

/// 等停止信号：终端里按 Ctrl-C，或者系统叫它结束。
async fn stopped() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// 每条连接要占一到两个文件描述符，系统默认只给 256 个，不够用。
#[cfg(unix)]
fn more_files() {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    // macOS 上再大就会被拒绝。
    const ENOUGH: u64 = 10240;
    let now = getrlimit(Resource::Nofile);
    let want = now.maximum.map_or(ENOUGH, |max| max.min(ENOUGH.max(now.current.unwrap_or(0))));
    if now.current.is_some_and(|c| c < want) {
        let _ = setrlimit(Resource::Nofile, Rlimit { current: Some(want), maximum: now.maximum });
    }
}

#[cfg(not(unix))]
fn more_files() {}
