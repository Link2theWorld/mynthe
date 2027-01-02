//! 把一份订阅转成计划，写到一个文件夹里。给没有界面的机器用，也方便查“这条规则变成了什么”。

use std::collections::HashMap;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;

use import::own::LAN_NEEDS_LOGIN;
use import::{Fits, Level, Note, Options};
use model::{Draft, Listen};
use zeroize::Zeroizing;

use crate::say;

/// 配置里没写本机端口时用这个，和常见的客户端一样。
const DEFAULT_PORT: u16 = 7890;

#[derive(Debug, thiserror::Error)]
pub enum ConvertError {
    #[error("{what}: {0}", what = say("Cannot read or write a file", "读写文件"))]
    File(#[from] io::Error),
    #[error("{0}")]
    Import(#[from] import::ImportError),
    #[error("{what}: {0}", what = say("Cannot write the plan", "写不成计划"))]
    Write(#[from] toml::ser::Error),
}

/// 返回要告诉用户的话，一行一条。
pub fn convert(from: &Path, folder: &Path, fits: Fits) -> Result<Vec<String>, ConvertError> {
    let text = Zeroizing::new(std::fs::read(from)?);
    make_folder(folder)?;
    // 计划里写完整路径，从哪个文件夹启动都找得到。
    let folder = folder.canonicalize()?;
    let options =
        Options { folder: folder.join("rule-sets"), parts: HashMap::new(), fits: Some(fits) };
    let mut done = import::subscription(&text, &options)?;
    let mut ports = Vec::new();
    add_doors(&text, &mut done.draft, &mut done.notes, &mut ports);
    for (path, data) in &done.files {
        if let Some(parent) = path.parent() {
            make_folder(parent)?;
        }
        private(path)?.write_all(data)?;
    }
    let plan = Zeroizing::new(toml::to_string(&done.draft)?);
    let path = folder.join("plan.toml");
    private(&path)?.write_all(plan.as_bytes())?;

    let mut said: Vec<String> = done
        .notes
        .iter()
        .filter(|n| n.level != Level::Ignored)
        .map(|n| {
            let what = if n.level == Level::Dropped {
                say("Dropped", "丢掉了")
            } else {
                say("Changed", "有改动")
            };
            format!("{what}: {} {}", n.name, n.why)
        })
        .collect();
    said.extend(done.wanted.iter().map(|(name, _)| {
        format!("{}: {name}", say("A proxy provider was not downloaded", "还缺一份线路，没有下载"))
    }));
    said.extend(ports);
    said.push(format!("{}: {}", say("Written", "写好了"), path.display()));
    Ok(said)
}

/// 开给别的设备用的口子没写谁能连。
pub fn needs_login() -> &'static str {
    say(
        "Only this device can use it. To let others in, add users with a name and a password",
        "只有这台机器能用。要给别的设备用，在 users 里写上名字和密码",
    )
}

/// 把配置里写的本机口子和网页控制接口带过来，一个口子都没写的给一个默认的，不然跑起来没有地方可连。
/// `said` 里写上开了哪些。
fn add_doors(text: &[u8], draft: &mut Draft, notes: &mut Vec<Note>, said: &mut Vec<String>) {
    // 分享链接之类没有口子可写，当作没写。
    let doors = import::own::doors(text).ok();
    let (mut listen, mut asked_web) = (Vec::new(), false);
    if let Some(doors) = doors {
        (listen, asked_web, draft.web) = (doors.listen, doors.asked_web, doors.web);
        // 没口令这件事下面单独说。
        let later = |n: &Note| &*n.name == "external-controller" || *n.why == *LAN_NEEDS_LOGIN;
        notes.extend(doors.notes.into_iter().filter(|n| !later(n)));
    }
    let chosen = !listen.is_empty();
    if !chosen {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, DEFAULT_PORT));
        listen.push(Listen {
            name: "local".into(),
            address,
            open: false,
            users: Vec::new(),
            to: None,
        });
    }
    for door in &listen {
        let what = if chosen {
            say("Local port", "本机端口")
        } else {
            say("The file names no local port, so this one is used", "配置里没写本机端口，用默认的")
        };
        said.push(format!("{what}: {}", door.address));
        if door.needs_login() {
            said.push(format!("  {}", needs_login()));
        }
    }
    draft.listen = listen;
    match &draft.web {
        Some(web) => {
            said.push(format!("{}: {}", say("Control API", "网页控制接口"), web.address));
        }
        None if asked_web => said.push(
            say(
                "Control API left out: external-controller needs an address and a secret",
                "网页控制接口没带过来：external-controller 要写对地址，还要有口令（secret）",
            )
            .into(),
        ),
        None => {}
    }
}

/// 里面有密码，别的用户不能看。
fn make_folder(path: &Path) -> io::Result<()> {
    let mut maker = DirBuilder::new();
    maker.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut maker, 0o700);
    maker.create(path)
}

fn private(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}
