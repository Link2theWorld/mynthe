//! 把一份订阅转成计划，写到一个文件夹里。给没有界面的机器用，也方便查“这条规则变成了什么”。

use std::collections::HashMap;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use import::{Fits, Level, Options};
use zeroize::Zeroizing;

use crate::say;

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
    let done = import::subscription(&text, &options)?;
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
    said.push(format!("{}: {}", say("Written", "写好了"), path.display()));
    Ok(said)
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
