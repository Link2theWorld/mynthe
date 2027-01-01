//! 挑出 `hello/` 里版本最新的那份数据编进程序。
//! 所以跟进新版 Chrome 只要放进新文件，程序一行不用改；要退回去，删掉新文件就行。

// 编译时用的脚本，出错就该停下来，不会进到程序里。
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::{env, fs};

fn main() {
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../hello");
    println!("cargo:rerun-if-changed={}", root.display());
    println!("cargo:rerun-if-env-changed=HELLO_DATA");
    // HELLO_DATA 用来演练：指定另一份数据，不动仓库里的文件。
    let shape = env::var("HELLO_DATA").map_or_else(|_| newest(&root), PathBuf::from);
    println!("cargo:rerun-if-changed={}", shape.display());
    let (certs, sample) = (shape.with_extension("certs"), shape.with_extension("sample"));
    let code = format!(
        "pub const SHAPE: &str = include_str!({shape:?});\n\
         pub const CERTS: &[u8] = include_bytes!({certs:?});\n\
         #[cfg(test)]\n\
         pub const SAMPLE: &[u8] = include_bytes!({sample:?});\n"
    );
    fs::write(Path::new(&env::var("OUT_DIR").unwrap()).join("data.rs"), code).unwrap();
}

fn newest(root: &Path) -> PathBuf {
    let number = |p: &PathBuf| -> Option<u32> {
        let name = p.file_name()?.to_str()?;
        name.strip_suffix(".toml")?.rsplit_once('-')?.1.parse().ok()
    };
    let files = fs::read_dir(root).unwrap().map(|e| e.unwrap().path());
    let best = files.filter_map(|p| number(&p).map(|n| (n, p))).max();
    best.expect("hello/ 里没有握手数据").1.canonicalize().unwrap()
}
