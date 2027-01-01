//! 手头有真的 mrs 文件时才跑：`MYNTHE_MRS=文件夹 cargo test -p route --test real_mrs -- --ignored --nocapture`。
//! 文件夹里放 `名字.mrs` 和官方程序转出来的 `名字.txt`，两份必须一模一样。
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::net::IpAddr;
use std::path::Path;
use std::time::Instant;

use model::{Geo, SetFormat, SetKind, SetSpec, When};
use route::Book;

fn open(path: &Path, kind: SetKind, format: SetFormat) -> Book {
    let set = SetSpec { name: "s".into(), kind, format, path: path.to_owned(), update: None };
    Book::open(&Geo::default(), &[set], None).unwrap()
}

#[test]
#[ignore]
fn same_as_the_original() {
    let folder = std::env::var_os("MYNTHE_MRS").expect("要写明文件夹");
    let folder = Path::new(&folder);
    let list = std::fs::read_to_string(folder.join("cn_domain.txt")).unwrap();
    let begun = Instant::now();
    let packed = open(&folder.join("cn_domain.mrs"), SetKind::Names, SetFormat::Mrs);
    println!("读域名 {:?}，{:?}", begun.elapsed(), packed.set_stats("s"));
    let plain = open(&folder.join("cn_domain.txt"), SetKind::Names, SetFormat::Text);
    println!("文字版 {:?}", plain.set_stats("s"));
    let set = || [When::Set(vec!["s".into()])];
    let (a, b) = (packed.names(&set()).unwrap(), plain.names(&set()).unwrap());
    let mut hits = 0;
    for name in list.lines() {
        let bare = name.trim_start_matches(['+', '*', '.']);
        for ask in [bare.to_owned(), format!("x.{bare}"), format!("x.y.{bare}"), format!("x{bare}")]
        {
            assert_eq!(a(&ask), b(&ask), "{ask}");
            hits += usize::from(a(&ask));
        }
    }
    println!("命中 {hits}");

    let list = std::fs::read_to_string(folder.join("cn_ip.txt")).unwrap();
    let begun = Instant::now();
    let packed = open(&folder.join("cn_ip.mrs"), SetKind::Addresses, SetFormat::Mrs);
    println!("读网段 {:?}，{:?}", begun.elapsed(), packed.set_stats("s"));
    let plain = open(&folder.join("cn_ip.txt"), SetKind::Addresses, SetFormat::Text);
    let (a, b) = (packed.addresses(&set()).unwrap(), plain.addresses(&set()).unwrap());
    for net in list.lines() {
        let base: IpAddr = net.split('/').next().unwrap().parse().unwrap();
        let before = match base {
            IpAddr::V4(ip) => IpAddr::V4((u32::from(ip).wrapping_sub(1)).into()),
            IpAddr::V6(ip) => IpAddr::V6((u128::from(ip).wrapping_sub(1)).into()),
        };
        assert!(a(base));
        assert_eq!(a(before), b(before), "{before}");
    }
}
