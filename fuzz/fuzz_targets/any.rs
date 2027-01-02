//! 所有报文共用一个程序，用环境变量 `WHAT` 挑测哪一种；`WHAT=名单` 列出有哪些。
#![no_main]

use std::sync::LazyLock;

type Entry = (&'static str, fn(&[u8]));

fn all() -> Vec<Entry> {
    let plan: Entry = ("plan", |data| {
        if let Ok(text) = std::str::from_utf8(data) {
            let _ = model::Plan::parse(text);
        }
    });
    // 新加一块就在这里登记，不然等于没测。`scripts/rules.py` 会核对。
    let blocks = [
        intake::FUZZ,
        hello::FUZZ,
        names::FUZZ,
        route::FUZZ,
        web::FUZZ,
        system::FUZZ,
        three::FUZZ,
        system::tun::FUZZ,
        stack::FUZZ,
        import::FUZZ,
        control::FUZZ,
        peek::FUZZ,
        mesh::FUZZ,
        myntra::FUZZ,
    ];
    let lines = line::KINDS.iter().flat_map(|k| k.fuzz);
    let servers = serve::KINDS.iter().flat_map(|k| k.fuzz);
    lines.chain(servers).chain(blocks.into_iter().flatten()).copied().chain([plan]).collect()
}

static CHOSEN: LazyLock<fn(&[u8])> = LazyLock::new(|| {
    let want = std::env::var("WHAT").unwrap_or_default();
    if want == "list" {
        all().iter().for_each(|(name, _)| println!("{name}"));
        std::process::exit(0);
    }
    all().into_iter().find(|(name, _)| *name == want).expect("没有这个入口").1
});

libfuzzer_sys::fuzz_target!(|data: &[u8]| CHOSEN(data));
