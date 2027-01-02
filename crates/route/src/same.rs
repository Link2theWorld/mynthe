//! 合成一张表以后，答案必须和一条条看下来的一样：随机造规则和连接，两边对。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use model::{Geo, Host, LineId, Program, Rule, To, Transport, When};

use crate::compile::compile_rules;
use crate::geo::GeoStore;
use crate::set::SetSlot;
use crate::tests::Rng;
use crate::{Entry, Facts, Next, Rules};

fn no_data() -> GeoStore {
    GeoStore::open(&Geo::default(), None)
}

/// 名字和地址都只有很少几种，才会老是撞上。
fn name(rng: &mut Rng) -> String {
    let labels = ["a", "b", "A", "例"];
    let mut text = String::new();
    for _ in 0..rng.range(4) {
        text += labels[rng.range(labels.len())];
        text += ".";
    }
    text + ["x", "y", "X"][rng.range(3)]
}

fn ip(rng: &mut Rng) -> IpAddr {
    let last = [0_u8, 1, 128, 255][rng.range(4)];
    match rng.range(5) {
        0 => format!("2001:db8::{last}").parse().unwrap(),
        1 => format!("::ffff:10.0.0.{last}").parse().unwrap(),
        2 => format!("10.1.{last}.1").parse().unwrap(),
        _ => format!("10.0.0.{last}").parse().unwrap(),
    }
}

fn net(rng: &mut Rng) -> Box<str> {
    let ip = ip(rng);
    let bits = match ip {
        IpAddr::V4(_) => [0, 8, 15, 16, 24, 25, 32][rng.range(7)],
        IpAddr::V6(_) => [0, 32, 64, 96, 120, 127, 128][rng.range(7)],
    };
    format!("{ip}/{bits}").into()
}

fn some<T>(rng: &mut Rng, make: fn(&mut Rng) -> T) -> Vec<T> {
    (0..rng.range(4)).map(|_| make(rng)).collect()
}

fn when(rng: &mut Rng, depth: usize) -> When {
    let names = |rng: &mut Rng| -> Vec<Box<str>> { some(rng, |rng| name(rng).into()) };
    let inner = |rng: &mut Rng| some(rng, |rng| when(rng, 3));
    match rng.range(if depth > 1 { 12 } else { 18 }) {
        0..=3 => When::Name(names(rng)),
        4..=7 => When::Suffix(names(rng)),
        8..=10 => When::Address(some(rng, net)),
        11 => When::Known(Box::new(When::Address(some(rng, net)))),
        12 if rng.range(4) == 0 => When::Unsure,
        12 => When::Keyword(vec!["a.".into()]),
        13 => When::Program(vec!["浏览器".into()]),
        14 => When::Set(vec!["没取到".into()]),
        15 => When::All(inner(rng)),
        16 => When::Either(inner(rng)),
        _ => When::Not(Box::new(when(rng, 3))),
    }
}

fn rule(rng: &mut Rng) -> Rule<To> {
    let line = |n| To::Line(LineId([n; 16]));
    let to = [To::Direct, To::Refuse, line(1), line(2), To::Group(model::GroupId(0))];
    Rule { when: when(rng, 0), to: to[rng.range(to.len())], look_up: rng.range(2) == 0 }
}

/// 两份规则从同一条开始看，像真的一样缺什么补什么，每一步都要说得一样。
fn walk(rng: &mut Rng, [one, two]: [&Rules; 2], count: usize) {
    let host = match rng.range(3) {
        0 => Host::parse(&ip(rng).to_string()).unwrap(),
        _ => Host::parse(&name(rng)).unwrap(),
    };
    let found: Vec<IpAddr> = some(rng, ip);
    let program =
        Program { path: ["/软件/浏览器", "/软件/别的"][rng.range(2)].into(), user: None };
    let program = (rng.range(3) > 0).then_some(&program);
    let mut facts = Facts {
        transport: Transport::Tcp,
        host: &host,
        port: 443,
        from: None,
        entry: Entry::default(),
        addresses: (rng.range(4) == 0).then_some(&found[..]),
        asked_at: None,
        program: (rng.range(3) == 0).then_some(program),
    };
    let mut from = if rng.range(2) == 0 { 0 } else { rng.range(count + 2) as u32 };
    for _ in 0..3 {
        let said = one.next(&facts, from);
        assert_eq!(said, two.next(&facts, from), "从第 {from} 条看，{facts:?}");
        match said {
            Next::NeedAddress { at } => {
                (facts.addresses, facts.asked_at, from) = (Some(&found[..]), Some(at), at);
            }
            Next::NeedProgram { at } => (facts.program, from) = (Some(program), at),
            _ => return,
        }
    }
    panic!("补齐了还在问：{facts:?}");
}

#[test]
fn a_table_answers_like_going_one_by_one() {
    let sets = HashMap::from([(Box::from("没取到"), Arc::new(SetSlot::never()))]);
    let geo = no_data();
    let rng = &mut Rng(0x51_7cc1_b727_220a);
    for _ in 0..4000 {
        let rules: Vec<_> = (0..rng.range(14)).map(|_| rule(rng)).collect();
        let [one, two] =
            [true, false].map(|t| compile_rules(rules.clone(), &geo, &sets, t, || ()).unwrap());
        for _ in 0..25 {
            walk(rng, [&one, &two], rules.len());
        }
    }
}

/// 二十万条、去处一条一换：合不到一起的最坏情况。只记用时，不算过不过关。
#[test]
fn two_hundred_thousand_rules() {
    let rng = &mut Rng(7);
    let rules: Vec<Rule<To>> = (0..200_000_u32)
        .map(|n| {
            let when = match n % 3 {
                0 => When::Suffix(vec![format!("d{n}.example").into()]),
                1 => When::Name(vec![format!("w{n}.example").into()]),
                _ => When::Address(vec![format!("11.{}.{}.0/24", n >> 8 & 255, n & 255).into()]),
            };
            Rule { when, to: [To::Direct, To::Refuse][n as usize % 2], look_up: false }
        })
        .collect();
    let (geo, sets) = (no_data(), HashMap::new());
    let mut took = Vec::new();
    for tabled in [true, false] {
        let began = Instant::now();
        let built = compile_rules(rules.clone(), &geo, &sets, tabled, || ()).unwrap();
        let build = began.elapsed();
        // 一条条看的很慢，少查几次。
        let times = if tabled { 1000 } else { 5 };
        let hosts: Vec<Host> = (0..times)
            .map(|_| Host::parse(&format!("www.{}.test", rng.label(5, 9))).unwrap())
            .collect();
        let began = Instant::now();
        for host in &hosts {
            let facts = Facts {
                transport: Transport::Tcp,
                host,
                port: 443,
                from: None,
                entry: Entry::default(),
                addresses: None,
                asked_at: None,
                program: None,
            };
            assert_eq!(built.next(&facts, 0), Next::Nothing);
        }
        took.push((build, began.elapsed() / times));
    }
    println!(
        "编 {:?}、查一次 {:?}；一条条看：编 {:?}、查一次 {:?}",
        took[0].0, took[0].1, took[1].0, took[1].1
    );
}
