use std::time::{Duration, Instant};

use super::*;

const T0: u64 = 1_798_767_000_000;

fn row(ms: u64, app: &str, host: &str, up: u64, down: u64) -> Used {
    let at = SystemTime::UNIX_EPOCH + Duration::from_millis(ms);
    Used { at, app: app.into(), host: host.into(), node: "us".into(), direct: false, up, down }
}

fn sum(batch: &Batch) -> (u64, u64) {
    batch.entries.iter().fold((0, 0), |(u, d), e| (u + e.up, d + e.down))
}

#[test]
fn site_and_host_normalization() {
    for (input, want) in [
        ("a.b.example.co.uk", "example.co.uk"),
        ("example.co.uk", "example.co.uk"),
        ("co.uk", "co.uk"),
        ("sub.news.sina.com.cn", "sina.com.cn"),
        ("a.b.example.com", "example.com"),
        ("x.github.io", "github.io"),
        ("a.b.foo.eu.org", "foo.eu.org"),
        ("localhost", "localhost"),
        ("192.0.2.7", "192.0.2.7"),
        ("2001:db8::1", "2001:db8::1"),
        ("", ""),
    ] {
        assert_eq!(site_of(input), want, "{input}");
    }
    assert_eq!(&*normalize_host("Example.COM.".into()), "example.com");
    assert_eq!(&*normalize_host("[2001:DB8::1]".into()), "2001:db8::1");
}

#[test]
fn lifecycle_inactive_redelivery_confirm_and_stop() {
    let ledger = Ledger::default();
    ledger.add(row(T0 + 123_000, "curl", "example.org", 10, 20));
    assert_eq!(ledger.take(), Batch::default());

    ledger.add(row(T0 + 1, "curl", "Example.ORG.", 10, 20));
    ledger.add(row(T0 + SLOT_MS - 1, "curl", "example.org", 30, 40));
    let first = ledger.take();
    assert!(first.id > 0 && first.entries.len() == 1);
    let e = &first.entries[0];
    assert_eq!((e.slot, &*e.domain, e.up, e.down), (T0, "example.org", 40, 60));

    ledger.add(row(T0 + 500, "curl", "a.b.example.co.uk", 5, 6));
    assert_eq!(ledger.take(), first);
    ledger.confirm(first.id + 99);
    assert_eq!(ledger.take(), first);

    ledger.confirm(first.id);
    let second = ledger.take();
    assert!(second.id > first.id);
    assert_eq!(
        (&*second.entries[0].domain, &*second.entries[0].host),
        ("example.co.uk", "a.b.example.co.uk")
    );

    ledger.add(row(T0 + 500, "curl", "after.example", 1, 2));
    ledger.stop();
    ledger.add(row(T0 + 500, "curl", "ignored.example", 1, 2));
    assert_eq!(ledger.take(), Batch::default());
    ledger.add(row(T0 + 500, "curl", "again.example", 7, 8));
    let third = ledger.take();
    assert!(third.id > second.id && third.entries.len() == 1);
    assert_eq!(serde_json::to_string(&Batch::default()).unwrap(), r#"{"id":0,"entries":[]}"#);
}

#[test]
fn overflow_and_uncollected_growth_stay_bounded() {
    let ledger = Ledger::default();
    assert_eq!(ledger.take(), Batch::default());
    for i in 0..(MAX_ENTRIES + 1_500) {
        ledger.add(row(T0 + 100, "app1", &format!("h{i}.example.com"), 3, 7));
    }
    for i in 0..500 {
        let mut item = row(T0 + SLOT_MS + 100, "app2", &format!("y{i}.example.com"), 5, 9);
        item.direct = true;
        ledger.add(item);
    }
    let batch = ledger.take();
    assert!(batch.entries.len() <= MAX_ENTRIES);
    let empty =
        |a| batch.entries.iter().any(|e| &*e.app == a && e.host.is_empty() && e.domain.is_empty());
    assert!(empty("app1") && empty("app2"));
    assert_eq!(
        sum(&batch),
        ((MAX_ENTRIES + 1_500) as u64 * 3 + 2_500, (MAX_ENTRIES + 1_500) as u64 * 7 + 4_500)
    );

    // 无人取走且不同分组超过上限时也严格封顶且不丢流量。
    ledger.confirm(batch.id);
    let total = MAX_ENTRIES + 500;
    for i in 0..total {
        ledger.add(row(T0 + (i as u64) * SLOT_MS, "app", "x.example", 11, 13));
    }
    let batch2 = ledger.take();
    assert!(batch2.entries.len() <= MAX_ENTRIES);
    assert_eq!(sum(&batch2), (total as u64 * 11, total as u64 * 13));
}

#[test]
fn one_million_concurrent_adds_are_fast_and_exact() {
    let ledger = Ledger::default();
    assert_eq!(ledger.take(), Batch::default());
    let hosts: Vec<Box<str>> = (0..64).map(|i| format!("s{i}.example.com").into()).collect();
    let apps: Vec<Box<str>> = (0..4).map(|i| format!("app{i}").into()).collect();
    let node: Box<str> = "node-1".into();
    let when = SystemTime::UNIX_EPOCH + Duration::from_millis(T0 + 100_000);
    let started = Instant::now();
    std::thread::scope(|scope| {
        for t in 0..4usize {
            let (l, h, a, n) = (&ledger, &hosts, &apps, &node);
            scope.spawn(move || {
                for i in 0..250_000usize {
                    let (app, host, node) = (a[t].clone(), h[i & 63].clone(), n.clone());
                    l.add(Used { at: when, app, host, node, direct: false, up: 1, down: 2 });
                }
            });
        }
    });
    let elapsed = started.elapsed();
    let batch = ledger.take();
    assert_eq!((batch.entries.len(), sum(&batch)), (256, (1_000_000, 2_000_000)));
    assert!(elapsed < Duration::from_secs(5), "1M add took {elapsed:?}");
    ledger.confirm(batch.id);
}

#[test]
fn concurrent_add_and_take_never_lose_or_duplicate() {
    let (ledger, done) = (Ledger::default(), AtomicBool::new(false));
    assert_eq!(ledger.take(), Batch::default());
    let (l, d) = (&ledger, &done);
    let (got_up, got_down) = std::thread::scope(|scope| {
        let reader = scope.spawn(move || {
            let (mut u, mut dn) = (0, 0);
            while !d.load(Ordering::Acquire) {
                let b = l.take();
                if b.id != 0 {
                    let (bu, bd) = sum(&b);
                    (u, dn) = (u + bu, dn + bd);
                    l.confirm(b.id);
                }
                std::thread::yield_now();
            }
            (u, dn)
        });
        std::thread::scope(|writers| {
            for t in 0..4usize {
                writers.spawn(move || {
                    let node: Box<str> = if t % 2 == 0 { "n1" } else { "n2" }.into();
                    for i in 0..10_000usize {
                        let host = if i % 2 == 0 { "a.example.com" } else { "b.example.co.uk" };
                        let mut item = row(T0 + 100_000, "w", host, 2, 3);
                        item.node = node.clone();
                        l.add(item);
                    }
                });
            }
        });
        d.store(true, Ordering::Release);
        reader.join().unwrap()
    });
    let (lu, ld) = sum(&ledger.take());
    assert_eq!((got_up + lu, got_down + ld), (80_000, 120_000));
}
