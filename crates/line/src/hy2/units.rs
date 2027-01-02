//! 报文、混淆、端口范围和设置。

use hello::wire::Reader;
use model::Dest;

use super::cover::{cover, uncover};
use super::wire::{self, Packet, Reply};
use crate::quic::gate::Ports;
use crate::testing::{NAME, pattern, try_line};

#[test]
fn numbers_and_requests() {
    // RFC 9000 附录 A.1 的例子
    for (raw, want) in [
        (&[0x25][..], 37),
        (&[0x7b, 0xbd], 15_293),
        (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
        (&[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c], 151_288_809_941_952_652),
    ] {
        assert_eq!(wire::number(&mut Reader::new(raw)), Some(want));
        assert_eq!(wire::number(&mut Reader::new(&raw[..raw.len() - 1])), None);
        let mut out = Vec::new();
        wire::put_number(&mut out, want);
        assert_eq!(out, raw);
    }

    let sent = wire::request(&Dest::parse("[2001:db8::1]:443").unwrap()).unwrap();
    let mut r = Reader::new(&sent);
    assert_eq!(wire::number(&mut r), Some(0x401));
    assert_eq!(wire::sized(&mut r), Some(&b"[2001:db8::1]:443"[..]));
    assert!((64..512).contains(&wire::sized(&mut r).unwrap().len()) && r.is_empty());
}

#[test]
fn replies() {
    for (status, ok) in [(0, true), (1, false)] {
        let mut whole = vec![status];
        wire::put_sized(&mut whole, b"why");
        wire::put_sized(&mut whole, &[b'x'; 300]);
        let size = whole.len();
        for cut in 0..size {
            assert_eq!(wire::reply(&whole[..cut]).unwrap(), None);
        }
        whole.extend(b"hello");
        assert_eq!(wire::reply(&whole).unwrap(), Some(Reply { ok, size }));
    }
    // 说自己很长的，不等收完就拒绝。
    assert!(wire::reply(&[0, 0x48, 0x01]).is_err());
}

#[test]
fn packets() {
    let packet =
        Packet { session: 1, id: 2, part: 0, parts: 3, address: b"1.1.1.1:53", data: b"hi" };
    let raw = packet.write();
    assert_eq!(raw, b"\0\0\0\x01\0\x02\0\x03\x0a1.1.1.1:53hi");
    assert_eq!(raw.len(), Packet::overhead(packet.address) + 2);
    assert_eq!(Packet::read(&raw), Some(packet));
    assert_eq!(Packet::read(&raw[..18]), None);
}

#[test]
fn covers_known_answers() {
    // 用 Python 的 hashlib.blake2b 照协议说明另算的。
    let known = [
        (
            "salamander-test-key",
            [1, 2, 3, 4, 5, 6, 7, 8],
            &b"hello hysteria 2"[..],
            "9e45dd1cd6dce1b1c1dcf1b7f6c00ba1",
        ),
        (
            "psk-1234",
            [0; 8],
            &(0..32).collect::<Vec<u8>>(),
            "d02267d281a0e91380eddbb9c86c0d3ef7c488ebe8c2aee8469693db4f870ef2",
        ),
    ];
    for (password, salt, plain, covered) in known {
        let mut out = Vec::new();
        cover(password.as_bytes(), salt, plain, &mut out);
        assert_eq!(out[..8], salt);
        assert_eq!(out[8..], hello::template::hex(covered).unwrap());
    }

    // 几个包合在一起收，最后一个短一些，揭开以后还是紧挨着的。
    let plain: Vec<u8> = (0..2500).map(pattern).collect();
    let mut all = Vec::new();
    plain.chunks(1200).for_each(|p| cover(b"pw", [7; 8], p, &mut all));
    assert_eq!(all.len(), 2524);
    assert_eq!(uncover(b"pw", &mut all, 1208), 2500);
    assert_eq!(all[..2500], plain);
    // 太短的包丢掉，不影响前面的。
    let mut short = Vec::new();
    cover(b"pw", [7; 8], b"ok", &mut short);
    short.extend([0; 7]);
    assert_eq!(uncover(b"pw", &mut short, 10), 2);
}

#[test]
fn port_ranges() {
    let ports = Ports::parse("20000-20002, 30000").unwrap();
    let all: Vec<_> = (0..5).map(|n| ports.pick(n).unwrap()).collect();
    assert_eq!(all, [20000, 20001, 20002, 30000, 20000]);
    for bad in ["", "0", "5-3", "a", "1-2-3", "70000", "1,,2"] {
        assert_eq!(Ports::parse(bad), None, "{bad}");
    }
}

#[test]
fn settings() {
    let good = format!("password = \"p\"\nsni = \"{NAME}\"\n");
    assert!(try_line("hy2", 1, &good).is_ok());
    for (extra, field) in [
        ("ports = \"9-1\"", "ports"),
        ("pin_sha256 = \"abcd\"", "pin_sha256"),
        ("hop_seconds = 0", "hop_seconds"),
        ("up_mbps = -1", "设置"),
        ("skip_cert_verify = true", "设置"),
    ] {
        let error = try_line("hy2", 1, &format!("{good}{extra}")).err().unwrap();
        assert!(error.to_string().contains(field), "{extra}：{error}");
    }
    assert!(try_line("hy2", 1, "password = \"p\"\nsni = \"a b\"").is_err());
}
