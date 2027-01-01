//! 不联网的小测试：填充和设置。

use tokio::io::ReadBuf;

use super::padding::{HEAD, Mode, PADDED, Pad, Unpad};
use crate::testing::pattern;

/// 把线上的字节还原成内容。`step` 是每次喂多少，`room` 是每次最多取走多少。
fn unpad(wire: &[u8], mode: Mode, step: usize, room: usize) -> (Vec<u8>, bool) {
    let (mut unpad, mut all, mut space) = (Unpad::new(mode), Vec::new(), vec![0; room]);
    for mut piece in wire.chunks(step) {
        while !piece.is_empty() {
            let mut out = ReadBuf::new(&mut space);
            let used = unpad.read(piece, &mut out);
            all.extend_from_slice(out.filled());
            piece = &piece[used..];
        }
    }
    (all, unpad.between_blocks())
}

#[test]
fn padding_comes_off_however_it_is_cut() {
    let (mut pad, mut wire, mut want) = (Pad::new(Mode::On), Vec::new(), Vec::new());
    let sizes = [1, 0, 300, 65535, 7, 0, 1200, 9];
    for (i, size) in sizes.into_iter().enumerate() {
        assert!(pad.active());
        let content: Vec<u8> = (want.len()..want.len() + size).map(pattern).collect();
        let padding = [0, 255, 17, 128][i % 4];
        let block = pad.block(&content, padding).unwrap();
        assert_eq!(block.len(), HEAD + size + usize::from(padding));
        wire.extend(block);
        want.extend(content);
    }
    assert!(!pad.active());
    assert_eq!(sizes.len(), usize::from(PADDED));
    wire.extend(b"after that everything goes as it is");
    want.extend(b"after that everything goes as it is");
    for (step, room) in [(wire.len(), wire.len()), (1, 1), (4, 3), (1000, 77), (3, 9000)] {
        assert_eq!(unpad(&wire, Mode::On, step, room), (want.clone(), true), "{step} {room}");
    }
    assert_eq!(unpad(&wire, Mode::Off, 100, 100), (wire.clone(), true));
}

#[test]
fn a_block_that_stops_halfway_is_noticed() {
    let cut: [&[u8]; 5] =
        [&[0], &[0, 5], &[0, 5, 0, b'a'], &[0, 2, 9, b'a', b'b', 0], &[255, 255, 255]];
    for wire in cut {
        assert!(!unpad(wire, Mode::On, 1, 8).1, "{wire:?}");
    }
    assert!(Pad::new(Mode::On).block(&vec![0; 65536], 0).is_err());
}

#[test]
fn settings_are_read_strictly() {
    use crate::testing::try_line;
    let good = "username = \"a\"\npassword = \"b\"\n";
    for name in ["test.example", "192.0.2.7"] {
        assert!(try_line("naive", 443, &format!("{good}sni = \"{name}\"")).is_ok());
    }
    let bad = [
        good.to_string(),
        format!("{good}sni = \"a b\""),
        format!("{good}sni = \"\""),
        format!("{good}sni = \"test.example\"\nextra = 1"),
        "username = \"a:b\"\npassword = \"b\"\nsni = \"test.example\"".to_string(),
    ];
    for settings in bad {
        assert!(try_line("naive", 443, &settings).is_err(), "{settings}");
    }
}
