//! 不联网的小测试：请求头、填充、脱壳的判断、数据报的帧。

use model::Dest;

use super::header::{Command, VISION, request};
use super::uuid;
use super::vision::{CONTINUE, DIRECT, END, MAX_CONTENT, Piece, Plan, Unpad, Watch, block};
use crate::carry::decode_base64url as base64url;

const USER: [u8; 16] = [7; 16];

#[test]
fn settings_are_read_strictly() {
    assert_eq!(uuid("00010203-0405-0607-0809-0a0b0c0d0e0f").unwrap()[15], 15);
    for bad in ["", "000102030405060708090a0b0c0d0e0f", "0001020-30405-0607-0809-0a0b0c0d0e0f"] {
        assert!(uuid(bad).is_none(), "{bad}");
    }
    let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    assert_eq!(base64url(key).unwrap().to_vec(), (0..32).collect::<Vec<u8>>());
    assert!(base64url("AAEC").is_none() && base64url(&key.replace('A', "*")).is_none());
}

/// 逐字节对照公开说明里的格式。
#[test]
fn request_header_follows_the_public_format() {
    let dest = Dest::parse("example.com:443").unwrap();
    let mut want = vec![0];
    want.extend(USER);
    want.extend([18, 0x0a, 16]);
    want.extend(VISION.as_bytes());
    want.extend([1, 1, 187, 2, 11]);
    want.extend(b"example.com");
    assert_eq!(request(&USER, true, Command::Tcp(&dest)), want);

    let plain = request(&USER, false, Command::Tcp(&Dest::parse("1.2.3.4:80").unwrap()));
    assert_eq!(plain[17..], [0, 1, 0, 80, 1, 1, 2, 3, 4]);
    assert_eq!(request(&USER, false, Command::Mux)[17..], [0, 3]);
}

/// 最后一块的填充长度是零：内容刚取完，不用再等一个字节就要说结束。
/// 说晚了，下一段没有外层加密的内容会被当成加密的记录去解。
#[test]
fn empty_padding_ends_at_once() {
    let mut data = vec![0, 0];
    data.extend(USER);
    data.extend([DIRECT, 0, 3, 0, 0]);
    data.extend(b"abc");
    let mut unpad = Unpad::new(USER, true);
    assert_eq!(unpad.next(&data), Ok(Piece::Content { skip: data.len() - 3, take: 3 }));
    assert_eq!(unpad.next(&[]), Ok(Piece::Finished { skip: 0, direct: true }));
}

/// 把一串块拆回内容。`step` 是每次喂多少字节，`room` 是每次最多取走多少。
fn unpad(data: &[u8], step: usize, room: usize) -> Result<(Vec<u8>, Option<bool>), &'static str> {
    let (mut unpad, mut out, mut at) = (Unpad::new(USER, true), Vec::new(), 0);
    while at < data.len() {
        let window = &data[at..data.len().min(at + step)];
        match unpad.next(window)? {
            Piece::Content { skip, take } => {
                let n = take.min(room);
                out.extend(&window[skip..skip + n]);
                unpad.give_back(take - n);
                at += skip + n;
            }
            Piece::Finished { skip, direct } => {
                out.extend(&data[at + skip..]);
                return Ok((out, Some(direct)));
            }
        }
    }
    Ok((out, None))
}

#[test]
fn padding_comes_off_whatever_the_pieces() {
    let mut data = vec![0, 2, 9, 9];
    let (a, b, c) = (vec![1; 5], vec![2; MAX_CONTENT], vec![3; 700]);
    block(&mut data, Some(&USER), CONTINUE, &a, true).unwrap();
    block(&mut data, None, CONTINUE, &[], true).unwrap();
    block(&mut data, None, CONTINUE, &b, true).unwrap();
    block(&mut data, None, DIRECT, &c, false).unwrap();
    data.extend(b"rest");
    let want = [a, b, c, b"rest".to_vec()].concat();
    for step in [1, 2, 7, 100, 5000, 100_000] {
        for room in [1, 64, 100_000] {
            assert_eq!(unpad(&data, step, room).unwrap(), (want.clone(), Some(true)));
        }
    }
}

#[test]
fn wrong_replies_are_refused() {
    assert!(unpad(&[1, 0], 9, 9).is_err(), "版本不对");
    assert!(unpad(&[&[0, 0][..], &[8; 16]].concat(), 99, 99).is_err(), "用户编号不对");
    let mut data = vec![0, 0];
    block(&mut data, Some(&USER), 9, b"x", false).unwrap();
    assert!(unpad(&data, 9999, 99).is_err(), "命令不认识");
}

#[test]
fn blocks_hide_the_length_of_inner_handshake() {
    for _ in 0..200 {
        let mut out = Vec::new();
        block(&mut out, None, CONTINUE, &[0; 40], true).unwrap();
        assert!((5 + 900..5 + 1400).contains(&out.len()));
        out.clear();
        block(&mut out, None, CONTINUE, &vec![0; MAX_CONTENT], true).unwrap();
        assert_eq!(out.len(), 5 + MAX_CONTENT, "装满了就没有地方填充");
    }
}

fn client_hello() -> Vec<u8> {
    [&[22, 3, 1, 0, 100, 1][..], &[0; 99]].concat()
}

/// `version` 写在扩展里才算 TLS 1.3。
fn server_hello(cipher: u16, version: Option<u16>) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend([5; 32]);
    body.push(0);
    body.extend(cipher.to_be_bytes());
    body.push(0);
    let ext = version.map_or(vec![0, 0], |v| [&[0, 6, 0, 43, 0, 2][..], &v.to_be_bytes()].concat());
    body.extend(ext);
    let len = u8::try_from(body.len()).unwrap();
    [&[22, 3, 3, 0, len + 4, 2, 0, 0, len][..], &body].concat()
}

fn records(sizes: &[u16]) -> Vec<u8> {
    let one = |n: &u16| [&[23, 3, 3][..], &n.to_be_bytes(), &vec![0; (*n).into()]].concat();
    sizes.iter().flat_map(one).collect()
}

fn after_hello(reply: &[u8], split: usize) -> Watch {
    let mut w = Watch::default();
    assert_eq!(w.plan(&client_hello()), Plan { command: CONTINUE, take: 105, long: true });
    reply.chunks(split).for_each(|c| w.received(c));
    w
}

#[test]
fn inner_tls13_goes_direct_at_a_record_edge() {
    for split in [1, 10, 9999] {
        let mut w = after_hello(&server_hello(0x1301, Some(0x304)), split);
        // 客户端的收尾：一条换密钥的空记录，被拆成两次来。
        let end = [20, 3, 3, 0, 1, 1];
        assert_eq!(w.plan(&end[..4]), Plan { command: CONTINUE, take: 4, long: true });
        // 还在记录中间，不能脱壳；先走到记录结束的地方。
        let rest = [&end[4..], &records(&[53])[..20]].concat();
        assert_eq!(w.plan(&rest), Plan { command: CONTINUE, take: 2, long: true });
        // 正好在两条记录之间：装得下的整条记录随这一块走，剩下的脱壳再发。
        let more = records(&[1000, 2000, 6000]);
        assert_eq!(w.plan(&more), Plan { command: DIRECT, take: 3010, long: true });
    }
}

#[test]
fn everything_else_keeps_the_outer_layer() {
    for reply in [
        server_hello(0xc02f, None),
        server_hello(0x1305, Some(0x304)),
        server_hello(0x1301, Some(0x303)),
        b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec(),
    ] {
        let mut w = after_hello(&reply, 9999);
        let plan = w.plan(&records(&[100]));
        assert_eq!(plan.command, END);
    }
    let mut w = Watch::default();
    let plans: Vec<u8> = (0..8).map(|_| w.plan(b"plain text").command).collect();
    assert_eq!(plans, [0, 0, 0, 0, 0, 0, 0, END]);
}
