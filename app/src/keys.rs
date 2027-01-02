//! 生成当服务器、组网要用的钥匙。只写在屏幕上，不存。

use hello::HelloError;
use hello::tls13::share::X25519Key;
use hello::wire::{base64, base64url};

pub fn keys() -> Result<(), HelloError> {
    let random = |room: &mut [u8]| hello::random(room);
    let mut id = [0; 16];
    random(&mut id)?;
    // 第四版的编号有几位是写死的（RFC 9562 第 5.4 节）。
    let id = u128::from_be_bytes(id) & !(0xf << 76) & !(0b11 << 62) | 4 << 76 | 0b10 << 62;
    let hex = format!("{id:032x}");
    let part = |from: usize, to: usize| hex.get(from..to).unwrap_or_default();
    let uuid = [part(0, 8), part(8, 12), part(12, 16), part(16, 20), part(20, 32)].join("-");

    let (mut password, mut short, mut long, mut tag) = ([0; 18], [0; 16], [0; 32], [0; 4]);
    for room in [&mut password[..], &mut short, &mut long, &mut tag] {
        random(room)?;
    }
    let pair = || -> Result<([u8; 32], [u8; 32]), HelloError> {
        let mut private = [0; 32];
        random(&mut private)?;
        let public = X25519Key::from_raw(&private)?.public()?;
        Ok((private, public))
    };
    let ((cover, cover_public), (mesh, mesh_public)) = (pair()?, pair()?);
    // 每一项前面的说明，英文和普通话各一份。
    let word = crate::say(
        "New every time and stored nowhere: copy what you need.
VLESS and VMess user id
Password for HY2, Naive, Trojan and 2Simple
Shadowsocks key, 2022-blake3-aes-128-gcm
Shadowsocks key, the other 2022 methods
REALITY private key (server)
REALITY public key (client)
REALITY short id
Mesh and WireGuard private key (keep it on this device)
Mesh and WireGuard public key (give it to the other side)",
        "每次都不一样，要哪个抄哪个，没有存在别处。
VLESS、VMess 的用户编号
HY2、Naive、Trojan、2Simple 的密码
Shadowsocks 的密钥，2022-blake3-aes-128-gcm
Shadowsocks 的密钥，另外两种 2022 的
REALITY 的私钥（服务器）
REALITY 的公钥（客户端）
REALITY 的短编号
组网、WireGuard 的私钥（自己留着）
组网、WireGuard 的公钥（给对方）",
    );
    let values = [
        String::new(),
        uuid,
        base64url(&password),
        base64(&short),
        base64(&long),
        base64url(&cover),
        base64url(&cover_public),
        format!("{:08x}", u32::from_be_bytes(tag)),
        base64(&mesh),
        base64(&mesh_public),
    ];
    for (word, value) in word.lines().zip(values) {
        println!("{word}\n  {value}");
    }
    Ok(())
}
