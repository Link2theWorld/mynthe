//! Windows 登记着的网卡名字，连早就不在的也算。
//!
//! 管：查一个名字登记在谁名下；没了的 Wintun 网卡还占着名字时，把名字让出来。
//! 不管：挑哪个名字、什么时候建（在 `windows_card.rs`）。
//!
//! 系统给网卡起名时照这里查重。拔掉的、被强行结束的，网络接口表里可能查不到，名字却还登记着，
//! 这时不会报错，只是在要的名字后面加个号码。

use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, NO_ERROR};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ, RRF_RT_REG_SZ, RegCloseKey, RegEnumKeyExW,
    RegGetValueW, RegOpenKeyExW, RegSetKeyValueW,
};

use crate::tun::plan::{id_text, parse_id, same_name};
use crate::tun::windows_card::wide;

/// 所有网卡都登记在这下面，一张一个文件夹，用编号当名字。
const CARDS: &str =
    r"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}";

pub(crate) struct Record {
    pub(crate) id: u128,
    pub(crate) name: String,
    /// 是不是 Wintun 建的。
    wintun: bool,
}

/// 全部登记。读不到的当没有：名字真撞上了，开的时候还会再看一遍。
pub(crate) fn all() -> Vec<Record> {
    let (path, mut key): (_, HKEY) = (wide(CARDS), null_mut());
    // SAFETY: `path` 以零结尾，`key` 可写。
    let code =
        unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_READ, &raw mut key) };
    if code != NO_ERROR {
        return Vec::new();
    }
    let mut found = Vec::new();
    for at in 0.. {
        let (mut room, mut size) = ([0_u16; 64], 64);
        let (text, none) = (room.as_mut_ptr(), null_mut());
        // SAFETY: `key` 开着；`room` 有 `size` 个字可写；用不着的都是空的。
        let code = unsafe {
            RegEnumKeyExW(key, at, text, &raw mut size, null(), none, null_mut(), null_mut())
        };
        match code {
            NO_ERROR => {}
            // 名字这么长的不是编号。
            ERROR_MORE_DATA => continue,
            _ => break,
        }
        let Some(id) = parse_id(&text_of(&room)) else { continue };
        let Some(name) = read(key, id, "Name") else { continue };
        let device = read(key, id, "PnpInstanceID").unwrap_or_default();
        let wintun = device.to_uppercase().starts_with(r"SWD\WINTUN\");
        found.push(Record { id, name, wintun });
    }
    // SAFETY: 是自己开的，只关一次。
    unsafe { RegCloseKey(key) };
    found
}

/// 把登记在别的 Wintun 网卡名下的这个名字让出来。`busy` 说的是那张还在不在、系统找不找得到它：
/// 在的不动，找得到的建网卡时自己会让。让不出来也不要紧，名字不对的后面会看出来。
pub(crate) fn let_go(name: &str, id: u128, busy: impl Fn(u128) -> bool) {
    let all = all();
    let holds = |r: &&Record| r.wintun && r.id != id && same_name(&r.name, name) && !busy(r.id);
    for old in all.iter().filter(holds) {
        let free = |new: &String| !all.iter().any(|r| same_name(&r.name, new));
        let Some(new) = (1..1000).map(|n| format!("{name} {n}")).find(free) else { return };
        let (path, value) = (wide(&format!("{CARDS}\\{}", place(old.id))), wide("Name"));
        let new = wide(&new);
        let bytes = u32::try_from(size_of_val(&*new)).unwrap_or(0);
        let data = new.as_ptr().cast();
        // SAFETY: 两个名字都以零结尾，`data` 有 `bytes` 字节可读。
        unsafe {
            let (path, value) = (path.as_ptr(), value.as_ptr());
            RegSetKeyValueW(HKEY_LOCAL_MACHINE, path, value, REG_SZ, data, bytes);
        }
    }
}

/// 一张网卡的登记在哪里。
fn place(id: u128) -> String {
    format!("{{{}}}\\Connection", id_text(id))
}

fn read(key: HKEY, id: u128, what: &str) -> Option<String> {
    let (path, what) = (wide(&place(id)), wide(what));
    // 网卡名最长 256 个字，设备名最长 200 个，再加结尾的零。
    let mut room = [0_u16; 260];
    let mut size = u32::try_from(size_of_val(&room)).ok()?;
    let data = room.as_mut_ptr().cast();
    // SAFETY: `key` 开着；两个名字都以零结尾；`room` 有 `size` 字节可写。
    let code = unsafe {
        let (path, what) = (path.as_ptr(), what.as_ptr());
        RegGetValueW(key, path, what, RRF_RT_REG_SZ, null_mut(), data, &raw mut size)
    };
    (code == NO_ERROR).then(|| text_of(&room))
}

fn text_of(room: &[u16]) -> String {
    let text: Vec<u16> = room.iter().copied().take_while(|c| *c != 0).collect();
    String::from_utf16_lossy(&text)
}
