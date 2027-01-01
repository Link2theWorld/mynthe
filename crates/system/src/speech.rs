//! 系统用的是哪种语言。命令行的提示照着它选。

#![cfg_attr(windows, allow(unsafe_code))] // 理由：Windows 只有 C 接口能问系统的语言。

/// 系统说不说中文。认不出就当不说。
#[cfg(unix)]
pub fn speaks_chinese() -> bool {
    // 前面的优先（POSIX 第 8.2 节）。
    ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .find(|value| !value.is_empty())
        .is_some_and(|value| value.to_ascii_lowercase().starts_with("zh"))
}

#[cfg(windows)]
pub fn speaks_chinese() -> bool {
    // 安全：没有参数，只返回一个编号。低十位是语言，4 是中文。
    unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() & 0x3ff == 4 }
}
