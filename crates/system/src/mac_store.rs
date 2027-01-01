//! Mac 的动态设置（`SCDynamicStore`）：读系统现在的网络设置，加一条只在程序活着时存在的。
//!
//! 管：开会话、读一条、加临时的一条、删掉。
//! 不管：里面写什么（在 `tun/mac_names.rs`），拿来做什么（在 `net/mac.rs`）。

// 理由：`SCDynamicStore` 只有 C 接口，它收的设置要用 Core Foundation 的对象来装。
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::ptr::{NonNull, null, null_mut};

type Ref = *const c_void;

/// `kCFStringEncodingUTF8`。
const UTF8: u32 = 0x0800_0100;
/// `kCFPropertyListXMLFormat_v1_0`。
const XML: isize = 100;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(what: Ref);
    fn CFStringCreateWithBytes(a: Ref, bytes: *const u8, len: isize, code: u32, ext: u8) -> Ref;
    fn CFDataCreate(a: Ref, bytes: *const u8, len: isize) -> Ref;
    fn CFDataGetBytePtr(data: Ref) -> *const u8;
    fn CFDataGetLength(data: Ref) -> isize;
    fn CFPropertyListCreateWithData(
        a: Ref,
        data: Ref,
        options: usize,
        format: *mut isize,
        error: *mut Ref,
    ) -> Ref;
    fn CFPropertyListCreateData(
        a: Ref,
        list: Ref,
        format: isize,
        options: usize,
        error: *mut Ref,
    ) -> Ref;
}

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCreate(a: Ref, name: Ref, told: Ref, context: Ref) -> Ref;
    fn SCDynamicStoreAddTemporaryValue(store: Ref, key: Ref, value: Ref) -> u8;
    fn SCDynamicStoreCopyValue(store: Ref, key: Ref) -> Ref;
    fn SCDynamicStoreRemoveValue(store: Ref, key: Ref) -> u8;
}

/// 一个自己拿着的 Core Foundation 对象，丢掉就还回去。
struct Held(NonNull<c_void>);

// 安全：这些对象建好以后不再改，引用计数本身是线程安全的；和系统的会话不会两处同时用。
unsafe impl Send for Held {}

impl Held {
    /// `made` 是名字里带 `Create`、`Copy` 的函数给的，归我们还。
    fn new(made: Ref) -> Option<Self> {
        NonNull::new(made.cast_mut()).map(Self)
    }

    fn text(text: &str) -> Option<Self> {
        let len = isize::try_from(text.len()).ok()?;
        // 安全：指针和长度是同一段文字的，函数只在调用期间读它。
        Self::new(unsafe { CFStringCreateWithBytes(null(), text.as_ptr(), len, UTF8, 0) })
    }

    /// 把 XML 写的设置变成系统认的对象。
    fn from_xml(xml: &str) -> Option<Self> {
        let len = isize::try_from(xml.len()).ok()?;
        // 安全：同上。
        let data = Self::new(unsafe { CFDataCreate(null(), xml.as_ptr(), len) })?;
        // 安全：`data` 有效；不要格式和出错原因，传空。
        Self::new(unsafe {
            CFPropertyListCreateWithData(null(), data.get(), 0, null_mut(), null_mut())
        })
    }

    fn to_xml(&self) -> Option<String> {
        // 安全：自己是有效的设置；不要出错原因，传空。
        let data =
            Self::new(unsafe { CFPropertyListCreateData(null(), self.get(), XML, 0, null_mut()) })?;
        // 安全：`data` 有效，给的指针在它还回去之前一直能读这么长。
        let bytes = unsafe {
            let len = usize::try_from(CFDataGetLength(data.get())).ok()?;
            std::slice::from_raw_parts(
                NonNull::new(CFDataGetBytePtr(data.get()).cast_mut())?.as_ptr(),
                len,
            )
        };
        String::from_utf8(bytes.to_vec()).ok()
    }

    fn get(&self) -> Ref {
        self.0.as_ptr()
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        // 安全：是自己拿着的，只还一次。
        unsafe { CFRelease(self.get()) };
    }
}

/// 和系统的一条会话。加的临时设置跟着它走：丢掉它，或者程序没了（被强行结束也一样），系统自己删。
pub(crate) struct Store(Held);

impl Store {
    pub(crate) fn open(name: &str) -> Option<Self> {
        let name = Held::text(name)?;
        // 安全：`name` 有效；不要变化通知，传空。
        Held::new(unsafe { SCDynamicStoreCreate(null(), name.get(), null(), null()) }).map(Self)
    }

    /// 读一条，是 XML 写的。
    pub(crate) fn read(&self, key: &str) -> Option<String> {
        let key = Held::text(key)?;
        // 安全：两个对象都有效；拿到的那份归我们还。
        Held::new(unsafe { SCDynamicStoreCopyValue(self.0.get(), key.get()) })?.to_xml()
    }

    /// 加一条临时的，已经有了就加不上。要管理员。
    pub(crate) fn add(&self, key: &str, xml: &str) -> bool {
        let (Some(key), Some(value)) = (Held::text(key), Held::from_xml(xml)) else { return false };
        // 安全：三个对象都有效，函数不拿走它们。
        unsafe { SCDynamicStoreAddTemporaryValue(self.0.get(), key.get(), value.get()) != 0 }
    }

    pub(crate) fn remove(&self, key: &str) {
        let Some(key) = Held::text(key) else { return };
        // 安全：同上。删不掉也没关系，会话一关它就没了。
        unsafe { SCDynamicStoreRemoveValue(self.0.get(), key.get()) };
    }
}

/// 在 XML 里找 `key` 后面的那些文字，到这一项结束为止。设置里的文字只会是地址和编号，没有要转义的。
pub(crate) fn texts<'a>(xml: &'a str, key: &str) -> Vec<&'a str> {
    let Some((_, rest)) = xml.split_once(&format!("<key>{key}</key>")) else { return Vec::new() };
    let rest = rest.split("<key>").next().unwrap_or(rest);
    rest.split("<string>").skip(1).filter_map(|s| Some(s.split_once("</string>")?.0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 只在自己的内存里拼，不碰系统的设置。
    #[test]
    fn settings_go_in_and_come_out() {
        let xml = "<plist version=\"1.0\"><dict><key>ServerAddresses</key>\
                   <array><string>192.0.2.1</string><string>fe80::1%en0</string></array>\
                   <key>Other</key><string>x</string></dict></plist>";
        let back = Held::from_xml(xml).unwrap().to_xml().unwrap();
        assert_eq!(texts(&back, "ServerAddresses"), ["192.0.2.1", "fe80::1%en0"]);
        assert_eq!(texts(&back, "Other"), ["x"]);
        assert!(texts(&back, "没有").is_empty());
        assert!(Held::from_xml(&xml.replace("</dict>", "")).is_none());
    }

    /// 读是谁都可以的。没有的那条读不出来。
    #[test]
    fn what_is_not_there_reads_as_nothing() {
        let store = Store::open("mynthe-测试").unwrap();
        assert!(store.read("State:/Network/Service/没有这个/DNS").is_none());
    }
}
