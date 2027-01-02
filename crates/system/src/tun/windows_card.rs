//! Windows 上网卡的名字归谁。
//!
//! 管：占下一个名字（没写就挑一个）、等正在消失的上一张网卡走干净、开不了时说清楚是谁占着。
//! 不管：真的建网卡（在 `windows.rs`）。
//!
//! 名字有三种占法，处理不一样：
//! - 真有程序在用：不抢。是不是另一个核心，看一把跟着进程走的锁，进程一没系统就放开。
//! - 我们上次被强行结束留下的：编号和算出来的一样，锁又没人拿着。等它走干净，接着用那条记录。
//! - 网卡早没了，只剩名字还登记在系统里：写明了要这个名字的，让它让出来；没写的换一个，不去碰它。
//!
//! 编号、描述和锁的名字可以由启动核心的程序用环境变量指定（`CARD_ID` 那几个）。算出来的编号别的程序
//! 照着也算得出来，能拿它认出这是哪个软件；每台电脑随机取一个，就只有启动的程序自己认得。
//! 所以这三样不许写进日志和报错：用户会把它们贴到网上。

use std::io;
use std::ptr::null;
use std::thread::sleep;
use std::time::{Duration, Instant};

use tokio::runtime::{Handle, RuntimeFlavor};
use tokio::task::block_in_place;
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_LOCATE_DEVNODE_NORMAL, CM_LOCATE_DEVNODE_PHANTOM, CM_Locate_DevNodeW, CR_SUCCESS,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_OBJECT_ALREADY_EXISTS, GetLastError, HANDLE, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToGuid, GetIfEntry2, IF_TYPE_PROP_VIRTUAL,
    MIB_IF_ROW2,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusNotPresent, NET_LUID_LH};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::core::GUID;

use crate::tun::TunError;
use crate::tun::plan::{card_id, id_text, parse_id, pick_name, same_name};
use crate::tun::windows_records as records;

/// 自己上次留下的正在消失，最多等它这么久。
const OURS: Duration = Duration::from_secs(10);
/// 别人的也可能刚好在退出，只等一小会儿。
const THEIRS: Duration = Duration::from_secs(2);
const AGAIN: Duration = Duration::from_millis(100);

/// 网卡的编号（GUID）。没写就照名字和电脑名算。
const CARD_ID: &str = "MYNTHE_CARD_ID";
/// 系统的网卡清单里写的描述。没写就和名字一样。
const CARD_ABOUT: &str = "MYNTHE_CARD_ABOUT";

/// 锁的名字。没写就用编号，可是编号在网卡清单里谁都看得到，拿去一试就知道这张网卡是谁的。
const CARD_LOCK: &str = "MYNTHE_CARD_LOCK";

/// 占下的一个名字。丢掉就让出来。
pub(crate) struct Seat {
    pub(crate) name: String,
    pub(crate) id: u128,
    pub(crate) about: Option<String>,
    _lock: Lock,
}

impl Seat {
    /// `tried` 是这次已经试过、不行的名字，没写名字时不再挑它们。
    pub(crate) fn take(wanted: Option<&str>, tried: &[String]) -> Result<Self, TunError> {
        // 写了却不能用就不开：启动的程序照自己给的编号找这张网卡，悄悄换一个它会以为没开。
        let given = told(CARD_ID)
            .map(|text| parse_id(&text).ok_or_else(|| bad("MYNTHE_CARD_ID 不是网卡编号")))
            .transpose()?;
        let about = told(CARD_ABOUT);
        if about.as_ref().is_some_and(|a| a.contains('\0') || a.encode_utf16().count() > 127) {
            return Err(bad("MYNTHE_CARD_ABOUT 太长或者有不能用的字"));
        }
        let lock = told(CARD_LOCK);
        // 系统对象的名字最长 260 个字，反斜杠是分文件夹用的。
        if lock.as_ref().is_some_and(|l| l.contains(['\0', '\\']) || l.encode_utf16().count() > 200)
        {
            return Err(bad("MYNTHE_CARD_LOCK 太长或者有不能用的字"));
        }
        let lock_for = |id| lock.clone().unwrap_or_else(|| format!("{{{}}}", id_text(id)));
        let own_id = |name: &str| given.unwrap_or_else(|| own_id(name));
        let old = if wanted.is_none() { records::all() } else { Vec::new() };
        let name = match wanted {
            Some(name) => name.to_owned(),
            None => pick_name("Ethernet ", 2, |name| {
                let id = own_id(name);
                // 拔掉的真网卡也算占着，不然它插回来时会被改名；自己上次留下的不算。
                // 有的早就不在了，网络接口表里查不到，系统却还当名字有主，所以登记也要看。
                let other = tried.iter().any(|t| same_name(t, name))
                    || Card::named(name).is_some_and(|c| c.id != Some(id))
                    || old.iter().any(|r| r.id != id && same_name(&r.name, name));
                // 锁是指定的时候，换哪个名字都是同一把，下面再等它。
                let shared = given.is_some() || lock.is_some();
                other || !shared && Lock::take(&lock_for(id)).is_none()
            })
            .ok_or_else(|| TunError::Taken("，能挑的都有人用".into()))?,
        };
        let id = own_id(&name);
        let start = Instant::now();
        loop {
            if let Some(lock) = Lock::take(&lock_for(id)) {
                return Ok(Self { name, id, about, _lock: lock });
            }
            // 上一个可能刚被强行结束，还没退干净。
            if start.elapsed() > THEIRS {
                return Err(TunError::Taken("，是另一个正开着的核心".into()));
            }
            rest();
        }
    }

    /// 等名字空出来，再用 `build` 建网卡。系统说还没空出来就再等等。
    pub(crate) fn open<T>(
        &self,
        build: impl Fn() -> io::Result<T>,
        failed: impl Fn(io::Error) -> TunError,
    ) -> Result<T, TunError> {
        let start = Instant::now();
        loop {
            let (why, patience) = match self.holder() {
                Some(card) if card.id == Some(self.id) => (format!("上次留下的，{card}"), OURS),
                Some(card) => (format!("别的程序的，{card}"), THEIRS),
                None => {
                    self.clear();
                    match build() {
                        Ok(made) => return Ok(made),
                        Err(e) if is_taken(&e) => (format!("建的时候系统说：{e}"), OURS),
                        Err(e) => return Err(failed(e)),
                    }
                }
            };
            let waited = start.elapsed();
            if waited > patience {
                let waited = waited.as_secs_f32();
                return Err(TunError::Taken(format!("（等了 {waited:.1} 秒，{why}）").into()));
            }
            rest();
        }
    }

    /// 开好的是不是要的那一张。编号不对的，是接到了别的程序的网卡上。
    pub(crate) fn owns(&self, card: NET_LUID_LH) -> bool {
        id_of(card) == Some(self.id)
    }

    /// 换过编号以后（升级、换了软件），上次被强行结束的那张还登记着这个名字，让它让出来。
    /// 系统找得到那张的时候，建网卡的 Wintun 自己会让，不用我们动。
    fn clear(&self) {
        let found = Card::named(&self.name).and_then(|c| c.id);
        let busy = |id| found == Some(id) || Device::find(id) == Device::Here;
        records::let_go(&self.name, self.id, busy);
    }

    /// 还占着这个名字，或者还占着这个编号的那张网卡。
    fn holder(&self) -> Option<Card> {
        // 自己上次的那张，名字可能先没了，设备还在收尾。
        let ours = || Card { id: Some(self.id), device: Device::find(self.id), row: None };
        Card::named(&self.name)
            .filter(Card::is_there)
            .or_else(|| Some(ours()).filter(Card::is_there))
    }
}

/// 歇一下再看。换设置时先关旧的再开新的，给旧网卡收尾的任务可能就排在这个线程上，
/// 光睡着它们就轮不到，网卡永远走不干净，所以先把它们交给别的线程。
fn rest() {
    let many = |h: Handle| h.runtime_flavor() == RuntimeFlavor::MultiThread;
    if Handle::try_current().is_ok_and(many) {
        block_in_place(|| sleep(AGAIN));
    } else {
        sleep(AGAIN);
    }
}

fn is_taken(err: &io::Error) -> bool {
    let code = err.raw_os_error().map(i32::cast_unsigned);
    matches!(code, Some(ERROR_ALREADY_EXISTS | ERROR_OBJECT_ALREADY_EXISTS))
}

/// 启动核心的程序交代的。空的当没写。
fn told(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|text| !text.is_empty())
}

fn bad(why: &'static str) -> TunError {
    TunError::System(why, io::ErrorKind::InvalidInput.into())
}

fn own_id(name: &str) -> u128 {
    card_id(name, &std::env::var("COMPUTERNAME").unwrap_or_default())
}

/// 系统里登记着的一张网卡，不一定还在。
struct Card {
    id: Option<u128>,
    device: Device,
    /// 网络那边怎么说它，没问就是空的。
    row: Option<Row>,
}

/// `GetIfEntry2` 的回答。没查到时 `code` 是错误号，别的都是零。
#[derive(Debug, Clone, Copy)]
struct Row {
    code: u32,
    oper: i32,
    admin: i32,
    media: i32,
    kind: u32,
}

impl std::fmt::Display for Card {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "设备 {:?}", self.device)?;
        let Some(Row { code, oper, admin, media, kind }) = self.row else { return Ok(()) };
        write!(f, "，查状态 {code}，oper {oper}，admin {admin}，media {media}，种类 {kind}")
    }
}

impl Card {
    fn named(name: &str) -> Option<Self> {
        let (name, mut luid) = (wide(name), NET_LUID_LH { Value: 0 });
        // SAFETY: `name` 以零结尾，`luid` 可写。
        let code = unsafe { ConvertInterfaceAliasToLuid(name.as_ptr(), &raw mut luid) };
        if code != NO_ERROR {
            return None;
        }
        let id = id_of(luid);
        // SAFETY: 这个结构里都是数字，全零是合法的。
        let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
        row.InterfaceLuid = luid;
        // SAFETY: `row` 可写，要查的编号已经填好。
        let code = unsafe { GetIfEntry2(&raw mut row) };
        let row = Row {
            code,
            oper: row.OperStatus,
            admin: row.AdminStatus,
            media: row.MediaConnectState,
            kind: row.Type,
        };
        Some(Self { id, device: id.map_or(Device::Other, Device::find), row: Some(row) })
    }

    fn is_there(&self) -> bool {
        match self.device {
            Device::Here => true,
            Device::Gone => false,
            // 拔掉的真网卡状态也是“不在”，名字还是它的；虚拟的不在了就是没了。
            Device::Other => self.row.is_some_and(|row| {
                let gone = row.oper == IfOperStatusNotPresent && row.kind == IF_TYPE_PROP_VIRTUAL;
                row.code == NO_ERROR && !gone
            }),
        }
    }
}

/// Wintun 网卡的设备还在不在。网络那边的状态说不准：网卡没了，它照样可能答得出来。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Device {
    Here,
    /// 没了，只剩一条记录。
    Gone,
    /// 不是 Wintun 的。
    Other,
}

impl Device {
    fn find(id: u128) -> Self {
        let path = wide(&format!("SWD\\WINTUN\\{{{}}}", id_text(id)));
        let locate = |how| {
            let mut node = 0;
            // SAFETY: `path` 以零结尾，`node` 可写。
            unsafe { CM_Locate_DevNodeW(&raw mut node, path.as_ptr(), how) == CR_SUCCESS }
        };
        if locate(CM_LOCATE_DEVNODE_NORMAL) {
            Self::Here
        } else if locate(CM_LOCATE_DEVNODE_PHANTOM) {
            Self::Gone
        } else {
            Self::Other
        }
    }
}

/// 一把全机只有一份的锁，用来认出另一个正开着的核心。
struct Lock(HANDLE);

// SAFETY: 句柄不分线程，哪个线程关都行。
unsafe impl Send for Lock {}
// SAFETY: 拿到以后只在丢掉时用一次。
unsafe impl Sync for Lock {}

impl Lock {
    /// 有人拿着就是空的。
    fn take(name: &str) -> Option<Self> {
        let name = wide(&format!("Global\\{name}"));
        // SAFETY: 安全设置用默认的；`name` 以零结尾。
        let handle = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
        // SAFETY: 紧跟着上一个调用读它的结果。
        let before = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        // 别的账户开着的，连看都不让看，也算有人。
        let lock = (!handle.is_null()).then_some(Self(handle))?;
        (!before).then_some(lock)
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        // SAFETY: 句柄是自己开的，只关一次。
        unsafe { CloseHandle(self.0) };
    }
}

fn id_of(card: NET_LUID_LH) -> Option<u128> {
    let mut id = GUID::from_u128(0);
    // SAFETY: 两个指针在调用期间都有效，`id` 可写。
    let code = unsafe { ConvertInterfaceLuidToGuid(&raw const card, &raw mut id) };
    (code == NO_ERROR).then(|| number(id))
}

fn number(id: GUID) -> u128 {
    let low = u64::from_be_bytes(id.data4);
    u128::from(id.data1) << 96
        | u128::from(id.data2) << 80
        | u128::from(id.data3) << 64
        | u128::from(low)
}

pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}
