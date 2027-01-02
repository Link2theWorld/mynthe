//! Windows 上让系统查域名只问我们，不接 IPv6 时让它马上失败。
//!
//! 管：把查域名的地址设在虚拟网卡上；拦住进了虚拟网卡的 IPv6；拦住从别的网卡出去查域名的，Windows 查一次会把每张网卡的服务器
//! 都问一遍，谁先答用谁的，原来那台就什么都看见了。
//! 不管：路由（在 `windows.rs`）、断网保护（由外面的程序负责，和这里互不相干）。
//!
//! 都不留下什么：地址跟着网卡走；拦截挂在本进程和系统过滤引擎的一次会话上，只在内存里，
//! 不动 Windows 防火墙的规则。会话一结束系统就全部撤掉，崩溃、被强行结束也一样。

use std::ffi::OsString;
use std::io;
use std::iter::once;
use std::net::Ipv4Addr;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{HANDLE, LocalFree, NO_ERROR};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0 as Value,
    FWP_DATA_TYPE, FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_SECURITY_DESCRIPTOR_TYPE,
    FWP_UINT8, FWP_UINT16, FWP_UINT32, FWP_UINT64, FWPM_CONDITION_ALE_APP_ID,
    FWPM_CONDITION_ALE_USER_ID, FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_LOCAL_INTERFACE,
    FWPM_CONDITION_IP_REMOTE_PORT, FWPM_FILTER_CONDITION0 as Condition, FWPM_FILTER0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION_FLAG_DYNAMIC,
    FWPM_SESSION0, FWPM_SUBLAYER0, FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0,
    FwpmFreeMemory0, FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::PSECURITY_DESCRIPTOR;
use windows_sys::Win32::System::Rpc::{RPC_C_AUTHN_DEFAULT, UuidCreate};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
use windows_sys::core::GUID;

/// 普通的查域名，和加密的（RFC 7858）。
const DNS: u16 = 53;
const DNS_OVER_TLS: u16 = 853;
const HTTPS: u16 = 443;
/// 只认系统自己查域名的那个服务（`NT SERVICE\Dnscache`）。编号由服务名算出来，每台电脑都一样。
const DNS_CLIENT: &str = "O:SYG:SYD:(A;;CCRC;;;\
     S-1-5-80-859482183-879914841-863379149-1145462774-2388618682)";

/// 开着的时候，这台电脑查域名只能走虚拟网卡。丢掉就撤。
pub(crate) struct Names {
    _fence: Fence,
}

impl Names {
    /// `card` 是虚拟网卡的编号，`name` 是它的名字。
    pub(crate) fn take(if_index: u32, card: u64, name: &str, server: Ipv4Addr) -> io::Result<Self> {
        // 先让系统有人可问，再把别的路拦上，当中不会查不了域名。
        set_server(if_index, server)?;
        let fence = Fence::start(name)?;
        fence.names(card)?;
        Ok(Self { _fence: fence })
    }
}

/// 不接 IPv6 时，走虚拟网卡的 IPv6 一开口就失败，软件马上改用 IPv4。丢掉就撤。
///
/// 光在网卡里回“没开”不够快：Windows 收到以后自己还会再试几次，前后好几秒。
pub(crate) struct NoV6 {
    _fence: Fence,
}

impl NoV6 {
    pub(crate) fn take(card: u64, name: &str) -> io::Result<Self> {
        let fence = Fence::start(name)?;
        fence.no_v6(card)?;
        Ok(Self { _fence: fence })
    }
}

/// 把查域名的地址设在虚拟网卡自己身上，它的跃点最小，系统先问它。别的网卡的设置不碰。
///
/// 系统自带的接口要 Windows 10 2004 以后才有，`netsh` 哪一版都有，所以用它。
fn set_server(if_index: u32, server: Ipv4Addr) -> io::Result<()> {
    let mut folder = [0u16; 260];
    // SAFETY: 指针和长度是同一个数组的。返回写了多少个字，放不下时返回的比长度大。
    let len = unsafe { GetSystemDirectoryW(folder.as_mut_ptr(), folder.len() as u32) };
    let folder = folder
        .get(..len as usize)
        .filter(|f| !f.is_empty())
        .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
    // 写全路径，不让别的文件夹里同名的程序顶替。
    let netsh = PathBuf::from(OsString::from_wide(folder)).join("netsh.exe");
    let done = Command::new(netsh)
        .args(["interface", "ipv4", "set", "dnsservers"])
        .arg(format!("name={if_index}"))
        .arg(format!("address={server}"))
        .args(["source=static", "register=none", "validate=no"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .output()?;
    if done.status.success() { Ok(()) } else { Err(io::ErrorKind::Other.into()) }
}

/// 和系统过滤引擎的一次会话，里面加的拦截都跟着它走。
struct Fence {
    engine: HANDLE,
    group: GUID,
    label: Vec<u16>,
}

// SAFETY: 会话句柄不分线程，哪个线程关都行。
unsafe impl Send for Fence {}

impl Drop for Fence {
    fn drop(&mut self) {
        // SAFETY: `engine` 是自己打开的，只在这里关一次。
        unsafe { FwpmEngineClose0(self.engine) };
    }
}

impl Fence {
    fn start(name: &str) -> io::Result<Self> {
        let session = FWPM_SESSION0 { flags: FWPM_SESSION_FLAG_DYNAMIC, ..Default::default() };
        let mut engine: HANDLE = null_mut();
        // SAFETY: 别的参数按说明留空，`session` 和 `engine` 在调用期间有效。
        done(unsafe {
            FwpmEngineOpen0(null(), RPC_C_AUTHN_DEFAULT as u32, null(), &session, &mut engine)
        })?;
        // 组的编号每次现取：刚被强行结束的上一个还没撤干净时，也不会撞上。
        let (mut group, label) = (GUID::from_u128(0), wide(name));
        // SAFETY: `group` 可写。返回值只说这个编号是不是别的电脑上也不会重，不用管。
        unsafe { UuidCreate(&mut group) };
        let fence = Self { engine, group, label };
        let mut group = FWPM_SUBLAYER0 { subLayerKey: fence.group, ..Default::default() };
        group.displayData.name = fence.label.as_ptr().cast_mut();
        group.weight = u16::MAX;
        // SAFETY: `group` 和它指着的名字在调用期间有效。
        done(unsafe { FwpmSubLayerAdd0(fence.engine, &group, null_mut()) })?;
        Ok(fence)
    }

    fn no_v6(&self, mut card: u64) -> io::Result<()> {
        let in_card = Value { uint64: &mut card };
        let in_card = when(FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_MATCH_EQUAL, FWP_UINT64, in_card);
        self.add(FWPM_LAYER_ALE_AUTH_CONNECT_V6, false, &mut [in_card])
    }

    fn names(&self, mut card: u64) -> io::Result<()> {
        let (own, client) = (Program::own()?, Account::parse(DNS_CLIENT)?);
        let mut client = FWP_BYTE_BLOB { size: client.size, data: client.descriptor.cast::<u8>() };
        let equal = |field, kind, value| when(field, FWP_MATCH_EQUAL, kind, value);
        let in_card = Value { uint64: &mut card };
        let in_card = equal(FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64, in_card);
        let inside = Value { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK };
        let inside = when(FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT32, inside);
        let by_us = Value { byteBlob: own.0 };
        let by_us = equal(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE, by_us);
        let by_system = Value { sd: &mut client };
        let by_system = equal(FWPM_CONDITION_ALE_USER_ID, FWP_SECURITY_DESCRIPTOR_TYPE, by_system);
        let to = |port| equal(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, Value { uint16: port });

        for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
            // 放行的在前：走虚拟网卡的、不出这台电脑的、核心自己去问的。
            for pass in [in_card, inside, by_us] {
                self.add(layer, true, &mut [pass])?;
            }
            self.add(layer, false, &mut [to(DNS)])?;
            self.add(layer, false, &mut [to(DNS_OVER_TLS)])?;
            // 系统也能改用网页的办法查。这个端口谁都在用，所以只拦系统查域名的那个服务。
            self.add(layer, false, &mut [to(HTTPS), by_system])?;
        }
        Ok(())
    }

    /// 几个条件都对得上才算。
    fn add(&self, layer: GUID, pass: bool, conditions: &mut [Condition]) -> io::Result<()> {
        let mut filter = FWPM_FILTER0 {
            layerKey: layer,
            subLayerKey: self.group,
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            ..Default::default()
        };
        filter.displayData.name = self.label.as_ptr().cast_mut();
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = if pass { 15 } else { 0 };
        filter.action.r#type = if pass { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK };
        // SAFETY: `filter` 和它指着的名字、条件在调用期间都有效，系统会自己抄一份。
        done(unsafe { FwpmFilterAdd0(self.engine, &filter, null_mut(), null_mut()) })
    }
}

fn when(field: GUID, how: i32, kind: FWP_DATA_TYPE, value: Value) -> Condition {
    let value = FWP_CONDITION_VALUE0 { r#type: kind, Anonymous: value };
    Condition { fieldKey: field, matchType: how, conditionValue: value }
}

/// 过滤引擎认程序用的编号。
struct Program(*mut FWP_BYTE_BLOB);

impl Program {
    fn own() -> io::Result<Self> {
        let path = wide(std::env::current_exe()?);
        let mut id = null_mut();
        // SAFETY: `path` 以零结尾；`id` 由系统分配，交给 `Program` 去还。
        done(unsafe { FwpmGetAppIdFromFileName0(path.as_ptr(), &mut id) })?;
        Ok(Self(id))
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        // SAFETY: 是 `FwpmGetAppIdFromFileName0` 分配的，只还一次。
        unsafe { FwpmFreeMemory0((&raw mut self.0).cast()) };
    }
}

/// 一段“谁算数”的写法，过滤引擎拿它认账户。
struct Account {
    descriptor: PSECURITY_DESCRIPTOR,
    size: u32,
}

impl Account {
    fn parse(text: &str) -> io::Result<Self> {
        let (text, mut descriptor, mut size) = (wide(text), null_mut(), 0);
        // SAFETY: `text` 以零结尾；`descriptor` 由系统分配，交给 `Account` 去还。
        let parsed = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                &mut size,
            )
        };
        if parsed == 0 { Err(io::Error::last_os_error()) } else { Ok(Self { descriptor, size }) }
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        // SAFETY: 说明里写明要用 `LocalFree` 还，只还一次。
        unsafe { LocalFree(self.descriptor.cast()) };
    }
}

fn wide(text: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain(once(0)).collect()
}

fn done(code: u32) -> io::Result<()> {
    if code == NO_ERROR { Ok(()) } else { Err(io::Error::from_raw_os_error(code.cast_signed())) }
}
