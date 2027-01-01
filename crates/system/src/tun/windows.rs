//! Windows 虚拟网卡（Wintun）与 IP Helper 路由实现。
//!
//! 管：仅从程序所在目录加载 `wintun.dll`、创建 Wintun 适配器、把跃点设成最小、
//! 经 `windows-sys` IP Helper 安装/更新/收回路由，让系统先来问它域名，以及直接从 Wintun 环形缓冲批量收发报文。
//! 不管：协议栈处理（在 `stack`）与网络变化监听（在 `net.rs`）。
//!
//! 强杀安全说明（TerminateProcess）：
//! Wintun 适配器是短暂设备，内核驱动将其生命周期绑定到本进程持有的句柄；所有由本模块安装的路由
//! （包含 `except` 挖空后的 IPv4/IPv6 与 IPv6 拒绝前缀）全部绑定到该 Wintun 的 `InterfaceLuid`。
//! 程序被强杀时 Windows 关闭全部句柄，Wintun 驱动卸载适配器，TCP/IP 栈随之自动删除绑定到该 LUID 的
//! 全部路由；原默认路由从未被改动，不会断网。

use std::ffi::OsString;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::sleep;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use pool::BoxFuture;
use stack::Packets;
use tokio::sync::Notify;
use tun_rs::{AsyncDevice, DeviceBuilder};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_MOD_NOT_FOUND,
    ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, ConvertInterfaceIndexToLuid, CreateIpForwardEntry2,
    CreateUnicastIpAddressEntry, DeleteIpForwardEntry2, GetIfEntry2, GetIpInterfaceEntry,
    IF_TYPE_PROP_VIRTUAL, InitializeIpForwardEntry, InitializeUnicastIpAddressEntry, MIB_IF_ROW2,
    MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW, SetIpInterfaceEntry,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusNotPresent, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IpDadStatePreferred, MIB_IPPROTO_NETMGMT, NlroManual, SOCKADDR_INET,
};

use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

use crate::tun::TunError;
use crate::tun::gso::build_icmpv6_prohibited;
use crate::tun::plan::{CheckedSpec, RoutePlan};

/// Wintun 环形缓冲容量（4 MiB，降低高吞吐下丢包概率）。
const WINTUN_RING_CAPACITY: u32 = 0x40_0000;
/// Windows 手动接口跃点最小值（`UseAutomaticMetric = 0` 时 1 为全版本兼容最小值）。
const MIN_INTERFACE_METRIC: u32 = 1;
/// 单次 `Packets::recv` 最多从 Wintun 环中连续取出的报文数。
const MAX_BATCH: usize = 64;
/// 上一个同名的网卡最多等它这么久。
const NAME_LINGERS: Duration = Duration::from_secs(2);
/// 可复用读缓冲块初始容量。
const RX_SLAB_INIT: usize = 64 * 1024;

pub(crate) struct PlatformTun {
    name: String,
    if_index: u32,
    luid_value: u64,
    plan: RoutePlan,
    has_v6: bool,
    state: Mutex<WindowsRouteState>,
    io: Arc<WindowsPackets>,
}

struct WindowsRouteState {
    installed: Vec<MIB_IPFORWARD_ROW2>,
}

// SAFETY: `MIB_IPFORWARD_ROW2` 为纯 C 值结构体（不含指针或线程局部状态），跨线程受 `Mutex` 保护安全。
unsafe impl Send for WindowsRouteState {}

struct WindowsPackets {
    dev: AsyncDevice,
    has_v6: bool,
    closed: AtomicBool,
    close_notify: Notify,
    rx_slab: Mutex<BytesMut>,
}

impl PlatformTun {
    pub(crate) fn open(checked: &CheckedSpec) -> Result<Self, TunError> {
        let dll_path = locate_wintun_dll()?;
        let wanted = checked.name.as_deref().unwrap_or("mynthe");
        wait_for_name(wanted)?;

        let has_v6 = !checked.v6_addrs.is_empty();
        let mut builder = DeviceBuilder::new().name(wanted).mtu(checked.mtu).with(|opt| {
            opt.wintun_file(dll_path.clone())
                .ring_capacity(WINTUN_RING_CAPACITY)
                .metric(MIN_INTERFACE_METRIC as u16)
                .wintun_log(false);
            if has_v6 {
                opt.mtu_v6(checked.mtu);
            }
        });
        if let Some(&(ip, bits)) = checked.v4_addrs.first() {
            builder = builder.ipv4(ip, bits, None);
        }
        for &(ip, bits) in &checked.v6_addrs {
            builder = builder.ipv6(ip, bits);
        }

        let dev = builder.build_async().map_err(map_open_error)?;
        let real_name =
            dev.name().map_err(|e| TunError::System("读取 Windows 虚拟网卡名字失败", e))?;
        let if_index =
            dev.if_index().map_err(|e| TunError::System("读取 Windows 网卡编号失败", e))?;
        let luid = index_to_luid(if_index)
            .map_err(|e| TunError::System("读取 Windows 网卡 LUID 失败", e))?;

        // 补装额外的 IPv4 地址（tun-rs 未开 address-management 时仅配置第一个 IPv4）。
        for &(ip, bits) in checked.v4_addrs.iter().skip(1) {
            add_unicast_addr(luid, IpAddr::V4(ip), bits)
                .map_err(|e| map_win_error("配置 Windows 虚拟网卡附加地址失败", e))?;
        }
        set_min_metric(luid).map_err(|e| map_win_error("设置 Windows 虚拟网卡跃点失败", e))?;

        let mut route_state = WindowsRouteState { installed: Vec::new() };
        if !checked.routes.is_empty()
            && let Err(err) =
                reconcile_routes(luid, if_index, &checked.routes, has_v6, &mut route_state)
        {
            teardown_routes(&mut route_state);
            return Err(err);
        }

        if let Some(server) = checked.names
            && let Err(err) = set_names(if_index, server)
        {
            teardown_routes(&mut route_state);
            return Err(map_win_error("接管 Windows 的域名查询失败", err));
        }

        // SAFETY: `NET_LUID_LH` 联合体内的 `Value` 始终代表完整的 64 位 LUID 数值。
        let luid_value = unsafe { luid.Value };
        let io = Arc::new(WindowsPackets {
            dev,
            has_v6,
            closed: AtomicBool::new(false),
            close_notify: Notify::new(),
            rx_slab: Mutex::new(BytesMut::with_capacity(RX_SLAB_INIT)),
        });

        Ok(Self {
            name: real_name,
            if_index,
            luid_value,
            plan: checked.routes.clone(),
            has_v6,
            state: Mutex::new(route_state),
            io,
        })
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn packets(&self) -> Arc<dyn Packets> {
        self.io.clone()
    }

    pub(crate) fn renew(&self) -> Result<(), TunError> {
        let mut guard = lock_unpoison(&self.state);
        let luid = NET_LUID_LH { Value: self.luid_value };
        set_min_metric(luid).map_err(|e| map_win_error("更新 Windows 虚拟网卡跃点失败", e))?;
        if self.plan.is_empty() {
            return Ok(());
        }
        reconcile_routes(luid, self.if_index, &self.plan, self.has_v6, &mut guard)
    }
}

impl Drop for PlatformTun {
    fn drop(&mut self) {
        // 严格顺序：先删自己加的路由，再停 Wintun 会话，最后随字段析构关闭适配器。
        let mut guard = lock_unpoison(&self.state);
        teardown_routes(&mut guard);
        drop(guard);
        self.io.close();
    }
}

/// 严格从当前可执行文件所在目录定位 `wintun.dll`，绝不搜索当前目录或系统 PATH，防止 DLL 劫持。
fn locate_wintun_dll() -> Result<String, TunError> {
    let exe = std::env::current_exe().map_err(|e| TunError::System("获取程序所在目录失败", e))?;
    let Some(dir) = exe.parent() else {
        return Err(TunError::Missing("wintun.dll"));
    };
    let dll = dir.join("wintun.dll");
    if !dll.is_file() {
        return Err(TunError::Missing("wintun.dll"));
    }
    dll.to_str().map(str::to_owned).ok_or_else(|| {
        TunError::System(
            "wintun.dll 路径含非 UTF-8 字符",
            io::Error::from(io::ErrorKind::InvalidInput),
        )
    })
}

/// 等这个名字空出来。刚退出或者刚被强行结束的上一个，网卡要过一会儿才没。
fn wait_for_name(name: &str) -> Result<(), TunError> {
    let start = Instant::now();
    while in_use(name) {
        if start.elapsed() > NAME_LINGERS {
            return Err(TunError::Taken);
        }
        sleep(NAME_LINGERS / 20);
    }
    Ok(())
}

/// 是不是真有一张网卡在用这个名字。
///
/// 程序被强行结束时网卡跟着没了，名字却还登记在系统里，照样查得到编号，只是查不到网卡。
fn in_use(name: &str) -> bool {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut luid = NET_LUID_LH { Value: 0 };
    // SAFETY: `wide` 以 NUL 结尾，`luid` 指向有效可写结构体。
    if unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &raw mut luid) } != NO_ERROR {
        return false;
    }
    // SAFETY: `MIB_IF_ROW2` 为纯 C POD。
    let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    row.InterfaceLuid = luid;
    // SAFETY: `row` 为有效可写指针，已按说明填好要查的 LUID。
    let found = unsafe { GetIfEntry2(&raw mut row) } == NO_ERROR;
    // 拔掉的真网卡也是“不在”，名字还是它的；虚拟的不在了就是没了。
    let gone = row.OperStatus == IfOperStatusNotPresent && row.Type == IF_TYPE_PROP_VIRTUAL;
    found && !gone
}

fn index_to_luid(if_index: u32) -> io::Result<NET_LUID_LH> {
    let mut luid = NET_LUID_LH { Value: 0 };
    // SAFETY: `luid` 指向有效可写 `NET_LUID_LH`。
    let code = unsafe { ConvertInterfaceIndexToLuid(if_index, &raw mut luid) };
    win_result(code)?;
    Ok(luid)
}

fn add_unicast_addr(luid: NET_LUID_LH, ip: IpAddr, prefix_len: u8) -> io::Result<()> {
    // SAFETY: `MIB_UNICASTIPADDRESS_ROW` 为纯 C POD，随后由 `InitializeUnicastIpAddressEntry` 填默认值。
    let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { std::mem::zeroed() };
    // SAFETY: `row` 为有效可写指针。
    unsafe { InitializeUnicastIpAddressEntry(&raw mut row) };
    row.InterfaceLuid = luid;
    row.Address = sockaddr_inet(ip);
    row.OnLinkPrefixLength = prefix_len;
    // 跳过重复地址检测等待，使地址立即可绑定。
    row.DadState = IpDadStatePreferred;
    // SAFETY: `row` 已通过 IP Helper 初始化并填入合法字段。
    let code = unsafe { CreateUnicastIpAddressEntry(&raw const row) };
    if code == ERROR_OBJECT_ALREADY_EXISTS { Ok(()) } else { win_result(code) }
}

fn set_min_metric(luid: NET_LUID_LH) -> io::Result<()> {
    let mut updated = false;
    for family in [AF_INET, AF_INET6] {
        // SAFETY: `MIB_IPINTERFACE_ROW` 为纯 C POD。
        let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
        row.Family = family;
        row.InterfaceLuid = luid;
        // SAFETY: `row` 为有效可写指针，按 Microsoft IP Helper 文档查询接口条目。
        let get_code = unsafe { GetIpInterfaceEntry(&raw mut row) };
        if get_code == ERROR_NOT_FOUND {
            continue;
        }
        win_result(get_code)?;
        row.UseAutomaticMetric = false;
        row.Metric = MIN_INTERFACE_METRIC;
        // Windows `GetIpInterfaceEntry` 返回的 `SitePrefixLength` 回写时会被拒，须清零。
        row.SitePrefixLength = 0;
        // SAFETY: `row` 字段已由 `GetIpInterfaceEntry` 读出并合法修改。
        win_result(unsafe { SetIpInterfaceEntry(&raw mut row) })?;
        updated = true;
    }
    if updated { Ok(()) } else { Err(io::Error::from_raw_os_error(ERROR_NOT_FOUND as i32)) }
}

/// 把查域名的地址设在虚拟网卡自己身上，它的跃点最小，系统先问它。别的网卡的设置不碰。
/// 设置跟着网卡走：程序一没网卡就没，崩溃、被强行结束也不留下什么。
///
/// 系统自带的接口要 Windows 10 2004 以后才有，`netsh` 哪一版都有，所以用它。
fn set_names(if_index: u32, server: Ipv4Addr) -> io::Result<()> {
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

fn reconcile_routes(
    luid: NET_LUID_LH,
    if_index: u32,
    plan: &RoutePlan,
    has_v6: bool,
    state: &mut WindowsRouteState,
) -> Result<(), TunError> {
    for p in &plan.v4 {
        add_forward_row(luid, if_index, IpAddr::V4(p.addr), p.bits, false, state)?;
    }
    for p in &plan.v6 {
        add_forward_row(luid, if_index, IpAddr::V6(p.addr), p.bits, false, state)?;
    }
    // Windows 无原生黑洞/拒绝路由标志；把 IPv6 拒绝前缀绑定到未配全局 IPv6 地址的 Wintun LUID，
    // 在 Windows Strong Host Model 下连接立刻失败，同时 `WindowsPackets` 对漏入的 IPv6 立即回 ICMPv6 禁止包。
    for p in &plan.v6_reject {
        add_forward_row(luid, if_index, IpAddr::V6(p.addr), p.bits, !has_v6, state)?;
    }
    Ok(())
}

fn add_forward_row(
    luid: NET_LUID_LH,
    if_index: u32,
    dst: IpAddr,
    prefix_len: u8,
    ignore_not_found: bool,
    state: &mut WindowsRouteState,
) -> Result<(), TunError> {
    let row = build_forward_row(luid, if_index, dst, prefix_len);
    // SAFETY: `row` 已通过 `InitializeIpForwardEntry` 初始化并填充有效字段。
    let code = unsafe { CreateIpForwardEntry2(&raw const row) };
    if code == NO_ERROR {
        if !state.installed.iter().any(|r| same_route(r, &row)) {
            state.installed.push(row);
        }
        return Ok(());
    }
    if code == ERROR_OBJECT_ALREADY_EXISTS {
        return Ok(());
    }
    if ignore_not_found && code == ERROR_NOT_FOUND {
        return Ok(());
    }
    Err(map_win_error("添加 Windows 虚拟网卡路由失败", io::Error::from_raw_os_error(code as i32)))
}

fn build_forward_row(
    luid: NET_LUID_LH,
    if_index: u32,
    dst: IpAddr,
    prefix_len: u8,
) -> MIB_IPFORWARD_ROW2 {
    // SAFETY: `MIB_IPFORWARD_ROW2` 为纯 C POD，随后交由 `InitializeIpForwardEntry` 填默认值。
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    // SAFETY: `row` 为有效可写指针。
    unsafe { InitializeIpForwardEntry(&raw mut row) };
    row.InterfaceLuid = luid;
    row.InterfaceIndex = if_index;
    row.DestinationPrefix.Prefix = sockaddr_inet(dst);
    row.DestinationPrefix.PrefixLength = prefix_len;
    let unspec = if dst.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    row.NextHop = sockaddr_inet(unspec);
    // `InitializeIpForwardEntry` 默认把 `SitePrefixLength` 置为 255，不归零会被 `CreateIpForwardEntry2` 拒绝。
    row.SitePrefixLength = 0;
    row.Metric = 0;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row.Origin = NlroManual;
    row
}

fn same_route(a: &MIB_IPFORWARD_ROW2, b: &MIB_IPFORWARD_ROW2) -> bool {
    if a.DestinationPrefix.PrefixLength != b.DestinationPrefix.PrefixLength {
        return false;
    }
    // SAFETY: 按 `si_family` 只读取对应有效联合体分支。
    unsafe {
        if a.DestinationPrefix.Prefix.si_family != b.DestinationPrefix.Prefix.si_family {
            return false;
        }
        if a.DestinationPrefix.Prefix.si_family == AF_INET {
            a.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr
                == b.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr
        } else {
            a.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte
                == b.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte
        }
    }
}

fn teardown_routes(state: &mut WindowsRouteState) {
    while let Some(row) = state.installed.pop() {
        // SAFETY: `row` 为先前成功写入的合法路由行，删除时忽略已不存在的条目。
        let _ = unsafe { DeleteIpForwardEntry2(&raw const row) };
    }
}

fn sockaddr_inet(ip: IpAddr) -> SOCKADDR_INET {
    // SAFETY: `SOCKADDR_INET` 为纯 C POD 联合体，清零后写入对应地址族字段。
    let mut sa: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    match ip {
        IpAddr::V4(v4) => {
            sa.Ipv4.sin_family = AF_INET;
            sa.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
        }
        IpAddr::V6(v6) => {
            sa.Ipv6.sin6_family = AF_INET6;
            sa.Ipv6.sin6_addr.u.Byte = v6.octets();
        }
    }
    sa
}

fn win_result(code: u32) -> io::Result<()> {
    if code == NO_ERROR { Ok(()) } else { Err(io::Error::from_raw_os_error(code as i32)) }
}

fn map_open_error(err: io::Error) -> TunError {
    match err.raw_os_error().map(|c| c as u32) {
        Some(ERROR_ACCESS_DENIED) => TunError::Denied,
        Some(ERROR_ALREADY_EXISTS | ERROR_OBJECT_ALREADY_EXISTS) => TunError::Taken,
        Some(ERROR_MOD_NOT_FOUND | ERROR_FILE_NOT_FOUND) => TunError::Missing("wintun.dll"),
        _ => TunError::System("打开 Windows 虚拟网卡失败", err),
    }
}

fn map_win_error(ctx: &'static str, err: io::Error) -> TunError {
    match err.raw_os_error().map(|c| c as u32) {
        Some(ERROR_ACCESS_DENIED) => TunError::Denied,
        Some(ERROR_ALREADY_EXISTS | ERROR_OBJECT_ALREADY_EXISTS) => TunError::Taken,
        _ => TunError::System(ctx, err),
    }
}

impl WindowsPackets {
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.close_notify.notify_waiters();
        let _ = self.dev.enabled(false);
    }

    fn drain_ready(&self, raw: &mut [u8], into: &mut Vec<BytesMut>) -> io::Result<()> {
        let mut slab = lock_unpoison(&self.rx_slab);
        while into.len() < MAX_BATCH {
            let n = match self.dev.try_recv(raw) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            };
            let Some(pkt) = raw.get(..n) else { break };
            if pkt.is_empty() {
                continue;
            }
            if !self.has_v6 && pkt.first().is_some_and(|b| (b >> 4) == 6) {
                if let Some(reply) = build_icmpv6_prohibited(pkt) {
                    let _ = self.dev.try_send(&reply);
                }
                continue;
            }
            slab.clear();
            slab.extend_from_slice(pkt);
            into.push(slab.split());
        }
        Ok(())
    }
}

impl Packets for WindowsPackets {
    fn recv<'a>(&'a self, into: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            loop {
                // 先挂上号再看关没关，当中关掉的也叫得醒。
                let closing = self.close_notify.notified();
                if self.closed.load(Ordering::Acquire) {
                    return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                }
                tokio::select! {
                    biased;
                    () = closing => {
                        return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                    }
                    ready = self.dev.readable() => {
                        ready?;
                    }
                }
                let mut raw = pool::Buf::large();
                self.drain_ready(&mut raw, into)?;
                if !into.is_empty() {
                    return Ok(());
                }
            }
        })
    }

    fn send<'a>(&'a self, from: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            if from.is_empty() {
                return Ok(());
            }
            if self.closed.load(Ordering::Acquire) {
                from.clear();
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            for pkt in from.drain(..) {
                if let Err(err) = self.dev.try_send(&pkt)
                    && matches!(
                        err.kind(),
                        io::ErrorKind::WriteZero
                            | io::ErrorKind::BrokenPipe
                            | io::ErrorKind::UnexpectedEof
                    )
                {
                    return Err(err);
                }
            }
            Ok(())
        })
    }
}

fn lock_unpoison<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
