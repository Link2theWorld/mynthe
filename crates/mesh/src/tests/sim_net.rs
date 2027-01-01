//! 127.0.0.1 上的 RFC 4787 路由器模拟器：实现三种 NAT、直连开关与收发包计数。
//!
//! 每台设备在 `SimNet` 里注册其真实本地地址与 NAT 类型；路由器为每个公网入口（会合点公网口、
//! 各设备映射出来的外网口）持有真实 UDP 套接字，并按源地址判断发包设备和 NAT 过滤规则。

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::net::UdpSocket;
use tokio::task::AbortHandle;

/// RFC 4787 三种 NAT 行为：谁都能进、只许说过话的地址端口进、每个目标换一个端口。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatKind {
    /// 端点无关映射 + 端点无关过滤（Full Cone）。
    FullCone,
    /// 端点无关映射 + 地址端口相关过滤（Port-Restricted Cone）。
    PortRestricted,
    /// 端点相关映射 + 地址端口相关过滤（Symmetric）。
    Symmetric,
}

#[derive(Clone)]
struct NatSocket {
    addr: SocketAddr,
    sock: Arc<UdpSocket>,
    owner: usize,
    /// Symmetric NAT 固定允许的唯一远端；PortRestricted 允许的已通联远端集合。
    allowed: Arc<Mutex<HashSet<SocketAddr>>>,
}

struct NodeState {
    real: SocketAddr,
    nat: NatKind,
    /// FullCone / PortRestricted 共用单一外网口。
    shared_ext: Option<SocketAddr>,
    /// Symmetric 按远端目标分配外网口。
    sym_exts: HashMap<SocketAddr, SocketAddr>,
}

struct Inner {
    host_real: SocketAddr,
    host_pub: SocketAddr,
    host_pub_sock: Arc<UdpSocket>,
    nodes: Vec<NodeState>,
    by_real: HashMap<SocketAddr, usize>,
    ext_map: HashMap<SocketAddr, NatSocket>,
    tasks: Vec<AbortHandle>,
}

/// 模拟互联网络 + 多台 NAT 路由器。丢掉自动中止全部后台转发任务。
pub struct SimNet {
    inner: Arc<Mutex<Inner>>,
    pub block_direct: Arc<AtomicBool>,
    pub to_host_pkts: Arc<AtomicUsize>,
    pub direct_pkts: Arc<AtomicUsize>,
}

impl Drop for SimNet {
    fn drop(&mut self) {
        let tasks = std::mem::take(&mut self.inner.lock().unwrap().tasks);
        for t in tasks {
            t.abort();
        }
    }
}

impl SimNet {
    pub async fn new(host_real: SocketAddr) -> Self {
        let host_pub_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let host_pub = host_pub_sock.local_addr().unwrap();
        let inner = Arc::new(Mutex::new(Inner {
            host_real,
            host_pub,
            host_pub_sock: host_pub_sock.clone(),
            nodes: Vec::new(),
            by_real: HashMap::new(),
            ext_map: HashMap::new(),
            tasks: Vec::new(),
        }));
        let block_direct = Arc::new(AtomicBool::new(false));
        let to_host_pkts = Arc::new(AtomicUsize::new(0));
        let direct_pkts = Arc::new(AtomicUsize::new(0));

        let sim = Self {
            inner: inner.clone(),
            block_direct: block_direct.clone(),
            to_host_pkts: to_host_pkts.clone(),
            direct_pkts: direct_pkts.clone(),
        };
        // 监听会合点公网口：任何设备发往 `host_pub` 的包都经此处走各自出站 NAT 再送达 `host_real`。
        let h = spawn_public_port_loop(
            host_pub,
            host_pub_sock,
            None,
            inner.clone(),
            block_direct,
            to_host_pkts,
            direct_pkts,
        );
        inner.lock().unwrap().tasks.push(h);
        sim
    }

    pub fn host_pub(&self) -> SocketAddr {
        self.inner.lock().unwrap().host_pub
    }

    /// 登记一台放在 NAT 后的真实设备，返回设备编号。
    pub fn add_node(&self, real: SocketAddr, nat: NatKind) -> usize {
        let mut g = self.inner.lock().unwrap();
        let id = g.nodes.len();
        g.nodes.push(NodeState { real, nat, shared_ext: None, sym_exts: HashMap::new() });
        g.by_real.insert(real, id);
        id
    }

    /// 模拟设备换网后真实套接字地址变更，同时重置其旧 NAT 映射。
    pub fn move_node(&self, node_id: usize, new_real: SocketAddr) {
        let mut g = self.inner.lock().unwrap();
        let old_real = {
            let Some(node) = g.nodes.get_mut(node_id) else { return };
            let old = node.real;
            node.real = new_real;
            node.shared_ext = None;
            node.sym_exts.clear();
            old
        };
        g.by_real.remove(&old_real);
        g.by_real.insert(new_real, node_id);
    }

    pub fn reset_counts(&self) {
        self.to_host_pkts.store(0, Ordering::Relaxed);
        self.direct_pkts.store(0, Ordering::Relaxed);
    }
}

fn spawn_public_port_loop(
    port_addr: SocketAddr,
    sock: Arc<UdpSocket>,
    owner: Option<usize>,
    inner: Arc<Mutex<Inner>>,
    block_direct: Arc<AtomicBool>,
    to_host_pkts: Arc<AtomicUsize>,
    direct_pkts: Arc<AtomicUsize>,
) -> AbortHandle {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, from)) = spare::hear(&sock, &mut buf).await {
            let pkt = &buf[..n];
            route_packet(
                port_addr,
                owner,
                from,
                pkt,
                &inner,
                &block_direct,
                &to_host_pkts,
                &direct_pkts,
            )
            .await;
        }
    })
    .abort_handle()
}

#[allow(clippy::too_many_arguments)]
async fn route_packet(
    dst_pub: SocketAddr,
    dst_owner: Option<usize>,
    from: SocketAddr,
    pkt: &[u8],
    inner: &Arc<Mutex<Inner>>,
    block_direct: &Arc<AtomicBool>,
    to_host_pkts: &Arc<AtomicUsize>,
    direct_pkts: &Arc<AtomicUsize>,
) {
    // 情况 1：会合点回包给某设备的映射外网口。
    let host_reply = {
        let g = inner.lock().unwrap();
        if from == g.host_real {
            dst_owner.and_then(|o| g.nodes.get(o).map(|n| (g.host_pub_sock.clone(), n.real)))
        } else {
            None
        }
    };
    if let Some((from_host_pub, node_real)) = host_reply {
        let _ = from_host_pub.send_to(pkt, node_real).await;
        return;
    }

    // 情况 2：某台注册设备发出数据包。先过发送方出站 NAT，获取其外网映射套接字。
    let sender_id = inner.lock().unwrap().by_real.get(&from).copied();
    let Some(sender_id) = sender_id else { return };

    let src_ext =
        ensure_outbound_mapping(sender_id, dst_pub, inner, block_direct, to_host_pkts, direct_pkts)
            .await;

    // 情况 2a：目标是会合点公网口。
    if dst_owner.is_none() {
        to_host_pkts.fetch_add(1, Ordering::Relaxed);
        let host_real = inner.lock().unwrap().host_real;
        let _ = src_ext.sock.send_to(pkt, host_real).await;
        return;
    }

    // 情况 2b：目标是另一台设备的外网映射口（直连路径）。
    if block_direct.load(Ordering::Acquire) {
        return;
    }
    let delivery = {
        let g = inner.lock().unwrap();
        let Some(dst_nat_sock) = g.ext_map.get(&dst_pub) else { return };
        let Some(dst_node) = g.nodes.get(dst_nat_sock.owner) else { return };
        let allowed = match dst_node.nat {
            NatKind::FullCone => true,
            NatKind::PortRestricted | NatKind::Symmetric => {
                dst_nat_sock.allowed.lock().unwrap().contains(&src_ext.addr)
            }
        };
        allowed.then_some(dst_node.real)
    };
    if let Some(dst_real) = delivery {
        direct_pkts.fetch_add(1, Ordering::Relaxed);
        let _ = src_ext.sock.send_to(pkt, dst_real).await;
    }
}

async fn ensure_outbound_mapping(
    sender_id: usize,
    dst_pub: SocketAddr,
    inner: &Arc<Mutex<Inner>>,
    block_direct: &Arc<AtomicBool>,
    to_host_pkts: &Arc<AtomicUsize>,
    direct_pkts: &Arc<AtomicUsize>,
) -> NatSocket {
    let existing = {
        let g = inner.lock().unwrap();
        let node = &g.nodes[sender_id];
        let ext_addr = match node.nat {
            NatKind::FullCone | NatKind::PortRestricted => node.shared_ext,
            NatKind::Symmetric => node.sym_exts.get(&dst_pub).copied(),
        };
        ext_addr.and_then(|a| g.ext_map.get(&a).cloned())
    };
    if let Some(ext) = existing {
        ext.allowed.lock().unwrap().insert(dst_pub);
        return ext;
    }

    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    let allowed = Arc::new(Mutex::new(HashSet::from([dst_pub])));
    let nat_sock = NatSocket { addr, sock: sock.clone(), owner: sender_id, allowed };

    let mut g = inner.lock().unwrap();
    let existing_again = {
        let node = &g.nodes[sender_id];
        match node.nat {
            NatKind::FullCone | NatKind::PortRestricted => node.shared_ext,
            NatKind::Symmetric => node.sym_exts.get(&dst_pub).copied(),
        }
    };
    if let Some(already) = existing_again
        && let Some(ext) = g.ext_map.get(&already).cloned()
    {
        ext.allowed.lock().unwrap().insert(dst_pub);
        return ext;
    }
    let node = &mut g.nodes[sender_id];
    match node.nat {
        NatKind::FullCone | NatKind::PortRestricted => node.shared_ext = Some(addr),
        NatKind::Symmetric => {
            node.sym_exts.insert(dst_pub, addr);
        }
    }
    g.ext_map.insert(addr, nat_sock.clone());
    let handle = spawn_public_port_loop(
        addr,
        sock,
        Some(sender_id),
        inner.clone(),
        block_direct.clone(),
        to_host_pkts.clone(),
        direct_pkts.clone(),
    );
    g.tasks.push(handle);
    nat_sock
}
