//! 手机上才有的请求：交网卡、收网卡、说现在是什么网络，和给通知栏看的网速。
//!
//! 规矩：网卡一交过来就归核心，直到界面叫放手。中间出什么错都不还：一还，
//! 别的软件的流量就直接出去了。配置没装上也照样收下，来什么都拒绝。

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use model::TunSpec;
#[cfg(unix)]
use model::{Aim, Draft, FORMAT, NameServer, Names, Own};
use run::{Moved, Net};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Value, json};

#[cfg(unix)]
use crate::host::Stage;
use crate::host::{Fault, Host, free};
use crate::rpc::{Answer, Bad, Issue, read};

/// 通知栏问得再勤，也至少隔这么久才重新算一次网速。
const PACE: std::time::Duration = std::time::Duration::from_millis(200);

/// 收着的网卡。
pub struct Given {
    /// 按包进出的没有。
    #[cfg(unix)]
    fd: Option<i32>,
    pub spec: TunSpec,
}

/// 上次算网速时的样子。
pub struct Pace {
    at: Instant,
    all: Moved,
    fast: Moved,
}

/// 现在的网络。
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", default)]
#[derive(Default)]
struct Told {
    /// `none` 是没有网，别的都一样。
    kind: Box<str>,
    /// 是哪个网络，同一个网络一直不变。没给就每次都当作换了。
    id: Box<str>,
    resolvers: Vec<Box<str>>,
}

pub async fn call(host: &Arc<Host>, method: &str, params: Option<&RawValue>) -> Answer {
    match method {
        "card.attach" => attach(host, params).await,
        "card.detach" => {
            host.detach().await;
            Ok(Value::Null)
        }
        "network.update" => {
            let told: Told = read(params)?;
            host.desk.engine().network_told(told.net());
            Ok(Value::Null)
        }
        "traffic.now" => {
            if let Some(phone) = host.desk.engine().phone() {
                phone.check_card();
            }
            let (fast, all) = host.pace();
            Ok(json!({
                "up": fast.up, "down": fast.down, "totalUp": all.up, "totalDown": all.down,
            }))
        }
        _ => Err(Bad::Unsupported(method.into())),
    }
}

impl Told {
    fn net(self) -> Net {
        // 读不懂的那个不要。有的系统只给地址，不写端口。
        let read = |text: &str| {
            let plain = || Some(SocketAddr::new(text.parse::<IpAddr>().ok()?, 53));
            text.parse().ok().or_else(plain)
        };
        let resolvers = self.resolvers.iter().filter_map(|text| read(text)).collect();
        Net { down: &*self.kind == "none", name: self.id, resolvers }
    }
}

#[cfg(not(unix))]
async fn attach(_: &Arc<Host>, _: Option<&RawValue>) -> Answer {
    Err(Bad::Unsupported("card.attach".into()))
}

#[cfg(unix)]
async fn attach(host: &Arc<Host>, params: Option<&RawValue>) -> Answer {
    use run::card::{Card, Handle};

    /// 先只看描述符：别的写得不对，也要先收下它，不然没人关。
    #[derive(Deserialize)]
    struct Fd {
        /// 没有描述符，报文一批一批交。
        #[serde(default)]
        packets: bool,
        fd: Option<i32>,
        #[serde(default)]
        close: bool,
    }
    #[derive(Deserialize)]
    struct Attach {
        mtu: u16,
        addresses: Vec<Own>,
        /// 每个报文前面有没有那四个字节。没写就看是什么系统。
        #[serde(default = "is_apple")]
        marked: bool,
    }

    let phone = host.desk.engine().phone().ok_or(Bad::Unsupported("card.attach".into()))?;
    let Fd { packets, fd, close } = read(params)?;
    let Some(fd) = fd.filter(|_| !packets) else {
        let Attach { mtu, addresses, .. } = read(params)?;
        let spec = TunSpec { address: addresses, mtu, take_names: true, ..TunSpec::default() };
        let same = |c: &Given| c.fd.is_none() && c.spec == spec;
        if !packets {
            return Err(Bad::Params { path: "fd".into(), text: "没写是哪个描述符".into() });
        } else if !phone.has_card() || !free(&host.card).as_ref().is_some_and(same) {
            phone.put_fed(spec.address.iter().any(|a| a.ip.is_ipv6()));
            host.attach(Given { fd: None, spec }).await?;
        }
        return Ok(Value::Null);
    };
    if phone.has_card() && free(&host.card).as_ref().is_some_and(|c| c.fd == Some(fd)) {
        // 同一张又交了一遍。没放手以前系统不会把号码给别人，所以认得准。
        return Ok(Value::Null);
    }
    let handle = Handle::take(fd, close);
    let Attach { mtu, addresses, marked } = read(params)?;
    let has_v6 = addresses.iter().any(|a| a.ip.is_ipv6());
    let card = Card::new(handle, marked, has_v6).map_err(|e| Bad::failed(("card_failed", e)))?;
    let spec = TunSpec { address: addresses, mtu, take_names: true, ..TunSpec::default() };
    phone.put_card(Arc::new(card));
    host.attach(Given { fd: Some(fd), spec }).await?;
    Ok(Value::Null)
}

#[cfg(unix)]
fn is_apple() -> bool {
    cfg!(target_os = "ios")
}

impl Host {
    /// 回来时已经能转发；没有配置可用的，已经在拒绝。
    #[cfg(unix)]
    async fn attach(&self, given: Given) -> Result<(), Bad> {
        let _turn = self.turn.lock().await;
        let spec = given.spec.clone();
        *free(&self.card) = Some(given);
        let state = self.state();
        match (self.now().is_some(), state.state) {
            (true, Stage::Running | Stage::Failed) => {
                self.desk.engine().take_card(&spec).await.map_err(Bad::failed)?;
                self.settle(true, Vec::new(), true);
                Ok(())
            }
            // 还没叫开：先收着，里面来什么都不理。
            (true, _) => Err(Bad::Conflict("configured")),
            (false, stage) => {
                self.desk.apply(refuse_all(spec)).await.map_err(Bad::failed)?;
                self.settle(stage != Stage::Initialized, state.faults, false);
                Ok(())
            }
        }
    }

    async fn detach(&self) {
        let _turn = self.turn.lock().await;
        *free(&self.card) = None;
        self.desk.engine().drop_card().await;
    }

    /// 头一份配置就没装上，写进状态里。
    pub(crate) fn nothing_on(&self, issues: &[Issue]) {
        if self.desk.engine().phone().is_none() {
            return;
        }
        let why =
            std::io::Error::other(issues.first().map(|i| i.message.clone()).unwrap_or_default());
        let code = issues.first().map_or("rejected", |i| i.code);
        let fault = Fault { reason: "rejected", code, ..Fault::new("config", String::new(), &why) };
        let on = self.running();
        self.settle(on, vec![fault], false);
    }

    /// 看着网卡。自己没了（用户在系统里关了、被别的 VPN 抢走），马上写进状态里。
    pub(crate) async fn mind_card(self: Arc<Self>) {
        let Some(mut lost) = self.desk.engine().phone().map(|p| p.watch_lost()) else { return };
        while lost.changed().await.is_ok() {
            if *lost.borrow_and_update() {
                let why = std::io::Error::other("虚拟网卡没了，或者收包的那段出了意外");
                self.fail(Fault {
                    reason: "lost",
                    code: "card_lost",
                    ..Fault::new("tun", String::new(), &why)
                });
            }
        }
    }

    /// 装成收包的那段出了意外。
    #[cfg(feature = "drill")]
    pub(crate) fn drill_failure(&self) {
        self.desk.engine().break_card();
    }

    /// 最近的网速，和一共多少。
    fn pace(&self) -> (Moved, Moved) {
        let all = self.traffic(false);
        let mut last = free(&self.pace);
        let Some(pace) = last.as_mut() else {
            *last = Some(Pace { at: Instant::now(), all, fast: Moved::default() });
            return (Moved::default(), all);
        };
        let took = pace.at.elapsed();
        if took >= PACE {
            let ms = u64::try_from(took.as_millis()).unwrap_or(u64::MAX).max(1);
            let fast = |now: u64, last: u64| now.saturating_sub(last).saturating_mul(1000) / ms;
            let moved =
                Moved { up: fast(all.up, pace.all.up), down: fast(all.down, pace.all.down) };
            *pace = Pace { at: Instant::now(), all, fast: moved };
        }
        (pace.fast, all)
    }
}

/// 什么都不放行，只收着网卡。域名一问就回“查不了”，不让软件干等。
#[cfg(unix)]
fn refuse_all(tun: TunSpec) -> Draft {
    let none: Box<str> = "none".into();
    // 保留给文档用的地址，而且去那里的路写明了拒绝，永远不会真的去问。
    // 写成 TCP 的，一拒绝就有结果；UDP 的会当作丢了包，重问好几秒。
    let address = "tcp://192.0.2.1:53".into();
    let server = NameServer { name: none.clone(), address, via: Aim::Refuse };
    let names = Names { ask: vec![none], server: vec![server], ..Names::default() };
    Draft { format: FORMAT, names, tun: Some(tun), ..Draft::default() }
}
