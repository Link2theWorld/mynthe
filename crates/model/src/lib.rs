//! 我们自己的配置格式和校验。
//!
//! 管：地址、去向、密码的保存方式、计划的读取和校验。
//! 不管：联网、加密、每种协议自己的设置（那些原样交给协议的文件夹去读），
//! 也不管规则里的内容写得对不对（那些由 `route` 编译时检查）。

mod addr;
mod plan;
mod puny;
mod secret;
mod way;

pub use addr::{BadHost, Dest, Host, Net};
pub use plan::{
    Aim, Doors, Doubt, Draft, FORMAT, Fake, Geo, Group, GroupSpec, How, Limits, LineDraft,
    LineSpec, Listen, MeshOpen, MeshPeer, MeshSpec, NameServer, Names, Only, Own, PeekSpec, Picked,
    Plan, PlanError, Ports, Probe, Routes, Rule, Send, ServeSpec, SetFormat, SetKind, SetSpec,
    Spread, TakeKind, TakeSpec, TunSpec, Update, User, WebSpec, When, wipe,
};
pub use puny::plain_name;
pub use secret::Secret;
pub use way::{GroupId, LineId, Program, To, Transport, Way, Why};
