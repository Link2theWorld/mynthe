//! 把计划跑起来：收下连接，决定去向，经线路转发。
//!
//! 管：启动停止、拨号口、转发、连接数和内存的上限。
//! 不管：每种协议怎么说话（`line`），本机程序怎么说话（`intake`）。

mod caller;
mod catch;
mod chain;
pub mod codes;
mod decide;
mod dial;
mod engine;
mod exit;
mod fakes;
mod fed;
mod fence;
mod files;
mod finder;
mod fits;
mod flows;
mod groups;
mod health;
mod home;
mod hub;
mod lull;
mod moves;
mod outside;
mod overhear;
mod phone;
mod ping;
mod ports;
#[cfg(target_os = "linux")]
mod pour;
mod probe;
mod relay;
mod road;
mod room;
mod setup;
mod swap;
mod take;
#[cfg(test)]
mod tests;
mod udp;
mod update;
mod view;
mod whole;

pub use decide::{Door, Say, Seen};
pub use engine::{Engine, StartError};
pub use files::more_files;
pub use fits::{Fits, fits};
pub use flows::{Change, End, EndHook, Failure, Flow, How, Meter, Moved, Timing};
pub use health::Sample;
pub use home::PeerView;
pub use hub::Trouble;
pub use moves::Ways;
pub use names::{Asked, Who};
pub use phone::{Guard, Keeper, Net, Phone};
pub use setup::SetupError;
pub use swap::{Slot, Swap};
#[cfg(unix)]
pub use system::card;
pub use system::tun::TunError;
pub use system::{as_user, frugal, give_up, is_admin, memory, speaks_chinese, tidy};
pub use update::{FetchError, Question, Told, save};
pub use view::{GroupView, LineView, MemberView, PickError, SetView, UpdateError, Verdict};
