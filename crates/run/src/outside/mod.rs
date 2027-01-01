//! 对外的口子：外面的人用各种协议连进来借路，和本机程序的连接用同一套规则。
//!
//! 只有独立版编进真的那一份；桌面版里遇到写了这一节的计划就直接报错，不悄悄忽略。

#[cfg(feature = "server")]
mod open;
#[cfg(not(feature = "server"))]
mod shut;

#[cfg(feature = "server")]
pub(crate) use open::Outside;
#[cfg(all(test, feature = "server"))]
pub(crate) use open::Visitors;
#[cfg(not(feature = "server"))]
pub(crate) use shut::Outside;
