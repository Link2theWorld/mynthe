//! 出错的种类。文字里不带域名、地址、密码。

use std::io;
use std::sync::Arc;

/// 可以复制：好几条连接等同一次拨号时，每一条都要拿到失败的原因。
#[derive(Debug, Clone, thiserror::Error)]
pub enum LineError {
    #[error("连不上服务器：{0}")]
    Dial(Arc<io::Error>),
    #[error("和服务器握手失败：{0}")]
    Hello(#[from] hello::HelloError),
    #[error("服务器不认账号或密码")]
    Auth,
    #[error("服务器说连不上目标")]
    Target,
    #[error("服务器的回应不合规矩：{0}")]
    Protocol(&'static str),
    #[error("线路断了")]
    Closed,
    #[error("等得太久")]
    Timeout,
    #[error("这种线路不能传数据报")]
    NoDatagram,
}

impl LineError {
    pub fn dial(e: io::Error) -> Self {
        Self::Dial(Arc::new(e))
    }

    /// 是不是线路自己的毛病。目标连不上、线路本来就不会传数据报，换一条线路也没有用。
    pub fn blames_line(&self) -> bool {
        !matches!(self, Self::Target | Self::NoDatagram)
    }
}

impl From<three::ThreeError> for LineError {
    fn from(e: three::ThreeError) -> Self {
        use three::ThreeError;
        match e {
            ThreeError::Io(e) => Self::Dial(e),
            ThreeError::Hello(e) => Self::Hello(e),
            ThreeError::Timeout => Self::Timeout,
            ThreeError::Closed => Self::Closed,
            ThreeError::Protocol(why) => Self::Protocol(why),
        }
    }
}

impl From<LineError> for io::Error {
    fn from(e: LineError) -> Self {
        io::Error::other(e)
    }
}

/// 线路的设置写错了。带上是哪一项，不带内容。
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("不认识这种协议")]
    UnknownKind,
    #[error("设置读不懂，或者有不认识的项")]
    Settings,
    #[error("{0} 写得不对")]
    Field(&'static str),
    #[error("加密组件出错")]
    Crypto,
}
