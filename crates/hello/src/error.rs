//! 握手出错的种类。

use std::io;
use std::sync::Arc;

/// 可以复制：好几条连接等同一次握手时，每一条都要拿到失败的原因。
#[derive(Debug, Clone, thiserror::Error)]
pub enum HelloError {
    #[error("连接断了：{0}")]
    Io(Arc<io::Error>),
    #[error("握手数据用不了：{0}")]
    Shape(&'static str),
    #[error("加密组件出错")]
    Crypto,
    #[error("对方的握手不合规矩：{0}")]
    Peer(&'static str),
    #[error("对方中断了握手，代号 {0}")]
    Alert(u8),
    #[error("对方不是我们的 REALITY 服务器")]
    NotReality,
    #[error("证书通不过：{0}")]
    Cert(#[from] CertError),
    /// 里面是它给的新公钥，能确认是它给的才有。
    #[error("服务器不认隐藏网站名用的公钥，可能过期了")]
    Hidden(Option<Arc<[u8]>>),
    #[error("握手太慢")]
    Timeout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CertError {
    #[error("证书读不懂")]
    Broken,
    #[error("证书过期了或者还没生效")]
    Expired,
    #[error("证书不是给这个域名的")]
    WrongName,
    #[error("签发者不可信。是服务器自己签的话，要在线路里写上它的证书指纹")]
    Untrusted,
    #[error("证书指纹对不上")]
    WrongPin,
}

impl From<boring::error::ErrorStack> for HelloError {
    fn from(_: boring::error::ErrorStack) -> Self {
        Self::Crypto
    }
}

impl From<io::Error> for HelloError {
    fn from(e: io::Error) -> Self {
        Self::Io(Arc::new(e))
    }
}
