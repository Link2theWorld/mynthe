//! 桌面版：不能当服务器。

use std::net::SocketAddr;
use std::sync::Arc;

use model::ServeSpec;

use crate::engine::StartError;
use crate::hub::Hub;

pub(crate) struct Outside;

pub(crate) struct Ready;

impl Outside {
    pub fn new(_: Arc<Hub>) -> Self {
        Self
    }

    pub async fn prepare(&self, wanted: &[ServeSpec]) -> Result<Ready, StartError> {
        if wanted.is_empty() { Ok(Ready) } else { Err(StartError::NotServer) }
    }

    pub async fn switch(&self, _: Ready) {}

    pub async fn close(&self) {}

    pub async fn addresses(&self) -> Vec<SocketAddr> {
        Vec::new()
    }
}
