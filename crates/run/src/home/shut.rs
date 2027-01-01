//! 桌面版：不能组网。

use std::sync::Arc;

use model::MeshSpec;

use super::PeerView;
use crate::engine::StartError;
use crate::hub::Hub;

pub(crate) struct Home;

impl Home {
    pub fn new(_: Arc<Hub>) -> Self {
        Self
    }

    pub async fn open(&self, want: Option<&MeshSpec>) -> Result<(), StartError> {
        want.map_or(Ok(()), |_| Err(StartError::NotServer))
    }

    pub async fn close(&self) {}

    pub async fn peers(&self) -> Vec<PeerView> {
        Vec::new()
    }
}
