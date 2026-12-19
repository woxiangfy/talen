//! Peer RPC service surface for `E2eSessionRpc`.

use std::sync::Arc;

use talen_proto::{
    peer_rpc::{E2eNegotiateRequest, E2eNegotiateResponse, E2eSessionRpc},
    rpc_types::{self, controller::BaseController},
};

use super::manager::E2eSessionManager;

#[derive(Clone)]
pub struct E2eSessionRpcHandler {
    manager: Arc<E2eSessionManager>,
}

impl E2eSessionRpcHandler {
    pub fn new(manager: Arc<E2eSessionManager>) -> Self {
        Self { manager }
    }
}

#[async_trait::async_trait]
impl E2eSessionRpc for E2eSessionRpcHandler {
    type Controller = BaseController;

    async fn negotiate(
        &self,
        ctrl: BaseController,
        request: E2eNegotiateRequest,
    ) -> rpc_types::error::Result<E2eNegotiateResponse> {
        let from_peer = ctrl.src_peer_id.ok_or_else(|| {
            rpc_types::error::Error::MalformatRpcPacket(
                "e2e negotiate request lacks source peer".to_owned(),
            )
        })?;
        self.manager
            .handle_negotiate(from_peer, request)
            .map_err(|error| rpc_types::error::Error::ExecutionError(anyhow::anyhow!(error)))
    }
}
