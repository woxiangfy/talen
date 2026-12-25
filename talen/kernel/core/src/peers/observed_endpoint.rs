//! Peer RPC that lets an authenticated caller ask what source endpoint this
//! node observes (or dials) for it.
//!
//! A reflector behind 1:1 NAT / EIP / port forwarding only knows private
//! interface addresses. It can still learn its own public IPv4 from any peer
//! it has a direct connection to: the remote side sees the reflector's
//! post-NAT source address (when the peer dialed the reflector) or the dialed
//! endpoint (when the reflector dialed the peer). This service is registered
//! on every node regardless of p2p policy so even relay-only deployments can
//! bootstrap the reflector's reachable address.

use std::{net::Ipv4Addr, sync::Arc};

use async_trait::async_trait;

use crate::{
    peers::conn::peer_map::PeerMap,
    proto::{
        peer_rpc::{
            GetObservedEndpointRequest, GetObservedEndpointResponse, PeerEndpointObservationRpc,
        },
        rpc_types::{self, controller::BaseController},
    },
};

#[derive(Clone)]
pub(crate) struct PeerEndpointObservationServer {
    peer_map: Arc<PeerMap>,
}

impl PeerEndpointObservationServer {
    pub(crate) fn new(peer_map: Arc<PeerMap>) -> Self {
        Self { peer_map }
    }
}

#[async_trait]
impl PeerEndpointObservationRpc for PeerEndpointObservationServer {
    type Controller = BaseController;

    async fn get_observed_endpoint(
        &self,
        controller: BaseController,
        _request: GetObservedEndpointRequest,
    ) -> rpc_types::error::Result<GetObservedEndpointResponse> {
        // Only return the caller's own endpoints; never expose other peers'
        // addresses through this channel.
        let Some(caller_peer_id) = controller.src_peer_id else {
            return Err(
                anyhow::anyhow!("observed endpoint query requires an authenticated peer").into(),
            );
        };
        let ipv4s = self.peer_map.peer_endpoint_ipv4s(caller_peer_id).await;
        Ok(GetObservedEndpointResponse {
            ipv4s: ipv4s.into_iter().map(|ip: Ipv4Addr| ip.into()).collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peers::{create_packet_recv_chan, test_support::NoopPeerContext};

    fn server() -> PeerEndpointObservationServer {
        let (sender, _receiver) = create_packet_recv_chan();
        let peer_map = Arc::new(PeerMap::new(
            sender,
            Arc::new(NoopPeerContext::default()),
            1,
        ));
        PeerEndpointObservationServer::new(peer_map)
    }

    #[tokio::test]
    async fn rejects_request_without_authenticated_caller() {
        let error = PeerEndpointObservationRpc::get_observed_endpoint(
            &server(),
            BaseController::default(),
            GetObservedEndpointRequest {},
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("authenticated peer"));
    }

    #[tokio::test]
    async fn returns_only_callers_own_endpoints() {
        let response = PeerEndpointObservationRpc::get_observed_endpoint(
            &server(),
            BaseController {
                src_peer_id: Some(7),
                ..Default::default()
            },
            GetObservedEndpointRequest {},
        )
        .await
        .unwrap();
        assert!(response.ipv4s.is_empty());
    }
}
