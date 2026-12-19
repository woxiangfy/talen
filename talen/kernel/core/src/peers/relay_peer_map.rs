use std::sync::Arc;

use crate::{
    config::PeerId,
    packet::ZCPacket,
    peers::{
        conn::peer_map::PeerMap, context::ArcPeerContext, error::Error,
        foreign_network::client::ForeignNetworkClient, route::NextHopPolicy,
    },
};

/// Relay forwarding for peers that are not directly connected: resolve the
/// next hop and hand the packet over unchanged. Relayed packets belong to the
/// original sender's end-to-end session; this hop never decrypts or re-encrypts
/// them.
pub struct RelayPeerMap {
    route_transport: Arc<dyn RelayRouteTransport>,
    #[allow(dead_code)]
    context: ArcPeerContext,
    #[allow(dead_code)]
    my_peer_id: PeerId,
}

#[async_trait::async_trait]
#[auto_impl::auto_impl(Arc)]
pub trait RelayRouteTransport: Send + Sync {
    async fn send_msg_to_next_hop(
        &self,
        msg: ZCPacket,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<(), Error>;
}

pub struct PeerMapRelayRouteTransport {
    peer_map: Arc<PeerMap>,
    foreign_network_client: Option<Arc<ForeignNetworkClient>>,
}

#[async_trait::async_trait]
impl RelayRouteTransport for PeerMapRelayRouteTransport {
    async fn send_msg_to_next_hop(
        &self,
        msg: ZCPacket,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<(), Error> {
        let Some(next_hop) = self.peer_map.get_gateway_peer_id(dst_peer_id, policy).await else {
            return Err(Error::RouteError(Some(format!(
                "next hop not found in route for peer {dst_peer_id:?}"
            ))));
        };
        if self.peer_map.has_peer(next_hop) {
            self.peer_map.send_msg_directly(msg, next_hop).await
        } else if let Some(foreign_network_client) = &self.foreign_network_client {
            foreign_network_client.send_msg(msg, next_hop).await
        } else {
            Err(Error::RouteError(Some(format!(
                "next hop not found in direct peer map: {next_hop:?}"
            ))))
        }
    }
}

pub fn new_relay_peer_map(
    peer_map: Arc<PeerMap>,
    foreign_network_client: Option<Arc<ForeignNetworkClient>>,
    context: ArcPeerContext,
    my_peer_id: PeerId,
) -> Arc<RelayPeerMap> {
    RelayPeerMap::new(
        Arc::new(PeerMapRelayRouteTransport {
            peer_map,
            foreign_network_client,
        }),
        context,
        my_peer_id,
    )
}

impl RelayPeerMap {
    pub(crate) fn new(
        route_transport: Arc<dyn RelayRouteTransport>,
        context: ArcPeerContext,
        my_peer_id: PeerId,
    ) -> Arc<Self> {
        Arc::new(Self {
            route_transport,
            context,
            my_peer_id,
        })
    }

    pub async fn send_msg(
        &self,
        msg: ZCPacket,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<(), Error> {
        self.route_transport
            .send_msg_to_next_hop(msg, dst_peer_id, policy)
            .await
    }
}
