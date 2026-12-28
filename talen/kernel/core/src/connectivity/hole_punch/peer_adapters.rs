use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use quanta::Instant;

use crate::{
    config::{P2pPolicy, PeerId},
    foundation::task::ExternalTaskSignal,
    peers::{PeerConnectionOrigin, peer_manager::PeerManagerCore},
    proto::{
        peer_rpc::{
            GetObservedEndpointRequest, PeerEndpointObservationRpc,
            PeerEndpointObservationRpcClientFactory, TcpHolePunchRpc, TcpHolePunchRpcClientFactory,
            UdpHolePunchRpc, UdpHolePunchRpcClientFactory,
        },
        rpc_types::{controller::BaseController, handler::Handler},
    },
    tunnel::Tunnel,
};

use super::{
    HolePunchRpcRegistry, HolePunchTunnelSink,
    tcp::{TcpHolePunchPeerSource, TcpPunchCandidate},
    udp::{
        ReflectProbe, ReflectProbeResult, UdpHolePunchPeerSource, UdpHolePunchRpcSource,
        UdpHolePunchSignalError, UdpPunchCandidate, reflect_probe_via_rpc_source,
        usable_reflect_endpoint_ipv4,
    },
};

#[async_trait]
impl UdpHolePunchPeerSource for PeerManagerCore {
    fn local_peer_id(&self) -> PeerId {
        PeerManagerCore::my_peer_id(self)
    }

    fn p2p_policy(&self) -> P2pPolicy {
        PeerManagerCore::p2p_policy(self)
    }

    fn set_reflector_degraded(&self, degraded: bool) {
        PeerManagerCore::set_inband_reflector_degraded(self, degraded);
    }

    fn reflector_public_ip_urls(&self) -> Vec<String> {
        PeerManagerCore::reflector_public_ip_urls(self)
    }

    async fn candidates(&self) -> Vec<UdpPunchCandidate> {
        let now = Instant::now();
        let peer_map = self.get_peer_map();
        self.list_route_snapshots()
            .await
            .into_iter()
            .filter_map(|route| {
                let udp_nat_type = route
                    .stun_info
                    .as_ref()
                    .map(|info| info.udp_nat_type)
                    .unwrap_or_default();
                let Ok(udp_nat_type) = crate::proto::common::NatType::try_from(udp_nat_type) else {
                    return None;
                };
                Some(UdpPunchCandidate {
                    peer_id: route.peer_id,
                    udp_nat_type,
                    feature_flag: route.feature_flag,
                    has_direct_connection: peer_map.has_peer(route.peer_id),
                    has_recent_traffic: self.has_recent_traffic(route.peer_id, now),
                })
            })
            .collect()
    }

    fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal> {
        PeerManagerCore::p2p_demand_notify(self)
    }

    fn is_local_virtual_ip(&self, ip: &IpAddr) -> bool {
        PeerManagerCore::is_local_virtual_ip(self, ip)
    }

    fn is_virtual_network_ipv4(&self, ip: &Ipv4Addr) -> bool {
        PeerManagerCore::is_virtual_network_ipv4(self, ip)
    }

    fn has_direct_peer_connection(&self, peer_id: PeerId) -> bool {
        self.get_peer_map().has_peer(peer_id)
    }

    async fn is_easytier_managed_ipv6(&self, ip: &Ipv6Addr) -> bool {
        PeerManagerCore::is_easytier_managed_ipv6(self, ip).await
    }

    async fn inband_reflect_candidates(&self) -> Vec<PeerId> {
        let my_peer_id = PeerManagerCore::my_peer_id(self);
        let mut public_servers = Vec::new();
        let mut members = Vec::new();
        for route in self.list_route_snapshots().await {
            let Some(feature_flag) = route.feature_flag else {
                continue;
            };
            // Any same-network member that explicitly advertises the reflect
            // service is eligible, not just direct tunnel peers: RPC can be
            // relayed and the UDP probe is sent straight to its listener.
            if route.peer_id == my_peer_id
                || !feature_flag.support_inband_direct
                || !feature_flag.inband_reflector
                || feature_flag.inband_reflector_degraded
            {
                // A reflector that declared itself degraded (sustained UDP
                // probe failures) is skipped until it recovers.
                continue;
            }
            if feature_flag.is_public_server {
                public_servers.push(route.peer_id);
            } else {
                members.push(route.peer_id);
            }
        }
        public_servers.extend(members);
        public_servers
    }
}

#[async_trait]
impl UdpHolePunchRpcSource for PeerManagerCore {
    fn local_peer_id(&self) -> PeerId {
        PeerManagerCore::my_peer_id(self)
    }

    fn rpc_stub(
        &self,
        dst_peer_id: PeerId,
    ) -> Box<dyn UdpHolePunchRpc<Controller = BaseController> + Send + Sync + 'static> {
        PeerManagerCore::get_peer_rpc_mgr(self)
            .rpc_client()
            .scoped_client::<UdpHolePunchRpcClientFactory<BaseController>>(
                PeerManagerCore::my_peer_id(self),
                dst_peer_id,
                PeerManagerCore::network_name(self).to_owned(),
            )
    }

    async fn reflector_endpoint_ipv4s(&self, dst_peer_id: PeerId) -> Vec<Ipv4Addr> {
        self.get_peer_map().peer_endpoint_ipv4s(dst_peer_id).await
    }

    async fn observed_self_ipv4s_via_peer(&self, peer_id: PeerId) -> Vec<Ipv4Addr> {
        let stub = PeerManagerCore::get_peer_rpc_mgr(self)
            .rpc_client()
            .scoped_client::<PeerEndpointObservationRpcClientFactory<BaseController>>(
            PeerManagerCore::my_peer_id(self),
            peer_id,
            PeerManagerCore::network_name(self).to_owned(),
        );
        let controller = BaseController {
            timeout_ms: PEER_OBSERVED_ENDPOINT_TIMEOUT_MS,
            ..Default::default()
        };
        match tokio::time::timeout(
            Duration::from_millis(PEER_OBSERVED_ENDPOINT_TIMEOUT_MS as u64 + 200),
            stub.get_observed_endpoint(controller, GetObservedEndpointRequest {}),
        )
        .await
        {
            Ok(Ok(response)) => response
                .ipv4s
                .into_iter()
                .map(Ipv4Addr::from)
                .filter(|ip| usable_reflect_endpoint_ipv4(*ip))
                .collect(),
            Ok(Err(error)) => {
                tracing::debug!(?error, peer_id, "observed-self-endpoint query failed");
                Vec::new()
            }
            Err(_) => {
                tracing::debug!(peer_id, "observed-self-endpoint query timed out");
                Vec::new()
            }
        }
    }
}

const PEER_OBSERVED_ENDPOINT_TIMEOUT_MS: i32 = 800;

#[async_trait]
impl HolePunchTunnelSink for PeerManagerCore {
    async fn add_client_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
    ) -> anyhow::Result<()> {
        self.add_client_tunnel_with_peer_id_hint(tunnel, origin, None)
            .await
            .map(|_| ())
            .map_err(anyhow::Error::from)
    }

    async fn add_server_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
    ) -> anyhow::Result<()> {
        self.add_tunnel_as_server_with_origin(tunnel, origin)
            .await
            .map(|_| ())
            .map_err(anyhow::Error::from)
    }
}

#[async_trait]
impl TcpHolePunchPeerSource for PeerManagerCore {
    fn local_peer_id(&self) -> PeerId {
        PeerManagerCore::my_peer_id(self)
    }

    fn p2p_policy(&self) -> P2pPolicy {
        PeerManagerCore::p2p_policy(self)
    }

    fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal> {
        PeerManagerCore::p2p_demand_notify(self)
    }

    async fn candidates(&self) -> Vec<TcpPunchCandidate> {
        let now = Instant::now();
        let peer_map = self.get_peer_map();
        self.list_route_snapshots()
            .await
            .into_iter()
            .map(|route| TcpPunchCandidate {
                peer_id: route.peer_id,
                feature_flag: route.feature_flag,
                has_direct_connection: peer_map.has_peer(route.peer_id),
                has_recent_traffic: self.has_recent_traffic(route.peer_id, now),
            })
            .collect()
    }

    fn rpc_stub(
        &self,
        dst_peer_id: PeerId,
    ) -> Box<dyn TcpHolePunchRpc<Controller = BaseController> + Send + Sync + 'static> {
        PeerManagerCore::get_peer_rpc_mgr(self)
            .rpc_client()
            .scoped_client::<TcpHolePunchRpcClientFactory<BaseController>>(
                PeerManagerCore::my_peer_id(self),
                dst_peer_id,
                PeerManagerCore::network_name(self).to_owned(),
            )
    }

    fn has_direct_peer_connection(&self, peer_id: PeerId) -> bool {
        self.get_peer_map().has_peer(peer_id)
    }

    fn is_virtual_network_ipv4(&self, ip: &Ipv4Addr) -> bool {
        PeerManagerCore::is_virtual_network_ipv4(self, ip)
    }

    async fn inband_tcp_reflect_candidates(&self) -> Vec<PeerId> {
        let my_peer_id = PeerManagerCore::my_peer_id(self);
        let mut public_servers = Vec::new();
        let mut members = Vec::new();
        for route in self.list_route_snapshots().await {
            let Some(feature_flag) = route.feature_flag else {
                continue;
            };
            // TCP observation is advertised by the dedicated
            // `inband_tcp_reflector` bit (a `tcp://` listener running the probe
            // classifier). Unlike UDP, we do NOT filter on
            // `inband_reflector_degraded`: that flag is driven by UDP probe
            // failure reports and is kept UDP-only by design, while unhealthy
            // TCP reflectors are skipped via the caller-side breaker/cooldown.
            if route.peer_id == my_peer_id || !feature_flag.inband_tcp_reflector {
                continue;
            }
            if feature_flag.is_public_server {
                public_servers.push(route.peer_id);
            } else {
                members.push(route.peer_id);
            }
        }
        public_servers.extend(members);
        public_servers
    }

    async fn reflect_probe_tcp(
        &self,
        dst_peer_id: PeerId,
        request: ReflectProbe,
    ) -> Result<ReflectProbeResult, UdpHolePunchSignalError> {
        reflect_probe_via_rpc_source(self, dst_peer_id, request).await
    }
}

#[async_trait]
impl HolePunchRpcRegistry for PeerManagerCore {
    fn register_rpc_service<H>(&self, service: H)
    where
        H: Handler<Controller = BaseController>,
    {
        PeerManagerCore::get_peer_rpc_mgr(self)
            .rpc_server()
            .registry()
            .register(service, PeerManagerCore::network_name(self));
    }

    fn unregister_rpc_service<H>(&self, service: H)
    where
        H: Handler<Controller = BaseController>,
    {
        PeerManagerCore::get_peer_rpc_mgr(self)
            .rpc_server()
            .registry()
            .unregister(service, PeerManagerCore::network_name(self));
    }
}
