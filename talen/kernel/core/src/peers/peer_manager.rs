use std::time::{Duration, SystemTime};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
};

use anyhow::Context;
use arc_swap::ArcSwap;
use dashmap::DashMap;
use prost::Message as _;
use quanta::Instant;
use serde::{Deserialize, Serialize};
use tokio::sync::{
    Mutex, RwLock,
    mpsc::{self, UnboundedReceiver, UnboundedSender},
};
use tokio::task::JoinSet;
use url::Url;

use crate::{
    config::{
        P2pPolicy, PeerId, ProxyNetworkConfig,
        peers::{
            AclRuleConfig, HostRoutingPolicy, PeerGroupIdentity, PeerRuntimeConfig,
            PeerRuntimeSnapshot,
        },
        runtime::{CoreInstanceRuntimeConfig, CoreRuntimeConfigStore},
    },
    events::CoreEventSink,
    foundation::task::ExternalTaskSignal,
    host::packet::{HostPacket, HostPacketSender},
    packet::{
        CompressorAlgo, PacketType, ZCPacket,
        compressor::{Compressor as _, DefaultCompressor},
    },
    proto::common::{Flags, PeerFeatureFlag, StunInfo, Url as ProtoUrl},
    proto::core_peer::peer::{ListPublicIpv6InfoResponse, PeerConnInfo, Route as CoreRoute},
    tunnel::{
        Tunnel, TunnelError,
        encrypt::{
            Encryptor, NullCipher, create_encryptor, derive_key_128, derive_key_256,
            validate_algorithm,
        },
    },
};

use super::{
    BoxNicPacketFilter, BoxPeerPacketFilter, PacketRecvChanReceiver, PeerConnectionOrigin,
    PeerPacketFilter, PeerPacketFilterResult, PeerPacketIngress,
    access_card_manager::{AccessCardManager, AccessCardStorage},
    acl::AclFilter,
    conn::{
        peer_conn::{PeerConn, PeerConnId},
        peer_map::{PeerMap, direct_peer_info},
    },
    context::{
        ArcPeerContext, CorePeerContext, CorePeerContextAdapters, NetworkIdentity, PeerContext,
        PeerPacketPolicy, PeerStunInfoSource,
    },
    error::Error,
    foreign_network::client::ForeignNetworkClient,
    foreign_network::{ForeignNetworkEntryInfo, ForeignNetworkManager, ForeignNetworkRpcRegistrar},
    peer_center::instance::PeerCenterPeerManagerTrait,
    peer_rpc::{PeerRpcManager, PeerRpcManagerTransport},
    public_ipv6::{CorePublicIpv6Runtime, PublicIpv6Runtime},
    recv_packet_envelope_from_chan,
    relay_peer_map::RelayPeerMap,
    route::{
        ArcRoute, DisabledRoute, ForeignNetworkRouteInfoMap, NextHopPolicy, Route, RouteInterface,
        peer_ospf_route::PeerRoute,
    },
    traffic_metrics::{
        InstanceLabelKind, LogicalTrafficMetrics, TrafficKind, TrafficMetricRecorder,
        route_peer_info_instance_id, traffic_kind,
    },
    util::shrink_dashmap,
};
use crate::e2e::{
    E2ePeerAdvertisement, E2eSessionHost, E2eSessionManager, E2eSessionRpcHandler,
    manager::E2eOutboundMode,
    wire::{self as e2e_wire, has_e2e_suffix_magic},
};
use crate::foundation::stats::{CounterHandle, LabelSet, LabelType, MetricName, StatsManager};
use crate::proto::peer_rpc::{
    E2eNegotiateRequest, E2eNegotiateResponse, E2eSessionRpc as _, E2eSessionRpcClientFactory,
    E2eSessionRpcServer, ForeignNetworkRouteInfoEntry, ForeignNetworkRouteInfoKey,
    GetIpListResponse, PeerEndpointObservationRpcServer, PeerInfoForGlobalMap,
    RouteForeignNetworkInfos, RouteForeignNetworkSummary,
};

#[derive(Debug, Clone)]
pub struct PeerSnapshot {
    pub peer_id: PeerId,
    pub default_conn_id: Option<PeerConnId>,
    pub directly_connected_conns: Vec<PeerConnId>,
    pub conns: Vec<PeerConnInfo>,
}

#[derive(Debug, Clone)]
pub struct NodeSnapshot {
    pub peer_id: PeerId,
    pub ipv4_addr: Option<cidr::Ipv4Inet>,
    pub ipv6_addr: Option<cidr::Ipv6Inet>,
    pub proxy_networks: Vec<ProxyNetworkConfig>,
    pub hostname: String,
    pub stun_info: StunInfo,
    pub instance_id: uuid::Uuid,
    pub listeners: Vec<Url>,
    pub version: String,
    pub feature_flags: PeerFeatureFlag,
    pub ip_list: GetIpListResponse,
    pub public_ipv6_addr: Option<cidr::Ipv6Inet>,
    pub ipv6_public_addr_prefix: Option<cidr::Ipv6Inet>,
}

struct RpcTransport {
    my_peer_id: PeerId,
    peers: Weak<PeerMap>,

    packet_recv: Mutex<UnboundedReceiver<ZCPacket>>,
    peer_rpc_tspt_sender: UnboundedSender<ZCPacket>,

    encryptor: Arc<dyn Encryptor>,
    network_encryption_enabled: bool,
}

impl RpcTransport {
    pub fn new(
        my_peer_id: PeerId,
        peers: Weak<PeerMap>,
        encryptor: Arc<dyn Encryptor>,
        network_encryption_enabled: bool,
    ) -> Arc<Self> {
        let (peer_rpc_tspt_sender, peer_rpc_tspt_recv) = mpsc::unbounded_channel();
        Arc::new(Self {
            my_peer_id,
            peers,
            packet_recv: Mutex::new(peer_rpc_tspt_recv),
            peer_rpc_tspt_sender,
            encryptor,
            network_encryption_enabled,
        })
    }

    pub fn packet_sender(&self) -> UnboundedSender<ZCPacket> {
        self.peer_rpc_tspt_sender.clone()
    }
}

#[async_trait::async_trait]
impl PeerRpcManagerTransport for RpcTransport {
    fn my_peer_id(&self) -> PeerId {
        self.my_peer_id
    }

    async fn send(&self, mut msg: ZCPacket, dst_peer_id: PeerId) -> anyhow::Result<()> {
        let peers = self
            .peers
            .upgrade()
            .ok_or_else(|| anyhow::anyhow!("peer map is gone"))?;
        // NOTE: if route info is not exchanged, this will return None. treat it as public server.
        let route_info = peers.get_route_peer_info(dst_peer_id).await;
        let is_dst_peer_public_server = route_info
            .as_ref()
            .and_then(|x| x.feature_flag.map(|x| x.is_public_server))
            // if dst is directly connected, it's must not public server
            .unwrap_or(!peers.has_peer(dst_peer_id));
        if is_dst_peer_public_server || !self.network_encryption_enabled {
            // E2E negotiation must never travel in plaintext: its proofs would
            // otherwise expose an offline dictionary oracle for network_secret.
            let mut requires_encryption = false;
            msg.for_each_packet_mut(|packet| {
                if let Ok(rpc) = crate::proto::common::RpcPacket::decode(packet.payload())
                    && rpc
                        .descriptor
                        .as_ref()
                        .is_some_and(|desc| desc.service_name == "E2eSessionRpc")
                {
                    requires_encryption = true;
                }
            });
            anyhow::ensure!(
                !requires_encryption,
                "refusing to send E2eSessionRpc without an encrypted peer channel"
            );
        } else {
            msg.try_for_each_packet_mut(|packet| self.encryptor.encrypt(packet))
                .with_context(|| "encrypt failed")?;
        }
        // send to self and this packet will be forwarded in peer_recv loop
        peers.send_msg_directly(msg, self.my_peer_id).await?;
        Ok(())
    }

    async fn can_encrypt_to(&self, dst_peer_id: PeerId) -> bool {
        let Some(peers) = self.peers.upgrade() else {
            return false;
        };
        let route_info = peers.get_route_peer_info(dst_peer_id).await;
        let is_dst_peer_public_server = route_info
            .as_ref()
            .and_then(|x| x.feature_flag.map(|x| x.is_public_server))
            .unwrap_or(!peers.has_peer(dst_peer_id));
        self.network_encryption_enabled && !is_dst_peer_public_server
    }

    async fn recv(&self) -> anyhow::Result<ZCPacket> {
        if let Some(o) = self.packet_recv.lock().await.recv().await {
            Ok(o)
        } else {
            Err(anyhow::anyhow!("rpc transport is closed"))
        }
    }
}

struct PeerManagerE2eHost {
    my_peer_id: PeerId,
    context: ArcPeerContext,
    peers: Weak<PeerMap>,
    rpc_mgr: Weak<PeerRpcManager>,
}

#[async_trait::async_trait]
impl E2eSessionHost for PeerManagerE2eHost {
    fn my_peer_id(&self) -> PeerId {
        self.my_peer_id
    }

    fn network_name(&self) -> String {
        self.context.network_name()
    }

    fn network_secret(&self) -> Option<String> {
        self.context.network_identity().network_secret
    }

    fn e2e_config(&self) -> crate::config::E2eConfig {
        self.context.e2e_config()
    }

    fn e2e_hot_config(&self) -> crate::config::E2eHotConfig {
        self.context.e2e_hot_config()
    }

    fn is_attached_peer(&self, peer_id: PeerId) -> bool {
        self.peers
            .upgrade()
            .is_some_and(|peers| peers.has_direct_attached_peer(peer_id))
    }

    async fn peer_advertisement(&self, peer_id: PeerId) -> E2ePeerAdvertisement {
        let mut advertisement = E2ePeerAdvertisement::default();
        if self.is_attached_peer(peer_id) {
            return advertisement;
        }
        let Some(peers) = self.peers.upgrade() else {
            return advertisement;
        };
        if let Some(peer) = peers.get_peer_by_id(peer_id) {
            let (supports, required) = peer.e2e_advertisement();
            advertisement.remote_supports_e2e |= supports;
            advertisement.remote_required |= required;
        }
        if let Some(route_info) = peers.get_route_peer_info(peer_id).await {
            // A route exists, so an optimistic negotiation attempt is possible;
            // legacy nodes simply reject the unknown service. Route flags are
            // advisory only (never a security decision).
            advertisement.remote_supports_e2e = true;
            if route_info
                .feature_flag
                .is_some_and(|flags| flags.require_e2e)
            {
                advertisement.remote_required = true;
            }
        }
        advertisement
    }

    async fn can_encrypt_to(&self, peer_id: PeerId) -> bool {
        match self.rpc_mgr.upgrade() {
            Some(rpc_mgr) => rpc_mgr.can_encrypt_to(peer_id).await,
            None => false,
        }
    }

    async fn negotiate_rpc(
        &self,
        peer_id: PeerId,
        request: E2eNegotiateRequest,
    ) -> Result<E2eNegotiateResponse, String> {
        let rpc_mgr = self
            .rpc_mgr
            .upgrade()
            .ok_or_else(|| "peer rpc manager is gone".to_owned())?;
        if !rpc_mgr.can_encrypt_to(peer_id).await {
            return Err("peer rpc channel is not encryptable".to_owned());
        }
        let stub = rpc_mgr
            .rpc_client()
            .scoped_client::<E2eSessionRpcClientFactory<
                crate::proto::rpc_types::controller::BaseController,
            >>(self.my_peer_id, peer_id, self.network_name());
        let controller = crate::proto::rpc_types::controller::BaseController {
            timeout_ms: 3_000,
            ..Default::default()
        };
        stub.negotiate(controller, request)
            .await
            .map_err(|error| error.to_string())
    }
}

pub(crate) fn get_next_hop_policy(is_latency_first: bool) -> NextHopPolicy {
    if is_latency_first {
        NextHopPolicy::LeastCost
    } else {
        NextHopPolicy::LeastHop
    }
}

fn random_peer_id() -> PeerId {
    loop {
        let peer_id = rand::random();
        if peer_id != 0 {
            return peer_id;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteAlgoType {
    Ospf,
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortablePeerManagerConfig {
    pub snapshot: PeerRuntimeSnapshot,
    pub route_algo: RouteAlgoType,
    pub exit_nodes: Vec<IpAddr>,
    /// Defaults inherited by peer contexts created for foreign networks.
    ///
    /// This is explicit because those contexts participate in the same
    /// handshake as the parent but do not inherit all parent policy flags.
    pub foreign_context_default_flags: Flags,
}

impl PortablePeerManagerConfig {
    pub fn new(mut runtime: PeerRuntimeConfig) -> Self {
        let policy = &runtime.core.peer_policy;
        let traffic = &runtime.core.traffic;
        let flags = Flags {
            enable_encryption: policy.encryption_required,
            encryption_algorithm: crate::config::EncryptionAlgorithm::default().to_string(),
            disable_p2p: !policy.p2p_enabled,
            relay_all_peer_rpc: policy.relay_peer_rpc,
            disable_relay_data: !policy.relay_data,
            latency_first: policy.latency_first,
            data_compress_algo: crate::proto::common::CompressionAlgoPb::None.into(),
            mtu: traffic.mtu.map(u32::from).unwrap_or_default(),
            instance_recv_bps_limit: traffic.instance_recv_bps_limit.unwrap_or_default(),
            foreign_relay_bps_limit: traffic.foreign_relay_bps_limit.unwrap_or_default(),
            ..Default::default()
        };
        runtime.feature_flags.disable_p2p = flags.disable_p2p;
        runtime.feature_flags.avoid_relay_data |= flags.disable_relay_data;
        let foreign_context_default_flags = flags.clone();
        Self {
            snapshot: PeerRuntimeSnapshot::new(runtime, flags),
            route_algo: RouteAlgoType::Ospf,
            exit_nodes: Vec::new(),
            foreign_context_default_flags,
        }
    }
}

fn matching_group_memberships(
    declarations: &[PeerGroupIdentity],
    configured_groups: &[String],
) -> Vec<PeerGroupIdentity> {
    let configured = configured_groups.iter().collect::<BTreeSet<_>>();
    declarations
        .iter()
        .filter(|declaration| configured.contains(&declaration.group_name))
        .cloned()
        .collect()
}

fn first_missing_group<'a>(
    memberships: &[PeerGroupIdentity],
    configured_groups: &'a [String],
) -> Option<&'a str> {
    let resolved = memberships
        .iter()
        .map(|membership| membership.group_name.as_str())
        .collect::<BTreeSet<_>>();
    configured_groups
        .iter()
        .map(String::as_str)
        .find(|group| !resolved.contains(group))
}

fn retain_runtime_owned_peer_state(
    current: &CoreInstanceRuntimeConfig,
    next: &mut CoreInstanceRuntimeConfig,
    peer_id: PeerId,
) {
    let next_peer = Arc::make_mut(&mut next.peer);
    next_peer.runtime.core.node.peer_id = Some(peer_id);
    next_peer.runtime.core.node.instance_id = current.peer.runtime.core.node.instance_id;
    next_peer.runtime.stun_info = current.peer.runtime.stun_info.clone();
    if current.services.dhcp_ipv4 && next.services.dhcp_ipv4 {
        next_peer.runtime.core.routes.ipv4 = current.peer.runtime.core.routes.ipv4.clone();
    }
    if current.services.dhcp_ipv6 && next.services.dhcp_ipv6 {
        next_peer.runtime.core.routes.ipv6 = current.peer.runtime.core.routes.ipv6.clone();
    }
}

fn validate_portable_routes(routes: &crate::config::RouteConfig) -> anyhow::Result<()> {
    if !routes.advertised_routes.is_empty() {
        anyhow::bail!("portable peer manager does not support advertised routes yet");
    }
    if !routes.foreign_networks.is_empty() {
        anyhow::bail!("portable peer manager does not support foreign networks yet");
    }
    if let Some(prefix) = &routes.ipv4
        && (!matches!(prefix.address, IpAddr::V4(_)) || prefix.prefix_len > 32)
    {
        anyhow::bail!("routes.ipv4 must contain a valid IPv4 prefix");
    }
    if let Some(prefix) = &routes.ipv6
        && (!matches!(prefix.address, IpAddr::V6(_)) || prefix.prefix_len > 128)
    {
        anyhow::bail!("routes.ipv6 must contain a valid IPv6 prefix");
    }
    for proxy in &routes.proxy_networks {
        for (field, prefix) in [
            ("real", Some(&proxy.real)),
            ("mapped", proxy.mapped.as_ref()),
        ] {
            let Some(prefix) = prefix else {
                continue;
            };
            let IpAddr::V4(address) = prefix.address else {
                anyhow::bail!("proxy network {field} prefix must be IPv4");
            };
            if cidr::Ipv4Cidr::new(address, prefix.prefix_len).is_err() {
                anyhow::bail!("proxy network {field} must be a valid IPv4 network prefix");
            }
        }
    }
    Ok(())
}

pub(crate) enum RouteAlgoInst {
    Ospf(Arc<PeerRoute>),
    None,
}

impl Clone for RouteAlgoInst {
    fn clone(&self) -> Self {
        match self {
            RouteAlgoInst::Ospf(route) => RouteAlgoInst::Ospf(route.clone()),
            RouteAlgoInst::None => RouteAlgoInst::None,
        }
    }
}

impl RouteAlgoInst {
    pub fn new(
        route_algo: RouteAlgoType,
        my_peer_id: PeerId,
        context: ArcPeerContext,
        public_ipv6_runtime: Arc<dyn PublicIpv6Runtime>,
        peer_rpc_mgr: Arc<super::peer_rpc::PeerRpcManager>,
    ) -> Self {
        match route_algo {
            RouteAlgoType::Ospf => RouteAlgoInst::Ospf(PeerRoute::new(
                my_peer_id,
                context,
                public_ipv6_runtime,
                peer_rpc_mgr,
            )),
            RouteAlgoType::None => RouteAlgoInst::None,
        }
    }

    pub fn ospf_route(&self) -> Option<Arc<PeerRoute>> {
        match self {
            RouteAlgoInst::Ospf(route) => Some(route.clone()),
            RouteAlgoInst::None => None,
        }
    }

    pub fn route_arc(&self) -> ArcRoute {
        match self {
            RouteAlgoInst::Ospf(route) => route.clone(),
            RouteAlgoInst::None => Arc::new(DisabledRoute),
        }
    }
}

pub(crate) async fn add_new_peer_conn(
    peer_map: &PeerMap,
    local_identity: &NetworkIdentity,
    access_card: Option<Arc<AccessCardManager>>,
    mut peer_conn: PeerConn,
) -> Result<PeerId, Error> {
    let peer_identity = peer_conn.get_network_identity();

    if local_identity != &peer_identity {
        return Err(Error::SecretKeyError(
            "network identity not match".to_string(),
        ));
    }

    // E2E direct-connection admission: a node declaring `[e2e] require = true`
    // rejects peers whose handshake lacks the `talen-e2e-v1` capability. Runs
    // before card auth and PeerMap registration; attached ring is exempt.
    peer_conn.check_e2e_direct_admission()?;

    // Access-card admission (plan 5.1): after identity checks,
    // before PeerMap registration. Attached-ring channels are exempt.
    // Always invoke the auth phase for non-exempt connections, even without a
    // local card store, so a remote `card_auth_required` fails fast instead of
    // letting a connection linger until the peer times out.
    let card_exempt = peer_conn.is_attached();
    let card_mgr = access_card.filter(|_| !card_exempt);
    let verified_card_id = if card_exempt {
        None
    } else {
        peer_conn.run_card_auth().await?
    };

    let peer_id = peer_conn.get_peer_id();
    let conn_id = peer_conn.get_conn_id();
    let close_waiter = peer_conn.close_notifier().get_waiter().await;
    peer_map.add_new_peer_conn(peer_conn).await?;

    // Binding registration happens after PeerMap registration so that a
    // concurrent revoke is serialized against this recheck by the manager
    // lock: either the revoke snapshot contains this conn (and closes it) or
    // the recheck below fails and we close it here (plan 6.3).
    if let Some(manager) = card_mgr.as_ref() {
        if let Some(card_id) = verified_card_id {
            if !manager.register_binding(&card_id, peer_id, conn_id) {
                if let Err(e) = peer_map.close_peer_conn(peer_id, &conn_id).await {
                    tracing::warn!(
                        ?e,
                        ?peer_id,
                        ?conn_id,
                        "failed to close conn whose card was revoked during admission"
                    );
                }
                return Err(Error::SecretKeyError(
                    "access card was revoked or expired during admission".to_string(),
                ));
            }
            let manager_for_cleanup = card_mgr.clone().unwrap();
            tasks_spawn_binding_cleanup(manager_for_cleanup, close_waiter, peer_id, conn_id);
        }
    }
    Ok(peer_id)
}

fn tasks_spawn_binding_cleanup(
    manager: Arc<AccessCardManager>,
    close_waiter: Option<tokio::sync::broadcast::Receiver<()>>,
    peer_id: PeerId,
    conn_id: PeerConnId,
) {
    tokio::spawn(async move {
        if let Some(mut waiter) = close_waiter {
            let _ = waiter.recv().await;
        }
        manager.on_conn_closed(peer_id, conn_id);
    });
}

struct NicPacketProcessor {
    nic_channel: HostPacketSender,
}

#[async_trait::async_trait]
impl PeerPacketFilter for NicPacketProcessor {
    async fn try_process_packet_from_peer(&self, packet: ZCPacket) -> PeerPacketFilterResult {
        let hdr = packet.peer_manager_header().unwrap();
        if hdr.packet_type == PacketType::Data as u8 && !hdr.is_not_send_to_tun() {
            if hdr.is_encrypted() || hdr.is_compressed() {
                tracing::warn!(
                    from_peer_id = hdr.from_peer_id.get(),
                    to_peer_id = hdr.to_peer_id.get(),
                    encrypted = hdr.is_encrypted(),
                    compressed = hdr.is_compressed(),
                    "dropping packet before nic because it is not fully decoded"
                );
                return PeerPacketFilterResult::Consumed;
            }
            tracing::trace!(?packet, "send packet to nic channel");
            if let Err(error) = self
                .nic_channel
                .try_send(HostPacket::from_core_packet(packet))
            {
                tracing::trace!(
                    ?error,
                    "dropping packet because nic channel cannot accept it"
                );
            }
            PeerPacketFilterResult::Consumed
        } else {
            PeerPacketFilterResult::Pass(packet)
        }
    }
}

struct PeerRpcPacketProcessor {
    peer_rpc_tspt_sender: UnboundedSender<ZCPacket>,
}

#[async_trait::async_trait]
impl PeerPacketFilter for PeerRpcPacketProcessor {
    async fn try_process_packet_from_peer(&self, packet: ZCPacket) -> PeerPacketFilterResult {
        let hdr = packet.peer_manager_header().unwrap();
        if hdr.packet_type == PacketType::TaRpc as u8
            || hdr.packet_type == PacketType::RpcReq as u8
            || hdr.packet_type == PacketType::RpcResp as u8
        {
            // Every peer RPC service benefits from source validation: the
            // outer peer-manager header must agree with RpcPacket.from_peer.
            let Ok(rpc) = crate::proto::common::RpcPacket::decode(packet.payload()) else {
                tracing::warn!(
                    from_peer_id = hdr.from_peer_id.get(),
                    "dropping malformed peer rpc packet"
                );
                return PeerPacketFilterResult::Consumed;
            };
            if rpc.from_peer != hdr.from_peer_id.get() {
                tracing::warn!(
                    header_from = hdr.from_peer_id.get(),
                    rpc_from = rpc.from_peer,
                    "dropping peer rpc packet with mismatched source peer"
                );
                return PeerPacketFilterResult::Consumed;
            }
            if self.peer_rpc_tspt_sender.send(packet).is_err() {
                tracing::debug!("peer rpc transport receiver is gone");
            }
            PeerPacketFilterResult::Consumed
        } else {
            PeerPacketFilterResult::Pass(packet)
        }
    }
}

#[derive(Clone)]
pub(crate) struct PeerPipelineEntry {
    active: Option<Arc<AtomicBool>>,
    filter: Arc<dyn PeerPacketFilter + Send + Sync>,
}

#[derive(Clone)]
pub(crate) struct NicPipelineEntry {
    active: Option<Arc<AtomicBool>>,
    filter: Arc<dyn super::NicPacketFilter + Send + Sync>,
}

type PeerPacketPipeline = Arc<ArcSwap<Vec<PeerPipelineEntry>>>;
type NicPacketPipeline = Arc<ArcSwap<Vec<NicPipelineEntry>>>;

impl PeerPipelineEntry {
    fn filter_if_active(&self) -> Option<&Arc<dyn PeerPacketFilter + Send + Sync>> {
        if self
            .active
            .as_ref()
            .is_some_and(|active| !active.load(Ordering::Acquire))
        {
            return None;
        }
        Some(&self.filter)
    }
}

impl NicPipelineEntry {
    fn filter_if_active(&self) -> Option<&Arc<dyn super::NicPacketFilter + Send + Sync>> {
        if self
            .active
            .as_ref()
            .is_some_and(|active| !active.load(Ordering::Acquire))
        {
            return None;
        }
        Some(&self.filter)
    }
}

#[derive(Clone)]
pub(crate) struct PipelineRegistrationGuard {
    active: Arc<AtomicBool>,
    unregister: Arc<dyn Fn() + Send + Sync>,
}

impl PipelineRegistrationGuard {
    pub fn close(&self) {
        if self.active.swap(false, Ordering::AcqRel) {
            (self.unregister)();
        }
    }
}

impl Drop for PipelineRegistrationGuard {
    fn drop(&mut self) {
        self.close();
    }
}

fn permanent_peer_pipeline_entry(filter: BoxPeerPacketFilter) -> PeerPipelineEntry {
    PeerPipelineEntry {
        active: None,
        filter: Arc::from(filter),
    }
}

fn permanent_nic_pipeline_entry(filter: BoxNicPacketFilter) -> NicPipelineEntry {
    NicPipelineEntry {
        active: None,
        filter: Arc::from(filter),
    }
}

fn managed_peer_pipeline_entry(
    filter: BoxPeerPacketFilter,
    pipeline: &PeerPacketPipeline,
) -> (PeerPipelineEntry, PipelineRegistrationGuard) {
    let active = Arc::new(AtomicBool::new(true));
    let weak_pipeline = Arc::downgrade(pipeline);
    let registration = active.clone();
    (
        PeerPipelineEntry {
            active: Some(active.clone()),
            filter: Arc::from(filter),
        },
        PipelineRegistrationGuard {
            active,
            unregister: Arc::new(move || {
                let Some(pipeline) = weak_pipeline.upgrade() else {
                    return;
                };
                pipeline.rcu(|current| {
                    Arc::new(
                        current
                            .iter()
                            .filter(|entry| {
                                entry
                                    .active
                                    .as_ref()
                                    .is_none_or(|active| !Arc::ptr_eq(active, &registration))
                            })
                            .cloned()
                            .collect(),
                    )
                });
            }),
        },
    )
}

#[cfg(any(feature = "proxy-packet", test))]
fn managed_nic_pipeline_entry(
    filter: BoxNicPacketFilter,
    pipeline: &NicPacketPipeline,
) -> (NicPipelineEntry, PipelineRegistrationGuard) {
    let active = Arc::new(AtomicBool::new(true));
    let weak_pipeline = Arc::downgrade(pipeline);
    let registration = active.clone();
    (
        NicPipelineEntry {
            active: Some(active.clone()),
            filter: Arc::from(filter),
        },
        PipelineRegistrationGuard {
            active,
            unregister: Arc::new(move || {
                let Some(pipeline) = weak_pipeline.upgrade() else {
                    return;
                };
                pipeline.rcu(|current| {
                    Arc::new(
                        current
                            .iter()
                            .filter(|entry| {
                                entry
                                    .active
                                    .as_ref()
                                    .is_none_or(|active| !Arc::ptr_eq(active, &registration))
                            })
                            .cloned()
                            .collect(),
                    )
                });
            }),
        },
    )
}

fn append_peer_pipeline(pipeline: &PeerPacketPipeline, entry: PeerPipelineEntry) {
    pipeline.rcu(|current| {
        let mut next = Vec::with_capacity(current.len() + 1);
        next.extend(
            current
                .iter()
                .filter(|entry| {
                    entry
                        .active
                        .as_ref()
                        .is_none_or(|active| active.load(Ordering::Acquire))
                })
                .cloned(),
        );
        next.push(entry.clone());
        Arc::new(next)
    });
}

fn append_nic_pipeline(pipeline: &NicPacketPipeline, entry: NicPipelineEntry) {
    pipeline.rcu(|current| {
        let mut next = Vec::with_capacity(current.len() + 1);
        next.extend(
            current
                .iter()
                .filter(|entry| {
                    entry
                        .active
                        .as_ref()
                        .is_none_or(|active| active.load(Ordering::Acquire))
                })
                .cloned(),
        );
        next.push(entry.clone());
        Arc::new(next)
    });
}

async fn init_packet_process_pipeline(
    peer_packet_process_pipeline: &PeerPacketPipeline,
    nic_channel: HostPacketSender,
    peer_rpc_tspt_sender: UnboundedSender<ZCPacket>,
) {
    // for tun/tap ip/eth packet.
    append_peer_pipeline(
        peer_packet_process_pipeline,
        permanent_peer_pipeline_entry(Box::new(NicPacketProcessor { nic_channel })),
    );

    // for peer rpc packet
    append_peer_pipeline(
        peer_packet_process_pipeline,
        permanent_peer_pipeline_entry(Box::new(PeerRpcPacketProcessor {
            peer_rpc_tspt_sender,
        })),
    );
}

async fn add_route<T>(
    peer_packet_process_pipeline: &PeerPacketPipeline,
    peers: Arc<PeerMap>,
    foreign_network_client: Arc<ForeignNetworkClient>,
    foreign_network_manager: Arc<ForeignNetworkManager>,
    my_peer_id: PeerId,
    route: Arc<T>,
) where
    T: Route + PeerPacketFilter + Send + Sync + 'static,
{
    // for route
    append_peer_pipeline(
        peer_packet_process_pipeline,
        permanent_peer_pipeline_entry(Box::new(route.clone())),
    );

    let _route_id = route
        .open(Box::new(PeerManagerRouteInterface {
            my_peer_id,
            peers: Arc::downgrade(&peers),
            foreign_network_client: Arc::downgrade(&foreign_network_client),
            foreign_network_manager: Arc::downgrade(&foreign_network_manager),
        }))
        .await
        .unwrap();

    let arc_route: ArcRoute = route;
    peers.add_route(arc_route).await;
}

pub(crate) struct PeerManagerTrafficCounters {
    pub self_tx_packets: CounterHandle,
    pub self_tx_bytes: CounterHandle,
    pub compress_tx_bytes_before: CounterHandle,
    pub compress_tx_bytes_after: CounterHandle,
}

pub struct PeerManagerCore {
    my_peer_id: PeerId,
    tasks: Mutex<JoinSet<()>>,
    packet_recv: Arc<Mutex<Option<PacketRecvChanReceiver>>>,
    peers: Arc<PeerMap>,
    peer_rpc_mgr: Arc<super::peer_rpc::PeerRpcManager>,
    peer_rpc_tspt: Arc<RpcTransport>,
    peer_packet_process_pipeline: PeerPacketPipeline,
    nic_packet_process_pipeline: NicPacketPipeline,
    nic_channel: HostPacketSender,
    route_algo_inst: RouteAlgoInst,
    foreign_network_client: Arc<ForeignNetworkClient>,
    foreign_network_manager: Arc<ForeignNetworkManager>,
    relay_peer_map: Arc<RelayPeerMap>,
    peer_connection_admission: PeerConnectionAdmission,
    outbound_packet_router: PeerOutboundPacketRouter,
    recent_traffic: RecentTrafficTracker,
    encryptor: Arc<dyn Encryptor + 'static>,
    data_compress_algo: CompressorAlgo,
    exit_nodes: Arc<RwLock<Vec<IpAddr>>>,
    acl_filter: Arc<AclFilter>,
    context: Arc<CorePeerContext>,
    runtime_config: CoreRuntimeConfigStore,
    runtime_config_update: Mutex<()>,
    route: ArcRoute,
    traffic_metrics: Arc<TrafficMetricRecorder>,
    network_name: String,
    counters: PeerManagerTrafficCounters,
    e2e: Arc<E2eSessionManager>,
}

fn check_resolved_remote_addr_not_from_virtual_network(
    context: &ArcPeerContext,
    resolved_remote_addr: Option<ProtoUrl>,
) -> Result<(), Error> {
    let Some(remote_addr) = resolved_remote_addr.map(Url::from) else {
        return Ok(());
    };
    let Some(ip) = remote_addr.host().and_then(|host| match host {
        url::Host::Ipv4(ip) => Some(IpAddr::V4(ip)),
        url::Host::Ipv6(ip) => Some(IpAddr::V6(ip)),
        url::Host::Domain(host) => host.parse().ok(),
    }) else {
        return Ok(());
    };

    // If no-tun is enabled, the src ip of packet in virtual network is converted to loopback.
    // TCP/QUIC/KCP proxy listeners already filter those connections.
    if ip.is_loopback() || !context.is_ip_in_same_network(&ip) {
        return Ok(());
    }

    Err(anyhow::anyhow!(
        "tunnel src {} is from the same network (ignore this error please)",
        ip
    )
    .into())
}

impl PeerManagerCore {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        mut config: PortablePeerManagerConfig,
        runtime_config: CoreRuntimeConfigStore,
        stun_info_source: Arc<dyn PeerStunInfoSource>,
        nic_channel: HostPacketSender,
        public_ipv6_runtime: Arc<CorePublicIpv6Runtime>,
        events: Arc<dyn CoreEventSink>,
        access_card_storage: Option<Arc<dyn AccessCardStorage>>,
        foreign_rpc_registrar: Arc<dyn ForeignNetworkRpcRegistrar>,
    ) -> anyhow::Result<Self> {
        let initial_acl = runtime_config.snapshot().services.acl.build()?;
        let runtime = &mut config.snapshot.runtime;
        let flags = &config.snapshot.flags;
        let network_name = runtime.network_identity.network_name.clone();
        if network_name.is_empty() {
            anyhow::bail!("network identity name cannot be empty");
        }
        match runtime.core.node.network_name.as_str() {
            "" => runtime.core.node.network_name = network_name.clone(),
            configured if configured != network_name => anyhow::bail!(
                "core node network name {configured:?} does not match identity {network_name:?}"
            ),
            _ => {}
        }
        validate_portable_routes(&runtime.core.routes)?;

        if let (Some(_), Some(expected_digest)) = (
            runtime.network_identity.network_secret.as_ref(),
            runtime.network_identity.network_secret_digest.as_ref(),
        ) {
            let mut identity = runtime.network_identity.clone();
            identity.network_secret_digest = None;
            let derived_digest = identity
                .secret_digest()
                .expect("identity with a secret should derive a digest");
            if &derived_digest != expected_digest {
                anyhow::bail!("network secret does not match the configured digest");
            }
        }
        if runtime.network_identity.network_secret.is_none()
            && runtime
                .network_identity
                .network_secret_digest
                .as_ref()
                .is_some_and(|digest| digest.iter().any(|byte| *byte != 0))
        {
            anyhow::bail!("network_secret_digest without a network_secret is not supported");
        }
        let data_compress_algo = CompressorAlgo::try_from(flags.data_compress_algo())?;
        data_compress_algo.ensure_available()?;
        if tokio::runtime::Handle::try_current().is_err() {
            anyhow::bail!("portable peer manager construction requires an entered Tokio runtime");
        }

        // Peer IDs identify one live process incarnation. They are never
        // configuration: every new PeerManager gets a fresh runtime identity.
        let my_peer_id = random_peer_id();
        runtime.core.node.peer_id = Some(my_peer_id);
        let instance_id = runtime
            .core
            .node
            .instance_id
            .map(uuid::Uuid::from_bytes)
            .unwrap_or_else(uuid::Uuid::new_v4);
        runtime.core.node.instance_id = Some(*instance_id.as_bytes());

        let secret = runtime
            .network_identity
            .network_secret
            .as_deref()
            .unwrap_or_default();
        let encryptor: Arc<dyn Encryptor> = if flags.enable_encryption {
            validate_algorithm(&flags.encryption_algorithm)?;
            create_encryptor(
                &flags.encryption_algorithm,
                derive_key_128(secret),
                derive_key_256(secret),
            )
        } else {
            Arc::new(NullCipher)
        };
        runtime.feature_flags.disable_p2p = flags.disable_p2p;
        runtime.feature_flags.need_p2p = flags.need_p2p;
        runtime.feature_flags.avoid_relay_data |= flags.disable_relay_data;
        runtime_config.update_peer(Arc::new(config.snapshot.clone()));
        let public_ipv6_state = public_ipv6_runtime.clone();
        let public_ipv6_runtime: Arc<dyn PublicIpv6Runtime> = public_ipv6_runtime;
        let context = Arc::new(CorePeerContext::new(
            runtime_config,
            public_ipv6_state,
            CorePeerContextAdapters {
                stun_info_source: Some(stun_info_source),
                events,
                access_card_storage,
            },
        ));
        let peer_manager = Self::assemble(
            config.route_algo,
            my_peer_id,
            context,
            public_ipv6_runtime,
            nic_channel,
            encryptor,
            data_compress_algo,
            config.exit_nodes,
            config.foreign_context_default_flags,
            foreign_rpc_registrar,
        );
        peer_manager.reload_acl(initial_acl.as_ref());
        Ok(peer_manager)
    }

    #[allow(clippy::too_many_arguments)]
    fn assemble(
        route_algo: RouteAlgoType,
        my_peer_id: PeerId,
        core_context: Arc<CorePeerContext>,
        public_ipv6_runtime: Arc<dyn PublicIpv6Runtime>,
        nic_channel: HostPacketSender,
        encryptor: Arc<dyn Encryptor + 'static>,
        data_compress_algo: CompressorAlgo,
        exit_nodes: Vec<IpAddr>,
        foreign_context_default_flags: Flags,
        foreign_rpc_registrar: Arc<dyn ForeignNetworkRpcRegistrar>,
    ) -> Self {
        let stats_manager = core_context.stats_manager();
        let acl_filter = Arc::new(AclFilter::new());
        let context: ArcPeerContext = core_context.clone();
        let (packet_send, packet_recv) = super::create_packet_recv_chan();
        let peers = Arc::new(PeerMap::new(
            packet_send.clone(),
            context.clone(),
            my_peer_id,
        ));

        let rpc_tspt = RpcTransport::new(
            my_peer_id,
            Arc::downgrade(&peers),
            encryptor.clone(),
            context.flags().enable_encryption,
        );
        let peer_rpc_mgr = Arc::new(super::peer_rpc::PeerRpcManager::new_with_stats_manager(
            rpc_tspt.clone(),
            stats_manager.clone(),
        ));

        let e2e_host = Arc::new(PeerManagerE2eHost {
            my_peer_id,
            context: context.clone(),
            peers: Arc::downgrade(&peers),
            rpc_mgr: Arc::downgrade(&peer_rpc_mgr),
        });
        let e2e = Arc::new(E2eSessionManager::new_with_stats_manager(
            e2e_host,
            Some(stats_manager.clone()),
        ));

        let route_algo_inst = RouteAlgoInst::new(
            route_algo,
            my_peer_id,
            context.clone(),
            public_ipv6_runtime,
            peer_rpc_mgr.clone(),
        );

        let foreign_network_manager = Arc::new(ForeignNetworkManager::new(
            foreign_rpc_registrar,
            core_context.clone(),
            foreign_context_default_flags,
            packet_send.clone(),
            Arc::downgrade(&peers),
        ));
        let foreign_network_client = Arc::new(ForeignNetworkClient::new(
            context.clone(),
            packet_send,
            my_peer_id,
        ));

        let network_name = context.network_name();
        let traffic_tx_metrics = Arc::new(LogicalTrafficMetrics::new(
            stats_manager.clone(),
            network_name.clone(),
            MetricName::TrafficBytesTx,
            MetricName::TrafficPacketsTx,
            MetricName::TrafficBytesTxByInstance,
            MetricName::TrafficPacketsTxByInstance,
            InstanceLabelKind::To,
        ));
        let traffic_control_tx_metrics = Arc::new(LogicalTrafficMetrics::new(
            stats_manager.clone(),
            network_name.clone(),
            MetricName::TrafficControlBytesTx,
            MetricName::TrafficControlPacketsTx,
            MetricName::TrafficControlBytesTxByInstance,
            MetricName::TrafficControlPacketsTxByInstance,
            InstanceLabelKind::To,
        ));
        let self_tx_counters = PeerManagerTrafficCounters {
            self_tx_packets: stats_manager.get_counter(
                MetricName::TrafficPacketsSelfTx,
                LabelSet::new().with_label_type(LabelType::NetworkName(network_name.clone())),
            ),
            self_tx_bytes: stats_manager.get_counter(
                MetricName::TrafficBytesSelfTx,
                LabelSet::new().with_label_type(LabelType::NetworkName(network_name.clone())),
            ),
            compress_tx_bytes_before: stats_manager.get_counter(
                MetricName::CompressionBytesTxBefore,
                LabelSet::new().with_label_type(LabelType::NetworkName(network_name.clone())),
            ),
            compress_tx_bytes_after: stats_manager.get_counter(
                MetricName::CompressionBytesTxAfter,
                LabelSet::new().with_label_type(LabelType::NetworkName(network_name.clone())),
            ),
        };
        let traffic_rx_metrics = Arc::new(LogicalTrafficMetrics::new(
            stats_manager.clone(),
            network_name.clone(),
            MetricName::TrafficBytesRx,
            MetricName::TrafficPacketsRx,
            MetricName::TrafficBytesRxByInstance,
            MetricName::TrafficPacketsRxByInstance,
            InstanceLabelKind::From,
        ));
        let traffic_control_rx_metrics = Arc::new(LogicalTrafficMetrics::new(
            stats_manager.clone(),
            network_name.clone(),
            MetricName::TrafficControlBytesRx,
            MetricName::TrafficControlPacketsRx,
            MetricName::TrafficControlBytesRxByInstance,
            MetricName::TrafficControlPacketsRxByInstance,
            InstanceLabelKind::From,
        ));
        let route_algo_inst_for_metrics = route_algo_inst.clone();
        let traffic_metrics = Arc::new(TrafficMetricRecorder::new(
            my_peer_id,
            traffic_tx_metrics,
            traffic_control_tx_metrics,
            traffic_rx_metrics,
            traffic_control_rx_metrics,
            move |peer_id| {
                let route_algo_inst = route_algo_inst_for_metrics.clone();
                async move {
                    match route_algo_inst.ospf_route() {
                        Some(route) => route
                            .get_peer_info(peer_id)
                            .await
                            .as_ref()
                            .and_then(route_peer_info_instance_id),
                        None => None,
                    }
                }
            },
        ));
        let peer_packet_process_pipeline = Arc::new(ArcSwap::from_pointee(Vec::new()));
        let nic_packet_process_pipeline = Arc::new(ArcSwap::from_pointee(Vec::new()));
        let exit_nodes = Arc::new(RwLock::new(exit_nodes));
        let relay_peer_map = super::relay_peer_map::new_relay_peer_map(
            peers.clone(),
            Some(foreign_network_client.clone()),
            context.clone(),
            my_peer_id,
        );
        let recent_traffic = RecentTrafficTracker::new(my_peer_id);
        let peer_connection_admission = PeerConnectionAdmission::new(
            my_peer_id,
            context.clone(),
            peers.clone(),
            foreign_network_client.clone(),
            foreign_network_manager.clone(),
            recent_traffic.clone(),
        );
        let route = route_algo_inst.route_arc();
        let outbound_packet_router = PeerOutboundPacketRouter::new(
            my_peer_id,
            context.clone(),
            peers.clone(),
            route.clone(),
            foreign_network_client.clone(),
            relay_peer_map.clone(),
            nic_packet_process_pipeline.clone(),
            encryptor.clone(),
            e2e.clone(),
            data_compress_algo,
            exit_nodes.clone(),
            recent_traffic.clone(),
            traffic_metrics.clone(),
            acl_filter.clone(),
            self_tx_counters.self_tx_packets.clone(),
            self_tx_counters.self_tx_bytes.clone(),
            self_tx_counters.compress_tx_bytes_before.clone(),
            self_tx_counters.compress_tx_bytes_after.clone(),
        );

        Self {
            my_peer_id,
            tasks: Mutex::new(JoinSet::new()),
            packet_recv: Arc::new(Mutex::new(Some(packet_recv))),
            peers,
            peer_rpc_mgr,
            peer_rpc_tspt: rpc_tspt,
            peer_packet_process_pipeline,
            nic_packet_process_pipeline,
            nic_channel,
            route_algo_inst,
            foreign_network_client,
            foreign_network_manager,
            relay_peer_map,
            peer_connection_admission,
            outbound_packet_router,
            recent_traffic,
            encryptor,
            data_compress_algo,
            exit_nodes,
            acl_filter,
            runtime_config: core_context.runtime_config_store(),
            runtime_config_update: Mutex::new(()),
            context: core_context,
            route,
            traffic_metrics,
            network_name,
            counters: self_tx_counters,
            e2e,
        }
    }

    #[allow(dead_code)]
    pub(crate) fn e2e_session_manager(&self) -> Arc<E2eSessionManager> {
        self.e2e.clone()
    }

    pub fn my_peer_id(&self) -> PeerId {
        self.my_peer_id
    }

    pub fn access_card_manager(&self) -> Option<Arc<AccessCardManager>> {
        self.context.access_card_manager()
    }

    /// Closes every `(peer_id, conn_id)` binding returned by an access-card
    /// revoke/expiry operation, counting the connections that were actually
    /// closed.
    pub async fn close_peer_conns(&self, bindings: Vec<(PeerId, PeerConnId)>) -> usize {
        let mut closed = 0;
        for (peer_id, conn_id) in bindings {
            if self.close_peer_conn(peer_id, &conn_id).await.is_ok() {
                closed += 1;
            }
        }
        closed
    }

    pub fn stats_manager(&self) -> Arc<StatsManager> {
        self.context.stats_manager()
    }

    pub(crate) fn set_avoid_relay_data_preference(&self, avoid_relay_data: bool) {
        self.context
            .set_avoid_relay_data_preference(avoid_relay_data);
    }

    pub async fn list_peer_snapshots(&self) -> Vec<PeerSnapshot> {
        let foreign_peer_map = self.foreign_network_client.get_peer_map();
        let mut peers = self.peers.list_peers();
        peers.extend(foreign_peer_map.list_peers());

        let mut snapshots = Vec::with_capacity(peers.len());
        for peer_id in peers {
            let conns = if let Some(conns) = self.peers.list_peer_conns(peer_id).await {
                conns
            } else {
                foreign_peer_map
                    .list_peer_conns(peer_id)
                    .await
                    .unwrap_or_default()
            };
            snapshots.push(PeerSnapshot {
                peer_id,
                default_conn_id: self.peers.get_peer_default_conn_id(peer_id).await,
                directly_connected_conns: self
                    .peers
                    .get_directly_connections_by_peer_id(peer_id)
                    .into_iter()
                    .collect(),
                conns,
            });
        }
        snapshots
    }

    pub(crate) fn instance_id(&self) -> uuid::Uuid {
        self.context.instance_id()
    }

    pub(crate) async fn node_snapshot(&self, listeners: Vec<Url>) -> NodeSnapshot {
        NodeSnapshot {
            peer_id: self.my_peer_id,
            ipv4_addr: self.context.ipv4(),
            ipv6_addr: self.context.ipv6(),
            proxy_networks: self.context.proxy_networks(),
            hostname: self.context.hostname(),
            stun_info: self.context.stun_info(),
            instance_id: self.context.instance_id(),
            listeners,
            version: self.context.easytier_version(),
            feature_flags: self.context.feature_flags(),
            ip_list: GetIpListResponse::default(),
            public_ipv6_addr: self.get_route().get_my_public_ipv6_addr().await,
            ipv6_public_addr_prefix: self.context.advertised_ipv6_public_addr_prefix().map(
                |prefix| {
                    cidr::Ipv6Inet::new(prefix.first_address(), prefix.network_length()).unwrap()
                },
            ),
        }
    }

    pub async fn list_route_snapshots(&self) -> Vec<CoreRoute> {
        self.get_route().list_routes().await
    }

    pub async fn list_public_ipv6_routes(&self) -> BTreeSet<cidr::Ipv6Inet> {
        self.get_route().list_public_ipv6_routes().await
    }

    pub async fn public_ipv6_addr(&self) -> Option<cidr::Ipv6Inet> {
        self.get_route().get_my_public_ipv6_addr().await
    }

    pub async fn dump_route(&self) -> String {
        self.get_route().dump().await
    }

    pub async fn local_public_ipv6_info(&self) -> ListPublicIpv6InfoResponse {
        self.get_route().get_local_public_ipv6_info().await
    }

    pub async fn foreign_network_route_infos(&self) -> RouteForeignNetworkInfos {
        self.get_route().list_foreign_network_info().await
    }

    /// Whether the foreign network peer map can route back to `peer_id`.
    #[doc(hidden)]
    pub async fn foreign_network_has_gateway(
        &self,
        network_name: &str,
        peer_id: PeerId,
    ) -> Option<bool> {
        self.foreign_network_manager
            .has_gateway_for_peer(network_name, peer_id)
            .await
    }

    pub async fn list_foreign_network_infos(
        &self,
    ) -> std::collections::HashMap<String, ForeignNetworkEntryInfo> {
        self.foreign_network_manager
            .list_foreign_network_infos()
            .await
    }

    pub async fn foreign_network_route_summary(&self) -> RouteForeignNetworkSummary {
        self.get_route().get_foreign_network_summary().await
    }

    pub fn acl_stats(&self) -> crate::proto::acl::AclStats {
        self.acl_filter.get_stats()
    }

    /// Bytes charged by the foreign network forward limiter, if configured.
    #[doc(hidden)]
    pub fn foreign_forward_metered_bytes(&self, network_name: &str) -> Option<u64> {
        self.context
            .foreign_forward_limiter(network_name)
            .map(|limiter| limiter.metered_bytes())
    }

    /// Bytes charged by the instance-wide receive limiter, if configured.
    #[doc(hidden)]
    pub fn instance_recv_metered_bytes(&self) -> Option<u64> {
        self.context
            .recv_limiter("", false)
            .map(|limiter| limiter.metered_bytes())
    }

    pub fn acl_filter(&self) -> Arc<AclFilter> {
        self.acl_filter.clone()
    }

    pub(crate) async fn update_runtime_config(
        &self,
        config: CoreInstanceRuntimeConfig,
    ) -> anyhow::Result<Arc<CoreInstanceRuntimeConfig>> {
        self.update_runtime_config_with(config, || ())
            .await
            .map(|(published, ())| published)
    }

    pub(crate) async fn update_runtime_config_with<T>(
        &self,
        config: CoreInstanceRuntimeConfig,
        before_publish: impl FnOnce() -> T,
    ) -> anyhow::Result<(Arc<CoreInstanceRuntimeConfig>, T)> {
        let _update = self.runtime_config_update.lock().await;
        let current = self.runtime_config.snapshot();
        let refresh_acl_groups = current.peer.peer_group_memberships
            != config.peer.peer_group_memberships
            || current.peer.acl_group_declarations != config.peer.acl_group_declarations;
        let reload_acl = current.services.acl != config.services.acl;
        let next_acl = reload_acl.then(|| config.services.acl.clone());
        let next_built_acl = next_acl.as_ref().map(AclRuleConfig::build).transpose()?;

        // Commit prepared host resources only after all fallible validation,
        // with no cancellation point before publishing their configuration.
        let committed = before_publish();
        self.set_avoid_relay_data_preference(config.peer.avoid_relay_data_preference);
        let published = self
            .runtime_config
            .replace_with_current(config, |current, next| {
                retain_runtime_owned_peer_state(current, next, self.my_peer_id);
            });
        if let Some(acl) = next_built_acl.as_ref() {
            self.reload_acl(acl.as_ref());
        }
        if refresh_acl_groups {
            self.route.refresh_acl_groups().await;
        }
        Ok((published, committed))
    }

    /// Keeps this manager's ACL rules and group assignments aligned with a
    /// network policy source. The subscription is owned by this manager and is
    /// stopped with its other runtime tasks.
    pub(crate) async fn follow_network_policy(
        self: &Arc<Self>,
        source: CoreRuntimeConfigStore,
        configured_groups: Vec<String>,
    ) -> anyhow::Result<()> {
        let mut peer_changes = source.subscribe_peer_runtime_changes();
        let mut service_changes = source.subscribe_service_runtime_changes();
        let configured_groups: Arc<[String]> = configured_groups.into();
        self.apply_network_policy(&source, &configured_groups)
            .await?;

        let peer_manager = Arc::downgrade(self);
        self.tasks.lock().await.spawn(async move {
            loop {
                let changed = tokio::select! {
                    changed = peer_changes.changed() => changed,
                    changed = service_changes.changed() => changed,
                };
                if changed.is_err() {
                    return;
                }
                let _ = peer_changes.borrow_and_update();
                let _ = service_changes.borrow_and_update();
                let Some(peer_manager) = peer_manager.upgrade() else {
                    return;
                };
                if let Err(error) = peer_manager
                    .apply_network_policy(&source, &configured_groups)
                    .await
                {
                    tracing::warn!(
                        ?error,
                        peer_id = peer_manager.my_peer_id,
                        "failed to apply peer manager network policy"
                    );
                }
            }
        });
        Ok(())
    }

    async fn apply_network_policy(
        &self,
        source: &CoreRuntimeConfigStore,
        configured_groups: &[String],
    ) -> anyhow::Result<()> {
        let source = source.snapshot();
        let acl = source.services.acl.clone();
        let declarations = source.peer.acl_group_declarations.clone();
        let memberships = matching_group_memberships(&declarations, configured_groups);
        let missing_group = first_missing_group(&memberships, configured_groups);
        let current = self.runtime_config.snapshot();
        if current.services.acl == acl
            && current.peer.acl_group_declarations == declarations
            && current.peer.peer_group_memberships == memberships
        {
            return Ok(());
        }

        let mut next = current.as_ref().clone();
        next.services.acl = acl;
        let peer = Arc::make_mut(&mut next.peer);
        peer.acl_group_declarations = declarations;
        peer.peer_group_memberships = memberships;
        self.update_runtime_config(next).await?;
        if let Some(group) = missing_group {
            tracing::warn!(
                peer_id = self.my_peer_id,
                group,
                "configured peer ACL group is no longer declared"
            );
        }
        Ok(())
    }

    pub fn network_name(&self) -> &str {
        &self.network_name
    }

    pub(crate) fn dns_route_identity(&self) -> (String, Option<crate::proto::common::Ipv4Inet>) {
        (self.context.hostname(), self.context.ipv4().map(Into::into))
    }

    pub fn p2p_policy(&self) -> P2pPolicy {
        self.context.p2p_policy()
    }

    pub(crate) fn direct_reject_counter(
        &self,
        reason: &'static str,
    ) -> Option<crate::foundation::stats::CounterHandle> {
        self.context.direct_reject_counter(reason)
    }

    pub(crate) fn reflector_public_ip_urls(&self) -> Vec<String> {
        self.context.reflector_public_ip_urls()
    }

    pub(crate) fn set_inband_reflector_degraded(&self, degraded: bool) -> bool {
        self.context.set_inband_reflector_degraded(degraded)
    }

    pub fn tcp_hole_punching_disabled(&self) -> bool {
        !self.p2p_policy().initiates_tcp()
    }

    pub fn get_peer_map(&self) -> Arc<PeerMap> {
        self.peers.clone()
    }

    pub fn get_relay_peer_map(&self) -> Arc<RelayPeerMap> {
        self.relay_peer_map.clone()
    }

    pub fn get_peer_rpc_mgr(&self) -> Arc<super::peer_rpc::PeerRpcManager> {
        self.peer_rpc_mgr.clone()
    }

    /// Round-trips one small, read-only RPC to `peer_id` and reports how long
    /// the answer took.
    ///
    /// The answer is thrown away: what is being measured is whether the peer —
    /// or, for a relayed peer, the relay forwarding on its behalf — responds at
    /// all, and how long that takes. `GetLease` is the payload because it is
    /// the one read-only RPC every node registers unconditionally (from the
    /// routing component, not from an optional feature) and it mutates nothing.
    /// A "no lease" error answer is still an answer: the packet made the full
    /// round trip, which is exactly the measurement.
    ///
    /// Peer RPC packets are forwarded by relays regardless of the data-relay
    /// policy (`is_relay_data_packet` only classifies data-plane packets), so
    /// this reaches peers behind a relay without any extra configuration.
    pub async fn probe_peer(
        &self,
        peer_id: PeerId,
        timeout: std::time::Duration,
    ) -> anyhow::Result<std::time::Duration> {
        use crate::proto::peer_rpc::{
            GetIpv6PublicAddrLeaseRequest, PublicIpv6AddrRpc, PublicIpv6AddrRpcClientFactory,
        };
        use crate::proto::rpc_types::{
            self,
            controller::{BaseController, Controller},
        };

        let mut ctrl = BaseController::default();
        ctrl.set_timeout_ms(timeout.as_millis() as i32);
        let stub = self
            .peer_rpc_mgr
            .rpc_client()
            .scoped_client::<PublicIpv6AddrRpcClientFactory<BaseController>>(
                self.my_peer_id,
                peer_id,
                self.network_name.clone(),
            );

        let request = GetIpv6PublicAddrLeaseRequest {
            peer_id: self.my_peer_id,
            inst_id: Some(self.context.instance_id().into()),
        };

        let started = std::time::Instant::now();
        let answer = stub.get_lease(ctrl, request).await;
        let elapsed = started.elapsed();

        match answer {
            Ok(_) => Ok(elapsed),
            // A remote error still crossed the network: the peer was reached.
            Err(rpc_types::error::Error::ExecutionError(_))
            | Err(rpc_types::error::Error::InvalidServiceKey(_, _))
            | Err(rpc_types::error::Error::InvalidMethodIndex(_, _))
            | Err(rpc_types::error::Error::DecodeError) => Ok(elapsed),
            // Only "nothing came back" counts as a lost probe.
            Err(error) => Err(anyhow::anyhow!("probe to {peer_id} failed: {error}")),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn get_nic_channel(&self) -> HostPacketSender {
        self.nic_channel.clone()
    }

    pub(crate) fn is_local_virtual_ip(&self, ip: &IpAddr) -> bool {
        self.context.is_ip_local_virtual_ip(ip)
    }

    pub(crate) fn is_virtual_network_ipv4(&self, ip: &Ipv4Addr) -> bool {
        let ip_addr = IpAddr::V4(*ip);
        if self.is_local_virtual_ip(&ip_addr)
            || self.context.is_ip_in_same_network(&ip_addr)
            || self
                .context
                .proxy_cidrs()
                .iter()
                .any(|cidr| cidr.contains(ip))
        {
            return true;
        }
        // Also treat other peers' overlay virtual IPv4s and learned proxy CIDR
        // addresses as virtual: raw UDP to them would traverse our TUN/overlay.
        self.route_algo_inst
            .ospf_route()
            .and_then(|route| route.lookup_overlay_ipv4(ip))
            .is_some()
    }

    pub fn get_foreign_network_client(&self) -> Arc<ForeignNetworkClient> {
        self.foreign_network_client.clone()
    }

    pub async fn is_easytier_managed_ipv6(&self, ip: &std::net::Ipv6Addr) -> bool {
        if self.context.is_ip_local_ipv6(ip) {
            return true;
        }
        self.route
            .list_public_ipv6_routes()
            .await
            .iter()
            .any(|route| route.address() == *ip)
    }

    pub fn traffic_metrics(&self) -> Arc<TrafficMetricRecorder> {
        self.traffic_metrics.clone()
    }

    pub fn get_route(&self) -> ArcRoute {
        self.route.clone()
    }

    pub(crate) async fn withdraw_routes_before_stop(&self) -> bool {
        let Some(route) = self.route_algo_inst.ospf_route() else {
            return true;
        };
        route.withdraw_self_conn_info().await
    }

    pub fn mark_recent_traffic(&self, dst_peer_id: PeerId) {
        let policy = self.p2p_policy();
        self.recent_traffic.mark(dst_peer_id, policy, |peer_id| {
            self.has_directly_connected_conn(peer_id)
        });
    }

    pub fn has_recent_traffic(&self, peer_id: PeerId, now: Instant) -> bool {
        self.recent_traffic.has(peer_id, now, |peer_id| {
            self.has_directly_connected_conn(peer_id)
        })
    }

    pub fn clear_recent_traffic(&self, peer_id: PeerId) {
        self.recent_traffic.clear(peer_id);
    }

    pub fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal> {
        self.recent_traffic.p2p_demand_notify()
    }

    pub fn gc_recent_traffic(&self) {
        self.recent_traffic.gc(Instant::now(), |peer_id| {
            self.has_directly_connected_conn(peer_id)
        });
    }

    pub fn has_directly_connected_conn(&self, peer_id: PeerId) -> bool {
        if let Some(peer) = self.peers.get_peer_by_id(peer_id) {
            peer.has_directly_connected_conn()
        } else {
            self.foreign_network_client.get_peer_map().has_peer(peer_id)
        }
    }

    pub async fn add_client_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
    ) -> Result<(PeerId, PeerConnId), Error> {
        self.add_client_tunnel_with_peer_id_hint(tunnel, PeerConnectionOrigin::Manual, None)
            .await
    }

    pub(crate) async fn add_client_tunnel_with_peer_id_hint(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
        peer_id_hint: Option<PeerId>,
    ) -> Result<(PeerId, PeerConnId), Error> {
        self.peer_connection_admission
            .add_client_tunnel_with_peer_id_hint(tunnel, origin, peer_id_hint)
            .await
    }

    pub(crate) async fn add_attached_ring_client_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
    ) -> Result<(PeerId, PeerConnId), Error> {
        self.add_client_tunnel_with_peer_id_hint(tunnel, PeerConnectionOrigin::Attached, None)
            .await
    }

    pub async fn add_tunnel_as_server(&self, tunnel: Box<dyn Tunnel>) -> Result<(), Error> {
        self.add_tunnel_as_server_with_origin(tunnel, PeerConnectionOrigin::Listener)
            .await
            .map(|_| ())
    }

    pub(crate) async fn add_tunnel_as_server_with_origin(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
    ) -> Result<(PeerId, PeerConnId), Error> {
        self.peer_connection_admission
            .add_tunnel_as_server_with_origin(tunnel, origin)
            .await
    }

    pub(crate) async fn add_attached_ring_tunnel_as_server(
        &self,
        tunnel: Box<dyn Tunnel>,
    ) -> Result<(PeerId, PeerConnId), Error> {
        self.add_tunnel_as_server_with_origin(tunnel, PeerConnectionOrigin::Attached)
            .await
    }

    pub async fn add_packet_process_pipeline(&self, pipeline: BoxPeerPacketFilter) {
        // newest pipeline will be executed first
        append_peer_pipeline(
            &self.peer_packet_process_pipeline,
            permanent_peer_pipeline_entry(pipeline),
        );
    }

    pub async fn add_nic_packet_process_pipeline(&self, pipeline: BoxNicPacketFilter) {
        // newest pipeline will be executed first
        append_nic_pipeline(
            &self.nic_packet_process_pipeline,
            permanent_nic_pipeline_entry(pipeline),
        );
    }

    pub(crate) async fn add_managed_packet_process_pipeline(
        &self,
        pipeline: BoxPeerPacketFilter,
    ) -> PipelineRegistrationGuard {
        let (entry, guard) =
            managed_peer_pipeline_entry(pipeline, &self.peer_packet_process_pipeline);
        append_peer_pipeline(&self.peer_packet_process_pipeline, entry);
        guard
    }

    #[cfg(feature = "proxy-packet")]
    pub(crate) async fn add_managed_nic_packet_process_pipeline(
        &self,
        pipeline: BoxNicPacketFilter,
    ) -> PipelineRegistrationGuard {
        let (entry, guard) =
            managed_nic_pipeline_entry(pipeline, &self.nic_packet_process_pipeline);
        append_nic_pipeline(&self.nic_packet_process_pipeline, entry);
        guard
    }

    #[cfg(feature = "proxy-packet")]
    pub(crate) fn local_packet_sender(&self) -> super::PacketRecvChan {
        self.peers.local_packet_sender()
    }

    pub async fn add_route<T>(&self, route: Arc<T>)
    where
        T: Route + PeerPacketFilter + Send + Sync + 'static,
    {
        add_route(
            &self.peer_packet_process_pipeline,
            self.peers.clone(),
            self.foreign_network_client.clone(),
            self.foreign_network_manager.clone(),
            self.my_peer_id,
            route,
        )
        .await;
    }

    pub async fn remove_nic_packet_process_pipeline(&self, id: String) -> Result<(), Error> {
        let snapshot = self.nic_packet_process_pipeline.load_full();
        let Some(target) = snapshot
            .iter()
            .find(|entry| {
                entry
                    .filter_if_active()
                    .is_some_and(|filter| filter.id() == id)
            })
            .map(|entry| entry.filter.clone())
        else {
            return Err(Error::NotFound);
        };
        self.nic_packet_process_pipeline.rcu(|current| {
            Arc::new(
                current
                    .iter()
                    .filter(|entry| !Arc::ptr_eq(&entry.filter, &target))
                    .cloned()
                    .collect(),
            )
        });
        Ok(())
    }

    pub async fn send_msg_for_proxy(
        &self,
        msg: ZCPacket,
        dst_peer_id: PeerId,
    ) -> Result<(), Error> {
        self.outbound_packet_router
            .send_msg_for_proxy(msg, dst_peer_id)
            .await
    }

    pub async fn get_msg_dst_peer(&self, addr: &IpAddr) -> (Vec<PeerId>, bool) {
        self.outbound_packet_router.get_msg_dst_peer(addr).await
    }

    pub async fn get_msg_dst_peer_ipv4(&self, ipv4_addr: &Ipv4Addr) -> (Vec<PeerId>, bool) {
        self.outbound_packet_router
            .get_msg_dst_peer_ipv4(ipv4_addr)
            .await
    }

    pub async fn get_msg_dst_peer_ipv6(&self, ipv6_addr: &Ipv6Addr) -> (Vec<PeerId>, bool) {
        self.outbound_packet_router
            .get_msg_dst_peer_ipv6(ipv6_addr)
            .await
    }

    pub async fn send_msg_by_ip(
        &self,
        msg: ZCPacket,
        ip_addr: IpAddr,
        not_send_to_self: bool,
    ) -> Result<(), Error> {
        self.outbound_packet_router
            .send_msg_by_ip(msg, ip_addr, not_send_to_self)
            .await
    }

    pub async fn check_allow_kcp_to_dst(&self, dst_ip: &IpAddr) -> bool {
        self.outbound_packet_router
            .check_allow_kcp_to_dst(dst_ip)
            .await
    }

    pub async fn check_allow_quic_to_dst(&self, dst_ip: &IpAddr) -> bool {
        self.outbound_packet_router
            .check_allow_quic_to_dst(dst_ip)
            .await
    }

    pub async fn update_exit_nodes(&self, exit_nodes: Vec<IpAddr>) {
        *self.exit_nodes.write().await = exit_nodes;
    }

    /// Shares the network's current exit nodes, including later updates, while
    /// keeping this peer's route lookup and packet identity independent.
    pub(super) fn inherit_exit_nodes(&mut self, network: &Self) {
        self.exit_nodes = network.exit_nodes.clone();
        self.outbound_packet_router.exit_nodes = self.exit_nodes.clone();
    }

    fn reload_acl(&self, acl: Option<&crate::proto::acl::Acl>) {
        self.acl_filter.reload_rules(acl);
    }

    pub async fn wait(&self) {
        while !self.tasks.lock().await.is_empty() {
            crate::foundation::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    }

    pub(crate) async fn stop(&self) {
        let mut tasks = {
            let mut task_slot = self.tasks.lock().await;
            std::mem::replace(&mut *task_slot, JoinSet::new())
        };
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        self.foreign_network_manager.stop().await;
        self.route.close().await;
        self.peer_rpc_mgr.stop().await;
        self.context.stop().await;
        self.context.stats_manager().stop_cleanup_task().await;
        self.acl_filter.stop_cleanup_task().await;
    }

    pub(crate) async fn clear_resources(&self) {
        self.stop().await;
        self.foreign_network_client.stop();
        self.peers.clear_resources().await;
        self.foreign_network_client
            .get_peer_map()
            .clear_resources()
            .await;
        self.peer_packet_process_pipeline
            .store(Arc::new(Vec::new()));
        self.nic_packet_process_pipeline.store(Arc::new(Vec::new()));

        self.peer_rpc_mgr.rpc_server().registry().unregister_all();
    }

    pub async fn close_peer_conn(
        &self,
        peer_id: PeerId,
        conn_id: &PeerConnId,
    ) -> Result<(), Error> {
        close_peer_conn(
            self.peers.as_ref(),
            &self.foreign_network_client,
            &self.foreign_network_manager,
            peer_id,
            conn_id,
        )
        .await
    }

    async fn start_peer_recv(&self) {
        let packet_recv = self.packet_recv.lock().await.take().unwrap();
        let router = PeerPacketRouter::new(
            packet_recv,
            self.my_peer_id,
            self.peers.clone(),
            self.peer_packet_process_pipeline.clone(),
            self.foreign_network_client.clone(),
            self.relay_peer_map.clone(),
            self.foreign_network_manager.clone(),
            self.encryptor.clone(),
            self.e2e.clone(),
            self.data_compress_algo,
            self.acl_filter.clone(),
            self.context.clone(),
            self.route.clone(),
            self.traffic_metrics.clone(),
            self.context.stats_manager(),
            self.network_name.clone(),
            self.counters.self_tx_packets.clone(),
            self.counters.self_tx_bytes.clone(),
            self.counters.compress_tx_bytes_before.clone(),
            self.counters.compress_tx_bytes_after.clone(),
        );

        self.tasks.lock().await.spawn(router.run());
    }

    async fn start_e2e_tasks(&self) {
        self.peer_rpc_mgr.rpc_server().registry().register(
            E2eSessionRpcServer::new(E2eSessionRpcHandler::new(self.e2e.clone())),
            &self.network_name,
        );

        let manager = self.e2e.clone();
        if let Some(mut events) = self.context.subscribe_peer_events() {
            self.tasks.lock().await.spawn(async move {
                loop {
                    match events.recv().await {
                        Ok(super::context::PeerContextEvent::PeerAdded(peer_id)) => {
                            manager.sync_peer(peer_id).await;
                        }
                        Ok(super::context::PeerContextEvent::PeerRemoved(peer_id)) => {
                            manager.remove_peer(peer_id);
                        }
                        Ok(_) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            tracing::warn!(skipped, "e2e peer event receiver lagged");
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });
        }

        let manager = self.e2e.clone();
        let context = self.context.clone();
        let tasks = &self.tasks;
        tasks.lock().await.spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_millis(500));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut runtime_changes = context.subscribe_runtime_changes();
            let running = Arc::new(std::sync::atomic::AtomicBool::new(false));
            loop {
                tokio::select! {
                    _ = ticker.tick() => {}
                    changed = async {
                        match runtime_changes.as_mut() {
                            Some(rx) => rx.changed().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        if changed.is_err() {
                            runtime_changes = None;
                        } else if let Some(rx) = runtime_changes.as_mut() {
                            rx.borrow_and_update();
                        }
                    }
                }
                if !manager.needs_periodic_sync() {
                    continue;
                }
                if !running.swap(true, std::sync::atomic::Ordering::AcqRel) {
                    let manager = manager.clone();
                    let running = running.clone();
                    tokio::spawn(async move {
                        manager.sync_all().await;
                        running.store(false, std::sync::atomic::Ordering::Release);
                    });
                }
            }
        });

        let manager = self.e2e.clone();
        let notify = manager.pending_notify();
        let peers = self.peers.clone();
        let foreign_client = self.foreign_network_client.clone();
        let relay_peer_map = self.relay_peer_map.clone();
        let traffic_metrics = self.traffic_metrics.clone();
        let encryptor = self.encryptor.clone();
        self.tasks.lock().await.spawn(async move {
            loop {
                // Idle nodes must not carry a 250ms poll: with no buffered
                // packets the only wake-up is the pending notify (a stored
                // permit covers an enqueue racing the check below). The 250ms
                // timer is only needed to expire queued packets while some
                // peer still has pending data.
                if manager.has_pending() {
                    tokio::select! {
                        _ = notify.notified() => {}
                        _ = tokio::time::sleep(std::time::Duration::from_millis(250)) => {}
                    }
                } else {
                    notify.notified().await;
                }
                for (peer_id, packets) in manager.take_ready_pending() {
                    for packet in packets {
                        if let Err(error) = send_msg_internal(
                            peers.as_ref(),
                            &foreign_client,
                            &relay_peer_map,
                            Some(&traffic_metrics),
                            Some(&encryptor),
                            Some(&manager),
                            packet,
                            peer_id,
                            true,
                        )
                        .await
                        {
                            tracing::debug!(
                                ?peer_id,
                                %error,
                                "failed to flush buffered e2e packet"
                            );
                        }
                    }
                }
            }
        });
    }

    pub(crate) async fn run(&self) -> Result<(), Error> {
        self.context.stats_manager().start_cleanup_task();

        if let Some(route) = self.route_algo_inst.ospf_route() {
            self.add_route(route).await;
        }

        init_packet_process_pipeline(
            &self.peer_packet_process_pipeline,
            self.nic_channel.clone(),
            self.peer_rpc_tspt.packet_sender(),
        )
        .await;
        self.start_e2e_tasks().await;
        self.peer_rpc_mgr.rpc_server().registry().register(
            PeerEndpointObservationRpcServer::new(
                super::observed_endpoint::PeerEndpointObservationServer::new(self.peers.clone()),
            ),
            &self.network_name,
        );
        self.peer_rpc_mgr.run();

        self.start_peer_recv().await;
        PeerMaintenanceTasks::new(
            self.peers.clone(),
            self.recent_traffic.clone(),
            self.foreign_network_client.clone(),
            self.context.clone(),
            self.traffic_metrics.clone(),
        )
        .spawn_into(&self.tasks)
        .await;

        self.foreign_network_client.run().await;

        Ok(())
    }
}

#[async_trait::async_trait]
impl PeerCenterPeerManagerTrait for PeerManagerCore {
    async fn list_peers(&self) -> PeerInfoForGlobalMap {
        direct_peer_info(&[
            self.get_peer_map(),
            self.get_foreign_network_client().get_peer_map(),
        ])
        .await
    }

    fn my_peer_id(&self) -> PeerId {
        self.my_peer_id()
    }

    fn network_name(&self) -> String {
        self.network_name().to_owned()
    }

    fn get_rpc_mgr(&self) -> Weak<PeerRpcManager> {
        Arc::downgrade(&self.get_peer_rpc_mgr())
    }

    async fn list_routes(&self) -> Vec<CoreRoute> {
        self.get_route().list_routes().await
    }
}

pub(crate) async fn close_peer_conn(
    peers: &PeerMap,
    foreign_network_client: &ForeignNetworkClient,
    foreign_network_manager: &ForeignNetworkManager,
    peer_id: PeerId,
    conn_id: &PeerConnId,
) -> Result<(), Error> {
    let ret = peers.close_peer_conn(peer_id, conn_id).await;
    tracing::debug!("close_peer_conn in peer map: {:?}", ret);
    if ret.is_ok() || !matches!(ret.as_ref().unwrap_err(), Error::NotFound) {
        return ret;
    }

    let ret = foreign_network_client
        .get_peer_map()
        .close_peer_conn(peer_id, conn_id)
        .await;
    tracing::debug!("close_peer_conn in foreign network client: {:?}", ret);
    if ret.is_ok() || !matches!(ret.as_ref().unwrap_err(), Error::NotFound) {
        return ret;
    }

    let ret = foreign_network_manager
        .close_peer_conn(peer_id, conn_id)
        .await;
    tracing::debug!("close_peer_conn in foreign network manager done: {:?}", ret);
    ret
}

pub(crate) struct PeerConnectionAdmission {
    my_peer_id: PeerId,
    context: ArcPeerContext,
    peers: Arc<PeerMap>,
    foreign_network_client: Arc<ForeignNetworkClient>,
    foreign_network_manager: Arc<ForeignNetworkManager>,
    recent_traffic: RecentTrafficTracker,
    reserved_my_peer_id_map: DashMap<String, PeerId>,
}

impl PeerConnectionAdmission {
    fn new(
        my_peer_id: PeerId,
        context: ArcPeerContext,
        peers: Arc<PeerMap>,
        foreign_network_client: Arc<ForeignNetworkClient>,
        foreign_network_manager: Arc<ForeignNetworkManager>,
        recent_traffic: RecentTrafficTracker,
    ) -> Self {
        Self {
            my_peer_id,
            context,
            peers,
            foreign_network_client,
            foreign_network_manager,
            recent_traffic,
            reserved_my_peer_id_map: DashMap::new(),
        }
    }

    pub async fn add_client_tunnel_with_peer_id_hint(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
        peer_id_hint: Option<PeerId>,
    ) -> Result<(PeerId, PeerConnId), Error> {
        let mut peer = PeerConn::new_with_peer_id_hint_and_origin(
            self.my_peer_id,
            self.context.clone(),
            tunnel,
            peer_id_hint,
            origin,
        );
        peer.do_handshake_as_client().await?;
        let conn_id = peer.get_conn_id();
        let peer_id = peer.get_peer_id();
        let local_identity = self.context.network_identity();
        let is_local_network =
            peer.get_network_identity().network_name == local_identity.network_name;
        if origin == PeerConnectionOrigin::Attached && !is_local_network {
            return Err(Error::SecretKeyError(
                "attached ring peer must belong to the local network".to_string(),
            ));
        }
        if is_local_network {
            let access_card = self.context.access_card_manager();
            let peer_id =
                add_new_peer_conn(self.peers.as_ref(), &local_identity, access_card, peer).await?;
            self.recent_traffic.clear(peer_id);
        } else {
            self.foreign_network_client.add_new_peer_conn(peer).await?;
        }
        Ok((peer_id, conn_id))
    }

    fn release_reserved_peer_id(&self, network_name: &str) {
        self.reserved_my_peer_id_map.remove(network_name);
        shrink_dashmap(&self.reserved_my_peer_id_map, None);
    }

    #[tracing::instrument(ret, skip(self, tunnel))]
    async fn add_tunnel_as_server_with_origin(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
    ) -> Result<(PeerId, PeerConnId), Error> {
        tracing::info!("add tunnel as server start");
        let resolved_remote_addr = tunnel.info().and_then(|info| info.resolved_remote_addr);
        check_resolved_remote_addr_not_from_virtual_network(&self.context, resolved_remote_addr)?;

        let mut conn = PeerConn::new_with_peer_id_hint_and_origin(
            self.my_peer_id,
            self.context.clone(),
            tunnel,
            None,
            origin,
        );
        let mut reserved_peer_id_network_name = None;
        let handshake_ret = conn
            .do_handshake_as_server_ext(|peer, network_name: &str| {
                if network_name == self.context.network_identity().network_name {
                    return Ok(());
                }

                let mut peer_id = self
                    .foreign_network_manager
                    .get_network_peer_id(network_name);
                if peer_id.is_none() {
                    reserved_peer_id_network_name = Some(network_name.to_string());
                    peer_id = Some(
                        *self
                            .reserved_my_peer_id_map
                            .entry(network_name.to_string())
                            .or_insert_with(random_peer_id)
                            .value(),
                    );
                }
                peer.set_peer_id(peer_id.unwrap());

                tracing::info!(
                    ?peer_id,
                    ?network_name,
                    "handshake as server with foreign network, new peer id: {}, peer id in foreign manager: {:?}",
                    peer.get_my_peer_id(), peer_id
                );

                Ok(())
            })
            .await;

        if let Err(err) = handshake_ret {
            if let Some(network_name) = reserved_peer_id_network_name {
                self.release_reserved_peer_id(&network_name);
            }
            return Err(err);
        }

        let peer_identity = conn.get_network_identity();
        let peer_network_name = peer_identity.network_name.clone();
        let local_identity = self.context.network_identity();
        let is_local_network = peer_network_name == local_identity.network_name;
        if origin == PeerConnectionOrigin::Attached && !is_local_network {
            self.release_reserved_peer_id(&peer_network_name);
            return Err(Error::SecretKeyError(
                "attached ring peer must belong to the local network".to_string(),
            ));
        }
        let peer_id = conn.get_peer_id();
        let conn_id = conn.get_conn_id();
        let foreign_network_allowed = conn.matches_local_network_secret();

        if !is_local_network && self.context.flags().private_mode && !foreign_network_allowed {
            self.release_reserved_peer_id(&peer_network_name);
            return Err(Error::SecretKeyError(
                "private mode is turned on, foreign network secret mismatch".to_string(),
            ));
        }

        let add_peer_ret = if is_local_network {
            match add_new_peer_conn(
                self.peers.as_ref(),
                &local_identity,
                self.context.access_card_manager(),
                conn,
            )
            .await
            {
                Ok(peer_id) => {
                    self.recent_traffic.clear(peer_id);
                    Ok(())
                }
                Err(err) => Err(err),
            }
        } else {
            self.foreign_network_manager.add_peer_conn(conn).await
        };

        if let Err(err) = add_peer_ret {
            self.release_reserved_peer_id(&peer_network_name);
            return Err(err);
        }

        self.release_reserved_peer_id(&peer_network_name);

        tracing::info!("add tunnel as server done");
        Ok((peer_id, conn_id))
    }
}

// Keep lazy-p2p demand alive across the 5s task rescan interval and a full on-demand
// connect attempt, without retaining extra per-task state in the hot path.
pub(crate) const RECENT_HAVE_TRAFFIC_TTL: Duration = Duration::from_secs(30);

pub(crate) fn should_mark_recent_traffic_for_fanout(total_dst_peers: usize) -> bool {
    total_dst_peers <= 1
}

fn gc_recent_traffic_entries<F>(
    recent_have_traffic: &DashMap<PeerId, Instant>,
    now: Instant,
    mut has_directly_connected_conn: F,
) where
    F: FnMut(PeerId) -> bool,
{
    let mut to_remove = Vec::new();
    for entry in recent_have_traffic.iter() {
        let peer_id = *entry.key();
        let expired = now.saturating_duration_since(*entry.value()) > RECENT_HAVE_TRAFFIC_TTL;
        if expired || has_directly_connected_conn(peer_id) {
            to_remove.push(peer_id);
        }
    }

    if !to_remove.is_empty() {
        for peer_id in to_remove {
            recent_have_traffic.remove(&peer_id);
        }
        shrink_dashmap(recent_have_traffic, None);
    }
}

#[derive(Clone)]
pub(crate) struct RecentTrafficTracker {
    my_peer_id: PeerId,
    recent_have_traffic: Arc<DashMap<PeerId, Instant>>,
    p2p_demand_notify: Arc<ExternalTaskSignal>,
}

impl RecentTrafficTracker {
    pub fn new(my_peer_id: PeerId) -> Self {
        Self {
            my_peer_id,
            recent_have_traffic: Arc::new(DashMap::new()),
            p2p_demand_notify: Arc::new(ExternalTaskSignal::new()),
        }
    }

    /// Record outbound traffic to `dst_peer_id` when the policy drives punching
    /// from demand (`preconnect = false`).
    pub fn mark<F>(
        &self,
        dst_peer_id: PeerId,
        policy: P2pPolicy,
        mut has_directly_connected_conn: F,
    ) where
        F: FnMut(PeerId) -> bool,
    {
        if dst_peer_id == self.my_peer_id {
            return;
        }

        if !policy.initiates_direct()
            || policy.preconnect
            || has_directly_connected_conn(dst_peer_id)
        {
            return;
        }

        let now = Instant::now();
        if let Some(mut last_seen) = self.recent_have_traffic.get_mut(&dst_peer_id) {
            let should_notify = now.saturating_duration_since(*last_seen) > RECENT_HAVE_TRAFFIC_TTL;
            *last_seen = now;
            if !should_notify {
                return;
            }
        } else {
            self.recent_have_traffic.insert(dst_peer_id, now);
        }
        self.p2p_demand_notify.notify();
    }

    pub fn has<F>(&self, peer_id: PeerId, now: Instant, mut has_directly_connected_conn: F) -> bool
    where
        F: FnMut(PeerId) -> bool,
    {
        if has_directly_connected_conn(peer_id) {
            return false;
        }

        self.recent_have_traffic
            .get(&peer_id)
            .map(|last_seen| now.saturating_duration_since(*last_seen) <= RECENT_HAVE_TRAFFIC_TTL)
            .unwrap_or(false)
    }

    pub fn clear(&self, peer_id: PeerId) {
        self.recent_have_traffic.remove(&peer_id);
    }

    pub fn gc<F>(&self, now: Instant, has_directly_connected_conn: F)
    where
        F: FnMut(PeerId) -> bool,
    {
        gc_recent_traffic_entries(
            self.recent_have_traffic.as_ref(),
            now,
            has_directly_connected_conn,
        );
    }

    pub fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal> {
        self.p2p_demand_notify.clone()
    }
}

pub(crate) struct PeerMaintenanceTasks {
    peer_map: Arc<PeerMap>,
    recent_traffic: RecentTrafficTracker,
    foreign_network_client: Arc<ForeignNetworkClient>,
    context: ArcPeerContext,
    traffic_metrics: Arc<TrafficMetricRecorder>,
}

impl PeerMaintenanceTasks {
    pub fn new(
        peer_map: Arc<PeerMap>,
        recent_traffic: RecentTrafficTracker,
        foreign_network_client: Arc<ForeignNetworkClient>,
        context: ArcPeerContext,
        traffic_metrics: Arc<TrafficMetricRecorder>,
    ) -> Self {
        Self {
            peer_map,
            recent_traffic,
            foreign_network_client,
            context,
            traffic_metrics,
        }
    }

    pub async fn spawn_into(self, tasks: &Mutex<JoinSet<()>>) {
        self.spawn_clean_peer_without_conn_routine(tasks).await;
        self.spawn_recent_traffic_gc_routine(tasks).await;
        self.spawn_access_card_gc_routine(tasks).await;
        self.spawn_traffic_metrics_gc_routine(tasks).await;
    }

    /// Fixates expired cards into the terminal state and closes all
    /// connections bound to them (plan 6.4: 1s sweep as a safety net for the
    /// real-time expiry checks on the verify path).
    async fn spawn_access_card_gc_routine(&self, tasks: &Mutex<JoinSet<()>>) {
        let context = self.context.clone();
        let peer_map = self.peer_map.clone();
        tasks.lock().await.spawn(async move {
            loop {
                if let Some(manager) = context.access_card_manager() {
                    for (card_id, bindings) in manager.collect_expired() {
                        tracing::info!(
                            ?card_id,
                            conns = bindings.len(),
                            "closing connections bound to expired access card"
                        );
                        for (peer_id, conn_id) in bindings {
                            if let Err(e) = peer_map.close_peer_conn(peer_id, &conn_id).await {
                                tracing::debug!(
                                    ?e,
                                    ?peer_id,
                                    ?conn_id,
                                    "failed to close expired-card connection"
                                );
                            }
                        }
                    }
                }
                crate::foundation::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        });
    }

    async fn spawn_clean_peer_without_conn_routine(&self, tasks: &Mutex<JoinSet<()>>) {
        let peer_map = self.peer_map.clone();
        tasks.lock().await.spawn(async move {
            loop {
                peer_map.clean_peer_without_conn().await;
                crate::foundation::time::sleep(std::time::Duration::from_secs(3)).await;
            }
        });
    }

    async fn spawn_recent_traffic_gc_routine(&self, tasks: &Mutex<JoinSet<()>>) {
        let recent_traffic = self.recent_traffic.clone();
        let peers = self.peer_map.clone();
        let foreign_network_client = self.foreign_network_client.clone();
        tasks.lock().await.spawn(async move {
            loop {
                recent_traffic.gc(Instant::now(), |peer_id| {
                    if let Some(peer) = peers.get_peer_by_id(peer_id) {
                        peer.has_directly_connected_conn()
                    } else {
                        foreign_network_client.get_peer_map().has_peer(peer_id)
                    }
                });
                crate::foundation::time::sleep(std::time::Duration::from_secs(30)).await;
            }
        });
    }

    async fn spawn_traffic_metrics_gc_routine(&self, tasks: &Mutex<JoinSet<()>>) {
        let Some(mut event_receiver) = self.context.subscribe_peer_events() else {
            return;
        };
        let context = self.context.clone();
        let traffic_metrics = self.traffic_metrics.clone();
        tasks.lock().await.spawn(async move {
            loop {
                match event_receiver.recv().await {
                    Ok(super::context::PeerContextEvent::PeerRemoved(peer_id)) => {
                        traffic_metrics.remove_peer(peer_id);
                    }
                    Ok(_) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(
                            skipped,
                            "traffic metrics GC receiver lagged; clearing peer cache to avoid stale metric attribution"
                        );
                        traffic_metrics.clear_peer_cache();
                        let Some(new_receiver) = context.subscribe_peer_events() else {
                            break;
                        };
                        event_receiver = new_receiver;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }
}

pub(crate) async fn try_compress_payload(
    compress_algo: CompressorAlgo,
    min_payload_bytes: usize,
    msg: &mut ZCPacket,
) -> Result<(), Error> {
    if msg
        .peer_manager_header()
        .is_some_and(|header| header.is_encrypted())
        || has_e2e_suffix_magic(msg)
    {
        // Already sealed/encrypted control or relay packet: never compress
        // ciphertext.
        return Ok(());
    }
    if min_payload_bytes > 0 && msg.payload_len() < min_payload_bytes {
        return Ok(());
    }
    let compressor = DefaultCompressor {};
    compressor
        .compress(msg, compress_algo)
        .await
        .with_context(|| "compress failed")?;
    Ok(())
}

#[allow(dead_code)]
pub(crate) async fn try_compress_and_encrypt(
    compress_algo: CompressorAlgo,
    encryptor: &Arc<dyn Encryptor + 'static>,
    msg: &mut ZCPacket,
) -> Result<(), Error> {
    if msg
        .peer_manager_header()
        .is_some_and(|header| header.is_encrypted())
        || has_e2e_suffix_magic(msg)
    {
        // Never compress or double-encrypt an already E2E-sealed packet.
        return Ok(());
    }
    try_compress_payload(compress_algo, 0, msg).await?;
    encryptor.encrypt(msg).with_context(|| "encrypt failed")?;
    Ok(())
}

fn legacy_encrypt_packet(encryptor: Option<&Arc<dyn Encryptor>>, msg: &mut ZCPacket) -> bool {
    let Some(encryptor) = encryptor else {
        return true;
    };
    if msg
        .peer_manager_header()
        .is_some_and(|header| header.is_encrypted())
        || has_e2e_suffix_magic(msg)
    {
        return true;
    }
    match encryptor.encrypt(msg) {
        Ok(()) => true,
        Err(error) => {
            tracing::warn!(%error, "legacy packet encryption failed");
            false
        }
    }
}

/// Applies the unified outbound sealing policy for one destination copy.
/// Returns `None` when the packet was deliberately dropped or buffered.
fn prepare_outbound_packet(
    mut msg: ZCPacket,
    dst_peer_id: PeerId,
    encryptor: Option<&Arc<dyn Encryptor>>,
    e2e: Option<&E2eSessionManager>,
) -> Option<ZCPacket> {
    let Some(e2e) = e2e else {
        return legacy_encrypt_packet(encryptor, &mut msg).then_some(msg);
    };
    let Some(hdr) = msg.peer_manager_header() else {
        return Some(msg);
    };
    let packet_type = hdr.packet_type;
    let from_peer_id = hdr.from_peer_id.get();
    let already_encrypted = hdr.is_encrypted();
    let sealed = has_e2e_suffix_magic(&msg);
    if !e2e_wire::is_protected_type(packet_type) {
        return Some(msg);
    }
    // Relayed traffic (from != self) is never endpoint-policy processed.
    if from_peer_id != e2e.my_peer_id() {
        return Some(msg);
    }
    if already_encrypted || sealed {
        return Some(msg);
    }
    // Local loopback (from == dst == self) is exempt from E2E policy and
    // keeps the legacy network-key path.
    if dst_peer_id == e2e.my_peer_id() {
        return legacy_encrypt_packet(encryptor, &mut msg).then_some(msg);
    }
    match e2e.outbound_mode(dst_peer_id) {
        E2eOutboundMode::Seal(session) => match e2e_wire::seal_packet(&session, &mut msg) {
            Ok(()) => Some(msg),
            Err(error) => {
                e2e.note_data_dropped(error.reason());
                tracing::debug!(
                    dst_peer_id,
                    reason = error.reason(),
                    "e2e packet seal failed; dropping"
                );
                None
            }
        },
        E2eOutboundMode::Legacy => legacy_encrypt_packet(encryptor, &mut msg).then_some(msg),
        E2eOutboundMode::RequireNoSession => {
            if e2e.known_e2e_unsupported(dst_peer_id) {
                // The peer cannot negotiate E2E while policy requires it:
                // drop immediately instead of holding a queue that can never
                // drain.
                e2e.note_data_dropped("not_ready");
                tracing::debug!(
                    dst_peer_id,
                    "dropping protected packet: peer cannot negotiate e2e"
                );
            } else {
                match e2e.enqueue_pending(dst_peer_id, msg) {
                    Ok(()) => {
                        tracing::trace!(dst_peer_id, "buffered e2e first packet");
                    }
                    Err(reason) => {
                        e2e.note_data_dropped(reason);
                        tracing::debug!(dst_peer_id, reason, "e2e pending queue rejected packet");
                    }
                }
            }
            None
        }
    }
}

struct PeerOutboundPacketRouterCounters {
    self_tx_packets: CounterHandle,
    self_tx_bytes: CounterHandle,
    compress_tx_bytes_before: CounterHandle,
    compress_tx_bytes_after: CounterHandle,
}

const SEND_CONGESTION_LOG_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Default)]
struct SendCongestionLog {
    last_warn: Option<Instant>,
    dropped_since_warn: u64,
    dropped_total: u64,
}

pub(crate) struct PeerOutboundPacketRouter {
    my_peer_id: PeerId,
    context: ArcPeerContext,
    host_routing: HostRoutingPolicy,
    peers: Arc<PeerMap>,
    route: ArcRoute,
    foreign_network_client: Arc<ForeignNetworkClient>,
    relay_peer_map: Arc<RelayPeerMap>,
    nic_packet_process_pipeline: NicPacketPipeline,
    encryptor: Arc<dyn Encryptor>,
    e2e: Arc<E2eSessionManager>,
    data_compress_algo: CompressorAlgo,
    exit_nodes: Arc<RwLock<Vec<IpAddr>>>,
    recent_traffic: RecentTrafficTracker,
    traffic_metrics: Arc<TrafficMetricRecorder>,
    acl_filter: Arc<AclFilter>,
    counters: PeerOutboundPacketRouterCounters,
    send_congestion_log: std::sync::Mutex<SendCongestionLog>,
}

impl PeerOutboundPacketRouter {
    #[allow(clippy::too_many_arguments)]
    fn new(
        my_peer_id: PeerId,
        context: ArcPeerContext,
        peers: Arc<PeerMap>,
        route: ArcRoute,
        foreign_network_client: Arc<ForeignNetworkClient>,
        relay_peer_map: Arc<RelayPeerMap>,
        nic_packet_process_pipeline: NicPacketPipeline,
        encryptor: Arc<dyn Encryptor>,
        e2e: Arc<E2eSessionManager>,
        data_compress_algo: CompressorAlgo,
        exit_nodes: Arc<RwLock<Vec<IpAddr>>>,
        recent_traffic: RecentTrafficTracker,
        traffic_metrics: Arc<TrafficMetricRecorder>,
        acl_filter: Arc<AclFilter>,
        self_tx_packets: CounterHandle,
        self_tx_bytes: CounterHandle,
        compress_tx_bytes_before: CounterHandle,
        compress_tx_bytes_after: CounterHandle,
    ) -> Self {
        let host_routing = context.host_routing_policy();
        Self {
            my_peer_id,
            context,
            host_routing,
            peers,
            route,
            foreign_network_client,
            relay_peer_map,
            nic_packet_process_pipeline,
            encryptor,
            e2e,
            data_compress_algo,
            exit_nodes,
            recent_traffic,
            traffic_metrics,
            acl_filter,
            counters: PeerOutboundPacketRouterCounters {
                self_tx_packets,
                self_tx_bytes,
                compress_tx_bytes_before,
                compress_tx_bytes_after,
            },
            send_congestion_log: std::sync::Mutex::new(SendCongestionLog::default()),
        }
    }

    fn has_directly_connected_conn(&self, peer_id: PeerId) -> bool {
        if let Some(peer) = self.peers.get_peer_by_id(peer_id) {
            peer.has_directly_connected_conn()
        } else {
            self.foreign_network_client.get_peer_map().has_peer(peer_id)
        }
    }

    fn mark_recent_traffic_with_policy(
        &self,
        dst_peer_id: PeerId,
        packet_policy: PeerPacketPolicy,
    ) {
        self.recent_traffic
            .mark(dst_peer_id, packet_policy.p2p, |peer_id| {
                self.has_directly_connected_conn(peer_id)
            });
    }

    async fn run_nic_packet_process_pipeline(&self, mut data: ZCPacket) -> Option<ZCPacket> {
        // Enforce ACL for outbound (NIC-originated) packets. If ACL denies, stop processing.
        if !self.acl_filter.process_packet_with_acl(
            &data,
            false,
            None,
            |_| false,
            self.route.as_ref(),
        ) {
            return None;
        }

        let pipelines = self.nic_packet_process_pipeline.load_full();
        for pipeline in pipelines.iter().rev() {
            if let Some(filter) = pipeline.filter_if_active() {
                data = filter.try_process_packet_from_nic(data).await?;
            }
        }

        Some(data)
    }

    fn check_p2p_only_before_send(
        &self,
        dst_peer_id: PeerId,
        packet_policy: PeerPacketPolicy,
    ) -> Result<(), Error> {
        if !packet_policy.fallback && !self.peers.has_peer(dst_peer_id) {
            return Err(Error::RouteError(None));
        }
        Ok(())
    }

    async fn check_allow_wrapped_proxy_to_dst(
        &self,
        dst_ip: &IpAddr,
        dst_allows_input: impl Fn(crate::proto::common::PeerFeatureFlag) -> bool,
        next_hop_disables_relay: impl Fn(crate::proto::common::PeerFeatureFlag) -> bool,
    ) -> bool {
        let Some(dst_peer_id) = self.route.get_peer_id_by_ip(dst_ip).await else {
            return false;
        };
        let Some(peer_info) = self.route.get_peer_info(dst_peer_id).await else {
            return false;
        };

        if !peer_info
            .feature_flag
            .map(dst_allows_input)
            .unwrap_or(false)
        {
            return false;
        }

        let next_hop_policy = get_next_hop_policy(self.context.flags().latency_first);
        let Some(next_hop_id) = self
            .route
            .get_next_hop_with_policy(dst_peer_id, next_hop_policy)
            .await
        else {
            return false;
        };

        if next_hop_id == dst_peer_id {
            return true;
        }

        let Some(next_hop_info) = self.route.get_peer_info(next_hop_id).await else {
            return false;
        };

        !next_hop_info
            .feature_flag
            .map(next_hop_disables_relay)
            .unwrap_or(false)
    }

    pub async fn check_allow_kcp_to_dst(&self, dst_ip: &IpAddr) -> bool {
        self.check_allow_wrapped_proxy_to_dst(
            dst_ip,
            |feature_flag| feature_flag.kcp_input,
            |feature_flag| feature_flag.no_relay_kcp,
        )
        .await
    }

    pub async fn check_allow_quic_to_dst(&self, dst_ip: &IpAddr) -> bool {
        self.check_allow_wrapped_proxy_to_dst(
            dst_ip,
            |feature_flag| feature_flag.quic_input,
            |feature_flag| feature_flag.no_relay_quic,
        )
        .await
    }

    pub async fn send_msg_for_proxy(
        &self,
        mut msg: ZCPacket,
        dst_peer_id: PeerId,
    ) -> Result<(), Error> {
        let packet_policy = self.context.packet_policy();
        self.mark_recent_traffic_with_policy(dst_peer_id, packet_policy);
        self.check_p2p_only_before_send(dst_peer_id, packet_policy)?;

        if msg.peer_manager_header().unwrap().packet_type == PacketType::Data as u8 {
            msg.flow_hash = crate::packet::flow::parse_flow_hash(&msg);
        }

        self.counters
            .compress_tx_bytes_before
            .add(msg.buf_len() as u64);

        let min_payload = if self.e2e.requires_protection(dst_peer_id)
            || self.e2e.active_session(dst_peer_id).is_some()
        {
            self.e2e.compress_min_payload_bytes()
        } else {
            0
        };
        try_compress_payload(self.data_compress_algo, min_payload, &mut msg).await?;

        self.counters
            .compress_tx_bytes_after
            .add(msg.buf_len() as u64);

        let msg_len = msg.buf_len() as u64;
        let result = send_msg_internal(
            self.peers.as_ref(),
            &self.foreign_network_client,
            &self.relay_peer_map,
            Some(&self.traffic_metrics),
            Some(&self.encryptor),
            Some(&self.e2e),
            msg,
            dst_peer_id,
            packet_policy.fallback,
        )
        .await;
        if result.is_ok() {
            self.counters.self_tx_bytes.add(msg_len);
            self.counters.self_tx_packets.inc();
        }
        result
    }

    pub async fn get_msg_dst_peer(&self, addr: &IpAddr) -> (Vec<PeerId>, bool) {
        match addr {
            IpAddr::V4(ipv4_addr) => self.get_msg_dst_peer_ipv4(ipv4_addr).await,
            IpAddr::V6(ipv6_addr) => self.get_msg_dst_peer_ipv6(ipv6_addr).await,
        }
    }

    fn is_all_peers_broadcast_ipv4(&self, ipv4_addr: &Ipv4Addr) -> bool {
        ipv4_addr.is_broadcast()
            || ipv4_addr.is_multicast()
            || self.context.ipv4().is_some_and(|local| {
                local.network_length() < 31 && *ipv4_addr == local.last_address()
            })
    }

    fn is_all_peers_broadcast_ipv6(&self, ipv6_addr: &Ipv6Addr) -> bool {
        ipv6_addr.is_multicast()
            || self.context.ipv6().is_some_and(|local| {
                local.network_length() < 127 && *ipv6_addr == local.last_address()
            })
    }

    fn select_ipv4_broadcast_peers<'a>(
        routes: impl IntoIterator<Item = &'a CoreRoute>,
        my_peer_id: PeerId,
    ) -> Vec<PeerId> {
        routes
            .into_iter()
            .filter_map(|route| {
                (route.peer_id != my_peer_id && route.ipv4_addr.is_some()).then_some(route.peer_id)
            })
            .collect()
    }

    pub async fn get_msg_dst_peer_ipv4(&self, ipv4_addr: &Ipv4Addr) -> (Vec<PeerId>, bool) {
        let mut is_exit_node = false;
        let mut dst_peers = vec![];
        if self.is_all_peers_broadcast_ipv4(ipv4_addr) {
            dst_peers.extend(Self::select_ipv4_broadcast_peers(
                &self.peers.list_route_infos().await,
                self.my_peer_id,
            ));
        } else if let Some(peer_id) = self.peers.get_peer_id_by_ipv4(ipv4_addr).await {
            dst_peers.push(peer_id);
        } else if !self
            .context
            .is_ip_in_same_network(&std::net::IpAddr::V4(*ipv4_addr))
        {
            for exit_node in self.exit_nodes.read().await.iter() {
                let IpAddr::V4(exit_node) = exit_node else {
                    continue;
                };
                if let Some(peer_id) = self.peers.get_peer_id_by_ipv4(exit_node).await {
                    dst_peers.push(peer_id);
                    is_exit_node = true;
                    break;
                }
            }
        }
        if self.host_routing.local_exit_node_fallback
            && dst_peers.is_empty()
            && !self
                .context
                .is_ip_in_same_network(&std::net::IpAddr::V4(*ipv4_addr))
        {
            tracing::trace!(
                %ipv4_addr,
                "no peer route for external IPv4; use local exit-node fallback"
            );
            dst_peers.push(self.my_peer_id);
            is_exit_node = true;
        }
        (dst_peers, is_exit_node)
    }

    pub async fn get_msg_dst_peer_ipv6(&self, ipv6_addr: &Ipv6Addr) -> (Vec<PeerId>, bool) {
        if !self.context.flags().enable_ipv6 {
            return (Vec::new(), false);
        }
        let mut is_exit_node = false;
        let mut dst_peers = vec![];
        if self.is_all_peers_broadcast_ipv6(ipv6_addr) {
            dst_peers.extend(self.peers.list_routes().await.iter().map(|x| *x.key()));
        } else if let Some(peer_id) = self.peers.get_peer_id_by_ipv6(ipv6_addr).await {
            dst_peers.push(peer_id);
        } else if !ipv6_addr.is_unicast_link_local()
            && let Some(peer_id) = self.route.get_public_ipv6_gateway_peer_id().await
        {
            dst_peers.push(peer_id);
        } else if !ipv6_addr.is_unicast_link_local() {
            // NOTE: never route link local address to exit node.
            for exit_node in self.exit_nodes.read().await.iter() {
                let IpAddr::V6(exit_node) = exit_node else {
                    continue;
                };
                if let Some(peer_id) = self.peers.get_peer_id_by_ipv6(exit_node).await {
                    dst_peers.push(peer_id);
                    is_exit_node = true;
                    break;
                }
            }
        }

        (dst_peers, is_exit_node)
    }

    pub async fn send_msg_by_ip(
        &self,
        mut msg: ZCPacket,
        mut ip_addr: IpAddr,
        not_send_to_self: bool,
    ) -> Result<(), Error> {
        tracing::trace!(
            "do send_msg in peer manager, msg: {:?}, ip_addr: {}",
            msg,
            ip_addr
        );

        msg.fill_peer_manager_hdr(self.my_peer_id, 0, PacketType::Data as u8);
        let filters_registered = !self.nic_packet_process_pipeline.load().is_empty();
        let Some(mut msg) = self.run_nic_packet_process_pipeline(msg).await else {
            return Ok(());
        };

        if filters_registered
            && let Ok(meta) = crate::instance::packet_io::parse_ip_packet(msg.payload())
            && meta.destination != ip_addr
        {
            tracing::trace!(
                original_dst = %ip_addr,
                new_dst = %meta.destination,
                "destination rewritten by nic packet filter"
            );
            ip_addr = meta.destination;
        }

        msg.flow_hash = crate::packet::flow::parse_flow_hash(&msg);

        let packet_policy = self.context.packet_policy();
        let cur_to_peer_id = msg.peer_manager_header().unwrap().to_peer_id.into();
        if cur_to_peer_id != 0 {
            self.mark_recent_traffic_with_policy(cur_to_peer_id, packet_policy);
            let min_payload = if self.e2e.requires_protection(cur_to_peer_id)
                || self.e2e.active_session(cur_to_peer_id).is_some()
            {
                self.e2e.compress_min_payload_bytes()
            } else {
                0
            };
            try_compress_payload(self.data_compress_algo, min_payload, &mut msg).await?;
            return send_msg_internal(
                self.peers.as_ref(),
                &self.foreign_network_client,
                &self.relay_peer_map,
                Some(&self.traffic_metrics),
                Some(&self.encryptor),
                Some(&self.e2e),
                msg,
                cur_to_peer_id,
                packet_policy.fallback,
            )
            .await;
        }

        let (dst_peers, is_exit_node) = match ip_addr {
            IpAddr::V4(ipv4_addr) => self.get_msg_dst_peer_ipv4(&ipv4_addr).await,
            IpAddr::V6(ipv6_addr) => self.get_msg_dst_peer_ipv6(&ipv6_addr).await,
        };

        if dst_peers.is_empty() {
            tracing::info!("no peer id for ip: {}", ip_addr);
            return Ok(());
        }

        self.counters
            .compress_tx_bytes_before
            .add(msg.buf_len() as u64);

        let min_payload = if dst_peers.iter().any(|peer_id| {
            self.e2e.requires_protection(*peer_id) || self.e2e.active_session(*peer_id).is_some()
        }) {
            self.e2e.compress_min_payload_bytes()
        } else {
            0
        };
        try_compress_payload(self.data_compress_algo, min_payload, &mut msg).await?;

        self.counters
            .compress_tx_bytes_after
            .add(msg.buf_len() as u64);

        msg.mut_peer_manager_header()
            .unwrap()
            .set_latency_first(packet_policy.latency_first)
            .set_exit_node(is_exit_node);

        let mut errs: Vec<(PeerId, Error)> = vec![];
        let mut msg = Some(msg);
        let total_dst_peers = dst_peers.len();
        let should_mark_recent_traffic = should_mark_recent_traffic_for_fanout(total_dst_peers);
        for (i, peer_id) in dst_peers.iter().enumerate() {
            if should_mark_recent_traffic {
                self.mark_recent_traffic_with_policy(*peer_id, packet_policy);
            }
            if let Err(e) = self.check_p2p_only_before_send(*peer_id, packet_policy) {
                errs.push((*peer_id, e));
                continue;
            }

            let mut msg = if i == total_dst_peers - 1 {
                msg.take().unwrap()
            } else {
                msg.clone().unwrap()
            };

            let hdr = msg.mut_peer_manager_header().unwrap();
            hdr.to_peer_id.set(*peer_id);

            if !self.host_routing.local_exit_node_fallback
                && not_send_to_self
                && *peer_id == self.my_peer_id
                && !self.context.is_ip_local_virtual_ip(&ip_addr)
            {
                // Keep the loop-prevention flags for proxy-induced self-delivery where
                // the destination is not this node's own EasyTier-managed IP.
                hdr.set_not_send_to_tun(true);
                hdr.set_no_proxy(true);
            }

            self.counters.self_tx_bytes.add(msg.buf_len() as u64);
            self.counters.self_tx_packets.inc();

            if let Err(e) = send_msg_internal(
                self.peers.as_ref(),
                &self.foreign_network_client,
                &self.relay_peer_map,
                Some(&self.traffic_metrics),
                Some(&self.encryptor),
                Some(&self.e2e),
                msg,
                *peer_id,
                packet_policy.fallback,
            )
            .await
            {
                errs.push((*peer_id, e));
            }
        }

        tracing::trace!(?dst_peers, "do send_msg in peer manager done");

        if errs.is_empty() {
            Ok(())
        } else if errs
            .iter()
            .all(|(_, error)| matches!(error, Error::Tunnel(TunnelError::BufferFull)))
        {
            // Queue full is backpressure, not a fault. Per-peer drops are
            // already counted by `peer_send_queue_full`; aggregate them here
            // into one rate-limited warning that identifies the congested
            // destination(s) without one ERROR line per dropped packet.
            let congested_peers: Vec<PeerId> = errs.iter().map(|(peer_id, _)| *peer_id).collect();
            self.note_send_congestion(ip_addr, total_dst_peers, &congested_peers);
            Err(TunnelError::BufferFull.into())
        } else {
            let failed_peers: Vec<PeerId> = errs.iter().map(|(peer_id, _)| *peer_id).collect();
            tracing::error!(
                ?errs,
                ?failed_peers,
                ?ip_addr,
                dst_peer_count = total_dst_peers,
                "send_msg has error"
            );
            Err(anyhow::anyhow!("send_msg has error: {:?}", errs).into())
        }
    }

    fn note_send_congestion(
        &self,
        ip_addr: IpAddr,
        dst_peer_count: usize,
        congested_peers: &[PeerId],
    ) {
        let now = Instant::now();
        let mut log = self.send_congestion_log.lock().unwrap();
        log.dropped_since_warn += 1;
        log.dropped_total += 1;
        let should_warn = log
            .last_warn
            .is_none_or(|last| now.duration_since(last) >= SEND_CONGESTION_LOG_INTERVAL);
        if !should_warn {
            return;
        }
        let dropped_in_window = log.dropped_since_warn;
        let total_dropped = log.dropped_total;
        log.last_warn = Some(now);
        log.dropped_since_warn = 0;
        drop(log);
        tracing::warn!(
            ?ip_addr,
            dst_peer_count,
            ?congested_peers,
            dropped_in_window,
            total_dropped,
            "outbound packet dropped because peer send queue is full (backpressure)"
        );
    }
}

struct PeerPacketRouterCounters {
    self_tx_packets: CounterHandle,
    self_tx_bytes: CounterHandle,
    self_rx_packets: CounterHandle,
    self_rx_bytes: CounterHandle,
    forward_data_tx_packets: CounterHandle,
    forward_data_tx_bytes: CounterHandle,
    forward_control_tx_packets: CounterHandle,
    forward_control_tx_bytes: CounterHandle,
    compress_tx_bytes_before: CounterHandle,
    compress_tx_bytes_after: CounterHandle,
    compress_rx_bytes_before: CounterHandle,
    compress_rx_bytes_after: CounterHandle,
}

pub(crate) struct PeerPacketRouter {
    packet_recv: PacketRecvChanReceiver,
    my_peer_id: PeerId,
    peers: Arc<PeerMap>,
    peer_packet_process_pipeline: PeerPacketPipeline,
    foreign_client: Arc<ForeignNetworkClient>,
    relay_peer_map: Arc<RelayPeerMap>,
    foreign_network_manager: Arc<ForeignNetworkManager>,
    encryptor: Arc<dyn Encryptor>,
    e2e: Arc<E2eSessionManager>,
    compress_algo: CompressorAlgo,
    acl_filter: Arc<AclFilter>,
    context: ArcPeerContext,
    route: ArcRoute,
    traffic_metrics: Arc<TrafficMetricRecorder>,
    stats_mgr: Arc<StatsManager>,
    counters: PeerPacketRouterCounters,
}

impl PeerPacketRouter {
    #[allow(clippy::too_many_arguments)]
    fn new(
        packet_recv: PacketRecvChanReceiver,
        my_peer_id: PeerId,
        peers: Arc<PeerMap>,
        peer_packet_process_pipeline: PeerPacketPipeline,
        foreign_client: Arc<ForeignNetworkClient>,
        relay_peer_map: Arc<RelayPeerMap>,
        foreign_network_manager: Arc<ForeignNetworkManager>,
        encryptor: Arc<dyn Encryptor>,
        e2e: Arc<E2eSessionManager>,
        compress_algo: CompressorAlgo,
        acl_filter: Arc<AclFilter>,
        context: ArcPeerContext,
        route: ArcRoute,
        traffic_metrics: Arc<TrafficMetricRecorder>,
        stats_mgr: Arc<StatsManager>,
        network_name: String,
        self_tx_packets: CounterHandle,
        self_tx_bytes: CounterHandle,
        compress_tx_bytes_before: CounterHandle,
        compress_tx_bytes_after: CounterHandle,
    ) -> Self {
        let label_set = LabelSet::new().with_label_type(LabelType::NetworkName(network_name));
        Self {
            packet_recv,
            my_peer_id,
            peers,
            peer_packet_process_pipeline,
            foreign_client,
            relay_peer_map,
            foreign_network_manager,
            encryptor,
            e2e,
            compress_algo,
            acl_filter,
            context,
            route,
            traffic_metrics,
            stats_mgr: stats_mgr.clone(),
            counters: PeerPacketRouterCounters {
                self_tx_packets,
                self_tx_bytes,
                self_rx_bytes: stats_mgr
                    .get_counter(MetricName::TrafficBytesSelfRx, label_set.clone()),
                self_rx_packets: stats_mgr
                    .get_counter(MetricName::TrafficPacketsSelfRx, label_set.clone()),
                forward_data_tx_bytes: stats_mgr
                    .get_counter(MetricName::TrafficBytesForwarded, label_set.clone()),
                forward_data_tx_packets: stats_mgr
                    .get_counter(MetricName::TrafficPacketsForwarded, label_set.clone()),
                forward_control_tx_bytes: stats_mgr
                    .get_counter(MetricName::TrafficControlBytesForwarded, label_set.clone()),
                forward_control_tx_packets: stats_mgr.get_counter(
                    MetricName::TrafficControlPacketsForwarded,
                    label_set.clone(),
                ),
                compress_tx_bytes_before,
                compress_tx_bytes_after,
                compress_rx_bytes_before: stats_mgr
                    .get_counter(MetricName::CompressionBytesRxBefore, label_set.clone()),
                compress_rx_bytes_after: stats_mgr
                    .get_counter(MetricName::CompressionBytesRxAfter, label_set),
            },
        }
    }

    pub async fn run(mut self) {
        tracing::trace!("start_peer_recv");
        while let Ok(envelope) = recv_packet_envelope_from_chan(&mut self.packet_recv).await {
            let (ret, ingress) = envelope.into_parts();
            let disable_relay_data = self.context.disable_relay_data();
            let destination_is_attached = ret
                .peer_manager_header()
                .is_some_and(|header| self.peers.has_direct_attached_peer(header.to_peer_id.get()));
            let drop_foreign_relay_data = disable_relay_data
                && is_relay_data_zc_packet(&ret)
                && !ingress.is_attached()
                && !destination_is_attached;
            let Err(ret) = try_handle_foreign_network_packet(
                ret,
                self.my_peer_id,
                &self.peers,
                &self.foreign_network_manager,
                self.stats_mgr.as_ref(),
                drop_foreign_relay_data,
            )
            .await
            else {
                continue;
            };

            self.handle_packet(ret, disable_relay_data, ingress).await;
        }
        panic!("done_peer_recv");
    }

    async fn handle_packet(
        &self,
        mut ret: ZCPacket,
        disable_relay_data: bool,
        ingress: PeerPacketIngress,
    ) {
        let buf_len = ret.batch_buf_len();
        let destination_is_attached = ret
            .peer_manager_header()
            .is_some_and(|header| self.peers.has_direct_attached_peer(header.to_peer_id.get()));
        let drop_relay_data = should_drop_relay_data(
            disable_relay_data,
            &ret,
            self.my_peer_id,
            ingress,
            destination_is_attached,
        );
        let Some(hdr) = ret.mut_peer_manager_header() else {
            tracing::warn!(?ret, "invalid packet, skip");
            return;
        };

        tracing::trace!(?hdr, "peer recv a packet...");
        let from_peer_id = hdr.from_peer_id.get();
        let to_peer_id = hdr.to_peer_id.get();
        let packet_type = hdr.packet_type;
        if to_peer_id != self.my_peer_id {
            if drop_relay_data {
                let ingress_connection = ingress.peer_connection();
                tracing::debug!(
                    ?from_peer_id,
                    ?to_peer_id,
                    packet_type,
                    ?ingress_connection,
                    "drop forwarded relay data while relay data is disabled"
                );
                return;
            }

            if hdr.forward_counter > 7 {
                tracing::warn!(?hdr, "forward counter exceed, drop packet");
                return;
            }

            if hdr.forward_counter > 2 && hdr.is_latency_first() {
                tracing::trace!(?hdr, "set_latency_first false because too many hop");
                hdr.set_latency_first(false);
            }

            hdr.forward_counter += 1;
            let forward_counter = hdr.forward_counter;
            let latency_first = hdr.is_latency_first();
            ret.for_each_packet_mut(|packet| {
                let header = packet.mut_peer_manager_header().unwrap();
                header.forward_counter = forward_counter;
                header.set_latency_first(latency_first);
            });

            if from_peer_id == self.my_peer_id {
                self.counters.compress_tx_bytes_before.add(buf_len as u64);

                if e2e_wire::is_protected_type(packet_type) {
                    let min_payload = if self.e2e.requires_protection(to_peer_id)
                        || self.e2e.active_session(to_peer_id).is_some()
                    {
                        self.e2e.compress_min_payload_bytes()
                    } else {
                        0
                    };
                    if let Err(error) =
                        try_compress_payload(self.compress_algo, min_payload, &mut ret).await
                    {
                        tracing::debug!(%error, ?to_peer_id, "compress failed on forwarded packet");
                    }
                }

                self.counters
                    .compress_tx_bytes_after
                    .add(ret.batch_buf_len() as u64);
                self.counters.self_tx_bytes.add(ret.batch_buf_len() as u64);
                self.counters.self_tx_packets.add(ret.batch_len() as u64);
            } else {
                match traffic_kind(packet_type) {
                    TrafficKind::Data => {
                        self.counters.forward_data_tx_bytes.add(buf_len as u64);
                        self.counters
                            .forward_data_tx_packets
                            .add(ret.batch_len() as u64);
                    }
                    TrafficKind::Control => {
                        self.counters.forward_control_tx_bytes.add(buf_len as u64);
                        self.counters
                            .forward_control_tx_packets
                            .add(ret.batch_len() as u64);
                    }
                }
            }

            tracing::trace!(?to_peer_id, my_peer_id = ?self.my_peer_id, "need forward");
            let tx_metrics = if from_peer_id == self.my_peer_id {
                Some(&self.traffic_metrics)
            } else {
                None
            };
            let ret = send_msg_internal(
                self.peers.as_ref(),
                &self.foreign_client,
                &self.relay_peer_map,
                tx_metrics,
                Some(&self.encryptor),
                Some(&self.e2e),
                ret,
                to_peer_id,
                true,
            )
            .await;
            if ret.is_err() {
                tracing::error!(?ret, ?to_peer_id, ?from_peer_id, "forward packet error");
            }
        } else {
            for packet in ret.into_batch() {
                self.handle_local_packet(packet, ingress).await;
            }
        }
    }

    async fn handle_local_packet(&self, mut ret: ZCPacket, ingress: PeerPacketIngress) {
        let buf_len = ret.buf_len();
        let header = ret.peer_manager_header().unwrap();
        let packet_type = header.packet_type;
        let from_peer_id = header.from_peer_id.get();
        let to_peer_id = header.to_peer_id.get();
        let protected = e2e_wire::is_protected_type(packet_type);
        // Attached local rings and self-loopback are trusted local channels;
        // they never carry E2E frames and are exempt from enforcement.
        let local_exempt = ingress.is_attached()
            || (from_peer_id == self.my_peer_id && to_peer_id == self.my_peer_id);
        let has_magic = has_e2e_suffix_magic(&ret);
        let must_e2e = !local_exempt && self.e2e.requires_protection(from_peer_id);
        if !local_exempt && protected {
            if has_magic {
                // A magic-suffixed protected packet is always handled by the
                // E2E path: never fall back to the legacy network-key branch,
                // even when the peer did not declare a requirement.
                if let Err(error) = self.e2e.open_inbound(from_peer_id, &mut ret) {
                    self.e2e.note_data_dropped(error.reason());
                    tracing::debug!(
                        from_peer_id,
                        reason = error.reason(),
                        "e2e packet rejected; dropping"
                    );
                    return;
                }
            } else if must_e2e {
                self.e2e.note_data_dropped("format");
                tracing::debug!(
                    from_peer_id,
                    "dropping legacy protected packet while e2e is required"
                );
                return;
            }
        }
        let e2e_handled = !local_exempt && protected && has_magic;
        if !e2e_handled && let Err(e) = self.encryptor.decrypt(&mut ret) {
            tracing::error!(?e, "decrypt failed");
            return;
        }

        self.counters.self_rx_bytes.add(buf_len as u64);
        self.counters.self_rx_packets.inc();
        self.traffic_metrics
            .record_rx(from_peer_id, packet_type, buf_len as u64)
            .await;
        self.counters.compress_rx_bytes_before.add(buf_len as u64);

        let compressor = DefaultCompressor {};
        if let Err(e) = compressor.decompress(&mut ret).await {
            tracing::error!(?e, "decompress failed");
            return;
        }

        self.counters
            .compress_rx_bytes_after
            .add(ret.buf_len() as u64);

        if !self.acl_filter.process_packet_with_acl(
            &ret,
            true,
            self.context.ipv4().map(|x| x.address()),
            |dst| self.context.is_ip_local_ipv6(&dst),
            self.route.as_ref(),
        ) {
            return;
        }

        tracing::trace!(?ret, "try_process_packet_from_peer");
        let pipelines = self.peer_packet_process_pipeline.load_full();
        process_peer_packet(&pipelines, ret).await;
    }
}

async fn process_peer_packet(pipelines: &[PeerPipelineEntry], packet: ZCPacket) {
    let mut first = Some((packet, pipelines.len()));
    // The ordinary single-packet path does not allocate this queue.
    let mut pending = Vec::new();
    'packets: while let Some((mut packet, next)) = first.take().or_else(|| pending.pop()) {
        for (index, pipeline) in pipelines[..next].iter().enumerate().rev() {
            let Some(filter) = pipeline.filter_if_active() else {
                continue;
            };
            match filter.try_process_packet_from_peer(packet).await {
                PeerPacketFilterResult::Consumed => continue 'packets,
                PeerPacketFilterResult::Pass(next) => packet = next,
                PeerPacketFilterResult::PassBatch(packets) => {
                    // Resume each packet after the filter that produced it.
                    pending.extend(packets.into_iter().rev().map(|packet| (packet, index)));
                    continue 'packets;
                }
            }
        }
        tracing::error!(?packet, "unhandled packet");
    }
}

pub(crate) fn is_relay_data_packet(packet_type: u8) -> bool {
    super::traffic_metrics::is_relay_data_packet_type(packet_type)
}

pub(crate) fn is_relay_data_zc_packet(packet: &ZCPacket) -> bool {
    let Some(hdr) = packet.peer_manager_header() else {
        return false;
    };

    if hdr.packet_type == PacketType::ForeignNetworkPacket as u8 {
        let inner_packet_type = packet.foreign_network_inner_packet_type();
        if inner_packet_type.is_none() {
            tracing::warn!(
                ?hdr,
                "foreign network packet has unparseable inner peer manager header"
            );
        }
        return inner_packet_type.is_none_or(is_relay_data_packet);
    }

    is_relay_data_packet(hdr.packet_type)
}

fn should_drop_relay_data(
    disable_relay_data: bool,
    packet: &ZCPacket,
    my_peer_id: PeerId,
    ingress: PeerPacketIngress,
    destination_is_attached: bool,
) -> bool {
    if !disable_relay_data || !is_relay_data_zc_packet(packet) {
        return false;
    }

    let is_forwarded = packet
        .peer_manager_header()
        .is_some_and(|header| header.to_peer_id.get() != my_peer_id);
    is_forwarded && !ingress.is_attached() && !destination_is_attached
}

pub(crate) async fn try_handle_foreign_network_packet(
    mut packet: ZCPacket,
    my_peer_id: PeerId,
    peer_map: &PeerMap,
    foreign_network_manager: &ForeignNetworkManager,
    stats_manager: &StatsManager,
    drop_relay_data: bool,
) -> Result<(), ZCPacket> {
    let pm_header = packet.peer_manager_header().unwrap();
    if pm_header.packet_type != PacketType::ForeignNetworkPacket as u8 {
        return Err(packet);
    }

    let from_peer_id = pm_header.from_peer_id.get();
    let to_peer_id = pm_header.to_peer_id.get();

    if drop_relay_data {
        tracing::debug!(
            ?from_peer_id,
            ?to_peer_id,
            inner_packet_type = ?packet.foreign_network_inner_packet_type(),
            "drop foreign network relay data while relay data is disabled"
        );
        return Ok(());
    }

    let foreign_hdr = packet.foreign_network_hdr().unwrap();
    let foreign_network_name = foreign_hdr.get_network_name(packet.payload());
    let foreign_peer_id = foreign_hdr.get_dst_peer_id();

    let foreign_network_my_peer_id =
        foreign_network_manager.get_network_peer_id(&foreign_network_name);

    let buf_len = packet.batch_buf_len();
    let packet_count = packet.batch_len() as u64;
    let label_set =
        LabelSet::new().with_label_type(LabelType::NetworkName(foreign_network_name.clone()));
    let add_counter = move |bytes_metric, packets_metric| {
        stats_manager
            .get_counter(bytes_metric, label_set.clone())
            .add(buf_len as u64);
        stats_manager
            .get_counter(packets_metric, label_set)
            .add(packet_count);
    };

    // NOTICE: the to peer id is modified by the src from foreign network my peer id to the origin my peer id
    if to_peer_id == my_peer_id {
        // packet sent from other peer to me, extract the inner packet and forward it
        add_counter(
            MetricName::TrafficBytesForeignForwardRx,
            MetricName::TrafficPacketsForeignForwardRx,
        );
        if let Err(e) = foreign_network_manager
            .forward_foreign_network_packet(
                &foreign_network_name,
                foreign_peer_id,
                packet.foreign_network_packet(),
            )
            .await
        {
            tracing::debug!(
                ?e,
                ?foreign_network_name,
                ?foreign_peer_id,
                "foreign network mgr send_msg_to_peer failed"
            );
        }
        Ok(())
    } else if Some(from_peer_id) == foreign_network_my_peer_id {
        // to_peer_id is my peer id for the foreign network, need to convert to the origin my_peer_id of dst
        let Some(to_peer_id) = peer_map
            .get_origin_my_peer_id(&foreign_network_name, to_peer_id)
            .await
        else {
            tracing::debug!(
                ?foreign_network_name,
                ?to_peer_id,
                "cannot find origin my peer id for foreign network."
            );
            return Err(packet);
        };

        add_counter(
            MetricName::TrafficBytesForeignForwardTx,
            MetricName::TrafficPacketsForeignForwardTx,
        );

        // modify the to_peer id from foreign network my peer id to the origin my peer id
        packet.for_each_packet_mut(|packet| {
            packet
                .mut_peer_manager_header()
                .unwrap()
                .to_peer_id
                .set(to_peer_id);
        });

        // packet is generated from foreign network mgr and should be forward to other peer
        if let Err(e) = peer_map
            .send_msg(packet, to_peer_id, NextHopPolicy::LeastHop)
            .await
        {
            tracing::debug!(
                ?e,
                ?to_peer_id,
                "send_msg_directly failed when forward local generated foreign network packet"
            );
        }
        Ok(())
    } else {
        // target is not me, forward it. try get origin peer id
        add_counter(
            MetricName::TrafficBytesForeignForwardForwarded,
            MetricName::TrafficPacketsForeignForwardForwarded,
        );
        Err(packet)
    }
}

struct PeerManagerRouteInterface {
    my_peer_id: PeerId,
    peers: Weak<PeerMap>,
    foreign_network_client: Weak<ForeignNetworkClient>,
    foreign_network_manager: Weak<ForeignNetworkManager>,
}

#[async_trait::async_trait]
impl RouteInterface for PeerManagerRouteInterface {
    async fn list_peers(&self) -> Vec<PeerId> {
        let Some(foreign_client) = self.foreign_network_client.upgrade() else {
            return vec![];
        };

        let Some(peer_map) = self.peers.upgrade() else {
            return vec![];
        };

        let mut peers = foreign_client.list_public_peers().await;
        peers.extend(peer_map.list_peers_with_conn().await);
        peers
    }

    fn my_peer_id(&self) -> PeerId {
        self.my_peer_id
    }

    async fn close_peer(&self, peer_id: PeerId) {
        if let Some(peer_map) = self.peers.upgrade() {
            let _ = peer_map.close_peer(peer_id).await;
        }

        if let Some(foreign_client) = self.foreign_network_client.upgrade() {
            let _ = foreign_client.get_peer_map().close_peer(peer_id).await;
        }
    }

    async fn list_foreign_networks(&self) -> ForeignNetworkRouteInfoMap {
        let ret = ForeignNetworkRouteInfoMap::new();
        let Some(foreign_network_manager) = self.foreign_network_manager.upgrade() else {
            return ret;
        };

        let networks = foreign_network_manager
            .list_foreign_network_route_infos()
            .await;
        for info in networks {
            if info.peer_ids.is_empty() {
                continue;
            }

            let last_update = foreign_network_manager
                .get_foreign_network_last_update(&info.network_name)
                .unwrap_or(SystemTime::now());
            ret.insert(
                ForeignNetworkRouteInfoKey {
                    peer_id: self.my_peer_id,
                    network_name: info.network_name,
                },
                ForeignNetworkRouteInfoEntry {
                    foreign_peer_ids: info.peer_ids,
                    last_update: Some(last_update.into()),
                    version: 0,
                    network_secret_digest: info.network_secret_digest,
                    my_peer_id_for_this_network: info.my_peer_id_for_this_network,
                },
            );
        }
        ret
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_msg_internal(
    peers: &PeerMap,
    foreign_network_client: &Arc<ForeignNetworkClient>,
    relay_peer_map: &Arc<RelayPeerMap>,
    direct_tx_metrics: Option<&Arc<TrafficMetricRecorder>>,
    encryptor: Option<&Arc<dyn Encryptor>>,
    e2e: Option<&E2eSessionManager>,
    msg: ZCPacket,
    dst_peer_id: PeerId,
    // Whether the message may fall back to relay when no direct path exists.
    fallback: bool,
) -> Result<(), Error> {
    let Some(msg) = prepare_outbound_packet(msg, dst_peer_id, encryptor, e2e) else {
        return Ok(());
    };
    let policy = get_next_hop_policy(msg.peer_manager_header().unwrap().is_latency_first());
    let is_latency_first = msg.peer_manager_header().unwrap().is_latency_first();
    let packet_type = msg.peer_manager_header().unwrap().packet_type;
    let msg_len = msg.batch_buf_len() as u64;
    let packet_count = msg.batch_len() as u64;
    let latency_first_gateway = if is_latency_first {
        peers
            .get_gateway_peer_id(dst_peer_id, policy.clone())
            .await
            .filter(|gateway| *gateway != dst_peer_id)
    } else {
        None
    };
    let send_result = async {
        if let Some(gateway) = latency_first_gateway
            && (peers.has_peer(gateway) || foreign_network_client.has_next_hop(gateway))
        {
            return relay_peer_map.send_msg(msg, dst_peer_id, policy).await;
        }
        let msg = if let Some(peer) = peers.get_peer_by_id(dst_peer_id) {
            match peer.try_send_msg(msg).await? {
                None => return Ok(()),
                Some(_) if !fallback => {
                    return Err(Error::PeerNoConnectionError(dst_peer_id));
                }
                Some(msg) => msg,
            }
        } else {
            msg
        };
        if peers.is_self(dst_peer_id) {
            peers.send_msg_directly(msg, dst_peer_id).await
        } else if foreign_network_client.has_next_hop(dst_peer_id) {
            foreign_network_client.send_msg(msg, dst_peer_id).await
        } else if let Some(gateway) = peers.get_gateway_peer_id(dst_peer_id, policy.clone()).await {
            if peers.has_peer(gateway) || foreign_network_client.has_next_hop(gateway) {
                relay_peer_map.send_msg(msg, dst_peer_id, policy).await
            } else {
                tracing::warn!(
                    ?gateway,
                    ?dst_peer_id,
                    "cannot send msg to peer through gateway"
                );
                Err(Error::RouteError(None))
            }
        } else if foreign_network_client.has_next_hop(dst_peer_id) {
            // check foreign network again. so in happy path we can avoid extra check
            foreign_network_client.send_msg(msg, dst_peer_id).await
        } else {
            tracing::debug!(?dst_peer_id, "no gateway for peer");
            Err(Error::RouteError(None))
        }
    }
    .await;

    if send_result.is_ok()
        && let Some(metrics) = direct_tx_metrics
    {
        metrics
            .record_tx_batch(dst_peer_id, packet_type, msg_len, packet_count)
            .await;
    }

    send_result
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    use dashmap::DashMap;
    use quanta::Instant;

    use super::*;
    use crate::{
        config::runtime::CoreRuntimeConfig,
        config::{CoreConfig, IpPrefix, NetworkIdentity, NodeConfig, ProxyNetworkConfig},
        host::packet::{HostPacketReceiver, HostPacketSender, host_packet_channel},
        peers::context::{PeerContext, PeerEvent},
        peers::route::RouteInterfaceBox,
        proto::common::{PeerFeatureFlag, StunInfo},
        proto::peer_rpc::RoutePeerInfo,
    };

    impl PeerManagerCore {
        pub(crate) fn new_portable_for_test(
            config: PortablePeerManagerConfig,
            nic_channel: HostPacketSender,
        ) -> anyhow::Result<Self> {
            let runtime_config = CoreRuntimeConfigStore::new(
                CoreRuntimeConfig::default(),
                Arc::new(config.snapshot.clone()),
            );
            let public_ipv6_runtime =
                CorePublicIpv6Runtime::new(runtime_config.clone(), Arc::new(()), Arc::new(()));
            let stun_info_source = Arc::new(RuntimeConfigStunInfoSource(runtime_config.clone()));
            Self::new(
                config,
                runtime_config,
                stun_info_source,
                nic_channel,
                public_ipv6_runtime,
                Arc::new(()),
                None,
                Arc::new(()),
            )
        }
    }

    #[tokio::test]
    async fn packet_batches_resume_at_next_filter_in_order() {
        struct Filter {
            stage: u8,
            seen: Arc<std::sync::Mutex<Vec<(u8, u8)>>>,
        }
        #[async_trait::async_trait]
        impl PeerPacketFilter for Filter {
            async fn try_process_packet_from_peer(
                &self,
                packet: ZCPacket,
            ) -> PeerPacketFilterResult {
                self.seen
                    .lock()
                    .unwrap()
                    .push((self.stage, packet.payload()[0]));
                match self.stage {
                    0 => PeerPacketFilterResult::Consumed,
                    1 | 2 => {
                        let mut extra = packet.clone();
                        extra.mut_payload()[0] += if self.stage == 1 { 10 } else { 1 };
                        PeerPacketFilterResult::PassBatch(vec![packet, extra])
                    }
                    _ => PeerPacketFilterResult::Pass(packet),
                }
            }
        }
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let pipelines = (0..4)
            .map(|stage| {
                permanent_peer_pipeline_entry(Box::new(Filter {
                    stage,
                    seen: seen.clone(),
                }))
            })
            .collect::<Vec<_>>();
        process_peer_packet(&pipelines, ZCPacket::new_with_payload(&[0])).await;
        assert_eq!(
            *seen.lock().unwrap(),
            vec![
                (3, 0),
                (2, 0),
                (1, 0),
                (0, 0),
                (0, 10),
                (1, 1),
                (0, 1),
                (0, 11),
            ]
        );
    }

    struct RuntimeConfigStunInfoSource(CoreRuntimeConfigStore);

    impl PeerStunInfoSource for RuntimeConfigStunInfoSource {
        fn stun_info(&self) -> StunInfo {
            self.0.snapshot().peer.runtime.stun_info.clone()
        }
    }

    struct SameNetworkContext {
        contains_every_address: bool,
    }

    impl PeerContext for SameNetworkContext {
        fn network_identity(&self) -> NetworkIdentity {
            NetworkIdentity {
                network_name: "test".to_string(),
                network_secret: None,
                network_secret_digest: None,
            }
        }

        fn is_ip_in_same_network(&self, ip: &IpAddr) -> bool {
            self.contains_every_address
                || matches!(ip, IpAddr::V4(ip) if ip.octets()[0..2] == [10, 144])
        }
    }

    #[derive(Default)]
    struct CountingPeerEventSink(AtomicUsize);

    impl crate::events::CoreEventSink for CountingPeerEventSink {
        fn emit(&self, _event: crate::events::CoreEvent) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    struct DropCountingNicFilter(Arc<AtomicUsize>);

    impl Drop for DropCountingNicFilter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[async_trait::async_trait]
    impl super::super::NicPacketFilter for DropCountingNicFilter {
        async fn try_process_packet_from_nic(&self, data: ZCPacket) -> Option<ZCPacket> {
            Some(data)
        }
    }

    #[tokio::test]
    async fn full_host_packet_queue_does_not_block_peer_packet_processing() {
        let (nic_channel, mut nic_receiver) = mpsc::channel(1);
        nic_channel
            .send(HostPacket::copy_from_payload(b"queued"))
            .await
            .unwrap();
        let processor = NicPacketProcessor { nic_channel };
        let mut packet = ZCPacket::new_with_payload(b"next");
        packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);

        let result = tokio::time::timeout(
            Duration::from_millis(100),
            processor.try_process_packet_from_peer(packet),
        )
        .await;

        assert!(result.is_ok(), "a full host queue blocked the peer router");
        assert!(matches!(result.unwrap(), PeerPacketFilterResult::Consumed));
        assert_eq!(nic_receiver.try_recv().unwrap().payload(), b"queued");
    }

    #[test]
    fn managed_nic_pipeline_removal_preserves_in_flight_snapshot() {
        let drops = Arc::new(AtomicUsize::new(0));
        let pipeline = Arc::new(ArcSwap::from_pointee(Vec::new()));
        let (entry, registration) =
            managed_nic_pipeline_entry(Box::new(DropCountingNicFilter(drops.clone())), &pipeline);
        append_nic_pipeline(&pipeline, entry);
        let reader = pipeline.load_full();

        registration.close();

        assert!(pipeline.load().is_empty());
        assert_eq!(drops.load(Ordering::Relaxed), 0);

        drop(reader);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn managed_pipeline_guard_releases_filter_without_a_runtime() {
        let drops = Arc::new(AtomicUsize::new(0));
        let pipeline = Arc::new(ArcSwap::from_pointee(Vec::new()));
        let (entry, registration) =
            managed_nic_pipeline_entry(Box::new(DropCountingNicFilter(drops.clone())), &pipeline);
        append_nic_pipeline(&pipeline, entry);

        drop(registration);

        assert!(pipeline.load().is_empty());
        assert_eq!(drops.load(Ordering::Relaxed), 1);
    }

    fn portable_runtime_config(network_name: &str) -> PeerRuntimeConfig {
        PeerRuntimeConfig {
            core: CoreConfig {
                node: NodeConfig {
                    peer_id: None,
                    network_name: network_name.to_owned(),
                    ..Default::default()
                },
                ..Default::default()
            },
            network_identity: NetworkIdentity {
                network_name: network_name.to_owned(),
                network_secret: Some("secret".to_owned()),
                network_secret_digest: None,
            },
            stun_info: StunInfo::default(),
            feature_flags: PeerFeatureFlag::default(),
            host_routing: HostRoutingPolicy::default(),
        }
    }

    fn build_portable_for_test(runtime: PeerRuntimeConfig) -> anyhow::Result<PeerManagerCore> {
        build_portable_config_for_test(PortablePeerManagerConfig::new(runtime))
    }

    fn build_portable_config_for_test(
        config: PortablePeerManagerConfig,
    ) -> anyhow::Result<PeerManagerCore> {
        let (packet_tx, _packet_rx) = host_packet_channel();
        PeerManagerCore::new_portable_for_test(config, packet_tx)
    }

    #[tokio::test]
    async fn portable_peer_manager_builds_and_stops_from_normalized_config() {
        let runtime = portable_runtime_config("portable-net");
        let core = build_portable_for_test(runtime).unwrap();

        assert_eq!(core.context.network_name(), "portable-net");
        assert_ne!(core.context.instance_id(), uuid::Uuid::nil());
        assert_eq!(core.data_compress_algo, CompressorAlgo::None);
        assert!(core.list_foreign_network_infos().await.is_empty());

        core.run().await.unwrap();
        let route = core.route_algo_inst.ospf_route().unwrap();
        assert!(route.task_count() > 0);
        assert!(!core.stats_manager().cleanup_task_is_stopped());
        assert!(!core.acl_filter.cleanup_task_is_stopped());
        core.clear_resources().await;
        assert_eq!(route.task_count(), 0);
        assert!(core.stats_manager().cleanup_task_is_stopped());
        assert!(core.acl_filter.cleanup_task_is_stopped());
        assert!(core.foreign_network_manager.is_stopped_for_test().await);
        assert!(
            !core
                .foreign_network_manager
                .admission_is_open_for_test()
                .await
        );
    }
    #[tokio::test]
    async fn runtime_updates_retain_manager_owned_peer_identity() {
        let core = build_portable_for_test(portable_runtime_config("portable-net")).unwrap();
        let current = core.runtime_config.snapshot();
        let expected_peer_id = core.my_peer_id();
        let expected_instance_id = current.peer.runtime.core.node.instance_id;
        let mut next = current.as_ref().clone();
        let next_peer = Arc::make_mut(&mut next.peer);
        next_peer.runtime.core.node.peer_id = Some(expected_peer_id.wrapping_add(1));
        next_peer.runtime.core.node.instance_id = Some([1; 16]);
        let submitted = next.peer.clone();

        let published = core.update_runtime_config(next).await.unwrap();

        assert_eq!(
            published.peer.runtime.core.node.peer_id,
            Some(expected_peer_id)
        );
        assert_eq!(
            published.peer.runtime.core.node.instance_id,
            expected_instance_id
        );
        assert_eq!(
            submitted.runtime.core.node.peer_id,
            Some(expected_peer_id.wrapping_add(1))
        );
        assert_eq!(submitted.runtime.core.node.instance_id, Some([1; 16]));
        core.clear_resources().await;
    }

    #[cfg(not(feature = "zstd"))]
    #[tokio::test]
    async fn portable_peer_manager_rejects_requested_unavailable_zstd() {
        let mut config = PortablePeerManagerConfig::new(portable_runtime_config("portable-net"));
        config.snapshot.flags.data_compress_algo =
            crate::proto::common::CompressionAlgoPb::Zstd.into();

        let error = build_portable_config_for_test(config).err().unwrap();

        assert_eq!(
            error.to_string(),
            "compression algorithm is unavailable in this build: ZstdDefault"
        );
    }

    #[cfg(not(any(
        feature = "aes-gcm",
        feature = "openssl-crypto",
        feature = "ring-crypto"
    )))]
    #[tokio::test]
    async fn portable_peer_manager_rejects_requested_unavailable_aes() {
        let mut config = PortablePeerManagerConfig::new(portable_runtime_config("portable-net"));
        config.snapshot.flags.enable_encryption = true;
        config.snapshot.flags.encryption_algorithm = "aes-gcm".to_owned();

        let error = build_portable_config_for_test(config).err().unwrap();

        assert_eq!(
            error.to_string(),
            "encryption algorithm is unavailable in this build: aes-gcm"
        );
    }

    #[tokio::test]
    async fn portable_peer_manager_rejects_unknown_encryption_algorithm() {
        let mut config = PortablePeerManagerConfig::new(portable_runtime_config("portable-net"));
        config.snapshot.flags.enable_encryption = true;
        config.snapshot.flags.encryption_algorithm = "rot13".to_owned();

        let error = build_portable_config_for_test(config).err().unwrap();

        assert_eq!(error.to_string(), "invalid encryption algorithm: rot13");
    }

    #[tokio::test]
    async fn unknown_ipv6_has_no_peer_destination() {
        let core = build_portable_for_test(portable_runtime_config("ipv6-net")).unwrap();
        let unknown = "fd00::2".parse().unwrap();

        let (peers, is_self) = core.get_msg_dst_peer_ipv6(&unknown).await;

        assert!(peers.is_empty());
        assert!(!is_self);
    }

    #[cfg(feature = "aes-gcm")]
    #[tokio::test]
    async fn proxy_ip_responses_get_flow_keys_without_classifying_fragments_or_wrapped_data() {
        struct CaptureProxyPackets(mpsc::UnboundedSender<ZCPacket>);

        #[async_trait::async_trait]
        impl PeerPacketFilter for CaptureProxyPackets {
            async fn try_process_packet_from_peer(
                &self,
                packet: ZCPacket,
            ) -> PeerPacketFilterResult {
                let packet_type = packet.peer_manager_header().unwrap().packet_type;
                if [
                    PacketType::Data,
                    PacketType::KcpSrc,
                    PacketType::KcpDst,
                    PacketType::QuicSrc,
                    PacketType::QuicDst,
                ]
                .iter()
                .any(|kind| *kind as u8 == packet_type)
                {
                    self.0.send(packet).unwrap();
                    PeerPacketFilterResult::Consumed
                } else {
                    PeerPacketFilterResult::Pass(packet)
                }
            }
        }

        let mut config = PortablePeerManagerConfig::new(portable_runtime_config("proxy-flow-key"));
        config.snapshot.flags.enable_encryption = true;
        config.snapshot.flags.encryption_algorithm = "aes-gcm".to_owned();
        let core = build_portable_config_for_test(config).unwrap();
        core.run().await.unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        core.add_packet_process_pipeline(Box::new(CaptureProxyPackets(tx)))
            .await;

        let expected = crate::packet::FlowKey {
            src: ([10, 0, 0, 1], 1234).into(),
            dst: ([10, 0, 0, 2], 5000).into(),
            protocol: 17,
        };
        for (packet_type, fragment_flags, key) in [
            (PacketType::Data, 0u16, Some(expected)),
            (PacketType::Data, 0x2000, None),
            (PacketType::Data, 1, None),
            (PacketType::KcpSrc, 0, None),
            (PacketType::KcpDst, 0, None),
            (PacketType::QuicSrc, 0, None),
            (PacketType::QuicDst, 0, None),
        ] {
            // Wrapped payloads deliberately resemble IP to check the packet-type guard.
            let mut bytes = vec![0u8; 28];
            bytes[0] = 0x45;
            bytes[2..4].copy_from_slice(&28u16.to_be_bytes());
            bytes[6..8].copy_from_slice(&fragment_flags.to_be_bytes());
            bytes[8] = 64;
            bytes[9] = 17;
            bytes[12..16].copy_from_slice(&[10, 0, 0, 1]);
            bytes[20..22].copy_from_slice(&1234u16.to_be_bytes());
            bytes[22..24].copy_from_slice(&5000u16.to_be_bytes());
            bytes[24..26].copy_from_slice(&8u16.to_be_bytes());
            set_packet_destination(&mut bytes, expected.dst.ip());
            let mut packet = ZCPacket::new_with_payload(&bytes);
            packet.fill_peer_manager_hdr(core.my_peer_id(), core.my_peer_id(), packet_type as u8);
            packet.mut_peer_manager_header().unwrap().set_no_proxy(true);
            assert!(packet.flow_hash.is_none());
            core.send_msg_for_proxy(packet, core.my_peer_id())
                .await
                .unwrap();
            let received = tokio::time::timeout(Duration::from_secs(1), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                received.flow_hash,
                key.map(Into::into),
                "{packet_type:?}/{fragment_flags}"
            );
            assert_eq!(received.payload(), bytes);
        }
        core.clear_resources().await;
    }

    fn set_packet_destination(packet: &mut [u8], destination: IpAddr) {
        match destination {
            IpAddr::V4(destination) => {
                assert_eq!(packet[0] >> 4, 4);
                packet[16..20].copy_from_slice(&destination.octets());
                packet[10..12].fill(0);
                let mut checksum: u32 = packet[..20]
                    .chunks_exact(2)
                    .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
                    .sum();
                while checksum >> 16 != 0 {
                    checksum = (checksum & 0xffff) + (checksum >> 16);
                }
                packet[10..12].copy_from_slice(&(!(checksum as u16)).to_be_bytes());
            }
            IpAddr::V6(destination) => {
                assert_eq!(packet[0] >> 4, 6);
                packet[24..40].copy_from_slice(&destination.octets());
            }
        }
    }

    struct DestinationRewriteNicFilter(IpAddr);

    #[async_trait::async_trait]
    impl super::super::NicPacketFilter for DestinationRewriteNicFilter {
        async fn try_process_packet_from_nic(&self, mut packet: ZCPacket) -> Option<ZCPacket> {
            // Leave to_peer_id unset: the router must use the rewritten IP header.
            assert_eq!(packet.peer_manager_header().unwrap().to_peer_id.get(), 0);
            set_packet_destination(packet.mut_payload(), self.0);
            Some(packet)
        }
    }

    async fn check_nic_filter_destination_routing(addresses: [IpAddr; 4]) {
        let [source, original, rewritten, unrouted] = addresses;
        let mut peers = Vec::new();
        let mut receivers = Vec::new();
        for address in [source, original, rewritten] {
            let mut runtime = portable_runtime_config("nic-filter-routing");
            if address.is_ipv4() {
                runtime.core.routes.ipv4 = Some(IpPrefix::new(address, 24).unwrap());
            } else {
                runtime.core.routes.ipv6 = Some(IpPrefix::new(address, 64).unwrap());
            }
            let (sender, receiver) = host_packet_channel();
            let mut config = PortablePeerManagerConfig::new(runtime);
            if address.is_ipv6() {
                // Portable fixtures bypass TOML flag resolution; match the
                // production default of enable_ipv6 = true.
                config.snapshot.flags.enable_ipv6 = true;
            }
            let peer = PeerManagerCore::new_portable_for_test(config, sender).unwrap();
            peer.run().await.unwrap();
            peers.push(peer);
            receivers.push(receiver);
        }
        let sender = &peers[0];
        for peer in &peers[1..] {
            let (client, server) = crate::tunnel::ring::create_ring_tunnel_pair();
            let (client_result, server_result) = tokio::join!(
                sender.add_client_tunnel(client),
                peer.add_tunnel_as_server(server),
            );
            client_result.unwrap();
            server_result.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if sender.get_msg_dst_peer(&original).await == (vec![peers[1].my_peer_id()], false)
                    && sender.get_msg_dst_peer(&rewritten).await
                        == (vec![peers[2].my_peer_id()], false)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("both destination routes must be ready before sending");
        assert_eq!(
            sender.get_msg_dst_peer(&unrouted).await,
            (Vec::new(), false)
        );
        sender
            .add_nic_packet_process_pipeline(Box::new(DestinationRewriteNicFilter(rewritten)))
            .await;

        // Exercise both misdelivery to an existing peer and silent loss for an
        // address with no route. Send once per case, without retrying data packets.
        for destination in [original, unrouted] {
            let mut payload = match source {
                IpAddr::V4(source) => {
                    let mut payload = vec![0u8; 20];
                    payload[0] = 0x45;
                    payload[2..4].copy_from_slice(&20u16.to_be_bytes());
                    payload[8] = 64;
                    payload[9] = 253; // Experimental protocol; no transport header.
                    payload[12..16].copy_from_slice(&source.octets());
                    payload
                }
                IpAddr::V6(source) => {
                    let mut payload = vec![0u8; 40];
                    payload[0] = 0x60;
                    payload[6] = 59; // No next header.
                    payload[7] = 64;
                    payload[8..24].copy_from_slice(&source.octets());
                    payload
                }
            };
            set_packet_destination(&mut payload, destination);
            sender
                .send_msg_by_ip(ZCPacket::new_with_payload(&payload), destination, false)
                .await
                .unwrap();

            let packet = tokio::time::timeout(Duration::from_secs(5), receivers[2].recv())
                .await
                .expect("rewritten destination peer did not receive the packet")
                .unwrap()
                .into_core_packet();
            set_packet_destination(&mut payload, rewritten);
            assert_eq!(packet.payload(), payload);
            let header = packet.peer_manager_header().unwrap();
            assert_eq!(header.from_peer_id.get(), sender.my_peer_id());
            assert_eq!(header.to_peer_id.get(), peers[2].my_peer_id());
            assert!(
                tokio::time::timeout(Duration::from_millis(100), receivers[1].recv())
                    .await
                    .is_err(),
                "packet reached the old destination"
            );
        }

        for peer in &peers {
            peer.clear_resources().await;
        }
    }

    #[tokio::test]
    async fn nic_filter_rewritten_ipv4_destination_controls_routing() {
        check_nic_filter_destination_routing([
            "10.82.0.1".parse().unwrap(),
            "10.82.0.2".parse().unwrap(),
            "10.82.0.3".parse().unwrap(),
            "10.82.0.99".parse().unwrap(),
        ])
        .await;
    }

    #[tokio::test]
    async fn nic_filter_rewritten_ipv6_destination_controls_routing() {
        check_nic_filter_destination_routing([
            "fd00::1".parse().unwrap(),
            "fd00::2".parse().unwrap(),
            "fd00::3".parse().unwrap(),
            "fd00::99".parse().unwrap(),
        ])
        .await;
    }

    #[tokio::test]
    async fn nic_filter_routes_remote_ipv6_subnet_last_address_as_unicast() {
        check_nic_filter_destination_routing([
            "fd00:1::1".parse().unwrap(),
            "fd00:1::2".parse().unwrap(),
            "fd00:2::ffff:ffff:ffff:ffff".parse().unwrap(),
            "fd00:1::99".parse().unwrap(),
        ])
        .await;
    }

    #[tokio::test]
    async fn foreign_network_stop_waits_for_inflight_admission() {
        let core = build_portable_for_test(portable_runtime_config("portable-net")).unwrap();
        let manager = core.foreign_network_manager.clone();
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let admission_manager = manager.clone();
        let admission_entered = entered.clone();
        let admission_release = release.clone();
        let admission = tokio::spawn(async move {
            admission_manager
                .hold_admission_for_test(admission_entered, admission_release)
                .await
        });
        entered.notified().await;

        let stop_manager = manager.clone();
        let stop = tokio::spawn(async move { stop_manager.stop().await });
        tokio::task::yield_now().await;
        assert!(!stop.is_finished());

        release.notify_waiters();
        admission.await.unwrap().unwrap();
        stop.await.unwrap();
        assert!(manager.is_stopped_for_test().await);
        assert!(!manager.admission_is_open_for_test().await);

        core.clear_resources().await;
    }

    #[tokio::test]
    async fn portable_peer_manager_uses_host_context_adapters() {
        let config = PortablePeerManagerConfig::new(portable_runtime_config("portable-net"));
        let runtime_config = CoreRuntimeConfigStore::new(
            CoreRuntimeConfig::default(),
            Arc::new(config.snapshot.clone()),
        );
        let public_ipv6_runtime =
            CorePublicIpv6Runtime::new(runtime_config.clone(), Arc::new(()), Arc::new(()));
        let events = Arc::new(CountingPeerEventSink::default());
        let (packet_tx, _packet_rx) = host_packet_channel();

        let core = PeerManagerCore::new(
            config,
            runtime_config,
            Arc::new(()),
            packet_tx,
            public_ipv6_runtime,
            events.clone(),
            None,
            Arc::new(()),
        )
        .unwrap();

        core.context.issue_event(PeerEvent::PeerAdded(99));
        assert_eq!(events.0.load(Ordering::Relaxed), 1);
        core.clear_resources().await;
    }

    #[tokio::test]
    async fn portable_peer_assembly_preserves_submitted_acl_groups() {
        let mut config = PortablePeerManagerConfig::new(portable_runtime_config("portable-net"));
        let acl = crate::proto::acl::Acl {
            acl_v1: Some(crate::proto::acl::AclV1 {
                chains: Vec::new(),
                group: Some(crate::proto::acl::GroupInfo {
                    declares: vec![crate::proto::acl::GroupIdentity {
                        group_name: "ops".to_owned(),
                        group_secret: "ops-secret".to_owned(),
                    }],
                    members: vec!["ops".to_owned()],
                }),
            }),
        };
        config.snapshot.set_acl_groups(Some(&acl));
        let (packet_tx, _packet_rx) = host_packet_channel();

        let core = PeerManagerCore::new_portable_for_test(config, packet_tx).unwrap();

        let groups = core.context.peer_groups(86);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].group_name, "ops");
        assert!(groups[0].verify("ops-secret", 86));
        assert_eq!(core.context.acl_group_declarations()[0].group_name, "ops");
        core.clear_resources().await;
    }

    #[tokio::test]
    async fn node_snapshot_exposes_normalized_runtime_state() {
        let instance_id = uuid::Uuid::from_u128(0x00112233445566778899aabbccddeeff);
        let mut runtime = portable_runtime_config("portable-net");
        runtime.core.node.instance_id = Some(*instance_id.as_bytes());
        runtime.core.node.hostname = Some("portable-node".to_owned());
        runtime.core.routes.ipv4 = Some(IpPrefix::new("10.20.0.91".parse().unwrap(), 16).unwrap());
        runtime.core.routes.proxy_networks = vec![ProxyNetworkConfig {
            real: IpPrefix::new("10.40.0.0".parse().unwrap(), 16).unwrap(),
            mapped: Some(IpPrefix::new("10.50.0.0".parse().unwrap(), 16).unwrap()),
        }];
        runtime.stun_info.public_ip = vec!["192.0.2.91".to_owned()];
        let core = build_portable_for_test(runtime).unwrap();
        let listener = Url::parse("tcp://0.0.0.0:11010").unwrap();

        let snapshot = core.node_snapshot(vec![listener.clone()]).await;

        assert_eq!(snapshot.peer_id, core.my_peer_id());
        assert_eq!(snapshot.instance_id, instance_id);
        assert_eq!(snapshot.hostname, "portable-node");
        assert_eq!(snapshot.ipv4_addr, Some("10.20.0.91/16".parse().unwrap()));
        assert_eq!(snapshot.proxy_networks.len(), 1);
        assert_eq!(snapshot.listeners, vec![listener]);
        assert_eq!(snapshot.stun_info.public_ip, vec!["192.0.2.91"]);
        assert_eq!(snapshot.version, env!("CARGO_PKG_VERSION"));
        assert!(snapshot.public_ipv6_addr.is_none());
        assert!(snapshot.ipv6_public_addr_prefix.is_none());

        let dns_identity = core.dns_route_identity();
        assert_eq!(
            dns_identity,
            (
                "portable-node".to_owned(),
                Some("10.20.0.91/16".parse::<cidr::Ipv4Inet>().unwrap().into()),
            )
        );
    }

    #[tokio::test]
    async fn ipv4_broadcast_uses_local_subnet() {
        for (prefix, dst, expected) in [
            (Some(24), "10.126.126.255", true),
            (Some(24), "203.0.113.255", false),
            (Some(16), "203.0.255.255", false),
            (Some(31), "10.126.126.11", false),
            (Some(32), "10.126.126.10", false),
            (None, "10.126.126.255", false),
            (None, "255.255.255.255", true),
            (None, "224.0.0.1", true),
        ] {
            let mut runtime = portable_runtime_config("portable-net");
            runtime.core.routes.ipv4 =
                prefix.map(|len| IpPrefix::new("10.126.126.10".parse().unwrap(), len).unwrap());
            let core = build_portable_for_test(runtime).unwrap();
            assert_eq!(
                core.outbound_packet_router
                    .is_all_peers_broadcast_ipv4(&dst.parse().unwrap()),
                expected,
                "prefix {prefix:?}, destination {dst}",
            );
        }
    }

    #[tokio::test]
    async fn ipv6_broadcast_uses_local_subnet() {
        for (prefix, dst, expected) in [
            (Some(64), "fd00:1::ffff:ffff:ffff:ffff", true),
            (Some(64), "fd00:2::ffff:ffff:ffff:ffff", false),
            (Some(126), "fd00:1::3", true),
            (Some(127), "fd00:1::1", false),
            (Some(128), "fd00:1::1", false),
            (Some(128), "fd00:1::2", false),
            (None, "fd00:1::ffff:ffff:ffff:ffff", false),
            (None, "ff02::1", true),
        ] {
            let mut runtime = portable_runtime_config("portable-net");
            runtime.core.routes.ipv6 =
                prefix.map(|len| IpPrefix::new("fd00:1::1".parse().unwrap(), len).unwrap());
            let core = build_portable_for_test(runtime).unwrap();
            assert_eq!(
                core.outbound_packet_router
                    .is_all_peers_broadcast_ipv6(&dst.parse().unwrap()),
                expected,
                "prefix {prefix:?}, destination {dst}",
            );
        }
    }

    struct Ipv6BroadcastRoute;

    #[async_trait::async_trait]
    impl Route for Ipv6BroadcastRoute {
        async fn open(&self, _interface: RouteInterfaceBox) -> Result<u8, ()> {
            Ok(0)
        }

        async fn close(&self) {}

        async fn get_next_hop(&self, _peer_id: PeerId) -> Option<PeerId> {
            None
        }

        async fn list_routes(&self) -> Vec<CoreRoute> {
            vec![CoreRoute {
                peer_id: 2,
                ..Default::default()
            }]
        }

        async fn list_proxy_cidrs(&self) -> std::collections::BTreeSet<cidr::Ipv4Cidr> {
            std::collections::BTreeSet::new()
        }

        async fn list_proxy_cidrs_v6(&self) -> std::collections::BTreeSet<cidr::Ipv6Cidr> {
            std::collections::BTreeSet::new()
        }

        async fn get_peer_info(&self, _peer_id: PeerId) -> Option<RoutePeerInfo> {
            None
        }

        async fn get_peer_info_last_update_time(&self) -> quanta::Instant {
            quanta::Instant::now()
        }

        fn get_peer_groups(&self, _peer_id: PeerId) -> Arc<Vec<String>> {
            Arc::new(Vec::new())
        }
    }

    #[tokio::test]
    async fn ipv6_routing_respects_enable_ipv6_flag() {
        let mut runtime = portable_runtime_config("portable-net");
        runtime.core.routes.ipv6 = Some(IpPrefix::new("fd00:1::1".parse().unwrap(), 64).unwrap());
        let mut enabled_config = PortablePeerManagerConfig::new(runtime);
        enabled_config.snapshot.flags.enable_ipv6 = true;
        let enabled = build_portable_config_for_test(enabled_config).unwrap();
        enabled.peers.add_route(Arc::new(Ipv6BroadcastRoute)).await;
        assert_eq!(
            enabled
                .get_msg_dst_peer_ipv6(&"fd00:1::ffff:ffff:ffff:ffff".parse().unwrap())
                .await,
            (vec![2], false)
        );

        let mut config = PortablePeerManagerConfig::new(portable_runtime_config("portable-net"));
        config.snapshot.flags.enable_ipv6 = false;
        let disabled = build_portable_config_for_test(config).unwrap();
        disabled.peers.add_route(Arc::new(Ipv6BroadcastRoute)).await;
        let (peers, is_exit) = disabled
            .get_msg_dst_peer_ipv6(&"ff02::1".parse().unwrap())
            .await;
        assert!(peers.is_empty());
        assert!(!is_exit);
    }

    #[tokio::test]
    async fn portable_host_policy_controls_local_exit_node_fallback() {
        let external_ipv4 = Ipv4Addr::new(203, 0, 113, 10);
        let default_core =
            build_portable_for_test(portable_runtime_config("portable-net")).unwrap();
        assert_eq!(
            default_core.get_msg_dst_peer_ipv4(&external_ipv4).await,
            (Vec::new(), false)
        );

        let mut runtime = portable_runtime_config("portable-net");
        runtime.host_routing.local_exit_node_fallback = true;
        let fallback_core = build_portable_for_test(runtime).unwrap();
        assert_eq!(
            fallback_core.get_msg_dst_peer_ipv4(&external_ipv4).await,
            (vec![fallback_core.my_peer_id()], true)
        );
    }

    #[tokio::test]
    async fn portable_peer_manager_rejects_inconsistent_network_names() {
        let mut runtime = portable_runtime_config("identity-net");
        runtime.core.node.network_name = "node-net".to_owned();
        let (packet_tx, _packet_rx) = host_packet_channel();

        let result = PeerManagerCore::new_portable_for_test(
            PortablePeerManagerConfig::new(runtime),
            packet_tx,
        );

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn portable_peer_manager_rejects_unavailable_config_capabilities() {
        let mut digest_mismatch = portable_runtime_config("portable-net");
        digest_mismatch.network_identity.network_secret_digest = Some([1; 32]);
        assert!(build_portable_for_test(digest_mismatch).is_err());
    }

    #[tokio::test]
    async fn portable_peer_manager_accepts_legacy_unlimited_limits() {
        let runtime = portable_runtime_config("portable-net");
        let mut flags = PortablePeerManagerConfig::new(runtime.clone())
            .snapshot
            .flags;
        flags.instance_recv_bps_limit = u64::MAX;
        flags.foreign_relay_bps_limit = u64::MAX;
        let mut config = PortablePeerManagerConfig::new(runtime.clone());
        config.snapshot = PeerRuntimeSnapshot::new(runtime, flags);

        let core = build_portable_config_for_test(config).unwrap();
        assert!(core.context.recv_limiter("portable-net", false).is_none());
        assert!(core.context.recv_limiter("foreign-net", true).is_none());
        core.clear_resources().await;
    }

    #[tokio::test]
    async fn portable_peer_manager_builds_configured_recv_limiters() {
        let mut runtime = portable_runtime_config("portable-net");
        runtime.core.traffic.instance_recv_bps_limit = Some(1024);
        runtime.core.traffic.foreign_relay_bps_limit = Some(2048);
        let core = build_portable_for_test(runtime).unwrap();

        let instance_a = core.context.recv_limiter("portable-net", false).unwrap();
        let instance_b = core.context.recv_limiter("other-net", false).unwrap();
        assert!(Arc::ptr_eq(&instance_a, &instance_b));

        let foreign_a = core.context.recv_limiter("foreign-a", true).unwrap();
        let foreign_a_again = core.context.recv_limiter("foreign-a", true).unwrap();
        let foreign_b = core.context.recv_limiter("foreign-b", true).unwrap();
        let foreign_named_instance = core.context.recv_limiter("instance", true).unwrap();
        assert!(Arc::ptr_eq(&foreign_a, &foreign_a_again));
        assert!(!Arc::ptr_eq(&foreign_a, &foreign_b));
        assert!(!Arc::ptr_eq(&instance_a, &foreign_a));
        assert!(!Arc::ptr_eq(&instance_a, &foreign_named_instance));

        core.clear_resources().await;
        assert!(core.context.recv_limiter("portable-net", false).is_none());
        assert!(core.context.recv_limiter("foreign-a", true).is_none());
    }

    #[tokio::test]
    async fn portable_peer_manager_rejects_invalid_identity_and_prefixes() {
        let mut digest_only = portable_runtime_config("portable-net");
        digest_only.network_identity.network_secret = None;
        digest_only.network_identity.network_secret_digest = Some([1; 32]);
        assert!(build_portable_for_test(digest_only).is_err());

        let mut wrong_family = portable_runtime_config("portable-net");
        wrong_family.core.routes.ipv4 = Some(IpPrefix {
            address: "2001:db8::1".parse().unwrap(),
            prefix_len: 64,
        });
        assert!(build_portable_for_test(wrong_family).is_err());

        let mut proxy_host_bits = portable_runtime_config("portable-net");
        proxy_host_bits.core.routes.proxy_networks = vec![crate::config::ProxyNetworkConfig {
            real: IpPrefix::new("10.50.0.7".parse().unwrap(), 16).unwrap(),
            mapped: None,
        }];
        assert!(build_portable_for_test(proxy_host_bits).is_err());

        let mut wrong_proxy_family = portable_runtime_config("portable-net");
        wrong_proxy_family.core.routes.proxy_networks = vec![crate::config::ProxyNetworkConfig {
            real: IpPrefix::new("10.50.0.0".parse().unwrap(), 16).unwrap(),
            mapped: Some(IpPrefix::new("2001:db8::".parse().unwrap(), 64).unwrap()),
        }];
        assert!(build_portable_for_test(wrong_proxy_family).is_err());

        let mut advertised = portable_runtime_config("portable-net");
        advertised
            .core
            .routes
            .advertised_routes
            .push(IpPrefix::new("10.60.0.0".parse().unwrap(), 16).unwrap());
        assert!(build_portable_for_test(advertised).is_err());

        let mut foreign = portable_runtime_config("portable-net");
        foreign
            .core
            .routes
            .foreign_networks
            .push(crate::config::ForeignNetworkConfig {
                name: "other-net".to_owned(),
                cidrs: Vec::new(),
            });
        assert!(build_portable_for_test(foreign).is_err());
    }

    #[test]
    fn portable_peer_manager_reports_missing_tokio_runtime() {
        let result = build_portable_for_test(portable_runtime_config("portable-net"));

        let Err(error) = result else {
            panic!("construction outside Tokio must fail");
        };
        assert!(error.to_string().contains("entered Tokio runtime"));
    }

    #[test]
    fn recent_traffic_fanout_policy_only_marks_single_peer() {
        assert!(should_mark_recent_traffic_for_fanout(0));
        assert!(should_mark_recent_traffic_for_fanout(1));
        assert!(!should_mark_recent_traffic_for_fanout(2));
    }

    fn resolved_remote_addr_from_url(addr: Option<&str>) -> Option<ProtoUrl> {
        addr.map(|addr| Url::parse(addr).unwrap().into())
    }

    #[test]
    fn resolved_remote_addr_check_rejects_virtual_network_ip() {
        let context: ArcPeerContext = Arc::new(SameNetworkContext {
            contains_every_address: false,
        });
        let resolved_remote_addr = resolved_remote_addr_from_url(Some("tcp://10.144.0.2:1234"));

        let err =
            check_resolved_remote_addr_not_from_virtual_network(&context, resolved_remote_addr);

        assert!(matches!(err, Err(Error::Other(_))));
    }

    #[test]
    fn resolved_remote_addr_check_allows_external_or_non_ip_sources() {
        let context: ArcPeerContext = Arc::new(SameNetworkContext {
            contains_every_address: false,
        });
        for resolved_remote_addr_url in [
            Some("tcp://192.0.2.10:1234"),
            Some("tcp://example.test:1234"),
            Some("ring://peer"),
            Some("unix:///tmp/easytier.sock"),
            None,
        ] {
            assert!(
                check_resolved_remote_addr_not_from_virtual_network(
                    &context,
                    resolved_remote_addr_from_url(resolved_remote_addr_url),
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn resolved_remote_addr_check_allows_loopback_inside_virtual_network() {
        let context: ArcPeerContext = Arc::new(SameNetworkContext {
            contains_every_address: true,
        });
        let resolved_remote_addr = resolved_remote_addr_from_url(Some("tcp://127.0.0.1:1234"));

        let ret =
            check_resolved_remote_addr_not_from_virtual_network(&context, resolved_remote_addr);

        assert!(ret.is_ok());
    }

    #[test]
    fn disable_relay_data_classifies_data_plane_packets_only() {
        for packet_type in [
            PacketType::Data,
            PacketType::KcpSrc,
            PacketType::KcpDst,
            PacketType::QuicSrc,
            PacketType::QuicDst,
            PacketType::DataWithKcpSrcModified,
            PacketType::DataWithQuicSrcModified,
            PacketType::ForeignNetworkPacket,
        ] {
            assert!(is_relay_data_packet(packet_type as u8));
        }

        for packet_type in [
            PacketType::RpcReq,
            PacketType::RpcResp,
            PacketType::Ping,
            PacketType::Pong,
            PacketType::HandShake,
        ] {
            assert!(!is_relay_data_packet(packet_type as u8));
        }
    }

    #[test]
    fn disable_relay_data_inspects_foreign_network_inner_packet_type() {
        let network_name = "net1".to_string();

        let mut rpc_packet = ZCPacket::new_with_payload(b"rpc");
        rpc_packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
        let mut foreign_rpc_packet =
            ZCPacket::new_for_foreign_network(&network_name, 2, &rpc_packet);
        foreign_rpc_packet.fill_peer_manager_hdr(10, 20, PacketType::ForeignNetworkPacket as u8);

        assert_eq!(
            foreign_rpc_packet.foreign_network_inner_packet_type(),
            Some(PacketType::RpcReq as u8)
        );
        assert!(!is_relay_data_zc_packet(&foreign_rpc_packet));

        let mut data_packet = ZCPacket::new_with_payload(b"data");
        data_packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        let mut foreign_data_packet =
            ZCPacket::new_for_foreign_network(&network_name, 2, &data_packet);
        foreign_data_packet.fill_peer_manager_hdr(10, 20, PacketType::ForeignNetworkPacket as u8);

        assert_eq!(
            foreign_data_packet.foreign_network_inner_packet_type(),
            Some(PacketType::Data as u8)
        );
        assert!(is_relay_data_zc_packet(&foreign_data_packet));
    }

    fn data_packet(from_peer_id: PeerId, to_peer_id: PeerId) -> ZCPacket {
        let mut packet = ZCPacket::new_with_payload(b"data");
        packet.fill_peer_manager_hdr(from_peer_id, to_peer_id, PacketType::Data as u8);
        packet
    }

    #[test]
    fn forged_attached_source_header_does_not_bypass_relay_disable() {
        let packet = data_packet(77, 3);
        for origin in [
            PeerConnectionOrigin::Manual,
            PeerConnectionOrigin::Listener,
            PeerConnectionOrigin::TcpHolePunch,
            PeerConnectionOrigin::UdpHolePunch,
        ] {
            let network_ingress = PeerPacketIngress::Peer {
                peer_id: 2,
                conn_id: PeerConnId::new_v4(),
                origin,
            };

            assert!(should_drop_relay_data(
                true,
                &packet,
                1,
                network_ingress,
                false,
            ));
        }
    }

    #[test]
    fn attached_ingress_and_destination_bypass_relay_disable() {
        let packet = data_packet(2, 3);
        let attached_ingress = PeerPacketIngress::Peer {
            peer_id: 2,
            conn_id: PeerConnId::new_v4(),
            origin: PeerConnectionOrigin::Attached,
        };
        let network_ingress = PeerPacketIngress::Peer {
            peer_id: 2,
            conn_id: PeerConnId::new_v4(),
            origin: PeerConnectionOrigin::Listener,
        };

        assert!(!should_drop_relay_data(
            true,
            &packet,
            1,
            attached_ingress,
            false,
        ));
        assert!(!should_drop_relay_data(
            true,
            &packet,
            1,
            network_ingress,
            true,
        ));
    }

    fn route_with_ipv4(
        peer_id: u32,
        ipv4_addr: Option<std::net::Ipv4Addr>,
    ) -> crate::proto::core_peer::peer::Route {
        crate::proto::core_peer::peer::Route {
            peer_id,
            ipv4_addr: ipv4_addr.map(|addr| cidr::Ipv4Inet::new(addr, 24).unwrap().into()),
            ..Default::default()
        }
    }

    #[test]
    fn ipv4_broadcast_peer_selection_skips_peers_without_ipv4() {
        let routes = vec![
            route_with_ipv4(1, Some(std::net::Ipv4Addr::new(10, 126, 126, 1))),
            route_with_ipv4(2, None),
            route_with_ipv4(3, Some(std::net::Ipv4Addr::new(10, 126, 126, 3))),
            route_with_ipv4(4, None),
        ];

        assert_eq!(
            PeerOutboundPacketRouter::select_ipv4_broadcast_peers(&routes, 3),
            vec![1]
        );
    }

    #[test]
    fn gc_recent_traffic_removes_expired_and_connected_entries() {
        let stale_peer = 1;
        let direct_peer = 2;
        let active_peer = 3;
        let recent_have_traffic = DashMap::new();

        recent_have_traffic.insert(
            stale_peer,
            Instant::now() - RECENT_HAVE_TRAFFIC_TTL - Duration::from_millis(1),
        );
        recent_have_traffic.insert(direct_peer, Instant::now());
        recent_have_traffic.insert(active_peer, Instant::now());

        let future_peer = 4;
        recent_have_traffic.insert(future_peer, Instant::now() + Duration::from_secs(1));

        gc_recent_traffic_entries(&recent_have_traffic, Instant::now(), |peer_id| {
            peer_id == direct_peer
        });

        assert!(!recent_have_traffic.contains_key(&stale_peer));
        assert!(!recent_have_traffic.contains_key(&direct_peer));
        assert!(recent_have_traffic.contains_key(&active_peer));
        assert!(recent_have_traffic.contains_key(&future_peer));
    }

    fn demand_policy() -> P2pPolicy {
        P2pPolicy {
            mode: crate::config::P2pMode::Direct,
            passive: false,
            udp_method: true,
            tcp_method: false,
            udp_reflector: false,
            tcp_reflector: false,
            preconnect: false,
            fallback: true,
            udp_port_mapping: true,
        }
    }

    #[test]
    fn recent_traffic_notifies_only_when_demand_becomes_active() {
        let tracker = RecentTrafficTracker::new(1);
        let peer_id = 2;
        let signal = tracker.p2p_demand_notify();

        let initial_version = signal.version();
        tracker.mark(peer_id, demand_policy(), |_| false);
        assert_eq!(signal.version(), initial_version + 1);

        let first_seen = *tracker.recent_have_traffic.get(&peer_id).unwrap();
        std::thread::sleep(Duration::from_millis(5));
        tracker.mark(peer_id, demand_policy(), |_| false);
        assert_eq!(
            signal.version(),
            initial_version + 1,
            "fresh demand should not wake all p2p workers again"
        );
        let refreshed_seen = *tracker.recent_have_traffic.get(&peer_id).unwrap();
        assert!(refreshed_seen > first_seen);

        if let Some(mut last_seen) = tracker.recent_have_traffic.get_mut(&peer_id) {
            *last_seen = Instant::now() - RECENT_HAVE_TRAFFIC_TTL - Duration::from_millis(1);
        }
        tracker.mark(peer_id, demand_policy(), |_| false);
        assert_eq!(signal.version(), initial_version + 2);
    }

    #[test]
    fn recent_traffic_tolerates_future_timestamps() {
        let tracker = RecentTrafficTracker::new(1);
        let peer_id = 2;
        tracker
            .recent_have_traffic
            .insert(peer_id, Instant::now() + Duration::from_secs(1));

        assert!(tracker.has(peer_id, Instant::now(), |_| false));
        tracker.mark(peer_id, demand_policy(), |_| false);
    }

    struct CaptureDataPackets(mpsc::UnboundedSender<Vec<u8>>);

    #[async_trait::async_trait]
    impl PeerPacketFilter for CaptureDataPackets {
        async fn try_process_packet_from_peer(&self, packet: ZCPacket) -> PeerPacketFilterResult {
            let header = packet.peer_manager_header().unwrap();
            if header.packet_type == PacketType::Data as u8 {
                let _ = self.0.send(packet.payload().to_vec());
                PeerPacketFilterResult::Consumed
            } else {
                PeerPacketFilterResult::Pass(packet)
            }
        }
    }

    fn build_e2e_peer_for_test(
        network_name: &str,
        require: bool,
    ) -> (PeerManagerCore, HostPacketReceiver) {
        let mut runtime = portable_runtime_config(network_name);
        runtime.network_identity.network_secret = Some("e2e-secret".to_owned());
        let mut config = PortablePeerManagerConfig::new(runtime);
        config.snapshot.flags.enable_encryption = true;
        config.snapshot.flags.encryption_algorithm = "aes-gcm".to_owned();
        config.snapshot.e2e.require = require;
        let (nic_tx, nic_rx) = host_packet_channel();
        let core = PeerManagerCore::new_portable_for_test(config, nic_tx).unwrap();
        (core, nic_rx)
    }

    #[tokio::test]
    async fn e2e_required_peers_negotiate_and_deliver_encrypted_data() {
        let (a, _a_rx) = build_e2e_peer_for_test("e2e-live", true);
        let (b, _b_rx) = build_e2e_peer_for_test("e2e-live", true);
        a.run().await.unwrap();
        b.run().await.unwrap();

        let (capture_tx, mut capture_rx) = mpsc::unbounded_channel();
        b.add_packet_process_pipeline(Box::new(CaptureDataPackets(capture_tx)))
            .await;

        let (client, server) = crate::tunnel::ring::create_ring_tunnel_pair();
        let (a_conn, b_conn) =
            tokio::join!(a.add_client_tunnel(client), b.add_tunnel_as_server(server));
        a_conn.unwrap();
        b_conn.unwrap();

        let a_id = a.my_peer_id();
        let b_id = b.my_peer_id();
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if a.e2e_session_manager().active_session(b_id).is_some()
                    && b.e2e_session_manager().active_session(a_id).is_some()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("e2e sessions must be negotiated over the direct tunnel");

        let mut packet = ZCPacket::new_with_payload(b"e2e live data");
        packet.fill_peer_manager_hdr(a_id, b_id, PacketType::Data as u8);
        a.send_msg_for_proxy(packet, b_id).await.unwrap();

        let received = tokio::time::timeout(Duration::from_secs(5), capture_rx.recv())
            .await
            .expect("decrypted data must reach the local pipeline")
            .unwrap();
        assert_eq!(received, b"e2e live data");

        // A valid network-key-only legacy Data packet must be dropped as soon
        // as the receiver requires E2E, never handed to the legacy decrypt path.
        let mut legacy = ZCPacket::new_with_payload(b"legacy leak");
        legacy.fill_peer_manager_hdr(a_id, b_id, PacketType::Data as u8);
        a.encryptor.encrypt(&mut legacy).unwrap();
        assert!(legacy.peer_manager_header().unwrap().is_encrypted());
        let b_peer = a.peers.get_peer_by_id(b_id).unwrap();
        let _ = b_peer.try_send_msg(legacy).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(150), capture_rx.recv())
                .await
                .is_err(),
            "legacy protected packet must not be delivered when e2e is required"
        );
        assert!(
            b.e2e_session_manager().data_dropped_count("format") >= 1,
            "legacy packet dropped by the e2e gate must be counted"
        );

        a.clear_resources().await;
        b.clear_resources().await;
    }

    #[tokio::test]
    async fn prepare_outbound_packet_seals_legacy_queues_and_fails_closed() {
        let (core, _rx) = build_e2e_peer_for_test("e2e-prepare", true);
        core.run().await.unwrap();
        let manager = core.e2e_session_manager();
        let my_id = core.my_peer_id();
        let dst = my_id.wrapping_add(1);
        let key = [0x24u8; 32];
        let make_packet = |payload: &[u8]| {
            let mut packet = ZCPacket::new_with_payload(payload);
            packet.fill_peer_manager_hdr(my_id, dst, PacketType::Data as u8);
            packet
        };

        // Local requirement with no session: fail closed, never legacy. The
        // first packets are buffered in the bounded pending queue while the
        // background sync drives the negotiation.
        let buffered = prepare_outbound_packet(
            make_packet(b"queued first packet"),
            dst,
            Some(&core.encryptor),
            Some(&manager),
        );
        assert!(buffered.is_none());
        assert_eq!(manager.pending_depth(dst), 1);
        assert_eq!(manager.data_dropped_total(), 0);
        for index in 0..15usize {
            let payload = format!("queued filler {index}");
            assert!(
                prepare_outbound_packet(
                    make_packet(payload.as_bytes()),
                    dst,
                    Some(&core.encryptor),
                    Some(&manager),
                )
                .is_none()
            );
        }
        assert_eq!(manager.pending_depth(dst), 16);
        // 17th packet overflows the queue and is counted as dropped.
        assert!(
            prepare_outbound_packet(
                make_packet(b"overflow"),
                dst,
                Some(&core.encryptor),
                Some(&manager),
            )
            .is_none()
        );
        assert_eq!(manager.data_dropped_count("queue_overflow"), 1);
        assert_eq!(manager.pending_depth(dst), 16);

        // A peer already known to be unable to negotiate must fail closed
        // immediately instead of queueing packets that can never drain.
        let unsupported_dst = dst.wrapping_add(1);
        let unsupported_state = manager.peer_state(unsupported_dst);
        unsupported_state.update(|runtime| {
            runtime.local_required = true;
            runtime.remote_supports_e2e = false;
        });
        assert!(
            prepare_outbound_packet(
                make_packet(b"unsupported peer"),
                unsupported_dst,
                Some(&core.encryptor),
                Some(&manager),
            )
            .is_none()
        );
        assert_eq!(manager.data_dropped_count("not_ready"), 1);
        assert_eq!(manager.pending_depth(unsupported_dst), 0);

        // With an active session the packet is sealed as E2E, not legacy.
        manager.install_test_session(dst, crate::e2e::manager::E2eRole::Initiator, key, 1, true);
        let sealed = prepare_outbound_packet(
            make_packet(b"sealed payload"),
            dst,
            Some(&core.encryptor),
            Some(&manager),
        )
        .expect("packet must be sealed when session is active");
        assert!(sealed.peer_manager_header().unwrap().is_encrypted());
        assert!(has_e2e_suffix_magic(&sealed));

        // The peer's responder session opens it with the same plaintext.
        let (peer_core, _peer_rx) = build_e2e_peer_for_test("e2e-prepare", false);
        let peer_manager = peer_core.e2e_session_manager();
        peer_manager.install_test_session(
            my_id,
            crate::e2e::manager::E2eRole::Responder,
            key,
            1,
            true,
        );
        let mut opened = sealed;
        peer_manager.open_inbound(my_id, &mut opened).unwrap();
        assert_eq!(opened.payload(), b"sealed payload");

        // Already sealed input is never double wrapped.
        let sealed_packet = prepare_outbound_packet(
            make_packet(b"already"),
            dst,
            Some(&core.encryptor),
            Some(&manager),
        )
        .unwrap();
        let before = sealed_packet.buf_len();
        let again =
            prepare_outbound_packet(sealed_packet, dst, Some(&core.encryptor), Some(&manager))
                .unwrap();
        assert_eq!(again.buf_len(), before);

        // Relayed packets from other peers are passed through untouched.
        let mut relayed = ZCPacket::new_with_payload(b"relay");
        relayed.fill_peer_manager_hdr(my_id.wrapping_add(5), dst, PacketType::Data as u8);
        let relayed =
            prepare_outbound_packet(relayed, dst, Some(&core.encryptor), Some(&manager)).unwrap();
        assert!(!relayed.peer_manager_header().unwrap().is_encrypted());
        assert!(!has_e2e_suffix_magic(&relayed));

        // Control packet types are never E2E protected.
        let mut ping = ZCPacket::new_with_payload(b"ping");
        ping.fill_peer_manager_hdr(my_id, dst, PacketType::Ping as u8);
        let ping =
            prepare_outbound_packet(ping, dst, Some(&core.encryptor), Some(&manager)).unwrap();
        assert!(!ping.peer_manager_header().unwrap().is_encrypted());

        // Loopback from == dst == self stays on the legacy path.
        let mut loopback = ZCPacket::new_with_payload(b"loop");
        loopback.fill_peer_manager_hdr(my_id, my_id, PacketType::Data as u8);
        let loopback =
            prepare_outbound_packet(loopback, my_id, Some(&core.encryptor), Some(&manager))
                .unwrap();
        assert!(loopback.peer_manager_header().unwrap().is_encrypted());
        assert!(!has_e2e_suffix_magic(&loopback));

        core.clear_resources().await;
        peer_core.clear_resources().await;
    }

    #[tokio::test]
    async fn attached_ring_is_exempt_from_e2e_even_when_both_require() {
        let (a, _a_rx) = build_e2e_peer_for_test("e2e-attached", true);
        let (b, _b_rx) = build_e2e_peer_for_test("e2e-attached", true);
        a.run().await.unwrap();
        b.run().await.unwrap();
        let (capture_tx, mut capture_rx) = mpsc::unbounded_channel();
        b.add_packet_process_pipeline(Box::new(CaptureDataPackets(capture_tx)))
            .await;

        let (a_tunnel, b_tunnel) = crate::tunnel::ring::create_ring_tunnel_pair();
        let (a_res, b_res) = tokio::join!(
            a.add_attached_ring_client_tunnel(a_tunnel),
            b.add_attached_ring_tunnel_as_server(b_tunnel)
        );
        a_res.unwrap();
        b_res.unwrap();

        let a_id = a.my_peer_id();
        let b_id = b.my_peer_id();
        // Let the periodic policy sync run: an attached peer must neither
        // negotiate nor install an E2E session.
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert!(a.e2e_session_manager().active_session(b_id).is_none());
        assert!(b.e2e_session_manager().active_session(a_id).is_none());
        assert_eq!(a.e2e_session_manager().negotiation_total(), 0);
        assert_eq!(b.e2e_session_manager().negotiation_total(), 0);
        assert!(!a.e2e_session_manager().requires_protection(b_id));
        assert!(matches!(
            a.e2e_session_manager().outbound_mode(b_id),
            E2eOutboundMode::Legacy
        ));
        assert!(a.e2e_session_manager().local_require());

        // Protected-shape data still flows over the legacy encrypted path.
        let mut packet = ZCPacket::new_with_payload(b"attached data");
        packet.fill_peer_manager_hdr(a_id, b_id, PacketType::Data as u8);
        a.send_msg_for_proxy(packet, b_id).await.unwrap();
        let received = tokio::time::timeout(Duration::from_secs(5), capture_rx.recv())
            .await
            .expect("attached ring data must be delivered")
            .unwrap();
        assert_eq!(received, b"attached data");

        a.clear_resources().await;
        b.clear_resources().await;
    }

    #[tokio::test]
    async fn prepare_outbound_packet_uses_legacy_when_peer_not_required() {
        let (core, _rx) = build_e2e_peer_for_test("e2e-legacy", false);
        let manager = core.e2e_session_manager();
        let my_id = core.my_peer_id();
        let dst = my_id.wrapping_add(1);
        let mut packet = ZCPacket::new_with_payload(b"legacy data");
        packet.fill_peer_manager_hdr(my_id, dst, PacketType::Data as u8);
        let prepared =
            prepare_outbound_packet(packet, dst, Some(&core.encryptor), Some(&manager)).unwrap();
        assert!(prepared.peer_manager_header().unwrap().is_encrypted());
        assert!(!has_e2e_suffix_magic(&prepared));
        assert_eq!(prepared.payload().len(), b"legacy data".len() + 28);
    }
}
