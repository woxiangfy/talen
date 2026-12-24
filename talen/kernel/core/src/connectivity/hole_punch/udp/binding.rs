//! Core-owned UDP hole-punch socket/session runtime.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{Arc, Weak},
};

use anyhow::Context as _;
use async_trait::async_trait;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use crate::{
    connectivity::{
        LocalListenerUrls,
        direct::DirectConnectorHost,
        hole_punch::port_mapping::{
            UdpPortMappingLease, UdpPortMappingPlatform, start_udp_port_mapping,
        },
        hole_punch::{HolePunchRpcRegistry, HolePunchTunnelSink},
        protocol::ClientProtocolUpgrader,
        stun::{StunInfoProvider, StunSocketMapper},
    },
    foundation::time::sleep,
    proto::peer_rpc::UdpHolePunchRpcServer,
    socket::{
        IpVersion, ListenerConnectionCounter, SocketContext,
        tcp::VirtualTcpSocketFactory,
        udp::{
            DIRECT_CHECK_ATTEMPT_TTL, DirectAttemptId, DirectCheckRegistry, InbandProbeNonce,
            InbandReflectRegistry, UdpBindOptions, UdpSessionLayer, UdpSessionSocket,
            UdpSessionStunResponder, VirtualUdpSocket, VirtualUdpSocketFactory,
            build_inband_probe_packet,
        },
    },
};

use super::{
    DirectCandidate, DirectCandidateKind, DirectCheckSetup, DirectCheckSocket,
    ProtocolUdpHolePunchTransportSink, ReflectProbe, UdpHolePunchConnector, UdpHolePunchPeerSource,
    UdpHolePunchRuntime, UdpHolePunchSignaling, UdpPunchAcceptor, UdpPunchListener, UdpPunchSocket,
    UdpResolvedPublicAddr, UdpSymPunchLock,
    direct::{candidate_priority, sanitize_direct_candidates},
    rpc::{PeerRpcUdpHolePunchSignaling, UdpHolePunchRpcEndpoint, UdpHolePunchRpcSource},
};

/// Max number of reflectors tried per address resolution attempt.
const INBAND_REFLECT_MAX_REFLECTORS: usize = 4;
/// Claim lifetime requested from a reflector for one observation attempt.
const INBAND_REFLECT_PROBE_TIMEOUT_MS: u32 = 800;
/// Probe rounds per reflector; each round is followed by one RPC poll.
const INBAND_REFLECT_PROBE_ROUNDS: usize = 3;
/// Delay between a probe round and the RPC poll that reads its observation.
const INBAND_REFLECT_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(80);
/// Upper bound on probe targets derived from one reflector's reply.
const INBAND_REFLECT_MAX_TARGETS: usize = 16;
/// Upper bound on concurrent candidate check sockets per node.
const DIRECT_CHECK_MAX_CONCURRENT: usize = 32;

/// Candidate probe destinations for one reflector: each usable interface IPv4
/// combined with every UDP listener port, plus concrete listener hosts (e.g.
/// manually mapped public addresses on a listener URL).
fn inband_probe_targets(listeners: &[url::Url], interface_ipv4s: &[Ipv4Addr]) -> Vec<SocketAddr> {
    let mut ports: Vec<u16> = listeners
        .iter()
        .filter(|url| url.scheme() == "udp")
        .filter_map(|url| url.port())
        .filter(|port| *port != 0)
        .collect();
    ports.sort_unstable();
    ports.dedup();

    let mut targets = Vec::new();
    for ip in interface_ipv4s {
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
            continue;
        }
        for port in &ports {
            targets.push(SocketAddr::V4(SocketAddrV4::new(*ip, *port)));
        }
    }
    for url in listeners {
        if url.scheme() != "udp" {
            continue;
        }
        let ip = match url.host() {
            Some(url::Host::Ipv4(ip)) => Some(ip),
            // Non-special schemes may keep a numeric IPv4 host as a domain.
            Some(url::Host::Domain(domain)) => domain.parse::<Ipv4Addr>().ok(),
            _ => None,
        };
        let (Some(ip), Some(port)) = (ip, url.port()) else {
            continue;
        };
        if port != 0 && !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() {
            targets.push(SocketAddr::V4(SocketAddrV4::new(ip, port)));
        }
    }
    targets.sort_unstable();
    targets.dedup();
    targets.truncate(INBAND_REFLECT_MAX_TARGETS);
    targets
}

/// Try reflectors in preference order, up to [`INBAND_REFLECT_MAX_REFLECTORS`],
/// stopping at the first successful observation.
async fn try_inband_reflectors<F, Fut>(
    reflectors: Vec<crate::config::PeerId>,
    mut attempt: F,
) -> Option<SocketAddr>
where
    F: FnMut(crate::config::PeerId) -> Fut,
    Fut: std::future::Future<Output = Option<SocketAddr>>,
{
    for peer_id in reflectors.into_iter().take(INBAND_REFLECT_MAX_REFLECTORS) {
        if let Some(observed) = attempt(peer_id).await {
            return Some(observed);
        }
    }
    None
}

/// Observe this socket's public source address through one reflector.
async fn reflect_observe_via<S, G>(
    socket: &Arc<S>,
    signaling: &G,
    peer_id: crate::config::PeerId,
) -> Option<SocketAddr>
where
    S: VirtualUdpSocket + 'static,
    G: UdpHolePunchSignaling,
{
    let nonce: InbandProbeNonce = rand::random();
    let request = ReflectProbe {
        nonce,
        timeout_ms: INBAND_REFLECT_PROBE_TIMEOUT_MS,
    };
    let reply = match signaling.reflect_probe(peer_id, request.clone()).await {
        Ok(reply) => reply,
        Err(error) => {
            tracing::debug!(?error, %peer_id, "in-band reflect probe register failed");
            return None;
        }
    };
    if let Some(observed) = reply.observed {
        return Some(observed);
    }
    let targets = inband_probe_targets(&reply.udp_listeners, &reply.interface_ipv4s);
    if targets.is_empty() {
        tracing::debug!(
            %peer_id,
            listeners = reply.udp_listeners.len(),
            interface_ipv4s = reply.interface_ipv4s.len(),
            "in-band reflector returned no probe targets"
        );
        return None;
    }
    let packet = build_inband_probe_packet(&nonce);
    for _ in 0..INBAND_REFLECT_PROBE_ROUNDS {
        for target in &targets {
            if let Err(error) = socket.send_to(&packet, *target).await {
                tracing::debug!(?error, ?target, %peer_id, "failed to send in-band probe");
            }
        }
        sleep(INBAND_REFLECT_POLL_INTERVAL).await;
        match signaling.reflect_probe(peer_id, request.clone()).await {
            Ok(next) => {
                if let Some(addr) = next.observed {
                    tracing::debug!(%peer_id, mapped_addr = %addr, "in-band reflect probe observed");
                    return Some(addr);
                }
            }
            Err(error) => {
                tracing::debug!(?error, %peer_id, "in-band reflect probe poll failed");
            }
        }
    }
    None
}

/// Probe every reflector concurrently and return all observations in
/// reflector preference order. Used by Phase 2 candidate generation so a
/// node exposes one `Reflected` candidate per distinct mapping.
async fn collect_inband_observations<S, G>(
    socket: &Arc<S>,
    signaling: &G,
    reflectors: Vec<crate::config::PeerId>,
) -> Vec<(crate::config::PeerId, SocketAddr)>
where
    S: VirtualUdpSocket + 'static,
    G: UdpHolePunchSignaling,
{
    let probes = reflectors
        .into_iter()
        .take(INBAND_REFLECT_MAX_REFLECTORS)
        .map(|peer_id| async move {
            let observed = reflect_observe_via(socket, signaling, peer_id).await;
            (peer_id, observed)
        });
    futures::future::join_all(probes)
        .await
        .into_iter()
        .filter_map(|(peer_id, observed)| observed.map(|addr| (peer_id, addr)))
        .collect()
}

async fn host_candidates<H>(
    host: &H,
    context: &SocketContext,
    local_port: u16,
) -> Vec<DirectCandidate>
where
    H: DirectConnectorHost,
{
    let ip_list = host
        .collect_ip_addrs(&context.clone().with_ip_version(IpVersion::V4))
        .await;
    let mut addrs: Vec<Ipv4Addr> = ip_list
        .interface_ipv4s
        .into_iter()
        .map(Ipv4Addr::from)
        .collect();
    if let Some(public_ipv4) = ip_list.public_ipv4 {
        let public_ipv4 = Ipv4Addr::from(public_ipv4);
        if !public_ipv4.is_unspecified() {
            addrs.push(public_ipv4);
        }
    }
    addrs.sort_unstable();
    addrs.dedup();
    addrs
        .into_iter()
        .filter(|ip| {
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_link_local())
        })
        .enumerate()
        .map(|(index, ip)| DirectCandidate {
            kind: DirectCandidateKind::Host,
            addr: SocketAddr::V4(SocketAddrV4::new(ip, local_port)),
            priority: candidate_priority(DirectCandidateKind::Host, index as u32),
            source_peer_id: None,
        })
        .collect()
}

async fn resolve_public_addr_with_policy<S>(
    stun: &dyn StunSocketMapper<S>,
    platform: Option<Arc<dyn UdpPortMappingPlatform>>,
    events: Arc<dyn crate::events::CoreEventSink>,
    socket: Arc<S>,
    local_listener: &url::Url,
    disable_upnp: bool,
    inband_addr: Option<SocketAddr>,
) -> anyhow::Result<UdpResolvedPublicAddr>
where
    S: VirtualUdpSocket + 'static,
{
    let port_mapping_lease = if disable_upnp {
        None
    } else if let Some(platform) = platform {
        match start_udp_port_mapping(platform, events, local_listener).await {
            Ok(lease) => lease,
            Err(error) => {
                tracing::warn!(
                    ?error,
                    %local_listener,
                    "failed to establish udp port mapping, fallback to in-band/stun public addr resolution"
                );
                None
            }
        }
    } else {
        None
    };

    let mapped_addr = match inband_addr {
        Some(addr) => {
            // Downstream hole-punch signaling still reads the node's public
            // IPs from StunInfo; feed the in-band observation back in.
            stun.report_observed_public_addr(addr);
            tracing::debug!(
                %local_listener,
                inband_mapped_addr = %addr,
                "udp public addr resolved via in-band reflection"
            );
            addr
        }
        None => stun
            .get_udp_port_mapping_with_socket(socket)
            .await
            .with_context(|| format!("resolve udp public addr for {local_listener}"))?,
    };
    if let Some(lease) = &port_mapping_lease {
        lease.public_addr_resolved(mapped_addr);
    } else {
        tracing::debug!(
            %local_listener,
            stun_mapped_addr = %mapped_addr,
            "udp public addr resolved without port mapping"
        );
    }

    Ok(UdpResolvedPublicAddr {
        mapped_addr,
        port_mapping_lease,
    })
}

fn managed_local_addr_error(
    local_addr: SocketAddr,
    is_local_virtual_ipv4: bool,
    is_easytier_managed_ipv6: bool,
) -> Option<&'static str> {
    match local_addr.ip() {
        IpAddr::V4(_) if is_local_virtual_ipv4 => Some("local address is virtual ipv4"),
        IpAddr::V6(_) if is_easytier_managed_ipv6 => Some("local address is easytier-managed ipv6"),
        _ => None,
    }
}

type HostUdpSocket<H> = <H as VirtualUdpSocketFactory>::Socket;
type HostTcpSocket<H> = <H as VirtualTcpSocketFactory>::Socket;
type CoreUdpSessionLayer<H> = UdpSessionLayer<HostUdpSocket<H>, H>;
type CoreUdpHolePunchTransportSink<H, P> = ProtocolUdpHolePunchTransportSink<HostTcpSocket<H>, P>;
type CoreUdpHolePunchConnector<H, P> = UdpHolePunchConnector<
    P,
    PeerRpcUdpHolePunchSignaling<P>,
    CoreUdpHolePunchTransportSink<H, P>,
    CoreUdpHolePunchRuntime<H, P>,
>;
type CoreUdpHolePunchEndpoint<H, P> =
    UdpHolePunchRpcEndpoint<CoreUdpHolePunchRuntime<H, P>, CoreUdpHolePunchTransportSink<H, P>>;

pub(crate) struct CoreUdpHolePunchService<H, P>
where
    H: DirectConnectorHost,
    P: UdpHolePunchPeerSource
        + HolePunchTunnelSink
        + UdpHolePunchRpcSource
        + HolePunchRpcRegistry
        + 'static,
{
    server: Arc<CoreUdpHolePunchEndpoint<H, P>>,
    client: CoreUdpHolePunchConnector<H, P>,
    peer_source: Arc<P>,
}

impl<H, P> CoreUdpHolePunchService<H, P>
where
    H: DirectConnectorHost + Send + Sync + 'static,
    HostUdpSocket<H>: VirtualUdpSocket + 'static,
    P: UdpHolePunchPeerSource
        + HolePunchTunnelSink
        + UdpHolePunchRpcSource
        + HolePunchRpcRegistry
        + 'static,
{
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        peer_source: Arc<P>,
        host: Arc<H>,
        stun: Arc<dyn StunSocketMapper<HostUdpSocket<H>>>,
        platform: Option<Arc<dyn UdpPortMappingPlatform>>,
        events: Arc<dyn crate::events::CoreEventSink>,
        socket_context: SocketContext,
        protocol: Arc<dyn ClientProtocolUpgrader<HostTcpSocket<H>>>,
        inband_reflect: Arc<InbandReflectRegistry>,
        inband_direct: bool,
        inband_reflector: bool,
        legacy_stun_responder: bool,
        local_listeners: Arc<dyn LocalListenerUrls>,
    ) -> Self {
        let stun_mapper = stun.clone();
        let stun_info: Arc<dyn StunInfoProvider> = stun;
        let transport_sink = Arc::new(ProtocolUdpHolePunchTransportSink::new(
            protocol,
            peer_source.clone(),
        ));
        let runtime = Arc::new(CoreUdpHolePunchRuntime::new(
            host,
            peer_source.clone(),
            stun_mapper,
            platform,
            events,
            socket_context,
            inband_reflect,
            inband_direct,
            inband_reflector,
            legacy_stun_responder,
            local_listeners,
        ));
        let sym_punch_lock = UdpSymPunchLock::default();
        let client = UdpHolePunchConnector::new(
            peer_source.clone(),
            Arc::new(PeerRpcUdpHolePunchSignaling::new(peer_source.clone())),
            transport_sink.clone(),
            runtime.clone(),
            stun_info.clone(),
            sym_punch_lock.clone(),
            Some(peer_source.p2p_demand_notify()),
        );

        Self {
            server: UdpHolePunchRpcEndpoint::new(
                stun_info,
                transport_sink,
                sym_punch_lock,
                runtime,
            ),
            client,
            peer_source,
        }
    }

    pub(crate) async fn start(&self) -> anyhow::Result<()> {
        let policy = self.peer_source.p2p_policy_flags();
        if policy.disable_udp_hole_punching {
            return Ok(());
        }
        // Hole punching is strictly opt-in: only a node with flags.inband_direct
        // starts punch attempts. A reflector-only node still registers the RPC
        // service so it can answer ReflectProbe without joining punch tasks.
        let serves_rpc = policy.inband_direct || policy.inband_reflector;
        if !serves_rpc {
            return Ok(());
        }
        self.server.start().await;
        self.peer_source
            .register_rpc_service(UdpHolePunchRpcServer::new(Arc::downgrade(&self.server)));
        if policy.inband_direct {
            self.client.run_as_client();
        }
        Ok(())
    }

    pub(crate) async fn stop(&self) {
        self.client.stop().await;
        self.server.begin_stop();
        self.peer_source
            .unregister_rpc_service(UdpHolePunchRpcServer::new(Arc::downgrade(&self.server)));
        self.server.stop().await;
    }
}

struct CoreDirectCheckSocket<H>
where
    H: DirectConnectorHost,
    HostUdpSocket<H>: VirtualUdpSocket,
{
    layer: Arc<CoreUdpSessionLayer<H>>,
    registry: Arc<DirectCheckRegistry>,
    local: DirectAttemptId,
    _lease: Option<Box<dyn UdpPortMappingLease>>,
    _permit: OwnedSemaphorePermit,
}

impl<H> std::fmt::Debug for CoreDirectCheckSocket<H>
where
    H: DirectConnectorHost,
    HostUdpSocket<H>: VirtualUdpSocket,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreDirectCheckSocket")
            .field("local", &self.local)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl<H> DirectCheckSocket for CoreDirectCheckSocket<H>
where
    H: DirectConnectorHost + Send + Sync + 'static,
    HostUdpSocket<H>: VirtualUdpSocket + 'static,
{
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.layer.local_addr()
    }

    async fn send_raw(&self, data: &[u8], target: SocketAddr) -> std::io::Result<usize> {
        self.layer.send_raw(data, target).await
    }

    async fn connect(&self, remote: SocketAddr) -> anyhow::Result<UdpPunchSocket> {
        let session = self
            .layer
            .connect(remote)
            .await
            .map_err(|error| anyhow::anyhow!("direct check connect failed: {error}"))?;
        Ok(UdpPunchSocket::new(session, remote, self.layer.clone()))
    }

    async fn accept(&self) -> anyhow::Result<UdpPunchSocket> {
        let session = self.layer.accept().await?;
        let remote_addr = session.peer_addr()?;
        Ok(UdpPunchSocket::new(
            session,
            remote_addr,
            self.layer.clone(),
        ))
    }

    fn set_remote_attempt(&self, remote: DirectAttemptId) {
        self.registry.set_remote(self.local, remote);
    }

    fn verified_addr(&self) -> watch::Receiver<Option<SocketAddr>> {
        self.registry
            .verified_receiver(self.local)
            .unwrap_or_else(|| watch::channel(None).1)
    }

    fn finish(&self) {
        self.registry.finish(self.local);
    }
}

struct CoreUdpPunchAcceptor<H>
where
    H: VirtualUdpSocketFactory,
    HostUdpSocket<H>: VirtualUdpSocket,
{
    layer: Arc<CoreUdpSessionLayer<H>>,
}

#[async_trait]
impl<H> UdpPunchAcceptor for CoreUdpPunchAcceptor<H>
where
    H: VirtualUdpSocketFactory + UdpSessionStunResponder<HostUdpSocket<H>> + Send + Sync + 'static,
    HostUdpSocket<H>: VirtualUdpSocket + 'static,
{
    async fn accept(&mut self) -> anyhow::Result<UdpPunchSocket> {
        let session = self.layer.accept().await?;
        let remote_addr = session.peer_addr()?;
        Ok(UdpPunchSocket::new(
            session,
            remote_addr,
            self.layer.clone(),
        ))
    }
}

struct CoreUdpPunchConnCounter<H>
where
    H: VirtualUdpSocketFactory,
    HostUdpSocket<H>: VirtualUdpSocket,
{
    layer: Weak<CoreUdpSessionLayer<H>>,
}

impl<H> std::fmt::Debug for CoreUdpPunchConnCounter<H>
where
    H: VirtualUdpSocketFactory,
    HostUdpSocket<H>: VirtualUdpSocket,
{
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CoreUdpPunchConnCounter")
            .finish_non_exhaustive()
    }
}

impl<H> ListenerConnectionCounter for CoreUdpPunchConnCounter<H>
where
    H: VirtualUdpSocketFactory + UdpSessionStunResponder<HostUdpSocket<H>> + Send + Sync + 'static,
    HostUdpSocket<H>: VirtualUdpSocket + 'static,
{
    fn get(&self) -> Option<u32> {
        Some(
            self.layer
                .upgrade()
                .map(|layer| layer.active_session_count() as u32)
                .unwrap_or(0),
        )
    }
}

pub struct CoreUdpHolePunchRuntime<H, P>
where
    H: DirectConnectorHost,
    P: UdpHolePunchPeerSource + 'static,
{
    host: Arc<H>,
    peer_source: Arc<P>,
    stun: Arc<dyn StunSocketMapper<HostUdpSocket<H>>>,
    platform: Option<Arc<dyn UdpPortMappingPlatform>>,
    events: Arc<dyn crate::events::CoreEventSink>,
    socket_context: SocketContext,
    inband_reflect: Arc<InbandReflectRegistry>,
    inband_direct: bool,
    inband_reflector: bool,
    legacy_stun_responder: bool,
    local_listeners: Arc<dyn LocalListenerUrls>,
    direct_check_permits: Arc<Semaphore>,
}

impl<H, P> CoreUdpHolePunchRuntime<H, P>
where
    H: DirectConnectorHost + Send + Sync + 'static,
    HostUdpSocket<H>: VirtualUdpSocket + 'static,
    P: UdpHolePunchPeerSource + UdpHolePunchRpcSource + 'static,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        host: Arc<H>,
        peer_source: Arc<P>,
        stun: Arc<dyn StunSocketMapper<HostUdpSocket<H>>>,
        platform: Option<Arc<dyn UdpPortMappingPlatform>>,
        events: Arc<dyn crate::events::CoreEventSink>,
        socket_context: SocketContext,
        inband_reflect: Arc<InbandReflectRegistry>,
        inband_direct: bool,
        inband_reflector: bool,
        legacy_stun_responder: bool,
        local_listeners: Arc<dyn LocalListenerUrls>,
    ) -> Self {
        Self {
            host,
            peer_source,
            stun,
            platform,
            events,
            socket_context,
            inband_reflect,
            inband_direct,
            inband_reflector,
            legacy_stun_responder,
            local_listeners,
            direct_check_permits: Arc::new(Semaphore::new(DIRECT_CHECK_MAX_CONCURRENT)),
        }
    }

    fn session_layer(&self, socket: Arc<HostUdpSocket<H>>) -> Arc<CoreUdpSessionLayer<H>> {
        Arc::new(UdpSessionLayer::new_with_parts(
            socket,
            self.host.clone(),
            self.legacy_stun_responder,
            Some(self.inband_reflect.clone()),
        ))
    }

    async fn create_listener_with_mapping(
        &self,
        resolve_public_addr: bool,
        port: Option<u16>,
    ) -> anyhow::Result<UdpPunchListener<HostUdpSocket<H>>> {
        let bind = match port {
            Some(port) => UdpBindOptions::hole_punch_candidate().with_local_addr(Some(
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)),
            )),
            None => UdpBindOptions::hole_punch_control(),
        }
        .with_context(self.socket_context.clone().with_ip_version(IpVersion::V4));
        let socket = self.host.bind_udp(bind).await?;
        let local_port = socket.local_addr()?.port();
        let resolved = if resolve_public_addr {
            self.resolve_public_addr(socket.clone()).await?
        } else {
            UdpResolvedPublicAddr {
                mapped_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, local_port)),
                port_mapping_lease: None,
            }
        };

        let layer = self.session_layer(socket.clone());
        let hole_punch_observers = layer.hole_punch_observers();
        let conn_counter = Arc::new(CoreUdpPunchConnCounter {
            layer: Arc::downgrade(&layer),
        });
        let acceptor = Box::new(CoreUdpPunchAcceptor { layer });

        Ok(UdpPunchListener {
            socket,
            hole_punch_observers,
            mapped_addr: resolved.mapped_addr,
            conn_counter,
            acceptor,
            port_mapping_lease: resolved.port_mapping_lease,
        })
    }

    async fn resolve_public_addr(
        &self,
        socket: Arc<HostUdpSocket<H>>,
    ) -> anyhow::Result<UdpResolvedPublicAddr> {
        let local_port = socket.local_addr()?.port();
        let local_listener: url::Url = format!("udp://0.0.0.0:{local_port}").parse()?;
        let inband_addr = self.resolve_inband_public_addr(&socket).await;
        resolve_public_addr_with_policy(
            self.stun.as_ref(),
            self.platform.clone(),
            self.events.clone(),
            socket,
            &local_listener,
            self.peer_source.p2p_policy_flags().disable_upnp,
            inband_addr,
        )
        .await
    }

    /// Ask an authenticated member to observe the public source address of
    /// probes sent from `socket` (in-band direct Phase 1). Returns `None`
    /// when no reflector is available or reachable, letting the caller fall
    /// back to the legacy STUN path.
    async fn resolve_inband_public_addr(
        &self,
        socket: &Arc<HostUdpSocket<H>>,
    ) -> Option<SocketAddr> {
        // In-band reflection only runs for nodes that explicitly opted into
        // punching; otherwise the node stays passive and keeps legacy STUN
        // behaviour unchanged.
        if !self.inband_direct {
            return None;
        }
        let reflectors = self.peer_source.inband_reflect_candidates().await;
        if reflectors.is_empty() {
            return None;
        }
        let signaling = PeerRpcUdpHolePunchSignaling::new(self.peer_source.clone());
        try_inband_reflectors(reflectors, |peer_id| {
            let signaling = &signaling;
            async move { reflect_observe_via(socket, signaling, peer_id).await }
        })
        .await
    }

    async fn validate_socket_route(
        &self,
        context: SocketContext,
        remote_addr: SocketAddr,
    ) -> anyhow::Result<()> {
        let local_addr = self
            .host
            .local_addr_for_remote(remote_addr, context)
            .await?;
        let is_local_virtual_ipv4 = match local_addr.ip() {
            IpAddr::V4(ip) => self.peer_source.is_local_virtual_ip(&IpAddr::V4(ip)),
            IpAddr::V6(_) => false,
        };
        let is_easytier_managed_ipv6 = match local_addr.ip() {
            IpAddr::V4(_) => false,
            IpAddr::V6(ip) => self.peer_source.is_easytier_managed_ipv6(&ip).await,
        };
        if let Some(error) =
            managed_local_addr_error(local_addr, is_local_virtual_ipv4, is_easytier_managed_ipv6)
        {
            anyhow::bail!(error);
        }
        Ok(())
    }
}

#[async_trait]
impl<H, P> UdpHolePunchRuntime for CoreUdpHolePunchRuntime<H, P>
where
    H: DirectConnectorHost + Send + Sync + 'static,
    HostUdpSocket<H>: VirtualUdpSocket + 'static,
    P: UdpHolePunchPeerSource + UdpHolePunchRpcSource + 'static,
{
    type Socket = HostUdpSocket<H>;

    fn socket_context(&self) -> SocketContext {
        self.socket_context.clone()
    }

    fn inband_reflect_registry(&self) -> Option<Arc<InbandReflectRegistry>> {
        // Only advertise and serve reflection when the service was explicitly
        // enabled; otherwise ReflectProbe fails with "in-band reflection
        // disabled" and no claim is recorded.
        self.inband_reflector
            .then(|| self.inband_reflect.clone())
    }

    fn inband_direct_enabled(&self) -> bool {
        self.inband_direct
    }

    async fn local_reflect_addrs(&self) -> (Vec<url::Url>, Vec<Ipv4Addr>) {
        let ip_list = self
            .host
            .collect_ip_addrs(&self.socket_context.clone().with_ip_version(IpVersion::V4))
            .await;
        let mut interface_ipv4s: Vec<Ipv4Addr> = ip_list
            .interface_ipv4s
            .into_iter()
            .map(Ipv4Addr::from)
            .collect();
        if let Some(public_ipv4) = ip_list.public_ipv4 {
            let public_ipv4 = Ipv4Addr::from(public_ipv4);
            if !public_ipv4.is_unspecified() {
                interface_ipv4s.push(public_ipv4);
            }
        }
        interface_ipv4s.sort_unstable();
        interface_ipv4s.dedup();

        let mut listeners: Vec<url::Url> = self
            .local_listeners
            .local_listener_urls()
            .into_iter()
            .filter(|url| url.scheme() == "udp")
            .collect();
        listeners.extend(
            self.host
                .mapped_listeners()
                .into_iter()
                .filter(|url| url.scheme() == "udp"),
        );
        listeners.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        listeners.dedup();

        (listeners, interface_ipv4s)
    }

    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
        self.host.bind_udp(options).await
    }

    async fn bind_direct_connect_udp(&self) -> anyhow::Result<Arc<Self::Socket>> {
        self.host
            .bind_udp(
                UdpBindOptions::hole_punch_candidate()
                    .with_context(self.socket_context.clone().with_ip_version(IpVersion::V4)),
            )
            .await
    }

    async fn resolve_udp_public_addr(
        &self,
        socket: Arc<Self::Socket>,
    ) -> anyhow::Result<UdpResolvedPublicAddr> {
        self.resolve_public_addr(socket).await
    }

    async fn create_listener(
        &self,
        _prefer_port_mapping: bool,
    ) -> anyhow::Result<UdpPunchListener<Self::Socket>> {
        self.create_listener_with_mapping(true, None).await
    }

    async fn create_port_bound_listener(
        &self,
        port: u16,
    ) -> anyhow::Result<UdpPunchListener<Self::Socket>> {
        self.create_listener_with_mapping(false, Some(port)).await
    }

    async fn connect_with_socket(
        &self,
        socket: Arc<Self::Socket>,
        remote: SocketAddr,
    ) -> anyhow::Result<UdpPunchSocket> {
        self.validate_socket_route(socket.socket_context(), remote)
            .await?;
        let layer = self.session_layer(socket);
        let session = layer.connect(remote).await?;
        if session.peer_addr()? != remote {
            tracing::debug!(
                recv_addr = ?session.peer_addr()?,
                ?remote,
                "udp connect addr not match"
            );
        }
        Ok(UdpPunchSocket::new(session, remote, layer))
    }

    async fn prepare_direct_check(
        &self,
        local: DirectAttemptId,
    ) -> anyhow::Result<Option<DirectCheckSetup>> {
        if !self.inband_direct {
            tracing::debug!(
                "in-band direct: punching is not enabled (flags.inband_direct); skipping check"
            );
            return Ok(None);
        }
        let Ok(permit) = self.direct_check_permits.clone().try_acquire_owned() else {
            tracing::debug!("in-band direct: too many concurrent candidate checks");
            return Ok(None);
        };
        let bind = UdpBindOptions::hole_punch_candidate()
            .with_context(self.socket_context.clone().with_ip_version(IpVersion::V4));
        let socket = self.host.bind_udp(bind).await?;
        let local_port = socket.local_addr()?.port();
        let local_listener: url::Url = format!("udp://0.0.0.0:{local_port}").parse()?;

        // Best-effort UPnP/PCP/NAT-PMP mapping so a Mapped candidate can be
        // advertised alongside Host/Reflected ones.
        let lease = match self.platform.clone() {
            Some(platform) if !self.peer_source.p2p_policy_flags().disable_upnp => {
                match start_udp_port_mapping(platform, self.events.clone(), &local_listener).await {
                    Ok(lease) => lease,
                    Err(error) => {
                        tracing::debug!(?error, "direct check udp port mapping failed");
                        None
                    }
                }
            }
            _ => None,
        };

        let signaling = PeerRpcUdpHolePunchSignaling::new(self.peer_source.clone());
        let reflectors = self.peer_source.inband_reflect_candidates().await;
        let observations = collect_inband_observations(&socket, &signaling, reflectors).await;

        let mut candidates =
            host_candidates(self.host.as_ref(), &self.socket_context, local_port).await;
        let mapped_external_port = lease
            .as_ref()
            .and_then(|lease| lease.gateway_external_port());
        if let (Some(external_port), Some((_, observed))) =
            (mapped_external_port, observations.first())
        {
            candidates.push(DirectCandidate {
                kind: DirectCandidateKind::Mapped,
                addr: SocketAddr::new(observed.ip(), external_port),
                priority: candidate_priority(DirectCandidateKind::Mapped, 0),
                source_peer_id: None,
            });
        }
        for (index, (peer_id, addr)) in observations.iter().enumerate() {
            candidates.push(DirectCandidate {
                kind: DirectCandidateKind::Reflected,
                addr: *addr,
                priority: candidate_priority(DirectCandidateKind::Reflected, index as u32),
                source_peer_id: Some(*peer_id),
            });
        }
        let candidates = sanitize_direct_candidates(candidates);
        tracing::debug!(
            ?local,
            candidates = candidates.len(),
            "in-band direct: prepared candidate check socket"
        );

        let registry = Arc::new(DirectCheckRegistry::new());
        if registry.register(local, DIRECT_CHECK_ATTEMPT_TTL).is_none() {
            anyhow::bail!("failed to register direct check attempt");
        }
        let layer = Arc::new(UdpSessionLayer::new_with_direct_checks(
            socket,
            self.host.clone(),
            self.legacy_stun_responder,
            Some(self.inband_reflect.clone()),
            registry.clone(),
        ));
        let handle = Arc::new(CoreDirectCheckSocket {
            layer,
            registry,
            local,
            _lease: lease,
            _permit: permit,
        });
        Ok(Some(DirectCheckSetup {
            socket: handle,
            candidates,
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        net::{Ipv6Addr, SocketAddrV6},
        sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use crate::{connectivity::stun::StunInfoProvider, proto::common::StunInfo};

    use super::*;

    #[derive(Debug)]
    struct MockSocket {
        local_addr: SocketAddr,
    }

    #[async_trait]
    impl VirtualUdpSocket for MockSocket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local_addr)
        }

        async fn send_to(&self, data: &[u8], _addr: SocketAddr) -> io::Result<usize> {
            Ok(data.len())
        }

        async fn recv_from(&self, _buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            std::future::pending().await
        }
    }

    struct MockStun {
        mapped_addr: SocketAddr,
        fail: bool,
        calls: AtomicUsize,
    }

    impl MockStun {
        fn succeeds_with(mapped_addr: SocketAddr) -> Self {
            Self {
                mapped_addr,
                fail: false,
                calls: AtomicUsize::new(0),
            }
        }

        fn failing() -> Self {
            Self {
                mapped_addr: "0.0.0.0:0".parse().unwrap(),
                fail: true,
                calls: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl StunInfoProvider for MockStun {
        fn get_stun_info(&self) -> StunInfo {
            StunInfo::default()
        }

        async fn get_udp_port_mapping(&self, _local_port: u16) -> anyhow::Result<SocketAddr> {
            Ok(self.mapped_addr)
        }

        async fn get_tcp_port_mapping(&self, _local_port: u16) -> anyhow::Result<SocketAddr> {
            Ok(self.mapped_addr)
        }

        fn update_stun_info(&self) {}
    }

    #[async_trait]
    impl StunSocketMapper<MockSocket> for MockStun {
        async fn get_udp_port_mapping_with_socket(
            &self,
            _socket: Arc<MockSocket>,
        ) -> anyhow::Result<SocketAddr> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                anyhow::bail!("mock STUN failure");
            }
            Ok(self.mapped_addr)
        }
    }

    #[derive(Debug, Default)]
    struct LeaseState {
        drops: AtomicUsize,
    }

    #[derive(Default)]
    struct MockEvents {
        established: Mutex<Vec<crate::events::CoreEvent>>,
    }

    impl crate::events::CoreEventSink for MockEvents {
        fn emit(&self, event: crate::events::CoreEvent) {
            self.established.lock().unwrap().push(event);
        }
    }

    #[derive(Debug)]
    struct MockMapping {
        state: Arc<LeaseState>,
        backend: crate::connectivity::hole_punch::port_mapping::UdpPortMappingBackend,
    }

    #[async_trait]
    impl crate::connectivity::hole_punch::port_mapping::ActiveUdpPortMapping for MockMapping {
        fn backend(&self) -> crate::connectivity::hole_punch::port_mapping::UdpPortMappingBackend {
            self.backend
        }

        fn local_addr(&self) -> SocketAddr {
            "192.168.1.5:30123".parse().unwrap()
        }

        fn gateway_external_port(&self) -> u16 {
            40123
        }

        async fn renew(&self) -> anyhow::Result<()> {
            Ok(())
        }

        async fn remove(&self) -> anyhow::Result<()> {
            self.state.drops.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    struct MockPlatform {
        calls: AtomicUsize,
        fail: bool,
        lease_state: Arc<LeaseState>,
    }

    impl MockPlatform {
        fn failing() -> Self {
            Self {
                calls: AtomicUsize::new(0),
                fail: true,
                lease_state: Arc::default(),
            }
        }

        fn with_lease(lease_state: Arc<LeaseState>) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                fail: false,
                lease_state,
            }
        }
    }

    #[async_trait]
    impl UdpPortMappingPlatform for MockPlatform {
        async fn establish_udp_port_mapping(
            &self,
            backend: crate::connectivity::hole_punch::port_mapping::UdpPortMappingBackend,
            _local_listener: &url::Url,
        ) -> Result<
            Box<dyn crate::connectivity::hole_punch::port_mapping::ActiveUdpPortMapping>,
            crate::connectivity::hole_punch::port_mapping::UdpPortMappingAttemptError,
        > {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err(
                    crate::connectivity::hole_punch::port_mapping::UdpPortMappingAttemptError::establishment(
                        anyhow::anyhow!("mock port-mapping failure"),
                    ),
                );
            }
            Ok(Box::new(MockMapping {
                state: self.lease_state.clone(),
                backend,
            }))
        }
    }

    fn socket() -> Arc<MockSocket> {
        Arc::new(MockSocket {
            local_addr: "0.0.0.0:30123".parse().unwrap(),
        })
    }

    fn listener_url() -> url::Url {
        "udp://0.0.0.0:30123".parse().unwrap()
    }

    #[tokio::test]
    async fn port_mapping_failure_falls_back_to_stun() {
        let mapped_addr = "198.51.100.8:40123".parse().unwrap();
        let stun = MockStun::succeeds_with(mapped_addr);
        let platform = Arc::new(MockPlatform::failing());

        let resolved = resolve_public_addr_with_policy(
            &stun,
            Some(platform.clone()),
            Arc::new(()),
            socket(),
            &listener_url(),
            false,
            None,
        )
        .await
        .unwrap();

        assert_eq!(resolved.mapped_addr, mapped_addr);
        assert!(resolved.port_mapping_lease.is_none());
        assert_eq!(platform.calls.load(Ordering::SeqCst), 2);
        assert_eq!(stun.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn stun_failure_releases_mapping_without_notification() {
        let lease_state = Arc::new(LeaseState::default());
        let platform = Arc::new(MockPlatform::with_lease(lease_state.clone()));
        let events = Arc::new(MockEvents::default());

        let result = resolve_public_addr_with_policy(
            &MockStun::failing(),
            Some(platform),
            events.clone(),
            socket(),
            &listener_url(),
            false,
            None,
        )
        .await;

        assert!(result.is_err());
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while lease_state.drops.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(lease_state.drops.load(Ordering::SeqCst), 1);
        assert!(events.established.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn disable_upnp_is_applied_per_resolution() {
        let mapped_addr = "198.51.100.9:40124".parse().unwrap();
        let stun = MockStun::succeeds_with(mapped_addr);
        let lease_state = Arc::new(LeaseState::default());
        let platform = Arc::new(MockPlatform::with_lease(lease_state));

        let disabled = resolve_public_addr_with_policy(
            &stun,
            Some(platform.clone()),
            Arc::new(()),
            socket(),
            &listener_url(),
            true,
            None,
        )
        .await
        .unwrap();
        assert!(disabled.port_mapping_lease.is_none());
        assert_eq!(platform.calls.load(Ordering::SeqCst), 0);

        let enabled = resolve_public_addr_with_policy(
            &stun,
            Some(platform.clone()),
            Arc::new(()),
            socket(),
            &listener_url(),
            false,
            None,
        )
        .await
        .unwrap();
        assert!(enabled.port_mapping_lease.is_some());
        assert_eq!(platform.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn successful_mapping_is_notified_and_held_with_result() {
        let mapped_addr = "198.51.100.10:40125".parse().unwrap();
        let lease_state = Arc::new(LeaseState::default());
        let platform = Arc::new(MockPlatform::with_lease(lease_state.clone()));
        let events = Arc::new(MockEvents::default());

        let resolved = resolve_public_addr_with_policy(
            &MockStun::succeeds_with(mapped_addr),
            Some(platform),
            events.clone(),
            socket(),
            &listener_url(),
            false,
            None,
        )
        .await
        .unwrap();

        {
            let established = events.established.lock().unwrap();
            assert!(matches!(
                established.as_slice(),
                [crate::events::CoreEvent::UdpPortMappingEstablished {
                    local_listener,
                    mapped_listener,
                    backend,
                }] if local_listener == &listener_url()
                    && mapped_listener.as_str() == "udp://198.51.100.10:40125"
                    && backend == "igd"
            ));
        }
        assert_eq!(lease_state.drops.load(Ordering::SeqCst), 0);
        drop(resolved);
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while lease_state.drops.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(lease_state.drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn inband_probe_targets_dedups_and_skips_unusable_addresses() {
        let listeners: Vec<url::Url> = [
            "udp://0.0.0.0:11010",
            "udp://198.51.100.10:11010",
            "udp://198.51.100.10:0",
            "tcp://198.51.100.10:11010",
        ]
        .into_iter()
        .map(|url| url.parse().unwrap())
        .collect();
        let interfaces = [
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::UNSPECIFIED,
        ];
        let targets = inband_probe_targets(&listeners, &interfaces);
        assert_eq!(
            targets,
            vec![
                "10.0.0.2:11010".parse().unwrap(),
                "198.51.100.10:11010".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn inband_probe_targets_are_bounded() {
        let listeners: Vec<url::Url> = ["udp://0.0.0.0:11010"]
            .into_iter()
            .map(|url| url.parse().unwrap())
            .collect();
        let interfaces: Vec<Ipv4Addr> = (0..64)
            .map(|index| Ipv4Addr::new(10, 1, 0, index as u8 + 1))
            .collect();
        let targets = inband_probe_targets(&listeners, &interfaces);
        assert_eq!(targets.len(), INBAND_REFLECT_MAX_TARGETS);
    }

    #[tokio::test]
    async fn inband_observation_bypasses_stun_mapping() {
        let observed = "198.51.100.20:40126".parse().unwrap();
        let stun = MockStun::failing();

        let resolved = resolve_public_addr_with_policy(
            &stun,
            None,
            Arc::new(()),
            socket(),
            &listener_url(),
            false,
            Some(observed),
        )
        .await
        .unwrap();

        assert_eq!(resolved.mapped_addr, observed);
        assert!(resolved.port_mapping_lease.is_none());
        assert_eq!(stun.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn inband_reflector_rotation_skips_failures_and_caps_attempts() {
        let mut attempts = Vec::new();
        let observed = "198.51.100.30:40127".parse().unwrap();
        let result = try_inband_reflectors(vec![7, 8, 9, 10, 11], |peer_id| {
            attempts.push(peer_id);
            let addr = (peer_id == 9).then_some(observed);
            async move { addr }
        })
        .await;
        assert_eq!(result, Some(observed));
        assert_eq!(attempts, vec![7, 8, 9]);

        let mut attempts = Vec::new();
        let result = try_inband_reflectors(vec![1, 2, 3, 4, 5, 6], |peer_id| {
            attempts.push(peer_id);
            async move { None }
        })
        .await;
        assert_eq!(result, None);
        assert_eq!(attempts, vec![1, 2, 3, 4]);
    }

    #[test]
    fn managed_local_addresses_are_rejected() {
        let virtual_ipv4 = "10.144.0.2:1234".parse().unwrap();
        assert_eq!(
            managed_local_addr_error(virtual_ipv4, true, false),
            Some("local address is virtual ipv4")
        );
        assert_eq!(managed_local_addr_error(virtual_ipv4, false, false), None);

        let managed_ipv6 = SocketAddr::V6(SocketAddrV6::new(
            "fd00::1".parse::<Ipv6Addr>().unwrap(),
            1234,
            0,
            0,
        ));
        assert_eq!(
            managed_local_addr_error(managed_ipv6, false, true),
            Some("local address is easytier-managed ipv6")
        );
        assert_eq!(managed_local_addr_error(managed_ipv6, false, false), None);
    }
}
