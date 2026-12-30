//! Core-owned UDP hole-punch socket/session runtime.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{Arc, Weak},
    time::Instant,
};

use anyhow::Context as _;
use async_trait::async_trait;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use crate::{
    config::PeerId,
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
    LearnedReflectEndpointIpv4s, NONPUBLIC_REFLECT_COOLDOWN, NonPublicReflectCooldown,
    ProtocolUdpHolePunchTransportSink, ReflectProbe, ReflectProbeFailureReport,
    ReflectorHealthView, ReflectorProbeBreaker, ReflectorProbeHealthState,
    ReflectorPublicIpFetcher, UdpHolePunchConnector, UdpHolePunchPeerSource, UdpHolePunchRuntime,
    UdpHolePunchSignalError, UdpHolePunchSignaling, UdpPunchAcceptor, UdpPunchListener,
    UdpPunchSocket, UdpResolvedPublicAddr, UdpSymPunchLock,
    direct::{DirectCheckCoordinator, candidate_priority, sanitize_direct_candidates},
    rpc::{PeerRpcUdpHolePunchSignaling, UdpHolePunchRpcEndpoint, UdpHolePunchRpcSource},
    usable_reflect_endpoint_ipv4,
};

/// Max number of reflectors tried per address resolution attempt.
const INBAND_REFLECT_MAX_REFLECTORS: usize = 4;
/// Minimum interval between summary logs when in-band public mapping fails
/// and resolution falls back to STUN / port mapping.
const INBAND_FALLBACK_LOG_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);
/// Claim lifetime requested from a reflector for one observation attempt.
const INBAND_REFLECT_PROBE_TIMEOUT_MS: u32 = 800;
/// Probe rounds per reflector; each round is followed by one RPC poll.
const INBAND_REFLECT_PROBE_ROUNDS: usize = 3;
/// Delay between a probe round and the RPC poll that reads its observation.
const INBAND_REFLECT_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(80);
/// Upper bound on probe targets derived from one reflector's reply.
const INBAND_REFLECT_MAX_TARGETS: usize = 16;
/// Overall wall-clock budget per reflector observation (register RPC + probe
/// rounds/polls), so one slow reflector cannot stretch retries to 6+ seconds.
const INBAND_REFLECT_OBSERVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
/// Overall budget for Phase 2 candidate observations inside `prepare_direct_check`.
const INBAND_PHASE2_OBSERVE_BUDGET: std::time::Duration = std::time::Duration::from_millis(1800);
/// UPnP/NAT-PMP port mapping budget during Phase 2 candidate preparation.
const DIRECT_UPNP_MAP_BUDGET: std::time::Duration = std::time::Duration::from_millis(800);
/// Short-lived cache for Phase 1 public observations keyed by the local UDP
/// port they were observed from (NAT mappings are per local socket/port).
const INBAND_PUBLIC_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(20);
/// Upper bound on concurrent candidate check sockets per node.
const DIRECT_CHECK_MAX_CONCURRENT: usize = 32;
/// How often a reflector refreshes its public IPv4 using configured
/// public-IP probe URLs.
const REFLECTOR_PUBLIC_IP_URL_REFRESH: std::time::Duration = std::time::Duration::from_secs(300);
/// How often a reflector re-evaluates its local probe health so cooldown
/// expiry clears the advertised degraded flag even with zero inbound probes.
const REFLECTOR_HEALTH_SYNC_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);
/// Minimum delay between self-endpoint discovery attempts when no reachable
/// reflector endpoint is known yet.
const REFLECT_PEER_DISCOVERY_RETRY_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(3);
/// How often a reflector re-asks direct peers for its own public IPv4 once
/// at least one endpoint is known (NAT/EIP changes heal without config).
const REFLECT_PEER_DISCOVERY_REFRESH_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(60);
/// Direct peers asked per discovery round.
const REFLECT_PEER_DISCOVERY_MAX_PEERS: usize = 4;

/// Candidate probe destinations for one reflector: each usable interface IPv4
/// combined with every UDP listener port, plus concrete listener hosts (e.g.
/// manually mapped public addresses on a listener URL). Input order is kept
/// so the reflector's most trustworthy addresses (learned public endpoints,
/// then `public_ipv4`, then interfaces) survive the cap below.
pub(crate) fn inband_probe_targets_for(
    scheme: &str,
    listeners: &[url::Url],
    interface_ipv4s: &[Ipv4Addr],
) -> Vec<SocketAddr> {
    let mut ports: Vec<u16> = listeners
        .iter()
        .filter(|url| url.scheme() == scheme)
        .filter_map(|url| url.port())
        .filter(|port| *port != 0)
        .collect();
    ports.sort_unstable();
    ports.dedup();

    let mut targets = Vec::new();
    let push_once = |targets: &mut Vec<SocketAddr>, addr: SocketAddr| {
        if !targets.contains(&addr) {
            targets.push(addr);
        }
    };
    for ip in interface_ipv4s {
        if !usable_reflect_endpoint_ipv4(*ip) {
            continue;
        }
        for port in &ports {
            push_once(&mut targets, SocketAddr::V4(SocketAddrV4::new(*ip, *port)));
        }
    }
    for url in listeners {
        if url.scheme() != scheme {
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
        if port != 0 && usable_reflect_endpoint_ipv4(ip) {
            push_once(&mut targets, SocketAddr::V4(SocketAddrV4::new(ip, port)));
        }
    }
    targets.truncate(INBAND_REFLECT_MAX_TARGETS);
    targets
}

fn inband_probe_targets(listeners: &[url::Url], interface_ipv4s: &[Ipv4Addr]) -> Vec<SocketAddr> {
    inband_probe_targets_for("udp", listeners, interface_ipv4s)
}

/// Drop reflector interface IPv4s that belong to this node's own overlay /
/// virtual networks: probing them traverses our TUN, so the reflector only
/// observes the private overlay source instead of the public mapping.
pub(crate) fn usable_reflect_probe_interface_ipv4s(
    interface_ipv4s: &[Ipv4Addr],
    is_virtual_ipv4: impl Fn(&Ipv4Addr) -> bool,
) -> Vec<Ipv4Addr> {
    interface_ipv4s
        .iter()
        .copied()
        .filter(|ip| !is_virtual_ipv4(ip))
        .collect()
}

/// Post-filter synthesized probe targets (e.g. concrete listener URL hosts
/// that may still be inside a virtual network).
pub(crate) fn filter_reflect_probe_targets(
    targets: Vec<SocketAddr>,
    is_virtual_ipv4: impl Fn(&Ipv4Addr) -> bool,
) -> Vec<SocketAddr> {
    targets
        .into_iter()
        .filter(|target| match target.ip() {
            IpAddr::V4(ip) => !is_virtual_ipv4(&ip),
            IpAddr::V6(_) => true,
        })
        .collect()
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
        if let Some(observed) = attempt(peer_id).await
            && is_public_unicast_observed_addr(observed)
        {
            return Some(observed);
        }
    }
    None
}

/// Outcome of one in-band observation attempt against one reflector.
enum ReflectObserveOutcome {
    Observed(SocketAddr),
    /// The reflector observed the probe from a non-public source address
    /// (private / CGNAT / link-local / loopback), which happens when it shares
    /// a LAN or NAT with this node. It cannot serve as a public mapped address
    /// and must not stop reflection from trying other reflectors.
    ObservedNonPublic {
        addr: SocketAddr,
    },
    /// The probe was registered and UDP packets were sent, but the reflector
    /// never observed any of them within the attempt window.
    NoObservation {
        nonce: InbandProbeNonce,
        targets: Vec<SocketAddr>,
        reason: String,
    },
    /// The reflector declared itself degraded (temporarily not offering UDP
    /// probe service) or returned no usable probe targets.
    Unavailable {
        reason: String,
    },
    /// The reflector RPC itself failed (timeout/transport/rejected).
    Failed {
        nonce: InbandProbeNonce,
        error: UdpHolePunchSignalError,
    },
}

/// Classify a reflector's observed source address. Only globally routable
/// unicast addresses can serve as this node's public mapping.
fn classify_observed_addr(addr: SocketAddr) -> ReflectObserveOutcome {
    if is_public_unicast_observed_addr(addr) {
        ReflectObserveOutcome::Observed(addr)
    } else {
        ReflectObserveOutcome::ObservedNonPublic { addr }
    }
}

/// Observe this socket's public source address through one reflector.
async fn reflect_observe_via<S, G>(
    socket: &Arc<S>,
    signaling: &G,
    peer_id: crate::config::PeerId,
    is_virtual_ipv4: impl Fn(&Ipv4Addr) -> bool,
) -> ReflectObserveOutcome
where
    S: VirtualUdpSocket + 'static,
    G: UdpHolePunchSignaling,
{
    let nonce: InbandProbeNonce = rand::random();
    let request = ReflectProbe {
        nonce,
        timeout_ms: INBAND_REFLECT_PROBE_TIMEOUT_MS,
        // Endpoint hints are attached by the peer-RPC signaling layer from
        // the caller's own direct path to the reflector.
        reflector_endpoint_ipv4s: Vec::new(),
        observe_tcp: false,
    };
    let reply = match signaling.reflect_probe(peer_id, request.clone()).await {
        Ok(reply) => reply,
        Err(error) => {
            tracing::debug!(?error, %peer_id, "in-band reflect probe register failed");
            return ReflectObserveOutcome::Failed { nonce, error };
        }
    };
    if reply.udp_probe_degraded {
        let reason = if reply.degraded_reason.trim().is_empty() {
            "reflector declared UDP probe service degraded".to_owned()
        } else {
            reply.degraded_reason.clone()
        };
        return ReflectObserveOutcome::Unavailable { reason };
    }
    if let Some(observed) = reply.observed {
        return classify_observed_addr(observed);
    }
    let interface_ipv4s =
        usable_reflect_probe_interface_ipv4s(&reply.interface_ipv4s, &is_virtual_ipv4);
    let targets = filter_reflect_probe_targets(
        inband_probe_targets(&reply.udp_listeners, &interface_ipv4s),
        &is_virtual_ipv4,
    );
    if targets.is_empty() {
        tracing::debug!(
            %peer_id,
            listeners = reply.udp_listeners.len(),
            interface_ipv4s = reply.interface_ipv4s.len(),
            usable_interface_ipv4s = interface_ipv4s.len(),
            "in-band reflector returned no usable probe targets (virtual targets filtered)"
        );
        return ReflectObserveOutcome::NoObservation {
            nonce,
            targets,
            reason: "reflector returned no UDP probe targets".to_owned(),
        };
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
                if next.udp_probe_degraded {
                    let reason = if next.degraded_reason.trim().is_empty() {
                        "reflector declared UDP probe service degraded".to_owned()
                    } else {
                        next.degraded_reason.clone()
                    };
                    return ReflectObserveOutcome::Unavailable { reason };
                }
                if let Some(addr) = next.observed {
                    tracing::debug!(%peer_id, mapped_addr = %addr, "in-band reflect probe observed");
                    return classify_observed_addr(addr);
                }
            }
            Err(error) => {
                tracing::debug!(?error, %peer_id, "in-band reflect probe poll failed");
            }
        }
    }
    ReflectObserveOutcome::NoObservation {
        nonce,
        targets,
        reason: "udp_probe_no_observation".to_owned(),
    }
}

/// IP used by a `udp://` listener that is already a concrete public address
/// (not wildcard / private / link-local / CGNAT / loopback). When present the
/// reflector is its own authoritative endpoint and needs no self-discovery.
pub(crate) fn is_public_unicast_reflector_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let shared_address_space = octets[0] == 100 && (64..=127).contains(&octets[1]);
    usable_reflect_endpoint_ipv4(ip)
        && !ip.is_private()
        && !ip.is_link_local()
        && !shared_address_space
}

/// Whether a source address observed by an in-band reflector is a globally
/// routable unicast endpoint usable as this node's public mapping. A reflector
/// sharing a LAN or NAT with the caller observes the caller's private
/// interface address, which remote peers can never punch to; accepting it
/// silently breaks hole punching until another reflector is tried.
pub(crate) fn is_public_unicast_observed_addr(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(ip) => is_public_unicast_reflector_ipv4(ip),
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && (segments[0] & 0xffc0) != 0xfe80 // link-local fe80::/10
                && (segments[0] & 0xfe00) != 0xfc00 // unique local fc00::/7
        }
    }
}

fn listener_ipv4(url: &url::Url) -> Option<Ipv4Addr> {
    if url.scheme() != "udp" {
        return None;
    }
    match url.host()? {
        url::Host::Ipv4(ip) => Some(ip),
        url::Host::Domain(domain) => domain.parse::<Ipv4Addr>().ok(),
        url::Host::Ipv6(_) => None,
    }
}

fn concrete_public_listener_ipv4(listeners: &[url::Url]) -> Option<Ipv4Addr> {
    listeners
        .iter()
        .filter_map(listener_ipv4)
        .find(|ip| is_public_unicast_reflector_ipv4(*ip))
}

pub(crate) fn host_candidate_ipv4s(
    interface_ipv4s: Vec<Ipv4Addr>,
    is_virtual_ipv4: impl Fn(&Ipv4Addr) -> bool,
) -> Vec<Ipv4Addr> {
    let mut addrs: Vec<Ipv4Addr> = interface_ipv4s;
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
                && !is_virtual_ipv4(ip)
        })
        .collect()
}

async fn host_candidates<H, P>(
    host: &H,
    context: &SocketContext,
    local_port: u16,
    peer_source: &P,
) -> Vec<DirectCandidate>
where
    H: DirectConnectorHost,
    P: UdpHolePunchPeerSource,
{
    let ip_list = host
        .collect_ip_addrs(&context.clone().with_ip_version(IpVersion::V4))
        .await;
    // Only physical interface addresses qualify as Host candidates. Do NOT
    // synthesize Host candidates from STUN's public_ipv4 + local_port (NAT
    // external ports differ from local ports), and exclude the node's TUN /
    // virtual subnet / proxy CIDR addresses so probes never loop through our
    // own overlay tunnel.
    host_candidate_ipv4s(
        ip_list
            .interface_ipv4s
            .into_iter()
            .map(Ipv4Addr::from)
            .collect(),
        |ip| peer_source.is_virtual_network_ipv4(ip),
    )
    .into_iter()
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

    let inband_addr = inband_addr.filter(|addr| {
        let usable = is_public_unicast_observed_addr(*addr);
        if !usable {
            tracing::debug!(
                observed = %addr,
                "ignoring non-public in-band observed address; falling back to STUN mapping"
            );
        }
        usable
    });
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

/// Periodically refresh the reflector's health view and project its degraded
/// flag into peer feature flags. Without this, once callers filter out a
/// degraded reflector nobody calls `reflect_probe` anymore, so lazy cooldown
/// expiry would never run and `inband_reflector_degraded` would stick forever.
async fn run_reflector_health_sync<R>(runtime: Arc<R>, interval: std::time::Duration)
where
    R: UdpHolePunchRuntime,
{
    loop {
        runtime.reflector_probe_health();
        sleep(interval).await;
    }
}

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
    reflector_public_ip_fetcher: Option<Arc<dyn ReflectorPublicIpFetcher>>,
    reflector_url_probe_task: parking_lot::Mutex<Option<tokio_util::task::AbortOnDropHandle<()>>>,
    reflector_health_task: parking_lot::Mutex<Option<tokio_util::task::AbortOnDropHandle<()>>>,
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
        tcp_inband_reflect: Arc<InbandReflectRegistry>,
        local_listeners: Arc<dyn LocalListenerUrls>,
        reflector_public_ip_fetcher: Option<Arc<dyn ReflectorPublicIpFetcher>>,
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
            tcp_inband_reflect,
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
            reflector_public_ip_fetcher,
            reflector_url_probe_task: parking_lot::Mutex::new(None),
            reflector_health_task: parking_lot::Mutex::new(None),
        }
    }

    pub(crate) async fn start(&self) -> anyhow::Result<()> {
        let policy = self.peer_source.p2p_policy();
        // Hole punching is strictly opt-in: only `mode` allowing direct with
        // `udp_method = true` starts punch attempts. A reflector-only node
        // still registers the RPC service so it can answer ReflectProbe
        // without joining punch tasks. `off` registers nothing.
        if !policy.accepts_udp() && !policy.serves_reflector() {
            return Ok(());
        }
        self.server.start().await;
        self.peer_source
            .register_rpc_service(UdpHolePunchRpcServer::new(Arc::downgrade(&self.server)));
        if policy.initiates_udp() {
            self.client.run_as_client();
        }
        self.start_reflector_public_ip_probe_task();
        self.start_reflector_health_sync_task();
        Ok(())
    }

    fn start_reflector_health_sync_task(&self) {
        if !self.peer_source.p2p_policy().serves_reflector() {
            return;
        }
        let runtime = self.server.runtime().clone();
        let handle = tokio::spawn(run_reflector_health_sync(
            runtime,
            REFLECTOR_HEALTH_SYNC_INTERVAL,
        ));
        *self.reflector_health_task.lock() = Some(tokio_util::task::AbortOnDropHandle::new(handle));
    }

    fn start_reflector_public_ip_probe_task(&self) {
        if !self.peer_source.p2p_policy().serves_reflector() {
            return;
        }
        let urls = self.peer_source.reflector_public_ip_urls();
        if urls.is_empty() {
            return;
        }
        let Some(fetcher) = self.reflector_public_ip_fetcher.clone() else {
            tracing::warn!(
                ?urls,
                "reflector_public_ip_urls is configured but this build cannot perform HTTPS requests; ignoring"
            );
            return;
        };
        let runtime = self.server.runtime().clone();
        let handle = tokio::spawn(async move {
            loop {
                for raw in &urls {
                    let Ok(url) = url::Url::parse(raw) else {
                        continue;
                    };
                    match fetcher.fetch_ipv4(&url).await {
                        Ok(ip) if is_public_unicast_reflector_ipv4(ip) => {
                            tracing::debug!(
                                %url,
                                %ip,
                                "reflector public IPv4 hint fetched from probe URL"
                            );
                            runtime.record_reflector_url_ipv4(ip);
                        }
                        Ok(ip) => {
                            tracing::warn!(
                                %url,
                                %ip,
                                "reflector public-IP probe URL returned a non-public IPv4; ignoring"
                            );
                        }
                        Err(error) => {
                            tracing::warn!(
                                ?error,
                                %url,
                                "failed to fetch reflector public IPv4 from probe URL"
                            );
                        }
                    }
                }
                sleep(REFLECTOR_PUBLIC_IP_URL_REFRESH).await;
            }
        });
        *self.reflector_url_probe_task.lock() =
            Some(tokio_util::task::AbortOnDropHandle::new(handle));
    }

    pub(crate) async fn stop(&self) {
        self.reflector_url_probe_task.lock().take();
        self.reflector_health_task.lock().take();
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
    tcp_inband_reflect: Arc<InbandReflectRegistry>,
    local_listeners: Arc<dyn LocalListenerUrls>,
    learned_reflect_ipv4s: LearnedReflectEndpointIpv4s,
    url_reflect_ipv4s: LearnedReflectEndpointIpv4s,
    reflector_health: Arc<ReflectorProbeHealthState>,
    reflector_breaker: ReflectorProbeBreaker,
    nonpublic_reflect_cooldown: NonPublicReflectCooldown,
    last_reflect_failure: parking_lot::Mutex<Option<String>>,
    last_inband_fallback_log: parking_lot::Mutex<Option<std::time::Instant>>,
    last_reflect_peer_discovery: parking_lot::Mutex<Option<std::time::Instant>>,
    direct_check_permits: Arc<Semaphore>,
    direct_check_coordinator: Arc<DirectCheckCoordinator>,
    inband_public_cache: parking_lot::Mutex<HashMap<u16, (std::time::Instant, SocketAddr)>>,
}

fn get_cached_public_observation(
    cache: &parking_lot::Mutex<HashMap<u16, (std::time::Instant, SocketAddr)>>,
    port: u16,
    now: std::time::Instant,
) -> Option<SocketAddr> {
    if port == 0 {
        return None;
    }
    let mut entries = cache.lock();
    entries.retain(|_, (at, _)| now.saturating_duration_since(*at) < INBAND_PUBLIC_CACHE_TTL);
    entries.get(&port).map(|(_, addr)| *addr)
}

fn put_cached_public_observation(
    cache: &parking_lot::Mutex<HashMap<u16, (std::time::Instant, SocketAddr)>>,
    port: u16,
    addr: SocketAddr,
    now: std::time::Instant,
) {
    if port == 0 || addr.port() == 0 || !is_public_unicast_observed_addr(addr) {
        return;
    }
    let mut entries = cache.lock();
    if entries.len() > 32 {
        entries.clear();
    }
    entries.insert(port, (now, addr));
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
        tcp_inband_reflect: Arc<InbandReflectRegistry>,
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
            tcp_inband_reflect,
            local_listeners,
            learned_reflect_ipv4s: LearnedReflectEndpointIpv4s::default(),
            url_reflect_ipv4s: LearnedReflectEndpointIpv4s::default(),
            reflector_health: Arc::new(ReflectorProbeHealthState::new()),
            reflector_breaker: ReflectorProbeBreaker::default(),
            nonpublic_reflect_cooldown: NonPublicReflectCooldown::default(),
            last_reflect_failure: parking_lot::Mutex::new(None),
            last_inband_fallback_log: parking_lot::Mutex::new(None),
            last_reflect_peer_discovery: parking_lot::Mutex::new(None),
            direct_check_permits: Arc::new(Semaphore::new(DIRECT_CHECK_MAX_CONCURRENT)),
            direct_check_coordinator: Arc::new(DirectCheckCoordinator::new()),
            inband_public_cache: parking_lot::Mutex::new(HashMap::new()),
        }
    }

    fn session_layer(&self, socket: Arc<HostUdpSocket<H>>) -> Arc<CoreUdpSessionLayer<H>> {
        Arc::new(UdpSessionLayer::new_with_parts(
            socket,
            self.host.clone(),
            // The legacy unauthenticated STUN responder has been retired.
            false,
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
        let reflect_failure = if inband_addr.is_none() {
            self.last_reflect_failure.lock().clone()
        } else {
            None
        };
        let resolved = resolve_public_addr_with_policy(
            self.stun.as_ref(),
            self.platform.clone(),
            self.events.clone(),
            socket,
            &local_listener,
            !self.peer_source.p2p_policy().udp_port_mapping_active(),
            inband_addr,
        )
        .await;
        match (resolved, reflect_failure) {
            (Err(error), Some(reason)) => Err(error).context(format!(
                "in-band reflector probe failed before STUN fallback: {reason}"
            )),
            (result, _) => result,
        }
    }

    /// Run one observation attempt through `peer_id`, updating the local
    /// circuit breaker, reporting failures back to the reflector and logging
    /// sustained failures. Returns `Some(addr)` only on success.
    async fn observe_via_reflector<G>(
        &self,
        socket: &Arc<HostUdpSocket<H>>,
        signaling: &G,
        peer_id: PeerId,
    ) -> Option<SocketAddr>
    where
        G: UdpHolePunchSignaling,
    {
        let now = Instant::now();
        if self.nonpublic_reflect_cooldown.in_cooldown(peer_id, now) {
            tracing::debug!(
                %peer_id,
                "skipping reflector for public mapping after recent non-public observation"
            );
            *self.last_reflect_failure.lock() = Some(format!(
                "reflector peer {peer_id} recently observed a non-public source address; skipped for cooldown"
            ));
            return None;
        }
        if !self.reflector_breaker.allow(peer_id, now) {
            tracing::debug!(
                %peer_id,
                "skipping failing in-band reflector until circuit-breaker cooldown"
            );
            *self.last_reflect_failure.lock() = Some(format!(
                "reflector peer {peer_id} skipped temporarily after repeated probe failures"
            ));
            return None;
        }
        let outcome = match tokio::time::timeout(
            INBAND_REFLECT_OBSERVE_TIMEOUT,
            reflect_observe_via(socket, signaling, peer_id, |ip| {
                self.peer_source.is_virtual_network_ipv4(ip)
            }),
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(_) => {
                let view = self
                    .reflector_breaker
                    .record_failure(peer_id, Instant::now());
                *self.last_reflect_failure.lock() = Some(format!(
                    "reflector peer {peer_id} observation exceeded {}ms deadline",
                    INBAND_REFLECT_OBSERVE_TIMEOUT.as_millis()
                ));
                tracing::debug!(
                    %peer_id,
                    failures = view.failures,
                    breaker_opened = view.opened,
                    "in-band reflector observation exceeded time budget; trying next option"
                );
                return None;
            }
        };
        match outcome {
            ReflectObserveOutcome::Observed(addr) => {
                self.nonpublic_reflect_cooldown.clear(peer_id);
                self.reflector_breaker.record_success(peer_id);
                *self.last_reflect_failure.lock() = None;
                Some(addr)
            }
            ReflectObserveOutcome::ObservedNonPublic { addr } => {
                // The reflector works and observed our UDP packets, but the
                // observation (e.g. our LAN IP when it shares our network) is
                // useless as a public mapping. Cool it down for public mapping
                // so retries don't keep re-probing it, without counting a probe
                // failure or marking the reflector degraded.
                self.nonpublic_reflect_cooldown
                    .record(peer_id, Instant::now());
                self.reflector_breaker.record_success(peer_id);
                *self.last_reflect_failure.lock() = Some(format!(
                    "reflector peer {peer_id} observed non-public address {addr}; ignored"
                ));
                tracing::info!(
                    %peer_id,
                    observed = %addr,
                    cooldown_secs = NONPUBLIC_REFLECT_COOLDOWN.as_secs(),
                    "in-band reflector observed a non-public source address (likely same LAN/NAT); skipping it for public mapping"
                );
                None
            }
            ReflectObserveOutcome::NoObservation {
                nonce,
                targets,
                reason,
            } => {
                let view = self
                    .reflector_breaker
                    .record_failure(peer_id, Instant::now());
                *self.last_reflect_failure.lock() = Some(format!(
                    "reflector peer {peer_id} registered the probe but never observed UDP probe packets ({reason}); tried {} target(s)",
                    targets.len()
                ));
                if view.warn_now {
                    tracing::warn!(
                        %peer_id,
                        failures = view.failures,
                        breaker_opened = view.opened,
                        targets = ?targets,
                        reason = %reason,
                        "in-band reflector probe timed out: reflector registered the probe but did not observe UDP packets; \
                         reflector UDP listener may be unreachable/unmapped"
                    );
                }
                let report = ReflectProbeFailureReport {
                    nonce,
                    reason,
                    probed_targets: targets,
                };
                if let Err(error) = signaling
                    .report_reflect_probe_failure(peer_id, report)
                    .await
                {
                    tracing::debug!(
                        ?error,
                        %peer_id,
                        "failed to deliver reflector probe failure report"
                    );
                }
                None
            }
            ReflectObserveOutcome::Unavailable { reason } => {
                let view = self
                    .reflector_breaker
                    .mark_degraded(peer_id, Instant::now());
                *self.last_reflect_failure.lock() = Some(format!(
                    "reflector peer {peer_id} declared UDP probe service unavailable ({reason})"
                ));
                if view.warn_now {
                    tracing::warn!(
                        %peer_id,
                        %reason,
                        "in-band reflector declared its UDP probe service degraded; skipping it for cooldown"
                    );
                }
                None
            }
            ReflectObserveOutcome::Failed { nonce, error } => {
                let view = self
                    .reflector_breaker
                    .record_failure(peer_id, Instant::now());
                *self.last_reflect_failure.lock() = Some(format!(
                    "reflector peer {peer_id} probe RPC failed ({error})"
                ));
                if view.warn_now {
                    tracing::warn!(
                        ?error,
                        %peer_id,
                        failures = view.failures,
                        breaker_opened = view.opened,
                        "in-band reflector probe failed at RPC layer; reflector may be unreachable or not serving reflection"
                    );
                }
                if matches!(error, UdpHolePunchSignalError::Timeout) {
                    // Best-effort feedback: if the RPC is only transiently
                    // slow the reflector can still record the failure.
                    let report = ReflectProbeFailureReport {
                        nonce,
                        reason: "reflect_probe_rpc_timeout".to_owned(),
                        probed_targets: Vec::new(),
                    };
                    if let Err(report_error) = signaling
                        .report_reflect_probe_failure(peer_id, report)
                        .await
                    {
                        tracing::debug!(
                            ?report_error,
                            %peer_id,
                            "failed to deliver reflector RPC timeout report"
                        );
                    }
                }
                None
            }
        }
    }

    async fn collect_inband_observations(
        &self,
        socket: &Arc<HostUdpSocket<H>>,
        signaling: &PeerRpcUdpHolePunchSignaling<P>,
        reflectors: Vec<PeerId>,
    ) -> Vec<(PeerId, SocketAddr)> {
        let probes = reflectors
            .into_iter()
            .take(INBAND_REFLECT_MAX_REFLECTORS)
            .map(|peer_id| async move {
                let observed = self.observe_via_reflector(socket, signaling, peer_id).await;
                (peer_id, observed)
            });
        // Collect all probes that finish within the Phase 2 budget and keep
        // the partial (already completed) results on deadline instead of
        // blocking an RPC handler past its client timeout.
        let mut pending: futures::stream::FuturesUnordered<_> = probes.into_iter().collect();
        let mut observations = Vec::new();
        let collect = async {
            while let Some((peer_id, observed)) = futures::StreamExt::next(&mut pending).await {
                if let Some(addr) = observed {
                    observations.push((peer_id, addr));
                }
            }
        };
        let _ = tokio::time::timeout(INBAND_PHASE2_OBSERVE_BUDGET, collect).await;
        observations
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
        // UDP punching; otherwise the node stays passive.
        if !self.peer_source.p2p_policy().accepts_udp() {
            return None;
        }
        *self.last_reflect_failure.lock() = None;
        let reflectors = self.peer_source.inband_reflect_candidates().await;
        if reflectors.is_empty() {
            return None;
        }
        let local_port = socket.local_addr().map(|addr| addr.port()).unwrap_or(0);
        if let Some(cached) = get_cached_public_observation(
            &self.inband_public_cache,
            local_port,
            std::time::Instant::now(),
        ) {
            tracing::debug!(%cached, local_port, "reusing cached in-band public mapping");
            return Some(cached);
        }
        let signaling = PeerRpcUdpHolePunchSignaling::new(self.peer_source.clone());
        let resolved = try_inband_reflectors(reflectors.clone(), |peer_id| {
            self.observe_via_reflector(socket, &signaling, peer_id)
        })
        .await;
        if let Some(addr) = resolved {
            put_cached_public_observation(
                &self.inband_public_cache,
                local_port,
                addr,
                std::time::Instant::now(),
            );
        }
        if resolved.is_none() {
            // Surface why no in-band public mapping is used at the default info
            // log level (rate-limited so recurring listener retries stay quiet).
            let now = Instant::now();
            let non_public_cooldown = reflectors
                .iter()
                .filter(|peer_id| self.nonpublic_reflect_cooldown.in_cooldown(**peer_id, now))
                .count();
            let mut last_log = self.last_inband_fallback_log.lock();
            let due = last_log
                .is_none_or(|prev| now.duration_since(prev) >= INBAND_FALLBACK_LOG_INTERVAL);
            if due {
                *last_log = Some(now);
                let reason = self.last_reflect_failure.lock().clone();
                tracing::info!(
                    candidates = reflectors.len(),
                    non_public_cooldown,
                    reason = reason.as_deref().unwrap_or("no usable observation"),
                    "in-band public mapping unavailable; falling back to STUN/port mapping"
                );
            }
        }
        resolved
    }

    /// Ask directly connected peers which IPv4 endpoint they see for us. A
    /// reflector behind 1:1 NAT / EIP / port forwarding only knows private
    /// interface addresses; if it dialed a peer (e.g. a public server) and
    /// nobody dialed it, that peer's view of our connection source is the
    /// only behavioral source of our public IPv4.
    async fn learn_reflect_endpoint_from_direct_peers(&self) {
        if !self.peer_source.p2p_policy().serves_reflector() {
            return;
        }
        let has_known = !self.learned_reflect_ipv4s.snapshot().is_empty();
        let now = std::time::Instant::now();
        {
            let mut last = self.last_reflect_peer_discovery.lock();
            let due = match *last {
                None => !has_known,
                Some(previous) => {
                    let interval = if has_known {
                        REFLECT_PEER_DISCOVERY_REFRESH_INTERVAL
                    } else {
                        REFLECT_PEER_DISCOVERY_RETRY_INTERVAL
                    };
                    now.duration_since(previous) >= interval
                }
            };
            if !due {
                // Start the refresh timer once we have endpoint knowledge from
                // direct callers, so the refresh fires periodically.
                if last.is_none() {
                    *last = Some(now);
                }
                return;
            }
            *last = Some(now);
        }

        let my_peer_id = UdpHolePunchPeerSource::local_peer_id(self.peer_source.as_ref());
        let mut peers: Vec<PeerId> = self
            .peer_source
            .candidates()
            .await
            .into_iter()
            .filter(|candidate| candidate.has_direct_connection && candidate.peer_id != my_peer_id)
            .map(|candidate| candidate.peer_id)
            .collect();
        peers.sort_unstable();
        peers.dedup();
        peers.truncate(REFLECT_PEER_DISCOVERY_MAX_PEERS);
        if peers.is_empty() {
            return;
        }

        let peer_source = self.peer_source.clone();
        let learned: Vec<Ipv4Addr> = futures::future::join_all(peers.into_iter().map(|peer_id| {
            let peer_source = peer_source.clone();
            async move { peer_source.observed_self_ipv4s_via_peer(peer_id).await }
        }))
        .await
        .into_iter()
        .flatten()
        .filter(|ip| usable_reflect_endpoint_ipv4(*ip))
        .collect();
        if learned.is_empty() {
            return;
        }
        tracing::debug!(
            ?learned,
            "reflector learned own public endpoint from directly connected peers"
        );
        self.learned_reflect_ipv4s.record(learned);
    }

    fn collect_reflector_listeners(&self) -> Vec<url::Url> {
        self.collect_reflector_listeners_for("udp")
    }

    fn collect_reflector_tcp_listeners(&self) -> Vec<url::Url> {
        self.collect_reflector_listeners_for("tcp")
    }

    fn collect_reflector_listeners_for(&self, scheme: &str) -> Vec<url::Url> {
        let mut listeners: Vec<url::Url> = self
            .local_listeners
            .local_listener_urls()
            .into_iter()
            .filter(|url| url.scheme() == scheme)
            .collect();
        listeners.extend(
            self.host
                .mapped_listeners()
                .into_iter()
                .filter(|url| url.scheme() == scheme),
        );
        listeners.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        listeners.dedup();
        listeners
    }

    fn sync_reflector_degraded(&self, degraded: bool) {
        if self.peer_source.p2p_policy().serves_reflector() {
            self.peer_source.set_reflector_degraded(degraded);
        }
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
        // Only advertise and serve reflection when the policy enables the
        // reflector role; otherwise ReflectProbe fails and no claim is recorded.
        self.peer_source
            .p2p_policy()
            .serves_udp_reflector()
            .then(|| self.inband_reflect.clone())
    }

    fn tcp_inband_reflect_registry(&self) -> Option<Arc<InbandReflectRegistry>> {
        // TCP reflection is offered only when the policy enables the reflector
        // role and this node actually has a `tcp://` listener to classify.
        self.peer_source
            .p2p_policy()
            .serves_tcp_reflector()
            .then(|| self.tcp_inband_reflect.clone())
    }

    async fn local_reflect_tcp_listeners(&self) -> Vec<url::Url> {
        self.collect_reflector_tcp_listeners()
    }

    fn inband_direct_enabled(&self) -> bool {
        self.peer_source.p2p_policy().accepts_udp()
    }

    fn initiates_inband_direct(&self) -> bool {
        self.peer_source.p2p_policy().initiates_udp()
    }

    fn local_peer_id(&self) -> Option<crate::config::PeerId> {
        Some(<P as UdpHolePunchPeerSource>::local_peer_id(
            self.peer_source.as_ref(),
        ))
    }

    async fn local_reflect_addrs(&self) -> (Vec<url::Url>, Vec<Ipv4Addr>) {
        let listeners = self.collect_reflector_listeners();
        // A listener bound to a concrete public IPv4 is already the
        // authoritative reachable endpoint: no peer query, no learned cache,
        // and no URL hint is needed.
        if let Some(public_ip) = concrete_public_listener_ipv4(&listeners) {
            return (listeners, vec![public_ip]);
        }

        // If no peer has told us our endpoint yet, ask direct peers what source
        // IPv4 they observe for us. Covers relay-only topologies where nobody
        // dials this reflector directly (e.g. it dials a public server).
        self.learn_reflect_endpoint_from_direct_peers().await;
        let ip_list = self
            .host
            .collect_ip_addrs(&self.socket_context.clone().with_ip_version(IpVersion::V4))
            .await;
        // Order matters: the caller probes these in order and caps the target
        // list, so verified reachable endpoints (learned from peers that
        // actually dialed this node, then any host-reported public IPv4, then
        // configured URL hints) go before local interface addresses.
        let mut interface_ipv4s: Vec<Ipv4Addr> = self.learned_reflect_ipv4s.snapshot();
        if let Some(public_ipv4) = ip_list.public_ipv4 {
            let public_ipv4 = Ipv4Addr::from(public_ipv4);
            if usable_reflect_endpoint_ipv4(public_ipv4) && !interface_ipv4s.contains(&public_ipv4)
            {
                interface_ipv4s.push(public_ipv4);
            }
        }
        for ip in self.url_reflect_ipv4s.snapshot() {
            if usable_reflect_endpoint_ipv4(ip) && !interface_ipv4s.contains(&ip) {
                interface_ipv4s.push(ip);
            }
        }
        let mut host_ipv4s: Vec<Ipv4Addr> = ip_list
            .interface_ipv4s
            .into_iter()
            .map(Ipv4Addr::from)
            .collect();
        host_ipv4s.sort_unstable();
        host_ipv4s.dedup();
        for ip in host_ipv4s {
            // Only globally routable physical addresses are useful probe
            // targets: private / overlay / virtual interface addresses would
            // either be unreachable or reflect a non-public source back.
            if is_public_unicast_reflector_ipv4(ip)
                && !self.peer_source.is_virtual_network_ipv4(&ip)
                && !interface_ipv4s.contains(&ip)
            {
                interface_ipv4s.push(ip);
            }
        }

        (listeners, interface_ipv4s)
    }

    fn record_reflect_endpoint_ipv4s(&self, ipv4s: &[Ipv4Addr]) {
        // Public listeners are authoritative; ignore peer-reported hints so a
        // stale/malicious hint cannot outrank the real bound address.
        if concrete_public_listener_ipv4(&self.collect_reflector_listeners()).is_some() {
            return;
        }
        self.learned_reflect_ipv4s.record(ipv4s.iter().copied());
    }

    fn record_reflector_url_ipv4(&self, ip: Ipv4Addr) {
        if usable_reflect_endpoint_ipv4(ip) {
            self.url_reflect_ipv4s.record([ip]);
        }
    }

    fn reflector_probe_health(&self) -> ReflectorHealthView {
        let view = self.reflector_health.view(Instant::now());
        self.sync_reflector_degraded(view.degraded);
        view
    }

    fn note_reflector_probe_failure(&self, reason: &str) -> ReflectorHealthView {
        let view = self.reflector_health.record_failure(Instant::now(), reason);
        self.sync_reflector_degraded(view.degraded);
        view
    }

    fn note_reflector_probe_success(&self) -> ReflectorHealthView {
        let view = self.reflector_health.record_success(Instant::now());
        self.sync_reflector_degraded(view.degraded);
        view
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

    fn direct_check_coordinator(&self) -> Option<Arc<DirectCheckCoordinator>> {
        Some(self.direct_check_coordinator.clone())
    }

    fn has_direct_peer_connection(&self, peer_id: PeerId) -> bool {
        self.peer_source.has_direct_peer_connection(peer_id)
    }

    fn is_virtual_network_ipv4(&self, ip: &Ipv4Addr) -> bool {
        self.peer_source.is_virtual_network_ipv4(ip)
    }

    fn udp_port_mapping_active(&self) -> bool {
        self.peer_source.p2p_policy().udp_port_mapping_active()
    }

    async fn prepare_direct_check(
        &self,
        local: DirectAttemptId,
    ) -> anyhow::Result<Option<DirectCheckSetup>> {
        if !self.peer_source.p2p_policy().accepts_udp() {
            tracing::debug!(
                "in-band direct: punching is not enabled by the effective p2p policy; skipping check"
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

        let signaling = PeerRpcUdpHolePunchSignaling::new(self.peer_source.clone());
        let reflectors = self.peer_source.inband_reflect_candidates().await;
        // Run best-effort UPnP mapping and reflector observations concurrently
        // with explicit budgets so candidate preparation finishes in ~1.8s.
        let map_future = async {
            let platform = self.platform.clone()?;
            if !self.peer_source.p2p_policy().udp_port_mapping_active() {
                return None;
            }
            match tokio::time::timeout(
                DIRECT_UPNP_MAP_BUDGET,
                start_udp_port_mapping(platform, self.events.clone(), &local_listener),
            )
            .await
            {
                Ok(Ok(lease)) => lease,
                Ok(Err(error)) => {
                    tracing::debug!(?error, "direct check udp port mapping failed");
                    None
                }
                Err(_) => {
                    tracing::debug!("direct check udp port mapping timed out");
                    None
                }
            }
        };
        let (lease, observations, host_candidates) = tokio::join!(
            map_future,
            self.collect_inband_observations(&socket, &signaling, reflectors),
            host_candidates(
                self.host.as_ref(),
                &self.socket_context,
                local_port,
                self.peer_source.as_ref(),
            ),
        );
        let mut candidates = host_candidates;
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
            false,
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
        reported: Mutex<Vec<SocketAddr>>,
    }

    impl MockStun {
        fn succeeds_with(mapped_addr: SocketAddr) -> Self {
            Self {
                mapped_addr,
                fail: false,
                calls: AtomicUsize::new(0),
                reported: Mutex::new(Vec::new()),
            }
        }

        fn failing() -> Self {
            Self {
                mapped_addr: "0.0.0.0:0".parse().unwrap(),
                fail: true,
                calls: AtomicUsize::new(0),
                reported: Mutex::new(Vec::new()),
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

        fn report_observed_public_addr(&self, addr: SocketAddr) {
            self.reported.lock().unwrap().push(addr);
        }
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
    fn reflect_probe_targets_skip_virtual_addresses() {
        let listeners: Vec<url::Url> = [
            "udp://0.0.0.0:11010",
            "udp://203.0.113.7:11010",
            "udp://172.31.17.99:11010",
        ]
        .into_iter()
        .map(|url| url.parse().unwrap())
        .collect();
        let interfaces = [
            Ipv4Addr::new(172, 31, 17, 88), // talen TUN / virtual subnet
            Ipv4Addr::new(203, 0, 113, 10), // physical / public interface
            Ipv4Addr::new(192, 168, 1, 5),  // physical LAN interface
        ];
        let is_virtual = |ip: &Ipv4Addr| ip.octets()[..3] == [172, 31, 17];
        let usable = usable_reflect_probe_interface_ipv4s(&interfaces, is_virtual);
        assert_eq!(
            usable,
            vec![
                Ipv4Addr::new(203, 0, 113, 10),
                Ipv4Addr::new(192, 168, 1, 5)
            ]
        );
        let targets =
            filter_reflect_probe_targets(inband_probe_targets(&listeners, &usable), is_virtual);
        assert_eq!(
            targets,
            vec![
                "203.0.113.10:11010".parse::<SocketAddr>().unwrap(),
                "192.168.1.5:11010".parse::<SocketAddr>().unwrap(),
                "203.0.113.7:11010".parse::<SocketAddr>().unwrap(),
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

    #[test]
    fn inband_probe_targets_keep_leading_learned_endpoint_under_cap() {
        let listeners: Vec<url::Url> = ["udp://0.0.0.0:41990"]
            .into_iter()
            .map(|url| url.parse().unwrap())
            .collect();
        // Reflector reports its learned public endpoint first, then its
        // container/private interfaces.
        let mut interfaces = vec![Ipv4Addr::new(203, 0, 113, 10)];
        interfaces.extend((0..32).map(|index| Ipv4Addr::new(172, 17, 0, index as u8 + 1)));
        let targets = inband_probe_targets(&listeners, &interfaces);
        assert_eq!(targets.len(), INBAND_REFLECT_MAX_TARGETS);
        assert_eq!(targets[0], "203.0.113.10:41990".parse().unwrap());
    }

    #[test]
    fn host_candidate_ipv4s_exclude_virtual_and_special_ips() {
        let filtered = host_candidate_ipv4s(
            vec![
                Ipv4Addr::new(10, 10, 16, 1),  // TUN / proxy CIDR IP
                Ipv4Addr::new(192, 168, 1, 5), // LAN physical interface
                Ipv4Addr::new(192, 168, 1, 5), // duplicate
                Ipv4Addr::new(10, 10, 16, 2),  // inside virtual subnet
                Ipv4Addr::new(127, 0, 0, 1),   // loopback
                Ipv4Addr::new(169, 254, 1, 1), // link-local
                Ipv4Addr::new(0, 0, 0, 0),     // unspecified
                Ipv4Addr::new(224, 0, 0, 1),   // multicast
                Ipv4Addr::new(255, 255, 255, 255),
            ],
            |ip| *ip == Ipv4Addr::new(10, 10, 16, 1) || *ip == Ipv4Addr::new(10, 10, 16, 2),
        );
        assert_eq!(filtered, vec![Ipv4Addr::new(192, 168, 1, 5)]);
    }

    #[test]
    fn inband_public_cache_is_scoped_per_local_port_ttl_and_public() {
        let cache = parking_lot::Mutex::new(HashMap::new());
        let t0 = std::time::Instant::now();
        let public: SocketAddr = "117.144.66.20:13326".parse().unwrap();
        put_cached_public_observation(&cache, 49237, public, t0);

        assert_eq!(
            get_cached_public_observation(&cache, 49237, t0),
            Some(public)
        );
        // Another socket's local port must not reuse this socket's NAT port.
        assert_eq!(get_cached_public_observation(&cache, 55681, t0), None);
        // Non-public observations are never cached as public mappings.
        put_cached_public_observation(&cache, 53001, "172.31.17.88:53001".parse().unwrap(), t0);
        put_cached_public_observation(&cache, 53002, "100.64.0.5:12345".parse().unwrap(), t0);
        assert_eq!(get_cached_public_observation(&cache, 53001, t0), None);
        assert_eq!(get_cached_public_observation(&cache, 53002, t0), None);

        // Expires after TTL.
        let after = t0 + INBAND_PUBLIC_CACHE_TTL + std::time::Duration::from_millis(1);
        assert_eq!(get_cached_public_observation(&cache, 49237, after), None);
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
        assert_eq!(*stun.reported.lock().unwrap(), vec![observed]);
    }

    #[test]
    fn observed_addr_classification_rejects_non_public_addresses() {
        for addr in [
            "203.0.113.10:40123",
            "198.51.100.20:40126",
            "8.8.8.8:1234",
            "[2001:db8::1]:40123",
        ] {
            let addr: SocketAddr = addr.parse().unwrap();
            assert!(
                is_public_unicast_observed_addr(addr),
                "expected {addr} to be usable as a public mapping"
            );
            assert!(matches!(
                classify_observed_addr(addr),
                ReflectObserveOutcome::Observed(observed) if observed == addr
            ));
        }
        for addr in [
            "172.31.17.88:64156",
            "10.0.0.2:1234",
            "192.168.1.5:1234",
            "100.64.1.2:1234",
            "169.254.1.2:1234",
            "127.0.0.1:1234",
            "0.0.0.0:0",
            "224.0.0.1:1234",
            "255.255.255.255:1234",
            "[fe80::1]:1234",
            "[fc00::1]:1234",
            "[::1]:1234",
            "[::]:1234",
        ] {
            let addr: SocketAddr = addr.parse().unwrap();
            assert!(
                !is_public_unicast_observed_addr(addr),
                "expected {addr} to be rejected as a public mapping"
            );
            assert!(matches!(
                classify_observed_addr(addr),
                ReflectObserveOutcome::ObservedNonPublic { addr: rejected } if rejected == addr
            ));
        }
    }

    #[tokio::test]
    async fn inband_private_observation_is_ignored_and_stun_is_used() {
        let stun_mapped: SocketAddr = "198.51.100.8:40123".parse().unwrap();
        let stun = MockStun::succeeds_with(stun_mapped);

        let resolved = resolve_public_addr_with_policy(
            &stun,
            None,
            Arc::new(()),
            socket(),
            &listener_url(),
            false,
            Some("172.31.17.88:64156".parse().unwrap()),
        )
        .await
        .unwrap();

        assert_eq!(resolved.mapped_addr, stun_mapped);
        assert_eq!(stun.calls.load(Ordering::SeqCst), 1);
        assert!(stun.reported.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn inband_private_observation_without_stun_fails() {
        let result = resolve_public_addr_with_policy(
            &MockStun::failing(),
            None,
            Arc::new(()),
            socket(),
            &listener_url(),
            false,
            Some("172.31.17.88:64156".parse().unwrap()),
        )
        .await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn inband_reflector_rotation_skips_non_public_observations() {
        let mut attempts = Vec::new();
        let public: SocketAddr = "203.0.113.30:40127".parse().unwrap();
        let result = try_inband_reflectors(vec![7, 8, 9], |peer_id| {
            attempts.push(peer_id);
            let addr: Option<SocketAddr> = match peer_id {
                7 => Some("172.31.17.88:64156".parse().unwrap()),
                8 => Some(public),
                _ => None,
            };
            async move { addr }
        })
        .await;
        assert_eq!(result, Some(public));
        assert_eq!(attempts, vec![7, 8]);
    }

    #[test]
    fn public_listener_short_circuits_reflector_address_discovery() {
        let public_listener: url::Url = "udp://203.0.113.7:41990".parse().unwrap();
        assert_eq!(
            concrete_public_listener_ipv4(&[public_listener]),
            Some(Ipv4Addr::new(203, 0, 113, 7))
        );

        // Wildcard, private, CGNAT and link-local listeners still need learning.
        for url in [
            "udp://0.0.0.0:41990",
            "udp://192.168.1.5:41990",
            "udp://10.0.0.2:41990",
            "udp://100.64.1.2:41990",
            "udp://169.254.1.2:41990",
            "udp://reflector.example.com:41990",
        ] {
            let url: url::Url = url.parse().unwrap();
            assert_eq!(
                concrete_public_listener_ipv4(&[url.clone()]),
                None,
                "unexpected short circuit for {url}"
            );
        }
    }

    #[test]
    fn inband_probe_targets_put_public_listener_first() {
        let listeners = vec![
            "udp://0.0.0.0:41990".parse::<url::Url>().unwrap(),
            "udp://203.0.113.7:41990".parse::<url::Url>().unwrap(),
        ];
        // local_reflect_addrs() short-circuits to the public listener IPv4,
        // so that address is the first probe target and deduplicates the
        // concrete listener entry.
        let targets = inband_probe_targets(&listeners, &[Ipv4Addr::new(203, 0, 113, 7)]);
        assert_eq!(targets[0], SocketAddr::from(([203, 0, 113, 7], 41990)));
        assert_eq!(targets.len(), 1);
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

    struct HealthSyncMockRuntime {
        health: Arc<ReflectorProbeHealthState>,
        degraded_flag: std::sync::atomic::AtomicBool,
        checks: AtomicUsize,
    }

    #[async_trait]
    impl UdpHolePunchRuntime for HealthSyncMockRuntime {
        type Socket = MockSocket;

        fn reflector_probe_health(&self) -> ReflectorHealthView {
            let view = self.health.view(Instant::now());
            self.degraded_flag.store(view.degraded, Ordering::SeqCst);
            self.checks.fetch_add(1, Ordering::SeqCst);
            view
        }

        async fn bind_udp(&self, _options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
            unimplemented!("health sync only queries reflector_probe_health")
        }

        async fn resolve_udp_public_addr(
            &self,
            _socket: Arc<Self::Socket>,
        ) -> anyhow::Result<UdpResolvedPublicAddr> {
            unimplemented!("health sync only queries reflector_probe_health")
        }

        async fn create_listener(
            &self,
            _prefer_port_mapping: bool,
        ) -> anyhow::Result<UdpPunchListener<Self::Socket>> {
            unimplemented!("health sync only queries reflector_probe_health")
        }

        async fn create_port_bound_listener(
            &self,
            _port: u16,
        ) -> anyhow::Result<UdpPunchListener<Self::Socket>> {
            unimplemented!("health sync only queries reflector_probe_health")
        }

        async fn connect_with_socket(
            &self,
            _socket: Arc<Self::Socket>,
            _remote: SocketAddr,
        ) -> anyhow::Result<UdpPunchSocket> {
            unimplemented!("health sync only queries reflector_probe_health")
        }
    }

    #[tokio::test]
    async fn reflector_health_sync_clears_degraded_flag_after_cooldown_without_rpcs() {
        let health = Arc::new(ReflectorProbeHealthState::new());
        for _ in 0..3 {
            health.record_failure(Instant::now(), "udp_probe_no_observation");
        }
        assert!(health.view(Instant::now()).degraded);
        health
            .set_degraded_deadline_for_test(Instant::now() + std::time::Duration::from_millis(80));

        let runtime = Arc::new(HealthSyncMockRuntime {
            health,
            degraded_flag: std::sync::atomic::AtomicBool::new(true),
            checks: AtomicUsize::new(0),
        });
        let task = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(
            run_reflector_health_sync(runtime.clone(), std::time::Duration::from_millis(10)),
        ));

        // While still inside cooldown, the projected flag remains degraded.
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert!(runtime.degraded_flag.load(Ordering::SeqCst));

        // Once cooldown elapses, the periodic sync alone (no inbound RPCs)
        // clears the degraded flag so OSPF can re-advertise recovery.
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while runtime.degraded_flag.load(Ordering::SeqCst) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("degraded flag must auto-clear after cooldown");
        assert!(runtime.checks.load(Ordering::SeqCst) >= 2);
        drop(task);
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
