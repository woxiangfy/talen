use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use async_trait::async_trait;
use tokio::sync::watch;

use super::super::{HolePunchTunnelSink, port_mapping::UdpPortMappingLease};
use super::direct::DirectCheckCoordinator;
use super::reflector_health::ReflectorHealthView;

use crate::{
    config::P2pPolicy,
    connectivity::{
        protocol::ClientProtocolUpgrader,
        transport::{ConnectedTransport, ConnectedUdpSession},
    },
    foundation::task::ExternalTaskSignal,
    peers::PeerConnectionOrigin,
    socket::{
        ListenerConnectionCounter, SocketContext,
        udp::{
            DirectAttemptId, InbandProbeNonce, InbandReflectRegistry, UdpBindOptions,
            UdpHolePunchObserverRegistry, UdpSession, VirtualUdpSocket, VirtualUdpSocketFactory,
        },
    },
    tunnel::Tunnel,
};

#[async_trait]
pub trait UdpPunchAcceptor: Send {
    async fn accept(&mut self) -> anyhow::Result<UdpPunchSocket>;
}

pub struct UdpPunchSocket {
    session: UdpSession,
    requested_remote_addr: SocketAddr,
    lifetime_guard: Box<dyn Send + Sync>,
}

impl UdpPunchSocket {
    pub fn new<G>(session: UdpSession, requested_remote_addr: SocketAddr, lifetime_guard: G) -> Self
    where
        G: Send + Sync + 'static,
    {
        Self {
            session,
            requested_remote_addr,
            lifetime_guard: Box::new(lifetime_guard),
        }
    }

    pub(crate) fn peer_addr(&self) -> SocketAddr {
        self.requested_remote_addr
    }

    pub(crate) fn into_connected(self) -> (ConnectedUdpSession, url::Url) {
        (
            ConnectedUdpSession::new(self.session, self.lifetime_guard),
            udp_url(self.requested_remote_addr),
        )
    }
}

impl std::fmt::Debug for UdpPunchSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpPunchSocket")
            .field("session", &self.session)
            .field("requested_remote_addr", &self.requested_remote_addr)
            .finish_non_exhaustive()
    }
}

fn udp_url(addr: SocketAddr) -> url::Url {
    let mut url = url::Url::parse("udp://0.0.0.0").expect("static UDP URL should be valid");
    url.set_ip_host(addr.ip())
        .expect("socket IP should be a valid URL host");
    url.set_port(Some(addr.port()))
        .expect("UDP URL should accept a port");
    url
}

pub struct UdpPunchListener<S> {
    pub socket: Arc<S>,
    pub hole_punch_observers: UdpHolePunchObserverRegistry,
    pub mapped_addr: SocketAddr,
    pub conn_counter: Arc<dyn ListenerConnectionCounter>,
    pub acceptor: Box<dyn UdpPunchAcceptor>,
    pub(crate) port_mapping_lease: Option<Box<dyn UdpPortMappingLease>>,
}

pub struct UdpResolvedPublicAddr {
    pub mapped_addr: SocketAddr,
    pub(crate) port_mapping_lease: Option<Box<dyn UdpPortMappingLease>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectPunchListener {
    pub force_new: bool,
    pub prefer_port_mapping: bool,
    pub transaction_id: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectPunchListenerResponse {
    pub listener_mapped_addr: SocketAddr,
    pub transaction_id: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendPunchPacketCone {
    pub listener_mapped_addr: SocketAddr,
    pub dest_addr: SocketAddr,
    pub transaction_id: u32,
    pub packet_count_per_batch: u32,
    pub packet_batch_count: u32,
    pub packet_interval_ms: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendPunchPacketHardSym {
    pub listener_mapped_addr: SocketAddr,
    pub public_ips: Vec<Ipv4Addr>,
    pub transaction_id: u32,
    pub port_index: u32,
    pub round: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendPunchPacketHardSymResponse {
    pub next_port_index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendPunchPacketEasySym {
    pub listener_mapped_addr: SocketAddr,
    pub public_ips: Vec<Ipv4Addr>,
    pub transaction_id: u32,
    pub base_port_num: u32,
    pub max_port_num: u32,
    pub is_incremental: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendPunchPacketBothEasySym {
    pub udp_socket_count: u32,
    pub public_ip: Ipv4Addr,
    pub transaction_id: u32,
    pub dst_port_num: u32,
    pub wait_time_ms: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendPunchPacketBothEasySymResponse {
    pub is_busy: bool,
    pub base_mapped_addr: Option<SocketAddr>,
}

/// Kind of one direct check candidate (Phase 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DirectCandidateKind {
    Host,
    Mapped,
    Reflected,
}

/// One direct check candidate address. `priority` is a sort key where a
/// lower value is preferred (Host < Mapped < Reflected); every candidate is
/// probed in parallel regardless of order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectCandidate {
    pub kind: DirectCandidateKind,
    pub addr: SocketAddr,
    pub priority: u32,
    /// Reflector peer that observed a `Reflected` candidate (diagnostics).
    pub source_peer_id: Option<u32>,
}

/// Caller side of `ExchangeDirectCandidates`: local attempt credentials and
/// local candidate list.
#[derive(Debug, Clone)]
pub struct ExchangeDirectCandidates {
    pub local: DirectAttemptId,
    pub candidates: Vec<DirectCandidate>,
}

/// Responder reply of `ExchangeDirectCandidates`: remote attempt credentials
/// and remote candidate list.
#[derive(Debug, Clone)]
pub struct ExchangeDirectCandidatesResult {
    pub remote: DirectAttemptId,
    pub candidates: Vec<DirectCandidate>,
}

/// A bound candidate check socket plus the local candidates to advertise.
pub struct DirectCheckSetup {
    pub socket: Arc<dyn DirectCheckSocket>,
    pub candidates: Vec<DirectCandidate>,
}

/// Capability handle for one candidate check socket (Phase 2): probes leave
/// from the same socket whose addresses are advertised; the socket's session
/// layer handles `TLD1` probes/replies and regular SYN/SACK sessions.
#[async_trait]
pub trait DirectCheckSocket: Send + Sync + 'static {
    fn local_addr(&self) -> std::io::Result<SocketAddr>;

    async fn send_raw(&self, data: &[u8], target: SocketAddr) -> std::io::Result<usize>;

    /// Initiate a session to a verified remote address; the returned socket
    /// keeps this check socket's layer alive.
    async fn connect(&self, remote: SocketAddr) -> anyhow::Result<UdpPunchSocket>;

    /// Accept a session initiated by the peer after its probe succeeded.
    async fn accept(&self) -> anyhow::Result<UdpPunchSocket>;

    /// Bind the expected remote attempt credentials; probes/replies are only
    /// trusted when they carry exactly these credentials.
    fn set_remote_attempt(&self, remote: DirectAttemptId);

    /// First source address whose check reply matched the local attempt.
    fn verified_addr(&self) -> watch::Receiver<Option<SocketAddr>>;

    /// Release the local attempt state once the check is over.
    fn finish(&self);
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum UdpHolePunchSignalError {
    #[error("invalid service key")]
    InvalidServiceKey,
    #[error("timeout")]
    Timeout,
    #[error("remote rejected: {0}")]
    RemoteRejected(String),
    #[error("transport: {0}")]
    Transport(String),
}

/// In-band direct reflection request (Phase 1): register `nonce` for
/// `timeout_ms` and read back the source address observed for it.
#[derive(Debug, Clone)]
pub struct ReflectProbe {
    pub nonce: InbandProbeNonce,
    pub timeout_ms: u32,
    /// IPv4 endpoints the caller already reached this node at (dialed direct
    /// tunnel endpoints). The reflector records them as its own reachable
    /// addresses; see `UdpHolePunchRuntime::record_reflect_endpoint_ipv4s`.
    pub reflector_endpoint_ipv4s: Vec<Ipv4Addr>,
    /// Observe a TCP probe (`TLT1` + nonce on a reflector `tcp://` listener)
    /// instead of a UDP probe (`TLP1` datagram). Defaults to UDP behavior.
    pub observe_tcp: bool,
}

/// Maximum number of learned self endpoint IPv4s a runtime remembers.
pub const MAX_LEARNED_REFLECT_ENDPOINT_IPV4S: usize = 4;

/// Whether `ip` can be handed out / probed as a reflector endpoint: rejects
/// unspecified / `0.0.0.0/8`, loopback, link-local, multicast and broadcast
/// addresses.
pub fn usable_reflect_endpoint_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && ip.octets()[0] != 0
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
}

/// How long a learned reflector endpoint hint stays usable before it is
/// forgotten. A public node whose IP changes is re-learned from fresh peer
/// reports / hints well before this window expires.
pub(crate) const LEARNED_REFLECT_ENDPOINT_TTL: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Copy)]
struct LearnedReflectEndpoint {
    ip: Ipv4Addr,
    recorded_at: Instant,
}

/// Bounded set of IPv4 endpoints that authenticated peers reported they
/// reached this node at, most recently reported first.
///
/// A reflector behind 1:1 NAT / EIP / port forwarding only sees private
/// interface addresses locally. Any authenticated peer that dialed its public
/// endpoint knows the reachable IPv4 and reports it with `ReflectProbe`; the
/// reflector keeps it here and returns it from `local_reflect_addrs()` so
/// peers without a direct path to it can still aim UDP probes at its listener.
/// Entries also expire (see [`LEARNED_REFLECT_ENDPOINT_TTL`]) so a rotated
/// public IP is not probed forever.
#[derive(Debug, Default)]
pub struct LearnedReflectEndpointIpv4s {
    inner: parking_lot::RwLock<Vec<LearnedReflectEndpoint>>,
}

impl LearnedReflectEndpointIpv4s {
    pub fn record(&self, ipv4s: impl IntoIterator<Item = Ipv4Addr>) {
        let usable: Vec<Ipv4Addr> = ipv4s
            .into_iter()
            .filter(|ip| usable_reflect_endpoint_ipv4(*ip))
            .collect();
        if usable.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut guard = self.inner.write();
        // Iterate in reverse so the first hint ends up at index 0.
        for ip in usable.into_iter().rev() {
            guard.retain(|existing| existing.ip != ip);
            guard.insert(
                0,
                LearnedReflectEndpoint {
                    ip,
                    recorded_at: now,
                },
            );
        }
        guard.truncate(MAX_LEARNED_REFLECT_ENDPOINT_IPV4S);
    }

    pub fn snapshot(&self) -> Vec<Ipv4Addr> {
        self.snapshot_at(Instant::now())
    }

    pub(crate) fn snapshot_at(&self, now: Instant) -> Vec<Ipv4Addr> {
        let mut guard = self.inner.write();
        guard.retain(|entry| now.duration_since(entry.recorded_at) < LEARNED_REFLECT_ENDPOINT_TTL);
        guard.iter().map(|entry| entry.ip).collect()
    }
}

/// Fetches this reflector's public IPv4 from a configured HTTP(S) URL
/// (implemented by the host-facing instance layer, which owns the TCP socket
/// factory and DNS resolver).
#[async_trait]
pub trait ReflectorPublicIpFetcher: Send + Sync + 'static {
    async fn fetch_ipv4(&self, url: &url::Url) -> anyhow::Result<Ipv4Addr>;
}

/// Caller feedback sent to a reflector after a registered probe was never
/// observed over UDP.
#[derive(Debug, Clone)]
pub struct ReflectProbeFailureReport {
    pub nonce: InbandProbeNonce,
    pub reason: String,
    pub probed_targets: Vec<SocketAddr>,
}

/// Reply to [`ReflectProbe`]: the responder's listener ports / interface
/// IPv4s plus the observation for the caller's nonce, once one arrived.
#[derive(Debug, Clone, Default)]
pub struct ReflectProbeResult {
    pub udp_listeners: Vec<url::Url>,
    /// Responder `tcp://` listeners (mapped + running), filled when the
    /// request asked for TCP observation. Empty when the responder does not
    /// offer TCP reflection.
    pub tcp_listeners: Vec<url::Url>,
    pub interface_ipv4s: Vec<Ipv4Addr>,
    pub observed: Option<SocketAddr>,
    /// Responder declares it is temporarily not offering the UDP probe
    /// service (sustained inbound probe failures). Callers should skip it.
    pub udp_probe_degraded: bool,
    pub degraded_reason: String,
}

pub fn should_blacklist_signal_error(error: &UdpHolePunchSignalError) -> bool {
    matches!(error, UdpHolePunchSignalError::InvalidServiceKey)
}

#[async_trait]
pub trait UdpHolePunchSignaling: Send + Sync {
    // The legacy NAT-matrix client signaling calls below are no longer issued
    // by the in-band direct path; implementations stay for wire-compat tests
    // until the P3 cleanup (docs/p2p-config-redesign.md).
    #[allow(dead_code)]
    async fn select_punch_listener(
        &self,
        dst_peer_id: crate::config::PeerId,
        request: SelectPunchListener,
    ) -> Result<SelectPunchListenerResponse, UdpHolePunchSignalError>;

    #[allow(dead_code)]
    async fn send_punch_packet_cone(
        &self,
        dst_peer_id: crate::config::PeerId,
        request: SendPunchPacketCone,
    ) -> Result<(), UdpHolePunchSignalError>;

    #[allow(dead_code)]
    async fn send_punch_packet_hard_sym(
        &self,
        dst_peer_id: crate::config::PeerId,
        request: SendPunchPacketHardSym,
    ) -> Result<SendPunchPacketHardSymResponse, UdpHolePunchSignalError>;

    #[allow(dead_code)]
    async fn send_punch_packet_easy_sym(
        &self,
        dst_peer_id: crate::config::PeerId,
        request: SendPunchPacketEasySym,
    ) -> Result<(), UdpHolePunchSignalError>;

    #[allow(dead_code)]
    async fn send_punch_packet_both_easy_sym(
        &self,
        dst_peer_id: crate::config::PeerId,
        request: SendPunchPacketBothEasySym,
    ) -> Result<SendPunchPacketBothEasySymResponse, UdpHolePunchSignalError>;

    async fn reflect_probe(
        &self,
        _dst_peer_id: crate::config::PeerId,
        _request: ReflectProbe,
    ) -> Result<ReflectProbeResult, UdpHolePunchSignalError> {
        Err(UdpHolePunchSignalError::RemoteRejected(
            "in-band reflection not supported".into(),
        ))
    }

    /// Best-effort feedback: the registered probe was never observed over UDP.
    async fn report_reflect_probe_failure(
        &self,
        _dst_peer_id: crate::config::PeerId,
        _report: ReflectProbeFailureReport,
    ) -> Result<(), UdpHolePunchSignalError> {
        Ok(())
    }

    /// Exchange direct candidate lists and check credentials (Phase 2).
    async fn exchange_direct_candidates(
        &self,
        _dst_peer_id: crate::config::PeerId,
        _request: ExchangeDirectCandidates,
    ) -> Result<ExchangeDirectCandidatesResult, UdpHolePunchSignalError> {
        Err(UdpHolePunchSignalError::RemoteRejected(
            "in-band direct not supported".into(),
        ))
    }
}

#[async_trait]
pub trait UdpHolePunchInbound: Send + Sync {
    async fn select_punch_listener(
        &self,
        request: SelectPunchListener,
    ) -> Result<SelectPunchListenerResponse, UdpHolePunchSignalError>;

    async fn send_punch_packet_cone(
        &self,
        request: SendPunchPacketCone,
    ) -> Result<(), UdpHolePunchSignalError>;

    async fn send_punch_packet_hard_sym(
        &self,
        request: SendPunchPacketHardSym,
    ) -> Result<SendPunchPacketHardSymResponse, UdpHolePunchSignalError>;

    async fn send_punch_packet_easy_sym(
        &self,
        request: SendPunchPacketEasySym,
    ) -> Result<(), UdpHolePunchSignalError>;

    async fn send_punch_packet_both_easy_sym(
        &self,
        request: SendPunchPacketBothEasySym,
    ) -> Result<SendPunchPacketBothEasySymResponse, UdpHolePunchSignalError>;

    /// Register a reflection claim owned by `owner` (the authenticated peer
    /// RPC caller) and return local listener addresses plus any observation.
    async fn reflect_probe(
        &self,
        _owner: u32,
        _request: ReflectProbe,
    ) -> Result<ReflectProbeResult, UdpHolePunchSignalError> {
        Err(UdpHolePunchSignalError::RemoteRejected(
            "in-band reflection not supported".into(),
        ))
    }

    /// Handle a caller's probe failure report for `owner`: aggregate it and
    /// return the resulting health view so the RPC layer can reply.
    async fn report_reflect_probe_failure(
        &self,
        _owner: u32,
        _report: ReflectProbeFailureReport,
    ) -> Result<ReflectorHealthView, UdpHolePunchSignalError> {
        Err(UdpHolePunchSignalError::RemoteRejected(
            "in-band reflection not supported".into(),
        ))
    }

    /// Handle a candidate exchange from `owner` (the authenticated peer RPC
    /// caller): bind a local candidate check socket, start checking the
    /// caller's candidates, and return local candidates plus credentials.
    async fn exchange_direct_candidates(
        &self,
        _owner: u32,
        _request: ExchangeDirectCandidates,
    ) -> Result<ExchangeDirectCandidatesResult, UdpHolePunchSignalError> {
        Err(UdpHolePunchSignalError::RemoteRejected(
            "in-band direct not supported".into(),
        ))
    }
}

#[async_trait]
pub trait UdpHolePunchTransportSink: Send + Sync {
    async fn add_client_transport(
        &self,
        connected: ConnectedUdpSession,
        requested_url: url::Url,
    ) -> anyhow::Result<()>;

    async fn add_server_transport(
        &self,
        connected: ConnectedUdpSession,
        requested_url: url::Url,
    ) -> anyhow::Result<()>;
}

pub struct ProtocolUdpHolePunchTransportSink<TcpSocket, T> {
    protocol: Arc<dyn ClientProtocolUpgrader<TcpSocket>>,
    tunnel_sink: Arc<T>,
}

impl<TcpSocket: 'static, T> ProtocolUdpHolePunchTransportSink<TcpSocket, T> {
    pub fn new(protocol: Arc<dyn ClientProtocolUpgrader<TcpSocket>>, tunnel_sink: Arc<T>) -> Self {
        Self {
            protocol,
            tunnel_sink,
        }
    }

    async fn upgrade(
        &self,
        connected: ConnectedUdpSession,
        requested_url: url::Url,
    ) -> anyhow::Result<Box<dyn Tunnel>> {
        self.protocol
            .upgrade_client(ConnectedTransport::Udp(connected), requested_url)
            .await
    }
}

#[async_trait]
impl<TcpSocket, T> UdpHolePunchTransportSink for ProtocolUdpHolePunchTransportSink<TcpSocket, T>
where
    TcpSocket: 'static,
    T: HolePunchTunnelSink,
{
    async fn add_client_transport(
        &self,
        connected: ConnectedUdpSession,
        requested_url: url::Url,
    ) -> anyhow::Result<()> {
        let tunnel = self.upgrade(connected, requested_url).await?;
        self.tunnel_sink
            .add_client_tunnel(tunnel, PeerConnectionOrigin::UdpHolePunch)
            .await
    }

    async fn add_server_transport(
        &self,
        connected: ConnectedUdpSession,
        requested_url: url::Url,
    ) -> anyhow::Result<()> {
        let tunnel = self.upgrade(connected, requested_url).await?;
        self.tunnel_sink
            .add_server_tunnel(tunnel, PeerConnectionOrigin::UdpHolePunch)
            .await
    }
}

#[async_trait]
pub trait UdpHolePunchPeerSource: Send + Sync {
    fn local_peer_id(&self) -> crate::config::PeerId;
    fn p2p_policy(&self) -> P2pPolicy;

    async fn candidates(&self) -> Vec<super::UdpPunchCandidate>;

    fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal>;

    fn is_local_virtual_ip(&self, ip: &IpAddr) -> bool;

    /// Whether `ip` is inside the local TUN network or local proxy CIDRs (or
    /// is the TUN address itself). Default delegates to the exact TUN address.
    fn is_virtual_network_ipv4(&self, ip: &Ipv4Addr) -> bool {
        self.is_local_virtual_ip(&IpAddr::V4(*ip))
    }

    /// Whether a direct peer connection already exists in the peer map.
    fn has_direct_peer_connection(&self, _peer_id: crate::config::PeerId) -> bool {
        false
    }

    async fn is_easytier_managed_ipv6(&self, ip: &Ipv6Addr) -> bool;

    /// Peers that can reflect in-band probes for this node (see
    /// `docs/inband-direct-design.md`), most preferred first. The default
    /// (none) keeps hosts and tests that do not participate working.
    async fn inband_reflect_candidates(&self) -> Vec<crate::config::PeerId> {
        Vec::new()
    }

    /// Reflector health declaration: `true` when this node has detected
    /// sustained inbound UDP probe failures and temporarily stops serving.
    fn set_reflector_degraded(&self, _degraded: bool) {}

    /// Optional HTTPS endpoints queried for this reflector's own public IPv4.
    fn reflector_public_ip_urls(&self) -> Vec<String> {
        Vec::new()
    }
}

#[async_trait]
pub trait UdpHolePunchRuntime: Send + Sync + 'static {
    type Socket: VirtualUdpSocket + 'static;

    fn socket_context(&self) -> SocketContext {
        SocketContext::default()
    }

    /// In-band reflection table shared with this runtime's UDP listeners.
    /// `None` (the default) means this runtime cannot act as a reflector.
    fn inband_reflect_registry(&self) -> Option<Arc<InbandReflectRegistry>> {
        None
    }

    /// In-band TCP reflection table shared with this runtime's TCP listener
    /// classification. `None` (the default) means this runtime does not
    /// observe TCP probes (`observe_tcp` requests get no `tcp_listeners`).
    fn tcp_inband_reflect_registry(&self) -> Option<Arc<InbandReflectRegistry>> {
        None
    }

    /// This reflector's own `tcp://` listener URLs (mapped + running), handed
    /// to peers that aim TCP probes at them.
    async fn local_reflect_tcp_listeners(&self) -> Vec<url::Url> {
        Vec::new()
    }

    /// Whether this node accepts inbound UDP hole punching / in-band direct
    /// (`p2p.accepts_udp()`). Servers reject punch requests when off.
    fn inband_direct_enabled(&self) -> bool {
        true
    }

    /// Whether this node initiates its own UDP punch attempts
    /// (`p2p.initiates_udp()`). Passive nodes only accept inbound requests and
    /// keep legacy NAT-matrix punch handlers disabled.
    fn initiates_inband_direct(&self) -> bool {
        true
    }

    /// Local peer id for designated-initiator validation; `None` in test mocks
    /// skips the server-side id check.
    fn local_peer_id(&self) -> Option<crate::config::PeerId> {
        None
    }

    /// Local UDP listener URLs and interface IPv4s handed to a peer that is
    /// reflecting for this node, so it can aim probes back here.
    async fn local_reflect_addrs(&self) -> (Vec<url::Url>, Vec<Ipv4Addr>) {
        (Vec::new(), Vec::new())
    }

    /// Remember IPv4 endpoints an authenticated peer reported it reached this
    /// node at. Later [`Self::local_reflect_addrs`] replies include them so
    /// relay-only callers can aim probes at this reflector's real endpoint.
    fn record_reflect_endpoint_ipv4s(&self, _ipv4s: &[Ipv4Addr]) {}

    /// Remember a low-priority public IPv4 hint obtained from a configured
    /// public-IP probe URL (reflector role only).
    fn record_reflector_url_ipv4(&self, _ip: Ipv4Addr) {}

    /// Current reflector health declaration (default: healthy).
    fn reflector_probe_health(&self) -> ReflectorHealthView {
        ReflectorHealthView::default()
    }

    /// Record an inbound-UDP-probe failure report and return the new view.
    fn note_reflector_probe_failure(&self, _reason: &str) -> ReflectorHealthView {
        ReflectorHealthView::default()
    }

    /// Record a successful UDP observation, clearing failures/degradation.
    fn note_reflector_probe_success(&self) -> ReflectorHealthView {
        ReflectorHealthView::default()
    }

    /// Bind a candidate check socket for `local` and derive the local
    /// candidate list to advertise (Phase 2). `None` (the default) means this
    /// runtime does not support in-band direct checks.
    async fn prepare_direct_check(
        &self,
        _local: DirectAttemptId,
    ) -> anyhow::Result<Option<DirectCheckSetup>> {
        Ok(None)
    }

    /// Shared per-peer direct check coordinator so client attempts and RPC
    /// responder tasks cancel sibling checks once a transport is admitted.
    fn direct_check_coordinator(&self) -> Option<Arc<DirectCheckCoordinator>> {
        None
    }

    /// Whether this node already holds a direct connection to `peer_id`.
    fn has_direct_peer_connection(&self, _peer_id: crate::config::PeerId) -> bool {
        false
    }

    /// Whether `ip` belongs to our own overlay/virtual network rather than a
    /// physical interface (probing it would loop through the overlay).
    fn is_virtual_network_ipv4(&self, _ip: &Ipv4Addr) -> bool {
        false
    }

    /// Whether this node actually configures UDP port mapping (UPnP/NAT-PMP).
    /// When disabled, a legacy peer's `prefer_port_mapping` request must not
    /// keep creating fresh punch listeners: every new socket gets a new NAT
    /// mapping port and the listener pool churns forever.
    fn udp_port_mapping_active(&self) -> bool {
        true
    }

    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>>;

    async fn bind_direct_connect_udp(&self) -> anyhow::Result<Arc<Self::Socket>> {
        UdpHolePunchRuntime::bind_udp(
            self,
            UdpBindOptions::direct_connect().with_context(
                self.socket_context()
                    .with_ip_version(crate::socket::IpVersion::V4),
            ),
        )
        .await
    }

    async fn resolve_udp_public_addr(
        &self,
        socket: Arc<Self::Socket>,
    ) -> anyhow::Result<UdpResolvedPublicAddr>;

    async fn create_listener(
        &self,
        prefer_port_mapping: bool,
    ) -> anyhow::Result<UdpPunchListener<Self::Socket>>;

    async fn create_port_bound_listener(
        &self,
        port: u16,
    ) -> anyhow::Result<UdpPunchListener<Self::Socket>>;

    async fn connect_with_socket(
        &self,
        socket: Arc<Self::Socket>,
        remote: SocketAddr,
    ) -> anyhow::Result<UdpPunchSocket>;
}

#[async_trait]
impl<T> VirtualUdpSocketFactory for T
where
    T: UdpHolePunchRuntime + Send + Sync + 'static,
{
    type Socket = T::Socket;

    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
        UdpHolePunchRuntime::bind_udp(self, options).await
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
    };

    use super::*;
    use crate::socket::udp::UdpSessionKind;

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

    struct DropSignal(Arc<AtomicBool>);

    impl Drop for DropSignal {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    #[derive(Default)]
    struct MockProtocol {
        upgrades: AtomicUsize,
    }

    #[async_trait]
    impl ClientProtocolUpgrader<()> for MockProtocol {
        fn supports_scheme(&self, scheme: &str) -> bool {
            scheme == "udp"
        }

        async fn upgrade_client(
            &self,
            connected: ConnectedTransport<()>,
            requested_url: url::Url,
        ) -> anyhow::Result<Box<dyn Tunnel>> {
            self.upgrades.fetch_add(1, Ordering::Relaxed);
            let ConnectedTransport::Udp(connected) = connected else {
                anyhow::bail!("expected UDP transport");
            };
            Ok(crate::connectivity::protocol::raw::upgrade_connected_udp(
                connected,
                requested_url,
            )?)
        }
    }

    #[derive(Default)]
    struct MockTunnelSink {
        clients: AtomicUsize,
        servers: AtomicUsize,
    }

    #[async_trait]
    impl HolePunchTunnelSink for MockTunnelSink {
        async fn add_client_tunnel(
            &self,
            _tunnel: Box<dyn Tunnel>,
            origin: PeerConnectionOrigin,
        ) -> anyhow::Result<()> {
            assert_eq!(origin, PeerConnectionOrigin::UdpHolePunch);
            self.clients.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        async fn add_server_tunnel(
            &self,
            _tunnel: Box<dyn Tunnel>,
            origin: PeerConnectionOrigin,
        ) -> anyhow::Result<()> {
            assert_eq!(origin, PeerConnectionOrigin::UdpHolePunch);
            self.servers.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    fn punched_socket(local_port: u16, remote_port: u16) -> UdpPunchSocket {
        let remote_addr = SocketAddr::from(([203, 0, 113, 1], remote_port));
        let session = UdpSession::identity_standalone(
            Arc::new(MockSocket {
                local_addr: SocketAddr::from(([127, 0, 0, 1], local_port)),
            }),
            remote_addr,
            UdpSessionKind::EasyTierMux,
        )
        .unwrap();
        UdpPunchSocket::new(session, remote_addr, ())
    }

    #[tokio::test]
    async fn protocol_sink_upgrades_before_role_specific_admission() {
        let protocol = Arc::new(MockProtocol::default());
        let tunnel_sink = Arc::new(MockTunnelSink::default());
        let sink =
            ProtocolUdpHolePunchTransportSink::<(), _>::new(protocol.clone(), tunnel_sink.clone());

        let (client, client_url) = punched_socket(1000, 2000).into_connected();
        sink.add_client_transport(client, client_url).await.unwrap();
        let (server, server_url) = punched_socket(1001, 2001).into_connected();
        sink.add_server_transport(server, server_url).await.unwrap();

        assert_eq!(protocol.upgrades.load(Ordering::Relaxed), 2);
        assert_eq!(tunnel_sink.clients.load(Ordering::Relaxed), 1);
        assert_eq!(tunnel_sink.servers.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn punched_socket_preserves_requested_and_resolved_addresses() {
        let local_addr = SocketAddr::from(([127, 0, 0, 1], 1000));
        let requested_remote_addr = SocketAddr::from(([198, 51, 100, 1], 2000));
        let resolved_remote_addr = SocketAddr::from(([203, 0, 113, 1], 3000));
        let session = UdpSession::identity_standalone(
            Arc::new(MockSocket { local_addr }),
            resolved_remote_addr,
            UdpSessionKind::EasyTierMux,
        )
        .unwrap();
        let guard_dropped = Arc::new(AtomicBool::new(false));
        let socket = UdpPunchSocket::new(
            session,
            requested_remote_addr,
            DropSignal(guard_dropped.clone()),
        );

        let (connected, requested_url) = socket.into_connected();
        let tunnel =
            crate::connectivity::protocol::raw::upgrade_connected_udp(connected, requested_url)
                .unwrap();
        let info = tunnel.info().unwrap();
        let local_url: url::Url = info.local_addr.unwrap().into();
        let remote_url: url::Url = info.remote_addr.unwrap().into();
        let resolved_url: url::Url = info.resolved_remote_addr.unwrap().into();

        assert_eq!(local_url.host_str(), Some("127.0.0.1"));
        assert_eq!(local_url.port(), Some(local_addr.port()));
        assert_eq!(remote_url.host_str(), Some("198.51.100.1"));
        assert_eq!(remote_url.port(), Some(requested_remote_addr.port()));
        assert_eq!(resolved_url.host_str(), Some("203.0.113.1"));
        assert_eq!(resolved_url.port(), Some(resolved_remote_addr.port()));
        assert!(!guard_dropped.load(Ordering::Relaxed));
        drop(tunnel);
        assert!(guard_dropped.load(Ordering::Relaxed));
    }

    #[test]
    fn usable_reflect_endpoint_ipv4_rejects_non_routable_sources() {
        assert!(usable_reflect_endpoint_ipv4(Ipv4Addr::new(203, 0, 113, 10)));
        assert!(usable_reflect_endpoint_ipv4(Ipv4Addr::new(192, 168, 1, 5)));
        assert!(!usable_reflect_endpoint_ipv4(Ipv4Addr::new(0, 0, 0, 0)));
        assert!(!usable_reflect_endpoint_ipv4(Ipv4Addr::new(0, 1, 2, 3)));
        assert!(!usable_reflect_endpoint_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!usable_reflect_endpoint_ipv4(Ipv4Addr::new(169, 254, 1, 2)));
        assert!(!usable_reflect_endpoint_ipv4(Ipv4Addr::new(224, 0, 0, 1)));
        assert!(!usable_reflect_endpoint_ipv4(Ipv4Addr::new(
            255, 255, 255, 255
        )));
    }

    #[test]
    fn learned_reflect_endpoints_keep_newest_usable_hints_first() {
        let learned = LearnedReflectEndpointIpv4s::default();
        assert!(learned.snapshot().is_empty());

        learned.record([
            Ipv4Addr::new(203, 0, 113, 10),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(255, 255, 255, 255),
            Ipv4Addr::new(203, 0, 113, 10),
        ]);
        assert_eq!(learned.snapshot(), vec![Ipv4Addr::new(203, 0, 113, 10)]);

        // Re-reporting an existing hint refreshes it to the front.
        learned.record([Ipv4Addr::new(198, 51, 100, 7)]);
        learned.record([Ipv4Addr::new(203, 0, 113, 10)]);
        assert_eq!(
            learned.snapshot(),
            vec![
                Ipv4Addr::new(203, 0, 113, 10),
                Ipv4Addr::new(198, 51, 100, 7)
            ]
        );

        // The set stays bounded, evicting the oldest entries.
        for index in 0..(MAX_LEARNED_REFLECT_ENDPOINT_IPV4S + 2) {
            learned.record([Ipv4Addr::new(192, 0, 2, index as u8 + 1)]);
        }
        let snapshot = learned.snapshot();
        assert_eq!(snapshot.len(), MAX_LEARNED_REFLECT_ENDPOINT_IPV4S);
        assert_eq!(snapshot[0], Ipv4Addr::new(192, 0, 2, 6));
        assert!(!snapshot.contains(&Ipv4Addr::new(203, 0, 113, 10)));

        // Hints expire so a rotated public IP is not probed forever.
        let now = Instant::now();
        let fresh = LearnedReflectEndpointIpv4s::default();
        fresh.record([Ipv4Addr::new(203, 0, 113, 20)]);
        assert_eq!(fresh.snapshot_at(now), vec![Ipv4Addr::new(203, 0, 113, 20)]);
        assert!(
            fresh
                .snapshot_at(now + LEARNED_REFLECT_ENDPOINT_TTL + Duration::from_secs(1))
                .is_empty()
        );
    }
}
