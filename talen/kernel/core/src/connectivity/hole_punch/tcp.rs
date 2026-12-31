#![cfg_attr(not(feature = "tcp-hole-punch"), allow(dead_code))]

//! TCP direct (hole punching) following the UDP in-band direct template.
//!
//! See `docs/tcp-direct-design.md`. One attempt picks a candidate local port
//! `P`, observes its public mapping through in-network reflectors
//! (`ReflectProbeRequest.observe_tcp`), exchanges candidates over
//! `TcpHolePunchRpc.ExchangeDirectCandidates` (lower peer id initiates), then
//! both sides dial the peer's candidates from `P` while listening on `P`
//! (simultaneous open + listener fallback). The tunnel handshake role is fixed
//! by peer id order: lower id is always the handshake server.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use dashmap::DashMap;
use quanta::Instant;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
};
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};

use crate::{
    config::{P2pPolicy, PeerId},
    connectivity::{
        direct::DirectConnectorHost,
        hole_punch::{
            HolePunchRpcRegistry, HolePunchTunnelSink,
            policy::{BackOff, should_initiate_tcp_direct},
            responder_guard::ResponderGuard,
            udp::{
                DirectCandidate, DirectCandidateKind, DirectCheckCoordinator, HolePunchRateLimiter,
                NONPUBLIC_REFLECT_COOLDOWN, NonPublicReflectCooldown, PeerCheckGuard,
                PunchFailureLog, ReflectProbe, ReflectProbeResult, ReflectorProbeBreaker,
                UdpHolePunchSignalError, candidate_priority, direct_candidate_from_rpc,
                direct_candidate_to_rpc, filter_reflect_probe_targets,
                filter_virtual_host_candidates, host_candidate_ipv4s, inband_probe_targets_for,
                is_public_unicast_observed_addr, map_rpc_error, sanitize_direct_candidates,
                should_blacklist_signal_error, signal_error_to_rpc_error,
                usable_reflect_probe_interface_ipv4s,
            },
        },
        protocol::{ClientProtocolUpgrader, ServerProtocolUpgrade, ServerProtocolUpgrader},
        transport::ConnectedTransport,
    },
    foundation::{
        task::{ExternalTaskSignal, PeerTaskLauncher, PeerTaskManager, reap_joinset_background},
        time::{sleep, timeout},
    },
    peers::PeerConnectionOrigin,
    proto::{
        common::PeerFeatureFlag,
        peer_rpc::{
            ExchangeDirectCandidatesRequest, ExchangeDirectCandidatesResponse, TcpHolePunchRpc,
            TcpHolePunchRpcServer,
        },
        rpc_types::{self, controller::BaseController},
    },
    socket::{
        IpVersion, SocketContext,
        tcp::{
            TcpBindOptions, TcpConnectOptions, TcpListenOptions, VirtualTcpListener,
            VirtualTcpListenerFactory, VirtualTcpSocketFactory,
        },
        udp::{DirectAttemptId, InbandProbeNonce, build_inband_tcp_probe_packet},
    },
};

/// Total lifetime of one TCP candidate check attempt.
const TCP_CHECK_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);
/// Per-connect timeout when dialing one remote candidate.
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
/// Pause between dial rounds.
const TCP_CONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(200);
/// Upper bound on one tunnel handshake over an admitted candidate socket.
/// TCP `accept()` yields unverified connections (SYN carries no token), so a
/// junk or half-open socket can hold the check's admission claim; bound it to
/// 2s rather than 4s so the rest of the 5s attempt still has time to succeed.
const TCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);
/// Budget for preparing responder candidates inside one RPC handler.
const TCP_PREPARE_RPC_BUDGET: Duration = Duration::from_millis(2500);
/// Budget for observing one reflector (register RPC + probe rounds/polls).
/// Must stay well below `TCP_REFLECT_PHASE_BUDGET` so this inner timeout fires
/// first and runs `observe_via_tcp_reflector`'s breaker bookkeeping instead of
/// being silently dropped by the outer phase collector.
const TCP_REFLECT_OBSERVE_TIMEOUT: Duration = Duration::from_millis(1500);
/// Overall budget for candidate observation inside candidate preparation.
const TCP_REFLECT_PHASE_BUDGET: Duration = Duration::from_millis(1800);
const _: () = assert!(
    TCP_REFLECT_OBSERVE_TIMEOUT.as_millis() + 200 <= TCP_REFLECT_PHASE_BUDGET.as_millis(),
    "per-reflector timeout must leave headroom inside the phase budget"
);
/// Reflectors tried per candidate preparation.
const TCP_REFLECT_MAX_REFLECTORS: usize = 4;
/// Upper bound on probe targets derived from one reflector's reply.
const TCP_REFLECT_MAX_TARGETS: usize = 16;
/// Probe connections kept in flight concurrently against one reflector.
const TCP_REFLECT_PROBE_CONCURRENCY: usize = 4;
/// Probe rounds per reflector; each round is followed by one RPC poll.
const TCP_REFLECT_PROBE_ROUNDS: usize = 3;
/// Delay between a probe round and the RPC poll that reads its observation.
const TCP_REFLECT_POLL_INTERVAL: Duration = Duration::from_millis(80);
/// Claim TTL requested from the reflector (`ReflectProbeRequest.timeout_ms`).
const TCP_REFLECT_PROBE_TIMEOUT_MS: u32 = 3_000;
/// Timeout for one probe connection to a reflector listener.
const TCP_REFLECT_PROBE_CONNECT_TIMEOUT: Duration = Duration::from_millis(800);
/// Timeout for writing the fixed-size probe header once connected.
const TCP_REFLECT_PROBE_WRITE_TIMEOUT: Duration = Duration::from_millis(300);
/// How long the probe caller waits for the reflector's EOF after writing.
const TCP_REFLECT_PROBE_EOF_TIMEOUT: Duration = Duration::from_millis(500);
/// Upper bound on concurrent TCP candidate checks per node.
const TCP_DIRECT_MAX_CONCURRENT: usize = 32;
/// Concurrent candidate handshakes (accepted or dialed sockets) per check.
/// Claiming admission remains exclusive; this only bounds sockets held in a
/// tunnel handshake at once so junk connections cannot pile up handshake
/// tasks. Dialed sockets wait for a free slot instead of being dropped.
const TCP_DIRECT_MAX_INFLIGHT_ADMISSIONS: usize = 4;
/// RPC timeout for the candidate exchange.
const TCP_DIRECT_EXCHANGE_RPC_TIMEOUT_MS: i32 = 5000;
/// Backoff between client attempts for one peer.
const TCP_ATTEMPT_BACKOFF_MS: [u64; 8] = [1000, 1000, 2000, 4000, 4000, 8000, 8000, 16000];

const BLACKLIST_TIMEOUT_MS: u64 = 3600 * 1000;
const BLACKLIST_TIMEOUT: Duration = Duration::from_millis(BLACKLIST_TIMEOUT_MS);

pub trait TcpHolePunchHost:
    VirtualTcpListenerFactory + VirtualTcpSocketFactory + DirectConnectorHost
{
}

impl<T> TcpHolePunchHost for T where
    T: VirtualTcpListenerFactory + VirtualTcpSocketFactory + DirectConnectorHost
{
}

/// Tunnel handshake role of one admitted TCP candidate socket.
///
/// Fixed by peer id order, independent of whether the socket came from
/// `connect()` or `accept()`: the lower peer id is always the handshake
/// server, the higher peer id the handshake client. Both sides therefore agree
/// on exactly one handshake direction per peer pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpHolePunchAdmission {
    Client,
    Server,
}

impl TcpHolePunchAdmission {
    pub fn for_peers(local_peer_id: PeerId, remote_peer_id: PeerId) -> Self {
        if local_peer_id < remote_peer_id {
            Self::Server
        } else {
            Self::Client
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpPunchCandidate {
    pub peer_id: PeerId,
    pub feature_flag: Option<PeerFeatureFlag>,
    pub has_direct_connection: bool,
    pub has_recent_traffic: bool,
}

/// Narrow peer-graph view required by the TCP hole-punch engine.
///
/// Implemented only by the sealed peer adapter in `super::peer_adapters`.
#[async_trait]
pub trait TcpHolePunchPeerSource: Send + Sync + 'static {
    fn local_peer_id(&self) -> PeerId;

    fn p2p_policy(&self) -> P2pPolicy;

    fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal>;

    async fn candidates(&self) -> Vec<TcpPunchCandidate>;

    fn rpc_stub(
        &self,
        dst_peer_id: PeerId,
    ) -> Box<dyn TcpHolePunchRpc<Controller = BaseController> + Send + Sync + 'static>;

    /// Whether a direct peer connection already exists in the peer map.
    fn has_direct_peer_connection(&self, _peer_id: PeerId) -> bool {
        false
    }

    /// Counts inbound direct-connect requests rejected by the responder guard.
    fn direct_reject_counter(
        &self,
        _reason: &'static str,
    ) -> Option<crate::foundation::stats::CounterHandle> {
        None
    }

    /// Whether `ip` belongs to our own overlay/virtual network rather than a
    /// physical interface.
    fn is_virtual_network_ipv4(&self, _ip: &Ipv4Addr) -> bool {
        false
    }

    /// Peers that can observe TCP candidate ports for this node
    /// (`inband_tcp_reflector` bit), most preferred first.
    async fn inband_tcp_reflect_candidates(&self) -> Vec<PeerId> {
        Vec::new()
    }

    /// Run one `UdpHolePunchRpc.ReflectProbe` RPC with `observe_tcp = true`.
    async fn reflect_probe_tcp(
        &self,
        _dst_peer_id: PeerId,
        _request: ReflectProbe,
    ) -> Result<ReflectProbeResult, UdpHolePunchSignalError> {
        Err(UdpHolePunchSignalError::RemoteRejected(
            "in-band TCP reflection not supported".into(),
        ))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum TcpHolePunchTransportError {
    #[error("TCP hole-punch protocol upgrade failed")]
    Upgrade(#[source] anyhow::Error),
    #[error("TCP hole-punch tunnel admission failed")]
    Admission(#[source] anyhow::Error),
}

#[async_trait]
pub trait TcpHolePunchTransportSink: Send + Sync + 'static {
    type ConnectedSocket;
    type AcceptedSocket;

    async fn add_connected_transport(
        &self,
        socket: Self::ConnectedSocket,
        requested_url: url::Url,
        admission: TcpHolePunchAdmission,
    ) -> Result<(), TcpHolePunchTransportError>;

    async fn add_accepted_transport(
        &self,
        socket: Self::AcceptedSocket,
        local_url: url::Url,
        admission: TcpHolePunchAdmission,
    ) -> Result<(), TcpHolePunchTransportError>;
}

pub struct ProtocolTcpHolePunchTransportSink<ConnectedSocket, AcceptedSocket, T> {
    client_protocol: Arc<dyn ClientProtocolUpgrader<ConnectedSocket>>,
    server_protocol: Arc<dyn ServerProtocolUpgrader<AcceptedSocket>>,
    tunnel_sink: Arc<T>,
}

impl<ConnectedSocket, AcceptedSocket, T>
    ProtocolTcpHolePunchTransportSink<ConnectedSocket, AcceptedSocket, T>
{
    pub fn new(
        client_protocol: Arc<dyn ClientProtocolUpgrader<ConnectedSocket>>,
        server_protocol: Arc<dyn ServerProtocolUpgrader<AcceptedSocket>>,
        tunnel_sink: Arc<T>,
    ) -> Self {
        Self {
            client_protocol,
            server_protocol,
            tunnel_sink,
        }
    }
}

#[async_trait]
impl<ConnectedSocket, AcceptedSocket, T> TcpHolePunchTransportSink
    for ProtocolTcpHolePunchTransportSink<ConnectedSocket, AcceptedSocket, T>
where
    ConnectedSocket: Send + 'static,
    AcceptedSocket: Send + 'static,
    T: HolePunchTunnelSink,
{
    type ConnectedSocket = ConnectedSocket;
    type AcceptedSocket = AcceptedSocket;

    async fn add_connected_transport(
        &self,
        socket: ConnectedSocket,
        requested_url: url::Url,
        admission: TcpHolePunchAdmission,
    ) -> Result<(), TcpHolePunchTransportError> {
        let tunnel = self
            .client_protocol
            .upgrade_client(ConnectedTransport::Tcp(socket), requested_url)
            .await
            .map_err(TcpHolePunchTransportError::Upgrade)?;
        match admission {
            TcpHolePunchAdmission::Client => {
                self.tunnel_sink
                    .add_client_tunnel(tunnel, PeerConnectionOrigin::TcpHolePunch)
                    .await
            }
            TcpHolePunchAdmission::Server => {
                self.tunnel_sink
                    .add_server_tunnel(tunnel, PeerConnectionOrigin::TcpHolePunch)
                    .await
            }
        }
        .map_err(TcpHolePunchTransportError::Admission)
    }

    async fn add_accepted_transport(
        &self,
        socket: AcceptedSocket,
        local_url: url::Url,
        admission: TcpHolePunchAdmission,
    ) -> Result<(), TcpHolePunchTransportError> {
        let upgrade = self
            .server_protocol
            .upgrade_tcp(socket, local_url)
            .await
            .map_err(TcpHolePunchTransportError::Upgrade)?;
        let ServerProtocolUpgrade::Tunnel(tunnel) = upgrade else {
            return Err(TcpHolePunchTransportError::Upgrade(anyhow::anyhow!(
                "TCP hole-punch protocol returned a tunnel acceptor"
            )));
        };
        match admission {
            TcpHolePunchAdmission::Client => {
                self.tunnel_sink
                    .add_client_tunnel(tunnel, PeerConnectionOrigin::TcpHolePunch)
                    .await
            }
            TcpHolePunchAdmission::Server => {
                self.tunnel_sink
                    .add_server_tunnel(tunnel, PeerConnectionOrigin::TcpHolePunch)
                    .await
            }
        }
        .map_err(TcpHolePunchTransportError::Admission)
    }
}

type ConnectedTcpSocket<H> = <H as VirtualTcpSocketFactory>::Socket;
type AcceptedTcpSocket<H> =
    <<H as VirtualTcpListenerFactory>::Listener as VirtualTcpListener>::Socket;

pub(super) type TcpHolePunchTransportSinkFor<H> = dyn TcpHolePunchTransportSink<
        ConnectedSocket = ConnectedTcpSocket<H>,
        AcceptedSocket = AcceptedTcpSocket<H>,
    >;

fn bind_addr_for_port(port: u16, is_v6: bool) -> SocketAddr {
    if is_v6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
    }
}

/// Bind options for candidate check sockets: reuse address + port so the
/// listener and the outbound connect socket can share the candidate port
/// (verified on Linux and Windows in `docs/lab/tcp-direct/s1_same_port.py`).
fn hole_punch_bind_options(context: SocketContext, bind_addr: SocketAddr) -> TcpBindOptions {
    let ip_version = if bind_addr.is_ipv6() {
        IpVersion::V6
    } else {
        IpVersion::V4
    };
    TcpBindOptions::default()
        .with_context(context.with_ip_version(ip_version))
        .with_local_addr(Some(bind_addr))
        .with_reuse_addr(true)
        .with_reuse_port(true)
        .with_only_v6(true)
}

fn tcp_listener_options(context: SocketContext, bind_addr: SocketAddr) -> TcpListenOptions {
    TcpListenOptions::hole_punch(bind_addr).with_bind(hole_punch_bind_options(context, bind_addr))
}

struct TcpHolePunchBlacklist {
    entries: DashMap<PeerId, Instant>,
}

impl TcpHolePunchBlacklist {
    fn new() -> Self {
        Self {
            entries: DashMap::new(),
        }
    }

    fn insert(&self, peer_id: PeerId) {
        self.entries.insert(peer_id, Instant::now());
    }

    fn contains(&self, peer_id: PeerId) -> bool {
        let active = self
            .entries
            .get(&peer_id)
            .is_some_and(|inserted_at| inserted_at.elapsed() < BLACKLIST_TIMEOUT);
        if !active {
            self.entries.remove(&peer_id);
        }
        active
    }

    fn cleanup(&self) {
        self.entries
            .retain(|_, inserted_at| inserted_at.elapsed() < BLACKLIST_TIMEOUT);
    }
}

// ---------------------------------------------------------------------------
// Reflector TCP observation
// ---------------------------------------------------------------------------

fn tcp_reflect_probe_targets(
    listeners: &[url::Url],
    interface_ipv4s: &[Ipv4Addr],
) -> Vec<SocketAddr> {
    inband_probe_targets_for("tcp", listeners, interface_ipv4s)
}

/// Caller-side health state for TCP in-band reflectors, mirroring the UDP
/// policy: a circuit breaker skips reflectors whose RPC/probes keep failing,
/// and a cooldown skips reflectors that observe a non-public source address
/// (typically a reflector sharing our LAN/NAT).
#[derive(Default)]
struct TcpReflectState {
    breaker: ReflectorProbeBreaker,
    nonpublic: NonPublicReflectCooldown,
}

enum TcpReflectOutcome {
    Observed(SocketAddr),
    ObservedNonPublic(SocketAddr),
    NoObservation(&'static str),
    Failed(UdpHolePunchSignalError),
}

fn classify_tcp_observed(addr: SocketAddr) -> TcpReflectOutcome {
    if is_public_unicast_observed_addr(addr) {
        TcpReflectOutcome::Observed(addr)
    } else {
        TcpReflectOutcome::ObservedNonPublic(addr)
    }
}

/// Send one `TLT1` probe from `local_port` to `target` and wait for the
/// reflector to close the connection (it closes after recording the source
/// address), so the observation is recorded before punching starts.
async fn send_tcp_reflect_probe<H>(
    host: &H,
    socket_context: &SocketContext,
    local_port: u16,
    target: SocketAddr,
    packet: &[u8; crate::socket::udp::INBAND_TCP_PROBE_PACKET_LEN],
) -> bool
where
    H: TcpHolePunchHost,
{
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let bind_addr = bind_addr_for_port(local_port, target.is_ipv6());
    let options = TcpConnectOptions::hole_punch(target, Some(bind_addr))
        .with_bind(hole_punch_bind_options(socket_context.clone(), bind_addr));
    let connected = timeout(TCP_REFLECT_PROBE_CONNECT_TIMEOUT, host.connect_tcp(options)).await;
    let Ok(Ok(mut socket)) = connected else {
        return false;
    };
    if !matches!(
        timeout(TCP_REFLECT_PROBE_WRITE_TIMEOUT, socket.write_all(packet)).await,
        Ok(Ok(()))
    ) {
        return false;
    }
    let _ = socket.shutdown().await;
    let mut drain = [0u8; 1];
    let _ = timeout(TCP_REFLECT_PROBE_EOF_TIMEOUT, socket.read(&mut drain)).await;
    true
}

/// Observe this node's public mapping of `local_port` through one reflector's
/// TCP listener. Mirrors the UDP `reflect_observe_via` flow.
async fn tcp_reflect_observe_via<H, P>(
    host: Arc<H>,
    socket_context: SocketContext,
    peer_source: Arc<P>,
    peer_id: PeerId,
    local_port: u16,
) -> TcpReflectOutcome
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    let nonce: InbandProbeNonce = rand::random();
    let request = ReflectProbe {
        nonce,
        timeout_ms: TCP_REFLECT_PROBE_TIMEOUT_MS,
        reflector_endpoint_ipv4s: Vec::new(),
        observe_tcp: true,
    };
    let reply = match peer_source
        .reflect_probe_tcp(peer_id, request.clone())
        .await
    {
        Ok(reply) => reply,
        Err(error) => {
            tracing::debug!(?error, %peer_id, "tcp reflect probe register failed");
            return TcpReflectOutcome::Failed(error);
        }
    };
    if let Some(observed) = reply.observed {
        return classify_tcp_observed(observed);
    }
    let interface_ipv4s = usable_reflect_probe_interface_ipv4s(&reply.interface_ipv4s, |ip| {
        peer_source.is_virtual_network_ipv4(ip)
    });
    let mut targets = filter_reflect_probe_targets(
        tcp_reflect_probe_targets(&reply.tcp_listeners, &interface_ipv4s),
        |ip| peer_source.is_virtual_network_ipv4(ip),
    );
    targets.truncate(TCP_REFLECT_MAX_TARGETS);
    if targets.is_empty() {
        tracing::debug!(
            %peer_id,
            tcp_listeners = reply.tcp_listeners.len(),
            interface_ipv4s = reply.interface_ipv4s.len(),
            usable_interface_ipv4s = interface_ipv4s.len(),
            "tcp reflector returned no usable probe targets (virtual targets filtered)"
        );
        return TcpReflectOutcome::NoObservation("reflector returned no TCP probe targets");
    }
    let packet = build_inband_tcp_probe_packet(&nonce);
    // Probe rounds run in their own spawned task concurrently with the RPC
    // polling loop. Keeping probes on the runtime task queue (rather than a
    // future selected against an RPC `.await` branch handler) ensures a slow
    // poll RPC never pauses in-flight probe connects/reads, and dropping the
    // `AbortOnDropHandle` cancels the probe stream on early return/timeout.
    let probe_rounds = AbortOnDropHandle::new(tokio::spawn({
        let host = host.clone();
        let socket_context = socket_context.clone();
        async move {
            for _ in 0..TCP_REFLECT_PROBE_ROUNDS {
                futures::StreamExt::for_each_concurrent(
                    futures::stream::iter(targets.iter().copied()),
                    TCP_REFLECT_PROBE_CONCURRENCY,
                    |target| {
                        let host = host.clone();
                        let socket_context = socket_context.clone();
                        async move {
                            let _ = send_tcp_reflect_probe(
                                host.as_ref(),
                                &socket_context,
                                local_port,
                                target,
                                &packet,
                            )
                            .await;
                        }
                    },
                )
                .await;
                sleep(TCP_REFLECT_POLL_INTERVAL).await;
            }
        }
    }));
    tokio::pin!(probe_rounds);
    loop {
        tokio::select! {
            biased;
            _ = &mut probe_rounds => break,
            _ = sleep(TCP_REFLECT_POLL_INTERVAL) => {}
        }
        match peer_source
            .reflect_probe_tcp(peer_id, request.clone())
            .await
        {
            Ok(next) => {
                if let Some(addr) = next.observed {
                    tracing::debug!(%peer_id, mapped_addr = %addr, "tcp reflect probe observed");
                    return classify_tcp_observed(addr);
                }
            }
            Err(error) => {
                tracing::debug!(?error, %peer_id, "tcp reflect probe poll failed");
            }
        }
    }
    match peer_source.reflect_probe_tcp(peer_id, request).await {
        Ok(next) => next
            .observed
            .map(classify_tcp_observed)
            .unwrap_or(TcpReflectOutcome::NoObservation("tcp_probe_no_observation")),
        Err(error) => TcpReflectOutcome::Failed(error),
    }
}

/// Run one reflection attempt through `peer_id`, updating the shared circuit
/// breaker / non-public cooldown exactly like the UDP observation client.
#[allow(clippy::too_many_arguments)]
async fn observe_via_tcp_reflector<H, P>(
    host: Arc<H>,
    socket_context: SocketContext,
    peer_source: Arc<P>,
    peer_id: PeerId,
    local_port: u16,
    state: &TcpReflectState,
) -> Option<SocketAddr>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    let now = std::time::Instant::now();
    if state.nonpublic.in_cooldown(peer_id, now) {
        tracing::debug!(
            %peer_id,
            "skipping tcp reflector for public mapping after recent non-public observation"
        );
        return None;
    }
    if !state.breaker.allow(peer_id, now) {
        tracing::debug!(
            %peer_id,
            "skipping failing tcp reflector until circuit-breaker cooldown"
        );
        return None;
    }
    let outcome = match timeout(
        TCP_REFLECT_OBSERVE_TIMEOUT,
        tcp_reflect_observe_via(host, socket_context, peer_source, peer_id, local_port),
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(_) => {
            let view = state
                .breaker
                .record_failure(peer_id, std::time::Instant::now());
            tracing::debug!(
                %peer_id,
                failures = view.failures,
                breaker_opened = view.opened,
                "tcp reflector observation exceeded deadline; trying next option"
            );
            return None;
        }
    };
    match outcome {
        TcpReflectOutcome::Observed(addr) => {
            state.nonpublic.clear(peer_id);
            state.breaker.record_success(peer_id);
            tracing::debug!(%peer_id, mapped_addr = %addr, "tcp reflector observed public mapping");
            Some(addr)
        }
        TcpReflectOutcome::ObservedNonPublic(addr) => {
            state.nonpublic.record(peer_id, std::time::Instant::now());
            state.breaker.record_success(peer_id);
            tracing::info!(
                %peer_id,
                observed = %addr,
                cooldown_secs = NONPUBLIC_REFLECT_COOLDOWN.as_secs(),
                "tcp reflector observed a non-public source address (likely same LAN/NAT); skipping it for public mapping"
            );
            None
        }
        TcpReflectOutcome::NoObservation(reason) => {
            let view = state
                .breaker
                .record_failure(peer_id, std::time::Instant::now());
            if view.warn_now {
                tracing::warn!(
                    %peer_id,
                    failures = view.failures,
                    breaker_opened = view.opened,
                    reason,
                    "tcp reflector probe was registered but not observed; reflector TCP listener may be unreachable"
                );
            }
            None
        }
        TcpReflectOutcome::Failed(error) => {
            let view = state
                .breaker
                .record_failure(peer_id, std::time::Instant::now());
            tracing::debug!(
                ?error,
                %peer_id,
                failures = view.failures,
                breaker_opened = view.opened,
                "tcp reflector probe RPC failed"
            );
            None
        }
    }
}

async fn collect_tcp_observations<H, P>(
    host: Arc<H>,
    socket_context: SocketContext,
    peer_source: Arc<P>,
    local_port: u16,
    reflectors: Vec<PeerId>,
    state: Arc<TcpReflectState>,
) -> Vec<(PeerId, SocketAddr)>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    let now = std::time::Instant::now();
    let reflectors: Vec<PeerId> = reflectors
        .into_iter()
        .filter(|peer_id| {
            !state.nonpublic.in_cooldown(*peer_id, now) && state.breaker.allow(*peer_id, now)
        })
        .take(TCP_REFLECT_MAX_REFLECTORS)
        .collect();
    let probes = reflectors.into_iter().map(|peer_id| {
        let host = host.clone();
        let socket_context = socket_context.clone();
        let peer_source = peer_source.clone();
        let state = state.clone();
        async move {
            let observed = observe_via_tcp_reflector(
                host,
                socket_context,
                peer_source,
                peer_id,
                local_port,
                &state,
            )
            .await;
            (peer_id, observed)
        }
    });
    // Collect all probes that finish within the candidate preparation budget
    // and keep partial results on deadline instead of blocking an RPC handler
    // past its client timeout.
    let mut pending: futures::stream::FuturesUnordered<_> = probes.collect();
    let mut observations = Vec::new();
    let collect = async {
        while let Some((peer_id, observed)) = futures::StreamExt::next(&mut pending).await {
            if let Some(addr) = observed {
                observations.push((peer_id, addr));
            }
        }
    };
    let _ = timeout(TCP_REFLECT_PHASE_BUDGET, collect).await;
    observations
}

// ---------------------------------------------------------------------------
// Candidate preparation
// ---------------------------------------------------------------------------

struct TcpCheckSetup<H>
where
    H: TcpHolePunchHost,
{
    listener: Arc<<H as VirtualTcpListenerFactory>::Listener>,
    local_port: u16,
    candidates: Vec<DirectCandidate>,
    _permit: OwnedSemaphorePermit,
}

async fn host_tcp_candidates<H, P>(
    host: &H,
    context: &SocketContext,
    local_port: u16,
    peer_source: &P,
) -> Vec<DirectCandidate>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    let ip_list = host
        .collect_ip_addrs(&context.clone().with_ip_version(IpVersion::V4))
        .await;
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

async fn prepare_tcp_check<H, P>(
    host: Arc<H>,
    socket_context: SocketContext,
    peer_source: Arc<P>,
    permits: Arc<Semaphore>,
    reflect_state: Arc<TcpReflectState>,
) -> anyhow::Result<Option<TcpCheckSetup<H>>>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    if !peer_source.p2p_policy().accepts_tcp() {
        tracing::debug!(
            "tcp direct: punching is not enabled by the effective p2p policy; skipping check"
        );
        return Ok(None);
    }
    let Ok(permit) = permits.try_acquire_owned() else {
        tracing::debug!("tcp direct: too many concurrent candidate checks");
        return Ok(None);
    };
    // Bind the candidate listener first and keep it for the whole attempt:
    // the probe connections, the outbound dials and the accept fallback all
    // share this local port. Holding the listener while observing also closes
    // the race where the ephemeral port is reused by an unrelated socket
    // between selection and the check, and lets a peer that receives our
    // candidates complete its SYN as soon as our RPC reply leaves.
    let listener = host
        .bind_tcp(tcp_listener_options(
            socket_context.clone(),
            bind_addr_for_port(0, false),
        ))
        .await?;
    let local_port = listener.local_addr()?.port();
    tracing::debug!(local_port, "tcp hole punch bound candidate listener");
    let reflectors = peer_source.inband_tcp_reflect_candidates().await;
    let (observations, host_candidates) = tokio::join!(
        collect_tcp_observations(
            host.clone(),
            socket_context.clone(),
            peer_source.clone(),
            local_port,
            reflectors,
            reflect_state,
        ),
        host_tcp_candidates(
            host.as_ref(),
            &socket_context,
            local_port,
            peer_source.as_ref(),
        ),
    );
    let mut candidates = host_candidates;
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
        local_port,
        candidates = candidates.len(),
        "tcp direct: prepared candidate check"
    );
    Ok(Some(TcpCheckSetup {
        listener,
        local_port,
        candidates,
        _permit: permit,
    }))
}

// ---------------------------------------------------------------------------
// Check engine: simultaneous dial + listener fallback
// ---------------------------------------------------------------------------

/// Run one candidate admission (tunnel handshake + tunnel registration) under
/// the shared admission claim, cancellation and handshake-timeout rules. The
/// claim is released again when the handshake fails so a sibling connection
/// can take over.
async fn admit_transport<F>(
    check_guard: &Option<PeerCheckGuard>,
    cancel: &CancellationToken,
    admission: TcpHolePunchAdmission,
    path: &'static str,
    admit: F,
) -> bool
where
    F: std::future::Future<Output = Result<(), TcpHolePunchTransportError>>,
{
    if cancel.is_cancelled() {
        return false;
    }
    let claimed = check_guard
        .as_ref()
        .is_none_or(PeerCheckGuard::try_claim_admission);
    if !claimed {
        return false;
    }
    let result = tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(TcpHolePunchTransportError::Admission(anyhow::anyhow!(
            "tcp direct check cancelled"
        ))),
        result = timeout(TCP_HANDSHAKE_TIMEOUT, admit) => match result {
            Ok(result) => result,
            Err(_) => Err(TcpHolePunchTransportError::Admission(anyhow::anyhow!(
                "tcp hole punch handshake timed out"
            ))),
        },
    };
    match result {
        Ok(()) => true,
        Err(error) => {
            tracing::debug!(
                ?error,
                ?admission,
                path,
                "tcp direct: candidate transport admission failed"
            );
            if let Some(guard) = check_guard {
                guard.release_admission();
            }
            false
        }
    }
}

async fn admit_connected<H>(
    transport_sink: &Arc<TcpHolePunchTransportSinkFor<H>>,
    socket: ConnectedTcpSocket<H>,
    requested_url: url::Url,
    admission: TcpHolePunchAdmission,
    check_guard: &Option<PeerCheckGuard>,
    cancel: &CancellationToken,
) -> bool
where
    H: TcpHolePunchHost,
{
    admit_transport(check_guard, cancel, admission, "connected", async {
        transport_sink
            .add_connected_transport(socket, requested_url, admission)
            .await
    })
    .await
}

async fn admit_accepted<H>(
    transport_sink: &Arc<TcpHolePunchTransportSinkFor<H>>,
    socket: AcceptedTcpSocket<H>,
    local_url: url::Url,
    admission: TcpHolePunchAdmission,
    check_guard: &Option<PeerCheckGuard>,
    cancel: &CancellationToken,
) -> bool
where
    H: TcpHolePunchHost,
{
    admit_transport(check_guard, cancel, admission, "accepted", async {
        transport_sink
            .add_accepted_transport(socket, local_url, admission)
            .await
    })
    .await
}

/// Run one TCP candidate check over an already bound candidate listener:
/// listen on the candidate port for the peer's SYN while dialing every remote
/// candidate from the same port. Dials for all candidates run concurrently so
/// unreachable candidates cannot starve a reachable one within the short
/// attempt window. The first connection that completes the fixed-role tunnel
/// handshake wins and cancels the rest.
#[allow(clippy::too_many_arguments)]
async fn run_tcp_check<H>(
    host: Arc<H>,
    transport_sink: Arc<TcpHolePunchTransportSinkFor<H>>,
    socket_context: SocketContext,
    listener: Arc<<H as VirtualTcpListenerFactory>::Listener>,
    remote_candidates: Vec<SocketAddr>,
    admission: TcpHolePunchAdmission,
    check_guard: Option<PeerCheckGuard>,
    cancel: CancellationToken,
) -> anyhow::Result<bool>
where
    H: TcpHolePunchHost,
{
    if remote_candidates.is_empty() {
        return Ok(false);
    }
    let local_port = listener.local_addr()?.port();
    let local_bind = bind_addr_for_port(local_port, false);
    let local_url: url::Url = format!("tcp://0.0.0.0:{local_port}").parse().unwrap();

    let success = Arc::new(AtomicBool::new(false));
    let admission_slots = Arc::new(Semaphore::new(TCP_DIRECT_MAX_INFLIGHT_ADMISSIONS));
    let mut tasks: JoinSet<()> = JoinSet::new();

    // Accept half: the peer may reach our listener first (typical when the
    // peer's NAT only allows its own outbound mapping). Each accepted socket
    // gets its own admission task so one stalled handshake (junk connection,
    // dead peer) cannot block accepting the genuine peer's SYN.
    {
        let listener = listener.clone();
        let transport_sink = transport_sink.clone();
        let check_guard = check_guard.clone();
        let cancel = cancel.clone();
        let success = success.clone();
        let slots = admission_slots.clone();
        tasks.spawn(async move {
            let mut admissions: JoinSet<()> = JoinSet::new();
            loop {
                while let Some(joined) = admissions.try_join_next() {
                    if let Err(join_error) = joined {
                        tracing::debug!(
                            ?join_error,
                            local_port,
                            "tcp direct: accepted admission task failed"
                        );
                    }
                }
                let accepted = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    result = listener.accept() => result,
                };
                match accepted {
                    Ok((socket, peer)) => {
                        let Ok(slot) = slots.clone().try_acquire_owned() else {
                            tracing::debug!(
                                ?peer,
                                local_port,
                                "tcp direct: dropping accepted candidate (handshake limit)"
                            );
                            continue;
                        };
                        tracing::debug!(
                            ?peer,
                            local_port,
                            "tcp direct: accepted candidate connection"
                        );
                        let transport_sink = transport_sink.clone();
                        let local_url = local_url.clone();
                        let check_guard = check_guard.clone();
                        let cancel = cancel.clone();
                        let success = success.clone();
                        admissions.spawn(async move {
                            let _slot = slot;
                            if admit_accepted::<H>(
                                &transport_sink,
                                socket,
                                local_url,
                                admission,
                                &check_guard,
                                &cancel,
                            )
                            .await
                            {
                                success.store(true, Ordering::Release);
                                cancel.cancel();
                            }
                        });
                    }
                    Err(error) => {
                        tracing::debug!(?error, local_port, "tcp direct: accept failed");
                        if cancel.is_cancelled() {
                            break;
                        }
                        sleep(Duration::from_millis(50)).await;
                    }
                }
            }
            admissions.abort_all();
            while admissions.join_next().await.is_some() {}
        });
    }

    // Dial half: one worker per remote candidate, all dialing from the same
    // local port concurrently and retrying after each attempt.
    for target in remote_candidates {
        let host = host.clone();
        let transport_sink = transport_sink.clone();
        let check_guard = check_guard.clone();
        let cancel = cancel.clone();
        let success = success.clone();
        let socket_context = socket_context.clone();
        let slots = admission_slots.clone();
        tasks.spawn(async move {
            loop {
                if cancel.is_cancelled() || success.load(Ordering::Acquire) {
                    return;
                }
                let options = TcpConnectOptions::hole_punch(target, Some(local_bind))
                    .with_bind(hole_punch_bind_options(socket_context.clone(), local_bind));
                let connected = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return,
                    result = timeout(TCP_CONNECT_TIMEOUT, host.connect_tcp(options)) => result,
                };
                if let Ok(Ok(socket)) = connected {
                    // A full handshake-slot pool is transient (stalled sockets
                    // time out within `TCP_HANDSHAKE_TIMEOUT`): wait for a slot
                    // instead of dropping a connected socket and quitting this
                    // candidate's worker for the rest of the attempt.
                    let slot = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return,
                        acquired = slots.clone().acquire_owned() => match acquired {
                            Ok(slot) => slot,
                            Err(_) => return,
                        },
                    };
                    tracing::debug!(?target, local_port, "tcp direct: dial succeeded");
                    let requested_url: url::Url = format!("tcp://{target}").parse().unwrap();
                    let admitted = {
                        let _slot = slot;
                        admit_connected::<H>(
                            &transport_sink,
                            socket,
                            requested_url,
                            admission,
                            &check_guard,
                            &cancel,
                        )
                        .await
                    };
                    if admitted {
                        success.store(true, Ordering::Release);
                        cancel.cancel();
                        return;
                    }
                }
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return,
                    _ = sleep(TCP_CONNECT_RETRY_INTERVAL) => {}
                }
            }
        });
    }

    let deadline = sleep(TCP_CHECK_ATTEMPT_TIMEOUT);
    tokio::pin!(deadline);
    let result = loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break success.load(Ordering::Acquire),
            _ = &mut deadline => break success.load(Ordering::Acquire),
            joined = tasks.join_next() => {
                match joined {
                    Some(Ok(())) => {}
                    Some(Err(join_error)) => {
                        tracing::debug!(?join_error, "tcp direct: check task failed");
                    }
                    None => break success.load(Ordering::Acquire),
                }
            }
        }
    };
    cancel.cancel();
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    if result {
        tracing::info!(
            local_port,
            ?admission,
            "tcp direct check admitted a peer connection"
        );
    }
    Ok(result)
}

enum TcpDirectAttemptError {
    Signaling(UdpHolePunchSignalError),
    Other(anyhow::Error),
}

#[allow(clippy::too_many_arguments)]
async fn run_tcp_direct_client_attempt<H, P>(
    host: Arc<H>,
    peer_source: Arc<P>,
    transport_sink: Arc<TcpHolePunchTransportSinkFor<H>>,
    coordinator: Arc<DirectCheckCoordinator>,
    permits: Arc<Semaphore>,
    reflect_state: Arc<TcpReflectState>,
    socket_context: SocketContext,
    dst_peer_id: PeerId,
) -> Result<bool, TcpDirectAttemptError>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    let check_guard = coordinator.begin_check(dst_peer_id);
    if peer_source.has_direct_peer_connection(dst_peer_id) {
        return Ok(false);
    }
    let setup = match prepare_tcp_check(
        host.clone(),
        socket_context.clone(),
        peer_source.clone(),
        permits,
        reflect_state,
    )
    .await
    {
        Ok(Some(setup)) => setup,
        Ok(None) => return Ok(false),
        Err(error) => return Err(TcpDirectAttemptError::Other(error)),
    };
    // A sibling check may have been admitted while candidates were prepared;
    // its claim cancels this guard and makes the exchange below pointless.
    if check_guard.cancel_token().is_cancelled()
        || peer_source.has_direct_peer_connection(dst_peer_id)
    {
        return Ok(false);
    }
    let local_attempt = DirectAttemptId::random();
    let response = peer_source
        .rpc_stub(dst_peer_id)
        .exchange_direct_candidates(
            BaseController {
                timeout_ms: TCP_DIRECT_EXCHANGE_RPC_TIMEOUT_MS,
                ..Default::default()
            },
            ExchangeDirectCandidatesRequest {
                attempt_id: local_attempt.attempt_id,
                token: local_attempt.token.to_vec(),
                candidates: setup
                    .candidates
                    .iter()
                    .map(direct_candidate_to_rpc)
                    .collect(),
            },
        )
        .await
        .map_err(|error| TcpDirectAttemptError::Signaling(map_rpc_error(error)))?;
    if check_guard.cancel_token().is_cancelled()
        || peer_source.has_direct_peer_connection(dst_peer_id)
    {
        return Ok(false);
    }
    let remote_candidates = filter_virtual_host_candidates(
        sanitize_direct_candidates(
            response
                .candidates
                .into_iter()
                .filter_map(direct_candidate_from_rpc),
        ),
        |ip| peer_source.is_virtual_network_ipv4(ip),
    );
    if remote_candidates.is_empty() {
        tracing::debug!(
            dst_peer_id,
            "tcp direct: peer returned no usable direct candidates"
        );
        return Ok(false);
    }
    let remote_addrs: Vec<SocketAddr> = remote_candidates.iter().map(|c| c.addr).collect();
    let admission = TcpHolePunchAdmission::for_peers(peer_source.local_peer_id(), dst_peer_id);
    let cancel = check_guard.cancel_token();
    tracing::debug!(
        dst_peer_id,
        local_port = setup.local_port,
        remote_candidates = remote_addrs.len(),
        ?admission,
        "tcp direct: starting candidate check"
    );
    run_tcp_check(
        host,
        transport_sink,
        socket_context,
        setup.listener,
        remote_addrs,
        admission,
        Some(check_guard),
        cancel,
    )
    .await
    .map_err(TcpDirectAttemptError::Other)
}

// ---------------------------------------------------------------------------
// RPC server
// ---------------------------------------------------------------------------

struct TcpHolePunchServer<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    host: Arc<H>,
    peer_source: Arc<P>,
    socket_context: SocketContext,
    transport_sink: Arc<TcpHolePunchTransportSinkFor<H>>,
    coordinator: Arc<DirectCheckCoordinator>,
    permits: Arc<Semaphore>,
    reflect_state: Arc<TcpReflectState>,
    rate_limiter: Mutex<HolePunchRateLimiter>,
    responder_guard: Arc<ResponderGuard>,
    tasks: Arc<Mutex<JoinSet<()>>>,
    reaper: Mutex<Option<AbortOnDropHandle<()>>>,
    stopping: AtomicBool,
}

impl<H, P> TcpHolePunchServer<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    #[allow(clippy::too_many_arguments)]
    fn new(
        host: Arc<H>,
        peer_source: Arc<P>,
        socket_context: SocketContext,
        transport_sink: Arc<TcpHolePunchTransportSinkFor<H>>,
        coordinator: Arc<DirectCheckCoordinator>,
        permits: Arc<Semaphore>,
        reflect_state: Arc<TcpReflectState>,
    ) -> Arc<Self> {
        Arc::new(Self {
            host,
            peer_source,
            socket_context,
            transport_sink,
            coordinator,
            permits,
            reflect_state,
            rate_limiter: Mutex::new(HolePunchRateLimiter::new()),
            responder_guard: Arc::new(ResponderGuard::new(std::time::Instant::now())),
            tasks: Arc::new(Mutex::new(JoinSet::new())),
            reaper: Mutex::new(None),
            stopping: AtomicBool::new(true),
        })
    }

    fn start(&self) {
        let mut reaper = self.reaper.lock().unwrap();
        if reaper.as_ref().is_some_and(|task| !task.is_finished()) {
            return;
        }
        {
            let _tasks = self.tasks.lock().unwrap();
            self.stopping.store(false, Ordering::Release);
        }
        reaper.replace(AbortOnDropHandle::new(tokio::spawn(
            reap_joinset_background(Arc::downgrade(&self.tasks), "tcp hole punch"),
        )));
    }

    fn begin_stop(&self) {
        self.stopping.store(true, Ordering::Release);
    }

    async fn stop(&self) {
        self.stopping.store(true, Ordering::Release);
        let reaper = self.reaper.lock().unwrap().take();
        if let Some(reaper) = reaper {
            reaper.abort();
            let _ = reaper.await;
        }
        let mut tasks = {
            let mut task_slot = self.tasks.lock().unwrap();
            std::mem::replace(&mut *task_slot, JoinSet::new())
        };
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }

    fn allow_rpc_request(&self, controller: &BaseController) -> rpc_types::error::Result<()> {
        let peer_id = controller.src_peer_id.unwrap_or(0);
        if !self
            .rate_limiter
            .lock()
            .unwrap()
            .try_acquire(peer_id, std::time::Instant::now())
        {
            return Err(anyhow::anyhow!("tcp hole punch rpc rate limit exceeded").into());
        }
        Ok(())
    }

    async fn exchange_direct_candidates(
        &self,
        owner: PeerId,
        input: ExchangeDirectCandidatesRequest,
    ) -> Result<ExchangeDirectCandidatesResponse, UdpHolePunchSignalError> {
        if self.stopping.load(Ordering::Acquire) {
            return Err(UdpHolePunchSignalError::RemoteRejected(
                "tcp hole punch shutting down".into(),
            ));
        }
        let policy = self.peer_source.p2p_policy();
        if !policy.accepts_tcp() {
            return Err(UdpHolePunchSignalError::RemoteRejected(
                "tcp direct disabled".into(),
            ));
        }
        // Designated initiator: an active node still applies the lower-peer-id
        // rule so both sides cannot launch checks at once. A passive node
        // never initiates and accepts the exchange from any active caller,
        // regardless of peer id ordering.
        if policy.initiates_tcp() && owner >= self.peer_source.local_peer_id() {
            tracing::debug!(
                peer_id = owner,
                local_peer_id = self.peer_source.local_peer_id(),
                "tcp direct: rejecting candidate exchange from non-initiator peer"
            );
            return Err(UdpHolePunchSignalError::RemoteRejected(
                "peer is not the designated tcp initiator".into(),
            ));
        }
        if self.peer_source.has_direct_peer_connection(owner) {
            tracing::debug!(
                peer_id = owner,
                "tcp direct: peer already has a direct connection; skipping responder check"
            );
            return Err(UdpHolePunchSignalError::RemoteRejected(
                "peer already connected".into(),
            ));
        }
        let remote_candidates = filter_virtual_host_candidates(
            sanitize_direct_candidates(
                input
                    .candidates
                    .into_iter()
                    .filter_map(direct_candidate_from_rpc),
            ),
            |ip| self.peer_source.is_virtual_network_ipv4(ip),
        );
        if remote_candidates.is_empty() {
            return Err(UdpHolePunchSignalError::RemoteRejected(
                "no usable direct candidates".into(),
            ));
        }
        let responder_guard = self.responder_guard.clone();
        let guard_enabled = !policy.initiates_tcp();
        if guard_enabled {
            if let Err(reject) = responder_guard.try_accept(owner, std::time::Instant::now()) {
                if let Some(counter) = self.peer_source.direct_reject_counter(reject.reason()) {
                    counter.inc();
                }
                tracing::debug!(
                    peer_id = owner,
                    reason = reject.reason(),
                    "tcp direct: responder request rejected before candidate preparation"
                );
                return Err(UdpHolePunchSignalError::RemoteRejected(
                    reject.reason().into(),
                ));
            }
        }
        // A responder request that already passed the guard and then fails
        // during candidate preparation (timed out / errored) is a terminal
        // failure for this peer, so it must enter the same cooldown as a failed
        // check; `None` (no permit / locally unavailable) is a local control
        // rejection and intentionally does not.
        let note_prepare_failure = || {
            if guard_enabled {
                responder_guard.note_failure(owner, std::time::Instant::now());
            }
        };
        // This request supersedes any responder check still running for the
        // initiator (it is retrying with a new attempt). Stop the old check
        // before preparing candidates so it stops holding its candidate port
        // and dial workers immediately instead of during/after preparation.
        self.coordinator.abort_responder(owner);
        let local_attempt = DirectAttemptId::random();
        let setup = timeout(
            TCP_PREPARE_RPC_BUDGET,
            prepare_tcp_check(
                self.host.clone(),
                self.socket_context.clone(),
                self.peer_source.clone(),
                self.permits.clone(),
                self.reflect_state.clone(),
            ),
        )
        .await
        .map_err(|_| {
            tracing::debug!(
                peer_id = owner,
                budget_ms = TCP_PREPARE_RPC_BUDGET.as_millis() as u64,
                "tcp direct: preparing responder candidates exceeded RPC budget"
            );
            note_prepare_failure();
            UdpHolePunchSignalError::Timeout
        })?
        .map_err(|error| {
            note_prepare_failure();
            UdpHolePunchSignalError::RemoteRejected(format!(
                "prepare tcp candidates failed: {error}"
            ))
        })?
        .ok_or_else(|| UdpHolePunchSignalError::RemoteRejected("tcp direct unavailable".into()))?;
        // A superseded client attempt may have finished while we prepared.
        if self.peer_source.has_direct_peer_connection(owner) {
            if guard_enabled {
                responder_guard.note_success(owner);
            }
            return Err(UdpHolePunchSignalError::RemoteRejected(
                "peer already connected".into(),
            ));
        }
        let TcpCheckSetup {
            listener,
            local_port,
            candidates,
            _permit,
        } = setup;
        let remote_addrs: Vec<SocketAddr> = remote_candidates.iter().map(|c| c.addr).collect();
        let admission = TcpHolePunchAdmission::for_peers(self.peer_source.local_peer_id(), owner);
        let host = self.host.clone();
        let transport_sink = self.transport_sink.clone();
        let socket_context = self.socket_context.clone();
        let coordinator = self.coordinator.clone();
        let attempt_key = local_attempt.attempt_id;
        tracing::info!(
            peer_id = owner,
            local_port,
            remote_candidates = remote_addrs.len(),
            ?admission,
            "tcp hole punch rpc responding with candidates and starting responder check"
        );
        let check_guard = self.coordinator.begin_check(owner);
        let task_coordinator = coordinator.clone();
        let peer_source_for_guard = self.peer_source.clone();
        // Gate the spawned task until its responder registration is in place:
        // an instantly finishing check must observe itself as the registered
        // responder so its terminal state reaches the guard.
        let (start_tx, start_rx) = tokio::sync::oneshot::channel::<()>();
        // Spawn inside `self.tasks` (reaped in the background) so `stop()`
        // actually aborts and joins live responder checks, releasing their
        // candidate listeners, handshake tasks and concurrency permits. Check
        // `stopping` under the tasks lock to close the race with `stop()`.
        let abort_handle = {
            let mut tasks = self.tasks.lock().unwrap();
            if self.stopping.load(Ordering::Acquire) {
                None
            } else {
                Some(tasks.spawn(async move {
                    if start_rx.await.is_err() {
                        return;
                    }
                    let _permit = _permit;
                    let cancel = check_guard.cancel_token();
                    let result = run_tcp_check(
                        host,
                        transport_sink,
                        socket_context,
                        listener,
                        remote_addrs,
                        admission,
                        Some(check_guard),
                        cancel,
                    )
                    .await;
                    let still_current = task_coordinator.finish_responder(owner, attempt_key);
                    if guard_enabled && still_current {
                        match &result {
                            Ok(true) => responder_guard.note_success(owner),
                            Ok(false) | Err(_) => {
                                if !peer_source_for_guard.has_direct_peer_connection(owner) {
                                    responder_guard.note_failure(owner, std::time::Instant::now());
                                }
                            }
                        }
                    }
                    match result {
                        Ok(true) => {
                            tracing::debug!(
                                peer_id = owner,
                                "tcp direct responder check succeeded"
                            );
                        }
                        Ok(false) => {
                            tracing::debug!(
                                peer_id = owner,
                                "tcp direct responder check ended without admission"
                            );
                        }
                        Err(error) => {
                            tracing::debug!(
                                ?error,
                                peer_id = owner,
                                "tcp direct responder check failed"
                            );
                        }
                    }
                }))
            }
        };
        let Some(abort_handle) = abort_handle else {
            return Err(UdpHolePunchSignalError::RemoteRejected(
                "tcp hole punch shutting down".into(),
            ));
        };
        self.coordinator
            .register_responder(owner, attempt_key, abort_handle);
        let _ = start_tx.send(());
        Ok(ExchangeDirectCandidatesResponse {
            attempt_id: local_attempt.attempt_id,
            token: local_attempt.token.to_vec(),
            candidates: candidates.iter().map(direct_candidate_to_rpc).collect(),
        })
    }
}

#[async_trait]
impl<H, P> TcpHolePunchRpc for TcpHolePunchServer<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    type Controller = BaseController;

    #[tracing::instrument(skip(self, input), fields(dst_peer_id = ?input.candidates.len()), err)]
    async fn exchange_direct_candidates(
        &self,
        controller: Self::Controller,
        input: ExchangeDirectCandidatesRequest,
    ) -> rpc_types::error::Result<ExchangeDirectCandidatesResponse> {
        self.allow_rpc_request(&controller)?;
        let owner = controller
            .src_peer_id
            .ok_or_else(|| anyhow::anyhow!("tcp hole punch rpc requires an authenticated peer"))?;
        self.exchange_direct_candidates(owner, input)
            .await
            .map_err(signal_error_to_rpc_error)
    }
}

// ---------------------------------------------------------------------------
// Connector (client side: fixed initiator = lower peer id)
// ---------------------------------------------------------------------------

struct TcpHolePunchConnectorData<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    host: Arc<H>,
    socket_context: SocketContext,
    peer_source: Arc<P>,
    transport_sink: Arc<TcpHolePunchTransportSinkFor<H>>,
    coordinator: Arc<DirectCheckCoordinator>,
    permits: Arc<Semaphore>,
    reflect_state: Arc<TcpReflectState>,
    blacklist: TcpHolePunchBlacklist,
}

impl<H, P> TcpHolePunchConnectorData<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    async fn punch_as_initiator(self: Arc<Self>, dst_peer_id: PeerId) -> anyhow::Result<()> {
        let mut backoff = BackOff::new(TCP_ATTEMPT_BACKOFF_MS.to_vec());
        let started_at = std::time::Instant::now();
        let mut attempts: u32 = 0;
        let mut log_state = PunchFailureLog::default();
        loop {
            backoff.sleep_for_next_backoff().await;
            if !self.peer_source.p2p_policy().initiates_tcp() {
                tracing::debug!(
                    dst_peer_id,
                    "tcp hole punch disabled by effective p2p policy; stopping initiator"
                );
                break;
            }
            if self.blacklist.contains(dst_peer_id) {
                tracing::warn!(
                    dst_peer_id,
                    "tcp hole punch initiator skipped (blacklisted)"
                );
                break;
            }
            if self.peer_source.has_direct_peer_connection(dst_peer_id) {
                tracing::debug!(
                    dst_peer_id,
                    "tcp hole punch initiator: peer already has a direct connection"
                );
                break;
            }
            attempts = attempts.saturating_add(1);
            let failure_reason = match run_tcp_direct_client_attempt(
                self.host.clone(),
                self.peer_source.clone(),
                self.transport_sink.clone(),
                self.coordinator.clone(),
                self.permits.clone(),
                self.reflect_state.clone(),
                self.socket_context.clone(),
                dst_peer_id,
            )
            .await
            {
                Ok(true) => {
                    tracing::info!(
                        dst_peer_id,
                        attempts,
                        elapsed_ms = started_at.elapsed().as_millis() as u64,
                        "tcp hole punch initiator admitted a transport"
                    );
                    break;
                }
                Ok(false) => "candidate check timed out or no usable candidates".to_owned(),
                Err(TcpDirectAttemptError::Signaling(error)) => {
                    if should_blacklist_signal_error(&error) {
                        self.blacklist.insert(dst_peer_id);
                        tracing::warn!(
                            dst_peer_id,
                            ?error,
                            "tcp hole punch signaling rejected; blacklisting peer"
                        );
                        break;
                    }
                    format!("signaling: {error}")
                }
                Err(TcpDirectAttemptError::Other(error)) => format!("{error:#}"),
            };
            if let Some(view) = log_state.record(std::time::Instant::now(), &failure_reason) {
                tracing::info!(
                    dst_peer_id,
                    attempts = view.failures,
                    suppressed = view.suppressed,
                    next_backoff_ms = backoff.peek_next_backoff(),
                    reason = %failure_reason,
                    "tcp hole punch attempt failed; retrying after backoff"
                );
            } else {
                tracing::debug!(
                    dst_peer_id,
                    attempts,
                    next_backoff_ms = backoff.peek_next_backoff(),
                    reason = %failure_reason,
                    "tcp hole punch attempt did not connect; retrying after backoff"
                );
            }
        }
        Ok(())
    }

    async fn collect_peers_need_task(&self) -> Vec<PeerId> {
        self.blacklist.cleanup();
        let policy = self.peer_source.p2p_policy();
        if !policy.initiates_tcp() {
            return Vec::new();
        }
        let local_peer_id = self.peer_source.local_peer_id();
        let mut peers_to_connect = Vec::new();
        for candidate in self.peer_source.candidates().await {
            // TCP direct needs both sides to opt in via the `tcp_direct` bit;
            // `preconnect = false` (default) only selects peers with recent
            // outbound traffic.
            if !should_initiate_tcp_direct(
                local_peer_id,
                candidate.peer_id,
                policy.initiates_tcp(),
                candidate.feature_flag.as_ref(),
            ) {
                continue;
            }
            if !policy.preconnect && !candidate.has_recent_traffic {
                continue;
            }
            let peer_id = candidate.peer_id;
            if peer_id == local_peer_id {
                tracing::trace!(peer_id, "tcp hole punch task collect skip self");
                continue;
            }
            if self.blacklist.contains(peer_id) {
                tracing::debug!(peer_id, "tcp hole punch task collect skip blacklisted");
                continue;
            }
            if candidate.has_direct_connection {
                tracing::trace!(peer_id, "tcp hole punch task collect skip already has peer");
                continue;
            }
            tracing::info!(
                peer_id,
                local_peer_id,
                "tcp hole punch task collect add peer"
            );
            peers_to_connect.push(peer_id);
        }
        peers_to_connect
    }
}

struct TcpHolePunchPeerTaskLauncher<H, P>(Arc<TcpHolePunchConnectorData<H, P>>)
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource;

impl<H, P> Clone for TcpHolePunchPeerTaskLauncher<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

#[async_trait]
impl<H, P> PeerTaskLauncher for TcpHolePunchPeerTaskLauncher<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    type CollectPeerItem = PeerId;
    type TaskRet = ();

    async fn collect_peers_need_task(&self) -> Vec<PeerId> {
        self.0.collect_peers_need_task().await
    }

    async fn launch_task(
        &self,
        dst_peer_id: PeerId,
    ) -> tokio::task::JoinHandle<anyhow::Result<()>> {
        let data = self.0.clone();
        tokio::spawn(async move { data.punch_as_initiator(dst_peer_id).await })
    }

    fn loop_interval_ms(&self) -> u64 {
        5000
    }
}

pub struct TcpHolePunchConnector<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource + HolePunchTunnelSink + HolePunchRpcRegistry,
{
    server: Arc<TcpHolePunchServer<H, P>>,
    client: PeerTaskManager<TcpHolePunchPeerTaskLauncher<H, P>>,
    peer_source: Arc<P>,
}

impl<H, P> TcpHolePunchConnector<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource + HolePunchTunnelSink + HolePunchRpcRegistry,
{
    pub fn new(
        peer_source: Arc<P>,
        host: Arc<H>,
        socket_context: SocketContext,
        client_protocol: Arc<dyn ClientProtocolUpgrader<ConnectedTcpSocket<H>>>,
        server_protocol: Arc<dyn ServerProtocolUpgrader<AcceptedTcpSocket<H>>>,
    ) -> Self {
        let transport_sink: Arc<TcpHolePunchTransportSinkFor<H>> =
            Arc::new(ProtocolTcpHolePunchTransportSink::new(
                client_protocol,
                server_protocol,
                peer_source.clone(),
            ));
        let coordinator = Arc::new(DirectCheckCoordinator::new());
        let permits = Arc::new(Semaphore::new(TCP_DIRECT_MAX_CONCURRENT));
        let reflect_state = Arc::new(TcpReflectState::default());
        let data = Arc::new(TcpHolePunchConnectorData {
            host: host.clone(),
            socket_context: socket_context.clone(),
            peer_source: peer_source.clone(),
            transport_sink: transport_sink.clone(),
            coordinator: coordinator.clone(),
            permits: permits.clone(),
            reflect_state: reflect_state.clone(),
            blacklist: TcpHolePunchBlacklist::new(),
        });
        Self {
            server: TcpHolePunchServer::new(
                host,
                peer_source.clone(),
                socket_context,
                transport_sink,
                coordinator,
                permits,
                reflect_state,
            ),
            client: PeerTaskManager::new_with_external_signal(
                TcpHolePunchPeerTaskLauncher(data),
                Some(peer_source.p2p_demand_notify()),
            ),
            peer_source,
        }
    }

    pub fn run(&self) {
        let policy = self.peer_source.p2p_policy();
        if !policy.accepts_tcp() {
            tracing::debug!("tcp hole punch disabled by effective p2p policy");
            return;
        }
        self.server.start();
        self.peer_source
            .register_rpc_service(TcpHolePunchRpcServer::new_arc(self.server.clone()));
        if policy.initiates_tcp() {
            self.client.start();
        } else {
            tracing::debug!("tcp hole punch passive mode: inbound server only");
        }
    }

    pub async fn stop(&self) {
        // Stop accepting new inbound responder work before draining the client
        // tasks, so no new responder check can start while shutdown is in
        // progress.
        self.server.begin_stop();
        self.client.stop().await;
        self.peer_source
            .unregister_rpc_service(TcpHolePunchRpcServer::new_arc(self.server.clone()));
        self.server.stop().await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;
    use crate::connectivity::hole_punch::udp::DIRECT_MAX_CANDIDATES;
    use crate::tunnel::Tunnel;

    #[derive(Default)]
    struct MockProtocols {
        client_upgrades: AtomicUsize,
        server_upgrades: AtomicUsize,
        fail_client_upgrade: AtomicBool,
    }

    #[async_trait]
    impl ClientProtocolUpgrader<()> for MockProtocols {
        fn supports_scheme(&self, scheme: &str) -> bool {
            scheme == "tcp"
        }

        async fn upgrade_client(
            &self,
            connected: ConnectedTransport<()>,
            _requested_url: url::Url,
        ) -> anyhow::Result<Box<dyn Tunnel>> {
            let ConnectedTransport::Tcp(()) = connected else {
                anyhow::bail!("expected TCP transport");
            };
            if self.fail_client_upgrade.load(Ordering::Relaxed) {
                anyhow::bail!("mock client upgrade failure");
            }
            self.client_upgrades.fetch_add(1, Ordering::Relaxed);
            Ok(crate::tunnel::ring::create_ring_tunnel_pair().0)
        }
    }

    #[async_trait]
    impl ServerProtocolUpgrader<()> for MockProtocols {
        fn supports_scheme(&self, scheme: &str) -> bool {
            scheme == "tcp"
        }

        async fn upgrade_tcp(
            &self,
            _socket: (),
            _local_url: url::Url,
        ) -> anyhow::Result<ServerProtocolUpgrade> {
            self.server_upgrades.fetch_add(1, Ordering::Relaxed);
            Ok(ServerProtocolUpgrade::Tunnel(
                crate::tunnel::ring::create_ring_tunnel_pair().0,
            ))
        }

        async fn upgrade_udp(
            &self,
            _session: crate::socket::udp::UdpSession,
            _local_url: url::Url,
            _admission: Option<crate::connectivity::protocol::ServerProtocolAdmission>,
        ) -> anyhow::Result<ServerProtocolUpgrade> {
            anyhow::bail!("unexpected UDP transport")
        }

        async fn upgrade_byte_stream(
            &self,
            _socket: (),
            _local_url: url::Url,
            _remote_url: Option<url::Url>,
        ) -> anyhow::Result<ServerProtocolUpgrade> {
            anyhow::bail!("unexpected byte stream")
        }
    }

    #[derive(Default)]
    struct MockTunnelSink {
        clients: AtomicUsize,
        servers: AtomicUsize,
        fail_client_admission: AtomicBool,
    }

    #[async_trait]
    impl HolePunchTunnelSink for MockTunnelSink {
        async fn add_client_tunnel(
            &self,
            _tunnel: Box<dyn Tunnel>,
            origin: PeerConnectionOrigin,
        ) -> anyhow::Result<()> {
            assert_eq!(origin, PeerConnectionOrigin::TcpHolePunch);
            if self.fail_client_admission.load(Ordering::Relaxed) {
                anyhow::bail!("mock client admission failure");
            }
            self.clients.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        async fn add_server_tunnel(
            &self,
            _tunnel: Box<dyn Tunnel>,
            origin: PeerConnectionOrigin,
        ) -> anyhow::Result<()> {
            assert_eq!(origin, PeerConnectionOrigin::TcpHolePunch);
            self.servers.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    #[tokio::test]
    async fn protocol_sink_upgrades_before_tcp_hole_punch_admission() {
        let protocols = Arc::new(MockProtocols::default());
        let tunnel_sink = Arc::new(MockTunnelSink::default());
        let sink = ProtocolTcpHolePunchTransportSink::new(
            protocols.clone(),
            protocols.clone(),
            tunnel_sink.clone(),
        );
        let url = url::Url::parse("tcp://198.51.100.1:11010").unwrap();

        sink.add_connected_transport((), url.clone(), TcpHolePunchAdmission::Client)
            .await
            .unwrap();
        sink.add_connected_transport((), url.clone(), TcpHolePunchAdmission::Server)
            .await
            .unwrap();
        // Accepted sockets follow the same fixed handshake role as connected
        // ones: the role is decided by peer id order, not by who dialed.
        sink.add_accepted_transport((), url.clone(), TcpHolePunchAdmission::Server)
            .await
            .unwrap();
        sink.add_accepted_transport((), url.clone(), TcpHolePunchAdmission::Client)
            .await
            .unwrap();

        assert_eq!(protocols.client_upgrades.load(Ordering::Relaxed), 2);
        assert_eq!(protocols.server_upgrades.load(Ordering::Relaxed), 2);
        assert_eq!(tunnel_sink.clients.load(Ordering::Relaxed), 2);
        assert_eq!(tunnel_sink.servers.load(Ordering::Relaxed), 2);

        protocols.fail_client_upgrade.store(true, Ordering::Relaxed);
        assert!(matches!(
            sink.add_connected_transport(
                (),
                url::Url::parse("tcp://198.51.100.1:11010").unwrap(),
                TcpHolePunchAdmission::Client,
            )
            .await,
            Err(TcpHolePunchTransportError::Upgrade(_))
        ));
        protocols
            .fail_client_upgrade
            .store(false, Ordering::Relaxed);
        tunnel_sink
            .fail_client_admission
            .store(true, Ordering::Relaxed);
        assert!(matches!(
            sink.add_connected_transport(
                (),
                url::Url::parse("tcp://198.51.100.1:11010").unwrap(),
                TcpHolePunchAdmission::Client,
            )
            .await,
            Err(TcpHolePunchTransportError::Admission(_))
        ));
    }

    #[test]
    fn handshake_role_is_fixed_by_peer_id_order() {
        // Lower peer id is always the handshake server, higher the client,
        // regardless of who dialed the socket.
        assert_eq!(
            TcpHolePunchAdmission::for_peers(1, 2),
            TcpHolePunchAdmission::Server
        );
        assert_eq!(
            TcpHolePunchAdmission::for_peers(2, 1),
            TcpHolePunchAdmission::Client
        );
        // The two ends of one pair always pick opposite roles.
        for (a, b) in [(1u32, 2u32), (7, 100), (42, 43)] {
            assert_ne!(
                TcpHolePunchAdmission::for_peers(a, b),
                TcpHolePunchAdmission::for_peers(b, a)
            );
        }
    }

    #[test]
    fn bind_address_tracks_requested_family_and_port() {
        assert_eq!(
            bind_addr_for_port(1234, false),
            "0.0.0.0:1234".parse().unwrap()
        );
        assert_eq!(bind_addr_for_port(4321, true), "[::]:4321".parse().unwrap());
    }

    #[test]
    fn hole_punch_bind_options_reuse_port_for_listener_and_connector() {
        let bind_addr = "0.0.0.0:23333".parse().unwrap();
        let context = SocketContext::default()
            .with_socket_mark(Some(0))
            .with_netns(Some(crate::socket::NetNamespace::new("test-netns")));

        let options = hole_punch_bind_options(context.clone(), bind_addr);

        assert_eq!(options.local_addr, Some(bind_addr));
        assert_eq!(options.context.ip_version, IpVersion::V4);
        assert_eq!(options.context.socket_mark, Some(0));
        assert_eq!(
            options.context.netns.as_ref().map(|netns| netns.token()),
            Some("test-netns")
        );
        assert!(options.only_v6);
        assert_eq!(options.reuse_addr, Some(true));
        assert!(options.reuse_port);

        let listen = tcp_listener_options(context, bind_addr);
        assert_eq!(
            listen.purpose,
            crate::socket::tcp::TcpListenPurpose::HolePunch
        );
        assert_eq!(listen.bind, options);
    }

    #[test]
    fn tcp_probe_targets_use_only_tcp_listeners_and_interface_ipv4s() {
        let listeners = vec![
            url::Url::parse("tcp://0.0.0.0:11010").unwrap(),
            url::Url::parse("udp://0.0.0.0:11010").unwrap(),
            url::Url::parse("tcp://198.51.100.7:11010").unwrap(),
        ];
        let interfaces = vec![Ipv4Addr::new(203, 0, 113, 5)];
        let targets = tcp_reflect_probe_targets(&listeners, &interfaces);
        assert!(targets.contains(&"203.0.113.5:11010".parse().unwrap()));
        assert!(targets.contains(&"198.51.100.7:11010".parse().unwrap()));
        assert!(targets.len() <= TCP_REFLECT_MAX_TARGETS);
        // UDP listeners and their hosts never leak into TCP probe targets.
        let udp_only = vec![url::Url::parse("udp://198.51.100.9:11010").unwrap()];
        assert!(tcp_reflect_probe_targets(&udp_only, &[]).is_empty());
    }

    #[test]
    fn observed_tcp_mapping_must_be_public_unicast() {
        let public: SocketAddr = "198.51.100.7:40000".parse().unwrap();
        assert!(matches!(
            classify_tcp_observed(public),
            TcpReflectOutcome::Observed(addr) if addr == public
        ));
        assert!(matches!(
            classify_tcp_observed("192.168.1.5:40000".parse().unwrap()),
            TcpReflectOutcome::ObservedNonPublic(_)
        ));
        assert!(matches!(
            classify_tcp_observed("127.0.0.1:40000".parse().unwrap()),
            TcpReflectOutcome::ObservedNonPublic(_)
        ));
    }

    #[test]
    fn blacklist_tracks_and_cleans_entries() {
        let blacklist = TcpHolePunchBlacklist::new();
        assert!(!blacklist.contains(7));
        blacklist.insert(7);
        assert!(blacklist.contains(7));
        blacklist.cleanup();
        assert!(blacklist.contains(7));
    }

    #[test]
    fn blacklist_timeout_matches_configured_duration() {
        assert_eq!(BLACKLIST_TIMEOUT, Duration::from_secs(3600));
        assert_eq!(BLACKLIST_TIMEOUT_MS, 3_600_000);
    }

    #[test]
    fn direct_candidate_cap_is_shared_with_udp() {
        assert_eq!(DIRECT_MAX_CANDIDATES, 8);
    }

    // -----------------------------------------------------------------------
    // Dual-end mock engine tests (Phase B acceptance)
    // -----------------------------------------------------------------------

    use std::{
        collections::HashMap,
        io,
        pin::Pin,
        task::{Context, Poll},
    };

    use tokio::{
        io::{AsyncRead, AsyncWrite, ReadBuf},
        sync::mpsc,
    };

    use crate::{
        config::P2pMode,
        connectivity::{
            direct::DirectConnectorHost,
            manual::{ManualConnectorHost, ManualInterfaceAddrs},
        },
        host::testkit::TestUdpSocket,
        proto::peer_rpc::GetIpListResponse,
        socket::{
            tcp::{TcpListenOptions, VirtualTcpSocket},
            udp::{PreferredIpv6Source, UdpBindOptions, VirtualUdpSocketFactory},
        },
    };

    type MockIncoming = (MockTcpStream, SocketAddr);

    struct MockTcpStream {
        inner: tokio::io::DuplexStream,
        local: SocketAddr,
        peer: SocketAddr,
    }

    impl AsyncRead for MockTcpStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for MockTcpStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    impl VirtualTcpSocket for MockTcpStream {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local)
        }

        fn peer_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.peer)
        }
    }

    struct MockTcpListener {
        addr: SocketAddr,
        key: SocketAddr,
        incoming: tokio::sync::Mutex<mpsc::UnboundedReceiver<MockIncoming>>,
        net: Arc<MockTcpNet>,
    }

    #[async_trait]
    impl VirtualTcpListener for MockTcpListener {
        type Socket = MockTcpStream;

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.addr)
        }

        async fn accept(&self) -> io::Result<MockIncoming> {
            self.incoming
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionAborted, "listener closed"))
        }
    }

    impl Drop for MockTcpListener {
        fn drop(&mut self) {
            self.net.listeners.lock().unwrap().remove(&self.key);
            self.net.active_listeners.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[derive(Default)]
    struct MockTcpNet {
        listeners: Mutex<HashMap<SocketAddr, mpsc::UnboundedSender<MockIncoming>>>,
        routes: Mutex<HashMap<SocketAddr, SocketAddr>>,
        nat_public_to_host: Mutex<HashMap<Ipv4Addr, Ipv4Addr>>,
        blackholes: Mutex<std::collections::HashSet<SocketAddr>>,
        next_port: AtomicUsize,
        active_listeners: AtomicUsize,
    }

    impl MockTcpNet {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                next_port: AtomicUsize::new(31000),
                ..Default::default()
            })
        }

        fn map_public(&self, public_addr: SocketAddr, host_ip: Ipv4Addr, local_port: u16) {
            self.routes.lock().unwrap().insert(
                public_addr,
                SocketAddr::new(IpAddr::V4(host_ip), local_port),
            );
        }

        fn map_nat_public(&self, public_ip: Ipv4Addr, host_ip: Ipv4Addr) {
            self.nat_public_to_host
                .lock()
                .unwrap()
                .insert(public_ip, host_ip);
        }

        fn blackhole(&self, addr: SocketAddr) {
            self.blackholes.lock().unwrap().insert(addr);
        }

        fn has_listener(&self, host_ip: Ipv4Addr, port: u16) -> bool {
            self.listeners
                .lock()
                .unwrap()
                .contains_key(&SocketAddr::new(IpAddr::V4(host_ip), port))
        }
    }

    struct MockHost {
        net: Arc<MockTcpNet>,
        host_ip: Ipv4Addr,
        can_dial: AtomicBool,
        dials: AtomicUsize,
    }

    impl MockHost {
        fn new(net: Arc<MockTcpNet>, host_ip: Ipv4Addr) -> Self {
            Self {
                net,
                host_ip,
                can_dial: AtomicBool::new(true),
                dials: AtomicUsize::new(0),
            }
        }

        fn allocate_port(&self) -> u16 {
            loop {
                let port = self.net.next_port.fetch_add(1, Ordering::Relaxed) as u16;
                if port != 0 && !self.net.has_listener(self.host_ip, port) {
                    return port;
                }
            }
        }

        fn resolve_target(&self, remote: SocketAddr) -> SocketAddr {
            if let Some(mapped) = self.net.routes.lock().unwrap().get(&remote).copied() {
                return mapped;
            }
            if let IpAddr::V4(public_ip) = remote.ip()
                && let Some(host_ip) = self
                    .net
                    .nat_public_to_host
                    .lock()
                    .unwrap()
                    .get(&public_ip)
                    .copied()
            {
                return SocketAddr::new(IpAddr::V4(host_ip), remote.port());
            }
            remote
        }
    }

    #[async_trait]
    impl VirtualTcpSocketFactory for MockHost {
        type Socket = MockTcpStream;

        async fn connect_tcp(&self, options: TcpConnectOptions) -> anyhow::Result<Self::Socket> {
            self.dials.fetch_add(1, Ordering::SeqCst);
            if !self.can_dial.load(Ordering::SeqCst) {
                anyhow::bail!("mock host outbound dial is blocked");
            }
            if self
                .net
                .blackholes
                .lock()
                .unwrap()
                .contains(&options.remote_addr)
            {
                // Simulate an unroutable candidate: the dial hangs until the
                // per-connect timeout cancels it.
                tokio::time::sleep(Duration::from_secs(10)).await;
                anyhow::bail!("mock blackholed candidate");
            }
            let port = options
                .bind
                .local_addr
                .map(|addr| addr.port())
                .filter(|port| *port != 0)
                .unwrap_or_else(|| self.allocate_port());
            let local = SocketAddr::new(IpAddr::V4(self.host_ip), port);
            let target = self.resolve_target(options.remote_addr);
            let sender = { self.net.listeners.lock().unwrap().get(&target).cloned() }
                .ok_or_else(|| anyhow::anyhow!("no route to mock address {target}"))?;
            let (client, server) = tokio::io::duplex(8192);
            sender
                .send((
                    MockTcpStream {
                        inner: server,
                        local: target,
                        peer: local,
                    },
                    local,
                ))
                .map_err(|_| anyhow::anyhow!("mock listener is closed"))?;
            Ok(MockTcpStream {
                inner: client,
                local,
                peer: target,
            })
        }
    }

    #[async_trait]
    impl VirtualTcpListenerFactory for MockHost {
        type Listener = MockTcpListener;

        async fn bind_tcp(&self, options: TcpListenOptions) -> anyhow::Result<Arc<Self::Listener>> {
            let requested = options
                .bind
                .local_addr
                .unwrap_or_else(|| bind_addr_for_port(0, false));
            let port = if requested.port() == 0 {
                self.allocate_port()
            } else {
                requested.port()
            };
            let key = SocketAddr::new(IpAddr::V4(self.host_ip), port);
            let (sender, receiver) = mpsc::unbounded_channel();
            {
                let mut listeners = self.net.listeners.lock().unwrap();
                if listeners.contains_key(&key) {
                    return Err(io::Error::new(io::ErrorKind::AddrInUse, key.to_string()).into());
                }
                listeners.insert(key, sender);
            }
            self.net.active_listeners.fetch_add(1, Ordering::SeqCst);
            Ok(Arc::new(MockTcpListener {
                addr: SocketAddr::new(requested.ip(), port),
                key,
                incoming: tokio::sync::Mutex::new(receiver),
                net: self.net.clone(),
            }))
        }
    }

    #[async_trait]
    impl VirtualUdpSocketFactory for MockHost {
        type Socket = TestUdpSocket;

        async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
            Ok(Arc::new(TestUdpSocket(
                options
                    .local_addr
                    .unwrap_or_else(|| "0.0.0.0:0".parse().unwrap()),
            )))
        }
    }

    #[async_trait]
    impl ManualConnectorHost for MockHost {
        async fn local_addr_for_remote(
            &self,
            _remote_addr: SocketAddr,
            _context: SocketContext,
        ) -> anyhow::Result<SocketAddr> {
            Ok(SocketAddr::new(IpAddr::V4(self.host_ip), 0))
        }

        async fn interface_addrs(&self) -> anyhow::Result<ManualInterfaceAddrs> {
            Ok(ManualInterfaceAddrs {
                interface_ipv4s: vec![self.host_ip],
                interface_ipv6s: Vec::new(),
                public_ipv6: None,
            })
        }
    }

    #[async_trait]
    impl DirectConnectorHost for MockHost {
        async fn collect_ip_addrs(&self, _context: &SocketContext) -> GetIpListResponse {
            GetIpListResponse {
                interface_ipv4s: vec![self.host_ip.into()],
                ..Default::default()
            }
        }

        fn mapped_listeners(&self) -> Vec<url::Url> {
            Vec::new()
        }

        fn is_local_ip(&self, ip: &IpAddr) -> bool {
            ip == &IpAddr::V4(self.host_ip)
        }

        async fn preferred_ipv6_source(
            &self,
            _ip: Ipv6Addr,
            _context: SocketContext,
        ) -> Option<PreferredIpv6Source> {
            None
        }
    }

    type MockServer = TcpHolePunchServer<MockHost, MockPeerSource>;

    /// Reflector reply builder that advertises one TCP probe target and only
    /// reports an observation once the mock reflector actually received the
    /// `TLT1` probe from the caller.
    struct MockProbeReflector {
        listener_url: url::Url,
        observed: Arc<Mutex<Option<SocketAddr>>>,
    }

    struct MockPeerSource {
        local_peer_id: PeerId,
        policy: P2pPolicy,
        notify: Arc<ExternalTaskSignal>,
        direct_connected: AtomicBool,
        mapped_candidate: Option<SocketAddr>,
        reflector_peer_id: PeerId,
        rpc_servers: Arc<Mutex<HashMap<PeerId, Arc<MockServer>>>>,
        static_reply: Mutex<Option<Vec<DirectCandidate>>>,
        reflect_calls: AtomicUsize,
        reflect_error: AtomicBool,
        reflect_hang: AtomicBool,
        probe_reflector: Option<Arc<MockProbeReflector>>,
    }

    impl MockPeerSource {
        fn new(local_peer_id: PeerId) -> Self {
            Self {
                local_peer_id,
                policy: tcp_direct_policy(),
                notify: Arc::new(ExternalTaskSignal::new()),
                direct_connected: AtomicBool::new(false),
                mapped_candidate: None,
                reflector_peer_id: 99,
                rpc_servers: Arc::new(Mutex::new(HashMap::new())),
                static_reply: Mutex::new(None),
                reflect_calls: AtomicUsize::new(0),
                reflect_error: AtomicBool::new(false),
                reflect_hang: AtomicBool::new(false),
                probe_reflector: None,
            }
        }
    }

    struct RemoteRpc {
        src_peer_id: PeerId,
        dst_peer_id: PeerId,
        servers: Arc<Mutex<HashMap<PeerId, Arc<MockServer>>>>,
        static_reply: Option<Vec<DirectCandidate>>,
    }

    #[async_trait]
    impl TcpHolePunchRpc for RemoteRpc {
        type Controller = BaseController;

        async fn exchange_direct_candidates(
            &self,
            _controller: BaseController,
            input: ExchangeDirectCandidatesRequest,
        ) -> rpc_types::error::Result<ExchangeDirectCandidatesResponse> {
            if let Some(candidates) = &self.static_reply {
                let attempt = DirectAttemptId::random();
                return Ok(ExchangeDirectCandidatesResponse {
                    attempt_id: attempt.attempt_id,
                    token: attempt.token.to_vec(),
                    candidates: candidates.iter().map(direct_candidate_to_rpc).collect(),
                });
            }
            let server = { self.servers.lock().unwrap().get(&self.dst_peer_id).cloned() }
                .ok_or_else(|| anyhow::anyhow!("no rpc server for peer {}", self.dst_peer_id))?;
            TcpHolePunchRpc::exchange_direct_candidates(
                server.as_ref(),
                rpc_controller(self.src_peer_id),
                input,
            )
            .await
        }
    }

    #[async_trait]
    impl TcpHolePunchPeerSource for MockPeerSource {
        fn local_peer_id(&self) -> PeerId {
            self.local_peer_id
        }

        fn p2p_policy(&self) -> P2pPolicy {
            self.policy
        }

        fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal> {
            self.notify.clone()
        }

        async fn candidates(&self) -> Vec<TcpPunchCandidate> {
            Vec::new()
        }

        fn rpc_stub(
            &self,
            dst_peer_id: PeerId,
        ) -> Box<dyn TcpHolePunchRpc<Controller = BaseController> + Send + Sync + 'static> {
            Box::new(RemoteRpc {
                src_peer_id: self.local_peer_id,
                dst_peer_id,
                servers: self.rpc_servers.clone(),
                static_reply: self.static_reply.lock().unwrap().clone(),
            })
        }

        fn has_direct_peer_connection(&self, _peer_id: PeerId) -> bool {
            self.direct_connected.load(Ordering::SeqCst)
        }

        async fn inband_tcp_reflect_candidates(&self) -> Vec<PeerId> {
            if self.mapped_candidate.is_some() {
                vec![self.reflector_peer_id]
            } else {
                Vec::new()
            }
        }

        async fn reflect_probe_tcp(
            &self,
            _dst_peer_id: PeerId,
            _request: ReflectProbe,
        ) -> Result<ReflectProbeResult, UdpHolePunchSignalError> {
            self.reflect_calls.fetch_add(1, Ordering::SeqCst);
            if self.reflect_hang.load(Ordering::SeqCst) {
                return std::future::pending::<
                    Result<ReflectProbeResult, UdpHolePunchSignalError>,
                >()
                .await;
            }
            if self.reflect_error.load(Ordering::SeqCst) {
                return Err(UdpHolePunchSignalError::RemoteRejected(
                    "mock reflector failure".into(),
                ));
            }
            if let Some(probe) = &self.probe_reflector {
                return Ok(ReflectProbeResult {
                    udp_listeners: Vec::new(),
                    tcp_listeners: vec![probe.listener_url.clone()],
                    interface_ipv4s: Vec::new(),
                    observed: *probe.observed.lock().unwrap(),
                    udp_probe_degraded: false,
                    degraded_reason: String::new(),
                });
            }
            Ok(ReflectProbeResult {
                udp_listeners: Vec::new(),
                tcp_listeners: Vec::new(),
                interface_ipv4s: Vec::new(),
                observed: self.mapped_candidate,
                udp_probe_degraded: false,
                degraded_reason: String::new(),
            })
        }
    }

    #[derive(Default)]
    struct RecordingSink {
        connected: AtomicUsize,
        accepted: AtomicUsize,
        roles: Mutex<Vec<TcpHolePunchAdmission>>,
        hang_connected: AtomicBool,
        hang_accepted: AtomicBool,
    }

    impl RecordingSink {
        fn total_admissions(&self) -> usize {
            self.connected.load(Ordering::SeqCst) + self.accepted.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl TcpHolePunchTransportSink for RecordingSink {
        type ConnectedSocket = MockTcpStream;
        type AcceptedSocket = MockTcpStream;

        async fn add_connected_transport(
            &self,
            _socket: MockTcpStream,
            _requested_url: url::Url,
            admission: TcpHolePunchAdmission,
        ) -> Result<(), TcpHolePunchTransportError> {
            if self.hang_connected.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            self.connected.fetch_add(1, Ordering::SeqCst);
            self.roles.lock().unwrap().push(admission);
            Ok(())
        }

        async fn add_accepted_transport(
            &self,
            _socket: MockTcpStream,
            _local_url: url::Url,
            admission: TcpHolePunchAdmission,
        ) -> Result<(), TcpHolePunchTransportError> {
            if self.hang_accepted.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            self.accepted.fetch_add(1, Ordering::SeqCst);
            self.roles.lock().unwrap().push(admission);
            Ok(())
        }
    }

    fn tcp_direct_policy() -> P2pPolicy {
        P2pPolicy {
            mode: P2pMode::Direct,
            udp_method: false,
            tcp_method: true,
            ..Default::default()
        }
    }

    fn rpc_controller(peer_id: PeerId) -> BaseController {
        BaseController {
            src_peer_id: Some(peer_id),
            timeout_ms: TCP_DIRECT_EXCHANGE_RPC_TIMEOUT_MS,
            ..Default::default()
        }
    }

    fn exchange_request(candidates: &[DirectCandidate]) -> ExchangeDirectCandidatesRequest {
        let attempt = DirectAttemptId::random();
        ExchangeDirectCandidatesRequest {
            attempt_id: attempt.attempt_id,
            token: attempt.token.to_vec(),
            candidates: candidates.iter().map(direct_candidate_to_rpc).collect(),
        }
    }

    fn host_candidate(addr: SocketAddr) -> DirectCandidate {
        DirectCandidate {
            kind: DirectCandidateKind::Host,
            addr,
            priority: candidate_priority(DirectCandidateKind::Host, 0),
            source_peer_id: None,
        }
    }

    fn sink_dyn(sink: &Arc<RecordingSink>) -> Arc<TcpHolePunchTransportSinkFor<MockHost>> {
        sink.clone()
    }

    async fn mock_listener(host: &MockHost, port: u16) -> Arc<MockTcpListener> {
        host.bind_tcp(tcp_listener_options(
            SocketContext::default(),
            bind_addr_for_port(port, false),
        ))
        .await
        .unwrap()
    }

    fn dummy_socket() -> MockTcpStream {
        MockTcpStream {
            inner: tokio::io::duplex(64).0,
            local: "10.0.0.1:12345".parse().unwrap(),
            peer: "10.0.0.2:12346".parse().unwrap(),
        }
    }

    async fn wait_until(mut predicate: impl FnMut() -> bool, budget: Duration) -> bool {
        let start = std::time::Instant::now();
        while start.elapsed() < budget {
            if predicate() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        predicate()
    }

    #[tokio::test]
    async fn simultaneous_open_admits_once_with_fixed_roles() {
        let net = MockTcpNet::new();
        let ip_a = Ipv4Addr::new(10, 0, 0, 1);
        let ip_b = Ipv4Addr::new(10, 0, 0, 2);
        let host_a = Arc::new(MockHost::new(net.clone(), ip_a));
        let host_b = Arc::new(MockHost::new(net.clone(), ip_b));
        let pub_a: SocketAddr = "198.51.100.11:41001".parse().unwrap();
        let pub_b: SocketAddr = "198.51.100.22:41002".parse().unwrap();
        net.map_public(pub_a, ip_a, 31001);
        net.map_public(pub_b, ip_b, 31002);

        let sink_a = Arc::new(RecordingSink::default());
        let sink_b = Arc::new(RecordingSink::default());
        let coord_a = Arc::new(DirectCheckCoordinator::new());
        let coord_b = Arc::new(DirectCheckCoordinator::new());
        let guard_a = coord_a.begin_check(2);
        let guard_b = coord_b.begin_check(1);
        let listener_a = mock_listener(&host_a, 31001).await;
        let listener_b = mock_listener(&host_b, 31002).await;

        let check_a = run_tcp_check(
            host_a,
            sink_dyn(&sink_a),
            SocketContext::default(),
            listener_a,
            vec![pub_b],
            TcpHolePunchAdmission::for_peers(1, 2),
            Some(guard_a),
            CancellationToken::new(),
        );
        let check_b = run_tcp_check(
            host_b,
            sink_dyn(&sink_b),
            SocketContext::default(),
            listener_b,
            vec![pub_a],
            TcpHolePunchAdmission::for_peers(2, 1),
            Some(guard_b),
            CancellationToken::new(),
        );
        let (a, b) = tokio::time::timeout(Duration::from_secs(10), async move {
            tokio::join!(check_a, check_b)
        })
        .await
        .expect("simultaneous open should not hang");
        assert!(a.unwrap());
        assert!(b.unwrap());
        assert_eq!(sink_a.total_admissions(), 1);
        assert_eq!(sink_b.total_admissions(), 1);
        assert_eq!(
            sink_a.roles.lock().unwrap().as_slice(),
            &[TcpHolePunchAdmission::Server]
        );
        assert_eq!(
            sink_b.roles.lock().unwrap().as_slice(),
            &[TcpHolePunchAdmission::Client]
        );
        assert!(
            wait_until(
                || net.active_listeners.load(Ordering::SeqCst) == 0,
                Duration::from_secs(2)
            )
            .await
        );
    }

    #[tokio::test]
    async fn one_way_dial_connects_while_peer_listener_accepts() {
        let net = MockTcpNet::new();
        let ip_a = Ipv4Addr::new(10, 0, 0, 1);
        let ip_b = Ipv4Addr::new(10, 0, 0, 2);
        let host_a = Arc::new(MockHost::new(net.clone(), ip_a));
        let host_b = Arc::new(MockHost::new(net.clone(), ip_b));
        // B cannot dial out (e.g. symmetric NAT), only accept on its listener.
        host_b.can_dial.store(false, Ordering::SeqCst);
        let target_b = SocketAddr::new(IpAddr::V4(ip_b), 32002);
        let target_a = SocketAddr::new(IpAddr::V4(ip_a), 32001);

        let sink_a = Arc::new(RecordingSink::default());
        let sink_b = Arc::new(RecordingSink::default());
        let coord_a = Arc::new(DirectCheckCoordinator::new());
        let coord_b = Arc::new(DirectCheckCoordinator::new());
        let guard_a = coord_a.begin_check(2);
        let guard_b = coord_b.begin_check(1);
        let listener_a = mock_listener(&host_a, 32001).await;
        let listener_b = mock_listener(&host_b, 32002).await;

        let sink_a_in = sink_a.clone();
        let sink_b_in = sink_b.clone();
        let (a, b) = tokio::time::timeout(Duration::from_secs(10), async move {
            tokio::join!(
                run_tcp_check(
                    host_a,
                    sink_dyn(&sink_a_in),
                    SocketContext::default(),
                    listener_a,
                    vec![target_b],
                    TcpHolePunchAdmission::for_peers(1, 2),
                    Some(guard_a),
                    CancellationToken::new(),
                ),
                run_tcp_check(
                    host_b,
                    sink_dyn(&sink_b_in),
                    SocketContext::default(),
                    listener_b,
                    vec![target_a],
                    TcpHolePunchAdmission::for_peers(2, 1),
                    Some(guard_b),
                    CancellationToken::new(),
                )
            )
        })
        .await
        .expect("one-way check should not hang");
        assert!(a.unwrap());
        assert!(b.unwrap());
        assert_eq!(sink_a.connected.load(Ordering::SeqCst), 1);
        assert_eq!(sink_a.accepted.load(Ordering::SeqCst), 0);
        assert_eq!(sink_b.accepted.load(Ordering::SeqCst), 1);
        assert_eq!(sink_b.connected.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn client_attempt_timeout_releases_permits_and_check_state() {
        let net = MockTcpNet::new();
        let ip_a = Ipv4Addr::new(10, 0, 0, 1);
        let host_a = Arc::new(MockHost::new(net.clone(), ip_a));
        let peer_a = MockPeerSource::new(1);
        // Responder advertises a candidate port nothing listens on.
        *peer_a.static_reply.lock().unwrap() =
            Some(vec![host_candidate("10.0.0.99:39999".parse().unwrap())]);
        let peer_a = Arc::new(peer_a);
        let sink_a = Arc::new(RecordingSink::default());
        let coordinator = Arc::new(DirectCheckCoordinator::new());
        let permits = Arc::new(Semaphore::new(2));

        let result = tokio::time::timeout(
            Duration::from_secs(20),
            run_tcp_direct_client_attempt(
                host_a,
                peer_a,
                sink_dyn(&sink_a),
                coordinator.clone(),
                permits.clone(),
                Arc::new(TcpReflectState::default()),
                SocketContext::default(),
                2,
            ),
        )
        .await
        .expect("client attempt must honor its attempt deadline");
        assert!(matches!(result, Ok(false)));
        assert_eq!(sink_a.total_admissions(), 0);
        assert_eq!(permits.available_permits(), 2);
        assert_eq!(net.active_listeners.load(Ordering::SeqCst), 0);

        // The failed check left no admission claim or leaked sibling token behind.
        let guard = coordinator.begin_check(2);
        assert!(guard.try_claim_admission());
        drop(guard);
        let next = coordinator.begin_check(2);
        assert!(next.try_claim_admission());
    }

    #[tokio::test(start_paused = true)]
    async fn handshake_timeout_releases_admission_claim() {
        let sink = Arc::new(RecordingSink::default());
        sink.hang_connected.store(true, Ordering::SeqCst);
        let transport_sink: Arc<TcpHolePunchTransportSinkFor<MockHost>> = sink;
        let coordinator = Arc::new(DirectCheckCoordinator::new());
        let guard = coordinator.begin_check(2);
        let cancel = CancellationToken::new();

        let admitted = admit_connected::<MockHost>(
            &transport_sink,
            dummy_socket(),
            url::Url::parse("tcp://10.0.0.2:12345").unwrap(),
            TcpHolePunchAdmission::Client,
            &Some(guard.clone()),
            &cancel,
        )
        .await;
        assert!(!admitted);
        // `admit_connected` must release the claimed admission after timeout so
        // a sibling candidate check can still win.
        let sibling = coordinator.begin_check(2);
        assert!(sibling.try_claim_admission());
    }

    #[tokio::test]
    async fn passive_server_accepts_higher_peer_id_as_designated_initiator() {
        let net = MockTcpNet::new();
        let ip_b = Ipv4Addr::new(10, 0, 0, 2);
        let host_b = Arc::new(MockHost::new(net.clone(), ip_b));
        let mut source = MockPeerSource::new(2);
        source.policy = P2pPolicy {
            mode: P2pMode::Off,
            passive: true,
            udp_method: false,
            tcp_method: true,
            ..Default::default()
        };
        let peer_b = Arc::new(source);
        let sink_b = Arc::new(RecordingSink::default());
        let server = TcpHolePunchServer::new(
            host_b,
            peer_b,
            SocketContext::default(),
            sink_dyn(&sink_b),
            Arc::new(DirectCheckCoordinator::new()),
            Arc::new(Semaphore::new(TCP_DIRECT_MAX_CONCURRENT)),
            Arc::new(TcpReflectState::default()),
        );
        server.start();

        type BServer = TcpHolePunchServer<MockHost, MockPeerSource>;
        let unreachable = vec![host_candidate("10.0.0.99:33111".parse().unwrap())];
        // Local peer id is 2 (passive), caller 9 is the active higher-id peer:
        // the passive server must accept it as the designated initiator.
        let result =
            BServer::exchange_direct_candidates(server.as_ref(), 9, exchange_request(&unreachable))
                .await;
        assert!(
            result.is_ok(),
            "passive server should accept higher-id active initiator: {result:?}"
        );
        server.stop().await;
    }

    #[tokio::test]
    async fn repeated_exchange_rpc_replaces_previous_responder_and_rejects_invalid() {
        let net = MockTcpNet::new();
        let ip_b = Ipv4Addr::new(10, 0, 0, 2);
        let host_b = Arc::new(MockHost::new(net.clone(), ip_b));
        let peer_b = Arc::new(MockPeerSource::new(2));
        let sink_b = Arc::new(RecordingSink::default());
        let server = TcpHolePunchServer::new(
            host_b,
            peer_b.clone(),
            SocketContext::default(),
            sink_dyn(&sink_b),
            Arc::new(DirectCheckCoordinator::new()),
            Arc::new(Semaphore::new(TCP_DIRECT_MAX_CONCURRENT)),
            Arc::new(TcpReflectState::default()),
        );
        server.start();

        let unreachable = vec![host_candidate("10.0.0.99:33111".parse().unwrap())];

        // Rejection branches (inherent entry returns domain error directly).
        type BServer = TcpHolePunchServer<MockHost, MockPeerSource>;
        // Only the lower peer id is the designated initiator; a higher-id
        // caller is rejected before any candidate preparation.
        assert!(matches!(
            BServer::exchange_direct_candidates(
                server.as_ref(),
                3,
                exchange_request(&unreachable)
            )
            .await,
            Err(UdpHolePunchSignalError::RemoteRejected(reason))
                if reason.contains("designated tcp initiator")
        ));
        assert!(matches!(
            BServer::exchange_direct_candidates(
                server.as_ref(),
                1,
                exchange_request(&[])
            )
            .await,
            Err(UdpHolePunchSignalError::RemoteRejected(reason)) if reason.contains("no usable")
        ));
        peer_b.direct_connected.store(true, Ordering::SeqCst);
        assert!(matches!(
            BServer::exchange_direct_candidates(
                server.as_ref(),
                1,
                exchange_request(&unreachable)
            )
            .await,
            Err(UdpHolePunchSignalError::RemoteRejected(reason)) if reason.contains("already connected")
        ));
        peer_b.direct_connected.store(false, Ordering::SeqCst);

        // First responder starts listening on a chosen candidate port.
        let first = TcpHolePunchRpc::exchange_direct_candidates(
            server.as_ref(),
            rpc_controller(1),
            exchange_request(&unreachable),
        )
        .await
        .unwrap();
        let first_local = direct_candidate_from_rpc(first.candidates[0])
            .unwrap()
            .addr
            .port();
        assert!(
            wait_until(
                || net.has_listener(ip_b, first_local),
                Duration::from_secs(2)
            )
            .await
        );

        // Second RPC from the same peer replaces (aborts) the old responder.
        let second = TcpHolePunchRpc::exchange_direct_candidates(
            server.as_ref(),
            rpc_controller(1),
            exchange_request(&unreachable),
        )
        .await
        .unwrap();
        let second_local = direct_candidate_from_rpc(second.candidates[0])
            .unwrap()
            .addr
            .port();
        assert_ne!(first_local, second_local);
        assert!(
            wait_until(
                || !net.has_listener(ip_b, first_local)
                    && net.has_listener(ip_b, second_local)
                    && net.active_listeners.load(Ordering::SeqCst) == 1,
                Duration::from_secs(2)
            )
            .await
        );

        server.begin_stop();
        assert!(matches!(
            BServer::exchange_direct_candidates(
                server.as_ref(),
                1,
                exchange_request(&unreachable)
            )
            .await,
            Err(UdpHolePunchSignalError::RemoteRejected(reason)) if reason.contains("shutting down")
        ));
        server.stop().await;
    }

    #[tokio::test]
    async fn client_attempt_and_rpc_responder_establish_direct_with_reflectors() {
        let net = MockTcpNet::new();
        let ip_a = Ipv4Addr::new(10, 0, 0, 1);
        let ip_b = Ipv4Addr::new(10, 0, 0, 2);
        let pub_a_ip = Ipv4Addr::new(198, 51, 100, 11);
        let pub_b_ip = Ipv4Addr::new(198, 51, 100, 22);
        net.map_nat_public(pub_a_ip, ip_a);
        net.map_nat_public(pub_b_ip, ip_b);

        let host_a = Arc::new(MockHost::new(net.clone(), ip_a));
        let host_b = Arc::new(MockHost::new(net.clone(), ip_b));
        let mut peer_a = MockPeerSource::new(1);
        peer_a.mapped_candidate = Some(SocketAddr::new(IpAddr::V4(pub_a_ip), 1));
        let mut peer_b_inner = MockPeerSource::new(2);
        peer_b_inner.mapped_candidate = Some(SocketAddr::new(IpAddr::V4(pub_b_ip), 1));
        let peer_b = Arc::new(peer_b_inner);

        let sink_b = Arc::new(RecordingSink::default());
        let server_b = TcpHolePunchServer::new(
            host_b,
            peer_b,
            SocketContext::default(),
            sink_dyn(&sink_b),
            Arc::new(DirectCheckCoordinator::new()),
            Arc::new(Semaphore::new(TCP_DIRECT_MAX_CONCURRENT)),
            Arc::new(TcpReflectState::default()),
        );
        server_b.start();
        peer_a
            .rpc_servers
            .lock()
            .unwrap()
            .insert(2, server_b.clone());

        let peer_a = Arc::new(peer_a);
        let sink_a = Arc::new(RecordingSink::default());
        let result = tokio::time::timeout(
            Duration::from_secs(15),
            run_tcp_direct_client_attempt(
                host_a,
                peer_a,
                sink_dyn(&sink_a),
                Arc::new(DirectCheckCoordinator::new()),
                Arc::new(Semaphore::new(TCP_DIRECT_MAX_CONCURRENT)),
                Arc::new(TcpReflectState::default()),
                SocketContext::default(),
                2,
            ),
        )
        .await
        .expect("end-to-end TCP check timed out")
        .unwrap_or_else(|_| panic!("client attempt returned signaling/other error"));
        assert!(result, "initiator should admit a direct transport");
        assert!(
            wait_until(|| sink_b.total_admissions() == 1, Duration::from_secs(3)).await,
            "responder should also admit the peer connection"
        );
        assert_eq!(
            sink_a.roles.lock().unwrap().as_slice(),
            &[TcpHolePunchAdmission::Server]
        );
        assert_eq!(
            sink_b.roles.lock().unwrap().as_slice(),
            &[TcpHolePunchAdmission::Client]
        );

        server_b.stop().await;
    }

    #[tokio::test]
    async fn tcp_reflect_breaker_and_nonpublic_cooldown_skip_reflectors() {
        let net = MockTcpNet::new();
        let host = Arc::new(MockHost::new(net, Ipv4Addr::new(10, 0, 0, 1)));

        // A reflector that observes a private source address is cooled down:
        // the next observation must not even issue the register RPC.
        let mut private = MockPeerSource::new(1);
        private.mapped_candidate = Some("192.168.1.9:40000".parse().unwrap());
        let private = Arc::new(private);
        let state = TcpReflectState::default();
        assert_eq!(
            observe_via_tcp_reflector(
                host.clone(),
                SocketContext::default(),
                private.clone(),
                99,
                31000,
                &state,
            )
            .await,
            None
        );
        assert_eq!(private.reflect_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            observe_via_tcp_reflector(
                host.clone(),
                SocketContext::default(),
                private.clone(),
                99,
                31001,
                &state,
            )
            .await,
            None
        );
        assert_eq!(
            private.reflect_calls.load(Ordering::SeqCst),
            1,
            "non-public observation must cool the reflector down"
        );

        // A reflector whose RPC keeps failing opens the breaker after the
        // threshold and is skipped without another RPC.
        let failing = MockPeerSource::new(1);
        failing.reflect_error.store(true, Ordering::SeqCst);
        let failing = Arc::new(failing);
        let state = TcpReflectState::default();
        for _ in 0..3 {
            assert_eq!(
                observe_via_tcp_reflector(
                    host.clone(),
                    SocketContext::default(),
                    failing.clone(),
                    99,
                    31000,
                    &state,
                )
                .await,
                None
            );
        }
        assert_eq!(failing.reflect_calls.load(Ordering::SeqCst), 3);
        assert_eq!(
            observe_via_tcp_reflector(
                host.clone(),
                SocketContext::default(),
                failing.clone(),
                99,
                31001,
                &state,
            )
            .await,
            None
        );
        assert_eq!(
            failing.reflect_calls.load(Ordering::SeqCst),
            3,
            "open breaker must skip the reflector without an RPC"
        );

        // A public observation from a different reflector succeeds and clears
        // the state for that reflector.
        let mut healthy = MockPeerSource::new(1);
        healthy.mapped_candidate = Some("198.51.100.7:40000".parse().unwrap());
        let healthy = Arc::new(healthy);
        assert_eq!(
            observe_via_tcp_reflector(host, SocketContext::default(), healthy, 98, 31002, &state,)
                .await,
            Some("198.51.100.7:40000".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn tcp_reflect_probe_reaches_reflector_and_returns_public_mapping() {
        let net = MockTcpNet::new();
        let host = Arc::new(MockHost::new(net, Ipv4Addr::new(10, 0, 0, 1)));
        let listener = mock_listener(host.as_ref(), 45000).await;
        let observed: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
        let reflector_observed = observed.clone();
        let reflector = tokio::spawn(async move {
            let (mut socket, _peer) = listener.accept().await.unwrap();
            let mut header = [0u8; crate::socket::udp::INBAND_TCP_PROBE_PACKET_LEN];
            tokio::io::AsyncReadExt::read_exact(&mut socket, &mut header)
                .await
                .unwrap();
            crate::socket::udp::parse_inband_tcp_probe_packet(&header)
                .expect("probe must carry the TLT1 magic and a full nonce");
            // Record the observed mapping only after the probe arrived, then
            // drop the socket so the caller's EOF wait completes (FIN).
            *reflector_observed.lock().unwrap() = Some("203.0.113.7:40000".parse().unwrap());
        });
        let mut source = MockPeerSource::new(1);
        source.probe_reflector = Some(Arc::new(MockProbeReflector {
            listener_url: "tcp://10.0.0.1:45000".parse().unwrap(),
            observed: observed.clone(),
        }));
        let state = TcpReflectState::default();

        let result = tokio::time::timeout(
            Duration::from_secs(3),
            observe_via_tcp_reflector(
                host.clone(),
                SocketContext::default(),
                Arc::new(source),
                99,
                40000,
                &state,
            ),
        )
        .await
        .expect("probe observation must finish inside the probe budget");

        assert_eq!(result, Some("203.0.113.7:40000".parse().unwrap()));
        reflector.await.unwrap();
        assert_eq!(
            *observed.lock().unwrap(),
            Some("203.0.113.7:40000".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn unreachable_candidates_do_not_starve_reachable_one() {
        let net = MockTcpNet::new();
        let ip_a = Ipv4Addr::new(10, 0, 0, 1);
        let ip_b = Ipv4Addr::new(10, 0, 0, 2);
        let host_a = Arc::new(MockHost::new(net.clone(), ip_a));
        let host_b = Arc::new(MockHost::new(net.clone(), ip_b));
        // B only listens; A must reach B's listener through its own dial.
        host_b.can_dial.store(false, Ordering::SeqCst);

        // Seven blackholed candidates ahead of the reachable one would each
        // consume a full 1s connect timeout in a sequential dialer, starving
        // the reachable target past the 5s attempt window.
        let mut candidates_a = Vec::new();
        for index in 0..7u8 {
            let blackhole: SocketAddr =
                format!("198.51.100.{}:41000", 201 + index).parse().unwrap();
            net.blackhole(blackhole);
            candidates_a.push(blackhole);
        }
        let reachable_b = SocketAddr::new(IpAddr::V4(ip_b), 33002);
        candidates_a.push(reachable_b);
        let blackhole_b: SocketAddr = "198.51.100.250:41001".parse().unwrap();
        net.blackhole(blackhole_b);

        let sink_a = Arc::new(RecordingSink::default());
        let sink_b = Arc::new(RecordingSink::default());
        let listener_a = mock_listener(&host_a, 33001).await;
        let listener_b = mock_listener(&host_b, 33002).await;
        let coord_a = Arc::new(DirectCheckCoordinator::new());
        let coord_b = Arc::new(DirectCheckCoordinator::new());
        let guard_a = coord_a.begin_check(2);
        let guard_b = coord_b.begin_check(1);
        let sink_a_in = sink_a.clone();
        let sink_b_in = sink_b.clone();
        let (a, b) = tokio::time::timeout(Duration::from_secs(3), async move {
            tokio::join!(
                run_tcp_check(
                    host_a,
                    sink_dyn(&sink_a_in),
                    SocketContext::default(),
                    listener_a,
                    candidates_a,
                    TcpHolePunchAdmission::for_peers(1, 2),
                    Some(guard_a),
                    CancellationToken::new(),
                ),
                run_tcp_check(
                    host_b,
                    sink_dyn(&sink_b_in),
                    SocketContext::default(),
                    listener_b,
                    vec![blackhole_b],
                    TcpHolePunchAdmission::for_peers(2, 1),
                    Some(guard_b),
                    CancellationToken::new(),
                )
            )
        })
        .await
        .expect("parallel dial must reach the reachable candidate promptly");
        assert!(a.unwrap());
        assert!(b.unwrap());
        assert_eq!(sink_a.connected.load(Ordering::SeqCst), 1);
        assert_eq!(sink_b.accepted.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn hanging_tcp_reflector_records_breaker_failures_before_phase_budget() {
        let net = MockTcpNet::new();
        let host = Arc::new(MockHost::new(net, Ipv4Addr::new(10, 0, 0, 1)));
        let hanging = MockPeerSource::new(1);
        hanging.reflect_hang.store(true, Ordering::SeqCst);
        let hanging = Arc::new(hanging);
        let state = Arc::new(TcpReflectState::default());

        for round in 0..3u16 {
            let observed = collect_tcp_observations(
                host.clone(),
                SocketContext::default(),
                hanging.clone(),
                31000 + round,
                vec![99],
                state.clone(),
            )
            .await;
            assert!(observed.is_empty());
        }
        assert_eq!(
            hanging.reflect_calls.load(Ordering::SeqCst),
            3,
            "each hanging reflector attempt should run once and time out internally"
        );

        // The phase budget must not drop probe futures before their internal
        // timeout records a breaker failure: after threshold consecutive
        // failures the breaker opens and skips reflector 99 without an RPC.
        let observed = observe_via_tcp_reflector(
            host,
            SocketContext::default(),
            hanging.clone(),
            99,
            31100,
            &state,
        )
        .await;
        assert_eq!(observed, None);
        assert_eq!(
            hanging.reflect_calls.load(Ordering::SeqCst),
            3,
            "breaker must have opened from phase-budgeted timeout failures"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn dialed_socket_waits_for_busy_admission_slot_instead_of_giving_up() {
        let net = MockTcpNet::new();
        let ip_a = Ipv4Addr::new(10, 0, 0, 1);
        let ip_b = Ipv4Addr::new(10, 0, 0, 2);
        let host_a = Arc::new(MockHost::new(net.clone(), ip_a));
        let host_b = Arc::new(MockHost::new(net.clone(), ip_b));
        host_b.can_dial.store(false, Ordering::SeqCst);

        let sink_a = Arc::new(RecordingSink::default());
        sink_a.hang_accepted.store(true, Ordering::SeqCst);
        let sink_b = Arc::new(RecordingSink::default());

        let listener_a = mock_listener(&host_a, 33011).await;
        let listener_b = mock_listener(&host_b, 33022).await;
        let target_b = SocketAddr::new(IpAddr::V4(ip_b), 33022);

        // Pre-fill host A's accept queue with junk connections whose handshakes
        // stall until `TCP_HANDSHAKE_TIMEOUT` (2s, virtual time), occupying all
        // `TCP_DIRECT_MAX_INFLIGHT_ADMISSIONS` handshake slots.
        let junk_target = SocketAddr::new(IpAddr::V4(ip_a), 33011);
        let mut _junk_sockets = Vec::new();
        for _ in 0..TCP_DIRECT_MAX_INFLIGHT_ADMISSIONS {
            let options = TcpConnectOptions::hole_punch(junk_target, None);
            _junk_sockets.push(host_a.connect_tcp(options).await.unwrap());
        }

        // `check_guard = None` isolates `admission_slots` as the sole handshake
        // concurrency limiter (a single guard already serializes claims to 1).
        let sink_a_in = sink_a.clone();
        let sink_b_in = sink_b.clone();
        let (a, b) = tokio::time::timeout(Duration::from_secs(10), async move {
            tokio::join!(
                run_tcp_check(
                    host_a,
                    sink_dyn(&sink_a_in),
                    SocketContext::default(),
                    listener_a,
                    vec![target_b],
                    TcpHolePunchAdmission::for_peers(1, 2),
                    None,
                    CancellationToken::new(),
                ),
                run_tcp_check(
                    host_b,
                    sink_dyn(&sink_b_in),
                    SocketContext::default(),
                    listener_b,
                    vec![junk_target],
                    TcpHolePunchAdmission::for_peers(2, 1),
                    None,
                    CancellationToken::new(),
                )
            )
        })
        .await
        .expect("check must finish within attempt budget");
        assert!(b.unwrap(), "host B should admit via its listener");
        assert!(
            a.unwrap(),
            "dialed socket should still be admitted once stalled slots time out"
        );
        assert_eq!(sink_a.connected.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn server_stop_aborts_inflight_responders_and_releases_resources() {
        let net = MockTcpNet::new();
        let ip_b = Ipv4Addr::new(10, 0, 0, 2);
        let host_b = Arc::new(MockHost::new(net.clone(), ip_b));
        let peer_b = Arc::new(MockPeerSource::new(2));
        let sink_b = Arc::new(RecordingSink::default());
        let permits = Arc::new(Semaphore::new(2));
        let server = TcpHolePunchServer::new(
            host_b,
            peer_b,
            SocketContext::default(),
            sink_dyn(&sink_b),
            Arc::new(DirectCheckCoordinator::new()),
            permits.clone(),
            Arc::new(TcpReflectState::default()),
        );
        server.start();

        TcpHolePunchRpc::exchange_direct_candidates(
            server.as_ref(),
            rpc_controller(1),
            exchange_request(&[host_candidate("10.0.0.99:33112".parse().unwrap())]),
        )
        .await
        .unwrap();
        assert_eq!(net.active_listeners.load(Ordering::SeqCst), 1);
        assert_eq!(permits.available_permits(), 1);

        // `stop()` alone (without a prior `begin_stop`) must also stop admission
        // and tear down running responder tasks promptly instead of letting
        // them run for their full 5s check window.
        server.stop().await;
        assert!(
            wait_until(
                || net.active_listeners.load(Ordering::SeqCst) == 0,
                Duration::from_secs(1)
            )
            .await,
            "responder listener must be released when server stops"
        );
        assert_eq!(permits.available_permits(), 2);

        type BServer = TcpHolePunchServer<MockHost, MockPeerSource>;
        assert!(matches!(
            BServer::exchange_direct_candidates(
                server.as_ref(),
                1,
                exchange_request(&[host_candidate("10.0.0.99:33112".parse().unwrap())])
            )
            .await,
            Err(UdpHolePunchSignalError::RemoteRejected(reason)) if reason.contains("shutting down")
        ));
    }
}
