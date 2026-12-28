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
            policy::{BackOff, should_try_tcp_direct},
            udp::{
                DirectCandidate, DirectCandidateKind, DirectCheckCoordinator, HolePunchRateLimiter,
                PeerCheckGuard, PunchFailureLog, ReflectProbe, ReflectProbeResult,
                UdpHolePunchSignalError, candidate_priority, direct_candidate_from_rpc,
                direct_candidate_to_rpc, filter_virtual_host_candidates, host_candidate_ipv4s,
                inband_probe_targets_for, is_public_unicast_observed_addr, map_rpc_error,
                sanitize_direct_candidates, should_blacklist_signal_error,
                signal_error_to_rpc_error,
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
const TCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(4);
/// Budget for preparing responder candidates inside one RPC handler.
const TCP_PREPARE_RPC_BUDGET: Duration = Duration::from_millis(2500);
/// Budget for observing one reflector (register RPC + probe rounds/polls).
const TCP_REFLECT_OBSERVE_TIMEOUT: Duration = Duration::from_secs(2);
/// Overall budget for candidate observation inside candidate preparation.
const TCP_REFLECT_PHASE_BUDGET: Duration = Duration::from_millis(1800);
/// Reflectors tried per candidate preparation.
const TCP_REFLECT_MAX_REFLECTORS: usize = 4;
/// Upper bound on probe targets derived from one reflector's reply.
const TCP_REFLECT_MAX_TARGETS: usize = 16;
/// Probe rounds per reflector; each round is followed by one RPC poll.
const TCP_REFLECT_PROBE_ROUNDS: usize = 3;
/// Delay between a probe round and the RPC poll that reads its observation.
const TCP_REFLECT_POLL_INTERVAL: Duration = Duration::from_millis(80);
/// Claim TTL requested from the reflector (`ReflectProbeRequest.timeout_ms`).
const TCP_REFLECT_PROBE_TIMEOUT_MS: u32 = 3_000;
/// Timeout for one probe connection to a reflector listener.
const TCP_REFLECT_PROBE_CONNECT_TIMEOUT: Duration = Duration::from_millis(800);
/// How long the probe caller waits for the reflector's EOF after writing.
const TCP_REFLECT_PROBE_EOF_TIMEOUT: Duration = Duration::from_millis(500);
/// Upper bound on concurrent TCP candidate checks per node.
const TCP_DIRECT_MAX_CONCURRENT: usize = 32;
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

pub async fn select_local_port<H>(
    host: &H,
    context: SocketContext,
    is_v6: bool,
) -> anyhow::Result<u16>
where
    H: VirtualTcpListenerFactory,
{
    let bind_addr = bind_addr_for_port(0, is_v6);
    tracing::trace!(?bind_addr, is_v6, "tcp hole punch select local port");
    let listener = host
        .bind_tcp(tcp_listener_options(context, bind_addr))
        .await?;
    let port = listener.local_addr()?.port();
    tracing::debug!(?bind_addr, port, "tcp hole punch selected local port");
    Ok(port)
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

fn classify_tcp_observed(addr: SocketAddr) -> Option<SocketAddr> {
    is_public_unicast_observed_addr(addr).then_some(addr)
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
    if socket.write_all(packet).await.is_err() {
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
) -> Option<SocketAddr>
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
            return None;
        }
    };
    if let Some(observed) = reply.observed {
        return classify_tcp_observed(observed);
    }
    let mut targets = tcp_reflect_probe_targets(&reply.tcp_listeners, &reply.interface_ipv4s);
    targets.truncate(TCP_REFLECT_MAX_TARGETS);
    if targets.is_empty() {
        tracing::debug!(
            %peer_id,
            tcp_listeners = reply.tcp_listeners.len(),
            interface_ipv4s = reply.interface_ipv4s.len(),
            "tcp reflector returned no probe targets"
        );
        return None;
    }
    let packet = build_inband_tcp_probe_packet(&nonce);
    for _ in 0..TCP_REFLECT_PROBE_ROUNDS {
        for target in &targets {
            let _ = send_tcp_reflect_probe(
                host.as_ref(),
                &socket_context,
                local_port,
                *target,
                &packet,
            )
            .await;
        }
        sleep(TCP_REFLECT_POLL_INTERVAL).await;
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
    None
}

async fn collect_tcp_observations<H, P>(
    host: Arc<H>,
    socket_context: SocketContext,
    peer_source: Arc<P>,
    local_port: u16,
    reflectors: Vec<PeerId>,
) -> Vec<(PeerId, SocketAddr)>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    let probes = reflectors
        .into_iter()
        .take(TCP_REFLECT_MAX_REFLECTORS)
        .map(|peer_id| {
            let host = host.clone();
            let socket_context = socket_context.clone();
            let peer_source = peer_source.clone();
            async move {
                let observed = timeout(
                    TCP_REFLECT_OBSERVE_TIMEOUT,
                    tcp_reflect_observe_via(host, socket_context, peer_source, peer_id, local_port),
                )
                .await
                .ok()
                .flatten();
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

struct TcpCheckSetup {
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
) -> anyhow::Result<Option<TcpCheckSetup>>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    if !peer_source.p2p_policy().allows_tcp() {
        tracing::debug!(
            "tcp direct: punching is not enabled by the effective p2p policy; skipping check"
        );
        return Ok(None);
    }
    let Ok(permit) = permits.try_acquire_owned() else {
        tracing::debug!("tcp direct: too many concurrent candidate checks");
        return Ok(None);
    };
    let local_port = select_local_port(host.as_ref(), socket_context.clone(), false).await?;
    let reflectors = peer_source.inband_tcp_reflect_candidates().await;
    let (observations, host_candidates) = tokio::join!(
        collect_tcp_observations(
            host.clone(),
            socket_context.clone(),
            peer_source.clone(),
            local_port,
            reflectors,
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
        local_port,
        candidates,
        _permit: permit,
    }))
}

// ---------------------------------------------------------------------------
// Check engine: simultaneous dial + listener fallback
// ---------------------------------------------------------------------------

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
        result = timeout(
            TCP_HANDSHAKE_TIMEOUT,
            transport_sink.add_connected_transport(socket, requested_url, admission),
        ) => match result {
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
                "tcp direct: connected transport admission failed"
            );
            if let Some(guard) = check_guard {
                guard.release_admission();
            }
            false
        }
    }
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
        result = timeout(
            TCP_HANDSHAKE_TIMEOUT,
            transport_sink.add_accepted_transport(socket, local_url, admission),
        ) => match result {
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
                "tcp direct: accepted transport admission failed"
            );
            if let Some(guard) = check_guard {
                guard.release_admission();
            }
            false
        }
    }
}

/// Run one TCP candidate check on `local_port`: listen on the candidate port
/// for the peer's SYN while dialing every remote candidate from the same
/// port. The first connection that completes the fixed-role tunnel handshake
/// wins and cancels the rest.
#[allow(clippy::too_many_arguments)]
async fn run_tcp_check<H>(
    host: Arc<H>,
    transport_sink: Arc<TcpHolePunchTransportSinkFor<H>>,
    socket_context: SocketContext,
    local_port: u16,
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
    let local_bind = bind_addr_for_port(local_port, false);
    let listener = host
        .bind_tcp(tcp_listener_options(socket_context.clone(), local_bind))
        .await?;
    let local_url: url::Url = format!("tcp://0.0.0.0:{local_port}").parse().unwrap();

    let success = Arc::new(AtomicBool::new(false));
    let mut tasks: JoinSet<()> = JoinSet::new();

    // Accept half: the peer may reach our listener first (typical when the
    // peer's NAT only allows its own outbound mapping).
    {
        let listener = listener.clone();
        let transport_sink = transport_sink.clone();
        let check_guard = check_guard.clone();
        let cancel = cancel.clone();
        let success = success.clone();
        tasks.spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return,
                    result = listener.accept() => result,
                };
                match accepted {
                    Ok((socket, peer)) => {
                        tracing::debug!(
                            ?peer,
                            local_port,
                            "tcp direct: accepted candidate connection"
                        );
                        if admit_accepted::<H>(
                            &transport_sink,
                            socket,
                            local_url.clone(),
                            admission,
                            &check_guard,
                            &cancel,
                        )
                        .await
                        {
                            success.store(true, Ordering::Release);
                            return;
                        }
                    }
                    Err(error) => {
                        tracing::debug!(?error, local_port, "tcp direct: accept failed");
                        if cancel.is_cancelled() {
                            return;
                        }
                        sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        });
    }

    // Dial half: cycle through the remote candidates from the same local port.
    {
        let host = host.clone();
        let transport_sink = transport_sink.clone();
        let check_guard = check_guard.clone();
        let cancel = cancel.clone();
        let success = success.clone();
        let socket_context = socket_context.clone();
        tasks.spawn(async move {
            let mut index = 0usize;
            while !cancel.is_cancelled() && !success.load(Ordering::Acquire) {
                let target = remote_candidates[index % remote_candidates.len()];
                index = index.wrapping_add(1);
                let options = TcpConnectOptions::hole_punch(target, Some(local_bind))
                    .with_bind(hole_punch_bind_options(socket_context.clone(), local_bind));
                let requested_url: url::Url = format!("tcp://{target}").parse().unwrap();
                let connected = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return,
                    result = timeout(TCP_CONNECT_TIMEOUT, host.connect_tcp(options)) => result,
                };
                if let Ok(Ok(socket)) = connected {
                    tracing::debug!(?target, local_port, "tcp direct: dial succeeded");
                    if admit_connected::<H>(
                        &transport_sink,
                        socket,
                        requested_url,
                        admission,
                        &check_guard,
                        &cancel,
                    )
                    .await
                    {
                        success.store(true, Ordering::Release);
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
            _ = cancel.cancelled() => break false,
            _ = &mut deadline => break false,
            joined = tasks.join_next() => {
                match joined {
                    Some(Ok(())) => {
                        if success.load(Ordering::Acquire) {
                            break true;
                        }
                    }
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
    )
    .await
    {
        Ok(Some(setup)) => setup,
        Ok(None) => return Ok(false),
        Err(error) => return Err(TcpDirectAttemptError::Other(error)),
    };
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
        setup.local_port,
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
    rate_limiter: Mutex<HolePunchRateLimiter>,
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
    ) -> Arc<Self> {
        Arc::new(Self {
            host,
            peer_source,
            socket_context,
            transport_sink,
            coordinator,
            permits,
            rate_limiter: Mutex::new(HolePunchRateLimiter::new()),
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
        if !self.peer_source.p2p_policy().allows_tcp() {
            return Err(UdpHolePunchSignalError::RemoteRejected(
                "tcp direct disabled".into(),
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
        let local_attempt = DirectAttemptId::random();
        let setup = timeout(
            TCP_PREPARE_RPC_BUDGET,
            prepare_tcp_check(
                self.host.clone(),
                self.socket_context.clone(),
                self.peer_source.clone(),
                self.permits.clone(),
            ),
        )
        .await
        .map_err(|_| {
            tracing::debug!(
                peer_id = owner,
                budget_ms = TCP_PREPARE_RPC_BUDGET.as_millis() as u64,
                "tcp direct: preparing responder candidates exceeded RPC budget"
            );
            UdpHolePunchSignalError::Timeout
        })?
        .map_err(|error| {
            UdpHolePunchSignalError::RemoteRejected(format!(
                "prepare tcp candidates failed: {error}"
            ))
        })?
        .ok_or_else(|| UdpHolePunchSignalError::RemoteRejected("tcp direct unavailable".into()))?;
        // A superseded client attempt may have finished while we prepared.
        if self.peer_source.has_direct_peer_connection(owner) {
            return Err(UdpHolePunchSignalError::RemoteRejected(
                "peer already connected".into(),
            ));
        }
        let TcpCheckSetup {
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
        let handle = tokio::spawn(async move {
            let _permit = _permit;
            let check_guard = coordinator.begin_check(owner);
            let cancel = check_guard.cancel_token();
            let result = run_tcp_check(
                host,
                transport_sink,
                socket_context,
                local_port,
                remote_addrs,
                admission,
                Some(check_guard),
                cancel,
            )
            .await;
            coordinator.finish_responder(owner, attempt_key);
            match result {
                Ok(true) => {
                    tracing::debug!(peer_id = owner, "tcp direct responder check succeeded");
                }
                Ok(false) => {
                    tracing::debug!(
                        peer_id = owner,
                        "tcp direct responder check ended without admission"
                    );
                }
                Err(error) => {
                    tracing::debug!(?error, peer_id = owner, "tcp direct responder check failed");
                }
            }
        });
        self.coordinator
            .register_responder(owner, attempt_key, handle.abort_handle());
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
        if !policy.allows_tcp() {
            return Vec::new();
        }
        let local_peer_id = self.peer_source.local_peer_id();
        let mut peers_to_connect = Vec::new();
        for candidate in self.peer_source.candidates().await {
            // TCP direct needs both sides to opt in via the `tcp_direct` bit;
            // `preconnect = false` (default) only selects peers with recent
            // outbound traffic.
            if !should_try_tcp_direct(candidate.feature_flag.as_ref(), false) {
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
            // Fixed initiator: only the lower peer id drives the exchange, the
            // higher peer id only answers `ExchangeDirectCandidates`.
            if local_peer_id > peer_id {
                tracing::trace!(
                    peer_id,
                    local_peer_id,
                    "tcp hole punch task collect skip (higher peer id answers only)"
                );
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
        let data = Arc::new(TcpHolePunchConnectorData {
            host: host.clone(),
            socket_context: socket_context.clone(),
            peer_source: peer_source.clone(),
            transport_sink: transport_sink.clone(),
            coordinator: coordinator.clone(),
            permits: permits.clone(),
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
            ),
            client: PeerTaskManager::new_with_external_signal(
                TcpHolePunchPeerTaskLauncher(data),
                Some(peer_source.p2p_demand_notify()),
            ),
            peer_source,
        }
    }

    pub fn run(&self) {
        if !self.peer_source.p2p_policy().allows_tcp() {
            tracing::debug!("tcp hole punch disabled by effective p2p policy");
            return;
        }
        self.server.start();
        self.peer_source
            .register_rpc_service(TcpHolePunchRpcServer::new_arc(self.server.clone()));
        self.client.start();
    }

    pub async fn stop(&self) {
        self.client.stop().await;
        self.server.begin_stop();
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
        assert_eq!(
            classify_tcp_observed("198.51.100.7:40000".parse().unwrap()),
            Some("198.51.100.7:40000".parse().unwrap())
        );
        assert_eq!(
            classify_tcp_observed("192.168.1.5:40000".parse().unwrap()),
            None
        );
        assert_eq!(
            classify_tcp_observed("127.0.0.1:40000".parse().unwrap()),
            None
        );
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

    struct MockPeerSource {
        local_peer_id: PeerId,
        policy: P2pPolicy,
        notify: Arc<ExternalTaskSignal>,
        direct_connected: AtomicBool,
        mapped_candidate: Option<SocketAddr>,
        reflector_peer_id: PeerId,
        rpc_servers: Arc<Mutex<HashMap<PeerId, Arc<MockServer>>>>,
        static_reply: Mutex<Option<Vec<DirectCandidate>>>,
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
            self.policy.clone()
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

        let check_a = run_tcp_check(
            host_a,
            sink_dyn(&sink_a),
            SocketContext::default(),
            31001,
            vec![pub_b],
            TcpHolePunchAdmission::for_peers(1, 2),
            Some(guard_a),
            CancellationToken::new(),
        );
        let check_b = run_tcp_check(
            host_b,
            sink_dyn(&sink_b),
            SocketContext::default(),
            31002,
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
        assert_eq!(a.unwrap(), true);
        assert_eq!(b.unwrap(), true);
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

        let sink_a_in = sink_a.clone();
        let sink_b_in = sink_b.clone();
        let (a, b) = tokio::time::timeout(Duration::from_secs(10), async move {
            tokio::join!(
                run_tcp_check(
                    host_a,
                    sink_dyn(&sink_a_in),
                    SocketContext::default(),
                    32001,
                    vec![target_b],
                    TcpHolePunchAdmission::for_peers(1, 2),
                    Some(guard_a),
                    CancellationToken::new(),
                ),
                run_tcp_check(
                    host_b,
                    sink_dyn(&sink_b_in),
                    SocketContext::default(),
                    32002,
                    vec![target_a],
                    TcpHolePunchAdmission::for_peers(2, 1),
                    Some(guard_b),
                    CancellationToken::new(),
                )
            )
        })
        .await
        .expect("one-way check should not hang");
        assert_eq!(a.unwrap(), true);
        assert_eq!(b.unwrap(), true);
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
        );
        server.start();

        let unreachable = vec![host_candidate("10.0.0.99:33111".parse().unwrap())];

        // Rejection branches (inherent entry returns domain error directly).
        type BServer = TcpHolePunchServer<MockHost, MockPeerSource>;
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
        let first_local = direct_candidate_from_rpc(first.candidates[0].clone())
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
        let second_local = direct_candidate_from_rpc(second.candidates[0].clone())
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
}
