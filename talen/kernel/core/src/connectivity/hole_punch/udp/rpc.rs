use std::{
    collections::HashMap,
    fmt,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Instant,
};

use async_trait::async_trait;

use crate::{
    config::PeerId,
    connectivity::hole_punch::udp::{
        DirectCandidate, DirectCandidateKind, ExchangeDirectCandidates,
        ExchangeDirectCandidatesResult, ReflectProbe, ReflectProbeFailureReport,
        ReflectProbeResult, SelectPunchListener,
        SelectPunchListenerResponse as CoreSelectPunchListenerResponse, SendPunchPacketBothEasySym,
        SendPunchPacketBothEasySymResponse as CoreSendPunchPacketBothEasySymResponse,
        SendPunchPacketCone, SendPunchPacketEasySym, SendPunchPacketHardSym,
        SendPunchPacketHardSymResponse as CoreSendPunchPacketHardSymResponse, UdpHolePunchInbound,
        UdpHolePunchRuntime, UdpHolePunchServer as CoreUdpHolePunchServer, UdpHolePunchSignalError,
        UdpHolePunchSignaling, UdpHolePunchTransportSink, UdpSymPunchLock,
        usable_reflect_endpoint_ipv4,
    },
    connectivity::stun::StunInfoProvider,
    proto::{
        common::Void,
        peer_rpc::{
            DirectCandidate as RpcDirectCandidate, ExchangeDirectCandidatesRequest,
            ExchangeDirectCandidatesResponse, ReflectProbeRequest, ReflectProbeResponse,
            ReportReflectProbeFailureRequest, ReportReflectProbeFailureResponse,
            SelectPunchListenerRequest, SelectPunchListenerResponse,
            SendPunchPacketBothEasySymRequest, SendPunchPacketBothEasySymResponse,
            SendPunchPacketConeRequest, SendPunchPacketEasySymRequest,
            SendPunchPacketHardSymRequest, SendPunchPacketHardSymResponse, UdpHolePunchRpc,
            direct_candidate,
        },
        rpc_types::{self, controller::BaseController},
    },
    socket::udp::{DirectAttemptId, parse_direct_attempt_token, parse_inband_probe_nonce},
};

// Legacy NAT-matrix signaling (client side) is no longer driven; the inbound
// RPC handlers stay live for wire compatibility. Retained until P3 cleanup.
#[allow(dead_code)]
const CONE_RPC_TIMEOUT_MS: i32 = 4000;
#[allow(dead_code)]
const SYMMETRIC_RPC_TIMEOUT_MS: i32 = 4000;
#[allow(dead_code)]
const BOTH_EASY_SYMMETRIC_RPC_TIMEOUT_MS: i32 = 2000;
const REFLECT_RPC_TIMEOUT_MS: i32 = 1500;
const DIRECT_EXCHANGE_RPC_TIMEOUT_MS: i32 = 5000;

const RATE_LIMIT_BUCKET_CAPACITY: f64 = 32.0;
const RATE_LIMIT_REFILL_PER_SECOND: f64 = 8.0;
const RATE_LIMIT_BUCKET_IDLE_SECS: u64 = 60;
const RATE_LIMIT_MAX_BUCKETS: usize = 1024;

struct RateBucket {
    tokens: f64,
    last_refill: Instant,
    last_seen: Instant,
}

pub(crate) struct HolePunchRateLimiter {
    buckets: HashMap<u32, RateBucket>,
}

impl HolePunchRateLimiter {
    pub(crate) fn new() -> Self {
        Self {
            buckets: HashMap::new(),
        }
    }

    pub(crate) fn try_acquire(&mut self, peer_id: u32, now: Instant) -> bool {
        if !self.buckets.contains_key(&peer_id) && self.buckets.len() >= RATE_LIMIT_MAX_BUCKETS {
            self.buckets.retain(|_, bucket| {
                now.duration_since(bucket.last_seen).as_secs() < RATE_LIMIT_BUCKET_IDLE_SECS
            });
            if self.buckets.len() >= RATE_LIMIT_MAX_BUCKETS {
                return false;
            }
        }

        let bucket = self.buckets.entry(peer_id).or_insert_with(|| RateBucket {
            tokens: RATE_LIMIT_BUCKET_CAPACITY,
            last_refill: now,
            last_seen: now,
        });
        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * RATE_LIMIT_REFILL_PER_SECOND)
            .min(RATE_LIMIT_BUCKET_CAPACITY);
        bucket.last_refill = now;
        bucket.last_seen = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[allow(dead_code)]
fn cone_controller() -> BaseController {
    BaseController {
        timeout_ms: CONE_RPC_TIMEOUT_MS,
        ..Default::default()
    }
}

#[allow(dead_code)]
fn symmetric_controller() -> BaseController {
    BaseController {
        timeout_ms: SYMMETRIC_RPC_TIMEOUT_MS,
        trace_id: 0,
        ..Default::default()
    }
}

#[allow(dead_code)]
fn both_easy_symmetric_controller() -> BaseController {
    BaseController {
        timeout_ms: BOTH_EASY_SYMMETRIC_RPC_TIMEOUT_MS,
        ..Default::default()
    }
}

fn reflect_controller() -> BaseController {
    BaseController {
        timeout_ms: REFLECT_RPC_TIMEOUT_MS,
        ..Default::default()
    }
}

pub(crate) fn direct_controller() -> BaseController {
    BaseController {
        timeout_ms: DIRECT_EXCHANGE_RPC_TIMEOUT_MS,
        ..Default::default()
    }
}

pub(crate) fn direct_candidate_to_rpc(candidate: &DirectCandidate) -> RpcDirectCandidate {
    RpcDirectCandidate {
        kind: match candidate.kind {
            DirectCandidateKind::Host => direct_candidate::Kind::Host as i32,
            DirectCandidateKind::Mapped => direct_candidate::Kind::Mapped as i32,
            DirectCandidateKind::Reflected => direct_candidate::Kind::Reflected as i32,
        },
        addr: Some(candidate.addr.into()),
        priority: candidate.priority,
        source_peer_id: candidate.source_peer_id,
    }
}

pub(crate) fn direct_candidate_from_rpc(input: RpcDirectCandidate) -> Option<DirectCandidate> {
    let kind = match direct_candidate::Kind::try_from(input.kind).ok()? {
        direct_candidate::Kind::Host => DirectCandidateKind::Host,
        direct_candidate::Kind::Mapped => DirectCandidateKind::Mapped,
        direct_candidate::Kind::Reflected => DirectCandidateKind::Reflected,
    };
    Some(DirectCandidate {
        kind,
        addr: SocketAddr::from(input.addr?),
        priority: input.priority,
        source_peer_id: input.source_peer_id,
    })
}

fn invalid_direct_token_error() -> UdpHolePunchSignalError {
    UdpHolePunchSignalError::RemoteRejected("direct candidate token must be 16 bytes".into())
}

#[allow(dead_code)]
fn select_listener_request_to_rpc(request: SelectPunchListener) -> SelectPunchListenerRequest {
    SelectPunchListenerRequest {
        force_new: request.force_new,
        prefer_port_mapping: request.prefer_port_mapping,
        transaction_id: request.transaction_id,
    }
}

fn select_listener_request_from_rpc(input: SelectPunchListenerRequest) -> SelectPunchListener {
    SelectPunchListener {
        force_new: input.force_new,
        prefer_port_mapping: input.prefer_port_mapping,
        transaction_id: input.transaction_id,
    }
}

#[allow(dead_code)]
fn select_listener_response_from_rpc(
    response: SelectPunchListenerResponse,
) -> Result<CoreSelectPunchListenerResponse, UdpHolePunchSignalError> {
    Ok(CoreSelectPunchListenerResponse {
        transaction_id: response.transaction_id,
        listener_mapped_addr: SocketAddr::from(
            response
                .listener_mapped_addr
                .ok_or_else(|| missing_field("listener_mapped_addr"))?,
        ),
    })
}

fn select_listener_response_to_rpc(
    response: CoreSelectPunchListenerResponse,
) -> SelectPunchListenerResponse {
    SelectPunchListenerResponse {
        listener_mapped_addr: Some(response.listener_mapped_addr.into()),
        transaction_id: response.transaction_id,
    }
}

#[allow(dead_code)]
fn cone_request_to_rpc(request: SendPunchPacketCone) -> SendPunchPacketConeRequest {
    SendPunchPacketConeRequest {
        listener_mapped_addr: Some(request.listener_mapped_addr.into()),
        dest_addr: Some(request.dest_addr.into()),
        transaction_id: request.transaction_id,
        packet_count_per_batch: request.packet_count_per_batch,
        packet_batch_count: request.packet_batch_count,
        packet_interval_ms: request.packet_interval_ms,
    }
}

#[allow(dead_code)]
fn hard_symmetric_request_to_rpc(request: SendPunchPacketHardSym) -> SendPunchPacketHardSymRequest {
    SendPunchPacketHardSymRequest {
        listener_mapped_addr: Some(request.listener_mapped_addr.into()),
        public_ips: request.public_ips.into_iter().map(Into::into).collect(),
        transaction_id: request.transaction_id,
        port_index: request.port_index,
        round: request.round,
    }
}

#[allow(dead_code)]
fn easy_symmetric_request_to_rpc(request: SendPunchPacketEasySym) -> SendPunchPacketEasySymRequest {
    SendPunchPacketEasySymRequest {
        listener_mapped_addr: Some(request.listener_mapped_addr.into()),
        public_ips: request.public_ips.into_iter().map(Into::into).collect(),
        transaction_id: request.transaction_id,
        base_port_num: request.base_port_num,
        max_port_num: request.max_port_num,
        is_incremental: request.is_incremental,
    }
}

#[allow(dead_code)]
fn both_easy_symmetric_request_to_rpc(
    request: SendPunchPacketBothEasySym,
) -> SendPunchPacketBothEasySymRequest {
    SendPunchPacketBothEasySymRequest {
        transaction_id: request.transaction_id,
        public_ip: Some(request.public_ip.into()),
        dst_port_num: request.dst_port_num,
        udp_socket_count: request.udp_socket_count,
        wait_time_ms: request.wait_time_ms,
    }
}

#[allow(dead_code)]
fn hard_symmetric_response_from_rpc(
    response: SendPunchPacketHardSymResponse,
) -> CoreSendPunchPacketHardSymResponse {
    CoreSendPunchPacketHardSymResponse {
        next_port_index: response.next_port_index,
    }
}

fn hard_symmetric_response_to_rpc(
    response: CoreSendPunchPacketHardSymResponse,
) -> SendPunchPacketHardSymResponse {
    SendPunchPacketHardSymResponse {
        next_port_index: response.next_port_index,
    }
}

#[allow(dead_code)]
fn both_easy_symmetric_response_from_rpc(
    response: SendPunchPacketBothEasySymResponse,
) -> CoreSendPunchPacketBothEasySymResponse {
    CoreSendPunchPacketBothEasySymResponse {
        is_busy: response.is_busy,
        base_mapped_addr: response.base_mapped_addr.map(SocketAddr::from),
    }
}

fn both_easy_symmetric_response_to_rpc(
    response: CoreSendPunchPacketBothEasySymResponse,
) -> SendPunchPacketBothEasySymResponse {
    SendPunchPacketBothEasySymResponse {
        is_busy: response.is_busy,
        base_mapped_addr: response.base_mapped_addr.map(Into::into),
    }
}

/// Narrow source of peer-scoped UDP hole-punch RPC stubs.
///
/// Implemented only by the sealed peer adapter in `super::peer_adapters`.
#[async_trait]
pub trait UdpHolePunchRpcSource: Send + Sync + 'static {
    fn local_peer_id(&self) -> PeerId;

    fn rpc_stub(
        &self,
        dst_peer_id: PeerId,
    ) -> Box<dyn UdpHolePunchRpc<Controller = BaseController> + Send + Sync + 'static>;

    /// IPv4 endpoints this node already dials to reach `dst_peer_id` over
    /// direct tunnels. A reflector behind 1:1 NAT / EIP / port forwarding does
    /// not know its own public IPv4 (its interface addresses are private), so
    /// the addresses reported by the reflector itself are not reachable; the
    /// endpoint proven reachable by an existing direct connection is.
    async fn reflector_endpoint_ipv4s(&self, _dst_peer_id: PeerId) -> Vec<Ipv4Addr> {
        Vec::new()
    }

    /// Ask `peer_id` which IPv4 endpoints it currently uses to reach this
    /// node (its dialed URL or the source address it observed for our
    /// connection). Lets a reflector with only outbound direct connections
    /// learn the public IPv4 that peers see.
    async fn observed_self_ipv4s_via_peer(&self, _peer_id: PeerId) -> Vec<Ipv4Addr> {
        Vec::new()
    }
}

#[derive(Clone)]
pub(super) struct PeerRpcUdpHolePunchSignaling<P>
where
    P: UdpHolePunchRpcSource,
{
    rpc_source: Arc<P>,
}

impl<P> fmt::Debug for PeerRpcUdpHolePunchSignaling<P>
where
    P: UdpHolePunchRpcSource,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PeerRpcUdpHolePunchSignaling")
            .field("my_peer_id", &self.rpc_source.local_peer_id())
            .finish_non_exhaustive()
    }
}

impl<P> PeerRpcUdpHolePunchSignaling<P>
where
    P: UdpHolePunchRpcSource,
{
    pub(super) fn new(rpc_source: Arc<P>) -> Self {
        Self { rpc_source }
    }

    fn rpc_stub(
        &self,
        dst_peer_id: PeerId,
    ) -> Box<dyn UdpHolePunchRpc<Controller = BaseController> + Send + Sync + 'static> {
        self.rpc_source.rpc_stub(dst_peer_id)
    }
}

/// Perform one `ReflectProbe` RPC against `dst_peer_id` through `rpc_source`,
/// attaching this node's known dialed endpoints of the reflector as hints.
///
/// Shared by the UDP in-band reflection client and the TCP in-band
/// observation client (which only differs in `observe_tcp`).
pub(crate) async fn reflect_probe_via_rpc_source<P>(
    rpc_source: &P,
    dst_peer_id: PeerId,
    request: ReflectProbe,
) -> Result<ReflectProbeResult, UdpHolePunchSignalError>
where
    P: UdpHolePunchRpcSource + ?Sized,
{
    // Report the endpoints this node already dialed the reflector at. The
    // reflector caches them as its own reachable IPv4s, so peers that can
    // only reach it through relays still learn where to aim probes.
    let endpoint_hints: Vec<Ipv4Addr> = rpc_source
        .reflector_endpoint_ipv4s(dst_peer_id)
        .await
        .into_iter()
        .filter(|ip| usable_reflect_endpoint_ipv4(*ip))
        .collect();
    let response = rpc_source
        .rpc_stub(dst_peer_id)
        .reflect_probe(
            reflect_controller(),
            ReflectProbeRequest {
                nonce: request.nonce.to_vec(),
                timeout_ms: request.timeout_ms,
                reflector_endpoint_ipv4s: endpoint_hints.iter().map(|ip| (*ip).into()).collect(),
                observe_tcp: request.observe_tcp,
            },
        )
        .await
        .map_err(map_rpc_error)?;

    if response.nonce.as_slice() != request.nonce {
        return Err(UdpHolePunchSignalError::RemoteRejected(
            "reflect probe response nonce mismatch".into(),
        ));
    }
    let mut interface_ipv4s: Vec<Ipv4Addr> = Vec::new();
    merge_reflector_endpoint_hints(&mut interface_ipv4s, &endpoint_hints);
    for ip in response.interface_ipv4s.into_iter().map(Ipv4Addr::from) {
        if usable_reflect_endpoint_ipv4(ip) && !interface_ipv4s.contains(&ip) {
            interface_ipv4s.push(ip);
        }
    }
    Ok(ReflectProbeResult {
        udp_listeners: response.udp_listeners.into_iter().map(Into::into).collect(),
        tcp_listeners: response.tcp_listeners.into_iter().map(Into::into).collect(),
        interface_ipv4s,
        observed: response.observed.map(SocketAddr::from),
        udp_probe_degraded: response.udp_probe_degraded,
        degraded_reason: response.unstable_reason,
    })
}

pub(crate) fn map_rpc_error(error: rpc_types::error::Error) -> UdpHolePunchSignalError {
    match error {
        rpc_types::error::Error::InvalidServiceKey(_, _) => {
            UdpHolePunchSignalError::InvalidServiceKey
        }
        rpc_types::error::Error::Timeout(_) => UdpHolePunchSignalError::Timeout,
        rpc_types::error::Error::ExecutionError(error) => {
            UdpHolePunchSignalError::RemoteRejected(error.to_string())
        }
        other => UdpHolePunchSignalError::Transport(other.to_string()),
    }
}

/// Merge dialed reflector endpoint hints ahead of addresses already in
/// `interface_ipv4s`, skipping unusable and duplicate entries.
fn merge_reflector_endpoint_hints(interface_ipv4s: &mut Vec<Ipv4Addr>, hints: &[Ipv4Addr]) {
    let mut merged = Vec::with_capacity(hints.len() + interface_ipv4s.len());
    for ip in hints.iter().chain(interface_ipv4s.iter()) {
        if usable_reflect_endpoint_ipv4(*ip) && !merged.contains(ip) {
            merged.push(*ip);
        }
    }
    *interface_ipv4s = merged;
}

#[allow(dead_code)]
fn missing_field(field: &str) -> UdpHolePunchSignalError {
    UdpHolePunchSignalError::RemoteRejected(format!("missing {field}"))
}

#[async_trait]
impl<P> UdpHolePunchSignaling for PeerRpcUdpHolePunchSignaling<P>
where
    P: UdpHolePunchRpcSource,
{
    async fn select_punch_listener(
        &self,
        dst_peer_id: PeerId,
        request: SelectPunchListener,
    ) -> Result<CoreSelectPunchListenerResponse, UdpHolePunchSignalError> {
        let response = self
            .rpc_stub(dst_peer_id)
            .select_punch_listener(
                BaseController::default(),
                select_listener_request_to_rpc(request),
            )
            .await
            .map_err(map_rpc_error)?;

        select_listener_response_from_rpc(response)
    }

    async fn send_punch_packet_cone(
        &self,
        dst_peer_id: PeerId,
        request: SendPunchPacketCone,
    ) -> Result<(), UdpHolePunchSignalError> {
        self.rpc_stub(dst_peer_id)
            .send_punch_packet_cone(cone_controller(), cone_request_to_rpc(request))
            .await
            .map(|_| ())
            .map_err(map_rpc_error)
    }

    async fn send_punch_packet_hard_sym(
        &self,
        dst_peer_id: PeerId,
        request: SendPunchPacketHardSym,
    ) -> Result<CoreSendPunchPacketHardSymResponse, UdpHolePunchSignalError> {
        let response = self
            .rpc_stub(dst_peer_id)
            .send_punch_packet_hard_sym(
                symmetric_controller(),
                hard_symmetric_request_to_rpc(request),
            )
            .await
            .map_err(map_rpc_error)?;

        Ok(hard_symmetric_response_from_rpc(response))
    }

    async fn send_punch_packet_easy_sym(
        &self,
        dst_peer_id: PeerId,
        request: SendPunchPacketEasySym,
    ) -> Result<(), UdpHolePunchSignalError> {
        self.rpc_stub(dst_peer_id)
            .send_punch_packet_easy_sym(
                symmetric_controller(),
                easy_symmetric_request_to_rpc(request),
            )
            .await
            .map(|_| ())
            .map_err(map_rpc_error)
    }

    async fn send_punch_packet_both_easy_sym(
        &self,
        dst_peer_id: PeerId,
        request: SendPunchPacketBothEasySym,
    ) -> Result<CoreSendPunchPacketBothEasySymResponse, UdpHolePunchSignalError> {
        let response = self
            .rpc_stub(dst_peer_id)
            .send_punch_packet_both_easy_sym(
                both_easy_symmetric_controller(),
                both_easy_symmetric_request_to_rpc(request),
            )
            .await
            .map_err(map_rpc_error)?;

        Ok(both_easy_symmetric_response_from_rpc(response))
    }

    async fn reflect_probe(
        &self,
        dst_peer_id: PeerId,
        request: ReflectProbe,
    ) -> Result<ReflectProbeResult, UdpHolePunchSignalError> {
        reflect_probe_via_rpc_source(self.rpc_source.as_ref(), dst_peer_id, request).await
    }

    async fn report_reflect_probe_failure(
        &self,
        dst_peer_id: PeerId,
        report: ReflectProbeFailureReport,
    ) -> Result<(), UdpHolePunchSignalError> {
        let controller = BaseController {
            timeout_ms: 800,
            ..Default::default()
        };
        self.rpc_stub(dst_peer_id)
            .report_reflect_probe_failure(
                controller,
                ReportReflectProbeFailureRequest {
                    nonce: report.nonce.to_vec(),
                    reason: super::reflector_health::truncate_reason(&report.reason),
                    probed_targets: report
                        .probed_targets
                        .into_iter()
                        .take(super::reflector_health::MAX_REPORTED_PROBE_TARGETS)
                        .map(Into::into)
                        .collect(),
                },
            )
            .await
            .map_err(map_rpc_error)?;
        Ok(())
    }

    async fn exchange_direct_candidates(
        &self,
        dst_peer_id: PeerId,
        request: ExchangeDirectCandidates,
    ) -> Result<ExchangeDirectCandidatesResult, UdpHolePunchSignalError> {
        let response = self
            .rpc_stub(dst_peer_id)
            .exchange_direct_candidates(
                direct_controller(),
                ExchangeDirectCandidatesRequest {
                    attempt_id: request.local.attempt_id,
                    token: request.local.token.to_vec(),
                    candidates: request
                        .candidates
                        .iter()
                        .map(direct_candidate_to_rpc)
                        .collect(),
                },
            )
            .await
            .map_err(map_rpc_error)?;
        let token =
            parse_direct_attempt_token(&response.token).ok_or_else(invalid_direct_token_error)?;
        Ok(ExchangeDirectCandidatesResult {
            remote: DirectAttemptId {
                attempt_id: response.attempt_id,
                token,
            },
            candidates: response
                .candidates
                .into_iter()
                .filter_map(direct_candidate_from_rpc)
                .collect(),
        })
    }
}

pub(super) struct UdpHolePunchRpcEndpoint<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    inner: CoreUdpHolePunchServer<R, T>,
    rate_limiter: Mutex<HolePunchRateLimiter>,
}

impl<R, T> UdpHolePunchRpcEndpoint<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    pub(super) fn runtime(&self) -> &Arc<R> {
        self.inner.runtime()
    }

    pub(super) fn new(
        stun: Arc<dyn StunInfoProvider>,
        transport_sink: Arc<T>,
        sym_punch_lock: UdpSymPunchLock,
        runtime: Arc<R>,
    ) -> Arc<Self> {
        let inner = CoreUdpHolePunchServer::new(runtime, stun, transport_sink, sym_punch_lock);
        Arc::new(Self {
            inner,
            rate_limiter: Mutex::new(HolePunchRateLimiter::new()),
        })
    }

    fn allow_rpc_request(&self, controller: &BaseController) -> rpc_types::error::Result<()> {
        let peer_id = controller.src_peer_id.unwrap_or(0);
        if !self
            .rate_limiter
            .lock()
            .unwrap()
            .try_acquire(peer_id, Instant::now())
        {
            return Err(anyhow::anyhow!("udp hole punch rpc rate limit exceeded").into());
        }
        Ok(())
    }

    pub(super) async fn start(&self) {
        self.inner.start().await;
    }

    pub(super) fn begin_stop(&self) {
        self.inner.begin_stop();
    }

    pub(super) async fn stop(&self) {
        self.inner.stop().await;
    }
}

pub(crate) fn signal_error_to_rpc_error(error: UdpHolePunchSignalError) -> rpc_types::error::Error {
    match error {
        UdpHolePunchSignalError::InvalidServiceKey => rpc_types::error::Error::InvalidServiceKey(
            "UdpHolePunchRpc".to_owned(),
            "UdpHolePunchRpc".to_owned(),
        ),
        UdpHolePunchSignalError::Timeout => anyhow::anyhow!("timeout").into(),
        UdpHolePunchSignalError::RemoteRejected(message)
        | UdpHolePunchSignalError::Transport(message) => anyhow::anyhow!(message).into(),
    }
}

fn cone_request_from_rpc(
    input: SendPunchPacketConeRequest,
) -> rpc_types::error::Result<SendPunchPacketCone> {
    let listener_addr = input.listener_mapped_addr.ok_or(anyhow::anyhow!(
        "send_punch_packet_for_cone request missing listener_mapped_addr"
    ))?;
    let dest_addr = input.dest_addr.ok_or(anyhow::anyhow!(
        "send_punch_packet_for_cone request missing dest_addr"
    ))?;
    Ok(SendPunchPacketCone {
        listener_mapped_addr: listener_addr.into(),
        dest_addr: dest_addr.into(),
        transaction_id: input.transaction_id,
        packet_count_per_batch: input.packet_count_per_batch,
        packet_batch_count: input.packet_batch_count,
        packet_interval_ms: input.packet_interval_ms,
    })
}

fn hard_symmetric_request_from_rpc(
    input: SendPunchPacketHardSymRequest,
) -> rpc_types::error::Result<SendPunchPacketHardSym> {
    let listener_addr = input.listener_mapped_addr.ok_or(anyhow::anyhow!(
        "try_punch_symmetric request missing listener_addr"
    ))?;
    Ok(SendPunchPacketHardSym {
        listener_mapped_addr: listener_addr.into(),
        public_ips: input.public_ips.into_iter().map(Into::into).collect(),
        transaction_id: input.transaction_id,
        port_index: input.port_index,
        round: input.round,
    })
}

fn easy_symmetric_request_from_rpc(
    input: SendPunchPacketEasySymRequest,
) -> rpc_types::error::Result<SendPunchPacketEasySym> {
    let listener_addr = input.listener_mapped_addr.ok_or(anyhow::anyhow!(
        "send_punch_packet_easy_sym request missing listener_addr"
    ))?;
    Ok(SendPunchPacketEasySym {
        listener_mapped_addr: listener_addr.into(),
        public_ips: input.public_ips.into_iter().map(Into::into).collect(),
        transaction_id: input.transaction_id,
        base_port_num: input.base_port_num,
        max_port_num: input.max_port_num,
        is_incremental: input.is_incremental,
    })
}

fn both_easy_symmetric_request_from_rpc(
    input: SendPunchPacketBothEasySymRequest,
) -> rpc_types::error::Result<SendPunchPacketBothEasySym> {
    let public_ip = input
        .public_ip
        .ok_or(anyhow::anyhow!("public_ip is required"))?;
    Ok(SendPunchPacketBothEasySym {
        transaction_id: input.transaction_id,
        public_ip: public_ip.into(),
        dst_port_num: input.dst_port_num,
        udp_socket_count: input.udp_socket_count,
        wait_time_ms: input.wait_time_ms,
    })
}

#[async_trait]
impl<R, T> UdpHolePunchInbound for UdpHolePunchRpcEndpoint<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    async fn select_punch_listener(
        &self,
        request: SelectPunchListener,
    ) -> Result<CoreSelectPunchListenerResponse, UdpHolePunchSignalError> {
        self.inner.select_punch_listener(request).await
    }

    async fn send_punch_packet_cone(
        &self,
        request: SendPunchPacketCone,
    ) -> Result<(), UdpHolePunchSignalError> {
        self.inner.send_punch_packet_cone(request).await
    }

    async fn send_punch_packet_hard_sym(
        &self,
        request: SendPunchPacketHardSym,
    ) -> Result<CoreSendPunchPacketHardSymResponse, UdpHolePunchSignalError> {
        self.inner.send_punch_packet_hard_sym(request).await
    }

    async fn send_punch_packet_easy_sym(
        &self,
        request: SendPunchPacketEasySym,
    ) -> Result<(), UdpHolePunchSignalError> {
        self.inner.send_punch_packet_easy_sym(request).await
    }

    async fn send_punch_packet_both_easy_sym(
        &self,
        request: SendPunchPacketBothEasySym,
    ) -> Result<CoreSendPunchPacketBothEasySymResponse, UdpHolePunchSignalError> {
        self.inner.send_punch_packet_both_easy_sym(request).await
    }

    async fn reflect_probe(
        &self,
        owner: u32,
        request: ReflectProbe,
    ) -> Result<ReflectProbeResult, UdpHolePunchSignalError> {
        self.inner.reflect_probe(owner, request).await
    }

    async fn report_reflect_probe_failure(
        &self,
        owner: u32,
        report: ReflectProbeFailureReport,
    ) -> Result<super::ReflectorHealthView, UdpHolePunchSignalError> {
        self.inner.report_reflect_probe_failure(owner, report).await
    }

    async fn exchange_direct_candidates(
        &self,
        owner: u32,
        request: ExchangeDirectCandidates,
    ) -> Result<ExchangeDirectCandidatesResult, UdpHolePunchSignalError> {
        self.inner.exchange_direct_candidates(owner, request).await
    }
}

#[async_trait]
impl<R, T> UdpHolePunchRpc for UdpHolePunchRpcEndpoint<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    type Controller = BaseController;

    async fn select_punch_listener(
        &self,
        controller: Self::Controller,
        input: SelectPunchListenerRequest,
    ) -> rpc_types::error::Result<SelectPunchListenerResponse> {
        self.allow_rpc_request(&controller)?;
        let response = UdpHolePunchInbound::select_punch_listener(
            self,
            select_listener_request_from_rpc(input),
        )
        .await
        .map_err(signal_error_to_rpc_error)?;

        Ok(select_listener_response_to_rpc(response))
    }

    async fn send_punch_packet_cone(
        &self,
        controller: Self::Controller,
        input: SendPunchPacketConeRequest,
    ) -> rpc_types::error::Result<Void> {
        self.allow_rpc_request(&controller)?;
        UdpHolePunchInbound::send_punch_packet_cone(self, cone_request_from_rpc(input)?)
            .await
            .map_err(signal_error_to_rpc_error)?;

        Ok(Void::default())
    }

    async fn send_punch_packet_hard_sym(
        &self,
        controller: Self::Controller,
        input: SendPunchPacketHardSymRequest,
    ) -> rpc_types::error::Result<SendPunchPacketHardSymResponse> {
        self.allow_rpc_request(&controller)?;
        let response = UdpHolePunchInbound::send_punch_packet_hard_sym(
            self,
            hard_symmetric_request_from_rpc(input)?,
        )
        .await
        .map_err(signal_error_to_rpc_error)?;

        Ok(hard_symmetric_response_to_rpc(response))
    }

    async fn send_punch_packet_easy_sym(
        &self,
        controller: Self::Controller,
        input: SendPunchPacketEasySymRequest,
    ) -> rpc_types::error::Result<Void> {
        self.allow_rpc_request(&controller)?;
        UdpHolePunchInbound::send_punch_packet_easy_sym(
            self,
            easy_symmetric_request_from_rpc(input)?,
        )
        .await
        .map_err(signal_error_to_rpc_error)?;

        Ok(Void::default())
    }

    async fn send_punch_packet_both_easy_sym(
        &self,
        controller: Self::Controller,
        input: SendPunchPacketBothEasySymRequest,
    ) -> rpc_types::error::Result<SendPunchPacketBothEasySymResponse> {
        self.allow_rpc_request(&controller)?;
        let response = UdpHolePunchInbound::send_punch_packet_both_easy_sym(
            self,
            both_easy_symmetric_request_from_rpc(input)?,
        )
        .await
        .map_err(signal_error_to_rpc_error)?;

        Ok(both_easy_symmetric_response_to_rpc(response))
    }

    async fn reflect_probe(
        &self,
        controller: Self::Controller,
        input: ReflectProbeRequest,
    ) -> rpc_types::error::Result<ReflectProbeResponse> {
        self.allow_rpc_request(&controller)?;
        let owner = input_non_owner_error(&controller)?;
        let nonce = parse_inband_probe_nonce(&input.nonce)
            .ok_or(anyhow::anyhow!("reflect probe nonce must be 16 bytes"))?;
        let result = UdpHolePunchInbound::reflect_probe(
            self,
            owner,
            ReflectProbe {
                nonce,
                timeout_ms: input.timeout_ms,
                reflector_endpoint_ipv4s: input
                    .reflector_endpoint_ipv4s
                    .into_iter()
                    .map(Ipv4Addr::from)
                    .collect(),
                observe_tcp: input.observe_tcp,
            },
        )
        .await
        .map_err(signal_error_to_rpc_error)?;

        Ok(ReflectProbeResponse {
            nonce: nonce.to_vec(),
            udp_listeners: result.udp_listeners.into_iter().map(Into::into).collect(),
            interface_ipv4s: result.interface_ipv4s.into_iter().map(Into::into).collect(),
            observed: result.observed.map(Into::into),
            udp_probe_degraded: result.udp_probe_degraded,
            unstable_reason: result.degraded_reason,
            tcp_listeners: result.tcp_listeners.into_iter().map(Into::into).collect(),
        })
    }

    async fn report_reflect_probe_failure(
        &self,
        controller: Self::Controller,
        input: ReportReflectProbeFailureRequest,
    ) -> rpc_types::error::Result<ReportReflectProbeFailureResponse> {
        self.allow_rpc_request(&controller)?;
        let owner = input_non_owner_error(&controller)?;
        let nonce = parse_inband_probe_nonce(&input.nonce)
            .ok_or(anyhow::anyhow!("reflect probe nonce must be 16 bytes"))?;
        let view = UdpHolePunchInbound::report_reflect_probe_failure(
            self,
            owner,
            ReflectProbeFailureReport {
                nonce,
                reason: super::reflector_health::truncate_reason(&input.reason),
                probed_targets: input
                    .probed_targets
                    .into_iter()
                    .take(super::reflector_health::MAX_REPORTED_PROBE_TARGETS)
                    .map(SocketAddr::from)
                    .collect(),
            },
        )
        .await
        .map_err(signal_error_to_rpc_error)?;
        Ok(ReportReflectProbeFailureResponse {
            degraded: view.degraded,
            unstable_reason: view.degraded_reason,
        })
    }

    async fn exchange_direct_candidates(
        &self,
        controller: Self::Controller,
        input: ExchangeDirectCandidatesRequest,
    ) -> rpc_types::error::Result<ExchangeDirectCandidatesResponse> {
        self.allow_rpc_request(&controller)?;
        let owner = input_non_owner_error(&controller)?;
        let token = parse_direct_attempt_token(&input.token)
            .ok_or_else(|| anyhow::anyhow!("direct candidate token must be 16 bytes"))?;
        let result = UdpHolePunchInbound::exchange_direct_candidates(
            self,
            owner,
            ExchangeDirectCandidates {
                local: DirectAttemptId {
                    attempt_id: input.attempt_id,
                    token,
                },
                candidates: input
                    .candidates
                    .into_iter()
                    .filter_map(direct_candidate_from_rpc)
                    .collect(),
            },
        )
        .await
        .map_err(signal_error_to_rpc_error)?;

        Ok(ExchangeDirectCandidatesResponse {
            attempt_id: result.remote.attempt_id,
            token: result.remote.token.to_vec(),
            candidates: result
                .candidates
                .iter()
                .map(direct_candidate_to_rpc)
                .collect(),
        })
    }
}

/// Reflect probe claims are keyed by the authenticated RPC caller; refuse a
/// request that carries no source peer identity.
fn input_non_owner_error(controller: &BaseController) -> rpc_types::error::Result<u32> {
    controller
        .src_peer_id
        .ok_or_else(|| anyhow::anyhow!("reflect probe requires an authenticated peer").into())
}

#[cfg(test)]
mod tests {
    use std::{future, net::Ipv4Addr, time::Duration};

    use prost::Message;

    use super::*;

    #[derive(Clone, PartialEq, Message)]
    struct LegacySelectPunchListenerRequest {
        #[prost(bool, tag = "1")]
        force_new: bool,
        #[prost(bool, tag = "2")]
        prefer_port_mapping: bool,
    }

    #[derive(Clone, PartialEq, Message)]
    struct LegacySelectPunchListenerResponse {
        #[prost(message, optional, tag = "1")]
        listener_mapped_addr: Option<crate::proto::common::SocketAddr>,
    }

    #[test]
    fn listener_registration_fields_are_compatible_with_legacy_wire_messages() {
        let request = select_listener_request_to_rpc(SelectPunchListener {
            force_new: true,
            prefer_port_mapping: false,
            transaction_id: Some(0),
        });
        assert_eq!(
            SelectPunchListenerRequest::decode(request.encode_to_vec().as_slice())
                .unwrap()
                .transaction_id,
            Some(0)
        );
        let legacy_request =
            LegacySelectPunchListenerRequest::decode(request.encode_to_vec().as_slice()).unwrap();
        assert!(legacy_request.force_new);
        let request =
            SelectPunchListenerRequest::decode(legacy_request.encode_to_vec().as_slice()).unwrap();
        assert_eq!(
            select_listener_request_from_rpc(request).transaction_id,
            None
        );

        let mapped_addr = "198.51.100.1:31001".parse().unwrap();
        let response = select_listener_response_to_rpc(CoreSelectPunchListenerResponse {
            listener_mapped_addr: mapped_addr,
            transaction_id: Some(0),
        });
        let legacy_response =
            LegacySelectPunchListenerResponse::decode(response.encode_to_vec().as_slice()).unwrap();
        let response =
            SelectPunchListenerResponse::decode(legacy_response.encode_to_vec().as_slice())
                .unwrap();
        let response = select_listener_response_from_rpc(response).unwrap();
        assert_eq!(response.listener_mapped_addr, mapped_addr);
        assert_eq!(response.transaction_id, None);
    }

    #[test]
    fn reflect_probe_requires_authenticated_peer_owner() {
        let controller = BaseController::default();
        assert!(input_non_owner_error(&controller).is_err());
        let controller = BaseController {
            src_peer_id: Some(42),
            ..Default::default()
        };
        assert_eq!(input_non_owner_error(&controller).unwrap(), 42);
    }

    #[test]
    fn rate_limiter_allows_burst_then_refills_per_peer() {
        let mut limiter = HolePunchRateLimiter::new();
        let start = Instant::now();
        for _ in 0..RATE_LIMIT_BUCKET_CAPACITY as usize {
            assert!(limiter.try_acquire(1, start));
        }
        assert!(!limiter.try_acquire(1, start));
        assert!(limiter.try_acquire(2, start));

        let later = start + Duration::from_millis(250);
        assert!(limiter.try_acquire(1, later));
        assert!(limiter.try_acquire(1, later));
        assert!(!limiter.try_acquire(1, later));
    }

    #[test]
    fn outbound_rpc_controllers_preserve_timeouts() {
        assert_eq!(cone_controller().timeout_ms, 4000);
        assert_eq!(symmetric_controller().timeout_ms, 4000);
        assert_eq!(symmetric_controller().trace_id, 0);
        assert_eq!(both_easy_symmetric_controller().timeout_ms, 2000);
    }

    #[test]
    fn select_listener_dto_preserves_fields_and_requires_response_addr() {
        let domain_request = SelectPunchListener {
            force_new: true,
            prefer_port_mapping: false,
            transaction_id: Some(0),
        };
        let rpc_request = select_listener_request_to_rpc(domain_request.clone());
        assert!(rpc_request.force_new);
        assert!(!rpc_request.prefer_port_mapping);
        assert_eq!(rpc_request.transaction_id, Some(0));
        assert_eq!(
            select_listener_request_from_rpc(SelectPunchListenerRequest {
                force_new: true,
                prefer_port_mapping: false,
                transaction_id: Some(0),
            }),
            domain_request
        );

        let mapped_addr: SocketAddr = "198.51.100.1:31001".parse().unwrap();
        let core_response = CoreSelectPunchListenerResponse {
            listener_mapped_addr: mapped_addr,
            transaction_id: Some(0),
        };
        let rpc_response = select_listener_response_to_rpc(core_response.clone());
        assert_eq!(
            SocketAddr::from(rpc_response.listener_mapped_addr.unwrap()),
            mapped_addr
        );
        assert_eq!(
            select_listener_response_from_rpc(rpc_response).unwrap(),
            core_response
        );

        let error =
            select_listener_response_from_rpc(SelectPunchListenerResponse::default()).unwrap_err();
        assert_eq!(
            error,
            UdpHolePunchSignalError::RemoteRejected("missing listener_mapped_addr".to_owned())
        );
    }

    #[test]
    fn cone_dto_round_trip_preserves_all_fields() {
        let request = SendPunchPacketCone {
            listener_mapped_addr: "198.51.100.2:31002".parse().unwrap(),
            dest_addr: "203.0.113.2:32002".parse().unwrap(),
            transaction_id: 12,
            packet_count_per_batch: 3,
            packet_batch_count: 4,
            packet_interval_ms: 500,
        };

        let rpc = cone_request_to_rpc(request.clone());
        assert_eq!(
            SocketAddr::from(rpc.listener_mapped_addr.unwrap()),
            request.listener_mapped_addr
        );
        assert_eq!(SocketAddr::from(rpc.dest_addr.unwrap()), request.dest_addr);
        assert_eq!(rpc.transaction_id, 12);
        assert_eq!(rpc.packet_count_per_batch, 3);
        assert_eq!(rpc.packet_batch_count, 4);
        assert_eq!(rpc.packet_interval_ms, 500);
        assert_eq!(cone_request_from_rpc(rpc).unwrap(), request);
    }

    #[test]
    fn hard_symmetric_dto_round_trip_preserves_all_fields() {
        let request = SendPunchPacketHardSym {
            listener_mapped_addr: "198.51.100.3:31003".parse().unwrap(),
            public_ips: vec![Ipv4Addr::new(203, 0, 113, 3), Ipv4Addr::new(203, 0, 113, 4)],
            transaction_id: 13,
            port_index: 17,
            round: 19,
        };

        let rpc = hard_symmetric_request_to_rpc(request.clone());
        assert_eq!(
            SocketAddr::from(rpc.listener_mapped_addr.unwrap()),
            request.listener_mapped_addr
        );
        assert_eq!(
            rpc.public_ips
                .iter()
                .cloned()
                .map(Ipv4Addr::from)
                .collect::<Vec<_>>(),
            request.public_ips
        );
        assert_eq!(rpc.transaction_id, 13);
        assert_eq!(rpc.port_index, 17);
        assert_eq!(rpc.round, 19);
        assert_eq!(hard_symmetric_request_from_rpc(rpc).unwrap(), request);
    }

    #[test]
    fn easy_symmetric_dto_round_trip_preserves_all_fields() {
        let request = SendPunchPacketEasySym {
            listener_mapped_addr: "198.51.100.5:31005".parse().unwrap(),
            public_ips: vec![Ipv4Addr::new(203, 0, 113, 5)],
            transaction_id: 15,
            base_port_num: 33000,
            max_port_num: 51,
            is_incremental: true,
        };

        let rpc = easy_symmetric_request_to_rpc(request.clone());
        assert_eq!(
            SocketAddr::from(rpc.listener_mapped_addr.unwrap()),
            request.listener_mapped_addr
        );
        assert_eq!(
            rpc.public_ips
                .iter()
                .cloned()
                .map(Ipv4Addr::from)
                .collect::<Vec<_>>(),
            request.public_ips
        );
        assert_eq!(rpc.transaction_id, 15);
        assert_eq!(rpc.base_port_num, 33000);
        assert_eq!(rpc.max_port_num, 51);
        assert!(rpc.is_incremental);
        assert_eq!(easy_symmetric_request_from_rpc(rpc).unwrap(), request);
    }

    #[test]
    fn both_easy_symmetric_dto_round_trip_preserves_all_fields() {
        let request = SendPunchPacketBothEasySym {
            udp_socket_count: 25,
            public_ip: Ipv4Addr::new(203, 0, 113, 6),
            transaction_id: 16,
            dst_port_num: 34000,
            wait_time_ms: 2500,
        };

        let rpc = both_easy_symmetric_request_to_rpc(request.clone());
        assert_eq!(rpc.udp_socket_count, 25);
        assert_eq!(Ipv4Addr::from(rpc.public_ip.unwrap()), request.public_ip);
        assert_eq!(rpc.transaction_id, 16);
        assert_eq!(rpc.dst_port_num, 34000);
        assert_eq!(rpc.wait_time_ms, 2500);
        assert_eq!(both_easy_symmetric_request_from_rpc(rpc).unwrap(), request);
    }

    #[test]
    fn rpc_response_dtos_preserve_all_fields() {
        let hard_response = CoreSendPunchPacketHardSymResponse {
            next_port_index: 41,
        };
        let hard_rpc = hard_symmetric_response_to_rpc(hard_response.clone());
        assert_eq!(hard_rpc.next_port_index, 41);
        assert_eq!(hard_symmetric_response_from_rpc(hard_rpc), hard_response);

        let both_response = CoreSendPunchPacketBothEasySymResponse {
            is_busy: true,
            base_mapped_addr: Some("198.51.100.8:31008".parse().unwrap()),
        };
        let both_rpc = both_easy_symmetric_response_to_rpc(both_response.clone());
        assert!(both_rpc.is_busy);
        assert_eq!(
            SocketAddr::from(both_rpc.base_mapped_addr.unwrap()),
            both_response.base_mapped_addr.unwrap()
        );
        assert_eq!(
            both_easy_symmetric_response_from_rpc(both_rpc),
            both_response
        );
    }

    #[test]
    fn inbound_rpc_dtos_reject_missing_required_fields() {
        let cone_listener_error = cone_request_from_rpc(SendPunchPacketConeRequest::default())
            .unwrap_err()
            .to_string();
        assert_eq!(
            cone_listener_error,
            "Rust error: send_punch_packet_for_cone request missing listener_mapped_addr"
        );

        let cone_dest_error = cone_request_from_rpc(SendPunchPacketConeRequest {
            listener_mapped_addr: Some("198.51.100.7:31007".parse::<SocketAddr>().unwrap().into()),
            ..Default::default()
        })
        .unwrap_err()
        .to_string();
        assert_eq!(
            cone_dest_error,
            "Rust error: send_punch_packet_for_cone request missing dest_addr"
        );

        assert_eq!(
            hard_symmetric_request_from_rpc(SendPunchPacketHardSymRequest::default())
                .unwrap_err()
                .to_string(),
            "Rust error: try_punch_symmetric request missing listener_addr"
        );
        assert_eq!(
            easy_symmetric_request_from_rpc(SendPunchPacketEasySymRequest::default())
                .unwrap_err()
                .to_string(),
            "Rust error: send_punch_packet_easy_sym request missing listener_addr"
        );
        assert_eq!(
            both_easy_symmetric_request_from_rpc(SendPunchPacketBothEasySymRequest::default())
                .unwrap_err()
                .to_string(),
            "Rust error: public_ip is required"
        );
    }

    #[tokio::test]
    async fn rpc_errors_keep_domain_classification() {
        assert_eq!(
            map_rpc_error(rpc_types::error::Error::InvalidServiceKey(
                "service".to_owned(),
                "proto".to_owned()
            )),
            UdpHolePunchSignalError::InvalidServiceKey
        );
        assert_eq!(
            map_rpc_error(rpc_types::error::Error::ExecutionError(anyhow::anyhow!(
                "rejected"
            ))),
            UdpHolePunchSignalError::RemoteRejected("rejected".to_owned())
        );
        assert_eq!(
            map_rpc_error(rpc_types::error::Error::TunnelError("closed".to_owned())),
            UdpHolePunchSignalError::Transport("Tunnel error: closed".to_owned())
        );

        let elapsed = tokio::time::timeout(Duration::ZERO, future::pending::<()>())
            .await
            .unwrap_err();
        assert_eq!(
            map_rpc_error(rpc_types::error::Error::Timeout(elapsed)),
            UdpHolePunchSignalError::Timeout
        );
    }

    #[test]
    fn direct_candidate_dto_round_trip_preserves_all_fields() {
        let candidates = [
            DirectCandidate {
                kind: DirectCandidateKind::Host,
                addr: "192.168.1.10:40000".parse().unwrap(),
                priority: 0,
                source_peer_id: Some(42),
            },
            DirectCandidate {
                kind: DirectCandidateKind::Mapped,
                addr: "198.51.100.9:31009".parse().unwrap(),
                priority: 100,
                source_peer_id: None,
            },
            DirectCandidate {
                kind: DirectCandidateKind::Reflected,
                addr: "203.0.113.9:42000".parse().unwrap(),
                priority: 201,
                source_peer_id: Some(7),
            },
        ];

        let rpc = candidates
            .iter()
            .map(direct_candidate_to_rpc)
            .collect::<Vec<_>>();
        assert_eq!(rpc[0].kind, direct_candidate::Kind::Host as i32);
        assert_eq!(rpc[1].kind, direct_candidate::Kind::Mapped as i32);
        assert_eq!(rpc[2].kind, direct_candidate::Kind::Reflected as i32);
        assert_eq!(
            rpc.iter()
                .cloned()
                .map(|candidate| direct_candidate_from_rpc(candidate).unwrap())
                .collect::<Vec<_>>(),
            candidates
        );

        let missing_addr = direct_candidate_to_rpc(&candidates[0]);
        assert!(
            direct_candidate_from_rpc(RpcDirectCandidate {
                addr: None,
                ..missing_addr
            })
            .is_none()
        );
        let unknown_kind = direct_candidate_to_rpc(&candidates[0]);
        assert!(
            direct_candidate_from_rpc(RpcDirectCandidate {
                kind: 9,
                ..unknown_kind
            })
            .is_none()
        );
    }

    #[test]
    fn direct_exchange_controller_matches_timeout() {
        assert_eq!(
            direct_controller().timeout_ms,
            DIRECT_EXCHANGE_RPC_TIMEOUT_MS
        );
        assert_eq!(direct_controller().timeout_ms, 5000);
        assert_eq!(
            invalid_direct_token_error(),
            UdpHolePunchSignalError::RemoteRejected(
                "direct candidate token must be 16 bytes".to_owned()
            )
        );
    }

    #[test]
    fn domain_errors_keep_rpc_classification() {
        assert!(matches!(
            signal_error_to_rpc_error(UdpHolePunchSignalError::InvalidServiceKey),
            rpc_types::error::Error::InvalidServiceKey(_, _)
        ));
        for (domain_error, expected_message) in [
            (UdpHolePunchSignalError::Timeout, "timeout"),
            (
                UdpHolePunchSignalError::RemoteRejected("rejected".to_owned()),
                "rejected",
            ),
            (
                UdpHolePunchSignalError::Transport("closed".to_owned()),
                "closed",
            ),
        ] {
            let rpc_types::error::Error::ExecutionError(error) =
                signal_error_to_rpc_error(domain_error)
            else {
                panic!("domain error should map to execution error");
            };
            assert_eq!(error.to_string(), expected_message);
        }
    }

    struct HintingRpcSource {
        hints: Vec<Ipv4Addr>,
    }

    #[async_trait]
    impl UdpHolePunchRpcSource for HintingRpcSource {
        fn local_peer_id(&self) -> PeerId {
            1
        }

        fn rpc_stub(
            &self,
            _dst_peer_id: PeerId,
        ) -> Box<dyn UdpHolePunchRpc<Controller = BaseController> + Send + Sync + 'static> {
            unreachable!("hint source is only queried through reflector_endpoint_ipv4s")
        }

        async fn reflector_endpoint_ipv4s(&self, _dst_peer_id: PeerId) -> Vec<Ipv4Addr> {
            self.hints.clone()
        }
    }

    #[tokio::test]
    async fn reflector_endpoint_hints_merge_into_reported_addresses() {
        let source = HintingRpcSource {
            hints: vec![
                Ipv4Addr::new(10, 0, 0, 5),
                Ipv4Addr::new(203, 0, 113, 10),
                Ipv4Addr::new(127, 0, 0, 1),
                Ipv4Addr::new(203, 0, 113, 10),
            ],
        };
        let hints: Vec<Ipv4Addr> = source
            .reflector_endpoint_ipv4s(7)
            .await
            .into_iter()
            .filter(|ip| usable_reflect_endpoint_ipv4(*ip))
            .collect();
        let mut reported = vec![Ipv4Addr::new(10, 0, 0, 5), Ipv4Addr::new(192, 168, 1, 5)];
        merge_reflector_endpoint_hints(&mut reported, &hints);
        assert_eq!(
            reported,
            vec![
                Ipv4Addr::new(10, 0, 0, 5),
                Ipv4Addr::new(203, 0, 113, 10),
                Ipv4Addr::new(192, 168, 1, 5),
            ]
        );
    }

    #[test]
    fn reflect_probe_dto_carries_tcp_observation_fields() {
        let request = ReflectProbeRequest {
            nonce: vec![3u8; 16],
            timeout_ms: 3_000,
            reflector_endpoint_ipv4s: vec![Ipv4Addr::new(203, 0, 113, 10).into()],
            observe_tcp: true,
        };
        let decoded =
            ReflectProbeRequest::decode(request.encode_to_vec().as_slice()).unwrap();
        assert!(decoded.observe_tcp);
        assert_eq!(decoded.timeout_ms, 3_000);
        assert_eq!(decoded.reflector_endpoint_ipv4s.len(), 1);

        let tcp_listener: url::Url = "tcp://198.51.100.2:11010".parse().unwrap();
        let response = ReflectProbeResponse {
            nonce: vec![3u8; 16],
            udp_listeners: Vec::new(),
            interface_ipv4s: Vec::new(),
            observed: Some("203.0.113.9:5555".parse::<SocketAddr>().unwrap().into()),
            udp_probe_degraded: false,
            unstable_reason: String::new(),
            tcp_listeners: vec![tcp_listener.clone().into()],
        };
        let decoded =
            ReflectProbeResponse::decode(response.encode_to_vec().as_slice()).unwrap();
        assert_eq!(
            decoded
                .tcp_listeners
                .into_iter()
                .map(url::Url::from)
                .collect::<Vec<_>>(),
            vec![tcp_listener]
        );
        assert!(decoded.udp_listeners.is_empty());

        // Messages from peers that predate TCP observation decode with the
        // new fields at their defaults.
        let legacy_request = ReflectProbeRequest {
            nonce: vec![3u8; 16],
            timeout_ms: 3_000,
            reflector_endpoint_ipv4s: Vec::new(),
            observe_tcp: false,
        };
        let decoded =
            ReflectProbeRequest::decode(legacy_request.encode_to_vec().as_slice()).unwrap();
        assert!(!decoded.observe_tcp);
        let legacy_response = ReflectProbeResponse {
            nonce: vec![3u8; 16],
            udp_listeners: Vec::new(),
            interface_ipv4s: Vec::new(),
            observed: None,
            udp_probe_degraded: false,
            unstable_reason: String::new(),
            tcp_listeners: Vec::new(),
        };
        let decoded =
            ReflectProbeResponse::decode(legacy_response.encode_to_vec().as_slice()).unwrap();
        assert!(decoded.tcp_listeners.is_empty());
    }
}
