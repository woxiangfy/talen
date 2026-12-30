use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::Context;
use crossbeam_utils::atomic::AtomicCell;
use quanta::Instant;
use rand::{RngExt, seq::SliceRandom as _};
use tokio::{
    sync::{Mutex, RwLock, RwLockReadGuard},
    task::JoinSet,
};
use tokio_util::task::AbortOnDropHandle;

use crate::{
    connectivity::{hole_punch::port_mapping::UdpPortMappingLease, stun::StunInfoProvider},
    packet::{HOLE_PUNCH_PACKET_BODY_LEN, new_hole_punch_packet},
    socket::{
        ListenerConnectionCounter,
        udp::{DirectAttemptId, VirtualUdpSocket},
    },
};

use crate::connectivity::hole_punch::responder_guard::ResponderGuard;

use super::{
    ExchangeDirectCandidates, ExchangeDirectCandidatesResult, MAX_PUBLIC_UDP_HOLE_PUNCH_LISTENERS,
    ReflectProbe, ReflectProbeFailureReport, ReflectProbeResult, ReusableUdpPunchListener,
    SelectPunchListener, SelectPunchListenerResponse, SendPunchPacketBothEasySym,
    SendPunchPacketBothEasySymResponse, SendPunchPacketCone, SendPunchPacketEasySym,
    SendPunchPacketHardSym, SendPunchPacketHardSymResponse, UdpHolePunchInbound,
    UdpHolePunchRuntime, UdpHolePunchSignalError, UdpHolePunchTransportSink, UdpPunchListener,
    UdpSocketArray, UdpSymPunchLock, can_reuse_port_mapping_listener, can_reuse_public_listener,
    direct::{
        DirectCheckMode, filter_virtual_host_candidates, run_direct_attempt_with_guard,
        sanitize_direct_candidates,
    },
    select_reusable_port_mapping_listener_idx, select_reusable_public_listener_idx,
    should_create_public_listener, should_retry_public_listener_selection,
};

const MAX_K1_FOR_RANDOM_HARD_SYM: u32 = 180;
const MAX_CONE_PACKET_COUNT_PER_BATCH: u32 = 4;
const MAX_CONE_PACKET_BATCH_COUNT: u32 = 8;
const MAX_CONE_PACKET_INTERVAL_MS: u32 = 1000;
const MAX_PUNCH_PUBLIC_IPS: usize = 8;
const MAX_EASY_SYM_PORT_SPAN: u32 = 128;
const MAX_BOTH_EASY_SYM_SOCKET_COUNT: u32 = 64;
// Selection precedes local socket/STUN preparation. Match the listener's
// selection lifetime so abandoned preparations expire without per-RPC tasks.
const PREPARED_CONE_PUNCH_TIMEOUT: Duration = Duration::from_secs(30);
/// Upper bound on preparing local candidates inside the `ExchangeDirectCandidates`
/// RPC handler so the reply stays comfortably within the client's RPC timeout
/// (`DIRECT_EXCHANGE_RPC_TIMEOUT_MS` = 5s).
const DIRECT_PREPARE_RPC_BUDGET: Duration = Duration::from_secs(3);

pub struct SelectedUdpPunchListener<S> {
    /// Kept for listener-selection side effects and tests; production callers
    /// only consume `mapped_addr`.
    #[allow(dead_code)]
    pub socket: Arc<S>,
    pub mapped_addr: SocketAddr,
}

pub struct UdpHolePunchServer<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    sym_punch_lock: UdpSymPunchLock,
    common: Arc<UdpHolePunchServerCommon<R, T>>,
    both_easy_sym_server: UdpBothEasySymPunchServer<R, T>,
    shuffled_port_vec: Arc<Vec<u16>>,
    admission: RwLock<()>,
    stopping: AtomicBool,
    responder_guard: Arc<ResponderGuard>,
}

impl<R, T> UdpHolePunchServer<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    pub(super) fn runtime(&self) -> &Arc<R> {
        &self.common.runtime
    }

    pub fn new(
        runtime: Arc<R>,
        stun: Arc<dyn StunInfoProvider>,
        transport_sink: Arc<T>,
        sym_punch_lock: UdpSymPunchLock,
    ) -> Self {
        let common = Arc::new(UdpHolePunchServerCommon::new(
            runtime.clone(),
            stun.clone(),
            transport_sink.clone(),
        ));
        let both_easy_sym_common =
            Arc::new(UdpHolePunchServerCommon::new(runtime, stun, transport_sink));
        let both_easy_sym_server = UdpBothEasySymPunchServer::new(both_easy_sym_common);
        let mut shuffled_port_vec: Vec<u16> = (1..=65535).collect();
        shuffled_port_vec.shuffle(&mut rand::rng());

        Self {
            sym_punch_lock,
            common,
            both_easy_sym_server,
            shuffled_port_vec: Arc::new(shuffled_port_vec),
            admission: RwLock::new(()),
            stopping: AtomicBool::new(true),
            responder_guard: Arc::new(ResponderGuard::new(std::time::Instant::now())),
        }
    }

    pub async fn start(&self) {
        let _admission = self.admission.write().await;
        if !self.stopping.load(Ordering::Acquire) {
            return;
        }
        self.stop_inner().await;
        self.common.start().await;
        self.both_easy_sym_server.common.start().await;
        self.stopping.store(false, Ordering::Release);
    }

    pub fn begin_stop(&self) {
        self.stopping.store(true, Ordering::Release);
    }

    pub async fn stop(&self) {
        self.begin_stop();
        let _admission = self.admission.write().await;
        self.stopping.store(true, Ordering::Release);
        self.stop_inner().await;
    }

    async fn stop_inner(&self) {
        self.both_easy_sym_server.stop().await;
        self.both_easy_sym_server.common.stop().await;
        self.common.stop().await;
    }

    async fn admit(&self) -> Result<RwLockReadGuard<'_, ()>, UdpHolePunchSignalError> {
        if self.stopping.load(Ordering::Acquire) {
            return Err(UdpHolePunchSignalError::Transport(
                "udp hole punch server is stopping".into(),
            ));
        }
        let guard = self.admission.read().await;
        if self.stopping.load(Ordering::Acquire) {
            return Err(UdpHolePunchSignalError::Transport(
                "udp hole punch server is stopping".into(),
            ));
        }
        Ok(guard)
    }

    fn busy_signal_error() -> UdpHolePunchSignalError {
        UdpHolePunchSignalError::RemoteRejected("sym punch lock is busy".into())
    }

    fn anyhow_to_signal_error(error: anyhow::Error) -> UdpHolePunchSignalError {
        UdpHolePunchSignalError::RemoteRejected(error.to_string())
    }

    fn require_inband_direct(&self) -> Result<(), UdpHolePunchSignalError> {
        if self.common.runtime.inband_direct_enabled() {
            Ok(())
        } else {
            Err(UdpHolePunchSignalError::RemoteRejected(
                "in-band direct disabled".into(),
            ))
        }
    }

    fn require_inband_direct_initiator(&self) -> Result<(), UdpHolePunchSignalError> {
        if self.common.runtime.initiates_inband_direct() {
            Ok(())
        } else {
            Err(UdpHolePunchSignalError::RemoteRejected(
                "legacy punch disabled for passive node".into(),
            ))
        }
    }

    async fn send_punch_packet_easy_sym_inner(
        &self,
        request: SendPunchPacketEasySym,
    ) -> anyhow::Result<()> {
        tracing::info!("send_punch_packet_easy_sym start");

        let listener = self
            .common
            .find_listener(&request.listener_mapped_addr)
            .await
            .ok_or(anyhow::anyhow!(
                "send_punch_packet_easy_sym failed to find listener"
            ))?;

        if request.public_ips.is_empty() {
            tracing::warn!("send_punch_packet_easy_sym got zero len public ip");
            anyhow::bail!("send_punch_packet_easy_sym got zero len public ip");
        }
        let public_ips = &request.public_ips[..request.public_ips.len().min(MAX_PUNCH_PUBLIC_IPS)];

        let base_port_num = request.base_port_num;
        anyhow::ensure!(
            (1..=u16::MAX as u32).contains(&base_port_num),
            "send_punch_packet_easy_sym invalid base port"
        );
        let max_port_num = request.max_port_num.clamp(1, MAX_EASY_SYM_PORT_SPAN);
        let port_start = if request.is_incremental {
            base_port_num.saturating_add(1)
        } else {
            base_port_num.saturating_sub(max_port_num).max(1)
        };
        let port_end = if request.is_incremental {
            base_port_num
                .saturating_add(max_port_num)
                .min(u16::MAX as u32)
        } else {
            base_port_num.saturating_sub(1)
        };

        if port_end < port_start {
            anyhow::bail!("send_punch_packet_easy_sym invalid port range");
        }

        let ports = (port_start..=port_end)
            .map(|port| port as u16)
            .collect::<Vec<_>>();
        tracing::debug!(
            ?ports,
            public_ips = ?public_ips,
            "send_punch_packet_easy_sym send to ports"
        );

        for _ in 0..2 {
            send_symmetric_hole_punch_packet(
                &ports,
                listener.clone(),
                request.transaction_id,
                public_ips,
                0,
                ports.len(),
            )
            .await
            .with_context(|| "failed to send symmetric hole punch packet")?;
        }

        Ok(())
    }

    async fn send_punch_packet_hard_sym_inner(
        &self,
        request: SendPunchPacketHardSym,
    ) -> anyhow::Result<SendPunchPacketHardSymResponse> {
        tracing::info!("try_punch_symmetric start");

        let listener = self
            .common
            .find_listener(&request.listener_mapped_addr)
            .await
            .ok_or(anyhow::anyhow!(
                "send_punch_packet_for_cone failed to find listener"
            ))?;

        if request.public_ips.is_empty() {
            tracing::warn!("try_punch_symmetric got zero len public ip");
            anyhow::bail!("try_punch_symmetric got zero len public ip");
        }
        let public_ips = &request.public_ips[..request.public_ips.len().min(MAX_PUNCH_PUBLIC_IPS)];

        let last_port_index = request.port_index as usize;
        let round = request.round.max(1);
        let mut max_k2: u32 = rand::rng().random_range(600..800);
        if round > 2 {
            max_k2 = (max_k2 * 2 / round).max(MAX_K1_FOR_RANDOM_HARD_SYM);
        }

        let mut next_port_index = 0;
        for _ in 0..2 {
            next_port_index = send_symmetric_hole_punch_packet(
                &self.shuffled_port_vec,
                listener.clone(),
                request.transaction_id,
                public_ips,
                last_port_index,
                max_k2 as usize,
            )
            .await
            .with_context(|| "failed to send symmetric hole punch packet randomly")?;
        }

        Ok(SendPunchPacketHardSymResponse {
            next_port_index: next_port_index as u32,
        })
    }
}

#[async_trait::async_trait]
impl<R, T> UdpHolePunchInbound for UdpHolePunchServer<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    async fn select_punch_listener(
        &self,
        request: SelectPunchListener,
    ) -> Result<SelectPunchListenerResponse, UdpHolePunchSignalError> {
        let _admission = self.admit().await?;
        self.require_inband_direct_initiator()?;
        let selected = self
            .common
            .select_listener(request.force_new, request.prefer_port_mapping)
            .await
            .ok_or_else(|| {
                UdpHolePunchSignalError::RemoteRejected("no listener available".into())
            })?;

        if let Some(transaction_id) = request.transaction_id {
            self.common
                .prepare_hole_punch(&selected.mapped_addr, transaction_id)
                .await
                .map_err(Self::anyhow_to_signal_error)?;
        }

        Ok(SelectPunchListenerResponse {
            listener_mapped_addr: selected.mapped_addr,
            transaction_id: request.transaction_id,
        })
    }

    async fn send_punch_packet_cone(
        &self,
        request: SendPunchPacketCone,
    ) -> Result<(), UdpHolePunchSignalError> {
        let _admission = self.admit().await?;
        self.require_inband_direct_initiator()?;
        let (listener, observer) = self
            .common
            .observe_hole_punch(&request.listener_mapped_addr, request.transaction_id)
            .await
            .map_err(Self::anyhow_to_signal_error)?;
        send_cone_hole_punch_packets(listener, &request, observer)
            .await
            .map_err(Self::anyhow_to_signal_error)
    }

    async fn send_punch_packet_hard_sym(
        &self,
        request: SendPunchPacketHardSym,
    ) -> Result<SendPunchPacketHardSymResponse, UdpHolePunchSignalError> {
        let _admission = self.admit().await?;
        self.require_inband_direct_initiator()?;
        let _locked = self
            .sym_punch_lock
            .try_lock()
            .map_err(|_| Self::busy_signal_error())?;
        self.send_punch_packet_hard_sym_inner(request)
            .await
            .map_err(Self::anyhow_to_signal_error)
    }

    async fn send_punch_packet_easy_sym(
        &self,
        request: SendPunchPacketEasySym,
    ) -> Result<(), UdpHolePunchSignalError> {
        let _admission = self.admit().await?;
        self.require_inband_direct_initiator()?;
        let _locked = self
            .sym_punch_lock
            .try_lock()
            .map_err(|_| Self::busy_signal_error())?;
        self.send_punch_packet_easy_sym_inner(request)
            .await
            .map_err(Self::anyhow_to_signal_error)
    }

    async fn send_punch_packet_both_easy_sym(
        &self,
        request: SendPunchPacketBothEasySym,
    ) -> Result<SendPunchPacketBothEasySymResponse, UdpHolePunchSignalError> {
        let _admission = self.admit().await?;
        self.require_inband_direct_initiator()?;
        let _locked = self
            .sym_punch_lock
            .try_lock()
            .map_err(|_| Self::busy_signal_error())?;
        self.both_easy_sym_server
            .send_punch_packet_both_easy_sym(request)
            .await
            .map_err(Self::anyhow_to_signal_error)
    }

    async fn reflect_probe(
        &self,
        owner: u32,
        request: ReflectProbe,
    ) -> Result<ReflectProbeResult, UdpHolePunchSignalError> {
        let _admission = self.admit().await?;
        if request.observe_tcp {
            // TCP observation shares the claim table type with UDP but uses
            // its own registry fed by the TCP listener classifier. A node
            // without TCP reflection service answers with no `tcp_listeners`
            // so the caller moves on to another reflector.
            let Some(registry) = self.common.runtime.tcp_inband_reflect_registry() else {
                return Ok(ReflectProbeResult::default());
            };
            if !registry.register(request.nonce, owner, request.timeout_ms) {
                return Err(UdpHolePunchSignalError::RemoteRejected(
                    "reflect probe rejected".into(),
                ));
            }
            self.common
                .runtime
                .record_reflect_endpoint_ipv4s(&request.reflector_endpoint_ipv4s);
            let (udp_listeners, interface_ipv4s) = self.common.runtime.local_reflect_addrs().await;
            let tcp_listeners = self.common.runtime.local_reflect_tcp_listeners().await;
            let observed = registry.lookup(&request.nonce, owner);
            return Ok(ReflectProbeResult {
                udp_listeners,
                tcp_listeners,
                interface_ipv4s,
                observed,
                udp_probe_degraded: false,
                degraded_reason: String::new(),
            });
        }
        let registry = self
            .common
            .runtime
            .inband_reflect_registry()
            .ok_or_else(|| {
                UdpHolePunchSignalError::RemoteRejected("in-band reflection disabled".into())
            })?;

        // Degraded declaration: callers reachable over RPC are told not to aim
        // UDP probes at this reflector until it re-proves reachability.
        let health = self.common.runtime.reflector_probe_health();
        if health.degraded {
            tracing::debug!(
                %owner,
                reason = %health.degraded_reason,
                "in-band reflector: probe request answered with degraded declaration"
            );
            return Ok(ReflectProbeResult {
                udp_probe_degraded: true,
                degraded_reason: health.degraded_reason,
                ..Default::default()
            });
        }

        // The claim is owned by the authenticated RPC caller; a nonce already
        // owned by someone else or a full table rejects the probe instead of
        // growing the table or hijacking the observation.
        if !registry.register(request.nonce, owner, request.timeout_ms) {
            return Err(UdpHolePunchSignalError::RemoteRejected(
                "reflect probe rejected".into(),
            ));
        }
        // Learn our own reachable IPv4s from the authenticated caller's dialed
        // endpoints before replying, so this and later replies advertise them
        // to callers that only reach this reflector indirectly (e.g. relays).
        self.common
            .runtime
            .record_reflect_endpoint_ipv4s(&request.reflector_endpoint_ipv4s);
        let (udp_listeners, interface_ipv4s) = self.common.runtime.local_reflect_addrs().await;
        let observed = registry.lookup(&request.nonce, owner);
        if observed.is_some() {
            let recovered = self.common.runtime.note_reflector_probe_success();
            if recovered.state_changed {
                tracing::info!(
                    %owner,
                    "in-band reflector: UDP probe observed again, clearing degraded state"
                );
            }
        }
        Ok(ReflectProbeResult {
            udp_listeners,
            tcp_listeners: Vec::new(),
            interface_ipv4s,
            observed,
            udp_probe_degraded: false,
            degraded_reason: String::new(),
        })
    }

    async fn report_reflect_probe_failure(
        &self,
        owner: u32,
        report: ReflectProbeFailureReport,
    ) -> Result<super::ReflectorHealthView, UdpHolePunchSignalError> {
        let _admission = self.admit().await?;
        let registry = self
            .common
            .runtime
            .inband_reflect_registry()
            .ok_or_else(|| {
                UdpHolePunchSignalError::RemoteRejected("in-band reflection disabled".into())
            })?;
        // A failure report only counts once against a live claim registered by
        // this caller that never observed any UDP probe. Forged/unknown nonces,
        // other peers' claims, observed claims and replays are ignored.
        if !registry.consume_unobserved_claim(&report.nonce, owner) {
            tracing::debug!(
                %owner,
                "in-band reflector: ignoring failure report without a matching unobserved claim"
            );
            return Ok(self.common.runtime.reflector_probe_health());
        }
        let reason = super::reflector_health::truncate_reason(&report.reason);
        let probed_targets = &report.probed_targets[..report
            .probed_targets
            .len()
            .min(super::reflector_health::MAX_REPORTED_PROBE_TARGETS)];
        let view = self.common.runtime.note_reflector_probe_failure(&reason);
        if view.warn_now {
            tracing::warn!(
                %owner,
                nonce = ?report.nonce,
                %reason,
                targets = ?probed_targets,
                failures_in_window = view.failures_in_window,
                degraded = view.degraded,
                "in-band reflector: caller reported UDP probe timeout (probe registered but never observed); reflector UDP listener may be unreachable"
            );
        }
        Ok(view)
    }

    async fn exchange_direct_candidates(
        &self,
        owner: u32,
        request: ExchangeDirectCandidates,
    ) -> Result<ExchangeDirectCandidatesResult, UdpHolePunchSignalError> {
        let _admission = self.admit().await?;
        self.require_inband_direct()?;
        if self.common.runtime.initiates_inband_direct()
            && self
                .common
                .runtime
                .local_peer_id()
                .is_some_and(|local_peer_id| owner >= local_peer_id)
        {
            return Err(UdpHolePunchSignalError::RemoteRejected(
                "peer is not the designated udp initiator".into(),
            ));
        }
        let runtime = self.common.runtime.clone();
        if runtime.has_direct_peer_connection(owner) {
            tracing::debug!(
                peer_id = owner,
                "in-band direct: peer already has a direct connection; skipping responder check"
            );
            return Err(UdpHolePunchSignalError::RemoteRejected(
                "peer already connected".into(),
            ));
        }
        let remote_candidates =
            filter_virtual_host_candidates(sanitize_direct_candidates(request.candidates), |ip| {
                runtime.is_virtual_network_ipv4(ip)
            });
        if remote_candidates.is_empty() {
            return Err(UdpHolePunchSignalError::RemoteRejected(
                "no usable direct candidates".into(),
            ));
        }
        let responder_guard = self.responder_guard.clone();
        let guard_enabled = !runtime.initiates_inband_direct();
        if guard_enabled {
            if let Err(reject) = responder_guard.try_accept(owner, std::time::Instant::now()) {
                tracing::debug!(
                    peer_id = owner,
                    reason = reject.reason(),
                    "in-band direct: responder request rejected before candidate preparation"
                );
                return Err(UdpHolePunchSignalError::RemoteRejected(
                    reject.reason().into(),
                ));
            }
        }
        // A responder request that already passed the guard and then fails
        // during candidate preparation (timed out / errored) is a terminal
        // failure for this peer, so it must enter the same cooldown as a failed
        // check; otherwise a broken peer can keep driving expensive
        // preparation up to the global bucket rate. Local control rejections
        // (`None` = no permit / policy disabled) intentionally do not.
        let note_prepare_failure = || {
            if guard_enabled {
                responder_guard.note_failure(owner, std::time::Instant::now());
            }
        };
        // This request supersedes any responder check still running for the
        // initiator (it is retrying with a new attempt). Stop the old check
        // before preparing candidates so it stops holding its candidate socket
        // and probe loop during preparation, matching the TCP responder path.
        let coordinator = runtime.direct_check_coordinator();
        if let Some(coordinator) = &coordinator {
            coordinator.abort_responder(owner);
        }
        let local = DirectAttemptId::random();
        let setup = tokio::time::timeout(
            DIRECT_PREPARE_RPC_BUDGET,
            runtime.prepare_direct_check(local),
        )
        .await
        .map_err(|_| {
            tracing::debug!(
                peer_id = owner,
                budget_ms = DIRECT_PREPARE_RPC_BUDGET.as_millis() as u64,
                "in-band direct: preparing responder candidates exceeded RPC budget"
            );
            note_prepare_failure();
            UdpHolePunchSignalError::Timeout
        })?
        .map_err(|error| {
            note_prepare_failure();
            Self::anyhow_to_signal_error(error)
        })?;
        let Some(setup) = setup else {
            return Err(UdpHolePunchSignalError::RemoteRejected(
                "in-band direct unavailable".into(),
            ));
        };
        // A superseded client attempt may have finished while we were preparing.
        if runtime.has_direct_peer_connection(owner) {
            setup.socket.finish();
            if guard_enabled {
                responder_guard.note_success(owner);
            }
            return Err(UdpHolePunchSignalError::RemoteRejected(
                "peer already connected".into(),
            ));
        }
        let socket = setup.socket;
        let candidates = sanitize_direct_candidates(setup.candidates);
        let transport_sink = self.common.transport_sink.clone();
        let runtime_for_guard = runtime.clone();
        let remote = request.local;
        let task_coordinator = coordinator.clone();
        let attempt_key = local.attempt_id;
        let check_guard = task_coordinator
            .as_ref()
            .map(|coordinator| coordinator.begin_check(owner));
        // Gate the spawned task until its responder registration is in place:
        // an instantly finishing check must observe itself as the registered
        // responder so its terminal state reaches the guard, and a superseded
        // attempt cannot race its replacement.
        let (start_tx, start_rx) = tokio::sync::oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            if start_rx.await.is_err() {
                return;
            }
            let result = run_direct_attempt_with_guard(
                local,
                remote,
                socket,
                remote_candidates,
                transport_sink,
                check_guard,
                DirectCheckMode::Accept,
            )
            .await;
            let still_current = match &task_coordinator {
                Some(coordinator) => coordinator.finish_responder(owner, attempt_key),
                None => true,
            };
            if guard_enabled && still_current {
                match &result {
                    Ok(true) => responder_guard.note_success(owner),
                    Ok(false) | Err(_) => {
                        if !runtime_for_guard.has_direct_peer_connection(owner) {
                            responder_guard.note_failure(owner, std::time::Instant::now());
                        }
                    }
                }
            }
            match result {
                Ok(true) => {
                    tracing::debug!(peer_id = owner, "in-band direct responder check succeeded");
                }
                Ok(false) => {
                    tracing::debug!(
                        peer_id = owner,
                        "in-band direct responder check ended without admission"
                    );
                }
                Err(error) => {
                    tracing::debug!(
                        ?error,
                        peer_id = owner,
                        "in-band direct responder check failed"
                    );
                }
            }
        });
        if let Some(coordinator) = coordinator {
            coordinator.register_responder(owner, attempt_key, handle.abort_handle());
        }
        let _ = start_tx.send(());
        Ok(ExchangeDirectCandidatesResult {
            remote: local,
            candidates,
        })
    }
}

type UdpPunchListenerRecords<S> = Arc<Mutex<Vec<Arc<UdpPunchListenerRecord<S>>>>>;

pub struct UdpHolePunchServerCommon<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    runtime: Arc<R>,
    stun: Arc<dyn StunInfoProvider>,
    transport_sink: Arc<T>,
    listeners: UdpPunchListenerRecords<R::Socket>,
    pending: UdpPunchListenerRecords<R::Socket>,
    retiring: UdpPunchListenerRecords<R::Socket>,
    cleanup_task: Mutex<Option<AbortOnDropHandle<()>>>,
}

impl<R, T> UdpHolePunchServerCommon<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    pub fn new(runtime: Arc<R>, stun: Arc<dyn StunInfoProvider>, transport_sink: Arc<T>) -> Self {
        let listeners = Arc::new(Mutex::new(Vec::new()));

        Self {
            runtime,
            stun,
            transport_sink,
            listeners,
            pending: Arc::new(Mutex::new(Vec::new())),
            retiring: Arc::new(Mutex::new(Vec::new())),
            cleanup_task: Mutex::new(None),
        }
    }

    pub async fn start(&self) {
        let mut task_slot = self.cleanup_task.lock().await;
        if task_slot.as_ref().is_some_and(|task| !task.is_finished()) {
            return;
        }
        let listeners = self.listeners.clone();
        let retiring = self.retiring.clone();
        task_slot.replace(AbortOnDropHandle::new(tokio::spawn(async move {
            loop {
                crate::foundation::time::sleep(Duration::from_secs(5)).await;
                {
                    let mut retiring = retiring.lock().await;
                    let mut listeners = listeners.lock().await;
                    let mut index = 0;
                    while index < listeners.len() {
                        let listener = &listeners[index];
                        listener.hole_punch_observers.expire_prepared();
                        let active = listener.last_active_time.load().elapsed().as_secs() < 40
                            || listener.last_select_time.load().elapsed().as_secs() < 30;
                        if active {
                            index += 1;
                        } else {
                            retiring.push(listeners.remove(index));
                        }
                    }
                }
                drain_retiring_listeners(retiring.as_ref()).await;
            }
        })));
    }

    pub async fn stop(&self) {
        let mut cleanup_task = self.cleanup_task.lock().await;
        if let Some(cleanup_task) = cleanup_task.as_mut() {
            cleanup_task.abort();
            let _ = cleanup_task.await;
        }
        cleanup_task.take();
        drop(cleanup_task);

        {
            let mut pending = self.pending.lock().await;
            let mut retiring = self.retiring.lock().await;
            let mut listeners = self.listeners.lock().await;
            retiring.extend(std::mem::take(&mut *pending));
            retiring.extend(std::mem::take(&mut *listeners));
        }
        drain_retiring_listeners(self.retiring.as_ref()).await;
    }

    pub async fn add_listener(&self, listener: UdpPunchListener<R::Socket>) {
        let mut listeners = self.listeners.lock().await;
        listeners.push(Arc::new(UdpPunchListenerRecord::new(
            listener,
            self.transport_sink.clone(),
        )));
    }

    async fn track_pending_listener(
        &self,
        listener: UdpPunchListener<R::Socket>,
    ) -> Arc<UdpPunchListenerRecord<R::Socket>> {
        let mut pending = self.pending.lock().await;
        let listener = Arc::new(UdpPunchListenerRecord::new(
            listener,
            self.transport_sink.clone(),
        ));
        pending.push(listener.clone());
        listener
    }

    async fn promote_pending_listener(&self, listener: Arc<UdpPunchListenerRecord<R::Socket>>) {
        let mut pending = self.pending.lock().await;
        let mut listeners = self.listeners.lock().await;
        if let Some(index) = pending
            .iter()
            .position(|candidate| Arc::ptr_eq(candidate, &listener))
        {
            pending.remove(index);
            listeners.push(listener);
        }
    }

    async fn retire_pending_listener(&self, listener: Arc<UdpPunchListenerRecord<R::Socket>>) {
        let mut pending = self.pending.lock().await;
        let mut retiring = self.retiring.lock().await;
        if let Some(index) = pending
            .iter()
            .position(|candidate| Arc::ptr_eq(candidate, &listener))
        {
            retiring.push(pending.remove(index));
        }
    }

    pub async fn find_listener(&self, addr: &SocketAddr) -> Option<Arc<R::Socket>> {
        let listeners = self.listeners.lock().await;

        let listener = listeners
            .iter()
            .find(|listener| listener.mapped_addr == *addr && listener.running.load())?;

        Some(listener.get_socket())
    }

    async fn prepare_hole_punch(
        &self,
        addr: &SocketAddr,
        transaction_id: u32,
    ) -> anyhow::Result<()> {
        let listeners = self.listeners.lock().await;
        let listener = listeners
            .iter()
            .find(|listener| listener.mapped_addr == *addr && listener.running.load())
            .ok_or_else(|| anyhow::anyhow!("failed to find hole-punch listener"))?;
        listener
            .hole_punch_observers
            .prepare(transaction_id, PREPARED_CONE_PUNCH_TIMEOUT)?;
        Ok(())
    }

    async fn observe_hole_punch(
        &self,
        addr: &SocketAddr,
        transaction_id: u32,
    ) -> anyhow::Result<(Arc<R::Socket>, crate::socket::udp::UdpHolePunchObserver)> {
        let listeners = self.listeners.lock().await;
        let listener = listeners
            .iter()
            .find(|listener| listener.mapped_addr == *addr && listener.running.load())
            .ok_or_else(|| anyhow::anyhow!("send_punch_packet_for_cone failed to find listener"))?;
        let observer = listener.hole_punch_observers.observe(transaction_id)?;
        Ok((listener.get_socket(), observer))
    }

    pub async fn select_listener(
        &self,
        force_new_listener: bool,
        prefer_port_mapping: bool,
    ) -> Option<SelectedUdpPunchListener<R::Socket>> {
        // A legacy client always asks for port mapping; when this node has
        // port mapping disabled no listener can ever get a lease. Honoring the
        // hint would create a brand-new socket (and NAT mapping port) on every
        // request, so treat it as a no-op and reuse a stable public listener.
        let prefer_port_mapping = prefer_port_mapping && self.runtime.udp_port_mapping_active();
        let mut force_new_listener = force_new_listener;

        loop {
            let (listener_count, has_reusable_listener, has_port_mapping_listener) = {
                let listeners = self.listeners.lock().await;
                let states = listener_reuse_states(listeners.as_slice());
                (
                    states.len(),
                    states.iter().any(can_reuse_public_listener),
                    states.iter().any(can_reuse_port_mapping_listener),
                )
            };
            let should_create = should_create_public_listener(
                listener_count,
                has_reusable_listener,
                has_port_mapping_listener,
                force_new_listener,
                prefer_port_mapping,
            );

            if should_create {
                tracing::debug!(
                    max_listeners = MAX_PUBLIC_UDP_HOLE_PUNCH_LISTENERS,
                    "creating udp hole punching listener"
                );
                match self.runtime.create_listener(prefer_port_mapping).await {
                    Ok(listener) => self.add_listener(listener).await,
                    Err(err) => {
                        tracing::warn!(?err, "failed to create udp hole punching listener");
                    }
                }
            }

            let mut listeners = self.listeners.lock().await;
            let listener_count = listeners.len();
            let states = listener_reuse_states(listeners.as_slice());
            let listener_idx = if prefer_port_mapping {
                select_reusable_port_mapping_listener_idx(&states)
                    .or_else(|| {
                        if should_create && states.last().is_some_and(can_reuse_public_listener) {
                            Some(states.len() - 1)
                        } else {
                            None
                        }
                    })
                    .or_else(|| select_reusable_public_listener_idx(&states))
            } else if should_create {
                listeners.len().checked_sub(1)
            } else {
                select_reusable_public_listener_idx(&states)
            };

            let Some(listener_idx) = listener_idx else {
                tracing::warn!(
                    ?force_new_listener,
                    ?prefer_port_mapping,
                    listener_count,
                    max_listeners = MAX_PUBLIC_UDP_HOLE_PUNCH_LISTENERS,
                    "no available udp hole punching listener with mapped address"
                );
                if should_retry_public_listener_selection(
                    force_new_listener,
                    listener_count,
                    prefer_port_mapping,
                    has_port_mapping_listener,
                ) {
                    force_new_listener = true;
                    continue;
                }
                return None;
            };

            let listener = &mut listeners[listener_idx];
            if !can_reuse_public_listener(&listener.reuse_state()) {
                tracing::warn!(
                    ?force_new_listener,
                    ?prefer_port_mapping,
                    listener_count,
                    max_listeners = MAX_PUBLIC_UDP_HOLE_PUNCH_LISTENERS,
                    "selected udp hole punching listener is not reusable"
                );
                return None;
            }

            return Some(SelectedUdpPunchListener {
                socket: listener.get_socket(),
                mapped_addr: listener.mapped_addr,
            });
        }
    }
}

struct UdpPunchListenerRecord<S> {
    socket: Arc<S>,
    hole_punch_observers: crate::socket::udp::UdpHolePunchObserverRegistry,
    tasks: Mutex<JoinSet<()>>,
    connection_tasks: Arc<Mutex<JoinSet<()>>>,
    running: Arc<AtomicCell<bool>>,
    mapped_addr: SocketAddr,
    has_port_mapping_lease: bool,
    _port_mapping_lease: Option<Box<dyn UdpPortMappingLease>>,
    conn_counter: Arc<dyn ListenerConnectionCounter>,

    _listen_time: Instant,
    last_select_time: AtomicCell<Instant>,
    last_active_time: Arc<AtomicCell<Instant>>,
}

impl<S> UdpPunchListenerRecord<S>
where
    S: VirtualUdpSocket + 'static,
{
    fn new<T>(listener: UdpPunchListener<S>, transport_sink: Arc<T>) -> Self
    where
        T: UdpHolePunchTransportSink + 'static,
    {
        let UdpPunchListener {
            socket,
            hole_punch_observers,
            mapped_addr,
            conn_counter,
            mut acceptor,
            port_mapping_lease,
        } = listener;

        let running = Arc::new(AtomicCell::new(true));
        let running_clone = running.clone();
        let mut tasks = JoinSet::new();
        let connection_tasks = Arc::new(Mutex::new(JoinSet::new()));
        let accept_connection_tasks = connection_tasks.clone();

        tasks.spawn(async move {
            while let Ok(socket) = acceptor.accept().await {
                tracing::info!(?socket, "udp hole punching listener got peer connection");
                let (connected, requested_url) = socket.into_connected();
                let transport_sink = transport_sink.clone();
                let mut connection_tasks = accept_connection_tasks.lock().await;
                while connection_tasks.try_join_next().is_some() {}
                connection_tasks.spawn(async move {
                    if let Err(err) = transport_sink
                        .add_server_transport(connected, requested_url)
                        .await
                    {
                        tracing::error!(
                            ?err,
                            "failed to upgrade or add server UDP hole-punch transport"
                        );
                    }
                });
            }

            running_clone.store(false);
        });

        let last_active_time = Arc::new(AtomicCell::new(Instant::now()));
        let conn_counter_clone = conn_counter.clone();
        let last_active_time_clone = last_active_time.clone();
        tasks.spawn(async move {
            loop {
                crate::foundation::time::sleep(Duration::from_secs(5)).await;
                if conn_counter_clone.get().unwrap_or(0) != 0 {
                    last_active_time_clone.store(Instant::now());
                }
            }
        });

        tracing::info!(?mapped_addr, "udp hole punching listener started");

        Self {
            socket,
            hole_punch_observers,
            tasks: Mutex::new(tasks),
            connection_tasks,
            running,
            mapped_addr,
            has_port_mapping_lease: port_mapping_lease.is_some(),
            _port_mapping_lease: port_mapping_lease,
            conn_counter,

            _listen_time: Instant::now(),
            last_select_time: AtomicCell::new(Instant::now()),
            last_active_time,
        }
    }

    fn get_socket(&self) -> Arc<S> {
        self.last_select_time.store(Instant::now());
        self.socket.clone()
    }

    fn conn_count(&self) -> usize {
        self.conn_counter.get().unwrap_or(0) as usize
    }

    fn reuse_state(&self) -> ReusableUdpPunchListener {
        ReusableUdpPunchListener {
            running: self.running.load(),
            mapped_addr: self.mapped_addr,
            has_port_mapping_lease: self.has_port_mapping_lease,
            last_active_time: self.last_active_time.load(),
        }
    }

    async fn stop(&self) {
        let mut tasks = self.tasks.lock().await;
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        drop(tasks);

        let mut connection_tasks = self.connection_tasks.lock().await;
        connection_tasks.abort_all();
        while connection_tasks.join_next().await.is_some() {}
        self.running.store(false);
    }
}

async fn drain_retiring_listeners<S>(retiring: &Mutex<Vec<Arc<UdpPunchListenerRecord<S>>>>)
where
    S: VirtualUdpSocket + 'static,
{
    loop {
        let listener = retiring.lock().await.first().cloned();
        let Some(listener) = listener else {
            return;
        };
        listener.stop().await;
        let mut retiring = retiring.lock().await;
        if let Some(index) = retiring
            .iter()
            .position(|candidate| Arc::ptr_eq(candidate, &listener))
        {
            retiring.remove(index);
        }
    }
}

fn listener_reuse_states<S>(
    listeners: &[Arc<UdpPunchListenerRecord<S>>],
) -> Vec<ReusableUdpPunchListener>
where
    S: VirtualUdpSocket + 'static,
{
    listeners
        .iter()
        .map(|listener| listener.reuse_state())
        .collect()
}

pub async fn send_cone_hole_punch_packets<S>(
    udp: Arc<S>,
    request: &SendPunchPacketCone,
    mut observer: crate::socket::udp::UdpHolePunchObserver,
) -> anyhow::Result<()>
where
    S: VirtualUdpSocket + 'static,
{
    let dest_ip = request.dest_addr.ip();
    if dest_ip.is_unspecified() || dest_ip.is_multicast() {
        anyhow::bail!(
            "send_punch_packet_for_cone dest_ip is malformed: {:?}",
            request
        );
    }

    let packet_count_per_batch = request
        .packet_count_per_batch
        .min(MAX_CONE_PACKET_COUNT_PER_BATCH);
    let packet_batch_count = request.packet_batch_count.min(MAX_CONE_PACKET_BATCH_COUNT);
    let packet_interval_ms = request.packet_interval_ms.min(MAX_CONE_PACKET_INTERVAL_MS);

    let udp = udp.as_ref();
    let send_batch = |dest_addr| async move {
        for _ in 0..packet_count_per_batch {
            let udp_packet =
                new_hole_punch_packet(request.transaction_id, HOLE_PUNCH_PACKET_BODY_LEN);
            if let Err(err) = udp.send_to(&udp_packet.into_bytes(), dest_addr).await {
                tracing::error!(
                    ?err,
                    ?dest_addr,
                    "failed to send hole punch packet to dest addr"
                );
            }
        }
    };
    let mut observed_addr = observer.source_addr();
    tracing::info!(
        ?request,
        packet_batch_count,
        "sending hole punching packets"
    );
    for _ in 0..packet_batch_count {
        send_batch(request.dest_addr).await;
        if let Some(addr) = observed_addr.filter(|addr| *addr != request.dest_addr) {
            send_batch(addr).await;
        }
        let interval =
            crate::foundation::time::sleep(Duration::from_millis(packet_interval_ms as u64));
        tokio::pin!(interval);
        if observed_addr.is_none() {
            tokio::select! {
                _ = &mut interval => {}
                addr = observer.wait_for_source_addr() => {
                    let addr = addr?;
                    observed_addr = Some(addr);
                    if addr != request.dest_addr {
                        send_batch(addr).await;
                    }
                    interval.await;
                }
            }
        } else {
            interval.await;
        }
    }

    Ok(())
}

#[tracing::instrument(err, ret(level = tracing::Level::DEBUG), skip(ports, udp))]
pub async fn send_symmetric_hole_punch_packet<S>(
    ports: &[u16],
    udp: Arc<S>,
    transaction_id: u32,
    public_ips: &[Ipv4Addr],
    port_start_idx: usize,
    max_packets: usize,
) -> anyhow::Result<usize>
where
    S: VirtualUdpSocket + 'static,
{
    tracing::debug!("sending hard symmetric hole punching packet");
    let mut sent_packets = 0;
    let mut cur_port_idx = port_start_idx;
    while sent_packets < max_packets {
        let port = ports[cur_port_idx % ports.len()];
        for pub_ip in public_ips {
            let addr = SocketAddr::V4(SocketAddrV4::new(*pub_ip, port));
            for _ in 0..3 {
                let packet = new_hole_punch_packet(transaction_id, HOLE_PUNCH_PACKET_BODY_LEN);
                udp.send_to(&packet.into_bytes(), addr).await?;
            }
            sent_packets += 1;
        }
        cur_port_idx = cur_port_idx.wrapping_add(1);
        crate::foundation::time::sleep(Duration::from_millis(1)).await;
    }
    Ok(cur_port_idx % ports.len())
}

pub struct UdpBothEasySymPunchServer<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    common: Arc<UdpHolePunchServerCommon<R, T>>,
    task: Mutex<Option<AbortOnDropHandle<()>>>,
}

impl<R, T> UdpBothEasySymPunchServer<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    pub fn new(common: Arc<UdpHolePunchServerCommon<R, T>>) -> Self {
        Self {
            common,
            task: Mutex::new(None),
        }
    }

    pub async fn stop(&self) {
        let mut task = self.task.lock().await;
        if let Some(task) = task.as_mut() {
            task.abort();
            let _ = task.await;
        }
        task.take();
    }

    #[tracing::instrument(skip(self), ret, err)]
    pub async fn send_punch_packet_both_easy_sym(
        &self,
        request: SendPunchPacketBothEasySym,
    ) -> anyhow::Result<SendPunchPacketBothEasySymResponse> {
        tracing::info!("send_punch_packet_both_easy_sym start");
        let busy_resp = Ok(SendPunchPacketBothEasySymResponse {
            is_busy: true,
            base_mapped_addr: None,
        });
        let Ok(mut locked_task) = self.task.try_lock() else {
            return busy_resp;
        };
        if locked_task.is_some() && !locked_task.as_ref().unwrap().is_finished() {
            return busy_resp;
        }

        let cur_mapped_addr = self
            .common
            .stun
            .get_udp_port_mapping(0)
            .await
            .with_context(|| "failed to get udp port mapping")?;

        tracing::info!("send_punch_packet_hard_sym start");
        let socket_count = request
            .udp_socket_count
            .clamp(1, MAX_BOTH_EASY_SYM_SOCKET_COUNT) as usize;
        let transaction_id = request.transaction_id;

        let udp_array = UdpSocketArray::new_with_context(
            socket_count,
            self.common.runtime.clone(),
            self.common.runtime.socket_context(),
        );
        udp_array.start().await?;
        udp_array.add_intreast_tid(transaction_id);

        let punch_packet =
            new_hole_punch_packet(transaction_id, HOLE_PUNCH_PACKET_BODY_LEN).into_bytes();
        let common = self.common.clone();

        let task = tokio::spawn(async move {
            let mut listeners = Vec::new();
            let mut punched = Vec::new();
            let start_time = Instant::now();
            let wait_time_ms = request.wait_time_ms.min(8000);
            while start_time.elapsed() < Duration::from_millis(wait_time_ms as u64) {
                if let Err(e) = udp_array
                    .send_with_all(
                        &punch_packet,
                        SocketAddr::V4(SocketAddrV4::new(
                            request.public_ip,
                            request.dst_port_num.min(u16::MAX as u32) as u16,
                        )),
                    )
                    .await
                {
                    tracing::error!(?e, "failed to send hole punch packet");
                    break;
                }

                crate::foundation::time::sleep(Duration::from_millis(100)).await;

                if let Some(s) = udp_array.try_fetch_punched_socket(transaction_id) {
                    tracing::info!(?s, ?transaction_id, "got punched socket in both easy sym");
                    let Some(port) = s.socket.local_addr().ok().map(|addr| addr.port()) else {
                        tracing::warn!("failed to get local addr from punched socket");
                        continue;
                    };
                    let remote_addr = s.remote_addr;
                    drop(s);

                    let listener = match common.runtime.create_port_bound_listener(port).await {
                        Ok(listener) => listener,
                        Err(e) => {
                            tracing::warn!(?e, "failed to create listener");
                            continue;
                        }
                    };
                    let socket = listener.socket.clone();
                    let record = common.track_pending_listener(listener).await;
                    punched.push((socket, remote_addr));
                    listeners.push(record);
                }

                for listener in &listeners {
                    if listener.conn_count() > 0 {
                        tracing::info!(?listener.mapped_addr, "got punched listener");
                        break;
                    }
                }

                if !punched.is_empty() {
                    tracing::debug!(
                        punched_count = punched.len(),
                        "got punched socket and keep sending punch packet"
                    );
                }

                for p in &punched {
                    let (socket, remote_addr) = p;
                    let send_remote_ret = socket.send_to(&punch_packet, *remote_addr).await;
                    tracing::debug!(
                        ?send_remote_ret,
                        ?remote_addr,
                        "send hole punch packet to punched remote"
                    );
                }
            }

            for listener in listeners {
                if listener.conn_count() > 0 {
                    common.promote_pending_listener(listener).await;
                } else {
                    common.retire_pending_listener(listener).await;
                }
            }
            drain_retiring_listeners(common.retiring.as_ref()).await;
        });

        *locked_task = Some(AbortOnDropHandle::new(task));
        Ok(SendPunchPacketBothEasySymResponse {
            is_busy: false,
            base_mapped_addr: Some(cur_mapped_addr),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        io,
        sync::{
            Mutex as StdMutex,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use async_trait::async_trait;
    use tokio::sync::watch;

    use super::*;
    use crate::{
        connectivity::hole_punch::udp::{
            DirectCandidate, DirectCandidateKind, DirectCheckSocket, LearnedReflectEndpointIpv4s,
            UdpPunchAcceptor, UdpPunchSocket, UdpResolvedPublicAddr,
        },
        proto::common::StunInfo,
        socket::udp::{InbandReflectRegistry, UdpBindOptions, UdpSession, UdpSessionKind},
    };

    struct MockSocket {
        local_addr: SocketAddr,
        sent: tokio::sync::Mutex<Vec<(Vec<u8>, SocketAddr)>>,
        fail_next_send: AtomicUsize,
        incoming: StdMutex<VecDeque<(Vec<u8>, SocketAddr)>>,
        incoming_notify: tokio::sync::Notify,
    }

    #[async_trait]
    impl VirtualUdpSocket for MockSocket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local_addr)
        }

        async fn send_to(&self, data: &[u8], _addr: SocketAddr) -> io::Result<usize> {
            if self.fail_next_send.load(Ordering::Relaxed) != 0 {
                self.fail_next_send.fetch_sub(1, Ordering::Relaxed);
                return Err(io::Error::other("mock send failure"));
            }
            self.sent.lock().await.push((data.to_vec(), _addr));
            Ok(data.len())
        }

        async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            loop {
                if let Some((data, addr)) = self.incoming.lock().unwrap().pop_front() {
                    let len = data.len().min(buf.len());
                    buf[..len].copy_from_slice(&data[..len]);
                    return Ok((len, addr));
                }
                self.incoming_notify.notified().await;
            }
        }
    }

    #[derive(Debug, Default)]
    struct MockCounter {
        count: AtomicCell<u32>,
    }

    impl ListenerConnectionCounter for MockCounter {
        fn get(&self) -> Option<u32> {
            Some(self.count.load())
        }
    }

    struct MockAcceptor {
        sockets: VecDeque<UdpPunchSocket>,
        _layer: Arc<crate::socket::udp::UdpSessionLayer<MockSocket>>,
    }

    #[async_trait]
    impl UdpPunchAcceptor for MockAcceptor {
        async fn accept(&mut self) -> anyhow::Result<UdpPunchSocket> {
            let Some(socket) = self.sockets.pop_front() else {
                return std::future::pending().await;
            };
            Ok(socket)
        }
    }

    struct MockRuntime {
        listeners: StdMutex<VecDeque<UdpPunchListener<MockSocket>>>,
        reflect: Option<Arc<InbandReflectRegistry>>,
        tcp_reflect: Option<Arc<InbandReflectRegistry>>,
        tcp_listeners: Vec<url::Url>,
        learned_reflect_ipv4s: LearnedReflectEndpointIpv4s,
        reflector_health:
            Option<Arc<crate::connectivity::hole_punch::udp::ReflectorProbeHealthState>>,
        port_mapping_active: bool,
    }

    impl MockRuntime {
        fn new(listeners: Vec<UdpPunchListener<MockSocket>>) -> Self {
            Self {
                listeners: StdMutex::new(listeners.into()),
                reflect: None,
                tcp_reflect: None,
                tcp_listeners: Vec::new(),
                learned_reflect_ipv4s: Default::default(),
                reflector_health: None,
                port_mapping_active: true,
            }
        }

        fn with_reflect(
            listeners: Vec<UdpPunchListener<MockSocket>>,
            registry: Arc<InbandReflectRegistry>,
        ) -> Self {
            Self {
                reflect: Some(registry),
                ..Self::new(listeners)
            }
        }

        fn with_tcp_reflect(
            listeners: Vec<UdpPunchListener<MockSocket>>,
            udp_registry: Arc<InbandReflectRegistry>,
            tcp_registry: Arc<InbandReflectRegistry>,
            tcp_listeners: Vec<url::Url>,
        ) -> Self {
            Self {
                reflect: Some(udp_registry),
                tcp_reflect: Some(tcp_registry),
                tcp_listeners,
                ..Self::new(listeners)
            }
        }

        fn with_reflect_health(
            listeners: Vec<UdpPunchListener<MockSocket>>,
            registry: Arc<InbandReflectRegistry>,
        ) -> Self {
            Self {
                reflect: Some(registry),
                reflector_health: Some(Arc::new(
                    crate::connectivity::hole_punch::udp::ReflectorProbeHealthState::new(),
                )),
                ..Self::new(listeners)
            }
        }

        fn with_port_mapping_active(mut self, active: bool) -> Self {
            self.port_mapping_active = active;
            self
        }
    }

    #[async_trait]
    impl UdpHolePunchRuntime for MockRuntime {
        type Socket = MockSocket;

        fn inband_reflect_registry(&self) -> Option<Arc<InbandReflectRegistry>> {
            self.reflect.clone()
        }

        fn tcp_inband_reflect_registry(&self) -> Option<Arc<InbandReflectRegistry>> {
            self.tcp_reflect.clone()
        }

        fn udp_port_mapping_active(&self) -> bool {
            self.port_mapping_active
        }

        async fn local_reflect_tcp_listeners(&self) -> Vec<url::Url> {
            self.tcp_listeners.clone()
        }

        async fn local_reflect_addrs(&self) -> (Vec<url::Url>, Vec<std::net::Ipv4Addr>) {
            if self.reflect.is_some() {
                let mut interface_ipv4s = self.learned_reflect_ipv4s.snapshot();
                interface_ipv4s.push(std::net::Ipv4Addr::new(198, 51, 100, 2));
                (
                    vec!["udp://198.51.100.2:11010".parse().unwrap()],
                    interface_ipv4s,
                )
            } else {
                (Vec::new(), Vec::new())
            }
        }

        fn record_reflect_endpoint_ipv4s(&self, ipv4s: &[std::net::Ipv4Addr]) {
            self.learned_reflect_ipv4s.record(ipv4s.iter().copied());
        }

        fn reflector_probe_health(
            &self,
        ) -> crate::connectivity::hole_punch::udp::ReflectorHealthView {
            match &self.reflector_health {
                Some(health) => health.view(std::time::Instant::now()),
                None => Default::default(),
            }
        }

        fn note_reflector_probe_failure(
            &self,
            reason: &str,
        ) -> crate::connectivity::hole_punch::udp::ReflectorHealthView {
            match &self.reflector_health {
                Some(health) => health.record_failure(std::time::Instant::now(), reason),
                None => Default::default(),
            }
        }

        fn note_reflector_probe_success(
            &self,
        ) -> crate::connectivity::hole_punch::udp::ReflectorHealthView {
            match &self.reflector_health {
                Some(health) => health.record_success(std::time::Instant::now()),
                None => Default::default(),
            }
        }

        async fn bind_udp(&self, _options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
            Ok(Arc::new(MockSocket {
                local_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
                sent: tokio::sync::Mutex::new(Vec::new()),
                fail_next_send: AtomicUsize::new(0),
                incoming: StdMutex::new(VecDeque::new()),
                incoming_notify: tokio::sync::Notify::new(),
            }))
        }

        async fn resolve_udp_public_addr(
            &self,
            socket: Arc<Self::Socket>,
        ) -> anyhow::Result<UdpResolvedPublicAddr> {
            Ok(UdpResolvedPublicAddr {
                mapped_addr: socket.local_addr()?,
                port_mapping_lease: None,
            })
        }

        async fn create_listener(
            &self,
            _prefer_port_mapping: bool,
        ) -> anyhow::Result<UdpPunchListener<Self::Socket>> {
            self.listeners
                .lock()
                .unwrap()
                .pop_front()
                .ok_or_else(|| anyhow::anyhow!("no listener"))
        }

        async fn create_port_bound_listener(
            &self,
            _port: u16,
        ) -> anyhow::Result<UdpPunchListener<Self::Socket>> {
            self.create_listener(false).await
        }

        async fn connect_with_socket(
            &self,
            socket: Arc<Self::Socket>,
            remote: SocketAddr,
        ) -> anyhow::Result<UdpPunchSocket> {
            let session =
                UdpSession::identity_standalone(socket, remote, UdpSessionKind::EasyTierMux)?;
            Ok(UdpPunchSocket::new(session, remote, ()))
        }
    }

    struct MockStunInfoProvider;

    #[async_trait]
    impl StunInfoProvider for MockStunInfoProvider {
        fn get_stun_info(&self) -> StunInfo {
            StunInfo::default()
        }

        async fn get_udp_port_mapping(&self, _port: u16) -> anyhow::Result<SocketAddr> {
            Ok(SocketAddr::from(([203, 0, 113, 1], 10000)))
        }

        async fn get_tcp_port_mapping(&self, _port: u16) -> anyhow::Result<SocketAddr> {
            unreachable!("TCP mapping is not used by UDP hole-punch tests")
        }

        fn update_stun_info(&self) {}
    }

    fn mock_stun() -> Arc<dyn StunInfoProvider> {
        Arc::new(MockStunInfoProvider)
    }

    #[derive(Default)]
    struct MockSink {
        server_tunnels: AtomicUsize,
    }

    #[async_trait]
    impl UdpHolePunchTransportSink for MockSink {
        async fn add_client_transport(
            &self,
            _connected: crate::connectivity::transport::ConnectedUdpSession,
            _requested_url: url::Url,
        ) -> anyhow::Result<()> {
            Ok(())
        }

        async fn add_server_transport(
            &self,
            _connected: crate::connectivity::transport::ConnectedUdpSession,
            _requested_url: url::Url,
        ) -> anyhow::Result<()> {
            self.server_tunnels.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    fn listener(port: u16, sockets: Vec<UdpPunchSocket>) -> UdpPunchListener<MockSocket> {
        let socket = Arc::new(MockSocket {
            local_addr: SocketAddr::from(([127, 0, 0, 1], port)),
            sent: tokio::sync::Mutex::new(Vec::new()),
            fail_next_send: AtomicUsize::new(0),
            incoming: StdMutex::new(VecDeque::new()),
            incoming_notify: tokio::sync::Notify::new(),
        });
        let layer = Arc::new(crate::socket::udp::UdpSessionLayer::new(socket.clone()));
        UdpPunchListener {
            socket,
            hole_punch_observers: layer.hole_punch_observers(),
            mapped_addr: SocketAddr::from(([203, 0, 113, 1], port)),
            conn_counter: Arc::new(MockCounter::default()),
            acceptor: Box::new(MockAcceptor {
                sockets: sockets.into(),
                _layer: layer,
            }),
            port_mapping_lease: None,
        }
    }

    #[tokio::test]
    async fn server_keeps_both_easy_sym_listener_pool_separate() {
        let runtime = Arc::new(MockRuntime::new(Vec::new()));
        let sink = Arc::new(MockSink::default());
        let server =
            UdpHolePunchServer::new(runtime, mock_stun(), sink, UdpSymPunchLock::default());

        assert!(!Arc::ptr_eq(
            &server.common,
            &server.both_easy_sym_server.common
        ));
    }

    #[test]
    fn server_constructor_is_cold() {
        let runtime = Arc::new(MockRuntime::new(Vec::new()));
        let sink = Arc::new(MockSink::default());

        let _server =
            UdpHolePunchServer::new(runtime, mock_stun(), sink, UdpSymPunchLock::default());
    }

    #[tokio::test]
    async fn common_lifecycle_joins_cleanup_and_listener_tasks() {
        let runtime = Arc::new(MockRuntime::new(vec![listener(10003, Vec::new())]));
        let sink = Arc::new(MockSink::default());
        let common = Arc::new(UdpHolePunchServerCommon::new(runtime, mock_stun(), sink));

        common.start().await;
        common.select_listener(false, false).await.unwrap();
        common.stop().await;

        assert!(common.cleanup_task.lock().await.is_none());
        assert!(common.listeners.lock().await.is_empty());
    }

    #[tokio::test]
    async fn select_listener_creates_and_finds_listener() {
        let runtime = Arc::new(MockRuntime::new(vec![listener(10000, Vec::new())]));
        let sink = Arc::new(MockSink::default());
        let common = UdpHolePunchServerCommon::new(runtime, mock_stun(), sink);

        let selected = common.select_listener(false, true).await.unwrap();

        assert_eq!(
            selected.mapped_addr,
            SocketAddr::from(([203, 0, 113, 1], 10000))
        );
        assert_eq!(
            selected.socket.local_addr().unwrap(),
            SocketAddr::from(([127, 0, 0, 1], 10000))
        );
        assert!(common.find_listener(&selected.mapped_addr).await.is_some());
    }

    #[tokio::test]
    async fn select_listener_reuses_listener_when_port_mapping_disabled() {
        let runtime = Arc::new(
            MockRuntime::new(vec![
                listener(10000, Vec::new()),
                listener(10001, Vec::new()),
            ])
            .with_port_mapping_active(false),
        );
        let sink = Arc::new(MockSink::default());
        let common = UdpHolePunchServerCommon::new(runtime.clone(), mock_stun(), sink);

        let first = common.select_listener(false, true).await.unwrap();
        let second = common.select_listener(false, true).await.unwrap();

        assert_eq!(
            first.mapped_addr,
            SocketAddr::from(([203, 0, 113, 1], 10000))
        );
        assert_eq!(second.mapped_addr, first.mapped_addr);
        // The second request must reuse the listener instead of burning a
        // fresh socket (and new NAT mapping port) for a lease that can never
        // exist while UDP port mapping is disabled.
        assert_eq!(runtime.listeners.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn accepted_tunnel_is_forwarded_to_sink() {
        let socket = Arc::new(MockSocket {
            local_addr: SocketAddr::from(([127, 0, 0, 1], 10001)),
            sent: tokio::sync::Mutex::new(Vec::new()),
            fail_next_send: AtomicUsize::new(0),
            incoming: StdMutex::new(VecDeque::new()),
            incoming_notify: tokio::sync::Notify::new(),
        });
        let remote_addr = SocketAddr::from(([127, 0, 0, 1], 20001));
        let session =
            UdpSession::identity_standalone(socket, remote_addr, UdpSessionKind::EasyTierMux)
                .unwrap();
        let punched_socket = UdpPunchSocket::new(session, remote_addr, ());
        let runtime = Arc::new(MockRuntime::new(vec![listener(
            10001,
            vec![punched_socket],
        )]));
        let sink = Arc::new(MockSink::default());
        let common = UdpHolePunchServerCommon::new(runtime, mock_stun(), sink.clone());

        common.select_listener(false, false).await.unwrap();

        for _ in 0..10 {
            if sink.server_tunnels.load(Ordering::Relaxed) == 1 {
                return;
            }
            tokio::task::yield_now().await;
        }

        assert_eq!(sink.server_tunnels.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn selected_listener_observes_first_packet_before_cone_rpc_arrives() {
        let runtime = Arc::new(MockRuntime::new(vec![listener(10002, Vec::new())]));
        let server = UdpHolePunchServer::new(
            runtime,
            mock_stun(),
            Arc::new(MockSink::default()),
            UdpSymPunchLock::default(),
        );
        server.start().await;
        let selected = server
            .select_punch_listener(SelectPunchListener {
                force_new: false,
                prefer_port_mapping: false,
                transaction_id: Some(0),
            })
            .await
            .unwrap();
        assert_eq!(selected.transaction_id, Some(0));
        let socket = server
            .common
            .find_listener(&selected.listener_mapped_addr)
            .await
            .unwrap();
        let source = SocketAddr::from(([198, 51, 100, 1], 33140));
        socket.incoming.lock().unwrap().push_back((
            new_hole_punch_packet(0, HOLE_PUNCH_PACKET_BODY_LEN)
                .into_bytes()
                .to_vec(),
            source,
        ));
        socket.incoming_notify.notify_one();
        tokio::time::timeout(Duration::from_secs(1), async {
            while !socket.incoming.lock().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let dest_addr = SocketAddr::from(([198, 51, 100, 1], 33105));
        server
            .send_punch_packet_cone(SendPunchPacketCone {
                listener_mapped_addr: selected.listener_mapped_addr,
                dest_addr,
                transaction_id: 0,
                packet_count_per_batch: 2,
                packet_batch_count: 1,
                packet_interval_ms: 0,
            })
            .await
            .unwrap();
        let sent = socket.sent.lock().await;
        assert_eq!(sent.len(), 4);
        assert_eq!(
            sent.iter().filter(|(_, addr)| *addr == dest_addr).count(),
            2
        );
        assert_eq!(sent.iter().filter(|(_, addr)| *addr == source).count(), 2);
        drop(sent);
        server.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn cleanup_expires_abandoned_listener_registration() {
        let runtime = Arc::new(MockRuntime::new(vec![listener(10002, Vec::new())]));
        let server = UdpHolePunchServer::new(
            runtime,
            mock_stun(),
            Arc::new(MockSink::default()),
            UdpSymPunchLock::default(),
        );
        server.start().await;
        let selected = server
            .select_punch_listener(SelectPunchListener {
                force_new: false,
                prefer_port_mapping: false,
                transaction_id: Some(9),
            })
            .await
            .unwrap();
        assert!(
            server
                .common
                .prepare_hole_punch(&selected.listener_mapped_addr, 9)
                .await
                .is_err()
        );
        // Let the existing periodic cleanup run as the paused clock advances.
        crate::foundation::time::sleep(PREPARED_CONE_PUNCH_TIMEOUT + Duration::from_secs(5)).await;
        server
            .common
            .prepare_hole_punch(&selected.listener_mapped_addr, 9)
            .await
            .unwrap();
        server.stop().await;
    }

    #[tokio::test]
    async fn cone_sender_adds_observed_source_during_last_batch_and_deduplicates() {
        let runtime = Arc::new(MockRuntime::new(vec![listener(10002, Vec::new())]));
        let server = UdpHolePunchServer::new(
            runtime,
            mock_stun(),
            Arc::new(MockSink::default()),
            UdpSymPunchLock::default(),
        );
        server.start().await;
        let selected = server
            .select_punch_listener(SelectPunchListener {
                force_new: false,
                prefer_port_mapping: false,
                transaction_id: None,
            })
            .await
            .unwrap();
        let socket = server
            .common
            .find_listener(&selected.listener_mapped_addr)
            .await
            .unwrap();
        let request = SendPunchPacketCone {
            listener_mapped_addr: selected.listener_mapped_addr,
            dest_addr: SocketAddr::from(([198, 51, 100, 1], 33105)),
            transaction_id: 9,
            packet_count_per_batch: 2,
            packet_batch_count: 1,
            packet_interval_ms: 100,
        };
        for observed_addr in [
            SocketAddr::from(([198, 51, 100, 1], 33140)),
            request.dest_addr,
        ] {
            socket.sent.lock().await.clear();
            let send = server.send_punch_packet_cone(request.clone());
            let observe = async {
                loop {
                    if socket.sent.lock().await.len() == 2 {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
                socket.incoming.lock().unwrap().push_back((
                    new_hole_punch_packet(request.transaction_id, HOLE_PUNCH_PACKET_BODY_LEN)
                        .into_bytes()
                        .to_vec(),
                    observed_addr,
                ));
                socket.incoming_notify.notify_one();
            };
            let (result, _) = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(send, observe)
            })
            .await
            .unwrap();
            result.unwrap();
            let sent = socket.sent.lock().await;
            let expected_count = if observed_addr == request.dest_addr {
                2
            } else {
                4
            };
            assert_eq!(sent.len(), expected_count);
            assert_eq!(
                sent.iter()
                    .filter(|(_, addr)| *addr == request.dest_addr)
                    .count(),
                2
            );
            for (packet, _) in sent.iter() {
                assert_eq!(
                    crate::packet::hole_punch_packet_tid(packet, HOLE_PUNCH_PACKET_BODY_LEN),
                    Some(request.transaction_id)
                );
            }
            if observed_addr != request.dest_addr {
                assert_eq!(
                    sent.iter()
                        .filter(|(_, addr)| *addr == observed_addr)
                        .count(),
                    2
                );
            }
        }
        let (_, observer) = server
            .common
            .observe_hole_punch(&request.listener_mapped_addr, request.transaction_id)
            .await
            .unwrap();
        assert_eq!(observer.source_addr(), None);
        drop(observer);
        server.stop().await;
    }

    #[tokio::test]
    async fn cancelling_cone_sender_unregisters_observed_source() {
        let socket = Arc::new(MockSocket {
            local_addr: SocketAddr::from(([127, 0, 0, 1], 10002)),
            sent: tokio::sync::Mutex::new(Vec::new()),
            fail_next_send: AtomicUsize::new(0),
            incoming: StdMutex::new(VecDeque::new()),
            incoming_notify: tokio::sync::Notify::new(),
        });
        let layer = crate::socket::udp::UdpSessionLayer::new(socket.clone());
        let request = SendPunchPacketCone {
            listener_mapped_addr: SocketAddr::from(([203, 0, 113, 1], 10002)),
            dest_addr: SocketAddr::from(([198, 51, 100, 1], 33105)),
            transaction_id: 9,
            packet_count_per_batch: 2,
            packet_batch_count: 5,
            packet_interval_ms: 400,
        };
        let observer = layer
            .hole_punch_observers()
            .observe(request.transaction_id)
            .unwrap();
        let send_socket = socket.clone();
        let task = tokio::spawn(async move {
            send_cone_hole_punch_packets(send_socket, &request, observer).await
        });
        while socket.sent.lock().await.is_empty() {
            tokio::task::yield_now().await;
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(
            layer
                .hole_punch_observers()
                .observe(9)
                .unwrap()
                .source_addr(),
            None
        );
    }

    #[tokio::test]
    async fn cone_packet_sender_keeps_old_batch_shape() {
        let socket = Arc::new(MockSocket {
            local_addr: SocketAddr::from(([127, 0, 0, 1], 10002)),
            sent: tokio::sync::Mutex::new(Vec::new()),
            fail_next_send: AtomicUsize::new(0),
            incoming: StdMutex::new(VecDeque::new()),
            incoming_notify: tokio::sync::Notify::new(),
        });
        let request = SendPunchPacketCone {
            listener_mapped_addr: SocketAddr::from(([203, 0, 113, 1], 10002)),
            dest_addr: SocketAddr::from(([198, 51, 100, 1], 20000)),
            transaction_id: 9,
            packet_count_per_batch: 2,
            packet_batch_count: 3,
            packet_interval_ms: 0,
        };

        let layer = crate::socket::udp::UdpSessionLayer::new(socket.clone());
        let observer = layer
            .hole_punch_observers()
            .observe(request.transaction_id)
            .unwrap();
        send_cone_hole_punch_packets(socket.clone(), &request, observer)
            .await
            .unwrap();

        let sent = socket.sent.lock().await;
        assert_eq!(sent.len(), 6);
        assert!(sent.iter().all(|(_, addr)| *addr == request.dest_addr));
    }

    #[tokio::test]
    async fn cone_packet_sender_rejects_malformed_dest_ip() {
        let socket = Arc::new(MockSocket {
            local_addr: SocketAddr::from(([127, 0, 0, 1], 10004)),
            sent: tokio::sync::Mutex::new(Vec::new()),
            fail_next_send: AtomicUsize::new(0),
            incoming: StdMutex::new(VecDeque::new()),
            incoming_notify: tokio::sync::Notify::new(),
        });
        let request = SendPunchPacketCone {
            listener_mapped_addr: SocketAddr::from(([203, 0, 113, 1], 10004)),
            dest_addr: SocketAddr::from(([0, 0, 0, 0], 20000)),
            transaction_id: 9,
            packet_count_per_batch: 2,
            packet_batch_count: 3,
            packet_interval_ms: 0,
        };

        let layer = crate::socket::udp::UdpSessionLayer::new(socket.clone());
        let observer = layer
            .hole_punch_observers()
            .observe(request.transaction_id)
            .unwrap();
        let err = send_cone_hole_punch_packets(socket.clone(), &request, observer)
            .await
            .unwrap_err();

        assert!(err.to_string().contains("dest_ip is malformed"));
        assert!(socket.sent.lock().await.is_empty());
    }

    #[tokio::test]
    async fn cone_packet_sender_continues_after_send_error() {
        let socket = Arc::new(MockSocket {
            local_addr: SocketAddr::from(([127, 0, 0, 1], 10005)),
            sent: tokio::sync::Mutex::new(Vec::new()),
            fail_next_send: AtomicUsize::new(1),
            incoming: StdMutex::new(VecDeque::new()),
            incoming_notify: tokio::sync::Notify::new(),
        });
        let request = SendPunchPacketCone {
            listener_mapped_addr: SocketAddr::from(([203, 0, 113, 1], 10005)),
            dest_addr: SocketAddr::from(([198, 51, 100, 1], 20000)),
            transaction_id: 9,
            packet_count_per_batch: 2,
            packet_batch_count: 1,
            packet_interval_ms: 0,
        };

        let layer = crate::socket::udp::UdpSessionLayer::new(socket.clone());
        let observer = layer
            .hole_punch_observers()
            .observe(request.transaction_id)
            .unwrap();
        send_cone_hole_punch_packets(socket.clone(), &request, observer)
            .await
            .unwrap();

        let sent = socket.sent.lock().await;
        assert_eq!(sent.len(), 1);
    }

    #[tokio::test]
    async fn predictable_sender_uses_valid_boundary_ports() {
        for (base_port_num, max_port_num, is_incremental, expected_ports) in [
            (10000, 4, true, vec![10001, 10002, 10003, 10004]),
            (10000, 4, false, vec![9996, 9997, 9998, 9999]),
            (65534, 50, true, vec![65535]),
            (2, 50, false, vec![1]),
            (65535, 50, true, vec![]),
            (1, 50, false, vec![]),
        ] {
            let public_ips = vec![Ipv4Addr::new(198, 51, 100, 1)];
            let listener = listener(10007, Vec::new());
            let socket = listener.socket.clone();
            let listener_mapped_addr = listener.mapped_addr;
            let server = UdpHolePunchServer::new(
                Arc::new(MockRuntime::new(vec![listener])),
                mock_stun(),
                Arc::new(MockSink::default()),
                UdpSymPunchLock::default(),
            );
            server.common.select_listener(false, false).await.unwrap();
            let result = server
                .send_punch_packet_easy_sym_inner(SendPunchPacketEasySym {
                    listener_mapped_addr,
                    public_ips: public_ips.clone(),
                    transaction_id: 9,
                    base_port_num,
                    max_port_num,
                    is_incremental,
                })
                .await;
            assert_eq!(result.is_ok(), !expected_ports.is_empty());
            let sent = socket.sent.lock().await;
            assert_eq!(sent.len(), expected_ports.len() * public_ips.len() * 3 * 2);
            for ip in &public_ips {
                for port in &expected_ports {
                    assert_eq!(
                        sent.iter()
                            .filter(|(_, addr)| *addr == SocketAddr::from((*ip, *port)))
                            .count(),
                        6
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn predictable_sender_keeps_packet_budget_with_multiple_public_ips() {
        let listener = listener(10007, Vec::new());
        let socket = listener.socket.clone();
        let listener_mapped_addr = listener.mapped_addr;
        let server = UdpHolePunchServer::new(
            Arc::new(MockRuntime::new(vec![listener])),
            mock_stun(),
            Arc::new(MockSink::default()),
            UdpSymPunchLock::default(),
        );
        server.common.select_listener(false, false).await.unwrap();
        let public_ips = vec![
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(198, 51, 100, 2),
        ];
        server
            .send_punch_packet_easy_sym_inner(SendPunchPacketEasySym {
                listener_mapped_addr,
                public_ips: public_ips.clone(),
                transaction_id: 9,
                base_port_num: 10000,
                max_port_num: 50,
                is_incremental: true,
            })
            .await
            .unwrap();

        let sent = socket.sent.lock().await;
        assert_eq!(sent.len(), 300);
        for ip in public_ips {
            assert!(sent.iter().any(|(_, addr)| addr.ip() == ip));
        }
    }

    #[tokio::test]
    async fn symmetric_packet_sender_returns_next_port_index() {
        let socket = Arc::new(MockSocket {
            local_addr: SocketAddr::from(([127, 0, 0, 1], 10003)),
            sent: tokio::sync::Mutex::new(Vec::new()),
            fail_next_send: AtomicUsize::new(0),
            incoming: StdMutex::new(VecDeque::new()),
            incoming_notify: tokio::sync::Notify::new(),
        });
        let next_idx = send_symmetric_hole_punch_packet(
            &[10, 11, 12],
            socket.clone(),
            9,
            &[Ipv4Addr::new(198, 51, 100, 1)],
            1,
            2,
        )
        .await
        .unwrap();

        assert_eq!(next_idx, 0);
        let sent = socket.sent.lock().await;
        assert_eq!(sent.len(), 6);
        assert_eq!(sent[0].1, SocketAddr::from(([198, 51, 100, 1], 11)));
        assert_eq!(sent[3].1, SocketAddr::from(([198, 51, 100, 1], 12)));
    }

    #[tokio::test]
    async fn symmetric_packet_sender_returns_send_error() {
        let socket = Arc::new(MockSocket {
            local_addr: SocketAddr::from(([127, 0, 0, 1], 10006)),
            sent: tokio::sync::Mutex::new(Vec::new()),
            fail_next_send: AtomicUsize::new(1),
            incoming: StdMutex::new(VecDeque::new()),
            incoming_notify: tokio::sync::Notify::new(),
        });

        let err = send_symmetric_hole_punch_packet(
            &[10],
            socket.clone(),
            9,
            &[Ipv4Addr::new(198, 51, 100, 1)],
            0,
            1,
        )
        .await
        .unwrap_err();

        assert!(err.to_string().contains("mock send failure"));
        assert!(socket.sent.lock().await.is_empty());
    }

    #[tokio::test]
    async fn both_easy_sym_server_reports_busy_while_task_running() {
        let runtime = Arc::new(MockRuntime::new(Vec::new()));
        let sink = Arc::new(MockSink::default());
        let common = Arc::new(UdpHolePunchServerCommon::new(runtime, mock_stun(), sink));
        let server = UdpBothEasySymPunchServer::new(common);
        let request = SendPunchPacketBothEasySym {
            udp_socket_count: 1,
            public_ip: Ipv4Addr::new(198, 51, 100, 1),
            transaction_id: 9,
            dst_port_num: 20000,
            wait_time_ms: 500,
        };

        let first_response = server
            .send_punch_packet_both_easy_sym(request.clone())
            .await
            .unwrap();
        assert!(!first_response.is_busy);
        assert_eq!(
            first_response.base_mapped_addr,
            Some(SocketAddr::from(([203, 0, 113, 1], 10000)))
        );

        let busy_response = server
            .send_punch_packet_both_easy_sym(request)
            .await
            .unwrap();
        assert!(busy_response.is_busy);
        assert!(busy_response.base_mapped_addr.is_none());
    }

    #[tokio::test]
    async fn reflect_probe_scopes_observation_to_the_owning_peer() {
        let registry = Arc::new(InbandReflectRegistry::new());
        let runtime = Arc::new(MockRuntime::with_reflect(Vec::new(), registry.clone()));
        let sink = Arc::new(MockSink::default());
        let server =
            UdpHolePunchServer::new(runtime, mock_stun(), sink, UdpSymPunchLock::default());
        server.start().await;
        let nonce = [5u8; 16];
        let request = ReflectProbe {
            nonce,
            timeout_ms: 800,
            reflector_endpoint_ipv4s: Vec::new(),
            observe_tcp: false,
        };

        let reply = UdpHolePunchInbound::reflect_probe(&server, 7, request.clone())
            .await
            .unwrap();
        assert_eq!(
            reply.udp_listeners,
            vec!["udp://198.51.100.2:11010".parse::<url::Url>().unwrap()]
        );
        assert_eq!(reply.interface_ipv4s, vec![Ipv4Addr::new(198, 51, 100, 2)]);
        assert!(reply.observed.is_none());

        let observed: SocketAddr = "203.0.113.9:5555".parse().unwrap();
        assert!(registry.record_probe(&nonce, observed));
        let polled = UdpHolePunchInbound::reflect_probe(&server, 7, request.clone())
            .await
            .unwrap();
        assert_eq!(polled.observed, Some(observed));

        // Another authenticated peer can neither take over nor read the claim.
        let rejected = UdpHolePunchInbound::reflect_probe(&server, 8, request).await;
        assert!(matches!(
            rejected,
            Err(UdpHolePunchSignalError::RemoteRejected(_))
        ));
        assert_eq!(registry.lookup(&nonce, 8), None);
        assert_eq!(registry.lookup(&nonce, 7), Some(observed));
    }

    #[tokio::test]
    async fn reflect_probe_is_rejected_without_a_registry() {
        let runtime = Arc::new(MockRuntime::new(Vec::new()));
        let sink = Arc::new(MockSink::default());
        let server =
            UdpHolePunchServer::new(runtime, mock_stun(), sink, UdpSymPunchLock::default());
        server.start().await;

        let result = UdpHolePunchInbound::reflect_probe(
            &server,
            1,
            ReflectProbe {
                nonce: [0u8; 16],
                timeout_ms: 500,
                reflector_endpoint_ipv4s: Vec::new(),
                observe_tcp: false,
            },
        )
        .await;
        assert!(matches!(
            result,
            Err(UdpHolePunchSignalError::RemoteRejected(_))
        ));
    }

    #[tokio::test]
    async fn reflect_probe_observe_tcp_returns_tcp_listeners_and_scopes_claims() {
        let udp_registry = Arc::new(InbandReflectRegistry::new());
        let tcp_registry = Arc::new(InbandReflectRegistry::new());
        let tcp_listeners: Vec<url::Url> = vec!["tcp://198.51.100.2:11010".parse().unwrap()];
        let runtime = Arc::new(MockRuntime::with_tcp_reflect(
            Vec::new(),
            udp_registry.clone(),
            tcp_registry.clone(),
            tcp_listeners.clone(),
        ));
        let server = UdpHolePunchServer::new(
            runtime,
            mock_stun(),
            Arc::new(MockSink::default()),
            UdpSymPunchLock::default(),
        );
        server.start().await;
        let nonce = [9u8; 16];
        let request = ReflectProbe {
            nonce,
            timeout_ms: 800,
            reflector_endpoint_ipv4s: Vec::new(),
            observe_tcp: true,
        };

        let reply = UdpHolePunchInbound::reflect_probe(&server, 7, request.clone())
            .await
            .unwrap();
        assert_eq!(reply.tcp_listeners, tcp_listeners);
        assert_eq!(reply.interface_ipv4s, vec![Ipv4Addr::new(198, 51, 100, 2)]);
        assert!(reply.observed.is_none());

        // The claim lives in the TCP registry, not the UDP one.
        let observed: SocketAddr = "203.0.113.9:5555".parse().unwrap();
        assert!(tcp_registry.record_probe(&nonce, observed));
        assert_eq!(udp_registry.lookup(&nonce, 7), None);
        let polled = UdpHolePunchInbound::reflect_probe(&server, 7, request.clone())
            .await
            .unwrap();
        assert_eq!(polled.observed, Some(observed));
        assert_eq!(polled.tcp_listeners, tcp_listeners);

        // Another authenticated peer cannot take over or read the claim.
        let rejected = UdpHolePunchInbound::reflect_probe(&server, 8, request).await;
        assert!(matches!(
            rejected,
            Err(UdpHolePunchSignalError::RemoteRejected(_))
        ));
        assert_eq!(tcp_registry.lookup(&nonce, 8), None);
    }

    #[tokio::test]
    async fn reflect_probe_observe_tcp_without_tcp_reflector_returns_empty() {
        let registry = Arc::new(InbandReflectRegistry::new());
        let runtime = Arc::new(MockRuntime::with_reflect(Vec::new(), registry));
        let server = UdpHolePunchServer::new(
            runtime,
            mock_stun(),
            Arc::new(MockSink::default()),
            UdpSymPunchLock::default(),
        );
        server.start().await;

        let request = ReflectProbe {
            nonce: [0x44u8; 16],
            timeout_ms: 500,
            reflector_endpoint_ipv4s: Vec::new(),
            observe_tcp: true,
        };
        let first = UdpHolePunchInbound::reflect_probe(&server, 7, request.clone())
            .await
            .unwrap();
        assert!(first.tcp_listeners.is_empty());
        assert!(first.udp_listeners.is_empty());
        assert!(first.interface_ipv4s.is_empty());
        assert!(first.observed.is_none());
        // No claim was registered, so the same nonce can be requested again.
        let second = UdpHolePunchInbound::reflect_probe(&server, 8, request)
            .await
            .unwrap();
        assert!(second.tcp_listeners.is_empty());
    }

    #[tokio::test]
    async fn sustained_probe_failures_degrade_reflector_and_declare_unavailable() {
        let registry = Arc::new(InbandReflectRegistry::new());
        let runtime = Arc::new(MockRuntime::with_reflect_health(Vec::new(), registry));
        let server = UdpHolePunchServer::new(
            runtime,
            mock_stun(),
            Arc::new(MockSink::default()),
            UdpSymPunchLock::default(),
        );
        server.start().await;

        for byte in 1u8..=3 {
            let nonce = [byte; 16];
            UdpHolePunchInbound::reflect_probe(
                &server,
                7,
                ReflectProbe {
                    nonce,
                    timeout_ms: 800,
                    reflector_endpoint_ipv4s: Vec::new(),
                    observe_tcp: false,
                },
            )
            .await
            .unwrap();
            let view = UdpHolePunchInbound::report_reflect_probe_failure(
                &server,
                7,
                ReflectProbeFailureReport {
                    nonce,
                    reason: "udp_probe_no_observation".to_owned(),
                    probed_targets: vec![SocketAddr::from(([203, 0, 113, 1], 41990))],
                },
            )
            .await
            .unwrap();
            assert_eq!(view.degraded, byte == 3);
        }

        // Subsequent probe requests declare degraded without exposing targets.
        let reply = UdpHolePunchInbound::reflect_probe(
            &server,
            7,
            ReflectProbe {
                nonce: [6u8; 16],
                timeout_ms: 800,
                reflector_endpoint_ipv4s: Vec::new(),
                observe_tcp: false,
            },
        )
        .await
        .unwrap();
        assert!(reply.udp_probe_degraded);
        assert!(reply.udp_listeners.is_empty());
        assert!(reply.interface_ipv4s.is_empty());
    }

    #[tokio::test]
    async fn failure_reports_require_matching_unobserved_claim_and_count_once() {
        let registry = Arc::new(InbandReflectRegistry::new());
        let runtime = Arc::new(MockRuntime::with_reflect_health(
            Vec::new(),
            registry.clone(),
        ));
        let server = UdpHolePunchServer::new(
            runtime,
            mock_stun(),
            Arc::new(MockSink::default()),
            UdpSymPunchLock::default(),
        );
        server.start().await;

        async fn register_claim(server: &UdpHolePunchServer<MockRuntime, MockSink>, byte: u8) {
            UdpHolePunchInbound::reflect_probe(
                server,
                7,
                ReflectProbe {
                    nonce: [byte; 16],
                    timeout_ms: 5_000,
                    reflector_endpoint_ipv4s: Vec::new(),
                    observe_tcp: false,
                },
            )
            .await
            .unwrap();
        }

        let make_report = |byte: u8, reason: &str| ReflectProbeFailureReport {
            nonce: [byte; 16],
            reason: reason.to_owned(),
            probed_targets: vec![SocketAddr::from(([203, 0, 113, 1], 41990))],
        };

        // Unregistered / forged nonces never touch health counters.
        let view = UdpHolePunchInbound::report_reflect_probe_failure(
            &server,
            7,
            make_report(0x11, "forged_nonce"),
        )
        .await
        .unwrap();
        assert_eq!(view.failures_in_window, 0);
        assert!(!view.degraded);

        // Another authenticated peer cannot report against owner 7's claim, and
        // replaying one failure report never counts more than once.
        register_claim(&server, 0x22).await;
        let view = UdpHolePunchInbound::report_reflect_probe_failure(
            &server,
            8,
            make_report(0x22, "foreign_owner"),
        )
        .await
        .unwrap();
        assert_eq!(view.failures_in_window, 0);
        for _ in 0..4 {
            let view = UdpHolePunchInbound::report_reflect_probe_failure(
                &server,
                7,
                make_report(0x22, "replayed_report"),
            )
            .await
            .unwrap();
            assert_eq!(view.failures_in_window, 1);
        }

        // A claim whose UDP probe WAS observed cannot be reported as failed.
        register_claim(&server, 0x33).await;
        assert!(registry.record_probe(&[0x33; 16], "203.0.113.55:4444".parse().unwrap()));
        let view = UdpHolePunchInbound::report_reflect_probe_failure(
            &server,
            7,
            make_report(0x33, "observed_but_reported_failed"),
        )
        .await
        .unwrap();
        assert_eq!(view.failures_in_window, 1);

        // Two more distinct, genuinely unobserved claims reach the threshold.
        register_claim(&server, 0x44).await;
        register_claim(&server, 0x55).await;
        let view = UdpHolePunchInbound::report_reflect_probe_failure(
            &server,
            7,
            make_report(0x44, "udp_probe_no_observation"),
        )
        .await
        .unwrap();
        assert!(!view.degraded);
        assert_eq!(view.failures_in_window, 2);
        let view = UdpHolePunchInbound::report_reflect_probe_failure(
            &server,
            7,
            make_report(0x55, "udp_probe_no_observation"),
        )
        .await
        .unwrap();
        assert!(view.degraded);
        assert_eq!(view.failures_in_window, 3);
        server.stop().await;
    }

    #[tokio::test]
    async fn reflect_probe_learns_own_endpoint_for_relayed_callers() {
        let registry = Arc::new(InbandReflectRegistry::new());
        let runtime = Arc::new(MockRuntime::with_reflect(Vec::new(), registry.clone()));
        let sink = Arc::new(MockSink::default());
        let server =
            UdpHolePunchServer::new(runtime, mock_stun(), sink, UdpSymPunchLock::default());
        server.start().await;

        // Peer 7 reaches the reflector directly and reports the dialed
        // endpoint; unusable addresses in the hint list are ignored.
        let reply = UdpHolePunchInbound::reflect_probe(
            &server,
            7,
            ReflectProbe {
                nonce: [7u8; 16],
                timeout_ms: 800,
                reflector_endpoint_ipv4s: vec![
                    Ipv4Addr::new(203, 0, 113, 10),
                    Ipv4Addr::new(127, 0, 0, 1),
                    Ipv4Addr::new(203, 0, 113, 10),
                ],
                observe_tcp: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            reply.interface_ipv4s,
            vec![
                Ipv4Addr::new(203, 0, 113, 10),
                Ipv4Addr::new(198, 51, 100, 2)
            ]
        );

        // Peer 8 only has a relayed path and no endpoint knowledge of its
        // own, yet the reflector now advertises the learned endpoint to it.
        let relayed = UdpHolePunchInbound::reflect_probe(
            &server,
            8,
            ReflectProbe {
                nonce: [8u8; 16],
                timeout_ms: 800,
                reflector_endpoint_ipv4s: Vec::new(),
                observe_tcp: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            relayed.interface_ipv4s,
            vec![
                Ipv4Addr::new(203, 0, 113, 10),
                Ipv4Addr::new(198, 51, 100, 2)
            ]
        );
    }

    #[tokio::test]
    async fn rpc_endpoint_delegates_inband_inbound_to_server() {
        use super::super::rpc::UdpHolePunchRpcEndpoint;

        let registry = Arc::new(InbandReflectRegistry::new());
        let runtime = Arc::new(MockRuntime::with_reflect(Vec::new(), registry.clone()));
        let sink = Arc::new(MockSink::default());
        let endpoint =
            UdpHolePunchRpcEndpoint::new(mock_stun(), sink, UdpSymPunchLock::default(), runtime);
        endpoint.start().await;

        // Reflection must reach the inner server, not the trait default that
        // reports in-band support as missing.
        let nonce = [6u8; 16];
        let request = ReflectProbe {
            nonce,
            timeout_ms: 800,
            reflector_endpoint_ipv4s: Vec::new(),
            observe_tcp: false,
        };
        let reply = UdpHolePunchInbound::reflect_probe(endpoint.as_ref(), 7, request.clone())
            .await
            .unwrap();
        assert_eq!(reply.interface_ipv4s, vec![Ipv4Addr::new(198, 51, 100, 2)]);
        let observed: SocketAddr = "203.0.113.9:6666".parse().unwrap();
        assert!(registry.record_probe(&nonce, observed));
        let polled = UdpHolePunchInbound::reflect_probe(endpoint.as_ref(), 7, request)
            .await
            .unwrap();
        assert_eq!(polled.observed, Some(observed));

        // Candidate exchange must reach the inner server too; a runtime
        // without direct check preparation then answers with the server's
        // "unavailable" rejection rather than the trait's "not supported".
        let direct = UdpHolePunchInbound::exchange_direct_candidates(
            endpoint.as_ref(),
            7,
            ExchangeDirectCandidates {
                local: DirectAttemptId::random(),
                candidates: Vec::new(),
            },
        )
        .await;
        assert!(matches!(
            direct,
            Err(UdpHolePunchSignalError::RemoteRejected(message))
                if message == "no usable direct candidates"
        ));
    }

    struct IdleExchangeCheckSocket {
        verified_rx: watch::Receiver<Option<SocketAddr>>,
        _verified_tx: watch::Sender<Option<SocketAddr>>,
        dropped: Arc<AtomicUsize>,
    }

    impl Drop for IdleExchangeCheckSocket {
        fn drop(&mut self) {
            self.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl DirectCheckSocket for IdleExchangeCheckSocket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok("0.0.0.0:45678".parse().unwrap())
        }

        async fn send_raw(&self, data: &[u8], _target: SocketAddr) -> io::Result<usize> {
            Ok(data.len())
        }

        async fn connect(&self, _remote: SocketAddr) -> anyhow::Result<UdpPunchSocket> {
            std::future::pending().await
        }

        async fn accept(&self) -> anyhow::Result<UdpPunchSocket> {
            std::future::pending().await
        }

        fn set_remote_attempt(&self, _remote: DirectAttemptId) {}

        fn verified_addr(&self) -> watch::Receiver<Option<SocketAddr>> {
            self.verified_rx.clone()
        }

        fn finish(&self) {}
    }

    struct DirectExchangeRuntime {
        coordinator: Arc<super::super::direct::DirectCheckCoordinator>,
        initiates_inband_direct: bool,
        local_peer_id: Option<crate::config::PeerId>,
        prepare_delay: Duration,
        prepare_calls: AtomicUsize,
        already_connected: AtomicBool,
        virtual_ips: Vec<std::net::Ipv4Addr>,
        socket_dropped: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl UdpHolePunchRuntime for DirectExchangeRuntime {
        type Socket = MockSocket;

        fn initiates_inband_direct(&self) -> bool {
            self.initiates_inband_direct
        }

        fn local_peer_id(&self) -> Option<crate::config::PeerId> {
            self.local_peer_id
        }

        fn direct_check_coordinator(
            &self,
        ) -> Option<Arc<super::super::direct::DirectCheckCoordinator>> {
            Some(self.coordinator.clone())
        }

        fn has_direct_peer_connection(&self, _peer_id: u32) -> bool {
            self.already_connected.load(Ordering::SeqCst)
        }

        fn is_virtual_network_ipv4(&self, ip: &std::net::Ipv4Addr) -> bool {
            self.virtual_ips.contains(ip)
        }

        async fn prepare_direct_check(
            &self,
            _local: DirectAttemptId,
        ) -> anyhow::Result<Option<super::super::DirectCheckSetup>> {
            self.prepare_calls.fetch_add(1, Ordering::SeqCst);
            if !self.prepare_delay.is_zero() {
                crate::foundation::time::sleep(self.prepare_delay).await;
            }
            let (verified_tx, verified_rx) = watch::channel(None);
            let socket = Arc::new(IdleExchangeCheckSocket {
                verified_rx,
                _verified_tx: verified_tx,
                dropped: self.socket_dropped.clone(),
            });
            Ok(Some(super::super::DirectCheckSetup {
                socket,
                candidates: vec![DirectCandidate {
                    kind: DirectCandidateKind::Host,
                    addr: "192.168.1.5:45678".parse().unwrap(),
                    priority: 0,
                    source_peer_id: None,
                }],
            }))
        }

        async fn bind_udp(&self, _options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
            unimplemented!("not used by exchange_direct_candidates")
        }

        async fn resolve_udp_public_addr(
            &self,
            _socket: Arc<Self::Socket>,
        ) -> anyhow::Result<UdpResolvedPublicAddr> {
            unimplemented!("not used by exchange_direct_candidates")
        }

        async fn create_listener(
            &self,
            _prefer_port_mapping: bool,
        ) -> anyhow::Result<UdpPunchListener<Self::Socket>> {
            unimplemented!("not used by exchange_direct_candidates")
        }

        async fn create_port_bound_listener(
            &self,
            _port: u16,
        ) -> anyhow::Result<UdpPunchListener<Self::Socket>> {
            unimplemented!("not used by exchange_direct_candidates")
        }

        async fn connect_with_socket(
            &self,
            _socket: Arc<Self::Socket>,
            _remote: SocketAddr,
        ) -> anyhow::Result<UdpPunchSocket> {
            unimplemented!("not used by exchange_direct_candidates")
        }
    }

    fn exchange_request(host_ip: &str) -> ExchangeDirectCandidates {
        ExchangeDirectCandidates {
            local: DirectAttemptId::random(),
            candidates: vec![DirectCandidate {
                kind: DirectCandidateKind::Host,
                addr: format!("{host_ip}:12345").parse().unwrap(),
                priority: 0,
                source_peer_id: None,
            }],
        }
    }

    fn direct_exchange_server(
        runtime: Arc<DirectExchangeRuntime>,
    ) -> UdpHolePunchServer<DirectExchangeRuntime, MockSink> {
        UdpHolePunchServer::new(
            runtime,
            mock_stun(),
            Arc::new(MockSink::default()),
            UdpSymPunchLock::default(),
        )
    }

    fn exchange_runtime() -> Arc<DirectExchangeRuntime> {
        exchange_runtime_with(true, None)
    }

    fn exchange_runtime_with(
        initiates_inband_direct: bool,
        local_peer_id: Option<crate::config::PeerId>,
    ) -> Arc<DirectExchangeRuntime> {
        Arc::new(DirectExchangeRuntime {
            coordinator: Arc::new(super::super::direct::DirectCheckCoordinator::new()),
            initiates_inband_direct,
            local_peer_id,
            prepare_delay: Duration::ZERO,
            prepare_calls: AtomicUsize::new(0),
            already_connected: AtomicBool::new(false),
            virtual_ips: vec![std::net::Ipv4Addr::new(10, 10, 16, 1)],
            socket_dropped: Arc::new(AtomicUsize::new(0)),
        })
    }

    #[tokio::test]
    async fn exchange_direct_candidates_skips_already_connected_and_virtual_only_peers() {
        let runtime = exchange_runtime();
        runtime.already_connected.store(true, Ordering::SeqCst);
        let server = direct_exchange_server(runtime.clone());
        server.start().await;

        let result = UdpHolePunchInbound::exchange_direct_candidates(
            &server,
            7,
            exchange_request("192.168.1.5"),
        )
        .await;
        assert!(matches!(
            result,
            Err(UdpHolePunchSignalError::RemoteRejected(message)) if message == "peer already connected"
        ));
        assert_eq!(runtime.prepare_calls.load(Ordering::SeqCst), 0);
        server.stop().await;

        let runtime = exchange_runtime();
        let server = direct_exchange_server(runtime.clone());
        server.start().await;
        let result = UdpHolePunchInbound::exchange_direct_candidates(
            &server,
            7,
            exchange_request("10.10.16.1"),
        )
        .await;
        assert!(matches!(
            result,
            Err(UdpHolePunchSignalError::RemoteRejected(message)) if message == "no usable direct candidates"
        ));
        // Virtual-only remote candidates are rejected before preparing local
        // candidates, so no check socket is bound.
        assert_eq!(runtime.prepare_calls.load(Ordering::SeqCst), 0);
        assert_eq!(runtime.socket_dropped.load(Ordering::SeqCst), 0);
        server.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn exchange_direct_candidates_bounds_slow_prepare_within_rpc_budget() {
        let mut runtime = exchange_runtime();
        Arc::get_mut(&mut runtime).unwrap().prepare_delay = Duration::from_secs(20);
        let server = direct_exchange_server(runtime.clone());
        server.start().await;

        let started = tokio::time::Instant::now();
        let result = UdpHolePunchInbound::exchange_direct_candidates(
            &server,
            7,
            exchange_request("192.168.1.5"),
        )
        .await;
        assert_eq!(result.unwrap_err(), UdpHolePunchSignalError::Timeout);
        assert_eq!(
            started.elapsed(),
            Duration::from_millis(DIRECT_PREPARE_RPC_BUDGET.as_millis() as u64)
        );
        server.stop().await;
    }

    #[tokio::test]
    async fn exchange_direct_candidates_enforces_designated_initiator_for_active_nodes() {
        // Active node (local id 2) rejects exchange from a non-designated
        // higher owner and accepts the lower designated owner.
        let active = exchange_runtime_with(true, Some(2));
        let server = direct_exchange_server(active.clone());
        server.start().await;
        let rejected = UdpHolePunchInbound::exchange_direct_candidates(
            &server,
            9,
            exchange_request("192.168.1.5"),
        )
        .await;
        assert!(matches!(
            rejected,
            Err(UdpHolePunchSignalError::RemoteRejected(message))
                if message == "peer is not the designated udp initiator"
        ));
        assert_eq!(active.prepare_calls.load(Ordering::SeqCst), 0);
        let accepted = UdpHolePunchInbound::exchange_direct_candidates(
            &server,
            1,
            exchange_request("192.168.1.5"),
        )
        .await;
        assert!(accepted.is_ok());
        assert_eq!(active.prepare_calls.load(Ordering::SeqCst), 1);
        server.stop().await;

        // Passive node (local id 2) accepts the exchange from any active
        // owner, including a higher peer id.
        let passive = exchange_runtime_with(false, Some(2));
        let server = direct_exchange_server(passive.clone());
        server.start().await;
        let accepted = UdpHolePunchInbound::exchange_direct_candidates(
            &server,
            9,
            exchange_request("192.168.1.5"),
        )
        .await;
        assert!(accepted.is_ok());
        assert_eq!(passive.prepare_calls.load(Ordering::SeqCst), 1);
        server.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn exchange_direct_candidates_prepare_failure_records_passive_cooldown() {
        let mut passive = exchange_runtime_with(false, Some(2));
        Arc::get_mut(&mut passive).unwrap().prepare_delay = Duration::from_secs(20);
        let server = direct_exchange_server(passive.clone());
        server.start().await;

        let first = UdpHolePunchInbound::exchange_direct_candidates(
            &server,
            9,
            exchange_request("192.168.1.5"),
        )
        .await;
        assert_eq!(first.unwrap_err(), UdpHolePunchSignalError::Timeout);
        assert_eq!(passive.prepare_calls.load(Ordering::SeqCst), 1);

        // The failed preparation put peer 9 into cooldown, so the retry is
        // rejected before touching candidate preparation again.
        let second = UdpHolePunchInbound::exchange_direct_candidates(
            &server,
            9,
            exchange_request("192.168.1.5"),
        )
        .await;
        assert!(matches!(
            second,
            Err(UdpHolePunchSignalError::RemoteRejected(message))
                if message == "peer recently failed direct check; responder cooldown active"
        ));
        assert_eq!(passive.prepare_calls.load(Ordering::SeqCst), 1);
        server.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn exchange_direct_candidates_replaces_previous_responder_for_same_peer() {
        let runtime = exchange_runtime();
        let server = direct_exchange_server(runtime.clone());
        server.start().await;

        let first = UdpHolePunchInbound::exchange_direct_candidates(
            &server,
            7,
            exchange_request("192.168.1.5"),
        )
        .await
        .unwrap();
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
        assert_eq!(runtime.socket_dropped.load(Ordering::SeqCst), 0);

        // Second exchange for the same peer supersedes the first responder task.
        let second = UdpHolePunchInbound::exchange_direct_candidates(
            &server,
            7,
            exchange_request("192.168.1.5"),
        )
        .await
        .unwrap();
        assert_ne!(first.remote.attempt_id, second.remote.attempt_id);
        tokio::time::timeout(Duration::from_secs(1), async {
            while runtime.socket_dropped.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("first responder socket released after replacement");

        // A third responder for a different peer does not abort peer 7's latest.
        let _other = UdpHolePunchInbound::exchange_direct_candidates(
            &server,
            8,
            exchange_request("192.168.1.6"),
        )
        .await
        .unwrap();
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
        assert_eq!(runtime.socket_dropped.load(Ordering::SeqCst), 1);
        server.stop().await;
    }
}
