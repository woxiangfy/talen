use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::sync::{RwLock, RwLockReadGuard};

use crate::{
    connectivity::hole_punch::responder_guard::ResponderGuard, socket::udp::DirectAttemptId,
};

use super::{
    ExchangeDirectCandidates, ExchangeDirectCandidatesResult, ReflectProbe,
    ReflectProbeFailureReport, ReflectProbeResult, UdpHolePunchInbound, UdpHolePunchRuntime,
    UdpHolePunchSignalError, UdpHolePunchTransportSink,
    direct::{
        DirectCheckMode, filter_virtual_host_candidates, run_direct_attempt_with_guard,
        sanitize_direct_candidates,
    },
};

/// Upper bound on preparing local candidates inside the `ExchangeDirectCandidates`
/// RPC handler so the reply stays comfortably within the client's RPC timeout
/// (`DIRECT_EXCHANGE_RPC_TIMEOUT_MS` = 5s).
const DIRECT_PREPARE_RPC_BUDGET: Duration = Duration::from_secs(3);

pub struct UdpHolePunchServer<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    common: Arc<UdpHolePunchServerCommon<R, T>>,
    admission: RwLock<()>,
    stopping: AtomicBool,
    responder_guard: Arc<ResponderGuard>,
}

pub struct UdpHolePunchServerCommon<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    runtime: Arc<R>,
    transport_sink: Arc<T>,
}

impl<R, T> UdpHolePunchServerCommon<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    pub fn new(runtime: Arc<R>, transport_sink: Arc<T>) -> Self {
        Self {
            runtime,
            transport_sink,
        }
    }
}

impl<R, T> UdpHolePunchServer<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    pub(super) fn runtime(&self) -> &Arc<R> {
        &self.common.runtime
    }

    pub fn new(runtime: Arc<R>, transport_sink: Arc<T>) -> Self {
        Self {
            common: Arc::new(UdpHolePunchServerCommon::new(runtime, transport_sink)),
            admission: RwLock::new(()),
            stopping: AtomicBool::new(true),
            responder_guard: Arc::new(ResponderGuard::new(std::time::Instant::now())),
        }
    }

    pub async fn start(&self) {
        let _admission = self.admission.write().await;
        self.stopping.store(false, Ordering::Release);
    }

    pub fn begin_stop(&self) {
        self.stopping.store(true, Ordering::Release);
    }

    pub async fn stop(&self) {
        self.begin_stop();
        let _admission = self.admission.write().await;
        self.stopping.store(true, Ordering::Release);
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
}

#[async_trait::async_trait]
impl<R, T> UdpHolePunchInbound for UdpHolePunchServer<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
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
                if let Some(counter) = runtime.direct_reject_counter(reject.reason()) {
                    counter.inc();
                }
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
            UdpPunchSocket,
        },
        socket::udp::{InbandReflectRegistry, UdpBindOptions, VirtualUdpSocket},
    };
    use std::net::{Ipv4Addr, SocketAddr};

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

    struct MockRuntime {
        reflect: Option<Arc<InbandReflectRegistry>>,
        tcp_reflect: Option<Arc<InbandReflectRegistry>>,
        tcp_listeners: Vec<url::Url>,
        learned_reflect_ipv4s: LearnedReflectEndpointIpv4s,
        reflector_health:
            Option<Arc<crate::connectivity::hole_punch::udp::ReflectorProbeHealthState>>,
    }

    impl MockRuntime {
        fn new() -> Self {
            Self {
                reflect: None,
                tcp_reflect: None,
                tcp_listeners: Vec::new(),
                learned_reflect_ipv4s: Default::default(),
                reflector_health: None,
            }
        }

        fn with_reflect(registry: Arc<InbandReflectRegistry>) -> Self {
            Self {
                reflect: Some(registry),
                ..Self::new()
            }
        }

        fn with_tcp_reflect(
            udp_registry: Arc<InbandReflectRegistry>,
            tcp_registry: Arc<InbandReflectRegistry>,
            tcp_listeners: Vec<url::Url>,
        ) -> Self {
            Self {
                reflect: Some(udp_registry),
                tcp_reflect: Some(tcp_registry),
                tcp_listeners,
                ..Self::new()
            }
        }

        fn with_reflect_health(registry: Arc<InbandReflectRegistry>) -> Self {
            Self {
                reflect: Some(registry),
                reflector_health: Some(Arc::new(
                    crate::connectivity::hole_punch::udp::ReflectorProbeHealthState::new(),
                )),
                ..Self::new()
            }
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

    #[tokio::test]
    async fn reflect_probe_scopes_observation_to_the_owning_peer() {
        let registry = Arc::new(InbandReflectRegistry::new());
        let runtime = Arc::new(MockRuntime::with_reflect(registry.clone()));
        let sink = Arc::new(MockSink::default());
        let server = UdpHolePunchServer::new(runtime, sink);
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
        let runtime = Arc::new(MockRuntime::new());
        let sink = Arc::new(MockSink::default());
        let server = UdpHolePunchServer::new(runtime, sink);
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
            udp_registry.clone(),
            tcp_registry.clone(),
            tcp_listeners.clone(),
        ));
        let server = UdpHolePunchServer::new(runtime, Arc::new(MockSink::default()));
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
        let runtime = Arc::new(MockRuntime::with_reflect(registry));
        let server = UdpHolePunchServer::new(runtime, Arc::new(MockSink::default()));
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
        let runtime = Arc::new(MockRuntime::with_reflect_health(registry));
        let server = UdpHolePunchServer::new(runtime, Arc::new(MockSink::default()));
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
        let runtime = Arc::new(MockRuntime::with_reflect_health(registry.clone()));
        let server = UdpHolePunchServer::new(runtime, Arc::new(MockSink::default()));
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
        let runtime = Arc::new(MockRuntime::with_reflect(registry.clone()));
        let sink = Arc::new(MockSink::default());
        let server = UdpHolePunchServer::new(runtime, sink);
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
        let runtime = Arc::new(MockRuntime::with_reflect(registry.clone()));
        let sink = Arc::new(MockSink::default());
        let endpoint = UdpHolePunchRpcEndpoint::new(sink, runtime);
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
        UdpHolePunchServer::new(runtime, Arc::new(MockSink::default()))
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
