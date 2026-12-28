use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration as StdDuration, Instant as StdInstant},
};

use anyhow::Error;
use dashmap::DashMap;
use quanta::Instant;
use tokio::{
    sync::{Mutex, OwnedMutexGuard, TryLockError},
    task::JoinHandle,
};

use crate::{
    config::PeerId,
    connectivity::stun::StunInfoProvider,
    foundation::task::{ExternalTaskSignal, PeerTaskLauncher, PeerTaskManager},
    proto::common::NatType,
};

use crate::connectivity::hole_punch::policy::BackOff;

use super::{
    BLACKLIST_TIMEOUT_SEC, UdpBothEasySymPunchClient, UdpHolePunchClientError,
    UdpHolePunchPeerSource, UdpHolePunchRuntime, UdpHolePunchSignaling, UdpHolePunchTransportSink,
    UdpNatType, UdpPunchSocket, UdpPunchTaskInfo, UdpSymToConePunchClient, collect_udp_punch_tasks,
    direct::run_direct_client_attempt, punch_cone_to_cone, should_blacklist_signal_error,
};

/// Minimum interval between repeated WARN/INFO failure lines for one peer's
/// hole-punch task. Failures in between are counted and reported on the next
/// emitted line (and still visible in debug logs), avoiding log storms.
const PUNCH_FAILURE_LOG_INTERVAL: StdDuration = StdDuration::from_secs(60);

const PUNCH_FAILURE_REASON_MAX_CHARS: usize = 160;

fn normalize_failure_reason(reason: &str) -> String {
    reason
        .chars()
        .take(PUNCH_FAILURE_REASON_MAX_CHARS)
        .collect()
}

#[derive(Default)]
pub(crate) struct PunchFailureLog {
    failures: u32,
    suppressed: u32,
    last_log: Option<StdInstant>,
    last_reason: Option<String>,
}

pub(crate) struct PunchFailureLogView {
    pub(crate) failures: u32,
    pub(crate) suppressed: u32,
}

impl PunchFailureLog {
    /// Record one failure. Returns `Some` when a summary line should be emitted
    /// (immediately on the first failure, immediately when `reason` changes so
    /// a new failure mode is never hidden by an older one, then at most once
    /// per interval for the same reason).
    pub(crate) fn record(&mut self, now: StdInstant, reason: &str) -> Option<PunchFailureLogView> {
        let reason = normalize_failure_reason(reason);
        self.failures = self.failures.saturating_add(1);
        let reason_changed = self.last_reason.as_deref() != Some(reason.as_str());
        let due = match self.last_log {
            None => true,
            Some(last) => now.saturating_duration_since(last) >= PUNCH_FAILURE_LOG_INTERVAL,
        };
        if !reason_changed && !due {
            self.suppressed = self.suppressed.saturating_add(1);
            return None;
        }
        let suppressed = if reason_changed {
            self.suppressed = 0;
            0
        } else {
            std::mem::take(&mut self.suppressed)
        };
        let view = PunchFailureLogView {
            failures: self.failures,
            suppressed,
        };
        self.last_log = Some(now);
        self.last_reason = Some(reason);
        Some(view)
    }

    pub(crate) fn reset(&mut self) {
        *self = Self::default();
    }
}

#[derive(Clone, Default)]
pub struct UdpSymPunchLock {
    inner: Arc<Mutex<()>>,
}

impl UdpSymPunchLock {
    #[allow(dead_code)]
    pub(crate) async fn lock(&self) -> OwnedMutexGuard<()> {
        self.inner.clone().lock_owned().await
    }

    pub(crate) fn try_lock(&self) -> Result<OwnedMutexGuard<()>, TryLockError> {
        self.inner.clone().try_lock_owned()
    }
}

struct UdpHolePunchBlacklist {
    items: DashMap<PeerId, Instant>,
}

impl UdpHolePunchBlacklist {
    fn new() -> Self {
        Self {
            items: DashMap::new(),
        }
    }

    fn contains(&self, peer_id: PeerId) -> bool {
        let Some(insert_time) = self.items.get(&peer_id) else {
            return false;
        };
        let expired = insert_time.elapsed().as_secs() >= BLACKLIST_TIMEOUT_SEC;
        drop(insert_time);

        if expired {
            self.items.remove(&peer_id);
            false
        } else {
            true
        }
    }

    fn insert(&self, peer_id: PeerId) {
        self.items.insert(peer_id, Instant::now());
    }

    fn cleanup(&self) {
        self.items
            .retain(|_, insert_time| insert_time.elapsed().as_secs() < BLACKLIST_TIMEOUT_SEC);
    }
}

struct UdpHolePunchConnectorParts<P, S, T, R>
where
    P: UdpHolePunchPeerSource + 'static,
    S: UdpHolePunchSignaling + 'static,
    T: UdpHolePunchTransportSink + 'static,
    R: UdpHolePunchRuntime,
{
    peer_source: Arc<P>,
    signaling: Arc<S>,
    transport_sink: Arc<T>,
    runtime: Arc<R>,
    stun: Arc<dyn StunInfoProvider>,
    sym_punch_lock: UdpSymPunchLock,
    try_cone_before_sym: AtomicBool,
}

/// Fields used only by the retired legacy punch loops (`sym_punch_lock`,
/// `try_cone_before_sym`, `both_easy_sym_client`) stay until P3 cleanup.
#[allow(dead_code)]
pub struct UdpHolePunchConnectorData<P, S, T, R>
where
    P: UdpHolePunchPeerSource + 'static,
    S: UdpHolePunchSignaling + 'static,
    T: UdpHolePunchTransportSink + 'static,
    R: UdpHolePunchRuntime,
{
    peer_source: Arc<P>,
    signaling: Arc<S>,
    transport_sink: Arc<T>,
    runtime: Arc<R>,
    stun: Arc<dyn StunInfoProvider>,
    sym_punch_lock: UdpSymPunchLock,
    blacklist: UdpHolePunchBlacklist,
    try_cone_before_sym: Arc<AtomicBool>,
    pub sym_to_cone_client: UdpSymToConePunchClient<R, S>,
    pub both_easy_sym_client: UdpBothEasySymPunchClient<R, S>,
}

impl<P, S, T, R> UdpHolePunchConnectorData<P, S, T, R>
where
    P: UdpHolePunchPeerSource + 'static,
    S: UdpHolePunchSignaling + 'static,
    T: UdpHolePunchTransportSink + 'static,
    R: UdpHolePunchRuntime,
{
    fn new(parts: Arc<UdpHolePunchConnectorParts<P, S, T, R>>) -> Arc<Self> {
        Arc::new(Self {
            peer_source: parts.peer_source.clone(),
            signaling: parts.signaling.clone(),
            transport_sink: parts.transport_sink.clone(),
            runtime: parts.runtime.clone(),
            stun: parts.stun.clone(),
            sym_punch_lock: parts.sym_punch_lock.clone(),
            blacklist: UdpHolePunchBlacklist::new(),
            try_cone_before_sym: Arc::new(AtomicBool::new(
                parts.try_cone_before_sym.load(Ordering::Relaxed),
            )),
            sym_to_cone_client: UdpSymToConePunchClient::new(
                parts.runtime.clone(),
                parts.signaling.clone(),
                parts.stun.clone(),
            ),
            both_easy_sym_client: UdpBothEasySymPunchClient::new(
                parts.runtime.clone(),
                parts.signaling.clone(),
                parts.stun.clone(),
            ),
        })
    }

    fn should_skip_blacklisted(&self, peer_id: PeerId) -> bool {
        if self.blacklist.contains(peer_id) {
            tracing::debug!(
                dst_peer_id = peer_id,
                "peer is blacklisted, skipping hole punching"
            );
            true
        } else {
            false
        }
    }

    #[allow(dead_code)]
    fn map_client_result(
        &self,
        dst_peer_id: PeerId,
        ret: Result<Option<UdpPunchSocket>, UdpHolePunchClientError>,
    ) -> Result<Option<UdpPunchSocket>, Error> {
        match ret {
            Ok(ret) => Ok(ret),
            Err(UdpHolePunchClientError::Signaling(err)) => {
                if should_blacklist_signal_error(&err) {
                    self.blacklist.insert(dst_peer_id);
                }
                Err(err.into())
            }
            Err(err) => Err(err.into()),
        }
    }

    #[allow(dead_code)]
    #[tracing::instrument(skip(self, ret, backoff, round, log_state), fields(dst_peer_id))]
    async fn handle_punch_result(
        &self,
        dst_peer_id: PeerId,
        ret: Result<Option<UdpPunchSocket>, Error>,
        mut backoff: Option<&mut BackOff>,
        round: Option<&mut u32>,
        log_state: &mut PunchFailureLog,
    ) -> bool {
        let op = |rollback: bool| {
            if rollback {
                if let Some(backoff) = backoff.as_mut() {
                    backoff.rollback();
                }
                if let Some(round) = round {
                    *round = round.saturating_sub(1);
                }
            } else if let Some(round) = round {
                *round += 1;
            }
        };

        match ret {
            Ok(Some(socket)) => {
                log_state.reset();
                let (connected, requested_url) = socket.into_connected();
                if let Err(err) = self
                    .transport_sink
                    .add_client_transport(connected, requested_url)
                    .await
                {
                    tracing::warn!(%dst_peer_id, ?err, "upgrade or add UDP hole-punch transport failed");
                    op(true);
                    false
                } else {
                    log_state.reset();
                    tracing::info!(%dst_peer_id, "hole punching transport admitted; awaiting liveness measurement");
                    true
                }
            }
            Ok(None) => {
                op(false);
                if let Some(view) = log_state.record(StdInstant::now(), "no punched socket") {
                    tracing::warn!(
                        %dst_peer_id,
                        failures = view.failures,
                        suppressed = view.suppressed,
                        next_backoff_ms = backoff.as_ref().map(|b| b.peek_next_backoff()),
                        "hole punching failed, no punched socket"
                    );
                } else {
                    tracing::debug!(
                        %dst_peer_id,
                        next_backoff_ms = backoff.as_ref().map(|b| b.peek_next_backoff()),
                        "hole punching failed, no punched socket"
                    );
                }
                false
            }
            Err(err) => {
                // Advance backoff on errors too: persistent signaling or public
                // address resolution errors must not hammer at the 1s floor.
                op(false);
                let reason = format!("{err:#}");
                if let Some(view) = log_state.record(StdInstant::now(), &reason) {
                    tracing::warn!(
                        %dst_peer_id,
                        failures = view.failures,
                        suppressed = view.suppressed,
                        next_backoff_ms = backoff.as_ref().map(|b| b.peek_next_backoff()),
                        error = %reason,
                        "hole punching failed"
                    );
                } else {
                    tracing::debug!(
                        %dst_peer_id,
                        error = %reason,
                        next_backoff_ms = backoff.as_ref().map(|b| b.peek_next_backoff()),
                        "hole punching failed"
                    );
                }
                false
            }
        }
    }

    /// Phase 2 driver: candidate exchange + parallel connectivity checks.
    /// Each attempt either admits one transport (`Ok(true)`) or times out and
    /// retries after an exponential backoff, mirroring the legacy loops.
    #[tracing::instrument(skip(self))]
    async fn direct_attempt(self: Arc<Self>, task_info: UdpPunchTaskInfo) -> Result<(), Error> {
        let dst_peer_id = task_info.dst_peer_id;
        let mut backoff = BackOff::new(vec![1000, 1000, 2000, 4000, 4000, 8000, 8000, 16000]);
        let started_at = StdInstant::now();
        let mut attempts: u32 = 0;
        let mut log_state = PunchFailureLog::default();
        loop {
            backoff.sleep_for_next_backoff().await;
            if self.should_skip_blacklisted(dst_peer_id) {
                break;
            }
            if self.runtime.has_direct_peer_connection(dst_peer_id) {
                tracing::debug!(
                    dst_peer_id,
                    "peer already has a direct connection; stopping in-band direct checks"
                );
                break;
            }
            attempts = attempts.saturating_add(1);
            let failure_reason = match run_direct_client_attempt(
                self.runtime.clone(),
                self.signaling.clone(),
                self.transport_sink.clone(),
                dst_peer_id,
            )
            .await
            {
                Ok(true) => {
                    tracing::info!(
                        ?dst_peer_id,
                        attempts,
                        elapsed_ms = started_at.elapsed().as_millis() as u64,
                        "in-band direct check admitted a transport"
                    );
                    break;
                }
                Ok(false) => "candidate check timed out or no verified address".to_owned(),
                Err(UdpHolePunchClientError::Signaling(err)) => {
                    if should_blacklist_signal_error(&err) {
                        self.blacklist.insert(dst_peer_id);
                        tracing::warn!(
                            ?dst_peer_id,
                            ?err,
                            "in-band direct signaling rejected; blacklisting peer"
                        );
                        break;
                    }
                    format!("signaling: {err}")
                }
                Err(UdpHolePunchClientError::Other(err)) => format!("{err:#}"),
            };
            // Keep per-attempt detail in debug logs, but surface a bounded
            // summary at info level so a multi-minute failure is not silent.
            if let Some(view) = log_state.record(StdInstant::now(), &failure_reason) {
                tracing::info!(
                    ?dst_peer_id,
                    attempts = view.failures,
                    suppressed = view.suppressed,
                    next_backoff_ms = backoff.peek_next_backoff(),
                    reason = %failure_reason,
                    "in-band direct attempt failed to connect; retrying after backoff"
                );
            } else {
                tracing::debug!(
                    ?dst_peer_id,
                    attempts,
                    next_backoff_ms = backoff.peek_next_backoff(),
                    reason = %failure_reason,
                    "in-band direct check did not connect; retrying after backoff"
                );
            }
        }
        Ok(())
    }

    #[allow(dead_code)]
    #[tracing::instrument(skip(self))]
    async fn cone_to_cone(self: Arc<Self>, task_info: UdpPunchTaskInfo) -> Result<(), Error> {
        let mut backoff = BackOff::new(vec![1000, 1000, 2000, 4000, 4000, 8000, 8000, 16000]);
        let mut log_state = PunchFailureLog::default();

        loop {
            backoff.sleep_for_next_backoff().await;

            if self.should_skip_blacklisted(task_info.dst_peer_id) {
                break;
            }

            let ret = punch_cone_to_cone(
                self.runtime.clone(),
                self.signaling.clone(),
                task_info.dst_peer_id,
            )
            .await;
            let ret = self.map_client_result(task_info.dst_peer_id, ret);

            if self
                .handle_punch_result(
                    task_info.dst_peer_id,
                    ret,
                    Some(&mut backoff),
                    None,
                    &mut log_state,
                )
                .await
            {
                break;
            }
        }

        Ok(())
    }

    #[allow(dead_code)]
    #[tracing::instrument(skip(self))]
    async fn sym_to_cone(self: Arc<Self>, task_info: UdpPunchTaskInfo) -> Result<(), Error> {
        let mut backoff =
            BackOff::new(vec![1000, 1000, 2000, 4000, 4000, 8000, 8000, 16000, 64000]);
        let mut round = 0;
        let mut port_idx = rand::random::<u32>() as usize;
        let mut log_state = PunchFailureLog::default();

        loop {
            backoff.sleep_for_next_backoff().await;

            if self.should_skip_blacklisted(task_info.dst_peer_id) {
                break;
            }

            if self.try_cone_before_sym.load(Ordering::Relaxed) {
                let ret = punch_cone_to_cone(
                    self.runtime.clone(),
                    self.signaling.clone(),
                    task_info.dst_peer_id,
                )
                .await;
                let ret = self.map_client_result(task_info.dst_peer_id, ret);
                if self
                    .handle_punch_result(task_info.dst_peer_id, ret, None, None, &mut log_state)
                    .await
                {
                    break;
                }
                if self.should_skip_blacklisted(task_info.dst_peer_id) {
                    break;
                }
            }

            let ret = {
                let _lock = self.sym_punch_lock.lock().await;
                self.sym_to_cone_client
                    .do_hole_punching(
                        task_info.dst_peer_id,
                        round,
                        &mut port_idx,
                        task_info.my_nat_type,
                    )
                    .await
            };
            let ret = self.map_client_result(task_info.dst_peer_id, ret);

            if self
                .handle_punch_result(
                    task_info.dst_peer_id,
                    ret,
                    Some(&mut backoff),
                    Some(&mut round),
                    &mut log_state,
                )
                .await
            {
                break;
            }
        }

        Ok(())
    }

    #[allow(dead_code)]
    #[tracing::instrument(skip(self))]
    async fn both_easy_sym(self: Arc<Self>, task_info: UdpPunchTaskInfo) -> Result<(), Error> {
        let mut backoff =
            BackOff::new(vec![1000, 1000, 2000, 4000, 4000, 8000, 8000, 16000, 64000]);
        let mut log_state = PunchFailureLog::default();

        loop {
            backoff.sleep_for_next_backoff().await;

            if self.should_skip_blacklisted(task_info.dst_peer_id) {
                break;
            }

            if self.try_cone_before_sym.load(Ordering::Relaxed) {
                let ret = punch_cone_to_cone(
                    self.runtime.clone(),
                    self.signaling.clone(),
                    task_info.dst_peer_id,
                )
                .await;
                let ret = self.map_client_result(task_info.dst_peer_id, ret);
                if self
                    .handle_punch_result(task_info.dst_peer_id, ret, None, None, &mut log_state)
                    .await
                {
                    break;
                }
                if self.should_skip_blacklisted(task_info.dst_peer_id) {
                    break;
                }
            }

            let mut is_busy = false;
            let ret = {
                let _lock = self.sym_punch_lock.lock().await;
                self.both_easy_sym_client
                    .do_hole_punching(
                        task_info.dst_peer_id,
                        task_info.my_nat_type,
                        task_info.dst_nat_type,
                        &mut is_busy,
                    )
                    .await
            };
            let ret = self.map_client_result(task_info.dst_peer_id, ret);

            if is_busy {
                backoff.rollback();
            } else if self
                .handle_punch_result(
                    task_info.dst_peer_id,
                    ret,
                    Some(&mut backoff),
                    None,
                    &mut log_state,
                )
                .await
            {
                break;
            }
        }

        Ok(())
    }
}

struct UdpHolePunchPeerTaskLauncher<P, S, T, R>(Arc<UdpHolePunchConnectorData<P, S, T, R>>)
where
    P: UdpHolePunchPeerSource + 'static,
    S: UdpHolePunchSignaling + 'static,
    T: UdpHolePunchTransportSink + 'static,
    R: UdpHolePunchRuntime;

impl<P, S, T, R> Clone for UdpHolePunchPeerTaskLauncher<P, S, T, R>
where
    P: UdpHolePunchPeerSource + 'static,
    S: UdpHolePunchSignaling + 'static,
    T: UdpHolePunchTransportSink + 'static,
    R: UdpHolePunchRuntime,
{
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

#[async_trait::async_trait]
impl<P, S, T, R> PeerTaskLauncher for UdpHolePunchPeerTaskLauncher<P, S, T, R>
where
    P: UdpHolePunchPeerSource + 'static,
    S: UdpHolePunchSignaling + 'static,
    T: UdpHolePunchTransportSink + 'static,
    R: UdpHolePunchRuntime,
{
    type CollectPeerItem = UdpPunchTaskInfo;
    type TaskRet = ();

    async fn collect_peers_need_task(&self) -> Vec<Self::CollectPeerItem> {
        let data = &self.0;
        let my_nat_type = data.stun.get_stun_info().udp_nat_type;
        let my_nat_type: UdpNatType = NatType::try_from(my_nat_type)
            .unwrap_or(NatType::Unknown)
            .into();
        if !my_nat_type.is_sym() {
            data.sym_to_cone_client.clear_udp_array().await;
        }

        // No `my_nat_type.is_open()` early return: in-band direct is driven by
        // measured connectivity, and an open (public) node still has to be the
        // initiator when it owns the lower peer id (see the filter below).

        data.blacklist.cleanup();

        let my_peer_id = data.peer_source.local_peer_id();
        let policy = data.peer_source.p2p_policy();
        let candidates = data.peer_source.candidates().await;
        // Deterministic direct-check initiator: only the lower peer id drives
        // ExchangeDirectCandidates (and therefore the mux session handshake).
        // The higher peer id only answers that RPC as the acceptor. Letting
        // both sides run a client check per peer would race two independent
        // check sockets to open the session and could leave each side waiting
        // on the peer's abandoned socket (see `DirectCheckMode`).
        let peers_to_connect =
            collect_udp_punch_tasks(my_peer_id, my_nat_type, policy, candidates, |peer_id| {
                data.blacklist.contains(peer_id)
            })
            .into_iter()
            .filter(|task| my_peer_id < task.dst_peer_id)
            .collect::<Vec<_>>();
        for task in &peers_to_connect {
            tracing::debug!(
                peer_id = task.dst_peer_id,
                peer_nat_type = ?task.dst_nat_type,
                ?my_nat_type,
                "found peer to do hole punching"
            );
        }

        peers_to_connect
    }

    async fn launch_task(
        &self,
        item: Self::CollectPeerItem,
    ) -> JoinHandle<Result<Self::TaskRet, Error>> {
        let data = self.0.clone();
        // The legacy NAT-type matrix has been retired; only in-band direct
        // attempts are collected.
        debug_assert!(item.direct);
        tokio::spawn(data.direct_attempt(item))
    }

    async fn all_task_done(&self) {
        self.0.sym_to_cone_client.clear_udp_array().await;
    }

    fn loop_interval_ms(&self) -> u64 {
        5000
    }
}

pub struct UdpHolePunchConnector<P, S, T, R>
where
    P: UdpHolePunchPeerSource + 'static,
    S: UdpHolePunchSignaling + 'static,
    T: UdpHolePunchTransportSink + 'static,
    R: UdpHolePunchRuntime,
{
    client: PeerTaskManager<UdpHolePunchPeerTaskLauncher<P, S, T, R>>,
}

impl<P, S, T, R> UdpHolePunchConnector<P, S, T, R>
where
    P: UdpHolePunchPeerSource + 'static,
    S: UdpHolePunchSignaling + 'static,
    T: UdpHolePunchTransportSink + 'static,
    R: UdpHolePunchRuntime,
{
    pub fn new(
        peer_source: Arc<P>,
        signaling: Arc<S>,
        transport_sink: Arc<T>,
        runtime: Arc<R>,
        stun: Arc<dyn StunInfoProvider>,
        sym_punch_lock: UdpSymPunchLock,
        external_signal: Option<Arc<ExternalTaskSignal>>,
    ) -> Self {
        let parts = Arc::new(UdpHolePunchConnectorParts {
            peer_source,
            signaling,
            transport_sink,
            runtime,
            stun,
            sym_punch_lock,
            try_cone_before_sym: AtomicBool::new(true),
        });
        let data = UdpHolePunchConnectorData::new(parts);
        Self {
            client: PeerTaskManager::new_with_external_signal(
                UdpHolePunchPeerTaskLauncher(data),
                external_signal,
            ),
        }
    }

    pub fn run_as_client(&self) {
        self.client.start();
    }

    pub async fn stop(&self) {
        self.client.stop().await;
    }
}

#[cfg(test)]
mod tests {
    use super::{PUNCH_FAILURE_LOG_INTERVAL, PunchFailureLog, UdpSymPunchLock};

    #[test]
    fn failure_log_throttles_bursts_and_reports_suppressed_counts() {
        let mut log = PunchFailureLog::default();
        let t0 = std::time::Instant::now();
        let first = log
            .record(t0, "signaling: timeout")
            .expect("first failure logs");
        assert_eq!((first.failures, first.suppressed), (1, 0));

        for i in 1..=10 {
            assert!(
                log.record(t0 + std::time::Duration::from_secs(i), "signaling: timeout")
                    .is_none(),
                "burst of identical reason within the window is suppressed"
            );
        }
        let later = t0 + PUNCH_FAILURE_LOG_INTERVAL + std::time::Duration::from_secs(1);
        let summary = log
            .record(later, "signaling: timeout")
            .expect("window summary");
        assert_eq!((summary.failures, summary.suppressed), (12, 10));

        assert!(
            log.record(
                later + std::time::Duration::from_secs(1),
                "signaling: timeout"
            )
            .is_none()
        );
        log.reset();
        assert!(
            log.record(
                later + std::time::Duration::from_secs(2),
                "signaling: timeout"
            )
            .is_some()
        );
    }

    #[test]
    fn failure_log_emits_immediately_when_reason_changes() {
        let mut log = PunchFailureLog::default();
        let t0 = std::time::Instant::now();
        assert!(log.record(t0, "signaling: timeout").is_some());
        assert!(
            log.record(t0 + std::time::Duration::from_secs(2), "signaling: timeout")
                .is_none()
        );
        assert!(
            log.record(t0 + std::time::Duration::from_secs(4), "signaling: timeout")
                .is_none()
        );

        // A different failure reason inside the 60s window must not be hidden.
        let changed = log
            .record(
                t0 + std::time::Duration::from_secs(6),
                "candidate check timed out",
            )
            .expect("reason change emits immediately");
        assert_eq!((changed.failures, changed.suppressed), (4, 0));

        // Switching back to an earlier reason also emits (reason changed again).
        assert!(
            log.record(t0 + std::time::Duration::from_secs(8), "signaling: timeout")
                .is_some()
        );
    }

    #[test]
    fn failure_log_normalizes_long_reasons_so_noise_does_not_defeat_dedup() {
        let mut log = PunchFailureLog::default();
        let t0 = std::time::Instant::now();
        let base = format!("err {}", "x".repeat(300));
        assert!(log.record(t0, &base).is_some());
        assert!(log.record(t0, &base).is_none());
    }

    #[test]
    fn symmetric_punch_locks_are_scoped_per_instance() {
        let first = UdpSymPunchLock::default();
        let first_clone = first.clone();
        let second = UdpSymPunchLock::default();

        let _first_guard = first.try_lock().unwrap();
        assert!(first_clone.try_lock().is_err());
        assert!(second.try_lock().is_ok());
    }
}
