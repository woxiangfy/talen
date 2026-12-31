use std::{
    sync::Arc,
    time::{Duration as StdDuration, Instant as StdInstant},
};

use anyhow::Error;
use dashmap::DashMap;
use quanta::Instant;
use tokio::task::JoinHandle;

use crate::{
    config::PeerId,
    foundation::task::{ExternalTaskSignal, PeerTaskLauncher, PeerTaskManager},
};

use crate::connectivity::hole_punch::policy::BackOff;

use super::{
    UdpHolePunchClientError, UdpHolePunchPeerSource, UdpHolePunchRuntime, UdpHolePunchSignaling,
    UdpHolePunchTransportSink, UdpPunchTaskInfo, collect_udp_punch_tasks,
    direct::run_direct_client_attempt, should_blacklist_signal_error,
};

const BLACKLIST_TIMEOUT_SEC: u64 = 3600;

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

    #[cfg(test)]
    pub(crate) fn reset(&mut self) {
        *self = Self::default();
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

struct UdpHolePunchConnectorData<P, S, T, R>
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
    blacklist: UdpHolePunchBlacklist,
}

impl<P, S, T, R> UdpHolePunchConnectorData<P, S, T, R>
where
    P: UdpHolePunchPeerSource + 'static,
    S: UdpHolePunchSignaling + 'static,
    T: UdpHolePunchTransportSink + 'static,
    R: UdpHolePunchRuntime,
{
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

    /// Candidate exchange + parallel connectivity checks.
    /// Each attempt either admits one transport (`Ok(true)`) or times out and
    /// retries after an exponential backoff.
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
        data.blacklist.cleanup();

        // No early return for open/public nodes: in-band direct is driven by
        // measured connectivity, and an open node still has to be the
        // initiator when it owns the lower peer id (see the filter below).
        let my_peer_id = data.peer_source.local_peer_id();
        let policy = data.peer_source.p2p_policy();
        let candidates = data.peer_source.candidates().await;
        // Deterministic direct-check initiator: the shared policy helper
        // drives ExchangeDirectCandidates from the designated side only
        // (lower peer id when both can initiate, or the active side when the
        // remote is passive). Letting both sides run a client check per peer
        // would race two independent check sockets to open the session.
        let peers_to_connect = collect_udp_punch_tasks(my_peer_id, policy, candidates, |peer_id| {
            data.blacklist.contains(peer_id)
        });
        for task in &peers_to_connect {
            tracing::debug!(peer_id = task.dst_peer_id, "found peer to do hole punching");
        }

        peers_to_connect
    }

    async fn launch_task(
        &self,
        item: Self::CollectPeerItem,
    ) -> JoinHandle<Result<Self::TaskRet, Error>> {
        let data = self.0.clone();
        tokio::spawn(data.direct_attempt(item))
    }

    async fn all_task_done(&self) {}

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
        external_signal: Option<Arc<ExternalTaskSignal>>,
    ) -> Self {
        let data = Arc::new(UdpHolePunchConnectorData {
            peer_source,
            signaling,
            transport_sink,
            runtime,
            blacklist: UdpHolePunchBlacklist::new(),
        });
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
    use super::{PUNCH_FAILURE_LOG_INTERVAL, PunchFailureLog};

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
}
