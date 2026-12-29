//! In-band direct Phase 2: candidate sanitising and the parallel check
//! driver (see `docs/inband-direct-design.md` §5.3).
//!
//! One attempt binds a candidate check socket, exchanges candidate lists and
//! attempt credentials over the authenticated `ExchangeDirectCandidates` RPC,
//! then probes every remote candidate from that socket. The peer answers only
//! probes carrying its live attempt credentials, and the first matching reply
//! marks the reply's source address as verified; the verified address is then
//! connected through the same socket (SYN/SACK), while the peer may also
//! connect to us after its own probe succeeded.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex, Weak},
};

use tokio::task::JoinHandle;
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};

use crate::{
    config::PeerId,
    foundation::time::sleep,
    socket::udp::{DirectAttemptId, DirectProbePacket, build_direct_probe_packet},
};

use super::{
    DirectCandidate, DirectCandidateKind, DirectCheckSocket, ExchangeDirectCandidates,
    UdpHolePunchClientError, UdpHolePunchClientResult, UdpHolePunchRuntime, UdpHolePunchSignaling,
    UdpHolePunchTransportSink,
};

/// Upper bound on candidates carried in one exchange, both directions.
pub(crate) const DIRECT_MAX_CANDIDATES: usize = 8;
/// Total lifetime of one check attempt.
pub(crate) const DIRECT_ATTEMPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// Interval between probe rounds.
pub(crate) const DIRECT_PROBE_INTERVAL: std::time::Duration = std::time::Duration::from_millis(200);

/// Which half of the direct check handshake one attempt performs.
///
/// A direct check is an asymmetric request/response exchange: the initiator
/// runs `ExchangeDirectCandidates` and owns the mux session handshake
/// (`connect` + `add_client_transport`), the responder answers the RPC and
/// owns the accepting half (`accept` + `add_server_transport`). Both halves
/// must never run in the same attempt: if both endpoints connect at once the
/// two sides create two distinct mux sessions (each side is the client of its
/// own SYN) and then present the mismatched session to the tunnel handshake,
/// which times out; if both endpoints accept at once neither ever sends the
/// SYN and both wait forever.
///
/// The role is fixed by the exchange direction (who called the RPC), not by
/// racing on `connect`/`accept`: only the lower peer id drives client checks
/// (see `connector.rs`), so exactly one initiator exists per peer pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DirectCheckMode {
    /// Initiator: probe, connect to the verified address, client handshake.
    Connect,
    /// Responder: probe, accept the initiator's SYN, server handshake.
    Accept,
}

fn kind_rank(kind: DirectCandidateKind) -> u32 {
    match kind {
        DirectCandidateKind::Host => 0,
        DirectCandidateKind::Mapped => 1,
        DirectCandidateKind::Reflected => 2,
    }
}

/// Base priority for a candidate of `kind` at `index` within that kind
/// (lower value is preferred): Host < Mapped < Reflected.
pub(crate) fn candidate_priority(kind: DirectCandidateKind, index: u32) -> u32 {
    kind_rank(kind) * 100 + index
}

/// Drop `Host` candidates that fall inside our own virtual/overlay network:
/// probing them would route raw check packets through the TUN/overlay tunnel
/// instead of a physical interface (tunnel-in-tunnel false positives).
pub(crate) fn filter_virtual_host_candidates(
    mut candidates: Vec<DirectCandidate>,
    is_virtual_ipv4: impl Fn(&Ipv4Addr) -> bool,
) -> Vec<DirectCandidate> {
    candidates.retain(|candidate| match (candidate.kind, candidate.addr.ip()) {
        (DirectCandidateKind::Host, IpAddr::V4(ip)) => !is_virtual_ipv4(&ip),
        _ => true,
    });
    candidates
}

fn is_usable_candidate_addr(kind: DirectCandidateKind, addr: &SocketAddr) -> bool {
    if addr.port() == 0 {
        return false;
    }
    let base_ok = match addr.ip() {
        IpAddr::V4(ip) => {
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_link_local())
        }
        IpAddr::V6(ip) => {
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_unicast_link_local())
        }
    };
    if !base_ok {
        return false;
    }
    // Host candidates legitimately include LAN private addresses (useful for
    // same-LAN peers). Mapped/Reflected candidates are observations of external
    // mappings: a private/CGNAT address there is unreachable from other networks
    // and only pollutes the exchanged candidate list (e.g. when a reflector
    // shares our LAN).
    match kind {
        DirectCandidateKind::Host => true,
        DirectCandidateKind::Mapped | DirectCandidateKind::Reflected => {
            super::is_public_unicast_observed_addr(*addr)
        }
    }
}

/// Sort by priority/kind, drop unusable and duplicate addresses (lowest
/// priority wins), and cap the list at [`DIRECT_MAX_CANDIDATES`]. The same
/// filter applies to local candidates before sending and to received
/// candidates before probing, so a peer cannot flood our probe list.
pub(crate) fn sanitize_direct_candidates(
    candidates: impl IntoIterator<Item = DirectCandidate>,
) -> Vec<DirectCandidate> {
    let mut candidates: Vec<DirectCandidate> = candidates
        .into_iter()
        .filter(|candidate| is_usable_candidate_addr(candidate.kind, &candidate.addr))
        .collect();
    candidates.sort_by_key(|candidate| {
        (
            candidate.priority,
            kind_rank(candidate.kind),
            candidate.addr,
        )
    });
    candidates.dedup_by_key(|candidate| candidate.addr);
    candidates.truncate(DIRECT_MAX_CANDIDATES);
    candidates
}

/// Client side of one direct attempt: prepare a local candidate check
/// socket, exchange candidates with `dst_peer_id`, then run the check.
///
/// `Ok(true)` means a direct session was admitted, `Ok(false)` means the
/// attempt had no usable remote candidate or timed out (caller backs off and
/// retries); signaling errors keep their domain classification so the caller
/// can apply the existing blacklist rule.
pub(crate) async fn run_direct_client_attempt<R, S, T>(
    runtime: Arc<R>,
    signaling: Arc<S>,
    transport_sink: Arc<T>,
    dst_peer_id: PeerId,
) -> UdpHolePunchClientResult<bool>
where
    R: UdpHolePunchRuntime,
    S: UdpHolePunchSignaling + 'static,
    T: UdpHolePunchTransportSink + 'static,
{
    let coordinator = runtime.direct_check_coordinator();
    let check_guard = coordinator
        .as_ref()
        .map(|coordinator| coordinator.begin_check(dst_peer_id));
    let local = DirectAttemptId::random();
    let Some(setup) = runtime.prepare_direct_check(local).await? else {
        tracing::debug!(
            dst_peer_id,
            "in-band direct: runtime cannot prepare a check socket"
        );
        return Ok(false);
    };
    let local_candidates = sanitize_direct_candidates(setup.candidates);
    let result = match signaling
        .exchange_direct_candidates(
            dst_peer_id,
            ExchangeDirectCandidates {
                local,
                candidates: local_candidates,
            },
        )
        .await
    {
        Ok(result) => result,
        Err(error) => {
            setup.socket.finish();
            return Err(UdpHolePunchClientError::Signaling(error));
        }
    };
    let remote_candidates =
        filter_virtual_host_candidates(sanitize_direct_candidates(result.candidates), |ip| {
            runtime.is_virtual_network_ipv4(ip)
        });
    if remote_candidates.is_empty() {
        tracing::debug!(
            dst_peer_id,
            "in-band direct: peer returned no usable direct candidates"
        );
        setup.socket.finish();
        return Ok(false);
    }
    tracing::debug!(
        ?dst_peer_id,
        remote_candidates = remote_candidates.len(),
        "in-band direct: starting candidate check"
    );
    run_direct_attempt_with_guard(
        local,
        result.remote,
        setup.socket,
        remote_candidates,
        transport_sink,
        check_guard,
        DirectCheckMode::Connect,
    )
    .await
    .map_err(UdpHolePunchClientError::Other)
}

async fn send_direct_probes(
    socket: &dyn DirectCheckSocket,
    probe: &[u8; crate::socket::udp::DIRECT_PROBE_PACKET_LEN],
    candidates: &[DirectCandidate],
) {
    for candidate in candidates {
        if let Err(err) = socket.send_raw(probe, candidate.addr).await {
            tracing::debug!(
                ?err,
                target = %candidate.addr,
                "in-band direct: failed to send check probe"
            );
        }
    }
}

/// Drive one check attempt over an already bound candidate socket.
///
/// Both directions are active: we probe every remote candidate and accept a
/// session the peer initiates, and we connect to the first address whose
/// matching reply verified it (which may be a peer-reflexive address absent
/// from the exchanged candidate list).
/// Kept for tests and as a reference for the combined Connect-direction
/// attempt; production goes through `run_direct_attempt_with_guard` with an
/// explicit mode.
#[allow(dead_code)]
pub(crate) async fn run_direct_attempt<T>(
    local: DirectAttemptId,
    remote: DirectAttemptId,
    socket: Arc<dyn DirectCheckSocket>,
    remote_candidates: Vec<DirectCandidate>,
    transport_sink: Arc<T>,
) -> anyhow::Result<bool>
where
    T: UdpHolePunchTransportSink + 'static,
{
    run_direct_attempt_with_guard(
        local,
        remote,
        socket,
        remote_candidates,
        transport_sink,
        None,
        DirectCheckMode::Connect,
    )
    .await
}

struct FinishSocketOnDrop(Arc<dyn DirectCheckSocket>);

impl Drop for FinishSocketOnDrop {
    fn drop(&mut self) {
        self.0.finish();
    }
}

pub(crate) async fn run_direct_attempt_with_guard<T>(
    local: DirectAttemptId,
    remote: DirectAttemptId,
    socket: Arc<dyn DirectCheckSocket>,
    remote_candidates: Vec<DirectCandidate>,
    transport_sink: Arc<T>,
    check_guard: Option<PeerCheckGuard>,
    mode: DirectCheckMode,
) -> anyhow::Result<bool>
where
    T: UdpHolePunchTransportSink + 'static,
{
    let _finish_on_drop = FinishSocketOnDrop(socket.clone());
    socket.set_remote_attempt(remote);
    let cancel = check_guard
        .as_ref()
        .map(PeerCheckGuard::cancel_token)
        .unwrap_or_default();
    run_direct_attempt_inner(
        local,
        remote,
        socket,
        remote_candidates,
        transport_sink,
        cancel,
        check_guard,
        mode,
    )
    .await
}

async fn connect_and_admit<T>(
    socket: Arc<dyn DirectCheckSocket>,
    confirmed_addr: SocketAddr,
    transport_sink: Arc<T>,
    cancel: CancellationToken,
    check_guard: Option<PeerCheckGuard>,
) -> anyhow::Result<bool>
where
    T: UdpHolePunchTransportSink + 'static,
{
    let punched = socket.connect(confirmed_addr).await?;
    if cancel.is_cancelled() {
        return Ok(false);
    }
    // Claim admission BEFORE starting the handshake so a stale overlapping
    // check cannot open a duplicate session in parallel.
    let claimed = check_guard
        .as_ref()
        .is_none_or(PeerCheckGuard::try_claim_admission);
    if !claimed {
        return Ok(false);
    }
    let (connected, requested_url) = punched.into_connected();
    let result = tokio::select! {
        biased;
        _ = cancel.cancelled() => Ok(false),
        result = transport_sink.add_client_transport(connected, requested_url) => {
            result.map(|_| true)
        }
    };
    if !matches!(result, Ok(true))
        && let Some(guard) = &check_guard
    {
        guard.release_admission();
    }
    result
}

async fn accept_and_admit<T>(
    socket: Arc<dyn DirectCheckSocket>,
    transport_sink: Arc<T>,
    cancel: CancellationToken,
    check_guard: Option<PeerCheckGuard>,
) -> anyhow::Result<bool>
where
    T: UdpHolePunchTransportSink + 'static,
{
    let punched = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Ok(false),
        result = socket.accept() => result?,
    };
    if cancel.is_cancelled() {
        return Ok(false);
    }
    let claimed = check_guard
        .as_ref()
        .is_none_or(PeerCheckGuard::try_claim_admission);
    if !claimed {
        return Ok(false);
    }
    let remote_addr = punched.peer_addr();
    let (connected, requested_url) = punched.into_connected();
    let result = tokio::select! {
        biased;
        _ = cancel.cancelled() => Ok(false),
        result = transport_sink.add_server_transport(connected, requested_url) => {
            result.map(|_| true)
        }
    };
    if matches!(result, Ok(true)) {
        tracing::info!(%remote_addr, "in-band direct check accepted a peer session");
    } else if let Some(guard) = &check_guard {
        guard.release_admission();
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn run_direct_attempt_inner<T>(
    local: DirectAttemptId,
    remote: DirectAttemptId,
    socket: Arc<dyn DirectCheckSocket>,
    remote_candidates: Vec<DirectCandidate>,
    transport_sink: Arc<T>,
    cancel: CancellationToken,
    check_guard: Option<PeerCheckGuard>,
    mode: DirectCheckMode,
) -> anyhow::Result<bool>
where
    T: UdpHolePunchTransportSink + 'static,
{
    // `DirectProbePacket::probe(target, source)`: the peer's attempt is the
    // target, ours is the source that the peer's reply must carry back.
    let probe = build_direct_probe_packet(&DirectProbePacket::probe(remote, local));
    tracing::debug!(
        local_attempt = local.attempt_id,
        remote_attempt = remote.attempt_id,
        ?mode,
        "in-band direct: check mode resolved"
    );
    send_direct_probes(socket.as_ref(), &probe, &remote_candidates).await;
    let deadline = sleep(DIRECT_ATTEMPT_TIMEOUT);
    tokio::pin!(deadline);

    match mode {
        DirectCheckMode::Connect => {
            let mut verified = socket.verified_addr();
            loop {
                if cancel.is_cancelled() {
                    return Ok(false);
                }
                let confirmed = { *verified.borrow_and_update() };
                if let Some(confirmed_addr) = confirmed {
                    let connect = connect_and_admit(
                        socket.clone(),
                        confirmed_addr,
                        transport_sink.clone(),
                        cancel.clone(),
                        check_guard.clone(),
                    );
                    tokio::pin!(connect);
                    let result = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return Ok(false),
                        result = &mut connect => result,
                        _ = &mut deadline => return Ok(false),
                    };
                    return match result {
                        Ok(true) => {
                            tracing::info!(remote_addr = %confirmed_addr, "in-band direct check connected");
                            Ok(true)
                        }
                        Ok(false) => Ok(false),
                        Err(err) => {
                            tracing::debug!(
                                ?err,
                                remote_addr = %confirmed_addr,
                                "in-band direct: connect to verified address failed"
                            );
                            Ok(false)
                        }
                    };
                }

                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Ok(false),
                    changed = verified.changed() => {
                        if changed.is_err() {
                            return Ok(false);
                        }
                    }
                    _ = sleep(DIRECT_PROBE_INTERVAL) => {
                        send_direct_probes(socket.as_ref(), &probe, &remote_candidates).await;
                    }
                    _ = &mut deadline => return Ok(false),
                }
            }
        }
        DirectCheckMode::Accept => {
            let accept_task: JoinHandle<anyhow::Result<bool>> = {
                let socket = socket.clone();
                let transport_sink = transport_sink.clone();
                let cancel = cancel.clone();
                let check_guard = check_guard.clone();
                tokio::spawn(async move {
                    accept_and_admit(socket, transport_sink, cancel, check_guard).await
                })
            };
            let mut accept_task = AbortOnDropHandle::new(accept_task);
            loop {
                if cancel.is_cancelled() {
                    return Ok(false);
                }
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Ok(false),
                    result = &mut accept_task => {
                        return match result {
                            Ok(Ok(accepted)) => Ok(accepted),
                            Ok(Err(err)) => Err(err),
                            Err(err) => Err(anyhow::anyhow!("direct check accept task failed: {err}")),
                        };
                    }
                    _ = sleep(DIRECT_PROBE_INTERVAL) => {
                        send_direct_probes(socket.as_ref(), &probe, &remote_candidates).await;
                    }
                    _ = &mut deadline => return Ok(false),
                }
            }
        }
    }
}

/// Coordinates concurrent client and RPC-responder direct checks per peer:
///
/// - `responders` keeps at most one RPC responder task per remote peer; a new
///   candidate exchange aborts the superseded responder task.
/// - `checks` tracks live checks for a peer; admission is claimed atomically
///   before a tunnel handshake starts, cancelling all sibling checks so they
///   neither open duplicate sessions nor cross packets into an active handshake.
pub struct DirectCheckCoordinator {
    inner: Mutex<DirectCheckCoordinatorInner>,
}

#[derive(Default)]
struct DirectCheckCoordinatorInner {
    next_seq: u64,
    responders: HashMap<PeerId, (u32, tokio::task::AbortHandle)>,
    checks: HashMap<PeerId, PeerCheckGroup>,
}

#[derive(Default)]
struct PeerCheckGroup {
    admission_owner: Option<u64>,
    tokens: Vec<(u64, CancellationToken)>,
}

impl DirectCheckCoordinator {
    pub(crate) fn new() -> Self {
        Self {
            inner: Mutex::new(DirectCheckCoordinatorInner::default()),
        }
    }

    pub(crate) fn begin_check(self: &Arc<Self>, peer_id: PeerId) -> PeerCheckGuard {
        let mut inner = self.inner.lock().unwrap();
        inner.next_seq = inner.next_seq.wrapping_add(1);
        let seq = inner.next_seq;
        let token = CancellationToken::new();
        inner
            .checks
            .entry(peer_id)
            .or_default()
            .tokens
            .push((seq, token.clone()));
        PeerCheckGuard {
            inner: Arc::new(PeerCheckRegistration {
                peer_id,
                seq,
                token,
                coordinator: Arc::downgrade(self),
            }),
        }
    }

    /// Register a spawned responder task for `peer_id`, aborting the previous
    /// responder task for the same peer. Keyed by the responder's local
    /// `DirectAttemptId.attempt_id` so stale completions never evict a newer
    /// registration.
    pub(crate) fn register_responder(
        &self,
        peer_id: PeerId,
        attempt_id: u32,
        abort_handle: tokio::task::AbortHandle,
    ) {
        let mut inner = self.inner.lock().unwrap();
        if let Some((_, previous)) = inner.responders.insert(peer_id, (attempt_id, abort_handle)) {
            previous.abort();
        }
    }

    /// Abort the responder task currently running for `peer_id`, if any.
    /// Used when a newer inbound candidate exchange supersedes the previous
    /// responder before its replacement task is spawned (e.g. while the new
    /// request is still preparing candidates), so the stale responder stops
    /// holding its candidate port and dial workers during that window.
    pub(crate) fn abort_responder(&self, peer_id: PeerId) {
        let mut inner = self.inner.lock().unwrap();
        if let Some((_, previous)) = inner.responders.remove(&peer_id) {
            previous.abort();
        }
    }

    /// Returns `true` when `attempt_id` is still the registered responder for
    /// `peer_id`. Stale completions return `false` and must not record failure
    /// cooldowns for a newer attempt.
    pub(crate) fn finish_responder(&self, peer_id: PeerId, attempt_id: u32) -> bool {
        let mut inner = self.inner.lock().unwrap();
        if inner
            .responders
            .get(&peer_id)
            .is_some_and(|(registered, _)| *registered == attempt_id)
        {
            inner.responders.remove(&peer_id);
            true
        } else {
            false
        }
    }

    fn try_claim_admission(&self, peer_id: PeerId, claimant_seq: u64) -> bool {
        let mut inner = self.inner.lock().unwrap();
        let Some(group) = inner.checks.get_mut(&peer_id) else {
            return false;
        };
        if group.admission_owner.is_some() {
            return false;
        }
        group.admission_owner = Some(claimant_seq);
        for (seq, token) in &group.tokens {
            if *seq != claimant_seq {
                token.cancel();
            }
        }
        true
    }

    fn release_admission(&self, peer_id: PeerId, claimant_seq: u64) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(group) = inner.checks.get_mut(&peer_id)
            && group.admission_owner == Some(claimant_seq)
        {
            group.admission_owner = None;
        }
    }

    fn remove_check(&self, peer_id: PeerId, seq: u64) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(group) = inner.checks.get_mut(&peer_id) {
            group.tokens.retain(|(entry_seq, _)| *entry_seq != seq);
            if group.admission_owner == Some(seq) {
                // The admitted check went away without an explicit release
                // (e.g. its task was aborted mid-handshake): clear the claim
                // so a still-live sibling is not blocked behind a dead seq.
                group.admission_owner = None;
            }
            if group.tokens.is_empty() {
                inner.checks.remove(&peer_id);
            }
        }
    }

    #[cfg(test)]
    fn active_check_count(&self, peer_id: PeerId) -> usize {
        self.inner
            .lock()
            .unwrap()
            .checks
            .get(&peer_id)
            .map_or(0, |group| group.tokens.len())
    }

    #[cfg(test)]
    fn responder_count(&self) -> usize {
        self.inner.lock().unwrap().responders.len()
    }
}

pub(crate) struct PeerCheckGuard {
    inner: Arc<PeerCheckRegistration>,
}

impl Clone for PeerCheckGuard {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

struct PeerCheckRegistration {
    peer_id: PeerId,
    seq: u64,
    token: CancellationToken,
    coordinator: Weak<DirectCheckCoordinator>,
}

impl PeerCheckGuard {
    pub(crate) fn cancel_token(&self) -> CancellationToken {
        self.inner.token.clone()
    }

    pub(crate) fn try_claim_admission(&self) -> bool {
        self.inner.coordinator.upgrade().is_some_and(|coordinator| {
            coordinator.try_claim_admission(self.inner.peer_id, self.inner.seq)
        })
    }

    pub(crate) fn release_admission(&self) {
        if let Some(coordinator) = self.inner.coordinator.upgrade() {
            coordinator.release_admission(self.inner.peer_id, self.inner.seq);
        }
    }
}

impl Drop for PeerCheckRegistration {
    fn drop(&mut self) {
        if let Some(coordinator) = self.coordinator.upgrade() {
            coordinator.remove_check(self.peer_id, self.seq);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        net::Ipv4Addr,
        sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use async_trait::async_trait;
    use tokio::sync::watch;

    use crate::{
        connectivity::{
            hole_punch::udp::{
                DirectCheckSetup, ExchangeDirectCandidatesResult, UdpHolePunchSignalError,
                UdpPunchSocket,
            },
            transport::ConnectedUdpSession,
        },
        socket::udp::{
            DIRECT_PROBE_PACKET_LEN, DirectProbeKind, DirectProbePacket, UdpSession,
            UdpSessionKind, VirtualUdpSocket, parse_direct_probe_packet,
        },
    };

    use super::*;

    fn candidate(kind: DirectCandidateKind, addr: &str, priority: u32) -> DirectCandidate {
        DirectCandidate {
            kind,
            addr: addr.parse().unwrap(),
            priority,
            source_peer_id: None,
        }
    }

    #[test]
    fn sanitize_filters_sorts_dedups_and_caps_candidates() {
        let mut input = vec![
            candidate(DirectCandidateKind::Reflected, "203.0.113.9:4000", 200),
            candidate(DirectCandidateKind::Host, "0.0.0.0:11010", 0),
            candidate(DirectCandidateKind::Host, "127.0.0.1:11010", 1),
            candidate(DirectCandidateKind::Host, "224.0.0.1:11010", 2),
            candidate(DirectCandidateKind::Host, "192.168.1.5:0", 3),
            candidate(DirectCandidateKind::Host, "169.254.1.2:11010", 4),
            candidate(DirectCandidateKind::Host, "255.255.255.255:11010", 5),
            candidate(DirectCandidateKind::Mapped, "198.51.100.7:41000", 100),
            candidate(DirectCandidateKind::Host, "192.168.1.5:11010", 6),
            // Same address as the mapped one with worse priority is dropped.
            candidate(DirectCandidateKind::Reflected, "198.51.100.7:41000", 500),
        ];
        for index in 0..16u8 {
            input.push(candidate(
                DirectCandidateKind::Reflected,
                &format!("203.0.113.{}:{}", index + 10, 5000 + u16::from(index)),
                300 + u32::from(index),
            ));
        }
        let sanitized = sanitize_direct_candidates(input);
        assert_eq!(sanitized.len(), DIRECT_MAX_CANDIDATES);
        assert_eq!(
            sanitized[0],
            candidate(DirectCandidateKind::Host, "192.168.1.5:11010", 6)
        );
        assert_eq!(
            sanitized[1],
            candidate(DirectCandidateKind::Mapped, "198.51.100.7:41000", 100)
        );
        assert_eq!(
            sanitized[2],
            candidate(DirectCandidateKind::Reflected, "203.0.113.9:4000", 200)
        );
        let unique: std::collections::HashSet<_> = sanitized.iter().map(|item| item.addr).collect();
        assert_eq!(unique.len(), sanitized.len());
        assert!(
            sanitized
                .iter()
                .all(|item| item.addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
    }

    #[test]
    fn sanitize_drops_non_public_mapped_and_reflected_keeps_private_host() {
        let input = vec![
            candidate(DirectCandidateKind::Host, "192.168.1.5:11010", 0),
            candidate(DirectCandidateKind::Mapped, "172.31.17.88:41000", 100),
            candidate(DirectCandidateKind::Reflected, "172.31.17.88:40000", 200),
            candidate(DirectCandidateKind::Reflected, "100.64.1.2:40001", 300),
            candidate(DirectCandidateKind::Reflected, "203.0.113.30:40002", 400),
        ];
        let sanitized = sanitize_direct_candidates(input);
        let addrs: Vec<_> = sanitized.iter().map(|item| item.addr).collect();
        assert_eq!(
            addrs,
            vec![
                "192.168.1.5:11010".parse().unwrap(),
                "203.0.113.30:40002".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn candidate_priorities_keep_host_before_mapped_before_reflected() {
        assert!(candidate_priority(DirectCandidateKind::Host, 5) < 100);
        assert!(candidate_priority(DirectCandidateKind::Mapped, 0) >= 100);
        assert!(candidate_priority(DirectCandidateKind::Reflected, 0) >= 200);
        assert!(
            candidate_priority(DirectCandidateKind::Mapped, 0)
                < candidate_priority(DirectCandidateKind::Reflected, 0)
        );
    }

    struct MockUdpSocket {
        local_addr: SocketAddr,
    }

    #[async_trait]
    impl VirtualUdpSocket for MockUdpSocket {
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

    fn punched(remote: SocketAddr) -> UdpPunchSocket {
        let socket = Arc::new(MockUdpSocket {
            local_addr: SocketAddr::from(([127, 0, 0, 1], 15000)),
        });
        let session =
            UdpSession::identity_standalone(socket, remote, UdpSessionKind::EasyTierMux).unwrap();
        UdpPunchSocket::new(session, remote, ())
    }

    type FakeConnectFn = Arc<dyn Fn() -> anyhow::Result<UdpPunchSocket> + Send + Sync>;

    struct FakeCheckSocket {
        verified_tx: watch::Sender<Option<SocketAddr>>,
        probes: Mutex<Vec<(SocketAddr, DirectProbePacket)>>,
        connect_to: Mutex<Option<SocketAddr>>,
        accepted: AtomicUsize,
        finished: AtomicUsize,
        connect: Mutex<Option<FakeConnectFn>>,
        accept_peer: Mutex<Option<SocketAddr>>,
    }

    impl FakeCheckSocket {
        fn new() -> Self {
            let (verified_tx, _) = watch::channel(None);
            Self {
                verified_tx,
                probes: Mutex::new(Vec::new()),
                connect_to: Mutex::new(None),
                accepted: AtomicUsize::new(0),
                finished: AtomicUsize::new(0),
                connect: Mutex::new(None),
                accept_peer: Mutex::new(None),
            }
        }

        /// Make `accept()` resolve immediately with a punched session from
        /// `peer`, mimicking an initiator SYN arriving at the check socket.
        fn accept_from(&self, peer: SocketAddr) {
            *self.accept_peer.lock().unwrap() = Some(peer);
        }
    }

    #[async_trait]
    impl DirectCheckSocket for FakeCheckSocket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(SocketAddr::from(([127, 0, 0, 1], 15000)))
        }

        async fn send_raw(&self, data: &[u8], target: SocketAddr) -> io::Result<usize> {
            assert_eq!(data.len(), DIRECT_PROBE_PACKET_LEN);
            let packet = parse_direct_probe_packet(data).expect("valid TLD1 probe");
            self.probes.lock().unwrap().push((target, packet));
            Ok(data.len())
        }

        async fn connect(&self, remote: SocketAddr) -> anyhow::Result<UdpPunchSocket> {
            *self.connect_to.lock().unwrap() = Some(remote);
            let connect = self.connect.lock().unwrap().clone();
            match connect {
                Some(connect) => connect(),
                None => Ok(punched(remote)),
            }
        }

        async fn accept(&self) -> anyhow::Result<UdpPunchSocket> {
            self.accepted.fetch_add(1, Ordering::SeqCst);
            let peer = *self.accept_peer.lock().unwrap();
            match peer {
                Some(peer) => Ok(punched(peer)),
                None => std::future::pending().await,
            }
        }

        fn set_remote_attempt(&self, _remote: DirectAttemptId) {}

        fn verified_addr(&self) -> watch::Receiver<Option<SocketAddr>> {
            self.verified_tx.subscribe()
        }

        fn finish(&self) {
            self.finished.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[derive(Default)]
    struct RecordSink {
        clients: AtomicUsize,
        servers: AtomicUsize,
    }

    #[async_trait]
    impl UdpHolePunchTransportSink for RecordSink {
        async fn add_client_transport(
            &self,
            _connected: ConnectedUdpSession,
            _requested_url: url::Url,
        ) -> anyhow::Result<()> {
            self.clients.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        async fn add_server_transport(
            &self,
            _connected: ConnectedUdpSession,
            _requested_url: url::Url,
        ) -> anyhow::Result<()> {
            self.servers.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn verified_reply_connects_admits_and_stops_after_finish() {
        let socket = Arc::new(FakeCheckSocket::new());
        let remote = SocketAddr::from(([203, 0, 113, 1], 40000));
        socket.verified_tx.send_replace(Some(remote));
        let sink = Arc::new(RecordSink::default());

        let local = DirectAttemptId::random();
        let remote_creds = DirectAttemptId::random();
        let candidates = vec![
            candidate(DirectCandidateKind::Host, "192.168.1.5:11010", 0),
            candidate(DirectCandidateKind::Reflected, "203.0.113.2:41000", 200),
        ];
        let result = run_direct_attempt(
            local,
            remote_creds,
            socket.clone(),
            candidates.clone(),
            sink.clone(),
        )
        .await
        .unwrap();
        assert!(result);
        assert_eq!(*socket.connect_to.lock().unwrap(), Some(remote));
        assert_eq!(sink.clients.load(Ordering::SeqCst), 1);
        assert_eq!(sink.servers.load(Ordering::SeqCst), 0);
        assert_eq!(socket.finished.load(Ordering::SeqCst), 1);
        // Every remote candidate was probed at least once from the socket, and
        // the probe targets the peer attempt while carrying ours as the source.
        let probes = socket.probes.lock().unwrap();
        for candidate in candidates {
            assert!(probes.iter().any(|(addr, packet)| {
                *addr == candidate.addr
                    && packet.kind == DirectProbeKind::Probe
                    && packet.target == remote_creds
                    && packet.source == local
            }));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn failed_connect_is_reported_without_admitting() {
        let socket = Arc::new(FakeCheckSocket::new());
        let remote = SocketAddr::from(([203, 0, 113, 1], 40000));
        socket.verified_tx.send_replace(Some(remote));
        *socket.connect.lock().unwrap() = Some(Arc::new(|| anyhow::bail!("mock connect failure")));
        let sink = Arc::new(RecordSink::default());

        let result = run_direct_attempt(
            DirectAttemptId::random(),
            DirectAttemptId::random(),
            socket.clone(),
            vec![candidate(DirectCandidateKind::Host, "192.168.1.5:11010", 0)],
            sink.clone(),
        )
        .await
        .unwrap();
        assert!(!result);
        assert_eq!(sink.clients.load(Ordering::SeqCst), 0);
        assert_eq!(socket.finished.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn attempt_times_out_and_releases_state_when_nothing_verifies() {
        let socket = Arc::new(FakeCheckSocket::new());
        let sink = Arc::new(RecordSink::default());
        let result = run_direct_attempt(
            DirectAttemptId::random(),
            DirectAttemptId::random(),
            socket.clone(),
            vec![candidate(DirectCandidateKind::Host, "192.168.1.5:11010", 0)],
            sink.clone(),
        )
        .await
        .unwrap();
        assert!(!result);
        assert_eq!(sink.clients.load(Ordering::SeqCst), 0);
        assert_eq!(socket.finished.load(Ordering::SeqCst), 1);
        assert!(socket.probes.lock().unwrap().len() > 1);
    }

    #[derive(Default)]
    struct RecordingSignaling {
        requests: Mutex<Vec<ExchangeDirectCandidates>>,
        reply_candidates: Mutex<Vec<DirectCandidate>>,
    }

    #[async_trait]
    impl UdpHolePunchSignaling for RecordingSignaling {
        async fn select_punch_listener(
            &self,
            _dst_peer_id: PeerId,
            _request: super::super::SelectPunchListener,
        ) -> Result<super::super::SelectPunchListenerResponse, UdpHolePunchSignalError> {
            unimplemented!("not used by direct attempt tests")
        }

        async fn send_punch_packet_cone(
            &self,
            _dst_peer_id: PeerId,
            _request: super::super::SendPunchPacketCone,
        ) -> Result<(), UdpHolePunchSignalError> {
            unimplemented!("not used by direct attempt tests")
        }

        async fn send_punch_packet_hard_sym(
            &self,
            _dst_peer_id: PeerId,
            _request: super::super::SendPunchPacketHardSym,
        ) -> Result<super::super::SendPunchPacketHardSymResponse, UdpHolePunchSignalError> {
            unimplemented!("not used by direct attempt tests")
        }

        async fn send_punch_packet_easy_sym(
            &self,
            _dst_peer_id: PeerId,
            _request: super::super::SendPunchPacketEasySym,
        ) -> Result<(), UdpHolePunchSignalError> {
            unimplemented!("not used by direct attempt tests")
        }

        async fn send_punch_packet_both_easy_sym(
            &self,
            _dst_peer_id: PeerId,
            _request: super::super::SendPunchPacketBothEasySym,
        ) -> Result<super::super::SendPunchPacketBothEasySymResponse, UdpHolePunchSignalError>
        {
            unimplemented!("not used by direct attempt tests")
        }

        async fn exchange_direct_candidates(
            &self,
            _dst_peer_id: PeerId,
            request: ExchangeDirectCandidates,
        ) -> Result<ExchangeDirectCandidatesResult, UdpHolePunchSignalError> {
            self.requests.lock().unwrap().push(request);
            Ok(ExchangeDirectCandidatesResult {
                remote: DirectAttemptId::random(),
                candidates: self.reply_candidates.lock().unwrap().clone(),
            })
        }
    }

    #[derive(Default)]
    struct FakeRuntime {
        prepare: Mutex<Option<SignalingSetup>>,
        prepared: AtomicUsize,
        coordinator: Option<Arc<DirectCheckCoordinator>>,
        virtual_ipv4s: Vec<Ipv4Addr>,
    }

    struct SignalingSetup {
        socket: Arc<FakeCheckSocket>,
        candidates: Vec<DirectCandidate>,
    }

    #[async_trait]
    impl UdpHolePunchRuntime for FakeRuntime {
        type Socket = MockUdpSocket;

        fn direct_check_coordinator(&self) -> Option<Arc<DirectCheckCoordinator>> {
            self.coordinator.clone()
        }

        fn is_virtual_network_ipv4(&self, ip: &Ipv4Addr) -> bool {
            self.virtual_ipv4s.contains(ip)
        }

        async fn prepare_direct_check(
            &self,
            _local: DirectAttemptId,
        ) -> anyhow::Result<Option<DirectCheckSetup>> {
            self.prepared.fetch_add(1, Ordering::SeqCst);
            Ok(self
                .prepare
                .lock()
                .unwrap()
                .take()
                .map(|setup| DirectCheckSetup {
                    socket: setup.socket,
                    candidates: setup.candidates,
                }))
        }

        async fn bind_udp(
            &self,
            _options: crate::socket::udp::UdpBindOptions,
        ) -> anyhow::Result<Arc<Self::Socket>> {
            unimplemented!("not used by direct attempt tests")
        }

        async fn resolve_udp_public_addr(
            &self,
            _socket: Arc<Self::Socket>,
        ) -> anyhow::Result<super::super::UdpResolvedPublicAddr> {
            unimplemented!("not used by direct attempt tests")
        }

        async fn create_listener(
            &self,
            _prefer_port_mapping: bool,
        ) -> anyhow::Result<super::super::UdpPunchListener<Self::Socket>> {
            unimplemented!("not used by direct attempt tests")
        }

        async fn create_port_bound_listener(
            &self,
            _port: u16,
        ) -> anyhow::Result<super::super::UdpPunchListener<Self::Socket>> {
            unimplemented!("not used by direct attempt tests")
        }

        async fn connect_with_socket(
            &self,
            _socket: Arc<Self::Socket>,
            _remote: SocketAddr,
        ) -> anyhow::Result<UdpPunchSocket> {
            unimplemented!("not used by direct attempt tests")
        }
    }

    #[tokio::test(start_paused = true)]
    async fn client_attempt_exchanges_candidates_and_handles_empty_reply() {
        let socket = Arc::new(FakeCheckSocket::new());
        let runtime = Arc::new(FakeRuntime {
            prepare: Mutex::new(Some(SignalingSetup {
                socket: socket.clone(),
                candidates: vec![
                    candidate(DirectCandidateKind::Host, "0.0.0.0:1", 0),
                    candidate(DirectCandidateKind::Host, "192.168.1.5:11010", 1),
                ],
            })),
            prepared: AtomicUsize::new(0),
            ..FakeRuntime::default()
        });
        let signaling = Arc::new(RecordingSignaling::default());
        let sink = Arc::new(RecordSink::default());

        let result = run_direct_client_attempt(runtime.clone(), signaling.clone(), sink.clone(), 9)
            .await
            .unwrap();
        assert!(!result);
        assert_eq!(runtime.prepared.load(Ordering::SeqCst), 1);
        assert_eq!(socket.finished.load(Ordering::SeqCst), 1);
        {
            let requests = signaling.requests.lock().unwrap();
            assert_eq!(requests.len(), 1);
            // Local candidates are sanitised before sending.
            assert_eq!(
                requests[0].candidates,
                vec![candidate(DirectCandidateKind::Host, "192.168.1.5:11010", 1)]
            );
        }

        // A runtime without candidate check support fails closed.
        socket.finished.store(0, Ordering::SeqCst);
        let runtime = Arc::new(FakeRuntime {
            prepare: Mutex::new(None),
            prepared: AtomicUsize::new(0),
            ..FakeRuntime::default()
        });
        let result = run_direct_client_attempt(runtime, signaling.clone(), sink, 9)
            .await
            .unwrap();
        assert!(!result);
        assert_eq!(signaling.requests.lock().unwrap().len(), 1);
    }
    #[test]
    fn filter_virtual_host_candidates_only_drops_virtual_host_ips() {
        let filtered = filter_virtual_host_candidates(
            vec![
                candidate(DirectCandidateKind::Host, "10.10.16.1:49237", 0),
                candidate(DirectCandidateKind::Host, "192.168.1.5:49237", 1),
                candidate(DirectCandidateKind::Mapped, "203.0.113.7:40000", 100),
            ],
            |ip| *ip == Ipv4Addr::new(10, 10, 16, 1),
        );
        let addrs: Vec<_> = filtered.iter().map(|c| c.addr).collect();
        assert_eq!(
            addrs,
            vec![
                "192.168.1.5:49237".parse().unwrap(),
                "203.0.113.7:40000".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn coordinator_admission_cancels_only_sibling_checks_of_same_peer() {
        let coordinator = Arc::new(DirectCheckCoordinator::new());
        let first = coordinator.begin_check(42);
        let sibling = coordinator.begin_check(42);
        let other_peer = coordinator.begin_check(99);
        assert_eq!(coordinator.active_check_count(42), 2);

        assert!(first.try_claim_admission());
        assert!(!sibling.try_claim_admission());
        assert!(!first.cancel_token().is_cancelled());
        assert!(sibling.cancel_token().is_cancelled());
        assert!(!other_peer.cancel_token().is_cancelled());

        drop(first);
        drop(sibling);
        assert_eq!(coordinator.active_check_count(42), 0);
        assert_eq!(coordinator.active_check_count(99), 1);
        drop(other_peer);
        assert_eq!(coordinator.active_check_count(99), 0);
    }

    #[test]
    fn dropping_an_admitted_check_releases_admission_for_live_sibling() {
        let coordinator = Arc::new(DirectCheckCoordinator::new());
        let first = coordinator.begin_check(21);
        let second = coordinator.begin_check(21);
        assert!(first.try_claim_admission());
        assert!(!second.try_claim_admission());

        // Aborted mid-handshake: the claim disappears with the guard instead
        // of pinning the peer to a dead seq.
        drop(first);
        assert!(second.try_claim_admission());
        drop(second);
        assert_eq!(coordinator.active_check_count(21), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn connect_mode_connects_and_never_accepts() {
        let socket = Arc::new(FakeCheckSocket::new());
        socket
            .verified_tx
            .send_replace(Some("203.0.113.2:40000".parse().unwrap()));
        socket.accept_from("203.0.113.2:40000".parse().unwrap());
        let socket_dyn: Arc<dyn DirectCheckSocket> = socket.clone();
        let sink = Arc::new(RecordSink::default());
        let result = run_direct_attempt_with_guard(
            DirectAttemptId::random(),
            DirectAttemptId::random(),
            socket_dyn,
            vec![candidate(DirectCandidateKind::Host, "192.168.1.5:11010", 0)],
            sink.clone(),
            None,
            DirectCheckMode::Connect,
        )
        .await
        .unwrap();
        assert!(result);
        assert_eq!(sink.clients.load(Ordering::SeqCst), 1);
        assert_eq!(sink.servers.load(Ordering::SeqCst), 0);
        assert_eq!(socket.accepted.load(Ordering::SeqCst), 0);
        assert!(socket.connect_to.lock().unwrap().is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn accept_mode_accepts_and_never_connects() {
        let socket = Arc::new(FakeCheckSocket::new());
        socket
            .verified_tx
            .send_replace(Some("203.0.113.1:40000".parse().unwrap()));
        let peer = "203.0.113.1:40000".parse().unwrap();
        socket.accept_from(peer);
        let socket_dyn: Arc<dyn DirectCheckSocket> = socket.clone();
        let sink = Arc::new(RecordSink::default());
        let result = run_direct_attempt_with_guard(
            DirectAttemptId::random(),
            DirectAttemptId::random(),
            socket_dyn,
            vec![candidate(DirectCandidateKind::Host, "192.168.1.5:11010", 0)],
            sink.clone(),
            None,
            DirectCheckMode::Accept,
        )
        .await
        .unwrap();
        assert!(result);
        assert_eq!(sink.servers.load(Ordering::SeqCst), 1);
        assert_eq!(sink.clients.load(Ordering::SeqCst), 0);
        assert!(socket.connect_to.lock().unwrap().is_none());
        assert_eq!(socket.accepted.load(Ordering::SeqCst), 1);
        // Responder keeps probing so the initiator can learn a working
        // (possibly peer-reflexive) address even when its own probes are lost.
        assert!(!socket.probes.lock().unwrap().is_empty());
    }

    #[test]
    fn admission_claim_release_lets_new_checks_claim_again() {
        let coordinator = Arc::new(DirectCheckCoordinator::new());
        let first = coordinator.begin_check(5);
        assert!(first.try_claim_admission());
        first.release_admission();
        // Same check can re-claim after releasing a failed handshake.
        assert!(first.try_claim_admission());
        first.release_admission();
        let next = coordinator.begin_check(5);
        assert!(next.try_claim_admission());
    }

    #[tokio::test]
    async fn coordinator_register_responder_aborts_previous_same_peer_task() {
        let coordinator = Arc::new(DirectCheckCoordinator::new());
        let first_task = tokio::spawn(async {
            std::future::pending::<()>().await;
        });
        coordinator.register_responder(7, 1001, first_task.abort_handle());
        assert_eq!(coordinator.responder_count(), 1);

        // Different peer's responder is untouched.
        let other_task = tokio::spawn(async {
            std::future::pending::<()>().await;
        });
        coordinator.register_responder(8, 2001, other_task.abort_handle());
        assert_eq!(coordinator.responder_count(), 2);
        assert!(!other_task.is_finished());

        // Newer exchange for peer 7 aborts the old responder task.
        let replacement_task = tokio::spawn(async {
            std::future::pending::<()>().await;
        });
        coordinator.register_responder(7, 1002, replacement_task.abort_handle());
        assert_eq!(coordinator.responder_count(), 2);
        let join_err = first_task.await.expect_err("first responder aborted");
        assert!(join_err.is_cancelled());
        assert!(!replacement_task.is_finished());

        // Stale completion from old attempt 1001 must not remove 1002.
        coordinator.finish_responder(7, 1001);
        assert_eq!(coordinator.responder_count(), 2);
        coordinator.finish_responder(7, 1002);
        assert_eq!(coordinator.responder_count(), 1);
        replacement_task.abort();
        other_task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn losing_check_cancelled_before_duplicate_transport_admission() {
        struct SlowSink {
            clients: AtomicUsize,
        }

        #[async_trait]
        impl UdpHolePunchTransportSink for SlowSink {
            async fn add_client_transport(
                &self,
                _connected: crate::connectivity::transport::ConnectedUdpSession,
                _requested_url: url::Url,
            ) -> anyhow::Result<()> {
                // Simulates a slow handshake before tunnel admission completes.
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                self.clients.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }

            async fn add_server_transport(
                &self,
                _connected: crate::connectivity::transport::ConnectedUdpSession,
                _requested_url: url::Url,
            ) -> anyhow::Result<()> {
                Ok(())
            }
        }

        let coordinator = Arc::new(DirectCheckCoordinator::new());
        // Winner claims admission BEFORE loser starts, so loser's own token
        // was not cancelled at claim time; loser's admission gate must still
        // block it from entering add_client_transport.
        let winner_guard = coordinator.begin_check(77);
        assert!(winner_guard.try_claim_admission());
        let loser_guard = coordinator.begin_check(77);
        assert!(!loser_guard.cancel_token().is_cancelled());

        let loser_socket = Arc::new(FakeCheckSocket::new());
        loser_socket
            .verified_tx
            .send_replace(Some("203.0.113.9:40000".parse().unwrap()));
        let loser_socket_dyn: Arc<dyn DirectCheckSocket> = loser_socket.clone();
        let sink = Arc::new(SlowSink {
            clients: AtomicUsize::new(0),
        });
        let loser_sink = sink.clone();
        let loser_handle = tokio::spawn(async move {
            run_direct_attempt_with_guard(
                DirectAttemptId::random(),
                DirectAttemptId::random(),
                loser_socket_dyn,
                vec![candidate(DirectCandidateKind::Host, "203.0.113.9:40000", 0)],
                loser_sink,
                Some(loser_guard),
                DirectCheckMode::Connect,
            )
            .await
        });

        let loser_result = tokio::time::timeout(std::time::Duration::from_secs(1), loser_handle)
            .await
            .expect("loser check must exit promptly when admission is already claimed")
            .unwrap()
            .unwrap();
        assert!(!loser_result);
        assert!(!winner_guard.cancel_token().is_cancelled());
        assert_eq!(sink.clients.load(Ordering::SeqCst), 0);
        assert_eq!(loser_socket.finished.load(Ordering::SeqCst), 1);
        assert_eq!(coordinator.active_check_count(77), 1);
        drop(winner_guard);
        assert_eq!(coordinator.active_check_count(77), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn client_attempt_drops_remote_host_candidates_inside_our_virtual_network() {
        // Reply only contains a Host candidate inside our TUN/proxy CIDR range
        // (the 10.10.16.1:49237 case from tests/002): it must not be probed.
        let socket = Arc::new(FakeCheckSocket::new());
        let runtime = Arc::new(FakeRuntime {
            prepare: Mutex::new(Some(SignalingSetup {
                socket: socket.clone(),
                candidates: vec![candidate(DirectCandidateKind::Host, "192.168.1.8:49237", 0)],
            })),
            virtual_ipv4s: vec![Ipv4Addr::new(10, 10, 16, 1)],
            ..FakeRuntime::default()
        });
        let signaling = Arc::new(RecordingSignaling::default());
        *signaling.reply_candidates.lock().unwrap() =
            vec![candidate(DirectCandidateKind::Host, "10.10.16.1:49237", 0)];
        let sink = Arc::new(RecordSink::default());

        let result = run_direct_client_attempt(runtime, signaling.clone(), sink.clone(), 9)
            .await
            .unwrap();
        assert!(!result);
        assert!(socket.probes.lock().unwrap().is_empty());
        assert_eq!(sink.clients.load(Ordering::SeqCst), 0);
        assert_eq!(socket.finished.load(Ordering::SeqCst), 1);

        // Mixed reply: virtual Host dropped, physical LAN Host still checked.
        let socket2 = Arc::new(FakeCheckSocket::new());
        socket2
            .verified_tx
            .send_replace(Some("192.168.1.8:49237".parse().unwrap()));
        let runtime2 = Arc::new(FakeRuntime {
            prepare: Mutex::new(Some(SignalingSetup {
                socket: socket2.clone(),
                candidates: vec![],
            })),
            virtual_ipv4s: vec![Ipv4Addr::new(10, 10, 16, 1)],
            ..FakeRuntime::default()
        });
        *signaling.reply_candidates.lock().unwrap() = vec![
            candidate(DirectCandidateKind::Host, "10.10.16.1:49237", 0),
            candidate(DirectCandidateKind::Host, "192.168.1.8:49237", 1),
        ];
        let result2 = run_direct_client_attempt(runtime2, signaling, sink, 9)
            .await
            .unwrap();
        assert!(result2);
        let targets: Vec<SocketAddr> = socket2
            .probes
            .lock()
            .unwrap()
            .iter()
            .map(|(target, _)| *target)
            .collect();
        assert!(!targets.is_empty());
        assert!(
            targets
                .iter()
                .all(|addr| *addr != "10.10.16.1:49237".parse().unwrap())
        );
    }
}
