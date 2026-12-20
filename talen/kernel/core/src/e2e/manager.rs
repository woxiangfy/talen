//! E2E session negotiation state machine and per-peer session table.
//!
//! Some accessors are consumed by the P3 data-plane sealing milestone.
//!
//! The hot data path reads `PeerE2eState::snapshot()` (one `ArcSwap` load);
//! control-plane state (pending requests, idempotency cache, dedupe and
//! rate limits) lives behind mutexes that are never touched per packet.
#![allow(dead_code)]

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use rand::Rng as _;
use tokio::sync::Notify as TokioNotify;
use zeroize::Zeroize as _;

use crate::{
    config::{E2eAlgorithm, E2eConfig, E2eHotConfig, PeerId},
    foundation::stats::{CounterHandle, LabelSet, MetricName, StatsManager},
    packet::ZCPacket,
    proto::peer_rpc::{E2eNegotiateRequest, E2eNegotiateResponse},
    tunnel::secure_datagram::{
        SecureDatagramDecryptError, SecureDatagramDirection, SecureDatagramSession,
    },
};

use super::wire::{self, E2eInnerMeta, E2eOpenError};

use super::crypto::{
    EPHEMERAL_PUBLIC_LEN, EphemeralKeypair, FullTranscript, NONCE_LEN, PROOF_LEN,
    REQUEST_PROOF_LABEL, RESPONSE_PROOF_LABEL, RequestTranscript, SESSION_ID_LEN, compute_proof,
    derive_auth_key, derive_root_key, encode_full_transcript, encode_request_transcript,
    hash_transcript, select_algorithm, verify_proof,
};

const MAX_ALGORITHMS_PER_REQUEST: usize = 8;
const MAX_ALGORITHM_NAME_LEN: usize = 64;
const INSTALLED_SESSION_MEMORY: usize = 256;
const RESPONSE_CACHE_PER_PEER: usize = 8;
const MAX_PEERS: usize = 4096;
const GLOBAL_NEGOTIATIONS_PER_SECOND: u32 = 100;

/// Remote advertisement collected from handshake, route flag, and previous
/// HMAC-covered negotiation messages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct E2ePeerAdvertisement {
    pub remote_supports_e2e: bool,
    pub remote_required: bool,
}

/// Host services needed by the session manager. Implemented by the peer
/// manager for production and by a lightweight fake in tests.
#[async_trait::async_trait]
pub trait E2eSessionHost: Send + Sync {
    fn my_peer_id(&self) -> PeerId;
    fn network_name(&self) -> String;
    fn network_secret(&self) -> Option<String>;
    fn e2e_config(&self) -> E2eConfig;

    /// Allocation-free scalar policy for per-packet and periodic work.
    fn e2e_hot_config(&self) -> E2eHotConfig {
        E2eHotConfig::from_config(&self.e2e_config())
    }

    /// Whether the peer is connected over a trusted in-process attached ring.
    /// Attached peers are exempt from E2E enforcement on both sides.
    fn is_attached_peer(&self, _peer_id: PeerId) -> bool {
        false
    }

    async fn peer_advertisement(&self, peer_id: PeerId) -> E2ePeerAdvertisement;

    /// Whether the negotiation RPC can be sent over a network-key encrypted
    /// transport to this peer. Negotiation must fail closed when false.
    async fn can_encrypt_to(&self, peer_id: PeerId) -> bool;

    async fn negotiate_rpc(
        &self,
        peer_id: PeerId,
        request: E2eNegotiateRequest,
    ) -> Result<E2eNegotiateResponse, String>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum E2eRole {
    Initiator,
    Responder,
}

impl E2eRole {
    fn send_direction(self) -> SecureDatagramDirection {
        match self {
            Self::Initiator => SecureDatagramDirection::AToB,
            Self::Responder => SecureDatagramDirection::BToA,
        }
    }

    fn recv_direction(self) -> SecureDatagramDirection {
        match self {
            Self::Initiator => SecureDatagramDirection::BToA,
            Self::Responder => SecureDatagramDirection::AToB,
        }
    }
}

/// One installed E2E data-plane session. `Debug` never prints key material.
pub struct E2eSession {
    session_id: [u8; SESSION_ID_LEN],
    generation: u32,
    role: E2eRole,
    algorithm: E2eAlgorithm,
    installed_at: Instant,
    session: SecureDatagramSession,
}

impl std::fmt::Debug for E2eSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("E2eSession")
            .field("session_id", &hex(&self.session_id))
            .field("generation", &self.generation)
            .field("role", &self.role)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

impl E2eSession {
    #[cfg(test)]
    pub(crate) fn new_for_test(role: E2eRole, root_key: [u8; 32], generation: u32) -> Arc<Self> {
        let session = SecureDatagramSession::new_e2e(
            root_key,
            generation,
            0,
            E2eAlgorithm::Aes256Gcm.encryption_algorithm().to_string(),
        );
        Arc::new(Self {
            session_id: [0x5a; SESSION_ID_LEN],
            generation,
            role,
            algorithm: E2eAlgorithm::Aes256Gcm,
            installed_at: Instant::now(),
            session,
        })
    }

    pub fn session_id(&self) -> [u8; SESSION_ID_LEN] {
        self.session_id
    }

    pub fn generation(&self) -> u32 {
        self.generation
    }

    pub fn role(&self) -> E2eRole {
        self.role
    }

    pub fn algorithm(&self) -> E2eAlgorithm {
        self.algorithm
    }

    pub fn installed_at(&self) -> Instant {
        self.installed_at
    }

    /// Sends on the role-fixed direction (initiator A->B, responder B->A).
    pub fn encrypt_outbound(&self, packet: &mut crate::packet::ZCPacket) -> anyhow::Result<()> {
        self.session
            .encrypt_payload(self.role.send_direction(), packet)
    }

    pub fn decrypt_inbound(
        &self,
        packet: &mut crate::packet::ZCPacket,
    ) -> Result<(), SecureDatagramDecryptError> {
        self.session
            .decrypt_payload(self.role.recv_direction(), packet)
    }

    fn needs_rekey(&self, config: &E2eHotConfig, now: Instant) -> bool {
        now.saturating_duration_since(self.installed_at) >= config.rekey_deadline_after_install()
    }
}

/// Immutable-per-update hot-path snapshot of one peer's E2E state.
#[derive(Clone, Default)]
pub struct PeerE2eRuntime {
    /// Local `[e2e] require` at the last policy sync.
    pub local_required: bool,
    /// Learned remote declaration (handshake, route flag, HMAC-covered
    /// negotiation message). Route flags are advisory only; an HMAC-covered
    /// `true` survives route-flag disappearance until a new negotiation says
    /// otherwise or the peer is removed.
    pub remote_required: bool,
    pub learned_remote_required: Option<bool>,
    pub remote_supports_e2e: bool,
    pub must_e2e: bool,
    pub active: Option<Arc<E2eSession>>,
    pub previous: Option<Arc<E2eSession>>,
    pub previous_expires_at: Option<Instant>,
    pub negotiating: bool,
}

impl PeerE2eRuntime {
    fn recompute_must_e2e(&mut self) {
        self.must_e2e = self.local_required || self.remote_required;
    }

    pub fn must_e2e(&self) -> bool {
        self.must_e2e
    }

    pub fn active_session(&self) -> Option<Arc<E2eSession>> {
        self.active.clone()
    }

    /// Previous session is only decryptable until its grace deadline.
    pub fn previous_session(&self, now: Instant) -> Option<Arc<E2eSession>> {
        if self
            .previous_expires_at
            .is_some_and(|expires_at| now < expires_at)
        {
            self.previous.clone()
        } else {
            None
        }
    }
}

pub struct PeerE2eState {
    peer_id: PeerId,
    runtime: ArcSwap<PeerE2eRuntime>,
    write_lock: StdMutex<()>,
}

impl PeerE2eState {
    fn new(peer_id: PeerId) -> Self {
        Self {
            peer_id,
            runtime: ArcSwap::from_pointee(PeerE2eRuntime::default()),
            write_lock: StdMutex::new(()),
        }
    }

    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Single atomic load for the data path.
    pub fn snapshot(&self) -> Arc<PeerE2eRuntime> {
        self.runtime.load_full()
    }

    pub(crate) fn update(&self, f: impl FnOnce(&mut PeerE2eRuntime)) {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = (*self.runtime.load_full()).clone();
        f(&mut next);
        next.recompute_must_e2e();
        self.runtime.store(Arc::new(next));
    }
}

struct PendingRequest {
    session_id: [u8; SESSION_ID_LEN],
    generation: u32,
    ephemeral: EphemeralKeypair,
    nonce: [u8; NONCE_LEN],
    initiator_required: bool,
    algorithms: Vec<String>,
    request_proof: [u8; PROOF_LEN],
    attempts: u32,
}

struct CachedResponse {
    session_id: [u8; SESSION_ID_LEN],
    generation: u32,
    initiator_ephemeral_pub: [u8; EPHEMERAL_PUBLIC_LEN],
    initiator_nonce: [u8; NONCE_LEN],
    initiator_required: bool,
    algorithms: Vec<String>,
    response: E2eNegotiateResponse,
}

impl CachedResponse {
    fn matches(&self, req: &E2eNegotiateRequest) -> bool {
        self.initiator_ephemeral_pub.as_slice() == req.initiator_ephemeral_pub
            && self.initiator_nonce.as_slice() == req.initiator_nonce
            && self.initiator_required == req.e2e_required
            && self.algorithms == req.supported_algorithms
    }
}

struct QueuedPacket {
    packet: ZCPacket,
    enqueued_at: Instant,
}

#[derive(Default)]
struct PendingQueue {
    packets: VecDeque<QueuedPacket>,
    bytes: usize,
}

/// Data-path decision for one outbound packet to a peer.
pub(crate) enum E2eOutboundMode {
    /// Seal with the given active session (E2E).
    Seal(Arc<E2eSession>),
    /// Peer is allowed to use the legacy network-key path.
    Legacy,
    /// E2E is required but no active session exists yet.
    RequireNoSession,
}

#[derive(Default)]
struct PeerControl {
    pending: Option<PendingRequest>,
    failures: u32,
    next_attempt_at: Option<Instant>,
    installed_session_ids: VecDeque<[u8; SESSION_ID_LEN]>,
    response_cache: VecDeque<CachedResponse>,
    in_flight: bool,
}

struct RateWindow {
    window_start: Instant,
    count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum E2eNegotiateError {
    InvalidRequest(&'static str),
    NoNetworkSecret,
    NoEncryptableChannel,
    PeerUnsupported,
    ProofFailed,
    AlgorithmMismatch,
    LowOrderPoint,
    ReplayedSession,
    GenerationRejected,
    TieBreakLost,
    RateLimited,
    Channel(String),
    Backoff,
}

impl std::fmt::Display for E2eNegotiateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidRequest(reason) => write!(f, "invalid e2e negotiation request: {reason}"),
            Self::NoNetworkSecret => f.write_str("network_secret is required for e2e negotiation"),
            Self::NoEncryptableChannel => {
                f.write_str("e2e negotiation requires an encrypted peer channel")
            }
            Self::PeerUnsupported => {
                f.write_str("peer does not advertise the talen-e2e-v1 capability")
            }
            Self::ProofFailed => f.write_str("e2e negotiation proof verification failed"),
            Self::AlgorithmMismatch => f.write_str("e2e algorithm negotiation failed"),
            Self::LowOrderPoint => f.write_str("e2e X25519 shared secret is non-contributory"),
            Self::ReplayedSession => f.write_str("e2e session_id was already installed"),
            Self::GenerationRejected => f.write_str("e2e session generation rejected"),
            Self::TieBreakLost => f.write_str("e2e negotiation tie-break deferred to peer"),
            Self::RateLimited => f.write_str("e2e negotiation rate limited"),
            Self::Channel(reason) => write!(f, "e2e negotiation transport error: {reason}"),
            Self::Backoff => f.write_str("e2e negotiation is backing off"),
        }
    }
}

impl std::error::Error for E2eNegotiateError {}

impl From<super::crypto::E2eCryptoError> for E2eNegotiateError {
    fn from(_: super::crypto::E2eCryptoError) -> Self {
        Self::LowOrderPoint
    }
}

pub struct E2eSessionManager {
    host: Arc<dyn E2eSessionHost>,
    peers: DashMap<PeerId, Arc<PeerE2eState>>,
    controls: StdMutex<HashMap<PeerId, PeerControl>>,
    rate: StdMutex<RateWindow>,
    negotiation_total: AtomicU64,
    negotiation_failures: AtomicU64,
    pending_queues: DashMap<PeerId, Arc<StdMutex<PendingQueue>>>,
    pending_notify: Arc<TokioNotify>,
    data_dropped: DashMap<&'static str, AtomicU64>,
    stats: Option<Arc<StatsManager>>,
    // (metric, label value) -> cached handle; keyed on cheap Copy types so
    // failure paths only pay one DashMap read after the first hit.
    stat_handles: DashMap<(MetricName, &'static str), CounterHandle>,
}

impl std::fmt::Debug for E2eSessionManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("E2eSessionManager")
            .field("my_peer_id", &self.host.my_peer_id())
            .field("peers", &self.peers.len())
            .field("negotiation_total", &self.negotiation_total)
            .field("negotiation_failures", &self.negotiation_failures)
            .finish_non_exhaustive()
    }
}

impl E2eSessionManager {
    pub fn new(host: Arc<dyn E2eSessionHost>) -> Self {
        Self::new_with_stats_manager(host, None)
    }

    pub fn new_with_stats_manager(
        host: Arc<dyn E2eSessionHost>,
        stats: Option<Arc<StatsManager>>,
    ) -> Self {
        Self {
            host,
            peers: DashMap::new(),
            controls: StdMutex::new(HashMap::new()),
            rate: StdMutex::new(RateWindow {
                window_start: Instant::now(),
                count: 0,
            }),
            negotiation_total: AtomicU64::new(0),
            negotiation_failures: AtomicU64::new(0),
            pending_queues: DashMap::new(),
            pending_notify: Arc::new(TokioNotify::new()),
            data_dropped: DashMap::new(),
            stats,
            stat_handles: DashMap::new(),
        }
    }

    pub fn my_peer_id(&self) -> PeerId {
        self.host.my_peer_id()
    }

    pub fn network_name(&self) -> String {
        self.host.network_name()
    }

    pub fn negotiation_total(&self) -> u64 {
        self.negotiation_total.load(Ordering::Relaxed)
    }

    pub fn negotiation_failures(&self) -> u64 {
        self.negotiation_failures.load(Ordering::Relaxed)
    }

    pub fn peer_state(&self, peer_id: PeerId) -> Arc<PeerE2eState> {
        if let Some(state) = self.peers.get(&peer_id) {
            return state.clone();
        }
        if self.peers.len() >= MAX_PEERS {
            // Bound the table even if a hostile peer churn occurs.
            let victim = self.peers.iter().next().map(|entry| *entry.key());
            if let Some(victim) = victim {
                self.remove_peer(victim);
            }
        }
        self.peers
            .entry(peer_id)
            .or_insert_with(|| Arc::new(PeerE2eState::new(peer_id)))
            .clone()
    }

    pub fn get_peer_state(&self, peer_id: PeerId) -> Option<Arc<PeerE2eState>> {
        self.peers.get(&peer_id).map(|state| state.clone())
    }

    /// Hot-path single-read helpers for the data plane.
    pub fn must_e2e(&self, peer_id: PeerId) -> bool {
        self.peers
            .get(&peer_id)
            .is_some_and(|state| state.snapshot().must_e2e)
    }

    pub fn active_session(&self, peer_id: PeerId) -> Option<Arc<E2eSession>> {
        self.peers
            .get(&peer_id)
            .and_then(|state| state.snapshot().active.clone())
    }

    pub fn previous_session(&self, peer_id: PeerId, now: Instant) -> Option<Arc<E2eSession>> {
        self.peers
            .get(&peer_id)
            .and_then(|state| state.snapshot().previous_session(now))
    }

    /// Local `[e2e] require` declaration.
    pub fn local_require(&self) -> bool {
        self.host.e2e_hot_config().require
    }

    pub(crate) fn compress_min_payload_bytes(&self) -> usize {
        self.host.e2e_hot_config().compress_min_payload_bytes
    }

    /// True when protected traffic to `peer_id` is subject to E2E policy
    /// (either side declared requirement), including before the per-peer
    /// state is materialized when the local node declared it.
    pub(crate) fn requires_protection(&self, peer_id: PeerId) -> bool {
        // Check the cheap policy flags first so the common non-E2E path skips
        // the attached-ring lookup.
        let candidate = self.local_require()
            || self
                .peers
                .get(&peer_id)
                .is_some_and(|state| state.snapshot().must_e2e);
        if !candidate {
            return false;
        }
        !self.host.is_attached_peer(peer_id)
    }

    pub(crate) fn outbound_mode(&self, peer_id: PeerId) -> E2eOutboundMode {
        let local_require = self.local_require();
        let runtime = self.peers.get(&peer_id).map(|state| state.snapshot());
        let has_policy = runtime
            .as_ref()
            .is_some_and(|runtime| runtime.active.is_some() || runtime.must_e2e)
            || local_require;
        if !has_policy {
            return E2eOutboundMode::Legacy;
        }
        // Attached rings are trusted local channels: always legacy encryption,
        // even when the instance declares require_e2e.
        if self.host.is_attached_peer(peer_id) {
            return E2eOutboundMode::Legacy;
        }
        if let Some(active) = runtime.as_ref().and_then(|runtime| runtime.active.clone()) {
            // Keep using an installed session even after a hot disable, so
            // teardown only happens through rekey/expiry and never downgrades.
            return E2eOutboundMode::Seal(active);
        }
        if runtime.as_ref().is_some_and(|runtime| runtime.must_e2e) || local_require {
            return E2eOutboundMode::RequireNoSession;
        }
        E2eOutboundMode::Legacy
    }

    /// True when the peer is known to be unable to negotiate E2E while it is
    /// still required locally (fail-closed: never queue or fall back).
    pub(crate) fn known_e2e_unsupported(&self, peer_id: PeerId) -> bool {
        self.peers.get(&peer_id).is_some_and(|state| {
            let runtime = state.snapshot();
            runtime.active.is_none() && runtime.must_e2e && !runtime.remote_supports_e2e
        })
    }

    /// Attempts to open an inbound packet carrying the E2E suffix magic.
    /// Active is tried first, then Previous while within the rekey grace
    /// window. Failures never fall back to legacy or invalidate a session.
    pub(crate) fn open_inbound(
        &self,
        from_peer_id: PeerId,
        packet: &mut ZCPacket,
    ) -> Result<E2eInnerMeta, E2eOpenError> {
        let Some(state) = self.peers.get(&from_peer_id).map(|state| state.clone()) else {
            return Err(E2eOpenError::NoSession);
        };
        let runtime = state.snapshot();
        let now = Instant::now();
        let active = runtime.active.clone();
        let previous = runtime.previous_session(now);
        if active.is_none() && previous.is_none() {
            return Err(E2eOpenError::NoSession);
        }
        if !wire::has_e2e_suffix_magic(packet) {
            return Err(E2eOpenError::Format);
        }
        if !packet
            .peer_manager_header()
            .is_some_and(|header| header.is_encrypted())
        {
            return Err(E2eOpenError::Format);
        }
        wire::strip_suffix_magic(packet);
        // AES-GCM may mutate the buffer before reporting an auth failure;
        // keep the ciphertext for the Previous retry when both exist.
        let backup = (active.is_some() && previous.is_some()).then(|| packet.payload().to_vec());
        let mut last_error = E2eOpenError::AuthFail;
        if let Some(active) = active {
            match wire::try_open_with_session(&active, packet) {
                Ok(meta) => return Ok(meta),
                Err(
                    error @ (E2eOpenError::Mismatch
                    | E2eOpenError::Generation
                    | E2eOpenError::Format),
                ) => return Err(error),
                Err(error) => {
                    last_error = error;
                    if let Some(backup) = &backup {
                        packet.mut_payload().copy_from_slice(backup);
                    }
                }
            }
        }
        if let Some(previous) = previous {
            match wire::try_open_with_session(&previous, packet) {
                Ok(meta) => return Ok(meta),
                Err(error) => last_error = error,
            }
        }
        Err(last_error)
    }

    fn record_data_dropped(&self, reason: &'static str) {
        let entry = self
            .data_dropped
            .entry(reason)
            .or_insert_with(|| AtomicU64::new(0));
        entry.fetch_add(1, Ordering::Relaxed);
        self.bump_stat(MetricName::E2eDataDropped, "reason", reason);
    }

    /// Export one internal event to the instance StatsManager. Failure paths
    /// only; steady-state data packets never reach this.
    fn bump_stat(&self, name: MetricName, label_key: &'static str, label_value: &'static str) {
        let Some(stats) = self.stats.as_ref() else {
            return;
        };
        let counter = self
            .stat_handles
            .entry((name, label_value))
            .or_insert_with(|| {
                stats.get_counter(
                    name,
                    LabelSet::new()
                        .with_label_type(crate::foundation::stats::LabelType::NetworkName(
                            self.network_name(),
                        ))
                        .with_label(label_key, label_value),
                )
            })
            .clone();
        counter.inc();
    }

    pub(crate) fn note_data_dropped(&self, reason: &'static str) {
        self.record_data_dropped(reason);
    }

    pub fn data_dropped_count(&self, reason: &str) -> u64 {
        self.data_dropped
            .get(reason)
            .map(|entry| entry.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    pub fn data_dropped_total(&self) -> u64 {
        self.data_dropped
            .iter()
            .map(|entry| entry.load(Ordering::Relaxed))
            .sum()
    }

    pub fn pending_notify(&self) -> Arc<TokioNotify> {
        self.pending_notify.clone()
    }

    pub fn pending_depth(&self, peer_id: PeerId) -> usize {
        self.pending_queues
            .get(&peer_id)
            .map(|queue| {
                queue
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .packets
                    .len()
            })
            .unwrap_or(0)
    }

    /// Buffers a first protected Data packet while the peer is negotiating.
    /// Returns the drop reason when the packet cannot be buffered.
    pub(crate) fn enqueue_pending(
        &self,
        peer_id: PeerId,
        packet: ZCPacket,
    ) -> Result<(), &'static str> {
        let config = self.host.e2e_hot_config();
        if config.pending_queue_max_packets == 0 || config.pending_queue_max_bytes == 0 {
            return Err("no_session");
        }
        let queue = self
            .pending_queues
            .entry(peer_id)
            .or_insert_with(|| Arc::new(StdMutex::new(PendingQueue::default())))
            .clone();
        let mut queue = queue.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let ttl = Duration::from_millis(config.pending_queue_ttl_ms);
        let mut expired = 0u64;
        while let Some(front) = queue.packets.front() {
            if now.saturating_duration_since(front.enqueued_at) < ttl {
                break;
            }
            if let Some(expired_packet) = queue.packets.pop_front() {
                queue.bytes = queue.bytes.saturating_sub(expired_packet.packet.buf_len());
                expired += 1;
            }
        }
        for _ in 0..expired {
            self.record_data_dropped("queue_expired");
        }
        let packet_len = packet.buf_len();
        if queue.packets.len() >= config.pending_queue_max_packets
            || queue.bytes.saturating_add(packet_len) > config.pending_queue_max_bytes
        {
            return Err("queue_overflow");
        }
        queue.bytes = queue.bytes.saturating_add(packet_len);
        queue.packets.push_back(QueuedPacket {
            packet,
            enqueued_at: now,
        });
        drop(queue);
        self.pending_notify.notify_one();
        Ok(())
    }

    /// Whether any peer currently has buffered packets waiting for a session.
    ///
    /// Empty queue entries can linger after a drain (removal races with
    /// concurrent enqueue through a detached `Arc`), so this checks packet
    /// counts instead of map emptiness.
    pub fn has_pending(&self) -> bool {
        self.pending_queues.iter().any(|entry| {
            !entry
                .value()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .packets
                .is_empty()
        })
    }

    /// Drains buffered packets for peers whose Active session is installed.
    pub(crate) fn take_ready_pending(&self) -> Vec<(PeerId, Vec<ZCPacket>)> {
        let peer_ids: Vec<PeerId> = self
            .pending_queues
            .iter()
            .map(|entry| *entry.key())
            .collect();
        let mut ready = Vec::new();
        let ttl = Duration::from_millis(self.host.e2e_hot_config().pending_queue_ttl_ms);
        let now = Instant::now();
        for peer_id in peer_ids {
            let has_active = self
                .peers
                .get(&peer_id)
                .is_some_and(|state| state.snapshot().active.is_some());
            let Some(queue_ref) = self.pending_queues.get(&peer_id).map(|e| e.clone()) else {
                continue;
            };
            let mut queue = queue_ref.lock().unwrap_or_else(|e| e.into_inner());
            let mut expired = 0u64;
            while let Some(front) = queue.packets.front() {
                if now.saturating_duration_since(front.enqueued_at) < ttl {
                    break;
                }
                if let Some(expired_packet) = queue.packets.pop_front() {
                    queue.bytes = queue.bytes.saturating_sub(expired_packet.packet.buf_len());
                    expired += 1;
                }
            }
            for _ in 0..expired {
                self.record_data_dropped("queue_expired");
            }
            if !has_active {
                continue;
            }
            let packets: Vec<ZCPacket> = queue
                .packets
                .drain(..)
                .map(|queued| queued.packet)
                .collect();
            queue.bytes = 0;
            drop(queue);
            if !packets.is_empty() {
                ready.push((peer_id, packets));
            }
        }
        ready
    }

    /// Test helper: installs a pre-shared session with fixed key material.
    #[cfg(test)]
    pub(crate) fn install_test_session(
        &self,
        peer_id: PeerId,
        role: E2eRole,
        root_key: [u8; 32],
        generation: u32,
        must_e2e: bool,
    ) -> Arc<E2eSession> {
        let session = E2eSession::new_for_test(role, root_key, generation);
        let state = self.peer_state(peer_id);
        let installed = session.clone();
        state.update(|runtime| {
            runtime.local_required = must_e2e;
            runtime.learned_remote_required = Some(must_e2e);
            runtime.remote_required = must_e2e;
            runtime.remote_supports_e2e = true;
            runtime.active = Some(installed);
            runtime.negotiating = false;
        });
        session
    }

    /// Test helper: replaces Active with a new generation, moving the old
    /// session into Previous with the given grace duration.
    #[cfg(test)]
    pub(crate) fn rotate_test_session(
        &self,
        peer_id: PeerId,
        role: E2eRole,
        root_key: [u8; 32],
        generation: u32,
        must_e2e: bool,
        grace: Duration,
    ) -> Arc<E2eSession> {
        let session = E2eSession::new_for_test(role, root_key, generation);
        let state = self.peer_state(peer_id);
        let installed = session.clone();
        let expires_at = Instant::now() + grace;
        state.update(|runtime| {
            runtime.local_required = must_e2e;
            runtime.learned_remote_required = Some(must_e2e);
            runtime.remote_required = must_e2e;
            runtime.remote_supports_e2e = true;
            runtime.previous = runtime.active.take();
            runtime.previous_expires_at = runtime.previous.as_ref().map(|_| expires_at);
            runtime.active = Some(installed);
            runtime.negotiating = false;
        });
        session
    }

    #[cfg(test)]
    pub(crate) fn set_test_negotiating(&self, peer_id: PeerId, negotiating: bool) {
        let state = self.peer_state(peer_id);
        state.update(|runtime| runtime.negotiating = negotiating);
    }

    pub fn remove_peer(&self, peer_id: PeerId) {
        self.peers.remove(&peer_id);
        self.pending_queues.remove(&peer_id);
        if let Ok(mut controls) = self.controls.lock() {
            controls.remove(&peer_id);
        }
    }

    fn update_peer_remote_flags(
        &self,
        state: &PeerE2eState,
        advertisement: E2ePeerAdvertisement,
        local_required: bool,
    ) {
        // Periodic sync runs every 500ms per peer even when nothing changed;
        // skip the ArcSwap rewrite (allocation + debt reclamation) when the
        // snapshot already matches.
        let current = state.snapshot();
        let remote_required =
            advertisement.remote_required || current.learned_remote_required == Some(true);
        if current.local_required == local_required
            && current.remote_supports_e2e == advertisement.remote_supports_e2e
            && current.remote_required == remote_required
        {
            return;
        }
        drop(current);
        state.update(|runtime| {
            runtime.local_required = local_required;
            runtime.remote_supports_e2e = advertisement.remote_supports_e2e;
            // Advertisement can turn the requirement on, but an HMAC-covered
            // learned declaration must not be silently cleared just because a
            // route/handshake advertisement is absent or stripped. A new
            // negotiation carrying `e2e_required = false` resets the learned
            // value explicitly.
            runtime.remote_required =
                advertisement.remote_required || runtime.learned_remote_required == Some(true);
        });
    }

    /// Synchronizes one peer from the host advertisement and drives a
    /// negotiation when required (or when an active session needs rekey).
    pub async fn sync_peer(&self, peer_id: PeerId) {
        if peer_id == self.host.my_peer_id() || self.host.is_attached_peer(peer_id) {
            return;
        }
        let config = self.host.e2e_hot_config();
        let advertisement = self.host.peer_advertisement(peer_id).await;
        let state = self.peer_state(peer_id);
        self.update_peer_remote_flags(&state, advertisement, config.require);
        let snapshot = state.snapshot();
        let snapshot = if snapshot.previous.is_some()
            && snapshot
                .previous_expires_at
                .is_some_and(|expires_at| Instant::now() >= expires_at)
        {
            self.prune_expired(peer_id, &state);
            state.snapshot()
        } else {
            snapshot
        };
        if !snapshot.must_e2e {
            return;
        }
        let needs_new_session = match snapshot.active.as_ref() {
            Some(active) => active.needs_rekey(&config, Instant::now()),
            None => true,
        };
        if needs_new_session {
            let force = snapshot.active.is_some();
            if let Err(error) = self
                .try_negotiate_with_advertisement(peer_id, force, Some(advertisement))
                .await
                && !matches!(error, E2eNegotiateError::Backoff)
            {
                tracing::debug!(peer_id, %error, "e2e negotiation attempt did not complete");
            }
        }
    }

    pub async fn sync_all(&self) {
        let peer_ids: Vec<PeerId> = self.peers.iter().map(|entry| *entry.key()).collect();
        for peer_id in peer_ids {
            self.sync_peer(peer_id).await;
        }
    }

    /// Whether the periodic sync tick has anything to do.
    ///
    /// With `require = false` and no peer in an E2E state (active session,
    /// learned requirement, previous session or in-flight negotiation) every
    /// `sync_peer` call would only rewrite the same advertisement flags and
    /// return. A peer that starts requiring E2E drives negotiation from its
    /// own periodic sync; the negotiated session makes this return true here
    /// again on the next tick.
    pub fn needs_periodic_sync(&self) -> bool {
        if self.local_require() {
            return true;
        }
        self.peers.iter().any(|entry| {
            let runtime = entry.value().snapshot();
            runtime.must_e2e
                || runtime.active.is_some()
                || runtime.previous.is_some()
                || runtime.negotiating
        })
    }

    fn prune_expired(&self, peer_id: PeerId, state: &PeerE2eState) {
        let now = Instant::now();
        let runtime = state.snapshot();
        if runtime.previous.is_some()
            && runtime
                .previous_expires_at
                .is_some_and(|expires_at| now >= expires_at)
        {
            state.update(|runtime| {
                runtime.previous = None;
                runtime.previous_expires_at = None;
            });
        }
        let _ = peer_id;
    }

    pub async fn ensure_negotiation(&self, peer_id: PeerId) -> Result<(), E2eNegotiateError> {
        self.try_negotiate(peer_id, false).await
    }

    /// Forces the next generation negotiation (rekey) even while an active
    /// session still exists.
    pub async fn rekey(&self, peer_id: PeerId) -> Result<(), E2eNegotiateError> {
        self.try_negotiate(peer_id, true).await
    }

    pub fn peer_ids(&self) -> Vec<PeerId> {
        self.peers.iter().map(|entry| *entry.key()).collect()
    }

    fn auth_key(&self) -> Result<[u8; 32], E2eNegotiateError> {
        let secret = self.host.network_secret();
        match secret {
            Some(secret) if !secret.is_empty() => Ok(derive_auth_key(&secret)),
            _ => Err(E2eNegotiateError::NoNetworkSecret),
        }
    }

    async fn try_negotiate(
        &self,
        peer_id: PeerId,
        force_rekey: bool,
    ) -> Result<(), E2eNegotiateError> {
        self.try_negotiate_with_advertisement(peer_id, force_rekey, None)
            .await
    }

    async fn try_negotiate_with_advertisement(
        &self,
        peer_id: PeerId,
        force_rekey: bool,
        advertisement: Option<E2ePeerAdvertisement>,
    ) -> Result<(), E2eNegotiateError> {
        if peer_id == self.host.my_peer_id() {
            return Err(E2eNegotiateError::InvalidRequest("self peer"));
        }
        if self.host.is_attached_peer(peer_id) {
            return Ok(());
        }
        let config = self.host.e2e_config();
        let my_peer_id = self.host.my_peer_id();
        let network_name = self.host.network_name();
        let state = self.peer_state(peer_id);
        let advertisement = match advertisement {
            Some(advertisement) => advertisement,
            None => self.host.peer_advertisement(peer_id).await,
        };
        self.update_peer_remote_flags(&state, advertisement, config.require);
        let snapshot = state.snapshot();
        if !snapshot.must_e2e {
            return Ok(());
        }
        if !advertisement.remote_supports_e2e {
            return Err(E2eNegotiateError::PeerUnsupported);
        }
        // Cheap backoff/in-flight precheck before awaiting host queries so a
        // peer in backoff does not pay advertisement/can_encrypt work on every
        // periodic sync tick.
        {
            let now = Instant::now();
            let controls = self.controls.lock().unwrap_or_else(|e| e.into_inner());
            if controls.get(&peer_id).is_some_and(|control| {
                control.in_flight
                    || control
                        .next_attempt_at
                        .is_some_and(|next_attempt_at| now < next_attempt_at)
            }) {
                return Err(E2eNegotiateError::Backoff);
            }
        }
        if !self.host.can_encrypt_to(peer_id).await {
            return Err(E2eNegotiateError::NoEncryptableChannel);
        }

        let auth_key = self.auth_key()?;
        let now = Instant::now();

        // Prepare/reuse the pending request under the per-peer control lock.
        let (request, pending_meta) = {
            let mut controls = self.controls.lock().unwrap_or_else(|e| e.into_inner());
            let control = controls.entry(peer_id).or_default();
            if control.next_attempt_at.is_some_and(|next| now < next) {
                return Err(E2eNegotiateError::Backoff);
            }
            if control.in_flight {
                return Err(E2eNegotiateError::Backoff);
            }
            let active_generation = snapshot.active.as_ref().map(|active| active.generation);
            let desired_generation = match (active_generation, force_rekey) {
                (Some(generation), true) => generation.saturating_add(1),
                (Some(_), false) => return Ok(()), // already active
                (None, _) => 1,
            };
            // Reuse the pending request bytes on retry until the target
            // generation changes. Keeping the same session_id/ephemeral key
            // lets the responder answer idempotently even after a long outage;
            // resetting it after a timeout would desync generations.
            if control
                .pending
                .as_ref()
                .is_some_and(|pending| pending.generation != desired_generation)
            {
                control.pending = None;
            }
            if control.pending.is_none() {
                let mut session_id = [0u8; SESSION_ID_LEN];
                let mut nonce = [0u8; NONCE_LEN];
                let mut rng = rand::rng();
                rng.fill_bytes(&mut session_id);
                rng.fill_bytes(&mut nonce);
                let ephemeral = EphemeralKeypair::generate();
                let algorithms: Vec<String> = config
                    .algorithms
                    .iter()
                    .filter(|algorithm| algorithm.is_available())
                    .map(|algorithm| algorithm.to_string())
                    .collect();
                if algorithms.is_empty() {
                    return Err(E2eNegotiateError::AlgorithmMismatch);
                }
                let public = ephemeral.public();
                let transcript = encode_request_transcript(&RequestTranscript {
                    network_name: &network_name,
                    initiator_peer_id: my_peer_id,
                    responder_peer_id: peer_id,
                    initiator_ephemeral_pub: &public,
                    initiator_nonce: &nonce,
                    session_id: &session_id,
                    generation: desired_generation,
                    initiator_required: config.require,
                    algorithms: &algorithms,
                });
                let request_proof = compute_proof(&auth_key, REQUEST_PROOF_LABEL, &transcript);
                control.pending = Some(PendingRequest {
                    session_id,
                    generation: desired_generation,
                    ephemeral,
                    nonce,
                    initiator_required: config.require,
                    algorithms,
                    request_proof,
                    attempts: 0,
                });
            }
            let pending = control.pending.as_mut().expect("pending prepared above");
            pending.attempts = pending.attempts.saturating_add(1);
            let request = E2eNegotiateRequest {
                initiator_ephemeral_pub: pending.ephemeral.public().to_vec(),
                initiator_nonce: pending.nonce.to_vec(),
                e2e_required: pending.initiator_required,
                initiator_proof: pending.request_proof.to_vec(),
                session_id: pending.session_id.to_vec(),
                generation: pending.generation,
                supported_algorithms: pending.algorithms.clone(),
            };
            control.in_flight = true;
            state.update(|runtime| runtime.negotiating = true);
            self.negotiation_total.fetch_add(1, Ordering::Relaxed);
            self.bump_stat(MetricName::E2eSessionNegotiations, "result", "initiate");
            (
                request,
                (
                    pending.session_id,
                    pending.generation,
                    pending.nonce,
                    pending.initiator_required,
                    pending.algorithms.clone(),
                ),
            )
        };
        let (session_id, generation, nonce, initiator_required, algorithms) = pending_meta;

        let response = match self.host.negotiate_rpc(peer_id, request).await {
            Ok(response) => response,
            Err(error) => {
                self.record_failure(peer_id, &state);
                return Err(E2eNegotiateError::Channel(error));
            }
        };

        let verification = self.verify_response(
            &state,
            peer_id,
            my_peer_id,
            &network_name,
            &config,
            &auth_key,
            session_id,
            generation,
            nonce,
            initiator_required,
            &algorithms,
            &response,
        );
        match verification {
            Ok(()) => Ok(()),
            Err(error) => {
                self.record_failure(peer_id, &state);
                Err(error)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_response(
        &self,
        state: &PeerE2eState,
        peer_id: PeerId,
        my_peer_id: PeerId,
        network_name: &str,
        config: &E2eConfig,
        auth_key: &[u8; 32],
        session_id: [u8; SESSION_ID_LEN],
        generation: u32,
        initiator_nonce: [u8; NONCE_LEN],
        initiator_required: bool,
        algorithms: &[String],
        response: &E2eNegotiateResponse,
    ) -> Result<(), E2eNegotiateError> {
        if response.session_id.as_slice() != session_id {
            return Err(E2eNegotiateError::InvalidRequest(
                "session_id echo mismatch",
            ));
        }
        let responder_pub: [u8; EPHEMERAL_PUBLIC_LEN] = response
            .responder_ephemeral_pub
            .as_slice()
            .try_into()
            .map_err(|_| E2eNegotiateError::InvalidRequest("bad responder public key length"))?;
        let responder_nonce: [u8; NONCE_LEN] = response
            .responder_nonce
            .as_slice()
            .try_into()
            .map_err(|_| E2eNegotiateError::InvalidRequest("bad responder nonce length"))?;
        if response.responder_proof.len() != PROOF_LEN {
            return Err(E2eNegotiateError::InvalidRequest(
                "bad responder proof length",
            ));
        }
        let selected: E2eAlgorithm = response
            .selected_algorithm
            .parse()
            .map_err(|_| E2eNegotiateError::AlgorithmMismatch)?;
        if !algorithms
            .iter()
            .any(|name| name == &response.selected_algorithm)
            || !config.algorithms.contains(&selected)
            || !selected.is_available()
        {
            return Err(E2eNegotiateError::AlgorithmMismatch);
        }
        let initiator_public = {
            let controls = self.controls.lock().unwrap_or_else(|e| e.into_inner());
            let Some(pending) = controls.get(&peer_id).and_then(|c| c.pending.as_ref()) else {
                return Err(E2eNegotiateError::InvalidRequest(
                    "pending request disappeared",
                ));
            };
            if pending.session_id != session_id || pending.generation != generation {
                return Err(E2eNegotiateError::InvalidRequest("pending request changed"));
            }
            pending.ephemeral.public()
        };
        let transcript = encode_full_transcript(&FullTranscript {
            network_name,
            initiator_peer_id: my_peer_id,
            responder_peer_id: peer_id,
            initiator_ephemeral_pub: &initiator_public,
            responder_ephemeral_pub: &responder_pub,
            initiator_nonce: &initiator_nonce,
            responder_nonce: &responder_nonce,
            session_id: &session_id,
            generation,
            initiator_required,
            responder_required: response.e2e_required,
            algorithms,
            selected_algorithm: &response.selected_algorithm,
        });
        if !verify_proof(
            auth_key,
            RESPONSE_PROOF_LABEL,
            &transcript,
            &response.responder_proof,
        ) {
            return Err(E2eNegotiateError::ProofFailed);
        }

        // Proof is valid; only now derive keys and install the session.
        let mut shared = {
            let controls = self.controls.lock().unwrap_or_else(|e| e.into_inner());
            let pending = controls
                .get(&peer_id)
                .and_then(|c| c.pending.as_ref())
                .ok_or(E2eNegotiateError::InvalidRequest(
                    "pending request disappeared",
                ))?;
            pending.ephemeral.agree(&responder_pub)?
        };
        let transcript_hash = hash_transcript(&transcript);
        let mut root_key = derive_root_key(&shared, &transcript_hash);
        shared.zeroize();

        let session = SecureDatagramSession::new_e2e(
            root_key,
            generation,
            0,
            selected.encryption_algorithm().to_string(),
        );
        root_key.zeroize();
        let e2e_session = Arc::new(E2eSession {
            session_id,
            generation,
            role: E2eRole::Initiator,
            algorithm: selected,
            installed_at: Instant::now(),
            session,
        });

        let mut controls = self.controls.lock().unwrap_or_else(|e| e.into_inner());
        let control = controls.entry(peer_id).or_default();
        let current_generation = state.snapshot().active.as_ref().map(|s| s.generation);
        if let Some(current) = current_generation
            && generation <= current
        {
            return Err(E2eNegotiateError::GenerationRejected);
        }
        control.pending = None;
        control.in_flight = false;
        control.failures = 0;
        control.next_attempt_at = None;
        remember_session_id(&mut control.installed_session_ids, session_id);
        let grace = Duration::from_secs(config.rekey_grace_sec);
        let now = Instant::now();
        state.update(|runtime| {
            runtime.negotiating = false;
            runtime.remote_supports_e2e = true;
            runtime.remote_required = response.e2e_required;
            runtime.previous = runtime.active.take();
            runtime.previous_expires_at = runtime.previous.as_ref().map(|_| now + grace);
            runtime.active = Some(e2e_session);
        });
        // Learned HMAC-covered responder declaration changes must_e2e for the
        // next sync; recompute explicitly here.
        state.update(|runtime| {
            runtime.local_required = config.require;
        });
        self.pending_notify.notify_one();
        Ok(())
    }

    fn record_failure(&self, peer_id: PeerId, state: &PeerE2eState) {
        self.negotiation_failures.fetch_add(1, Ordering::Relaxed);
        self.bump_stat(MetricName::E2eSessionNegotiations, "result", "failure");
        let now = Instant::now();
        let mut controls = self.controls.lock().unwrap_or_else(|e| e.into_inner());
        let control = controls.entry(peer_id).or_default();
        control.in_flight = false;
        control.failures = control.failures.saturating_add(1);
        let shift = control.failures.saturating_sub(1).min(6);
        let backoff = Duration::from_secs(1u64 << shift).min(Duration::from_secs(60));
        control.next_attempt_at = Some(now + backoff);
        state.update(|runtime| runtime.negotiating = false);
    }

    /// Handles an incoming `E2eNegotiateRequest`. Synchronous: all host calls
    /// are snapshot reads and nothing here awaits.
    pub fn handle_negotiate(
        &self,
        initiator_peer_id: PeerId,
        req: E2eNegotiateRequest,
    ) -> Result<E2eNegotiateResponse, E2eNegotiateError> {
        self.validate_request(&req)?;
        let my_peer_id = self.host.my_peer_id();
        if initiator_peer_id == my_peer_id {
            return Err(E2eNegotiateError::InvalidRequest("self peer"));
        }
        if self.host.is_attached_peer(initiator_peer_id) {
            return Err(E2eNegotiateError::PeerUnsupported);
        }
        let auth_key = self.auth_key()?;
        let network_name = self.host.network_name();
        let config = self.host.e2e_config();
        if !self.allow_rate() {
            return Err(E2eNegotiateError::RateLimited);
        }

        let initiator_pub: [u8; EPHEMERAL_PUBLIC_LEN] = req
            .initiator_ephemeral_pub
            .as_slice()
            .try_into()
            .map_err(|_| E2eNegotiateError::InvalidRequest("bad initiator public key length"))?;
        let initiator_nonce: [u8; NONCE_LEN] = req
            .initiator_nonce
            .as_slice()
            .try_into()
            .map_err(|_| E2eNegotiateError::InvalidRequest("bad initiator nonce length"))?;
        let session_id: [u8; SESSION_ID_LEN] = req
            .session_id
            .as_slice()
            .try_into()
            .map_err(|_| E2eNegotiateError::InvalidRequest("bad session_id length"))?;

        // 1) Verify initiator proof before generating any ephemeral key.
        let request_transcript = encode_request_transcript(&RequestTranscript {
            network_name: &network_name,
            initiator_peer_id,
            responder_peer_id: my_peer_id,
            initiator_ephemeral_pub: &initiator_pub,
            initiator_nonce: &initiator_nonce,
            session_id: &session_id,
            generation: req.generation,
            initiator_required: req.e2e_required,
            algorithms: &req.supported_algorithms,
        });
        if !verify_proof(
            &auth_key,
            REQUEST_PROOF_LABEL,
            &request_transcript,
            &req.initiator_proof,
        ) {
            self.negotiation_failures.fetch_add(1, Ordering::Relaxed);
            self.bump_stat(MetricName::E2eSessionNegotiations, "result", "failure");
            return Err(E2eNegotiateError::ProofFailed);
        }

        // Serialize all state decisions for this responder peer.
        let mut controls = self.controls.lock().unwrap_or_else(|e| e.into_inner());
        let control = controls.entry(initiator_peer_id).or_default();

        // 2) Tie-break: the smaller peer_id wins. If we won and have an
        // in-flight request, reject the peer's request so it defers to ours.
        if control.pending.is_some() {
            if my_peer_id < initiator_peer_id {
                return Err(E2eNegotiateError::TieBreakLost);
            }
            // We lose: abandon our pending request; the peer's request is
            // answered normally and installs the session.
            control.pending = None;
            control.in_flight = false;
            control.next_attempt_at = None;
        }

        // 3) Idempotent response replay for retried identical requests.
        if let Some(cached) = control
            .response_cache
            .iter()
            .find(|cached| cached.session_id == session_id && cached.generation == req.generation)
        {
            if cached.matches(&req) {
                return Ok(cached.response.clone());
            }
            return Err(E2eNegotiateError::GenerationRejected);
        }

        // 4) Generation / session-id constraints against installed state.
        let state = self.peer_state(initiator_peer_id);
        let snapshot = state.snapshot();
        let expected_generation = snapshot
            .active
            .as_ref()
            .map(|active| active.generation.saturating_add(1))
            .unwrap_or(1);
        if req.generation != expected_generation {
            return Err(E2eNegotiateError::GenerationRejected);
        }
        if control
            .installed_session_ids
            .iter()
            .any(|installed| *installed == session_id)
        {
            return Err(E2eNegotiateError::ReplayedSession);
        }

        // 5) Algorithm intersection (never downgrade outside the offer).
        let selected = select_algorithm(&req.supported_algorithms, &config.algorithms)
            .ok_or(E2eNegotiateError::AlgorithmMismatch)?;

        // 6) Only now generate ephemeral material and derive keys.
        let responder_ephemeral = EphemeralKeypair::generate();
        let responder_pub = responder_ephemeral.public();
        let mut responder_nonce = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut responder_nonce);
        let responder_required = config.require;
        let selected_name = selected.to_string();
        let transcript = encode_full_transcript(&FullTranscript {
            network_name: &network_name,
            initiator_peer_id,
            responder_peer_id: my_peer_id,
            initiator_ephemeral_pub: &initiator_pub,
            responder_ephemeral_pub: &responder_pub,
            initiator_nonce: &initiator_nonce,
            responder_nonce: &responder_nonce,
            session_id: &session_id,
            generation: req.generation,
            initiator_required: req.e2e_required,
            responder_required,
            algorithms: &req.supported_algorithms,
            selected_algorithm: &selected_name,
        });
        let responder_proof = compute_proof(&auth_key, RESPONSE_PROOF_LABEL, &transcript);
        let mut shared = responder_ephemeral.agree(&initiator_pub)?;
        let transcript_hash = hash_transcript(&transcript);
        let mut root_key = derive_root_key(&shared, &transcript_hash);
        shared.zeroize();
        let session = SecureDatagramSession::new_e2e(
            root_key,
            req.generation,
            0,
            selected.encryption_algorithm().to_string(),
        );
        root_key.zeroize();
        let e2e_session = Arc::new(E2eSession {
            session_id,
            generation: req.generation,
            role: E2eRole::Responder,
            algorithm: selected,
            installed_at: Instant::now(),
            session,
        });
        drop(responder_ephemeral);

        let response = E2eNegotiateResponse {
            responder_ephemeral_pub: responder_pub.to_vec(),
            responder_nonce: responder_nonce.to_vec(),
            e2e_required: responder_required,
            session_id: session_id.to_vec(),
            responder_proof: responder_proof.to_vec(),
            selected_algorithm: selected_name,
        };

        // 7) Install active session and remember the idempotent response while
        // still holding the per-peer control lock.
        let grace = Duration::from_secs(config.rekey_grace_sec);
        let now = Instant::now();
        state.update(|runtime| {
            runtime.local_required = config.require;
            runtime.remote_supports_e2e = true;
            runtime.remote_required = req.e2e_required;
            runtime.negotiating = false;
            runtime.previous = runtime.active.take();
            runtime.previous_expires_at = runtime.previous.as_ref().map(|_| now + grace);
            runtime.active = Some(e2e_session);
        });
        remember_session_id(&mut control.installed_session_ids, session_id);
        control.failures = 0;
        control.next_attempt_at = None;
        control.response_cache.push_back(CachedResponse {
            session_id,
            generation: req.generation,
            initiator_ephemeral_pub: initiator_pub,
            initiator_nonce,
            initiator_required: req.e2e_required,
            algorithms: req.supported_algorithms.clone(),
            response: response.clone(),
        });
        while control.response_cache.len() > RESPONSE_CACHE_PER_PEER {
            control.response_cache.pop_front();
        }
        self.negotiation_total.fetch_add(1, Ordering::Relaxed);
        self.bump_stat(MetricName::E2eSessionNegotiations, "result", "respond");
        drop(controls);
        self.pending_notify.notify_one();
        Ok(response)
    }

    fn validate_request(&self, req: &E2eNegotiateRequest) -> Result<(), E2eNegotiateError> {
        if req.initiator_ephemeral_pub.len() != EPHEMERAL_PUBLIC_LEN {
            return Err(E2eNegotiateError::InvalidRequest(
                "initiator_ephemeral_pub must be 32 bytes",
            ));
        }
        if req.initiator_nonce.len() != NONCE_LEN {
            return Err(E2eNegotiateError::InvalidRequest(
                "initiator_nonce must be 16 bytes",
            ));
        }
        if req.initiator_proof.len() != PROOF_LEN {
            return Err(E2eNegotiateError::InvalidRequest(
                "initiator_proof must be 32 bytes",
            ));
        }
        if req.session_id.len() != SESSION_ID_LEN {
            return Err(E2eNegotiateError::InvalidRequest(
                "session_id must be 16 bytes",
            ));
        }
        if req.generation == 0 {
            return Err(E2eNegotiateError::GenerationRejected);
        }
        if req.supported_algorithms.is_empty()
            || req.supported_algorithms.len() > MAX_ALGORITHMS_PER_REQUEST
            || req
                .supported_algorithms
                .iter()
                .any(|name| name.is_empty() || name.len() > MAX_ALGORITHM_NAME_LEN)
        {
            return Err(E2eNegotiateError::InvalidRequest(
                "supported_algorithms is empty or malformed",
            ));
        }
        Ok(())
    }

    fn allow_rate(&self) -> bool {
        let now = Instant::now();
        let mut rate = self.rate.lock().unwrap_or_else(|e| e.into_inner());
        if now.duration_since(rate.window_start) >= Duration::from_secs(1) {
            rate.window_start = now;
            rate.count = 0;
        }
        if rate.count >= GLOBAL_NEGOTIATIONS_PER_SECOND {
            return false;
        }
        rate.count += 1;
        true
    }
}

fn remember_session_id(
    installed: &mut VecDeque<[u8; SESSION_ID_LEN]>,
    session_id: [u8; SESSION_ID_LEN],
) {
    while installed.len() >= INSTALLED_SESSION_MEMORY {
        installed.pop_front();
    }
    installed.push_back(session_id);
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}
