//! Per-node access-card admission: issued-card library, outbound-card
//! library, token format and HMAC proof computation.
//!
//! Design reference: docs/access-cards-plan.md. The manager is the single
//! authority for card lifecycle (`active -> revoked/expired`, both terminal),
//! proof verification and the `card_id -> live connections` binding index used
//! to close connections on revoke/expire. All decisions run under one mutex so
//! admission-time rechecks serialize against revocation.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use rand::Rng as _;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;
use zeroize::Zeroize as _;

use super::conn::peer_conn::PeerConnId;
use crate::config::PeerId;

pub const ACCESS_CARD_FEATURE: &str = "access-card-v1";
pub const CARD_TOKEN_PREFIX: &str = "talen-card-v1";

const CARD_STORE_VERSION: u32 = 1;
const SECRET_LEN: usize = 32;
/// Attempts each direction allows before the connection is closed.
pub const CARD_AUTH_MAX_ATTEMPTS: usize = 3;
/// Single-challenge TTL; the challenger rejects responses for stale challenges.
pub const CARD_CHALLENGE_TTL_SECS: u64 = 5;
/// Overall card-auth phase budget, including retries.
pub const CARD_AUTH_TOTAL_TIMEOUT_SECS: u64 = 10;
/// `last_used_at` is flushed lazily by the GC sweep at this interval.
const LAST_USED_PERSIST_INTERVAL_SECS: i64 = 60;

pub const REASON_NO_CARD: &str = "no_card";
pub const REASON_CARD_UNKNOWN: &str = "card_unknown";
pub const REASON_CARD_REVOKED: &str = "card_revoked";
pub const REASON_CARD_EXPIRED: &str = "card_expired";
pub const REASON_INVALID_PROOF: &str = "invalid_proof";
pub const REASON_ISSUER_MISMATCH: &str = "issuer_mismatch";
pub const REASON_CHALLENGE_INVALID: &str = "challenge_invalid";
pub const REASON_TIMEOUT: &str = "timeout";
pub const REASON_UNSUPPORTED_PEER: &str = "unsupported_peer";
pub const REASON_MALFORMED: &str = "malformed";
pub const REASON_TOO_MANY_ATTEMPTS: &str = "too_many_attempts";

/// Persistence backend for the versioned card store.
pub trait AccessCardStorage: Send + Sync + 'static {
    fn load(&self) -> anyhow::Result<Option<String>>;
    /// Atomically replaces the previously committed card store.
    fn store(&self, serialized_cards: &str) -> anyhow::Result<()>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CardState {
    Active,
    Revoked,
    Expired,
}

/// Serializable form of the card secret; plaintext bytes are never logged.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuedCard {
    pub card_id: Uuid,
    pub label: String,
    /// Base64URL of the raw 32-byte symmetric secret.
    pub secret: String,
    pub expires_at: Option<i64>,
    pub state: CardState,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
    pub expired_at: Option<i64>,
    #[serde(default)]
    pub last_used_at: Option<i64>,
}

impl Drop for IssuedCard {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundCard {
    pub issuer_id: Uuid,
    pub card_id: Uuid,
    /// Base64URL of the raw 32-byte symmetric secret.
    pub secret: String,
    #[serde(default)]
    pub label: String,
    /// Display/ordering hint only; the issuer validates expiry.
    pub issuer_expires_at: Option<i64>,
    pub imported_at: i64,
}

impl Drop for OutboundCard {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct CardStoreFile {
    version: u32,
    issuer_id: Uuid,
    issued_cards: Vec<IssuedCard>,
    outbound_cards: Vec<OutboundCard>,
}

/// Non-secret view for list APIs and logs.
#[derive(Debug, Clone)]
pub struct IssuedCardView {
    pub card_id: Uuid,
    pub label: String,
    pub expires_at: Option<i64>,
    pub state: CardState,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
    pub expired_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub bound_conns: usize,
}

#[derive(Debug, Clone)]
pub struct OutboundCardView {
    pub issuer_id: Uuid,
    pub card_id: Uuid,
    pub label: String,
    pub issuer_expires_at: Option<i64>,
    pub imported_at: i64,
}

/// Issued on `issue_card` and never returned again; losing it means re-issue.
#[derive(Debug, Clone)]
pub struct IssuedCardToken {
    pub issuer_id: Uuid,
    pub card_id: Uuid,
    pub token: String,
}

/// Direction-independent proof inputs. The challenger and holder fill their
/// own peer ids according to their role in the current authentication round.
#[derive(Debug, Clone)]
pub struct CardProofContext {
    pub network_name: String,
    pub issuer_id: Uuid,
    pub issuer_peer_id: PeerId,
    pub holder_peer_id: PeerId,
    pub card_id: Uuid,
    pub challenge: [u8; 32],
}

#[derive(thiserror::Error, Debug)]
pub enum CardVerifyError {
    /// Reason codes safe to send back to the holder.
    #[error("{0}")]
    Rejected(&'static str),
    /// The store cannot serve verification (fail-closed).
    #[error("access card store unavailable")]
    StoreUnavailable,
}

/// Management-operation errors, letting callers tell idempotent no-ops
/// (unknown or already-terminal card) apart from real failures. `Persist`
/// carries the connection bindings that must be closed anyway: terminal
/// state is effective in memory even when the write failed (fail-closed).
#[derive(thiserror::Error, Debug)]
pub enum CardManageError {
    #[error("card {0} does not exist")]
    NotFound(Uuid),
    #[error("card {0} is not active")]
    NotActive(Uuid),
    #[error("card {0} has expired")]
    Expired(Uuid),
    #[error("access card store is unavailable")]
    StoreUnavailable,
    #[error("failed to persist access card: {0}")]
    Persist(String, Vec<(PeerId, PeerConnId)>),
}

struct CardStoreState {
    issuer_id: Uuid,
    issued: HashMap<Uuid, IssuedCard>,
    outbound: HashMap<(Uuid, Uuid), OutboundCard>,
    /// card_id -> live connections verified against that card.
    bindings: HashMap<Uuid, HashSet<(PeerId, PeerConnId)>>,
    /// Unpersisted changes exist (lazy `last_used_at` updates or a failed
    /// terminal-state write that must be retried).
    dirty: bool,
    /// Last persist failed and should be retried on the next GC sweep instead
    /// of waiting for the lazy flush interval.
    persist_failed: bool,
    last_persisted_at: i64,
}

impl CardStoreState {
    fn empty(issuer_id: Uuid, now: i64) -> Self {
        Self {
            issuer_id,
            issued: HashMap::new(),
            outbound: HashMap::new(),
            bindings: HashMap::new(),
            dirty: false,
            persist_failed: false,
            last_persisted_at: now,
        }
    }
}

pub struct AccessCardManager {
    state: Mutex<CardStoreState>,
    storage: Arc<dyn AccessCardStorage>,
    storage_load_error: Option<String>,
}

fn encode_secret(secret: &[u8; SECRET_LEN]) -> String {
    URL_SAFE_NO_PAD.encode(secret)
}

/// Decodes a stored card secret (Base64URL -> 32 raw bytes) for proof
/// computation and outbound-card use.
pub(crate) fn decode_secret(secret: &str) -> anyhow::Result<[u8; SECRET_LEN]> {
    let mut decoded = URL_SAFE_NO_PAD.decode(secret)?;
    let bytes: [u8; SECRET_LEN] = match decoded.as_slice().try_into() {
        Ok(bytes) => bytes,
        Err(_) => {
            decoded.zeroize();
            return Err(anyhow::anyhow!("card secret must be 32 bytes"));
        }
    };
    decoded.zeroize();
    Ok(bytes)
}

pub fn current_unix_timestamp() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn lp(parts: &mut Vec<u8>, value: &[u8]) {
    parts.extend_from_slice(&(value.len() as u32).to_be_bytes());
    parts.extend_from_slice(value);
}

fn proof_context_bytes(ctx: &CardProofContext) -> Vec<u8> {
    let mut parts = Vec::with_capacity(160);
    lp(&mut parts, b"talen-card-auth-v1");
    lp(&mut parts, ctx.network_name.as_bytes());
    lp(&mut parts, ctx.issuer_id.as_bytes());
    lp(&mut parts, &ctx.holder_peer_id.to_be_bytes());
    lp(&mut parts, &ctx.issuer_peer_id.to_be_bytes());
    lp(&mut parts, ctx.card_id.as_bytes());
    parts.extend_from_slice(&ctx.challenge);
    parts
}

/// `proof = HMAC-SHA256(card_secret, context)` with length-prefixed fields to
/// prevent concatenation ambiguity. See docs/access-cards-plan.md section 5.4.
pub fn compute_card_proof(secret: &[u8; SECRET_LEN], ctx: &CardProofContext) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("hmac accepts any key length");
    mac.update(&proof_context_bytes(ctx));
    mac.finalize().into_bytes().into()
}

/// Constant-time proof comparison via HMAC `verify_slice`.
fn verify_card_proof_constant_time(
    secret: &[u8; SECRET_LEN],
    ctx: &CardProofContext,
    proof: &[u8],
) -> bool {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("hmac accepts any key length");
    mac.update(&proof_context_bytes(ctx));
    mac.verify_slice(proof).is_ok()
}

/// Encodes `talen-card-v1.<issuer_id>.<card_id>[.<expires_at>].<base64url(secret)>`
/// with lowercase hyphenated UUIDs. The optional decimal Unix-seconds expiry
/// segment is a display/ordering hint for the holder; the issuer remains the
/// expiry authority. Omitted for non-expiring cards (legacy 3-segment format).
pub fn encode_card_token(
    issuer_id: Uuid,
    card_id: Uuid,
    secret: &[u8; SECRET_LEN],
    expires_at: Option<i64>,
) -> String {
    let expiry = expires_at
        .map(|secs| format!(".{secs}"))
        .unwrap_or_default();
    format!(
        "{CARD_TOKEN_PREFIX}.{}.{}{expiry}.{}",
        issuer_id.hyphenated(),
        card_id.hyphenated(),
        encode_secret(secret),
    )
}

/// Strict token parser: exactly three dot-separated segments (legacy, no
/// expiry) or four (issuer, card, decimal expiry, secret), lowercase hyphen
/// UUIDs, 32-byte secret. Any malformed input is rejected in full.
pub fn parse_card_token(
    token: &str,
) -> Result<(Uuid, Uuid, [u8; SECRET_LEN], Option<i64>), String> {
    let token = token.trim();
    let rest = token
        .strip_prefix(&format!("{CARD_TOKEN_PREFIX}."))
        .ok_or_else(|| format!("token must start with {CARD_TOKEN_PREFIX}."))?;
    let segments: Vec<&str> = rest.split('.').collect();
    if segments.len() != 3 && segments.len() != 4 {
        return Err(format!(
            "token must have exactly 3 or 4 segments after {CARD_TOKEN_PREFIX}., got {}",
            segments.len()
        ));
    }
    let issuer_id =
        Uuid::parse_str(segments[0]).map_err(|_| "issuer_id must be a hyphenated UUID")?;
    if segments[0] != issuer_id.hyphenated().to_string() {
        return Err("issuer_id must be lowercase hyphenated".to_owned());
    }
    let card_id = Uuid::parse_str(segments[1]).map_err(|_| "card_id must be a hyphenated UUID")?;
    if segments[1] != card_id.hyphenated().to_string() {
        return Err("card_id must be lowercase hyphenated".to_owned());
    }
    let expires_at = match segments.len() {
        3 => None,
        _ => {
            if segments[2].is_empty() || !segments[2].bytes().all(|b| b.is_ascii_digit()) {
                return Err("expires_at must be decimal Unix seconds".to_owned());
            }
            let secs: i64 = segments[2]
                .parse()
                .map_err(|_| "expires_at is out of range".to_owned())?;
            Some(secs)
        }
    };
    let secret = decode_secret(segments[segments.len() - 1])
        .map_err(|_| "secret must be unpadded base64url of 32 bytes")?;
    Ok((issuer_id, card_id, secret, expires_at))
}

impl AccessCardManager {
    /// Loads the store or creates a fresh one with a new stable `issuer_id`.
    ///
    /// Fail-closed: a corrupt or unreadable existing store is never silently
    /// rebuilt (that would rotate `issuer_id` and invalidate every card).
    pub fn from_storage(storage: Arc<dyn AccessCardStorage>) -> Self {
        let (state, storage_load_error) = match Self::load_state(&storage) {
            Ok(state) => (state, None),
            Err(error) => {
                tracing::error!(?error, "access card storage is unavailable");
                (
                    CardStoreState::empty(Uuid::nil(), current_unix_timestamp()),
                    Some(error.to_string()),
                )
            }
        };
        Self {
            state: Mutex::new(state),
            storage,
            storage_load_error,
        }
    }

    fn load_state(storage: &Arc<dyn AccessCardStorage>) -> anyhow::Result<CardStoreState> {
        let now = current_unix_timestamp();
        match storage.load()? {
            None => {
                let mut state = CardStoreState::empty(Uuid::new_v4(), now);
                let file = Self::state_to_file(&state);
                storage.store(&serde_json::to_string(&file)?)?;
                state.last_persisted_at = now;
                Ok(state)
            }
            Some(mut serialized) => {
                let parsed: Result<CardStoreFile, _> = serde_json::from_str(&serialized);
                serialized.zeroize();
                let file = parsed?;
                if file.version != CARD_STORE_VERSION {
                    anyhow::bail!("unsupported card store version {}", file.version);
                }
                for card in &file.issued_cards {
                    let mut secret = decode_secret(&card.secret)?;
                    secret.zeroize();
                }
                for card in &file.outbound_cards {
                    let mut secret = decode_secret(&card.secret)?;
                    secret.zeroize();
                }
                let mut state = CardStoreState {
                    issuer_id: file.issuer_id,
                    issued: file
                        .issued_cards
                        .into_iter()
                        .map(|card| (card.card_id, card))
                        .collect(),
                    outbound: file
                        .outbound_cards
                        .into_iter()
                        .map(|card| ((card.issuer_id, card.card_id), card))
                        .collect(),
                    bindings: HashMap::new(),
                    dirty: false,
                    persist_failed: false,
                    last_persisted_at: now,
                };
                // Fixate cards that expired while the node was down. Even if
                // the write fails the in-memory terminal state stays effective
                // and the GC sweep retries persistence.
                let mut fixated = false;
                for card in state.issued.values_mut() {
                    if card.state == CardState::Active
                        && card.expires_at.is_some_and(|expiry| now >= expiry)
                    {
                        card.state = CardState::Expired;
                        card.expired_at.get_or_insert(now);
                        fixated = true;
                    }
                }
                if fixated {
                    Self::persist_locked(&mut state, storage);
                }
                Ok(state)
            }
        }
    }

    fn state_to_file(state: &CardStoreState) -> CardStoreFile {
        CardStoreFile {
            version: CARD_STORE_VERSION,
            issuer_id: state.issuer_id,
            issued_cards: {
                let mut cards: Vec<_> = state.issued.values().cloned().collect();
                cards.sort_by_key(|card| card.card_id);
                cards
            },
            outbound_cards: {
                let mut cards: Vec<_> = state.outbound.values().cloned().collect();
                cards.sort_by_key(|card| (card.issuer_id, card.card_id));
                cards
            },
        }
    }

    /// Persists the current state and tracks whether the write succeeded.
    /// Explicit mutations use this to roll back on failure; terminal state
    /// transitions ignore the error so memory stays fail-closed while the GC
    /// sweep keeps retrying the write.
    fn try_persist_locked(
        state: &mut CardStoreState,
        storage: &Arc<dyn AccessCardStorage>,
    ) -> Result<(), String> {
        let mut serialized = String::new();
        let result = serde_json::to_string(&Self::state_to_file(state))
            .map_err(anyhow::Error::from)
            .and_then(|json| {
                serialized = json;
                storage.store(&serialized)
            });
        serialized.zeroize();
        match result {
            Ok(()) => {
                state.dirty = false;
                state.persist_failed = false;
                state.last_persisted_at = current_unix_timestamp();
                Ok(())
            }
            Err(error) => {
                state.dirty = true;
                state.persist_failed = true;
                tracing::error!(?error, "failed to persist access card store");
                Err(error.to_string())
            }
        }
    }

    fn persist_locked(state: &mut CardStoreState, storage: &Arc<dyn AccessCardStorage>) {
        let _ = Self::try_persist_locked(state, storage);
    }

    fn ensure_storage_available(&self) -> Result<(), CardVerifyError> {
        if self.storage_load_error.is_some() {
            Err(CardVerifyError::StoreUnavailable)
        } else {
            Ok(())
        }
    }

    pub fn issuer_id(&self) -> Uuid {
        self.state.lock().unwrap().issuer_id
    }

    pub fn storage_load_error(&self) -> Option<&str> {
        self.storage_load_error.as_deref()
    }

    pub fn is_available(&self) -> bool {
        self.storage_load_error.is_none()
    }

    /// Issues a card and returns the one-time token. `expires_at <= now`
    /// is rejected; use `update_card` for explicit immediate expiry.
    pub fn issue_card(
        &self,
        label: &str,
        expires_at: Option<i64>,
    ) -> Result<IssuedCardToken, String> {
        self.ensure_storage_available().map_err(|e| e.to_string())?;
        if let Some(expires_at) = expires_at {
            if expires_at <= current_unix_timestamp() {
                return Err("expires_at must be later than now".to_owned());
            }
        }
        let mut secret = [0u8; SECRET_LEN];
        rand::rng().fill_bytes(&mut secret);
        let encoded_secret = encode_secret(&secret);
        let card_id = Uuid::new_v4();
        let now = current_unix_timestamp();
        let mut state = self.state.lock().unwrap();
        let issuer_id = state.issuer_id;
        let mut token = encode_card_token(issuer_id, card_id, &secret, expires_at);
        secret.zeroize();
        state.issued.insert(
            card_id,
            IssuedCard {
                card_id,
                label: label.trim().to_owned(),
                secret: encoded_secret,
                expires_at,
                state: CardState::Active,
                created_at: now,
                revoked_at: None,
                expired_at: None,
                last_used_at: None,
            },
        );
        if let Err(error) = Self::try_persist_locked(&mut state, &self.storage) {
            state.issued.remove(&card_id);
            token.zeroize();
            return Err(format!("failed to persist access card: {error}"));
        }
        Ok(IssuedCardToken {
            issuer_id,
            card_id,
            token,
        })
    }

    pub fn list_issued_cards(&self) -> Vec<IssuedCardView> {
        let state = self.state.lock().unwrap();
        let now = current_unix_timestamp();
        let mut views: Vec<_> = state
            .issued
            .values()
            .map(|card| {
                let effective_state = if card.state == CardState::Active
                    && card.expires_at.is_some_and(|expiry| now >= expiry)
                {
                    CardState::Expired
                } else {
                    card.state
                };
                IssuedCardView {
                    card_id: card.card_id,
                    label: card.label.clone(),
                    expires_at: card.expires_at,
                    state: effective_state,
                    created_at: card.created_at,
                    revoked_at: card.revoked_at,
                    expired_at: card.expired_at,
                    last_used_at: card.last_used_at,
                    bound_conns: state
                        .bindings
                        .get(&card.card_id)
                        .map(|set| set.len())
                        .unwrap_or(0),
                }
            })
            .collect();
        views.sort_by_key(|view| view.card_id);
        views
    }

    /// Marks an active card revoked and returns the bound connections the
    /// caller must close outside the manager lock.
    pub fn revoke_card(
        &self,
        card_id: &Uuid,
    ) -> Result<Vec<(PeerId, PeerConnId)>, CardManageError> {
        self.ensure_storage_available()
            .map_err(|_| CardManageError::StoreUnavailable)?;
        let now = current_unix_timestamp();
        let mut state = self.state.lock().unwrap();
        {
            let Some(card) = state.issued.get_mut(card_id) else {
                return Err(CardManageError::NotFound(*card_id));
            };
            if card.state != CardState::Active {
                return Err(CardManageError::NotActive(*card_id));
            }
            if card.expires_at.is_some_and(|expiry| now >= expiry) {
                card.state = CardState::Expired;
                card.expired_at.get_or_insert(now);
            } else {
                card.state = CardState::Revoked;
                card.revoked_at = Some(now);
            }
        }
        let bindings = state
            .bindings
            .remove(card_id)
            .map(|set| set.into_iter().collect())
            .unwrap_or_default();
        if let Err(error) = Self::try_persist_locked(&mut state, &self.storage) {
            return Err(CardManageError::Persist(error, bindings));
        }
        Ok(bindings)
    }

    /// Updates label and/or expiry on an active, unexpired card. Moving
    /// `expires_at` to `<= now` is an explicit immediate-expiry operation and
    /// returns the bindings to close.
    pub fn update_card(
        &self,
        card_id: &Uuid,
        label: Option<String>,
        expires_at: Option<i64>,
    ) -> Result<Vec<(PeerId, PeerConnId)>, CardManageError> {
        self.ensure_storage_available()
            .map_err(|_| CardManageError::StoreUnavailable)?;
        let now = current_unix_timestamp();
        let mut state = self.state.lock().unwrap();
        let previous = {
            let Some(card) = state.issued.get(card_id) else {
                return Err(CardManageError::NotFound(*card_id));
            };
            if card.state != CardState::Active {
                return Err(CardManageError::NotActive(*card_id));
            }
            card.clone()
        };
        // An active card whose expiry has already passed is effectively in the
        // terminal expired state; editing it must not extend its life.
        if previous.expires_at.is_some_and(|expiry| now >= expiry) {
            if let Some(card) = state.issued.get_mut(card_id) {
                card.state = CardState::Expired;
                card.expired_at.get_or_insert(now);
            }
            Self::persist_locked(&mut state, &self.storage);
            return Err(CardManageError::Expired(*card_id));
        }
        if let Some(expiry) = expires_at
            && expiry <= now
        {
            // Explicit immediate expiry: terminal state, close bindings.
            if let Some(card) = state.issued.get_mut(card_id) {
                card.state = CardState::Expired;
                card.expired_at = Some(now);
                card.expires_at = Some(expiry);
            }
            let bindings = state
                .bindings
                .remove(card_id)
                .map(|set| set.into_iter().collect())
                .unwrap_or_default();
            if let Err(error) = Self::try_persist_locked(&mut state, &self.storage) {
                return Err(CardManageError::Persist(error, bindings));
            }
            return Ok(bindings);
        }
        if let Some(card) = state.issued.get_mut(card_id) {
            if let Some(expiry) = expires_at {
                card.expires_at = Some(expiry);
            }
            if let Some(label) = label {
                card.label = label.trim().to_owned();
            }
        }
        if let Err(error) = Self::try_persist_locked(&mut state, &self.storage) {
            state.issued.insert(*card_id, previous);
            return Err(CardManageError::Persist(error, Vec::new()));
        }
        Ok(Vec::new())
    }

    pub fn list_outbound_cards(&self) -> Vec<OutboundCardView> {
        let state = self.state.lock().unwrap();
        let mut views: Vec<_> = state
            .outbound
            .values()
            .map(|card| OutboundCardView {
                issuer_id: card.issuer_id,
                card_id: card.card_id,
                label: card.label.clone(),
                issuer_expires_at: card.issuer_expires_at,
                imported_at: card.imported_at,
            })
            .collect();
        views.sort_by_key(|view| (view.issuer_id, view.card_id));
        views
    }

    /// Imports an outbound card from a token. Re-importing the same
    /// `(issuer_id, card_id)` with the same secret is idempotent; a different
    /// secret is rejected instead of silently overwriting.
    pub fn import_outbound_card(&self, token: &str, label: Option<String>) -> Result<Uuid, String> {
        self.ensure_storage_available().map_err(|e| e.to_string())?;
        let (issuer_id, card_id, mut secret, issuer_expires_at) = parse_card_token(token)?;
        let mut encoded_secret = encode_secret(&secret);
        secret.zeroize();
        let mut state = self.state.lock().unwrap();
        if issuer_id == state.issuer_id {
            encoded_secret.zeroize();
            return Err("cannot import a card issued by this node".to_owned());
        }
        let key = (issuer_id, card_id);
        if let Some(existing) = state.outbound.get(&key) {
            if existing.secret == encoded_secret {
                encoded_secret.zeroize();
                return Ok(card_id);
            }
            encoded_secret.zeroize();
            return Err(format!(
                "outbound card {issuer_id}/{card_id} already imported with a different secret"
            ));
        }
        // The expiry hint inside the token (when present) is used for
        // outbound-card selection ordering and display only; the issuer
        // validates expiry at authentication time.
        state.outbound.insert(
            key,
            OutboundCard {
                issuer_id,
                card_id,
                secret: encoded_secret,
                label: label.unwrap_or_default(),
                issuer_expires_at,
                imported_at: current_unix_timestamp(),
            },
        );
        if let Err(error) = Self::try_persist_locked(&mut state, &self.storage) {
            state.outbound.remove(&key);
            return Err(format!("failed to persist access card: {error}"));
        }
        Ok(card_id)
    }

    /// Removes an outbound card. Existing connections stay open; only future
    /// handshake card selection is affected.
    pub fn remove_outbound_card(&self, issuer_id: Uuid, card_id: Uuid) -> Result<bool, String> {
        self.ensure_storage_available().map_err(|e| e.to_string())?;
        let mut state = self.state.lock().unwrap();
        let key = (issuer_id, card_id);
        let Some(card) = state.outbound.remove(&key) else {
            return Ok(false);
        };
        if let Err(error) = Self::try_persist_locked(&mut state, &self.storage) {
            state.outbound.insert(key, card);
            return Err(format!("failed to persist access card: {error}"));
        }
        Ok(true)
    }

    /// Selects an outbound card for a challenge from `issuer_id`, skipping
    /// cards already tried on this connection. Ordering: prefer unexpired
    /// (hint only), later `issuer_expires_at` first (no expiry counts as the
    /// latest), then later `imported_at`, then lexicographically smaller
    /// `card_id`.
    pub fn pick_outbound_card(&self, issuer_id: Uuid, tried: &[Uuid]) -> Option<OutboundCard> {
        let state = self.state.lock().unwrap();
        let now = current_unix_timestamp();
        let mut candidates: Vec<&OutboundCard> = state
            .outbound
            .values()
            .filter(|card| card.issuer_id == issuer_id && !tried.contains(&card.card_id))
            .collect();
        if candidates.is_empty() {
            return None;
        }
        let expiry_rank = |card: &OutboundCard| card.issuer_expires_at.unwrap_or(i64::MAX);
        candidates.sort_by(|a, b| {
            let a_expired = a.issuer_expires_at.is_some_and(|expiry| now >= expiry);
            let b_expired = b.issuer_expires_at.is_some_and(|expiry| now >= expiry);
            a_expired
                .cmp(&b_expired)
                .then_with(|| expiry_rank(b).cmp(&expiry_rank(a)))
                .then_with(|| b.imported_at.cmp(&a.imported_at))
                .then_with(|| a.card_id.cmp(&b.card_id))
        });
        candidates.first().map(|card| (*card).clone())
    }

    /// Verifies a holder's proof against the local issued-card library.
    ///
    /// Checks (in order): store availability, card existence, terminal/expiry
    /// state, then constant-time HMAC comparison. Expired-at-check-time cards
    /// are fixated to the `expired` terminal state on first observation.
    pub fn verify_proof(
        &self,
        ctx: &CardProofContext,
        proof: &[u8],
    ) -> Result<(), CardVerifyError> {
        self.ensure_storage_available()?;
        let now = current_unix_timestamp();
        let mut state = self.state.lock().unwrap();
        let mut fixated_expired = false;
        let mut mark_used = false;
        let mut verified = false;
        {
            let Some(card) = state.issued.get_mut(&ctx.card_id) else {
                return Err(CardVerifyError::Rejected(REASON_CARD_UNKNOWN));
            };
            if card.state == CardState::Revoked {
                return Err(CardVerifyError::Rejected(REASON_CARD_REVOKED));
            }
            if card.state == CardState::Expired
                || card.expires_at.is_some_and(|expiry| now >= expiry)
            {
                if card.state == CardState::Active {
                    card.state = CardState::Expired;
                    card.expired_at.get_or_insert(now);
                    fixated_expired = true;
                }
            } else {
                let Ok(mut secret) = decode_secret(&card.secret) else {
                    return Err(CardVerifyError::Rejected(REASON_INVALID_PROOF));
                };
                let proof_valid = verify_card_proof_constant_time(&secret, ctx, proof);
                secret.zeroize();
                if !proof_valid {
                    return Err(CardVerifyError::Rejected(REASON_INVALID_PROOF));
                }
                if card.last_used_at != Some(now) {
                    card.last_used_at = Some(now);
                    mark_used = true;
                }
                verified = true;
            }
        }
        if verified {
            if mark_used {
                state.dirty = true;
            }
            return Ok(());
        }
        if fixated_expired {
            Self::persist_locked(&mut state, &self.storage);
        }
        Err(CardVerifyError::Rejected(REASON_CARD_EXPIRED))
    }

    /// Admission-time binding registration with revoke-race recheck: the card
    /// must still be active inside the same lock that revocation uses.
    /// Returns false when the card was revoked/expired before registration.
    pub fn register_binding(&self, card_id: &Uuid, peer_id: PeerId, conn_id: PeerConnId) -> bool {
        let mut state = self.state.lock().unwrap();
        let Some(card) = state.issued.get(card_id) else {
            return false;
        };
        let now = current_unix_timestamp();
        if card.state != CardState::Active || card.expires_at.is_some_and(|expiry| now >= expiry) {
            return false;
        }
        state
            .bindings
            .entry(*card_id)
            .or_default()
            .insert((peer_id, conn_id));
        true
    }

    /// Called when a connection closes so the binding index never leaks.
    pub fn on_conn_closed(&self, peer_id: PeerId, conn_id: PeerConnId) {
        let mut state = self.state.lock().unwrap();
        for set in state.bindings.values_mut() {
            set.remove(&(peer_id, conn_id));
        }
        state.bindings.retain(|_, set| !set.is_empty());
    }

    /// Fixates every active card whose expiry has passed into the terminal
    /// `expired` state (idempotent for already-fixated cards) and returns the
    /// bindings the caller must close.
    pub fn collect_expired(&self) -> Vec<(Uuid, Vec<(PeerId, PeerConnId)>)> {
        let mut expired = Vec::new();
        let mut state = self.state.lock().unwrap();
        let now = current_unix_timestamp();
        let mut fixated = false;
        for card in state.issued.values_mut() {
            if card.state == CardState::Active
                && card.expires_at.is_some_and(|expiry| now >= expiry)
            {
                card.state = CardState::Expired;
                card.expired_at.get_or_insert(now);
                fixated = true;
            }
        }
        if fixated || state.dirty {
            let should_persist = fixated
                || state.persist_failed
                || now.saturating_sub(state.last_persisted_at) >= LAST_USED_PERSIST_INTERVAL_SECS;
            if should_persist {
                Self::persist_locked(&mut state, &self.storage);
            }
        }
        let now_snapshot: Vec<Uuid> = state
            .issued
            .values()
            .filter(|card| card.state == CardState::Expired)
            .map(|card| card.card_id)
            .collect();
        for card_id in now_snapshot {
            if let Some(set) = state.bindings.remove(&card_id) {
                if !set.is_empty() {
                    expired.push((card_id, set.into_iter().collect()));
                }
            }
        }
        expired
    }

    /// Terminal-state snapshot for tests and diagnostics.
    pub fn issued_card_state(&self, card_id: &Uuid) -> Option<CardState> {
        self.state
            .lock()
            .unwrap()
            .issued
            .get(card_id)
            .map(|c| c.state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MemoryCardStorage {
        data: std::sync::Mutex<Option<String>>,
        store_failures: AtomicUsize,
    }

    impl MemoryCardStorage {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                data: std::sync::Mutex::new(None),
                store_failures: AtomicUsize::new(0),
            })
        }
    }

    impl AccessCardStorage for MemoryCardStorage {
        fn load(&self) -> anyhow::Result<Option<String>> {
            Ok(self.data.lock().unwrap().clone())
        }

        fn store(&self, serialized: &str) -> anyhow::Result<()> {
            if self.store_failures.load(Ordering::SeqCst) > 0 {
                self.store_failures.fetch_sub(1, Ordering::SeqCst);
                anyhow::bail!("simulated store failure");
            }
            *self.data.lock().unwrap() = Some(serialized.to_owned());
            Ok(())
        }
    }

    fn proof_ctx(issuer_id: Uuid, card_id: Uuid, challenge: [u8; 32]) -> CardProofContext {
        CardProofContext {
            network_name: "test-net".to_owned(),
            issuer_id,
            issuer_peer_id: 1,
            holder_peer_id: 2,
            card_id,
            challenge,
        }
    }

    #[test]
    fn issue_verify_and_revoke_roundtrip() {
        let storage = MemoryCardStorage::new();
        let manager = AccessCardManager::from_storage(storage.clone());
        let issuer_id = manager.issuer_id();

        let token = manager.issue_card("device-a", None).unwrap();
        assert_eq!(token.issuer_id, issuer_id);
        let (parsed_issuer, parsed_card, secret, parsed_expiry) =
            parse_card_token(&token.token).unwrap();
        assert_eq!(parsed_issuer, issuer_id);
        assert_eq!(parsed_card, token.card_id);
        assert_eq!(parsed_expiry, None);

        // Valid proof passes.
        let challenge = [7u8; 32];
        let ctx = proof_ctx(issuer_id, token.card_id, challenge);
        let proof = compute_card_proof(&secret, &ctx);
        manager.verify_proof(&ctx, &proof).unwrap();

        // Wrong proof rejected with invalid_proof.
        match manager.verify_proof(&ctx, &[0u8; 32]) {
            Err(CardVerifyError::Rejected(REASON_INVALID_PROOF)) => {}
            other => panic!("expected invalid_proof, got {other:?}"),
        }

        // Unknown card rejected.
        let unknown_ctx = proof_ctx(issuer_id, Uuid::new_v4(), challenge);
        match manager.verify_proof(&unknown_ctx, &proof) {
            Err(CardVerifyError::Rejected(REASON_CARD_UNKNOWN)) => {}
            other => panic!("expected card_unknown, got {other:?}"),
        }

        // Binding registers and revoke returns it.
        assert!(manager.register_binding(&token.card_id, 2, Uuid::new_v4()));
        let bindings = manager.revoke_card(&token.card_id).unwrap();
        assert_eq!(bindings.len(), 1);
        assert_eq!(
            manager.issued_card_state(&token.card_id),
            Some(CardState::Revoked)
        );

        // Proof after revoke is rejected as revoked.
        match manager.verify_proof(&ctx, &proof) {
            Err(CardVerifyError::Rejected(REASON_CARD_REVOKED)) => {}
            other => panic!("expected card_revoked, got {other:?}"),
        }

        // Token round-trips through persistence.
        let manager2 = AccessCardManager::from_storage(storage);
        assert_eq!(manager2.issuer_id(), issuer_id);
        assert_eq!(manager2.list_issued_cards().len(), 1);
    }

    #[test]
    fn token_parser_is_strict() {
        let secret = [9u8; 32];
        let issuer = Uuid::new_v4();
        let card = Uuid::new_v4();

        // Legacy 3-segment format parses with no expiry hint.
        let legacy = encode_card_token(issuer, card, &secret, None);
        assert_eq!(
            parse_card_token(&legacy).unwrap(),
            (issuer, card, secret, None)
        );

        // 4-segment format carries the decimal expiry hint.
        let with_expiry = encode_card_token(issuer, card, &secret, Some(1893456000));
        assert_eq!(
            parse_card_token(&with_expiry).unwrap(),
            (issuer, card, secret, Some(1893456000))
        );

        // Extra segment / wrong prefix / bad expiry / bad secret length all
        // rejected.
        assert!(parse_card_token(&format!("{with_expiry}.extra")).is_err());
        assert!(
            parse_card_token(&format!(
                "other-v1.{}.{}.{}",
                issuer.simple(),
                card.simple(),
                encode_secret(&secret)
            ))
            .is_err()
        );
        assert!(
            parse_card_token(&format!(
                "{CARD_TOKEN_PREFIX}.{issuer}.{card}.notdigits.{}",
                encode_secret(&secret)
            ))
            .is_err()
        );
        assert!(parse_card_token(&format!("{CARD_TOKEN_PREFIX}.{issuer}.{card}.AAAA")).is_err());
        let short_secret = URL_SAFE_NO_PAD.encode([0u8; 16]);
        assert!(
            parse_card_token(&format!(
                "{CARD_TOKEN_PREFIX}.{issuer}.{card}.{short_secret}"
            ))
            .is_err()
        );
    }

    #[test]
    fn expiry_is_fixated_and_survives_reload() {
        let storage = MemoryCardStorage::new();
        let manager = AccessCardManager::from_storage(storage.clone());
        let issuer_id = manager.issuer_id();
        let token = manager
            .issue_card("short-lived", Some(current_unix_timestamp() + 1))
            .unwrap();

        // Not expired yet.
        let challenge = [3u8; 32];
        let ctx = proof_ctx(issuer_id, token.card_id, challenge);
        let (_, _, secret, _) = parse_card_token(&token.token).unwrap();
        let proof = compute_card_proof(&secret, &ctx);
        manager.verify_proof(&ctx, &proof).unwrap();

        // Force expiry in storage view: patch expires_at backwards via a raw
        // store rewrite is complex; instead simulate by waiting logic — use
        // update_card to move expiry into the past (explicit immediate expiry).
        let bindings = manager
            .update_card(&token.card_id, None, Some(current_unix_timestamp() - 1))
            .unwrap();
        assert!(bindings.is_empty());
        assert_eq!(
            manager.issued_card_state(&token.card_id),
            Some(CardState::Expired)
        );
        match manager.verify_proof(&ctx, &proof) {
            Err(CardVerifyError::Rejected(REASON_CARD_EXPIRED)) => {}
            other => panic!("expected card_expired, got {other:?}"),
        }

        // Terminal state survives reload (no clock-rollback revival).
        let manager2 = AccessCardManager::from_storage(storage);
        assert_eq!(
            manager2.issued_card_state(&token.card_id),
            Some(CardState::Expired)
        );
    }

    #[test]
    fn collect_expired_returns_bindings_once() {
        let storage = MemoryCardStorage::new();
        let manager = AccessCardManager::from_storage(storage);
        let token = manager
            .issue_card("gc", Some(current_unix_timestamp() + 1))
            .unwrap();
        let conn_id = Uuid::new_v4();
        assert!(manager.register_binding(&token.card_id, 5, conn_id));

        // Card not yet expired: nothing collected.
        assert!(manager.collect_expired().is_empty());

        // Explicit immediate expiry closes the binding.
        let bindings = manager
            .update_card(&token.card_id, None, Some(current_unix_timestamp() - 1))
            .unwrap();
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0], (5, conn_id));
        // Second collection finds nothing.
        assert!(manager.collect_expired().is_empty());
    }

    #[test]
    fn binding_recheck_fails_after_revoke() {
        let storage = MemoryCardStorage::new();
        let manager = AccessCardManager::from_storage(storage);
        let token = manager.issue_card("race", None).unwrap();
        let conn_id = Uuid::new_v4();
        manager.revoke_card(&token.card_id).unwrap();
        assert!(!manager.register_binding(&token.card_id, 1, conn_id));
    }

    #[test]
    fn import_is_idempotent_and_conflicting_secret_rejected() {
        let storage_a = MemoryCardStorage::new();
        let storage_b = MemoryCardStorage::new();
        let issuer_manager = AccessCardManager::from_storage(storage_a);
        let holder_manager = AccessCardManager::from_storage(storage_b);
        let issuer_id = issuer_manager.issuer_id();
        let token = issuer_manager.issue_card("portable", None).unwrap();

        // Holder imports the issuer's card.
        assert_eq!(
            holder_manager
                .import_outbound_card(&token.token, None)
                .unwrap(),
            token.card_id
        );
        // Idempotent re-import.
        assert_eq!(
            holder_manager
                .import_outbound_card(&token.token, None)
                .unwrap(),
            token.card_id
        );
        // Self-import rejected (importing a card issued by this node).
        assert!(holder_manager.import_outbound_card(
            &encode_card_token(
                holder_manager.issuer_id(),
                token.card_id,
                &[3u8; 32],
                None,
            ),
            None,
        )
        .is_err());

        // Different secret with same ids rejected.
        let conflicting = encode_card_token(issuer_id, token.card_id, &[1u8; 32], None);
        assert!(
            holder_manager
                .import_outbound_card(&conflicting, None)
                .is_err()
        );

        // Remove works and only affects future selection.
        holder_manager
            .remove_outbound_card(issuer_id, token.card_id)
            .unwrap();
        assert!(holder_manager.pick_outbound_card(issuer_id, &[]).is_none());
    }

    #[test]
    fn token_expiry_hint_flows_into_outbound_card() {
        let storage_a = MemoryCardStorage::new();
        let storage_b = MemoryCardStorage::new();
        let issuer = AccessCardManager::from_storage(storage_a);
        let holder = AccessCardManager::from_storage(storage_b);
        let expires_at = current_unix_timestamp() + 3600;

        let token = issuer.issue_card("expiring", Some(expires_at)).unwrap();
        let (_, _, _, token_expiry) = parse_card_token(&token.token).unwrap();
        assert_eq!(token_expiry, Some(expires_at));

        holder.import_outbound_card(&token.token, None).unwrap();
        let view = holder
            .list_outbound_cards()
            .into_iter()
            .find(|card| card.card_id == token.card_id)
            .unwrap();
        assert_eq!(view.issuer_expires_at, Some(expires_at));
    }

    #[test]
    fn outbound_card_selection_prefers_later_expiry() {
        let storage = MemoryCardStorage::new();
        let manager = AccessCardManager::from_storage(storage);
        let issuer = Uuid::new_v4();
        let card_a = Uuid::new_v4();
        let card_b = Uuid::new_v4();
        let early = OutboundCard {
            issuer_id: issuer,
            card_id: card_a,
            secret: encode_secret(&[1u8; 32]),
            label: "early".into(),
            issuer_expires_at: Some(current_unix_timestamp() + 100),
            imported_at: 10,
        };
        let late = OutboundCard {
            issuer_id: issuer,
            card_id: card_b,
            secret: encode_secret(&[2u8; 32]),
            label: "late".into(),
            issuer_expires_at: Some(current_unix_timestamp() + 200),
            imported_at: 20,
        };
        manager
            .state
            .lock()
            .unwrap()
            .outbound
            .insert((early.issuer_id, early.card_id), early.clone());
        manager
            .state
            .lock()
            .unwrap()
            .outbound
            .insert((late.issuer_id, late.card_id), late.clone());

        let picked = manager.pick_outbound_card(issuer, &[]).unwrap();
        assert_eq!(picked.card_id, card_b);
        // Skip tried cards.
        let picked = manager.pick_outbound_card(issuer, &[card_b]).unwrap();
        assert_eq!(picked.card_id, card_a);
        // All tried -> none.
        assert!(
            manager
                .pick_outbound_card(issuer, &[card_a, card_b])
                .is_none()
        );
    }

    #[test]
    fn store_failure_keeps_terminal_state_effective() {
        let storage = MemoryCardStorage::new();
        let manager = AccessCardManager::from_storage(storage.clone());
        let token = manager.issue_card("flaky", None).unwrap();
        storage
            .store_failures
            .store(1, std::sync::atomic::Ordering::SeqCst);
        // Persist fails but revocation still takes effect in memory; the
        // bindings are carried on the error so the caller still closes them.
        match manager.revoke_card(&token.card_id) {
            Err(CardManageError::Persist(_, bindings)) => assert!(bindings.is_empty()),
            other => panic!("expected persist failure, got {other:?}"),
        }
        assert_eq!(
            manager.issued_card_state(&token.card_id),
            Some(CardState::Revoked)
        );

        // The GC sweep retries the failed write once storage recovers.
        assert!(manager.collect_expired().is_empty());
        let persisted: CardStoreFile =
            serde_json::from_str(storage.data.lock().unwrap().as_deref().unwrap()).unwrap();
        assert_eq!(persisted.issued_cards[0].state, CardState::Revoked);
    }

    #[test]
    fn explicit_mutation_persist_failure_rolls_back_memory() {
        let issuer_storage = MemoryCardStorage::new();
        let issuer = AccessCardManager::from_storage(issuer_storage.clone());
        let token = issuer.issue_card("portable", None).unwrap();

        let storage = MemoryCardStorage::new();
        let holder = AccessCardManager::from_storage(storage.clone());
        storage.store_failures.store(1, Ordering::SeqCst);
        let err = holder.issue_card("should-fail", None).unwrap_err();
        assert!(err.contains("failed to persist"), "unexpected error: {err}");
        assert!(holder.list_issued_cards().is_empty());

        storage.store_failures.store(1, Ordering::SeqCst);
        let err = holder.import_outbound_card(&token.token, None).unwrap_err();
        assert!(err.contains("failed to persist"), "unexpected error: {err}");
        assert!(holder.list_outbound_cards().is_empty());
    }

    #[test]
    fn expired_card_is_fixated_on_load() {
        let storage = MemoryCardStorage::new();
        let now = current_unix_timestamp();
        let card_id = Uuid::new_v4();
        let file = CardStoreFile {
            version: CARD_STORE_VERSION,
            issuer_id: Uuid::new_v4(),
            issued_cards: vec![IssuedCard {
                card_id,
                label: "stale".into(),
                secret: encode_secret(&[4u8; 32]),
                expires_at: Some(now - 5),
                state: CardState::Active,
                created_at: now - 100,
                revoked_at: None,
                expired_at: None,
                last_used_at: None,
            }],
            outbound_cards: Vec::new(),
        };
        *storage.data.lock().unwrap() = Some(serde_json::to_string(&file).unwrap());

        let manager = AccessCardManager::from_storage(storage.clone());
        assert_eq!(
            manager.issued_card_state(&card_id),
            Some(CardState::Expired)
        );
        let persisted: CardStoreFile =
            serde_json::from_str(storage.data.lock().unwrap().as_deref().unwrap()).unwrap();
        assert_eq!(persisted.issued_cards[0].state, CardState::Expired);
        assert!(persisted.issued_cards[0].expired_at.is_some());
    }

    #[test]
    fn update_card_rejects_clock_expired_active_card() {
        let storage = MemoryCardStorage::new();
        let manager = AccessCardManager::from_storage(storage);
        let now = current_unix_timestamp();
        let token = manager.issue_card("race", Some(now + 100)).unwrap();
        {
            let mut state = manager.state.lock().unwrap();
            state.issued.get_mut(&token.card_id).unwrap().expires_at = Some(now - 1);
        }
        let err = manager
            .update_card(&token.card_id, Some("extended".into()), Some(now + 500))
            .unwrap_err();
        assert!(
            err.to_string().contains("expired"),
            "unexpected error: {err}"
        );
        assert_eq!(
            manager.issued_card_state(&token.card_id),
            Some(CardState::Expired)
        );
    }

    #[test]
    fn outbound_selection_prefers_unexpired_then_unbounded_expiry() {
        let storage = MemoryCardStorage::new();
        let manager = AccessCardManager::from_storage(storage);
        let issuer = Uuid::new_v4();
        let now = current_unix_timestamp();
        let insert = |card_id: u128, expires_at: Option<i64>, imported_at: i64| {
            let card = OutboundCard {
                issuer_id: issuer,
                card_id: Uuid::from_u128(card_id),
                secret: encode_secret(&[card_id as u8; 32]),
                label: format!("card-{card_id}"),
                issuer_expires_at: expires_at,
                imported_at,
            };
            manager
                .state
                .lock()
                .unwrap()
                .outbound
                .insert((issuer, card.card_id), card);
        };
        // Expired but imported last: still ranks behind unexpired cards.
        insert(1, Some(now - 10), 30);
        insert(2, Some(now + 100), 20);
        // No expiry counts as the latest expiry regardless of import time.
        insert(3, None, 10);

        let picked = manager.pick_outbound_card(issuer, &[]).unwrap();
        assert_eq!(picked.card_id, Uuid::from_u128(3));
        let picked = manager
            .pick_outbound_card(issuer, &[Uuid::from_u128(3)])
            .unwrap();
        assert_eq!(picked.card_id, Uuid::from_u128(2));
        // If only the hint-expired card remains, it is still selectable.
        let picked = manager
            .pick_outbound_card(issuer, &[Uuid::from_u128(3), Uuid::from_u128(2)])
            .unwrap();
        assert_eq!(picked.card_id, Uuid::from_u128(1));
    }

    #[test]
    fn last_used_is_flushed_by_gc_after_interval() {
        let storage = MemoryCardStorage::new();
        let manager = AccessCardManager::from_storage(storage.clone());
        let token = manager.issue_card("used", None).unwrap();
        let (_, _, secret, _) = parse_card_token(&token.token).unwrap();
        let ctx = proof_ctx(manager.issuer_id(), token.card_id, [8u8; 32]);
        let proof = compute_card_proof(&secret, &ctx);
        manager.verify_proof(&ctx, &proof).unwrap();

        // Before the lazy interval elapses, GC leaves the store alone.
        manager.collect_expired();
        let before: CardStoreFile =
            serde_json::from_str(storage.data.lock().unwrap().as_deref().unwrap()).unwrap();
        assert_eq!(before.issued_cards[0].last_used_at, None);

        // Pretend the last successful persist was long ago.
        manager.state.lock().unwrap().last_persisted_at = 0;
        manager.collect_expired();
        let after: CardStoreFile =
            serde_json::from_str(storage.data.lock().unwrap().as_deref().unwrap()).unwrap();
        assert!(after.issued_cards[0].last_used_at.is_some());
    }

    #[test]
    fn proof_is_direction_and_network_bound() {
        let storage = MemoryCardStorage::new();
        let manager = AccessCardManager::from_storage(storage);
        let token = manager.issue_card("binding", None).unwrap();
        let (_, _, secret, _) = parse_card_token(&token.token).unwrap();
        let issuer_id = manager.issuer_id();
        let ctx = proof_ctx(issuer_id, token.card_id, [5u8; 32]);
        let proof = compute_card_proof(&secret, &ctx);

        // Different network name breaks the proof.
        let mut other_net = ctx.clone();
        other_net.network_name = "other".into();
        assert!(matches!(
            manager.verify_proof(&other_net, &proof),
            Err(CardVerifyError::Rejected(REASON_INVALID_PROOF))
        ));

        // Different holder peer id breaks the proof.
        let mut other_holder = ctx.clone();
        other_holder.holder_peer_id = 99;
        assert!(matches!(
            manager.verify_proof(&other_holder, &proof),
            Err(CardVerifyError::Rejected(REASON_INVALID_PROOF))
        ));

        // Different challenge breaks the proof.
        let mut other_challenge = ctx.clone();
        other_challenge.challenge = [6u8; 32];
        assert!(matches!(
            manager.verify_proof(&other_challenge, &proof),
            Err(CardVerifyError::Rejected(REASON_INVALID_PROOF))
        ));
    }
}
