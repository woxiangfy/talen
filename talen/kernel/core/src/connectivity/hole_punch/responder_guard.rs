use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use crate::config::PeerId;

pub(crate) const RESPONDER_FAILURE_COOLDOWN: Duration = Duration::from_secs(10);
const GLOBAL_BUCKET_CAPACITY: f64 = 16.0;
const GLOBAL_REFILL_PER_SECOND: f64 = 4.0;
const COOLDOWN_MAX_ENTRIES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InboundReject {
    Cooldown,
    GlobalRateLimit,
}

impl InboundReject {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Cooldown => "peer recently failed direct check; responder cooldown active",
            Self::GlobalRateLimit => "inbound direct check rate limit exceeded",
        }
    }
}

struct GlobalBucket {
    tokens: f64,
    last_refill: Instant,
}

/// Per-peer failure cooldown + global inbound token bucket for direct-check
/// responders. Passive nodes still run the full responder handshake when they
/// accept a request, so repeated or many-peer requests must be bounded cheaply
/// before candidate preparation.
pub(crate) struct ResponderGuard {
    cooldown: Mutex<HashMap<PeerId, Instant>>,
    global_bucket: Mutex<GlobalBucket>,
}

impl ResponderGuard {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            cooldown: Mutex::new(HashMap::new()),
            global_bucket: Mutex::new(GlobalBucket {
                tokens: GLOBAL_BUCKET_CAPACITY,
                last_refill: now,
            }),
        }
    }

    pub(crate) fn try_accept(&self, peer_id: PeerId, now: Instant) -> Result<(), InboundReject> {
        {
            let mut cooldown = self.cooldown.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(deadline) = cooldown.get(&peer_id).copied() {
                if now < deadline {
                    return Err(InboundReject::Cooldown);
                }
                cooldown.remove(&peer_id);
            }
        }
        let mut bucket = self.global_bucket.lock().unwrap_or_else(|e| e.into_inner());
        let elapsed = now
            .saturating_duration_since(bucket.last_refill)
            .as_secs_f64();
        bucket.tokens =
            (bucket.tokens + elapsed * GLOBAL_REFILL_PER_SECOND).min(GLOBAL_BUCKET_CAPACITY);
        bucket.last_refill = now;
        if bucket.tokens < 1.0 {
            return Err(InboundReject::GlobalRateLimit);
        }
        bucket.tokens -= 1.0;
        Ok(())
    }

    pub(crate) fn note_failure(&self, peer_id: PeerId, now: Instant) {
        let mut cooldown = self.cooldown.lock().unwrap_or_else(|e| e.into_inner());
        if cooldown.len() >= COOLDOWN_MAX_ENTRIES {
            cooldown.retain(|_, deadline| *deadline > now);
        }
        if cooldown.len() < COOLDOWN_MAX_ENTRIES || cooldown.contains_key(&peer_id) {
            cooldown.insert(peer_id, now + RESPONDER_FAILURE_COOLDOWN);
        }
    }

    pub(crate) fn note_success(&self, peer_id: PeerId) {
        self.cooldown
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&peer_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cooldown_blocks_same_peer_until_ttl() {
        let start = Instant::now();
        let guard = ResponderGuard::new(start);
        guard.note_failure(7, start);
        assert_eq!(guard.try_accept(7, start), Err(InboundReject::Cooldown));
        assert_eq!(
            guard.try_accept(
                7,
                start + RESPONDER_FAILURE_COOLDOWN - Duration::from_millis(1)
            ),
            Err(InboundReject::Cooldown)
        );
        assert_eq!(
            guard.try_accept(7, start + RESPONDER_FAILURE_COOLDOWN),
            Ok(())
        );
    }

    #[test]
    fn success_clears_cooldown() {
        let start = Instant::now();
        let guard = ResponderGuard::new(start);
        guard.note_failure(7, start);
        guard.note_success(7);
        assert_eq!(guard.try_accept(7, start), Ok(()));
    }

    #[test]
    fn global_bucket_limits_distinct_peers_and_refills() {
        let start = Instant::now();
        let guard = ResponderGuard::new(start);
        for peer in 1..=16u32 {
            assert_eq!(guard.try_accept(peer, start), Ok(()));
        }
        assert_eq!(
            guard.try_accept(17, start),
            Err(InboundReject::GlobalRateLimit)
        );
        // 4 tokens/s: 250ms yields one token.
        assert_eq!(
            guard.try_accept(17, start + Duration::from_millis(250)),
            Ok(())
        );
    }
}
