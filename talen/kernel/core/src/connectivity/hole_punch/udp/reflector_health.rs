//! Health tracking for the in-band UDP reflection service.
//!
//! Two independent pieces of state live here:
//!
//! * [`ReflectorProbeHealthState`] is owned by a node that *serves* the
//!   reflector role. Callers report "registered but never observed over UDP"
//!   failures; sustained reports flip the reflector into a temporary degraded
//!   state so it stops being selected and declares itself unavailable.
//! * [`ReflectorProbeBreaker`] is owned by a node that *uses* reflectors. It
//!   remembers per-reflector failures and skips a reflector for a cooldown
//!   window, covering the case where the reflector RPC itself is unreachable
//!   and a failure report cannot be delivered.

use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

use parking_lot::Mutex;

use crate::config::PeerId;

/// Sliding window used to count inbound UDP probe failure reports.
pub(crate) const REFLECTOR_FAILURE_WINDOW: Duration = Duration::from_secs(60);
/// Failure reports within the window required to declare the service degraded.
pub(crate) const REFLECTOR_DEGRADE_THRESHOLD: usize = 3;
/// How long a degraded reflector declares itself unavailable before retrying.
pub(crate) const REFLECTOR_DEGRADE_DURATION: Duration = Duration::from_secs(60);
/// Minimum interval between repeated warning logs for sustained failures.
pub(crate) const REFLECTOR_WARN_INTERVAL: Duration = Duration::from_secs(60);

/// Caller-side consecutive failures before a reflector is skipped.
pub(crate) const BREAKER_FAILURE_THRESHOLD: u32 = 3;
/// How long a caller skips a reflector after opening the breaker.
pub(crate) const BREAKER_COOLDOWN: Duration = Duration::from_secs(120);
/// How long a caller skips a reflector for *public mapping* after it observed
/// our non-public (e.g. same-LAN private) source address. Unlike a breaker
/// cooldown, this never marks the reflector unhealthy or degraded.
pub(crate) const NONPUBLIC_REFLECT_COOLDOWN: Duration = Duration::from_secs(120);
/// Upper bound on tracked non-public-observation cooldown entries.
const NONPUBLIC_REFLECT_MAX_ENTRIES: usize = 256;
/// Upper bound on tracked reflector entries in the caller-side breaker.
const BREAKER_MAX_ENTRIES: usize = 256;
/// Maximum stored reason length (diagnostics only, kept bounded).
const MAX_REASON_LEN: usize = 160;
/// Upper bound on caller-supplied probed targets kept for failure-report logs.
pub(crate) const MAX_REPORTED_PROBE_TARGETS: usize = 16;

/// Snapshot of a reflector's health, returned after state transitions so the
/// RPC layer can log with the reported peer id and build responses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReflectorHealthView {
    pub degraded: bool,
    pub degraded_reason: String,
    pub failures_in_window: u32,
    pub state_changed: bool,
    pub warn_now: bool,
}

#[derive(Debug, Default)]
struct ReflectorHealthInner {
    recent_failures: VecDeque<Instant>,
    degraded_until: Option<Instant>,
    degraded_reason: String,
    last_warn_at: Option<Instant>,
}

/// Reflector-side health state (temporary degraded declaration).
#[derive(Debug, Default)]
pub struct ReflectorProbeHealthState {
    inner: Mutex<ReflectorHealthInner>,
}

pub(crate) fn truncate_reason(reason: &str) -> String {
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        return "unknown".to_owned();
    }
    trimmed.chars().take(MAX_REASON_LEN).collect()
}

impl ReflectorProbeHealthState {
    pub fn new() -> Self {
        Self::default()
    }

    fn expire_locked(inner: &mut ReflectorHealthInner, now: Instant) {
        if let Some(until) = inner.degraded_until
            && now >= until
        {
            // Cooldown elapsed: allow probes again so the service can prove
            // recovery with a successful observation.
            inner.degraded_until = None;
            inner.degraded_reason.clear();
            inner.recent_failures.clear();
        }
        while let Some(front) = inner.recent_failures.front() {
            if now.duration_since(*front) >= REFLECTOR_FAILURE_WINDOW {
                inner.recent_failures.pop_front();
            } else {
                break;
            }
        }
    }

    /// Current state; expired degraded declarations are cleared lazily.
    pub fn view(&self, now: Instant) -> ReflectorHealthView {
        let mut inner = self.inner.lock();
        Self::expire_locked(&mut inner, now);
        ReflectorHealthView {
            degraded: inner.degraded_until.is_some(),
            degraded_reason: inner.degraded_reason.clone(),
            failures_in_window: inner.recent_failures.len() as u32,
            state_changed: false,
            warn_now: false,
        }
    }

    /// Record one "registered but never observed over UDP" report.
    pub fn record_failure(&self, now: Instant, reason: &str) -> ReflectorHealthView {
        let mut inner = self.inner.lock();
        Self::expire_locked(&mut inner, now);
        inner.recent_failures.push_back(now);
        let failures_in_window = inner.recent_failures.len() as u32;
        let reason = truncate_reason(reason);
        let mut state_changed = false;
        if inner.degraded_until.is_none()
            && inner.recent_failures.len() >= REFLECTOR_DEGRADE_THRESHOLD
        {
            inner.degraded_until = Some(now + REFLECTOR_DEGRADE_DURATION);
            inner.degraded_reason = reason.clone();
            state_changed = true;
        }
        let warn_due = match inner.last_warn_at {
            None => true,
            Some(last) => now.duration_since(last) >= REFLECTOR_WARN_INTERVAL,
        };
        let warn_now = state_changed || warn_due;
        if warn_now {
            inner.last_warn_at = Some(now);
        }
        ReflectorHealthView {
            degraded: inner.degraded_until.is_some(),
            degraded_reason: inner.degraded_reason.clone(),
            failures_in_window,
            state_changed,
            warn_now,
        }
    }

    /// Test hook: move the end of the current cooldown to a near-term instant
    /// without sleeping for the full production duration.
    #[cfg(test)]
    pub(crate) fn set_degraded_deadline_for_test(&self, deadline: Instant) {
        self.inner.lock().degraded_until = Some(deadline);
    }

    /// Record a successful UDP observation; clears failures/degradation.
    pub fn record_success(&self, now: Instant) -> ReflectorHealthView {
        let mut inner = self.inner.lock();
        Self::expire_locked(&mut inner, now);
        let was_degraded = inner.degraded_until.is_some();
        let had_failures = !inner.recent_failures.is_empty();
        inner.recent_failures.clear();
        inner.degraded_until = None;
        inner.degraded_reason.clear();
        ReflectorHealthView {
            degraded: false,
            degraded_reason: String::new(),
            failures_in_window: 0,
            state_changed: was_degraded || had_failures,
            warn_now: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreakerFailureView {
    pub failures: u32,
    /// Breaker was just opened (or re-opened in half-open state).
    pub opened: bool,
    pub warn_now: bool,
}

#[derive(Debug, Default)]
struct BreakerEntry {
    failures: u32,
    open_until: Option<Instant>,
    last_warn_at: Option<Instant>,
}

/// Caller-side circuit breaker keyed by reflector peer id.
#[derive(Debug, Default)]
pub struct ReflectorProbeBreaker {
    inner: Mutex<HashMap<PeerId, BreakerEntry>>,
}

impl ReflectorProbeBreaker {
    /// Whether another attempt at this reflector is allowed right now.
    pub fn allow(&self, peer_id: PeerId, now: Instant) -> bool {
        let mut inner = self.inner.lock();
        let Some(entry) = inner.get_mut(&peer_id) else {
            return true;
        };
        match entry.open_until {
            Some(until) if now < until => false,
            Some(_) => {
                // Half-open: allow a fresh attempt; one more failure opens it
                // again immediately rather than waiting for the full threshold.
                entry.open_until = None;
                entry.failures = BREAKER_FAILURE_THRESHOLD - 1;
                true
            }
            None => true,
        }
    }

    pub fn record_failure(&self, peer_id: PeerId, now: Instant) -> BreakerFailureView {
        let mut inner = self.inner.lock();
        if inner.len() >= BREAKER_MAX_ENTRIES && !inner.contains_key(&peer_id) {
            let now_open: Vec<PeerId> = inner
                .iter()
                .filter(|(_, entry)| {
                    entry.open_until.is_some_and(|until| until <= now)
                        && now.duration_since(entry.last_warn_at.unwrap_or(now)) >= BREAKER_COOLDOWN
                })
                .map(|(peer, _)| *peer)
                .collect();
            for peer in now_open {
                inner.remove(&peer);
            }
            if inner.len() >= BREAKER_MAX_ENTRIES {
                inner.clear();
            }
        }
        let entry = inner.entry(peer_id).or_default();
        entry.failures = entry.failures.saturating_add(1);
        let opened = entry.failures >= BREAKER_FAILURE_THRESHOLD && entry.open_until.is_none();
        if entry.failures >= BREAKER_FAILURE_THRESHOLD {
            entry.open_until = Some(now + BREAKER_COOLDOWN);
        }
        let warn_due = match entry.last_warn_at {
            None => true,
            Some(last) => now.duration_since(last) >= REFLECTOR_WARN_INTERVAL,
        };
        let warn_now = opened || warn_due;
        if warn_now {
            entry.last_warn_at = Some(now);
        }
        BreakerFailureView {
            failures: entry.failures,
            opened,
            warn_now,
        }
    }

    /// A reflector answered with `udp_probe_degraded`: skip it immediately.
    pub fn mark_degraded(&self, peer_id: PeerId, now: Instant) -> BreakerFailureView {
        let mut inner = self.inner.lock();
        let entry = inner.entry(peer_id).or_default();
        entry.failures = BREAKER_FAILURE_THRESHOLD;
        entry.open_until = Some(now + BREAKER_COOLDOWN);
        let warn_due = match entry.last_warn_at {
            None => true,
            Some(last) => now.duration_since(last) >= REFLECTOR_WARN_INTERVAL,
        };
        if warn_due {
            entry.last_warn_at = Some(now);
        }
        BreakerFailureView {
            failures: entry.failures,
            opened: true,
            warn_now: warn_due,
        }
    }

    pub fn record_success(&self, peer_id: PeerId) {
        self.inner.lock().remove(&peer_id);
    }

    #[cfg(test)]
    pub(crate) fn tracked(&self) -> usize {
        self.inner.lock().len()
    }
}

/// Caller-side cooldown for reflectors that observe our non-public source
/// address (typically a reflector sharing our LAN or NAT). The reflector itself
/// is healthy and observes our UDP packets fine; only its view of our public
/// mapping is unusable. Skipping it for a bounded window avoids repeating a
/// useless probe on every retry without tripping the failure breaker.
#[derive(Default)]
pub struct NonPublicReflectCooldown {
    inner: Mutex<HashMap<PeerId, Instant>>,
}

impl NonPublicReflectCooldown {
    pub fn in_cooldown(&self, peer_id: PeerId, now: Instant) -> bool {
        let mut inner = self.inner.lock();
        match inner.get(&peer_id) {
            Some(until) if now < *until => true,
            Some(_) => {
                inner.remove(&peer_id);
                false
            }
            None => false,
        }
    }

    pub fn record(&self, peer_id: PeerId, now: Instant) {
        let mut inner = self.inner.lock();
        if inner.len() >= NONPUBLIC_REFLECT_MAX_ENTRIES && !inner.contains_key(&peer_id) {
            inner.retain(|_, until| *until > now);
            if inner.len() >= NONPUBLIC_REFLECT_MAX_ENTRIES {
                inner.clear();
            }
        }
        inner.insert(peer_id, now + NONPUBLIC_REFLECT_COOLDOWN);
    }

    pub fn clear(&self, peer_id: PeerId) {
        self.inner.lock().remove(&peer_id);
    }

    #[cfg(test)]
    pub(crate) fn tracked(&self) -> usize {
        self.inner.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reflector_degrades_after_sustained_failures_and_recovers() {
        let state = ReflectorProbeHealthState::new();
        let now = Instant::now();

        let first = state.record_failure(now, "udp_probe_no_observation");
        assert!(!first.degraded);
        assert_eq!(first.failures_in_window, 1);
        assert!(first.warn_now);
        assert!(!first.state_changed);

        let second = state.record_failure(now, "udp_probe_no_observation");
        assert!(!second.degraded);
        assert!(!second.warn_now, "repeat warnings are rate limited");

        let third = state.record_failure(now, "udp_probe_no_observation");
        assert!(third.degraded);
        assert!(third.state_changed);
        assert!(third.warn_now);
        assert_eq!(third.degraded_reason, "udp_probe_no_observation");

        // Still degraded inside the cooldown.
        let during = state.view(now + Duration::from_secs(10));
        assert!(during.degraded);

        // Cooldown elapsed: allowed to retry, failures reset.
        let after = state.view(now + REFLECTOR_DEGRADE_DURATION);
        assert!(!after.degraded);
        assert_eq!(after.failures_in_window, 0);

        // A successful observation clears failures and reports recovery.
        let failed = state.record_failure(now + Duration::from_secs(70), "x");
        assert_eq!(failed.failures_in_window, 1);
        let success = state.record_success(now + Duration::from_secs(71));
        assert!(!success.degraded);
        assert!(success.state_changed);
    }

    #[test]
    fn reflector_failure_window_expires_old_reports() {
        let state = ReflectorProbeHealthState::new();
        let now = Instant::now();
        state.record_failure(now, "x");
        state.record_failure(now, "x");
        let later = now + REFLECTOR_FAILURE_WINDOW;
        let third = state.record_failure(later, "x");
        assert!(!third.degraded);
        assert_eq!(third.failures_in_window, 1);
    }

    #[test]
    fn breaker_opens_after_threshold_and_recovers_after_cooldown() {
        let breaker = ReflectorProbeBreaker::default();
        let now = Instant::now();
        assert!(breaker.allow(7, now));

        let first = breaker.record_failure(7, now);
        assert!(!first.opened);
        assert!(first.warn_now);
        assert!(breaker.allow(7, now));

        breaker.record_failure(7, now);
        let third = breaker.record_failure(7, now);
        assert!(third.opened);
        assert_eq!(third.failures, BREAKER_FAILURE_THRESHOLD);
        assert!(!breaker.allow(7, now));

        // Still skipped before cooldown.
        assert!(!breaker.allow(7, now + BREAKER_COOLDOWN / 2));

        // Half-open after cooldown; one more failure reopens immediately.
        let half_open_at = now + BREAKER_COOLDOWN;
        assert!(breaker.allow(7, half_open_at));
        let reopened = breaker.record_failure(7, half_open_at);
        assert!(reopened.opened);
        assert!(!breaker.allow(7, half_open_at + Duration::from_secs(1)));

        // Success clears the entry.
        breaker.record_success(7);
        assert!(breaker.allow(7, half_open_at + Duration::from_secs(1)));
        assert_eq!(breaker.tracked(), 0);
    }

    #[test]
    fn breaker_degraded_reply_skips_immediately() {
        let breaker = ReflectorProbeBreaker::default();
        let now = Instant::now();
        let view = breaker.mark_degraded(9, now);
        assert!(view.opened);
        assert!(!breaker.allow(9, now));
        assert!(breaker.allow(9, now + BREAKER_COOLDOWN));
    }

    #[test]
    fn nonpublic_cooldown_skips_until_expiry_or_public_clear() {
        let cooldown = NonPublicReflectCooldown::default();
        let now = Instant::now();
        assert!(!cooldown.in_cooldown(7, now));

        cooldown.record(7, now);
        assert!(cooldown.in_cooldown(7, now));
        assert!(cooldown.in_cooldown(7, now + NONPUBLIC_REFLECT_COOLDOWN / 2));
        assert!(!cooldown.in_cooldown(8, now));
        assert_eq!(cooldown.tracked(), 1);

        // Expiry lifts the skip for a fresh half-open observation.
        let after = now + NONPUBLIC_REFLECT_COOLDOWN;
        assert!(!cooldown.in_cooldown(7, after));
        assert_eq!(cooldown.tracked(), 0);

        // A later public observation clears the cooldown immediately.
        cooldown.record(7, after);
        assert!(cooldown.in_cooldown(7, after));
        cooldown.clear(7);
        assert!(!cooldown.in_cooldown(7, after));
        assert_eq!(cooldown.tracked(), 0);
    }
}
