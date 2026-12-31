use crate::{config::PeerId, proto::common::PeerFeatureFlag};

#[derive(Debug)]
pub struct BackOff {
    backoffs_ms: Vec<u64>,
    current_idx: usize,
}

impl BackOff {
    pub fn new(backoffs_ms: Vec<u64>) -> Self {
        Self {
            backoffs_ms,
            current_idx: 0,
        }
    }

    pub fn next_backoff(&mut self) -> u64 {
        let backoff = self.backoffs_ms[self.current_idx];
        self.current_idx = (self.current_idx + 1).min(self.backoffs_ms.len() - 1);
        backoff
    }

    /// Used only by the retired legacy UDP punch loops (kept until P3).
    #[allow(dead_code)]
    pub fn rollback(&mut self) {
        self.current_idx = self.current_idx.saturating_sub(1);
    }

    /// Delay (ms) that the next `sleep_for_next_backoff()` call will sleep
    /// without advancing the state. Useful for failure logs that report when
    /// the next retry actually happens.
    pub fn peek_next_backoff(&self) -> u64 {
        self.backoffs_ms[self.current_idx]
    }

    pub async fn sleep_for_next_backoff(&mut self) {
        let backoff = self.next_backoff();
        if backoff > 0 {
            crate::foundation::time::sleep(crate::foundation::time::Duration::from_millis(backoff))
                .await;
        }
    }
}

/// Whether `peer` explicitly participates in direct connections.
///
/// `allow_public_server = false` excludes public relay/reflector members from
/// being punching targets. Peers that advertise `disable_p2p` (legacy
/// `mode = "off"`) are never targeted; legacy `need_p2p` no longer overrides
/// either side's configuration.
pub fn peer_allows_direct(
    feature_flag: Option<&PeerFeatureFlag>,
    allow_public_server: bool,
) -> bool {
    feature_flag
        .is_some_and(|flag| (allow_public_server || !flag.is_public_server) && !flag.disable_p2p)
}

/// UDP in-band direct requires both sides to opt in (`inband_direct` bit).
pub fn should_try_udp_direct(flag: Option<&PeerFeatureFlag>, allow_public_server: bool) -> bool {
    peer_allows_direct(flag, allow_public_server)
        && flag.is_some_and(|flag| flag.support_inband_direct && flag.inband_direct)
}

/// TCP direct requires both sides to opt in (`tcp_direct` bit).
pub fn should_try_tcp_direct(flag: Option<&PeerFeatureFlag>, allow_public_server: bool) -> bool {
    peer_allows_direct(flag, allow_public_server) && flag.is_some_and(|flag| flag.tcp_direct)
}

/// Designated-initiator rule for one direct method.
///
/// If both sides can initiate, the lower peer id drives the exchange. If only
/// the remote is passive (`direct_passive`, default false for old peers), the
/// local active side initiates regardless of peer id ordering.
pub fn should_initiate_direct(
    local_peer_id: PeerId,
    peer_id: PeerId,
    local_can_initiate: bool,
    remote_eligible: bool,
    remote_passive: bool,
) -> bool {
    local_can_initiate && remote_eligible && (remote_passive || local_peer_id < peer_id)
}

pub fn should_initiate_udp_direct(
    local_peer_id: PeerId,
    peer_id: PeerId,
    local_can_initiate: bool,
    flag: Option<&PeerFeatureFlag>,
) -> bool {
    should_initiate_direct(
        local_peer_id,
        peer_id,
        local_can_initiate,
        should_try_udp_direct(flag, false),
        flag.is_some_and(|flag| flag.direct_passive),
    )
}

pub fn should_initiate_tcp_direct(
    local_peer_id: PeerId,
    peer_id: PeerId,
    local_can_initiate: bool,
    flag: Option<&PeerFeatureFlag>,
) -> bool {
    should_initiate_direct(
        local_peer_id,
        peer_id,
        local_can_initiate,
        should_try_tcp_direct(flag, false),
        flag.is_some_and(|flag| flag.direct_passive),
    )
}

/// Generic direct-connect eligibility for a peer (method-agnostic).
#[cfg(test)]
pub fn should_try_p2p_with_peer(
    feature_flag: Option<&PeerFeatureFlag>,
    allow_public_server: bool,
    local_allows_direct: bool,
) -> bool {
    local_allows_direct && peer_allows_direct(feature_flag, allow_public_server)
}

/// Background (pre-connect) eligibility: same as [`should_try_p2p_with_peer`]
/// when `preconnect` is enabled; the traffic-driven mode decides per peer from
/// recent traffic instead.
#[cfg(test)]
pub fn should_background_p2p_with_peer(
    feature_flag: Option<&PeerFeatureFlag>,
    allow_public_server: bool,
    local_allows_direct: bool,
    preconnect: bool,
) -> bool {
    preconnect && should_try_p2p_with_peer(feature_flag, allow_public_server, local_allows_direct)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_saturates_and_can_rollback() {
        let mut backoff = BackOff::new(vec![10, 20]);

        assert_eq!(backoff.next_backoff(), 10);
        assert_eq!(backoff.next_backoff(), 20);
        assert_eq!(backoff.next_backoff(), 20);
        backoff.rollback();
        assert_eq!(backoff.next_backoff(), 10);
    }

    #[test]
    fn p2p_opt_in_requires_both_sides() {
        let opted_in = PeerFeatureFlag {
            support_inband_direct: true,
            inband_direct: true,
            ..Default::default()
        };
        let opted_out = PeerFeatureFlag {
            support_inband_direct: true,
            inband_direct: false,
            ..Default::default()
        };
        let legacy_no_bit = PeerFeatureFlag::default();

        assert!(should_try_udp_direct(Some(&opted_in), false));
        assert!(!should_try_udp_direct(Some(&opted_out), false));
        assert!(!should_try_udp_direct(Some(&legacy_no_bit), false));
        assert!(!should_try_udp_direct(None, false));
        assert!(!should_try_p2p_with_peer(Some(&opted_in), false, false));
    }

    #[test]
    fn p2p_policy_respects_public_server_setting() {
        let public_server = PeerFeatureFlag {
            is_public_server: true,
            support_inband_direct: true,
            inband_direct: true,
            ..Default::default()
        };

        assert!(!should_try_udp_direct(Some(&public_server), false));
        assert!(should_try_udp_direct(Some(&public_server), true));
        assert!(!should_background_p2p_with_peer(
            Some(&public_server),
            false,
            true,
            true
        ));
        assert!(should_background_p2p_with_peer(
            Some(&public_server),
            true,
            true,
            true
        ));
    }

    #[test]
    fn disable_p2p_peer_is_never_targeted_even_with_need_p2p() {
        let normal_peer = PeerFeatureFlag {
            support_inband_direct: true,
            inband_direct: true,
            ..Default::default()
        };
        let disable_need_peer = PeerFeatureFlag {
            disable_p2p: true,
            need_p2p: true,
            support_inband_direct: true,
            inband_direct: true,
            ..Default::default()
        };
        let need_peer = PeerFeatureFlag {
            need_p2p: true,
            support_inband_direct: true,
            inband_direct: true,
            ..Default::default()
        };

        assert!(should_try_p2p_with_peer(Some(&normal_peer), false, true));
        assert!(!should_try_p2p_with_peer(
            Some(&disable_need_peer),
            false,
            true
        ));
        // A peer's `need_p2p` cannot make this node punch when it is off.
        assert!(!should_try_p2p_with_peer(Some(&need_peer), false, false));
        assert!(!should_try_p2p_with_peer(None, false, true));
    }

    #[test]
    fn background_requires_preconnect_and_tcp_requires_its_own_bit() {
        let udp_peer = PeerFeatureFlag {
            support_inband_direct: true,
            inband_direct: true,
            ..Default::default()
        };
        assert!(!should_background_p2p_with_peer(
            Some(&udp_peer),
            false,
            true,
            false
        ));
        assert!(should_background_p2p_with_peer(
            Some(&udp_peer),
            false,
            true,
            true
        ));
        assert!(!should_try_tcp_direct(Some(&udp_peer), false));
        let tcp_peer = PeerFeatureFlag {
            tcp_direct: true,
            ..Default::default()
        };
        assert!(should_try_tcp_direct(Some(&tcp_peer), false));
    }

    #[test]
    fn designated_initiator_handles_active_and_passive_peers() {
        let active = PeerFeatureFlag {
            support_inband_direct: true,
            inband_direct: true,
            tcp_direct: true,
            ..Default::default()
        };
        let passive = PeerFeatureFlag {
            support_inband_direct: true,
            inband_direct: true,
            tcp_direct: true,
            direct_passive: true,
            ..Default::default()
        };

        // Both active: lower peer id initiates.
        assert!(should_initiate_udp_direct(1, 2, true, Some(&active)));
        assert!(!should_initiate_udp_direct(2, 1, true, Some(&active)));
        assert!(should_initiate_tcp_direct(1, 2, true, Some(&active)));
        assert!(!should_initiate_tcp_direct(2, 1, true, Some(&active)));

        // Remote passive: local active initiates regardless of peer id order.
        assert!(should_initiate_udp_direct(2, 1, true, Some(&passive)));
        assert!(should_initiate_tcp_direct(2, 1, true, Some(&passive)));
        assert!(should_initiate_udp_direct(1, 2, true, Some(&passive)));

        // Local passive never initiates.
        assert!(!should_initiate_udp_direct(1, 2, false, Some(&active)));
        assert!(!should_initiate_tcp_direct(1, 2, false, Some(&active)));
        assert!(!should_initiate_udp_direct(1, 2, false, Some(&passive)));
    }

    #[test]
    fn backoff_peek_reports_next_sleep_without_advancing() {
        let mut backoff = BackOff::new(vec![1000, 2000, 4000]);
        assert_eq!(backoff.peek_next_backoff(), 1000);
        assert_eq!(backoff.next_backoff(), 1000);
        assert_eq!(backoff.peek_next_backoff(), 2000);
        assert_eq!(backoff.next_backoff(), 2000);
        backoff.rollback();
        assert_eq!(backoff.peek_next_backoff(), 2000);
        assert_eq!(backoff.next_backoff(), 2000);
        assert_eq!(backoff.next_backoff(), 4000);
        assert_eq!(backoff.next_backoff(), 4000);
        assert_eq!(backoff.peek_next_backoff(), 4000);
    }
}
