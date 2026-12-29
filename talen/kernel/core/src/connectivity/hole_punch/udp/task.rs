use crate::{
    config::{P2pPolicy, PeerId},
    proto::common::{NatType, PeerFeatureFlag},
};

use super::{
    super::policy::{should_initiate_udp_direct, should_try_udp_direct},
    UdpNatType,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpPunchCandidate {
    pub peer_id: PeerId,
    pub udp_nat_type: NatType,
    pub feature_flag: Option<PeerFeatureFlag>,
    pub has_direct_connection: bool,
    pub has_recent_traffic: bool,
}

#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq)]
pub struct UdpPunchTaskInfo {
    pub dst_peer_id: PeerId,
    pub dst_nat_type: UdpNatType,
    pub my_nat_type: UdpNatType,
    /// Both sides speak the in-band direct protocol and opted in. The
    /// legacy NAT-type matrix has been retired, so every task is direct.
    pub direct: bool,
}

/// Select peers to attempt an in-band UDP direct connection with.
///
/// Rules (`docs/p2p-config-redesign.md` §2.3):
/// - requires `initiates_udp()` (`mode` allows direct, not passive, and
///   `udp_method = true`);
/// - the peer must explicitly opt in (`support_inband_direct` + `inband_direct`)
///   and not advertise `disable_p2p`; public servers are never targets;
/// - `preconnect = false` (default) only selects peers with recent outbound
///   traffic; `preconnect = true` selects every eligible peer.
pub fn collect_udp_punch_tasks<I, F>(
    my_peer_id: PeerId,
    my_nat_type: UdpNatType,
    policy: P2pPolicy,
    candidates: I,
    is_blacklisted: F,
) -> Vec<UdpPunchTaskInfo>
where
    I: IntoIterator<Item = UdpPunchCandidate>,
    F: Fn(PeerId) -> bool,
{
    if !policy.initiates_udp() {
        return Vec::new();
    }

    candidates
        .into_iter()
        .filter_map(|candidate| {
            let peer_id = candidate.peer_id;
            if peer_id == my_peer_id || is_blacklisted(peer_id) || candidate.has_direct_connection {
                return None;
            }
            if !should_try_udp_direct(candidate.feature_flag.as_ref(), false) {
                return None;
            }
            if !should_initiate_udp_direct(
                my_peer_id,
                peer_id,
                policy.initiates_udp(),
                candidate.feature_flag.as_ref(),
            ) {
                return None;
            }
            if !policy.preconnect && !candidate.has_recent_traffic {
                return None;
            }

            Some(UdpPunchTaskInfo {
                dst_peer_id: peer_id,
                dst_nat_type: candidate.udp_nat_type.into(),
                my_nat_type,
                direct: true,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::P2pMode;
    use crate::proto::common::PeerFeatureFlag;

    fn udp_policy(preconnect: bool) -> P2pPolicy {
        P2pPolicy {
            mode: P2pMode::Direct,
            passive: false,
            udp_method: true,
            tcp_method: false,
            udp_reflector: false,
            tcp_reflector: false,
            preconnect,
            fallback: true,
            udp_port_mapping: true,
        }
    }

    fn opted_in_flag() -> PeerFeatureFlag {
        PeerFeatureFlag {
            support_inband_direct: true,
            inband_direct: true,
            ..Default::default()
        }
    }

    fn candidate(peer_id: PeerId, flag: Option<PeerFeatureFlag>) -> UdpPunchCandidate {
        UdpPunchCandidate {
            peer_id,
            udp_nat_type: NatType::PortRestricted,
            feature_flag: flag,
            has_direct_connection: false,
            has_recent_traffic: false,
        }
    }

    fn collect(policy: P2pPolicy, candidates: Vec<UdpPunchCandidate>) -> Vec<UdpPunchTaskInfo> {
        collect_udp_punch_tasks(
            1,
            NatType::PortRestricted.into(),
            policy,
            candidates,
            |_| false,
        )
    }

    #[test]
    fn off_and_reflector_and_tcp_only_modes_produce_no_udp_tasks() {
        let peer = candidate(2, Some(opted_in_flag()));
        assert!(collect(P2pPolicy::default(), vec![peer.clone()]).is_empty());

        let reflector = P2pPolicy {
            mode: P2pMode::Reflector,
            udp_method: false,
            ..P2pPolicy::default()
        };
        assert!(collect(reflector, vec![peer.clone()]).is_empty());

        let tcp_only = P2pPolicy {
            mode: P2pMode::Direct,
            udp_method: false,
            tcp_method: true,
            ..P2pPolicy::default()
        };
        assert!(collect(tcp_only, vec![peer]).is_empty());
    }

    #[test]
    fn default_preconnect_only_selects_peers_with_recent_traffic() {
        let idle = candidate(2, Some(opted_in_flag()));
        let mut active = candidate(3, Some(opted_in_flag()));
        active.has_recent_traffic = true;

        let tasks = collect(udp_policy(false), vec![idle.clone(), active.clone()]);
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].dst_peer_id, 3);
        assert!(tasks[0].direct);

        let tasks = collect(udp_policy(true), vec![idle, active]);
        assert_eq!(tasks.len(), 2);
    }

    #[test]
    fn passive_policy_collects_no_tasks_but_active_side_initiates_to_passive_peer() {
        let passive_policy = P2pPolicy {
            mode: P2pMode::Off,
            passive: true,
            udp_method: true,
            ..P2pPolicy::default()
        };
        let active_peer = candidate(2, Some(opted_in_flag()));
        assert!(collect(passive_policy.clone(), vec![active_peer.clone()]).is_empty());

        let passive_peer_flag = PeerFeatureFlag {
            support_inband_direct: true,
            inband_direct: true,
            direct_passive: true,
            ..Default::default()
        };
        let passive_peer = candidate(2, Some(passive_peer_flag));
        // Local active peer (id 9) initiates to the lower-id passive peer.
        let tasks = collect_udp_punch_tasks(
            9,
            NatType::PortRestricted.into(),
            udp_policy(true),
            vec![passive_peer],
            |_| false,
        );
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].dst_peer_id, 2);

        // Both active: higher id still answers only.
        let tasks = collect_udp_punch_tasks(
            9,
            NatType::PortRestricted.into(),
            udp_policy(true),
            vec![active_peer],
            |_| false,
        );
        assert!(tasks.is_empty());
    }

    #[test]
    fn peers_without_opt_in_or_public_servers_are_skipped() {
        let not_opted_in = candidate(
            2,
            Some(PeerFeatureFlag {
                support_inband_direct: true,
                inband_direct: false,
                ..Default::default()
            }),
        );
        let disabled = candidate(
            3,
            Some(PeerFeatureFlag {
                disable_p2p: true,
                support_inband_direct: true,
                inband_direct: true,
                ..Default::default()
            }),
        );
        let public_server = candidate(
            4,
            Some(PeerFeatureFlag {
                is_public_server: true,
                support_inband_direct: true,
                inband_direct: true,
                ..Default::default()
            }),
        );
        let legacy = candidate(5, Some(PeerFeatureFlag::default()));
        let no_flag = candidate(6, None);

        let tasks = collect(
            udp_policy(true),
            vec![not_opted_in, disabled, public_server, legacy, no_flag],
        );
        assert!(tasks.is_empty());
    }

    #[test]
    fn skips_self_blacklisted_and_directly_connected_candidates() {
        let mut direct = candidate(2, Some(opted_in_flag()));
        direct.has_direct_connection = true;

        let tasks = collect_udp_punch_tasks(
            1,
            NatType::PortRestricted.into(),
            udp_policy(true),
            vec![
                candidate(1, Some(opted_in_flag())),
                direct,
                candidate(3, Some(opted_in_flag())),
            ],
            |peer_id| peer_id == 3,
        );
        assert!(tasks.is_empty());
    }
}
