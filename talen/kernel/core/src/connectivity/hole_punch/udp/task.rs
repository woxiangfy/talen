use crate::{
    config::{P2pPolicyFlags, PeerId},
    proto::common::{NatType, PeerFeatureFlag},
};

use super::{
    super::policy::{should_background_p2p_with_peer, should_try_p2p_with_peer},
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
    /// Both sides support in-band direct (Phase 2): exchange candidates and
    /// run parallel connectivity checks instead of the NAT-type matrix.
    pub direct: bool,
}

pub fn collect_udp_punch_tasks<I, F>(
    my_peer_id: PeerId,
    my_nat_type: UdpNatType,
    policy: P2pPolicyFlags,
    candidates: I,
    is_blacklisted: F,
) -> Vec<UdpPunchTaskInfo>
where
    I: IntoIterator<Item = UdpPunchCandidate>,
    F: Fn(PeerId) -> bool,
{
    if my_nat_type.is_open() || !policy.inband_direct {
        return Vec::new();
    }

    candidates
        .into_iter()
        .filter_map(|candidate| {
            // Peers that speak the in-band direct protocol must have opted in
            // (flags.inband_direct); opted-out peers are never probed.
            if candidate
                .feature_flag
                .as_ref()
                .is_some_and(|flag| flag.support_inband_direct && !flag.inband_direct)
            {
                return None;
            }
            let static_allowed = should_background_p2p_with_peer(
                candidate.feature_flag.as_ref(),
                false,
                policy.lazy_p2p,
                policy.disable_p2p,
                policy.need_p2p,
            );
            let dynamic_allowed = should_try_p2p_with_peer(
                candidate.feature_flag.as_ref(),
                false,
                policy.disable_p2p,
                policy.need_p2p,
            ) && candidate.has_recent_traffic;
            if !static_allowed && !dynamic_allowed {
                return None;
            }

            let peer_id = candidate.peer_id;
            if is_blacklisted(peer_id) || candidate.has_direct_connection {
                return None;
            }

            let peer_nat_type = candidate.udp_nat_type.into();
            let direct = candidate
                .feature_flag
                .as_ref()
                .is_some_and(|flag| flag.support_inband_direct && flag.inband_direct);
            // Phase 2: with mutual in-band direct support the connectivity
            // check itself decides, so the NAT-type matrix no longer gates
            // whether we try.
            if !direct
                && !my_nat_type.can_punch_hole_as_client(
                    peer_nat_type,
                    my_peer_id,
                    peer_id,
                    policy.disable_sym_hole_punching,
                )
            {
                return None;
            }

            Some(UdpPunchTaskInfo {
                dst_peer_id: peer_id,
                dst_nat_type: peer_nat_type,
                my_nat_type,
                direct,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::common::PeerFeatureFlag;

    fn candidate(peer_id: PeerId, udp_nat_type: NatType) -> UdpPunchCandidate {
        UdpPunchCandidate {
            peer_id,
            udp_nat_type,
            feature_flag: Some(PeerFeatureFlag::default()),
            has_direct_connection: false,
            has_recent_traffic: false,
        }
    }

    fn collect(
        my_peer_id: PeerId,
        my_nat_type: NatType,
        mut policy: P2pPolicyFlags,
        candidates: Vec<UdpPunchCandidate>,
    ) -> Vec<UdpPunchTaskInfo> {
        policy.inband_direct = true;
        collect_udp_punch_tasks(my_peer_id, my_nat_type.into(), policy, candidates, |_| {
            false
        })
    }

    #[test]
    fn open_nat_does_not_start_udp_punch_tasks() {
        let tasks = collect(
            1,
            NatType::OpenInternet,
            P2pPolicyFlags::default(),
            vec![candidate(2, NatType::PortRestricted)],
        );

        assert!(tasks.is_empty());
    }

    #[test]
    fn lazy_p2p_allows_recent_traffic_without_need_p2p_flag() {
        let mut idle = candidate(2, NatType::PortRestricted);
        idle.feature_flag = Some(PeerFeatureFlag {
            need_p2p: false,
            ..Default::default()
        });

        let mut active = idle.clone();
        active.peer_id = 3;
        active.has_recent_traffic = true;

        let tasks = collect(
            1,
            NatType::PortRestricted,
            P2pPolicyFlags {
                lazy_p2p: true,
                ..Default::default()
            },
            vec![idle, active],
        );

        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].dst_peer_id, 3);
    }

    #[test]
    fn skips_blacklisted_and_directly_connected_candidates() {
        let mut direct = candidate(2, NatType::PortRestricted);
        direct.has_direct_connection = true;

        let tasks = collect_udp_punch_tasks(
            1,
            NatType::PortRestricted.into(),
            P2pPolicyFlags {
                inband_direct: true,
                ..Default::default()
            },
            vec![direct, candidate(3, NatType::PortRestricted)],
            |peer_id| peer_id == 3,
        );

        assert!(tasks.is_empty());
    }

    #[test]
    fn filters_candidates_by_udp_nat_method() {
        let tasks = collect(
            1,
            NatType::PortRestricted,
            P2pPolicyFlags::default(),
            vec![
                candidate(2, NatType::Symmetric),
                candidate(3, NatType::PortRestricted),
            ],
        );

        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].dst_peer_id, 3);
        assert_eq!(tasks[0].dst_nat_type, NatType::PortRestricted.into());
    }

    #[test]
    fn easy_symmetric_pair_uses_lower_peer_id_as_initiator() {
        let tasks = collect(
            1,
            NatType::SymmetricEasyInc,
            P2pPolicyFlags::default(),
            vec![candidate(2, NatType::SymmetricEasyDec)],
        );
        assert_eq!(tasks.len(), 1);

        let tasks = collect(
            2,
            NatType::SymmetricEasyInc,
            P2pPolicyFlags::default(),
            vec![candidate(1, NatType::SymmetricEasyDec)],
        );
        assert!(tasks.is_empty());
    }

    #[test]
    fn mutual_inband_direct_support_bypasses_nat_matrix() {
        let mut cone = candidate(2, NatType::PortRestricted);
        let mut sym = candidate(3, NatType::Symmetric);
        cone.feature_flag = Some(PeerFeatureFlag {
            support_inband_direct: true,
            inband_direct: true,
            ..Default::default()
        });
        sym.feature_flag = Some(PeerFeatureFlag {
            support_inband_direct: true,
            inband_direct: true,
            ..Default::default()
        });
        // Legacy matrix would reject cone vs symmetric; direct support allows it.
        let tasks = collect(
            1,
            NatType::PortRestricted,
            P2pPolicyFlags::default(),
            vec![cone.clone(), sym],
        );
        assert_eq!(tasks.len(), 2);
        assert!(tasks.iter().all(|task| task.direct));
        assert!(tasks.iter().any(|task| task.dst_peer_id == 3));

        // Without the capability bit the legacy matrix still filters.
        cone.feature_flag = Some(PeerFeatureFlag::default());
        let tasks = collect(
            1,
            NatType::PortRestricted,
            P2pPolicyFlags::default(),
            vec![cone, candidate(4, NatType::Symmetric)],
        );
        assert_eq!(tasks.len(), 1);
        assert!(!tasks[0].direct);
        assert_eq!(tasks[0].dst_peer_id, 2);
    }

    #[test]
    fn punching_requires_explicit_local_opt_in() {
        let mut peer = candidate(2, NatType::PortRestricted);
        peer.feature_flag = Some(PeerFeatureFlag {
            support_inband_direct: true,
            inband_direct: true,
            ..Default::default()
        });
        let tasks = collect_udp_punch_tasks(
            1,
            NatType::PortRestricted.into(),
            P2pPolicyFlags::default(),
            vec![peer],
            |_| false,
        );
        assert!(tasks.is_empty());
    }

    #[test]
    fn peer_that_opted_out_of_inband_direct_is_skipped() {
        let mut opted_out = candidate(2, NatType::PortRestricted);
        opted_out.feature_flag = Some(PeerFeatureFlag {
            support_inband_direct: true,
            inband_direct: false,
            ..Default::default()
        });
        let tasks = collect(
            1,
            NatType::PortRestricted,
            P2pPolicyFlags::default(),
            vec![opted_out],
        );
        assert!(tasks.is_empty());
    }

    #[test]
    fn disabling_symmetric_hole_punch_keeps_sym_to_cone_as_cone_method() {
        let tasks = collect(
            1,
            NatType::Symmetric,
            P2pPolicyFlags {
                disable_sym_hole_punching: true,
                ..Default::default()
            },
            vec![candidate(2, NatType::PortRestricted)],
        );

        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].dst_peer_id, 2);
    }
}
