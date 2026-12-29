//! Human-readable projection of the `[p2p]` role a node advertises.
//!
//! The kernel derives `PeerFeatureFlag`'s in-band bits from `P2pPolicy`
//! (`peers/context.rs`), so the effective mode can be reconstructed from a
//! peer's route snapshot without adding a new wire field. Peers that do not
//! speak the in-band direct protocol at all (old versions, foreign-network
//! contexts) are reported as `legacy`: they never take part in in-band direct
//! regardless of how they classify their NAT.

use crate::proto::common::PeerFeatureFlag;

/// Renders the advertised P2P role:
/// `off`, `direct(udp)`, `passive(udp)`, `reflector`, `passive-reflector(udp)`,
/// `both(udp+tcp)`, or `legacy` when the peer predates in-band direct.
pub fn p2p_mode_label(flag: &PeerFeatureFlag) -> String {
    if !flag.support_inband_direct {
        return "legacy".to_owned();
    }

    let mut methods: Vec<&str> = Vec::new();
    if flag.inband_direct {
        methods.push("udp");
    }
    if flag.tcp_direct {
        methods.push("tcp");
    }
    let direct = !methods.is_empty();
    // UDP (`inband_reflector`) and TCP (`inband_tcp_reflector`) reflection are
    // advertised separately: a `tcp://`-only reflector has no UDP reflector
    // bit, so both must be considered to label its role.
    let reflector = flag.inband_reflector || flag.inband_tcp_reflector;

    let mut details = methods;
    if reflector && flag.inband_reflector_degraded {
        details.push("degraded");
    }

    let base = match (direct, reflector, flag.direct_passive) {
        (false, false, _) => "off",
        (true, false, false) => "direct",
        (false, true, _) => "reflector",
        (true, true, false) => "both",
        (true, false, true) => "passive",
        (true, true, true) => "passive-reflector",
    };
    if details.is_empty() {
        base.to_owned()
    } else {
        format!("{base}({})", details.join("+"))
    }
}

/// Convenience for route snapshots, where the flag may be absent (connection
/// exists before the route is advertised, or the peer is too old to send one).
pub fn p2p_mode_label_opt(flag: Option<&PeerFeatureFlag>) -> String {
    flag.map(p2p_mode_label).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opted(support: bool) -> PeerFeatureFlag {
        PeerFeatureFlag {
            support_inband_direct: support,
            ..Default::default()
        }
    }

    #[test]
    fn legacy_peers_are_marked_even_if_they_classify_nat() {
        assert_eq!(p2p_mode_label(&opted(false)), "legacy");
    }

    #[test]
    fn modes_match_the_policy_bits() {
        assert_eq!(p2p_mode_label(&opted(true)), "off");

        let direct = PeerFeatureFlag {
            inband_direct: true,
            ..opted(true)
        };
        assert_eq!(p2p_mode_label(&direct), "direct(udp)");

        let reflector = PeerFeatureFlag {
            inband_reflector: true,
            ..opted(true)
        };
        assert_eq!(p2p_mode_label(&reflector), "reflector");

        let both = PeerFeatureFlag {
            inband_direct: true,
            inband_reflector: true,
            ..opted(true)
        };
        assert_eq!(p2p_mode_label(&both), "both(udp)");

        let tcp_only = PeerFeatureFlag {
            tcp_direct: true,
            ..opted(true)
        };
        assert_eq!(p2p_mode_label(&tcp_only), "direct(tcp)");

        let passive_udp = PeerFeatureFlag {
            inband_direct: true,
            direct_passive: true,
            ..opted(true)
        };
        assert_eq!(p2p_mode_label(&passive_udp), "passive(udp)");

        let passive_both = PeerFeatureFlag {
            inband_direct: true,
            tcp_direct: true,
            direct_passive: true,
            ..opted(true)
        };
        assert_eq!(p2p_mode_label(&passive_both), "passive(udp+tcp)");

        let passive_reflector = PeerFeatureFlag {
            inband_direct: true,
            inband_reflector: true,
            direct_passive: true,
            ..opted(true)
        };
        assert_eq!(p2p_mode_label(&passive_reflector), "passive-reflector(udp)");

        let tcp_reflector = PeerFeatureFlag {
            inband_tcp_reflector: true,
            ..opted(true)
        };
        assert_eq!(p2p_mode_label(&tcp_reflector), "reflector");

        let passive_tcp_reflector = PeerFeatureFlag {
            tcp_direct: true,
            inband_tcp_reflector: true,
            direct_passive: true,
            ..opted(true)
        };
        assert_eq!(
            p2p_mode_label(&passive_tcp_reflector),
            "passive-reflector(tcp)"
        );
    }

    #[test]
    fn degraded_reflector_and_missing_flag_are_visible() {
        let degraded = PeerFeatureFlag {
            inband_direct: true,
            inband_reflector: true,
            inband_reflector_degraded: true,
            ..opted(true)
        };
        assert_eq!(p2p_mode_label(&degraded), "both(udp+degraded)");

        assert_eq!(p2p_mode_label_opt(None), "");
    }
}
