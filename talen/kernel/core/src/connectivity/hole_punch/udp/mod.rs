mod binding;
mod connector;
mod direct;
mod reflector_health;
mod rpc;
mod runtime;
mod server;
mod task;

pub(crate) use binding::{
    CoreUdpHolePunchService, filter_reflect_probe_targets, host_candidate_ipv4s,
    inband_probe_targets_for, is_public_unicast_observed_addr,
    usable_reflect_probe_interface_ipv4s,
};
pub(crate) use connector::{PunchFailureLog, UdpHolePunchConnector};
#[cfg(test)]
pub(crate) use direct::DIRECT_MAX_CANDIDATES;
pub(crate) use direct::{
    DirectCheckCoordinator, PeerCheckGuard, candidate_priority, filter_virtual_host_candidates,
    sanitize_direct_candidates,
};
pub(crate) use reflector_health::{
    NONPUBLIC_REFLECT_COOLDOWN, NonPublicReflectCooldown, ReflectorHealthView,
    ReflectorProbeBreaker, ReflectorProbeHealthState,
};
pub(crate) use rpc::{
    HolePunchRateLimiter, UdpHolePunchRpcSource, direct_candidate_from_rpc,
    direct_candidate_to_rpc, map_rpc_error, reflect_probe_via_rpc_source,
    signal_error_to_rpc_error,
};
pub(crate) use runtime::{
    DirectCandidate, DirectCandidateKind, DirectCheckSetup, DirectCheckSocket,
    ExchangeDirectCandidates, ExchangeDirectCandidatesResult, LearnedReflectEndpointIpv4s,
    ProtocolUdpHolePunchTransportSink, ReflectProbe, ReflectProbeFailureReport, ReflectProbeResult,
    ReflectorPublicIpFetcher, UdpHolePunchClientError, UdpHolePunchClientResult,
    UdpHolePunchInbound, UdpHolePunchPeerSource, UdpHolePunchRuntime, UdpHolePunchSignalError,
    UdpHolePunchSignaling, UdpHolePunchTransportSink, UdpPunchSocket,
    should_blacklist_signal_error, usable_reflect_endpoint_ipv4,
};
pub(crate) use server::UdpHolePunchServer;
pub(crate) use task::{UdpPunchCandidate, UdpPunchTaskInfo, collect_udp_punch_tasks};
