mod binding;
mod client;
mod common;
mod connector;
mod direct;
mod punch_listener;
mod reflector_health;
mod rpc;
mod runtime;
mod server;
mod socket_array;
mod task;

pub(crate) use binding::{
    CoreUdpHolePunchService, filter_reflect_probe_targets, host_candidate_ipv4s,
    inband_probe_targets_for, is_public_unicast_observed_addr,
    usable_reflect_probe_interface_ipv4s,
};
pub(crate) use client::{
    UdpBothEasySymPunchClient, UdpHolePunchClientError, UdpHolePunchClientResult,
    UdpSymToConePunchClient, punch_cone_to_cone,
};
pub(crate) use common::{BLACKLIST_TIMEOUT_SEC, UdpNatType};
pub(crate) use connector::{PunchFailureLog, UdpHolePunchConnector, UdpSymPunchLock};
#[cfg(test)]
pub(crate) use direct::DIRECT_MAX_CANDIDATES;
pub(crate) use direct::{
    DirectCheckCoordinator, PeerCheckGuard, candidate_priority, filter_virtual_host_candidates,
    sanitize_direct_candidates,
};
pub(crate) use punch_listener::{
    MAX_PUBLIC_UDP_HOLE_PUNCH_LISTENERS, ReusableUdpPunchListener, can_reuse_port_mapping_listener,
    can_reuse_public_listener, select_reusable_port_mapping_listener_idx,
    select_reusable_public_listener_idx, should_create_public_listener,
    should_retry_public_listener_selection,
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
    ReflectorPublicIpFetcher, SelectPunchListener, SelectPunchListenerResponse,
    SendPunchPacketBothEasySym, SendPunchPacketBothEasySymResponse, SendPunchPacketCone,
    SendPunchPacketEasySym, SendPunchPacketHardSym, SendPunchPacketHardSymResponse,
    UdpHolePunchInbound, UdpHolePunchPeerSource, UdpHolePunchRuntime, UdpHolePunchSignalError,
    UdpHolePunchSignaling, UdpHolePunchTransportSink, UdpPunchAcceptor, UdpPunchListener,
    UdpPunchSocket, UdpResolvedPublicAddr, should_blacklist_signal_error,
    usable_reflect_endpoint_ipv4,
};
pub(crate) use server::UdpHolePunchServer;
pub(crate) use socket_array::UdpSocketArray;
pub(crate) use task::{UdpPunchCandidate, UdpPunchTaskInfo, collect_udp_punch_tasks};

const fn udp_packet_len(body_len: u16) -> usize {
    crate::packet::UDP_TUNNEL_HEADER_SIZE + body_len as usize
}
