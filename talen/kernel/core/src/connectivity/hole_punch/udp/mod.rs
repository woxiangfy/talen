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

pub(crate) use binding::{CoreUdpHolePunchService, is_public_unicast_observed_addr};
pub(crate) use client::{
    UdpBothEasySymPunchClient, UdpHolePunchClientError, UdpHolePunchClientResult,
    UdpSymToConePunchClient, punch_cone_to_cone,
};
pub(crate) use common::{BLACKLIST_TIMEOUT_SEC, UdpNatType, UdpPunchClientMethod};
pub(crate) use connector::{UdpHolePunchConnector, UdpSymPunchLock};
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
pub(crate) use rpc::UdpHolePunchRpcSource;
pub(crate) use runtime::{
    DirectCandidate, DirectCandidateKind, DirectCheckSetup, DirectCheckSocket,
    ExchangeDirectCandidates, ExchangeDirectCandidatesResult, LearnedReflectEndpointIpv4s,
    MAX_LEARNED_REFLECT_ENDPOINT_IPV4S, ProtocolUdpHolePunchTransportSink, ReflectProbe,
    ReflectProbeFailureReport, ReflectProbeResult, ReflectorPublicIpFetcher, SelectPunchListener,
    SelectPunchListenerResponse, SendPunchPacketBothEasySym, SendPunchPacketBothEasySymResponse,
    SendPunchPacketCone, SendPunchPacketEasySym, SendPunchPacketHardSym,
    SendPunchPacketHardSymResponse, UdpHolePunchInbound, UdpHolePunchPeerSource,
    UdpHolePunchRuntime, UdpHolePunchSignalError, UdpHolePunchSignaling, UdpHolePunchTransportSink,
    UdpPunchAcceptor, UdpPunchListener, UdpPunchSocket, UdpResolvedPublicAddr,
    should_blacklist_signal_error, usable_reflect_endpoint_ipv4,
};
pub(crate) use server::UdpHolePunchServer;
pub(crate) use socket_array::UdpSocketArray;
pub(crate) use task::{UdpPunchCandidate, UdpPunchTaskInfo, collect_udp_punch_tasks};

const fn udp_packet_len(body_len: u16) -> usize {
    crate::packet::UDP_TUNNEL_HEADER_SIZE + body_len as usize
}
