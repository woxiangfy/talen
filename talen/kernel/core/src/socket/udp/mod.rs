mod direct;
mod inband;
mod layer;
mod listener;
mod packet;
mod session;
mod virtual_socket;

#[cfg(test)]
mod tests;

const UDP_SESSION_RESEND_INTERVAL: std::time::Duration = std::time::Duration::from_millis(200);
const UDP_SESSION_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
const UDP_SESSION_QUEUE_CAPACITY: usize = 128;

pub use direct::{
    DIRECT_ATTEMPT_TOKEN_LEN, DIRECT_CHECK_ATTEMPT_TTL, DIRECT_PROBE_PACKET_LEN, DirectAttemptId,
    DirectCheckRegistry, DirectProbeKind, DirectProbePacket, build_direct_probe_packet,
    parse_direct_attempt_token, parse_direct_probe_packet,
};
pub use inband::{
    INBAND_PROBE_NONCE_LEN, INBAND_PROBE_PACKET_LEN, INBAND_REFLECT_MAX_CLAIMS,
    INBAND_REFLECT_MAX_TTL_MS, INBAND_REFLECT_MIN_TTL_MS, INBAND_TCP_PROBE_MAGIC,
    INBAND_TCP_PROBE_PACKET_LEN, InbandProbeNonce, InbandReflectRegistry,
    build_inband_probe_packet, build_inband_tcp_probe_packet, is_inband_tcp_probe_magic,
    parse_inband_probe_nonce, parse_inband_probe_packet, parse_inband_tcp_probe_packet,
};
pub use layer::{UdpSessionDialer, UdpSessionLayer};
pub use listener::{UdpSessionAcceptKind, UdpSessionSocketListener, accept_udp_session};
pub use packet::{
    UdpSessionPacketError, extract_dst_addr_from_v4_hole_punch_packet,
    extract_v6_hole_punch_packet, is_stun_packet, new_sack_packet, new_syn_packet,
    new_v4_hole_punch_packet, new_v6_hole_punch_packet, parse_quic_initial_dcid,
    parse_udp_session_datagram,
};
pub use session::{
    UdpHolePunchObserver, UdpHolePunchObserverRegistry, UdpSession, UdpSessionConnectError,
    UdpSessionConnectRequest, UdpSessionConnector, UdpSessionKind, UdpSessionLayerControl,
    UdpSessionListenRequest, UdpSessionListener, UdpSessionProtocol, UdpSessionRecvMeta,
    UdpSessionSocket,
};
pub(crate) use session::{
    UdpSessionCleanup, UdpSessionCodec, UdpSessionDatagram, UdpSessionOutbound,
    UdpSessionTunnelParts,
};
pub use virtual_socket::{
    MAX_UDP_DATAGRAM_SIZE, MAX_UDP_SESSION_DATAGRAM_SIZE, NoopUdpSessionStunResponder,
    PreferredIpv6Source, UdpBindOptions, UdpSessionStunResponder, UdpSocketDatagram,
    UdpSocketPurpose, UdpSocketRecvMeta, UdpSocketSendMeta, VirtualUdpSocket,
    VirtualUdpSocketFactory, send_v4_hole_punch_control_packet, send_v6_hole_punch_control_packet,
};
