//! In-band direct Phase 2: candidate check probe wire format and the bounded
//! lookup table that authorizes replies.
//!
//! See `docs/inband-direct-design.md` §5.3. Two nodes that exchanged direct
//! candidates each bind one candidate check socket. From that socket they
//! send fixed-size `TLD1` probes to the peer's candidates. A probe is only
//! answered when it carries the credentials of a live local attempt (the
//! 128-bit token is never sent anywhere except the authenticated candidate
//! exchange and the probes themselves), and a reply is only accepted when it
//! carries the credentials of the peer attempt registered for the local
//! attempt. Unknown or mismatched packets are dropped without allocating
//! state.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

use tokio::sync::watch;

/// Fixed header prefix for direct check probes/replies. Distinct from
/// `TLP1` (reflection), STUN, WireGuard, QUIC and EasyTier tunnel headers.
pub const DIRECT_PROBE_MAGIC: [u8; 4] = *b"TLD1";
pub const DIRECT_ATTEMPT_TOKEN_LEN: usize = 16;
pub const DIRECT_PROBE_PACKET_LEN: usize =
    4 + 1 + 4 + DIRECT_ATTEMPT_TOKEN_LEN + 4 + DIRECT_ATTEMPT_TOKEN_LEN;

/// Default lifetime of a registered local attempt; slightly longer than one
/// check attempt so late replies still match.
pub const DIRECT_CHECK_ATTEMPT_TTL: Duration = Duration::from_secs(10);
/// Upper bound on live attempts kept per check socket.
pub const DIRECT_CHECK_MAX_ATTEMPTS: usize = 8;

const KIND_PROBE: u8 = 1;
const KIND_REPLY: u8 = 2;

/// Credentials of one direct check attempt: a random 32-bit id chosen by the
/// attempt owner plus a random 128-bit token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DirectAttemptId {
    pub attempt_id: u32,
    pub token: [u8; DIRECT_ATTEMPT_TOKEN_LEN],
}

impl DirectAttemptId {
    pub fn random() -> Self {
        Self {
            attempt_id: rand::random(),
            token: rand::random(),
        }
    }

    pub fn parse(attempt_id: u32, token: &[u8]) -> Option<Self> {
        let token = <[u8; DIRECT_ATTEMPT_TOKEN_LEN]>::try_from(token).ok()?;
        Some(Self { attempt_id, token })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectProbeKind {
    Probe,
    Reply,
}

impl DirectProbeKind {
    fn from_wire(value: u8) -> Option<Self> {
        match value {
            KIND_PROBE => Some(Self::Probe),
            KIND_REPLY => Some(Self::Reply),
            _ => None,
        }
    }

    fn to_wire(self) -> u8 {
        match self {
            Self::Probe => KIND_PROBE,
            Self::Reply => KIND_REPLY,
        }
    }
}

/// A `TLD1` check packet. `target` is the credential of the intended
/// receiver (probe) or of the original probe sender (reply); `source` is the
/// credential of the sender (probe) or of the replier (reply).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectProbePacket {
    pub kind: DirectProbeKind,
    pub target: DirectAttemptId,
    pub source: DirectAttemptId,
}

impl DirectProbePacket {
    pub fn probe(target: DirectAttemptId, source: DirectAttemptId) -> Self {
        Self {
            kind: DirectProbeKind::Probe,
            target,
            source,
        }
    }

    pub fn reply_to(probe: &DirectProbePacket) -> Self {
        Self {
            kind: DirectProbeKind::Reply,
            target: probe.source,
            source: probe.target,
        }
    }
}

fn write_attempt(packet: &mut [u8], offset: usize, attempt: &DirectAttemptId) {
    packet[offset..offset + 4].copy_from_slice(&attempt.attempt_id.to_be_bytes());
    packet[offset + 4..offset + 4 + DIRECT_ATTEMPT_TOKEN_LEN].copy_from_slice(&attempt.token);
}

fn read_attempt(packet: &[u8], offset: usize) -> DirectAttemptId {
    let attempt_id = u32::from_be_bytes(packet[offset..offset + 4].try_into().unwrap());
    let token = packet[offset + 4..offset + 4 + DIRECT_ATTEMPT_TOKEN_LEN]
        .try_into()
        .unwrap();
    DirectAttemptId { attempt_id, token }
}

pub fn build_direct_probe_packet(packet: &DirectProbePacket) -> [u8; DIRECT_PROBE_PACKET_LEN] {
    let mut bytes = [0u8; DIRECT_PROBE_PACKET_LEN];
    bytes[..4].copy_from_slice(&DIRECT_PROBE_MAGIC);
    bytes[4] = packet.kind.to_wire();
    write_attempt(&mut bytes, 5, &packet.target);
    write_attempt(&mut bytes, 5 + 4 + DIRECT_ATTEMPT_TOKEN_LEN, &packet.source);
    bytes
}

pub fn parse_direct_probe_packet(data: &[u8]) -> Option<DirectProbePacket> {
    if data.len() != DIRECT_PROBE_PACKET_LEN || data[..4] != DIRECT_PROBE_MAGIC {
        return None;
    }
    let kind = DirectProbeKind::from_wire(data[4])?;
    let target = read_attempt(data, 5);
    let source = read_attempt(data, 5 + 4 + DIRECT_ATTEMPT_TOKEN_LEN);
    Some(DirectProbePacket {
        kind,
        target,
        source,
    })
}

pub fn parse_direct_attempt_token(bytes: &[u8]) -> Option<[u8; DIRECT_ATTEMPT_TOKEN_LEN]> {
    <[u8; DIRECT_ATTEMPT_TOKEN_LEN]>::try_from(bytes).ok()
}

struct DirectCheckAttempt {
    token: [u8; DIRECT_ATTEMPT_TOKEN_LEN],
    expires_at: Instant,
    remote: Option<DirectAttemptId>,
    verified: watch::Sender<Option<SocketAddr>>,
}

/// Bounded, expiring table of live local direct check attempts. Created per
/// candidate check socket and shared with the socket's receive loop.
#[derive(Default)]
pub struct DirectCheckRegistry {
    attempts: Mutex<HashMap<u32, DirectCheckAttempt>>,
}

impl std::fmt::Debug for DirectCheckRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectCheckRegistry")
            .field(
                "attempts",
                &self.attempts.lock().map(|m| m.len()).unwrap_or(0),
            )
            .finish()
    }
}

impl DirectCheckRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(
        &self,
        local: DirectAttemptId,
        ttl: Duration,
    ) -> Option<watch::Receiver<Option<SocketAddr>>> {
        self.register_at(Instant::now(), local, ttl)
    }

    pub fn register_at(
        &self,
        now: Instant,
        local: DirectAttemptId,
        ttl: Duration,
    ) -> Option<watch::Receiver<Option<SocketAddr>>> {
        let mut attempts = self.attempts.lock().unwrap();
        attempts.retain(|_, attempt| attempt.expires_at > now);
        if attempts.contains_key(&local.attempt_id) || attempts.len() >= DIRECT_CHECK_MAX_ATTEMPTS {
            return None;
        }
        let (verified, receiver) = watch::channel(None);
        attempts.insert(
            local.attempt_id,
            DirectCheckAttempt {
                token: local.token,
                expires_at: now + ttl,
                remote: None,
                verified,
            },
        );
        Some(receiver)
    }

    /// Bind the remote attempt credentials expected in probes and replies for
    /// the local attempt `local`. Returns `false` when the attempt is not
    /// registered or `local.token` does not match.
    pub fn set_remote(&self, local: DirectAttemptId, remote: DirectAttemptId) -> bool {
        let mut attempts = self.attempts.lock().unwrap();
        let Some(attempt) = attempts.get_mut(&local.attempt_id) else {
            return false;
        };
        if attempt.token != local.token {
            return false;
        }
        match attempt.remote {
            Some(existing) => existing == remote,
            None => {
                attempt.remote = Some(remote);
                true
            }
        }
    }

    pub fn verified_receiver(
        &self,
        local: DirectAttemptId,
    ) -> Option<watch::Receiver<Option<SocketAddr>>> {
        let attempts = self.attempts.lock().unwrap();
        let attempt = attempts.get(&local.attempt_id)?;
        (attempt.token == local.token).then(|| attempt.verified.subscribe())
    }

    pub fn finish(&self, local: DirectAttemptId) {
        let mut attempts = self.attempts.lock().unwrap();
        if attempts
            .get(&local.attempt_id)
            .is_some_and(|attempt| attempt.token == local.token)
        {
            attempts.remove(&local.attempt_id);
        }
    }

    /// Handle one parsed packet from `src`. Returns the reply packet to send
    /// back to `src` when the packet is a probe belonging to a live local
    /// attempt; a reply belonging to a live local attempt records the first
    /// verified source address and returns `None`. Everything else is
    /// ignored, so a stranger can neither grow the table nor trigger a reply.
    pub fn handle_packet(
        &self,
        packet: &DirectProbePacket,
        src: SocketAddr,
    ) -> Option<[u8; DIRECT_PROBE_PACKET_LEN]> {
        self.handle_packet_at(Instant::now(), packet, src)
    }

    pub fn handle_packet_at(
        &self,
        now: Instant,
        packet: &DirectProbePacket,
        src: SocketAddr,
    ) -> Option<[u8; DIRECT_PROBE_PACKET_LEN]> {
        let mut attempts = self.attempts.lock().unwrap();
        attempts.retain(|_, attempt| attempt.expires_at > now);
        let attempt = attempts.get(&packet.target.attempt_id)?;
        if attempt.token != packet.target.token || attempt.remote != Some(packet.source) {
            return None;
        }
        match packet.kind {
            DirectProbeKind::Probe => {
                // A valid Probe proves the peer's check socket is reachable at
                // `src` and that our Reply (sent back to that same source) is
                // on an established return path, so `src` is a verified
                // (possibly peer-reflexive) address just like a Reply source.
                // Without this, an initiator behind a cone NAT probing a
                // symmetric-NAT responder could never learn the responder's
                // fresh mapping because its own probes to the advertised
                // candidates are dropped before the responder ever replies.
                let _ = attempt.verified.send_if_modified(|verified| {
                    if verified.is_some() {
                        false
                    } else {
                        *verified = Some(src);
                        true
                    }
                });
                Some(build_direct_probe_packet(&DirectProbePacket::reply_to(
                    packet,
                )))
            }
            DirectProbeKind::Reply => {
                let _ = attempt.verified.send_if_modified(|verified| {
                    if verified.is_some() {
                        false
                    } else {
                        *verified = Some(src);
                        true
                    }
                });
                None
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.attempts.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};

    use super::*;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), port))
    }

    fn attempt(attempt_id: u32, token: u8) -> DirectAttemptId {
        DirectAttemptId {
            attempt_id,
            token: [token; DIRECT_ATTEMPT_TOKEN_LEN],
        }
    }

    #[test]
    fn probe_round_trips_and_ignores_foreign_packets() {
        let packet = DirectProbePacket::probe(attempt(11, 0xaa), attempt(22, 0xbb));
        let bytes = build_direct_probe_packet(&packet);
        assert_eq!(bytes.len(), DIRECT_PROBE_PACKET_LEN);
        assert_eq!(parse_direct_probe_packet(&bytes), Some(packet));
        assert_ne!(&bytes[..4], b"TLP1");
        assert!(!crate::socket::udp::is_stun_packet(&bytes));

        assert_eq!(parse_direct_probe_packet(&bytes[..bytes.len() - 1]), None);
        let mut wrong_magic = bytes;
        wrong_magic[0] ^= 0xff;
        assert_eq!(parse_direct_probe_packet(&wrong_magic), None);
        let mut wrong_kind = bytes;
        wrong_kind[4] = 9;
        assert_eq!(parse_direct_probe_packet(&wrong_kind), None);
    }

    #[test]
    fn listener_classification_recognizes_direct_probe() {
        let packet = DirectProbePacket::probe(attempt(3, 1), attempt(4, 2));
        let bytes = build_direct_probe_packet(&packet);
        match super::super::packet::classify_udp_datagram(bytes::BytesMut::from(bytes.as_slice())) {
            super::super::packet::UdpDatagramClassification::DirectProbe { packet: parsed } => {
                assert_eq!(parsed, packet);
            }
            other => panic!("unexpected classification: {other:?}"),
        }
    }

    #[test]
    fn only_the_attempt_owner_gets_a_reply() {
        let registry = DirectCheckRegistry::new();
        let local = attempt(1, 0x01);
        let remote = attempt(2, 0x02);
        let stranger = attempt(3, 0x03);
        let now = Instant::now();
        assert!(
            registry
                .register_at(now, local, DIRECT_CHECK_ATTEMPT_TTL)
                .is_some()
        );
        assert!(registry.set_remote(local, remote));

        // Unknown attempt, wrong token, or wrong expected source: all silent.
        let unknown = DirectProbePacket::probe(attempt(99, 0x01), remote);
        assert_eq!(registry.handle_packet_at(now, &unknown, addr(4000)), None);
        let wrong_token = DirectProbePacket::probe(attempt(1, 0xff), remote);
        assert_eq!(
            registry.handle_packet_at(now, &wrong_token, addr(4000)),
            None
        );
        let wrong_source = DirectProbePacket::probe(local, stranger);
        assert_eq!(
            registry.handle_packet_at(now, &wrong_source, addr(4000)),
            None
        );
        // A reply for a different attempt is ignored as well.
        let stray_reply = DirectProbePacket {
            kind: DirectProbeKind::Reply,
            target: local,
            source: stranger,
        };
        assert_eq!(
            registry.handle_packet_at(now, &stray_reply, addr(4000)),
            None
        );

        let probe = DirectProbePacket::probe(local, remote);
        let reply_bytes = registry
            .handle_packet_at(now, &probe, addr(4100))
            .expect("valid probe must be answered");
        let reply = parse_direct_probe_packet(&reply_bytes).unwrap();
        assert_eq!(reply, DirectProbePacket::reply_to(&probe));
        assert_eq!(reply.target, remote);
        assert_eq!(reply.source, local);
    }

    #[test]
    fn first_verified_reply_wins_and_is_scoped_to_the_owner() {
        let registry = DirectCheckRegistry::new();
        let local = attempt(10, 0x11);
        let remote = attempt(20, 0x22);
        let now = Instant::now();
        let mut verified = registry
            .register_at(now, local, DIRECT_CHECK_ATTEMPT_TTL)
            .unwrap();
        assert!(!registry.set_remote(attempt(10, 0x99), remote));
        assert!(registry.set_remote(local, remote));

        let reply = DirectProbePacket {
            kind: DirectProbeKind::Reply,
            target: local,
            source: remote,
        };
        assert_eq!(registry.handle_packet_at(now, &reply, addr(5000)), None);
        assert_eq!(*verified.borrow(), Some(addr(5000)));
        // A later reply from another source does not flap the verified address.
        assert_eq!(registry.handle_packet_at(now, &reply, addr(6000)), None);
        assert_eq!(*verified.borrow_and_update(), Some(addr(5000)));
        // Somebody else's receiver is unaffected.
        assert!(registry.verified_receiver(attempt(10, 0x11)).is_some());
        assert!(registry.verified_receiver(attempt(10, 0x12)).is_none());
        assert!(registry.verified_receiver(attempt(11, 0x11)).is_none());
    }

    #[test]
    fn valid_probe_source_is_recorded_as_verified_address() {
        let registry = DirectCheckRegistry::new();
        let local = attempt(10, 0x11);
        let remote = attempt(20, 0x22);
        let now = Instant::now();
        let mut verified = registry
            .register_at(now, local, DIRECT_CHECK_ATTEMPT_TTL)
            .unwrap();
        assert!(registry.set_remote(local, remote));
        assert_eq!(*verified.borrow(), None);

        // Peer's probe arrives from a peer-reflexive mapping: reply it and
        // record that source as verified so the initiator can connect there.
        let probe = DirectProbePacket::probe(local, remote);
        assert!(registry.handle_packet_at(now, &probe, addr(5200)).is_some());
        assert_eq!(*verified.borrow_and_update(), Some(addr(5200)));

        // A later source (probe or reply) does not flap the first verified
        // address.
        assert!(registry.handle_packet_at(now, &probe, addr(5300)).is_some());
        assert_eq!(*verified.borrow_and_update(), Some(addr(5200)));
    }

    #[test]
    fn attempts_expire_are_bounded_and_finish_releases_them() {
        let registry = DirectCheckRegistry::new();
        let start = Instant::now();
        for attempt_id in 0..DIRECT_CHECK_MAX_ATTEMPTS as u32 {
            assert!(
                registry
                    .register_at(start, attempt(attempt_id, 1), DIRECT_CHECK_ATTEMPT_TTL)
                    .is_some()
            );
        }
        assert!(
            registry
                .register_at(start, attempt(99, 1), DIRECT_CHECK_ATTEMPT_TTL)
                .is_none()
        );
        assert_eq!(registry.len(), DIRECT_CHECK_MAX_ATTEMPTS);

        let local = attempt(0, 1);
        let remote = attempt(77, 2);
        assert!(registry.set_remote(local, remote));
        registry.finish(local);
        assert_eq!(registry.len(), DIRECT_CHECK_MAX_ATTEMPTS - 1);

        let later = start + DIRECT_CHECK_ATTEMPT_TTL;
        let expired_probe = DirectProbePacket::probe(attempt(1, 1), remote);
        assert_eq!(
            registry.handle_packet_at(later, &expired_probe, addr(5001)),
            None
        );
        assert_eq!(registry.len(), 0);
        assert!(
            registry
                .register_at(later, attempt(99, 1), DIRECT_CHECK_ATTEMPT_TTL)
                .is_some()
        );
    }
}
