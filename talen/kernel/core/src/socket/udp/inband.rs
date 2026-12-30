//! In-band direct reflection: probe wire format and bounded observation table.
//!
//! See `docs/inband-direct-design.md` §5.1. A probe is an unauthenticated UDP
//! datagram sent to a peer's UDP listener. The listener only records the
//! source address of a nonce that was registered over an authenticated peer
//! RPC; nothing is ever sent back over UDP. The authenticated caller reads
//! the observed address back through the `ReflectProbe` RPC, and only the
//! peer that registered a nonce can see its own observation.

use std::{collections::HashMap, net::SocketAddr, sync::Mutex, time::Instant};

/// Fixed header prefix for in-band reflection probes. Chosen so the packet
/// cannot be mistaken for STUN (`data[4..8]` is not the STUN magic), WireGuard
/// or QUIC, and has no EasyTier tunnel header.
pub const INBAND_PROBE_MAGIC: [u8; 4] = *b"TLP1";
pub const INBAND_PROBE_NONCE_LEN: usize = 16;
pub const INBAND_PROBE_PACKET_LEN: usize = INBAND_PROBE_MAGIC.len() + INBAND_PROBE_NONCE_LEN;

/// Fixed header prefix for in-band TCP reflection probes: the caller connects
/// to a reflector `tcp://` listener from its candidate local port and writes
/// this 20-byte header (magic + nonce), then shuts down its write half and
/// waits for EOF so the observation is recorded before hole punching starts.
pub const INBAND_TCP_PROBE_MAGIC: [u8; 4] = *b"TLT1";
pub const INBAND_TCP_PROBE_PACKET_LEN: usize =
    INBAND_TCP_PROBE_MAGIC.len() + INBAND_PROBE_NONCE_LEN;

pub type InbandProbeNonce = [u8; INBAND_PROBE_NONCE_LEN];

/// Claim lifetime bounds requested through `ReflectProbeRequest.timeout_ms`.
pub const INBAND_REFLECT_MIN_TTL_MS: u32 = 200;
pub const INBAND_REFLECT_MAX_TTL_MS: u32 = 5_000;

/// Upper bound on live claims kept per node; claims beyond it are refused
/// until older ones expire.
pub const INBAND_REFLECT_MAX_CLAIMS: usize = 256;

pub fn build_inband_probe_packet(nonce: &InbandProbeNonce) -> [u8; INBAND_PROBE_PACKET_LEN] {
    let mut packet = [0u8; INBAND_PROBE_PACKET_LEN];
    packet[..INBAND_PROBE_MAGIC.len()].copy_from_slice(&INBAND_PROBE_MAGIC);
    packet[INBAND_PROBE_MAGIC.len()..].copy_from_slice(nonce);
    packet
}

pub fn parse_inband_probe_packet(data: &[u8]) -> Option<InbandProbeNonce> {
    if data.len() != INBAND_PROBE_PACKET_LEN
        || data[..INBAND_PROBE_MAGIC.len()] != INBAND_PROBE_MAGIC
    {
        return None;
    }
    parse_inband_probe_nonce(&data[INBAND_PROBE_MAGIC.len()..])
}

pub fn build_inband_tcp_probe_packet(
    nonce: &InbandProbeNonce,
) -> [u8; INBAND_TCP_PROBE_PACKET_LEN] {
    let mut packet = [0u8; INBAND_TCP_PROBE_PACKET_LEN];
    packet[..INBAND_TCP_PROBE_MAGIC.len()].copy_from_slice(&INBAND_TCP_PROBE_MAGIC);
    packet[INBAND_TCP_PROBE_MAGIC.len()..].copy_from_slice(nonce);
    packet
}

pub fn parse_inband_tcp_probe_packet(data: &[u8]) -> Option<InbandProbeNonce> {
    if data.len() != INBAND_TCP_PROBE_PACKET_LEN
        || data[..INBAND_TCP_PROBE_MAGIC.len()] != INBAND_TCP_PROBE_MAGIC
    {
        return None;
    }
    parse_inband_probe_nonce(&data[INBAND_TCP_PROBE_MAGIC.len()..])
}

/// Whether a peeked TCP prefix starts with the TCP probe magic. A prefix
/// shorter than the magic can never match.
pub fn is_inband_tcp_probe_magic(prefix: &[u8]) -> bool {
    prefix.len() >= INBAND_TCP_PROBE_MAGIC.len()
        && prefix[..INBAND_TCP_PROBE_MAGIC.len()] == INBAND_TCP_PROBE_MAGIC
}

pub fn parse_inband_probe_nonce(bytes: &[u8]) -> Option<InbandProbeNonce> {
    <[u8; INBAND_PROBE_NONCE_LEN]>::try_from(bytes).ok()
}

struct Claim {
    owner: u32,
    expires_at: Instant,
    observed: Option<SocketAddr>,
}

/// Whether `addr` is a globally routable unicast endpoint, i.e. usable as a
/// public mapping answer (mirrors the caller-side classification).
fn is_globally_routable_unicast(addr: SocketAddr) -> bool {
    match addr {
        SocketAddr::V4(v4) => {
            let ip = v4.ip();
            let octets = ip.octets();
            let shared_address_space = octets[0] == 100 && (64..=127).contains(&octets[1]);
            !(ip.is_unspecified()
                || octets[0] == 0
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_link_local()
                || ip.is_private()
                || shared_address_space)
        }
        SocketAddr::V6(v6) => {
            let ip = v6.ip();
            let segments = ip.segments();
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || (segments[0] & 0xffc0) == 0xfe80
                || (segments[0] & 0xfe00) == 0xfc00)
        }
    }
}

/// Bounded, expiring table of reflection claims: `nonce -> (owner peer,
/// observed source address)`. Shared by every UDP listener of one node and
/// the node's `UdpHolePunchRpc` endpoint.
#[derive(Default)]
pub struct InbandReflectRegistry {
    claims: Mutex<HashMap<InbandProbeNonce, Claim>>,
}

impl std::fmt::Debug for InbandReflectRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InbandReflectRegistry")
            .field("claims", &self.claims.lock().map(|m| m.len()).unwrap_or(0))
            .finish()
    }
}

impl InbandReflectRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register (or refresh, by the same owner) a claim for `nonce`.
    ///
    /// Returns `false` when the nonce is live and owned by another peer, or
    /// when the table is full of live claims. `ttl_ms` is clamped to
    /// [`INBAND_REFLECT_MIN_TTL_MS`, `INBAND_REFLECT_MAX_TTL_MS`].
    pub fn register(&self, nonce: InbandProbeNonce, owner: u32, ttl_ms: u32) -> bool {
        self.register_at(Instant::now(), nonce, owner, ttl_ms)
    }

    pub fn register_at(
        &self,
        now: Instant,
        nonce: InbandProbeNonce,
        owner: u32,
        ttl_ms: u32,
    ) -> bool {
        let ttl_ms = ttl_ms.clamp(INBAND_REFLECT_MIN_TTL_MS, INBAND_REFLECT_MAX_TTL_MS);
        let expires_at = now + std::time::Duration::from_millis(ttl_ms as u64);
        let mut claims = self.claims.lock().unwrap();
        claims.retain(|_, claim| claim.expires_at > now);
        if let Some(claim) = claims.get_mut(&nonce) {
            if claim.owner != owner {
                return false;
            }
            claim.expires_at = expires_at;
            return true;
        }
        if claims.len() >= INBAND_REFLECT_MAX_CLAIMS {
            return false;
        }
        claims.insert(
            nonce,
            Claim {
                owner,
                expires_at,
                observed: None,
            },
        );
        true
    }

    /// Record the source address a probe with `nonce` arrived from. Probes
    /// whose nonce has no live claim are ignored. The first public observation
    /// wins so repeated probes do not make the answer flap; a non-public
    /// observation (e.g. a probe that reached us through the caller's overlay
    /// / virtual interface) is upgraded when a globally routable probe from
    /// the same caller arrives, so one misrouted probe cannot poison the claim.
    pub fn record_probe(&self, nonce: &InbandProbeNonce, src: SocketAddr) -> bool {
        self.record_probe_at(Instant::now(), nonce, src)
    }

    pub fn record_probe_at(&self, now: Instant, nonce: &InbandProbeNonce, src: SocketAddr) -> bool {
        let mut claims = self.claims.lock().unwrap();
        let Some(claim) = claims.get_mut(nonce) else {
            return false;
        };
        if claim.expires_at <= now {
            claims.remove(nonce);
            return false;
        }
        match claim.observed {
            None => claim.observed = Some(src),
            Some(existing)
                if !is_globally_routable_unicast(existing) && is_globally_routable_unicast(src) =>
            {
                claim.observed = Some(src);
            }
            Some(_) => {}
        }
        true
    }

    /// Read the observation for `nonce`, but only for the owning peer. Expired
    /// claims are dropped.
    pub fn lookup(&self, nonce: &InbandProbeNonce, owner: u32) -> Option<SocketAddr> {
        self.lookup_at(Instant::now(), nonce, owner)
    }

    pub fn lookup_at(
        &self,
        now: Instant,
        nonce: &InbandProbeNonce,
        owner: u32,
    ) -> Option<SocketAddr> {
        let mut claims = self.claims.lock().unwrap();
        let claim = claims.get(nonce)?;
        if claim.expires_at <= now {
            claims.remove(nonce);
            return None;
        }
        (claim.owner == owner).then_some(claim.observed).flatten()
    }

    /// Consume a live claim owned by `owner` that has NOT observed any UDP
    /// probe. Returns `true` at most once per registration, and only when the
    /// report genuinely belongs to an unobserved probe of that caller.
    pub fn consume_unobserved_claim(&self, nonce: &InbandProbeNonce, owner: u32) -> bool {
        self.consume_unobserved_claim_at(Instant::now(), nonce, owner)
    }

    pub fn consume_unobserved_claim_at(
        &self,
        now: Instant,
        nonce: &InbandProbeNonce,
        owner: u32,
    ) -> bool {
        let mut claims = self.claims.lock().unwrap();
        let Some(claim) = claims.get(nonce) else {
            return false;
        };
        if claim.expires_at <= now {
            claims.remove(nonce);
            return false;
        }
        if claim.owner != owner || claim.observed.is_some() {
            return false;
        }
        claims.remove(nonce);
        true
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.claims.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, SocketAddrV4},
        time::Duration,
    };

    use super::*;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), port))
    }

    #[test]
    fn tcp_probe_round_trip_and_magic_prefix() {
        let nonce = [0x5au8; INBAND_PROBE_NONCE_LEN];
        let packet = build_inband_tcp_probe_packet(&nonce);
        assert_eq!(packet.len(), INBAND_TCP_PROBE_PACKET_LEN);
        assert_eq!(packet.len(), 20);
        assert_eq!(&packet[..4], b"TLT1");
        assert_eq!(parse_inband_tcp_probe_packet(&packet), Some(nonce));
        assert!(is_inband_tcp_probe_magic(&packet[..4]));
        assert!(is_inband_tcp_probe_magic(&packet));

        // A UDP TLP1 probe is not a TCP probe, and partial/garbage prefixes
        // never match.
        let udp_packet = build_inband_probe_packet(&nonce);
        assert_eq!(parse_inband_tcp_probe_packet(&udp_packet), None);
        assert!(!is_inband_tcp_probe_magic(&udp_packet));
        assert!(!is_inband_tcp_probe_magic(b"TLT"));
        assert!(!is_inband_tcp_probe_magic(&[]));
        assert_eq!(parse_inband_tcp_probe_packet(&packet[..19]), None);
        let mut wrong = packet;
        wrong[3] ^= 0xff;
        assert_eq!(parse_inband_tcp_probe_packet(&wrong), None);
        assert!(!is_inband_tcp_probe_magic(&wrong));
    }

    #[test]
    fn probe_round_trip_and_foreign_packets_are_ignored() {
        let nonce = [7u8; INBAND_PROBE_NONCE_LEN];
        let packet = build_inband_probe_packet(&nonce);
        assert_eq!(packet.len(), INBAND_PROBE_PACKET_LEN);
        assert_eq!(parse_inband_probe_packet(&packet), Some(nonce));
        // Magic differs from the STUN header check and from wireguard/quic.
        assert!(!crate::socket::udp::is_stun_packet(&packet));
        assert_ne!(&packet[4..8], &[0x21, 0x12, 0xA4, 0x42]);

        assert_eq!(parse_inband_probe_packet(&packet[..packet.len() - 1]), None);
        let mut wrong_magic = packet;
        wrong_magic[0] ^= 0xff;
        assert_eq!(parse_inband_probe_packet(&wrong_magic), None);
    }

    #[test]
    fn listener_classification_recognizes_inband_probe() {
        let nonce = [9u8; INBAND_PROBE_NONCE_LEN];
        let packet = build_inband_probe_packet(&nonce);
        match super::super::packet::classify_udp_datagram(bytes::BytesMut::from(packet.as_slice()))
        {
            super::super::packet::UdpDatagramClassification::InbandProbe { nonce: parsed } => {
                assert_eq!(parsed, nonce);
            }
            other => panic!("unexpected classification: {other:?}"),
        }
        // A probe must never be routed as session data or answered as STUN.
        assert!(!crate::socket::udp::is_stun_packet(&packet));
    }

    #[test]
    fn observation_is_scoped_to_the_owning_peer() {
        let now = Instant::now();
        let registry = InbandReflectRegistry::new();
        let nonce = [1u8; INBAND_PROBE_NONCE_LEN];
        assert!(registry.register_at(now, nonce, 10, 500));
        assert!(registry.record_probe_at(now, &nonce, addr(4000)));

        assert_eq!(registry.lookup_at(now, &nonce, 10), Some(addr(4000)));
        // Another authenticated peer cannot read, take over, or clear it.
        assert_eq!(registry.lookup_at(now, &nonce, 11), None);
        assert!(!registry.register_at(now, nonce, 11, 500));
        assert!(registry.record_probe_at(now, &nonce, addr(9999)));
        assert_eq!(registry.lookup_at(now, &nonce, 10), Some(addr(4000)));
    }

    #[test]
    fn public_observation_upgrades_non_public_observation() {
        let now = Instant::now();
        let registry = InbandReflectRegistry::new();
        let nonce = [4u8; INBAND_PROBE_NONCE_LEN];
        assert!(registry.register_at(now, nonce, 10, 500));
        let overlay = "172.31.17.88:61828".parse::<SocketAddr>().unwrap();
        let public = addr(4000);
        // A probe that looped through the caller's overlay arrives first and
        // must not permanently poison the claim.
        assert!(registry.record_probe_at(now, &nonce, overlay));
        assert_eq!(registry.lookup_at(now, &nonce, 10), Some(overlay));
        assert!(registry.record_probe_at(now, &nonce, public));
        assert_eq!(registry.lookup_at(now, &nonce, 10), Some(public));
        // Once a public observation is recorded later probes (public or not)
        // do not make the answer flap.
        assert!(registry.record_probe_at(now, &nonce, addr(9999)));
        assert!(registry.record_probe_at(now, &nonce, overlay));
        assert_eq!(registry.lookup_at(now, &nonce, 10), Some(public));
    }

    #[test]
    fn unregistered_probes_do_not_allocate_or_record() {
        let now = Instant::now();
        let registry = InbandReflectRegistry::new();
        let nonce = [2u8; INBAND_PROBE_NONCE_LEN];
        assert!(!registry.record_probe_at(now, &nonce, addr(4001)));
        assert_eq!(registry.len(), 0);
        assert_eq!(registry.lookup_at(now, &nonce, 10), None);
    }

    #[test]
    fn claims_expire_and_are_reclaimed() {
        let start = Instant::now();
        let registry = InbandReflectRegistry::new();
        let nonce = [3u8; INBAND_PROBE_NONCE_LEN];
        assert!(registry.register_at(start, nonce, 1, 0)); // clamped to MIN_TTL
        let after_min = start + Duration::from_millis(INBAND_REFLECT_MIN_TTL_MS as u64);
        assert!(!registry.record_probe_at(after_min, &nonce, addr(5000)));
        assert_eq!(registry.lookup_at(after_min, &nonce, 1), None);
        assert_eq!(registry.len(), 0);
        // The nonce is free for another owner once expired.
        assert!(registry.register_at(after_min, nonce, 2, 0));
    }

    #[test]
    fn unobserved_claim_consumption_is_owner_scoped_and_single_use() {
        let now = Instant::now();
        let registry = InbandReflectRegistry::new();
        let nonce = [3u8; INBAND_PROBE_NONCE_LEN];
        assert!(registry.register_at(now, nonce, 10, 500));

        assert!(!registry.consume_unobserved_claim_at(now, &nonce, 11));
        assert!(registry.consume_unobserved_claim_at(now, &nonce, 10));
        assert!(!registry.consume_unobserved_claim_at(now, &nonce, 10));

        // Observed claims keep their observation and never count as failure.
        assert!(registry.register_at(now, nonce, 10, 500));
        assert!(registry.record_probe_at(now, &nonce, addr(4000)));
        assert!(!registry.consume_unobserved_claim_at(now, &nonce, 10));
        assert_eq!(registry.lookup_at(now, &nonce, 10), Some(addr(4000)));

        // Expired claims are rejected and reclaimed.
        assert!(registry.register_at(now, nonce, 10, 500));
        let expired_at = now + Duration::from_millis(500);
        assert!(!registry.consume_unobserved_claim_at(expired_at, &nonce, 10));
        assert_eq!(registry.len(), 0);
    }

    #[test]
    fn claim_table_is_bounded_and_reclaims_expired_entries() {
        let start = Instant::now();
        let registry = InbandReflectRegistry::new();
        let mut nonces = Vec::new();
        for index in 0..INBAND_REFLECT_MAX_CLAIMS {
            let mut nonce = [0u8; INBAND_PROBE_NONCE_LEN];
            nonce[..8].copy_from_slice(&(index as u64).to_be_bytes());
            assert!(registry.register_at(start, nonce, 1, INBAND_REFLECT_MAX_TTL_MS));
            nonces.push(nonce);
        }
        let overflow = [0xffu8; INBAND_PROBE_NONCE_LEN];
        assert!(!registry.register_at(start, overflow, 1, 1000));
        assert_eq!(registry.len(), INBAND_REFLECT_MAX_CLAIMS);

        // Once the live claims expire, the table accepts new ones again.
        let later = start + Duration::from_millis(INBAND_REFLECT_MAX_TTL_MS as u64);
        assert!(registry.register_at(later, overflow, 1, 1000));
        assert_eq!(registry.len(), 1);
    }
}
