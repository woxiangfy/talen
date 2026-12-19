//! E2E data-plane wire format: inner metadata + trailing suffix magic.
//!
//! Wire layout on the wire (inside the peer manager header's payload):
//! `plaintext_payload || inner_meta(14B)` is sealed by `SecureDatagramSession`
//! (which appends the 16B AEAD tag + 12B nonce tail), then the 8B suffix magic
//! is appended. `hdr.len` continues to describe the original payload length so
//! the existing compressor keeps its semantics.

use crate::packet::{PacketType, StandardAeadTail, ZCPacket};

pub(crate) const E2E_SUFFIX_MAGIC: [u8; 8] = *b"TE2Ev1\0\0";
pub(crate) const E2E_SUFFIX_MAGIC_LEN: usize = E2E_SUFFIX_MAGIC.len();
pub(crate) const E2E_INNER_META_LEN: usize = 14;
/// Total fixed expansion per protected packet: 14B inner meta + 8B magic.
pub(crate) const E2E_WIRE_OVERHEAD: usize = E2E_INNER_META_LEN + E2E_SUFFIX_MAGIC_LEN;
/// Full wire expansion relative to plaintext: inner meta + AEAD tail + magic.
pub(crate) const E2E_MAX_EXPANSION: usize = E2E_WIRE_OVERHEAD + StandardAeadTail::SIZE;

/// Immutable outer header flag bits covered by AEAD via `inner_meta`:
/// EXIT_NODE | NO_PROXY | COMPRESSED | NOT_SEND_TO_TUN.
/// LATENCY_FIRST, LIVENESS_PROBE, LIVENESS_ECHO and ENCRYPTED are excluded
/// because liveness probes and relays may rewrite them.
pub(crate) const E2E_IMMUTABLE_FLAGS_MASK: u8 = 0b0101_1100;

/// Packet types carrying user/proxy data that must be E2E protected.
pub(crate) const fn is_protected_type(packet_type: u8) -> bool {
    matches!(
        packet_type,
        x if x == PacketType::Data as u8
            || x == PacketType::KcpSrc as u8
            || x == PacketType::KcpDst as u8
            || x == PacketType::QuicSrc as u8
            || x == PacketType::QuicDst as u8
            || x == PacketType::DataWithKcpSrcModified as u8
            || x == PacketType::DataWithQuicSrcModified as u8
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct E2eInnerMeta {
    pub from_peer_id: u32,
    pub to_peer_id: u32,
    pub packet_type: u8,
    pub immutable_flags: u8,
    pub session_generation: u32,
}

impl E2eInnerMeta {
    pub fn encode(&self) -> [u8; E2E_INNER_META_LEN] {
        let mut out = [0u8; E2E_INNER_META_LEN];
        out[0..4].copy_from_slice(&self.from_peer_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.to_peer_id.to_le_bytes());
        out[8] = self.packet_type;
        out[9] = self.immutable_flags;
        out[10..14].copy_from_slice(&self.session_generation.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != E2E_INNER_META_LEN {
            return None;
        }
        Some(Self {
            from_peer_id: u32::from_le_bytes(bytes[0..4].try_into().ok()?),
            to_peer_id: u32::from_le_bytes(bytes[4..8].try_into().ok()?),
            packet_type: bytes[8],
            immutable_flags: bytes[9],
            session_generation: u32::from_le_bytes(bytes[10..14].try_into().ok()?),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum E2eOpenError {
    NoSession,
    Format,
    Replay,
    AuthFail,
    Generation,
    Mismatch,
}

impl E2eOpenError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::NoSession => "no_session",
            Self::Format => "format",
            Self::Replay => "replay",
            Self::AuthFail => "auth_fail",
            Self::Generation => "generation",
            Self::Mismatch => "inner_mismatch",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum E2eSealError {
    AlreadySealed,
    EncryptFailed,
}

impl E2eSealError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::AlreadySealed => "already_sealed",
            Self::EncryptFailed => "encrypt_fail",
        }
    }
}

/// Fixed-length allocation-free suffix magic check.
pub(crate) fn has_e2e_suffix_magic(packet: &ZCPacket) -> bool {
    let payload = packet.payload();
    payload.len() >= E2E_SUFFIX_MAGIC_LEN
        && payload[payload.len() - E2E_SUFFIX_MAGIC_LEN..] == E2E_SUFFIX_MAGIC
}

/// Seals a protected packet in place: appends `inner_meta`, encrypts with
/// the session's role-fixed direction, then appends the suffix magic.
pub(crate) fn seal_packet(
    session: &super::manager::E2eSession,
    packet: &mut ZCPacket,
) -> Result<(), E2eSealError> {
    let Some(hdr) = packet.peer_manager_header() else {
        return Err(E2eSealError::EncryptFailed);
    };
    if hdr.is_encrypted() || has_e2e_suffix_magic(packet) {
        return Err(E2eSealError::AlreadySealed);
    }
    let meta = E2eInnerMeta {
        from_peer_id: hdr.from_peer_id.get(),
        to_peer_id: hdr.to_peer_id.get(),
        packet_type: hdr.packet_type,
        immutable_flags: hdr.flags & E2E_IMMUTABLE_FLAGS_MASK,
        session_generation: session.generation(),
    };
    packet.mut_inner().reserve(E2E_MAX_EXPANSION);
    packet.mut_inner().extend_from_slice(&meta.encode());
    session
        .encrypt_outbound(packet)
        .map_err(|_| E2eSealError::EncryptFailed)?;
    packet.mut_inner().extend_from_slice(&E2E_SUFFIX_MAGIC);
    Ok(())
}

/// Removes the trailing suffix magic. Returns false when it is absent.
pub(crate) fn strip_suffix_magic(packet: &mut ZCPacket) -> bool {
    if !has_e2e_suffix_magic(packet) {
        return false;
    }
    let len = packet.buf_len();
    packet.mut_inner().truncate(len - E2E_SUFFIX_MAGIC_LEN);
    true
}

/// Decrypts a packet whose suffix magic has already been stripped and whose
/// outer `ENCRYPTED` flag is set, validating the AEAD-protected inner
/// metadata against the outer header. Strips the inner meta on success.
pub(crate) fn try_open_with_session(
    session: &super::manager::E2eSession,
    packet: &mut ZCPacket,
) -> Result<E2eInnerMeta, E2eOpenError> {
    let Some(hdr) = packet.peer_manager_header() else {
        return Err(E2eOpenError::Format);
    };
    if !hdr.is_encrypted() {
        return Err(E2eOpenError::Format);
    }
    match session.decrypt_inbound(packet) {
        Ok(()) => {}
        Err(crate::tunnel::secure_datagram::SecureDatagramDecryptError::Replay) => {
            return Err(E2eOpenError::Replay);
        }
        Err(crate::tunnel::secure_datagram::SecureDatagramDecryptError::NoTail) => {
            return Err(E2eOpenError::Format);
        }
        Err(
            crate::tunnel::secure_datagram::SecureDatagramDecryptError::Invalidated
            | crate::tunnel::secure_datagram::SecureDatagramDecryptError::DecryptFailed,
        ) => return Err(E2eOpenError::AuthFail),
    }
    let payload_len = packet.payload().len();
    if payload_len < E2E_INNER_META_LEN {
        return Err(E2eOpenError::Format);
    }
    let Some(meta) = E2eInnerMeta::decode(&packet.payload()[payload_len - E2E_INNER_META_LEN..])
    else {
        return Err(E2eOpenError::Format);
    };
    let Some(hdr) = packet.peer_manager_header() else {
        return Err(E2eOpenError::Format);
    };
    if meta.from_peer_id != hdr.from_peer_id.get()
        || meta.to_peer_id != hdr.to_peer_id.get()
        || meta.packet_type != hdr.packet_type
        || meta.immutable_flags != (hdr.flags & E2E_IMMUTABLE_FLAGS_MASK)
    {
        return Err(E2eOpenError::Mismatch);
    }
    if meta.session_generation != session.generation() {
        return Err(E2eOpenError::Generation);
    }
    let new_len = packet.buf_len() - E2E_INNER_META_LEN;
    packet.mut_inner().truncate(new_len);
    Ok(meta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::e2e::manager::{E2eRole, E2eSession};

    fn sample(payload: &[u8]) -> ZCPacket {
        let mut packet = ZCPacket::new_with_payload(payload);
        packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        let hdr = packet.mut_peer_manager_header().unwrap();
        hdr.set_exit_node(true);
        hdr.set_no_proxy(true);
        hdr.set_not_send_to_tun(true);
        packet
    }

    fn stripped(packet: &mut ZCPacket) {
        assert!(strip_suffix_magic(packet));
        assert!(!has_e2e_suffix_magic(packet));
    }

    #[test]
    fn wire_constants_match_plan() {
        assert_eq!(E2E_SUFFIX_MAGIC, *b"TE2Ev1\0\0");
        assert_eq!(E2E_INNER_META_LEN, 14);
        assert_eq!(E2E_WIRE_OVERHEAD, 22);
        assert_eq!(E2E_MAX_EXPANSION, 22 + StandardAeadTail::SIZE);
        for packet_type in [
            PacketType::Data,
            PacketType::KcpSrc,
            PacketType::KcpDst,
            PacketType::QuicSrc,
            PacketType::QuicDst,
            PacketType::DataWithKcpSrcModified,
            PacketType::DataWithQuicSrcModified,
        ] {
            assert!(is_protected_type(packet_type as u8));
        }
        for packet_type in [
            PacketType::HandShake,
            PacketType::Ping,
            PacketType::Pong,
            PacketType::RpcReq,
            PacketType::RpcResp,
            PacketType::HandShake,
            PacketType::CardAuthChallenge,
            PacketType::ForeignNetworkPacket,
        ] {
            assert!(!is_protected_type(packet_type as u8));
        }
    }

    #[test]
    fn inner_meta_round_trips_and_is_fixed_length() {
        let meta = E2eInnerMeta {
            from_peer_id: 0x0102_0304,
            to_peer_id: 0x0506_0708,
            packet_type: PacketType::QuicDst as u8,
            immutable_flags: E2E_IMMUTABLE_FLAGS_MASK,
            session_generation: 0x0a0b_0c0d,
        };
        let encoded = meta.encode();
        assert_eq!(encoded.len(), E2E_INNER_META_LEN);
        assert_eq!(E2eInnerMeta::decode(&encoded), Some(meta));
        assert_eq!(E2eInnerMeta::decode(&encoded[..13]), None);
        // Little-endian layout matches the outer peer manager header.
        assert_eq!(&encoded[0..4], &[0x04, 0x03, 0x02, 0x01]);
        assert_eq!(&encoded[10..14], &[0x0d, 0x0c, 0x0b, 0x0a]);
    }

    #[test]
    fn sealed_packet_expands_by_22_bytes_plus_aead_tail_and_round_trips() {
        let root = [0x77u8; 32];
        let initiator = E2eSession::new_for_test(E2eRole::Initiator, root, 3);
        let responder = E2eSession::new_for_test(E2eRole::Responder, root, 3);
        let mut packet = sample(b"hello e2e data");
        let original_len = packet.payload().len();
        let flags_before = packet.peer_manager_header().unwrap().flags;
        seal_packet(&initiator, &mut packet).unwrap();
        assert!(packet.peer_manager_header().unwrap().is_encrypted());
        assert!(has_e2e_suffix_magic(&packet));
        assert_eq!(
            packet.payload().len(),
            original_len + E2E_WIRE_OVERHEAD + StandardAeadTail::SIZE
        );
        // Sealing an already sealed packet is refused, never double-wrapped.
        assert_eq!(
            seal_packet(&initiator, &mut packet).unwrap_err(),
            E2eSealError::AlreadySealed
        );
        // The header len field is untouched (compressor semantics).
        assert_eq!(
            packet.peer_manager_header().unwrap().len.get() as usize,
            original_len
        );
        assert_eq!(
            packet.peer_manager_header().unwrap().flags & E2E_IMMUTABLE_FLAGS_MASK,
            flags_before & E2E_IMMUTABLE_FLAGS_MASK
        );

        stripped(&mut packet);
        let meta = try_open_with_session(&responder, &mut packet).unwrap();
        assert_eq!(meta.from_peer_id, 1);
        assert_eq!(meta.to_peer_id, 2);
        assert_eq!(meta.packet_type, PacketType::Data as u8);
        assert_eq!(meta.session_generation, 3);
        assert_eq!(
            meta.immutable_flags,
            flags_before & E2E_IMMUTABLE_FLAGS_MASK
        );
        assert_eq!(packet.payload(), b"hello e2e data");
        assert!(!packet.peer_manager_header().unwrap().is_encrypted());
    }

    #[test]
    fn relay_rewritten_outer_flags_do_not_break_inner_meta_check() {
        let root = [0x31u8; 32];
        let initiator = E2eSession::new_for_test(E2eRole::Initiator, root, 1);
        let responder = E2eSession::new_for_test(E2eRole::Responder, root, 1);
        let mut packet = sample(b"relayed payload");
        seal_packet(&initiator, &mut packet).unwrap();
        // Liveness probe / relay rewrite mutable bits and reserved byte.
        let hdr = packet.mut_peer_manager_header().unwrap();
        hdr.set_latency_first(!hdr.is_latency_first());
        hdr.set_liveness_probe(0x42);
        stripped(&mut packet);
        let meta = try_open_with_session(&responder, &mut packet).unwrap();
        assert_eq!(meta.packet_type, PacketType::Data as u8);
        assert_eq!(packet.payload(), b"relayed payload");
    }

    #[test]
    fn tampering_with_inner_meta_outer_immutable_flags_or_outer_ids_is_rejected() {
        let root = [0x55u8; 32];
        let initiator = E2eSession::new_for_test(E2eRole::Initiator, root, 1);

        // Ciphertext tamper (includes inner meta under AEAD).
        let responder = E2eSession::new_for_test(E2eRole::Responder, root, 1);
        let mut packet = sample(b"secret payload");
        seal_packet(&initiator, &mut packet).unwrap();
        stripped(&mut packet);
        let cipher_len = packet.payload().len();
        let offset = packet.payload_offset() + cipher_len - StandardAeadTail::SIZE - 1;
        packet.mut_inner()[offset] ^= 1;
        assert_eq!(
            try_open_with_session(&responder, &mut packet).unwrap_err(),
            E2eOpenError::AuthFail
        );

        // Outer immutable flag changed after sealing → inner meta mismatch.
        let mut packet = sample(b"secret payload");
        seal_packet(&initiator, &mut packet).unwrap();
        packet
            .mut_peer_manager_header()
            .unwrap()
            .set_no_proxy(false);
        stripped(&mut packet);
        assert_eq!(
            try_open_with_session(&responder, &mut packet).unwrap_err(),
            E2eOpenError::Mismatch
        );

        // Outer from/to changed after sealing → mismatch.
        let mut packet = sample(b"secret payload");
        seal_packet(&initiator, &mut packet).unwrap();
        packet.mut_peer_manager_header().unwrap().to_peer_id.set(99);
        stripped(&mut packet);
        assert_eq!(
            try_open_with_session(&responder, &mut packet).unwrap_err(),
            E2eOpenError::Mismatch
        );

        // Outer packet type changed → mismatch.
        let mut packet = sample(b"secret payload");
        seal_packet(&initiator, &mut packet).unwrap();
        packet.mut_peer_manager_header().unwrap().packet_type = PacketType::KcpSrc as u8;
        stripped(&mut packet);
        assert_eq!(
            try_open_with_session(&responder, &mut packet).unwrap_err(),
            E2eOpenError::Mismatch
        );
    }

    #[test]
    fn wrong_session_generation_or_wrong_key_is_rejected() {
        let root = [0x66u8; 32];
        let initiator = E2eSession::new_for_test(E2eRole::Initiator, root, 3);
        let other_key = E2eSession::new_for_test(E2eRole::Responder, [0x67u8; 32], 3);
        let same_key_new_gen = E2eSession::new_for_test(E2eRole::Responder, root, 4);

        let mut packet = sample(b"gen 3 payload");
        seal_packet(&initiator, &mut packet).unwrap();
        let mut other = packet.clone();
        stripped(&mut other);
        assert_eq!(
            try_open_with_session(&other_key, &mut other).unwrap_err(),
            E2eOpenError::AuthFail
        );

        let mut next = packet.clone();
        stripped(&mut next);
        assert_eq!(
            try_open_with_session(&same_key_new_gen, &mut next).unwrap_err(),
            E2eOpenError::Generation
        );
    }

    #[test]
    fn replay_of_identical_ciphertext_is_rejected() {
        let root = [0x88u8; 32];
        let initiator = E2eSession::new_for_test(E2eRole::Initiator, root, 1);
        let responder = E2eSession::new_for_test(E2eRole::Responder, root, 1);
        let mut first = sample(b"replay me");
        seal_packet(&initiator, &mut first).unwrap();
        let mut second = first.clone();
        stripped(&mut first);
        try_open_with_session(&responder, &mut first).unwrap();
        stripped(&mut second);
        assert_eq!(
            try_open_with_session(&responder, &mut second).unwrap_err(),
            E2eOpenError::Replay
        );
    }

    #[test]
    fn non_magic_and_unencrypted_packets_fail_format() {
        let root = [0x99u8; 32];
        let responder = E2eSession::new_for_test(E2eRole::Responder, root, 1);
        let mut plain = sample(b"no magic");
        assert!(!strip_suffix_magic(&mut plain));
        assert_eq!(
            try_open_with_session(&responder, &mut plain).unwrap_err(),
            E2eOpenError::Format
        );
        // Has magic but outer ENCRYPTED flag cleared (e.g. forged) → format.
        let mut forged = ZCPacket::new_with_payload(b"plain");
        forged.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        forged.mut_inner().extend_from_slice(&E2E_SUFFIX_MAGIC);
        assert!(strip_suffix_magic(&mut forged));
        assert_eq!(
            try_open_with_session(&responder, &mut forged).unwrap_err(),
            E2eOpenError::Format
        );
    }

    #[test]
    fn max_mtu_packet_fits_e2e_overhead() {
        let root = [0xaau8; 32];
        let initiator = E2eSession::new_for_test(E2eRole::Initiator, root, 1);
        let responder = E2eSession::new_for_test(E2eRole::Responder, root, 1);
        let payload = vec![0x5a; 1280];
        let mut packet = sample(&payload);
        seal_packet(&initiator, &mut packet).unwrap();
        assert_eq!(
            packet.payload().len(),
            payload.len() + E2E_WIRE_OVERHEAD + StandardAeadTail::SIZE
        );
        stripped(&mut packet);
        try_open_with_session(&responder, &mut packet).unwrap();
        assert_eq!(packet.payload(), payload.as_slice());
    }
}
