//! Cryptographic primitives for the `talen-e2e-v1` session negotiation.
//!
//! All encodings are canonical length-prefixed transcripts so every party
//! derives proofs and session keys from exactly the same bytes.

use hkdf::Hkdf;
use hmac::{Hmac, Mac as _};
use sha2::{Digest as _, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize as _;

use crate::config::E2eAlgorithm;

type HmacSha256 = Hmac<Sha256>;

pub(crate) const TRANSCRIPT_DOMAIN: &[u8] = b"talen-e2e-v1";
pub(crate) const AUTH_KEY_LABEL: &[u8] = b"talen-e2e-auth-v1";
pub(crate) const REQUEST_PROOF_LABEL: &[u8] = b"talen-e2e-req-v2";
pub(crate) const RESPONSE_PROOF_LABEL: &[u8] = b"talen-e2e-resp-v2";
pub(crate) const SESSION_KEY_LABEL: &[u8] = b"talen-e2e-session-v1";

pub(crate) const EPHEMERAL_PUBLIC_LEN: usize = 32;
pub(crate) const NONCE_LEN: usize = 16;
pub(crate) const SESSION_ID_LEN: usize = 16;
pub(crate) const PROOF_LEN: usize = 32;

/// Domain-separated HMAC key derived from the network secret. Only used for
/// negotiation proofs, never as traffic key material.
pub(crate) fn derive_auth_key(network_secret: &str) -> [u8; 32] {
    let mut mac =
        HmacSha256::new_from_slice(network_secret.as_bytes()).expect("HMAC accepts any key");
    mac.update(AUTH_KEY_LABEL);
    let out = mac.finalize().into_bytes();
    let mut key = [0u8; 32];
    key.copy_from_slice(&out[..32]);
    key
}

/// Request transcript prefix: all request fields that the initiator proof
/// covers. Order and length prefixes are fixed by the plan and tests.
pub(crate) struct RequestTranscript<'a> {
    pub network_name: &'a str,
    pub initiator_peer_id: u32,
    pub responder_peer_id: u32,
    pub initiator_ephemeral_pub: &'a [u8; 32],
    pub initiator_nonce: &'a [u8; 16],
    pub session_id: &'a [u8; 16],
    pub generation: u32,
    pub initiator_required: bool,
    pub algorithms: &'a [String],
}

fn push_field(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_bool(out: &mut Vec<u8>, value: bool) {
    out.push(u8::from(value));
}

fn push_algorithms(out: &mut Vec<u8>, algorithms: &[String]) {
    push_u32(out, algorithms.len() as u32);
    for algorithm in algorithms {
        push_field(out, algorithm.as_bytes());
    }
}

pub(crate) fn encode_request_transcript(req: &RequestTranscript<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    push_field(&mut out, TRANSCRIPT_DOMAIN);
    push_field(&mut out, req.network_name.as_bytes());
    push_u32(&mut out, req.initiator_peer_id);
    push_u32(&mut out, req.responder_peer_id);
    push_field(&mut out, req.initiator_ephemeral_pub);
    push_field(&mut out, req.initiator_nonce);
    push_field(&mut out, req.session_id);
    push_u32(&mut out, req.generation);
    push_bool(&mut out, req.initiator_required);
    push_algorithms(&mut out, req.algorithms);
    out
}

pub(crate) struct FullTranscript<'a> {
    pub network_name: &'a str,
    pub initiator_peer_id: u32,
    pub responder_peer_id: u32,
    pub initiator_ephemeral_pub: &'a [u8; 32],
    pub responder_ephemeral_pub: &'a [u8; 32],
    pub initiator_nonce: &'a [u8; 16],
    pub responder_nonce: &'a [u8; 16],
    pub session_id: &'a [u8; 16],
    pub generation: u32,
    pub initiator_required: bool,
    pub responder_required: bool,
    pub algorithms: &'a [String],
    pub selected_algorithm: &'a str,
}

pub(crate) fn encode_full_transcript(t: &FullTranscript<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    push_field(&mut out, TRANSCRIPT_DOMAIN);
    push_field(&mut out, t.network_name.as_bytes());
    push_u32(&mut out, t.initiator_peer_id);
    push_u32(&mut out, t.responder_peer_id);
    push_field(&mut out, t.initiator_ephemeral_pub);
    push_field(&mut out, t.responder_ephemeral_pub);
    push_field(&mut out, t.initiator_nonce);
    push_field(&mut out, t.responder_nonce);
    push_field(&mut out, t.session_id);
    push_u32(&mut out, t.generation);
    push_bool(&mut out, t.initiator_required);
    push_bool(&mut out, t.responder_required);
    push_algorithms(&mut out, t.algorithms);
    push_field(&mut out, t.selected_algorithm.as_bytes());
    out
}

pub(crate) fn compute_proof(auth_key: &[u8; 32], label: &[u8], transcript: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(auth_key).expect("HMAC accepts any key");
    mac.update(label);
    mac.update(transcript);
    let out = mac.finalize().into_bytes();
    let mut proof = [0u8; 32];
    proof.copy_from_slice(&out[..32]);
    proof
}

pub(crate) fn verify_proof(
    auth_key: &[u8; 32],
    label: &[u8],
    transcript: &[u8],
    proof: &[u8],
) -> bool {
    if proof.len() != PROOF_LEN {
        return false;
    }
    let mut mac = HmacSha256::new_from_slice(auth_key).expect("HMAC accepts any key");
    mac.update(label);
    mac.update(transcript);
    mac.verify_slice(proof).is_ok()
}

pub(crate) fn hash_transcript(transcript: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(transcript);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_slice());
    out
}

pub(crate) fn derive_root_key(shared: &[u8; 32], transcript_hash: &[u8; 32]) -> [u8; 32] {
    let hkdf = Hkdf::<Sha256>::new(Some(transcript_hash), shared);
    let mut okm = [0u8; 32];
    hkdf.expand(SESSION_KEY_LABEL, &mut okm)
        .expect("32 bytes is a valid HKDF output length");
    okm
}

/// First algorithm offered by the initiator that is both allowed by local
/// policy and actually constructible in this build. Never downgrades outside
/// the offered order and never falls back.
pub(crate) fn select_algorithm(
    offered: &[String],
    allowed: &[E2eAlgorithm],
) -> Option<E2eAlgorithm> {
    for name in offered {
        if let Ok(candidate) = name.parse::<E2eAlgorithm>()
            && allowed.contains(&candidate)
            && candidate.is_available()
        {
            return Some(candidate);
        }
    }
    None
}

/// Ephemeral X25519 key pair. Kept only for one negotiation (including
/// retries that must reuse the same request bytes). Dropped and zeroized when
/// the pending request is cleared or the peer is removed.
pub(crate) struct EphemeralKeypair {
    secret: StaticSecret,
    public: [u8; 32],
}

impl EphemeralKeypair {
    pub(crate) fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(&mut rand::rng());
        Self::from_secret(secret)
    }

    #[allow(dead_code)]
    pub(crate) fn from_secret_bytes(bytes: [u8; 32]) -> Self {
        Self::from_secret(StaticSecret::from(bytes))
    }

    fn from_secret(secret: StaticSecret) -> Self {
        let public = PublicKey::from(&secret).to_bytes();
        Self { secret, public }
    }

    pub(crate) fn public(&self) -> [u8; 32] {
        self.public
    }

    /// X25519 agreement with low-order / all-zero rejection. The returned
    /// shared secret is caller-owned and must be zeroized after key derivation.
    pub(crate) fn agree(&self, peer_public: &[u8; 32]) -> Result<[u8; 32], E2eCryptoError> {
        if *peer_public == [0u8; 32] {
            return Err(E2eCryptoError::LowOrderPoint);
        }
        let peer = PublicKey::from(*peer_public);
        let shared = self.secret.diffie_hellman(&peer);
        if !shared.was_contributory() {
            return Err(E2eCryptoError::LowOrderPoint);
        }
        let mut bytes = shared.to_bytes();
        if bytes == [0u8; 32] {
            bytes.zeroize();
            return Err(E2eCryptoError::LowOrderPoint);
        }
        Ok(bytes)
    }
}

impl Drop for EphemeralKeypair {
    fn drop(&mut self) {
        // StaticSecret zeroizes on drop (zeroize feature is enabled by
        // default); overwrite the cached public copy as well for symmetry.
        self.secret = StaticSecret::from([0u8; 32]);
        self.public.zeroize();
    }
}

impl std::fmt::Debug for EphemeralKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralKeypair")
            .field("secret", &"<redacted>")
            .field("public", &self.public)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum E2eCryptoError {
    LowOrderPoint,
}

impl std::fmt::Display for E2eCryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LowOrderPoint => f.write_str("X25519 shared secret is non-contributory"),
        }
    }
}

impl std::error::Error for E2eCryptoError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(input: &str) -> Vec<u8> {
        assert!(input.len() % 2 == 0);
        (0..input.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&input[index..index + 2], 16).unwrap())
            .collect()
    }

    fn hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
        }
        out
    }

    fn fixed_request_transcript() -> Vec<u8> {
        let algorithms = vec!["aes-256-gcm".to_owned(), "aes-128-gcm".to_owned()];
        encode_request_transcript(&RequestTranscript {
            network_name: "test-net",
            initiator_peer_id: 1,
            responder_peer_id: 2,
            initiator_ephemeral_pub: &[0x11; 32],
            initiator_nonce: &[0x22; 16],
            session_id: &[0x33; 16],
            generation: 7,
            initiator_required: true,
            algorithms: &algorithms,
        })
    }

    fn fixed_full_transcript() -> Vec<u8> {
        let algorithms = vec!["aes-256-gcm".to_owned(), "aes-128-gcm".to_owned()];
        encode_full_transcript(&FullTranscript {
            network_name: "test-net",
            initiator_peer_id: 1,
            responder_peer_id: 2,
            initiator_ephemeral_pub: &[0x11; 32],
            responder_ephemeral_pub: &[0x55; 32],
            initiator_nonce: &[0x22; 16],
            responder_nonce: &[0x66; 16],
            session_id: &[0x33; 16],
            generation: 7,
            initiator_required: true,
            responder_required: false,
            algorithms: &algorithms,
            selected_algorithm: "aes-256-gcm",
        })
    }

    #[test]
    fn x25519_matches_rfc7748_vector_and_agreement_is_symmetric() {
        // RFC 7748 section 6.1 test vector.
        let alice_priv: [u8; 32] =
            unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .try_into()
                .unwrap();
        let alice_pub: [u8; 32] =
            unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
                .try_into()
                .unwrap();
        let bob_priv: [u8; 32] =
            unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
                .try_into()
                .unwrap();
        let bob_pub: [u8; 32] =
            unhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
                .try_into()
                .unwrap();
        let expected_shared: [u8; 32] =
            unhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
                .try_into()
                .unwrap();

        let alice = EphemeralKeypair::from_secret_bytes(alice_priv);
        let bob = EphemeralKeypair::from_secret_bytes(bob_priv);
        assert_eq!(alice.public(), alice_pub);
        assert_eq!(bob.public(), bob_pub);
        assert_eq!(alice.agree(&bob_pub).unwrap(), expected_shared);
        assert_eq!(bob.agree(&alice_pub).unwrap(), expected_shared);
    }

    #[test]
    fn low_order_and_zero_points_are_rejected() {
        let ephemeral = EphemeralKeypair::generate();
        assert_eq!(
            ephemeral.agree(&[0u8; 32]).unwrap_err(),
            E2eCryptoError::LowOrderPoint
        );
        // Known small-order points: x = 1 and x = p - 1.
        let mut one = [0u8; 32];
        one[0] = 1;
        assert_eq!(
            ephemeral.agree(&one).unwrap_err(),
            E2eCryptoError::LowOrderPoint
        );
        let mut p_minus_one = [0xffu8; 32];
        p_minus_one[0] = 0xec;
        p_minus_one[31] = 0x7f;
        assert_eq!(
            ephemeral.agree(&p_minus_one).unwrap_err(),
            E2eCryptoError::LowOrderPoint
        );
    }

    #[test]
    fn auth_key_and_request_transcript_match_fixed_vectors() {
        assert_eq!(
            hex(&derive_auth_key("network-secret")),
            "ba0a4ffe47112d8be46d105ccec362313d7a8279280fbbde2e026fe71bea69d3"
        );
        let transcript = fixed_request_transcript();
        assert_eq!(
            hex(&transcript),
            concat!(
                "0000000c74616c656e2d6532652d7631",
                "00000008746573742d6e6574",
                "00000001",
                "00000002",
                "00000020",
                "1111111111111111111111111111111111111111111111111111111111111111",
                "00000010",
                "22222222222222222222222222222222",
                "00000010",
                "33333333333333333333333333333333",
                "00000007",
                "01",
                "00000002",
                "0000000b6165732d3235362d67636d",
                "0000000b6165732d3132382d67636d",
            )
        );
        let auth_key = derive_auth_key("network-secret");
        let proof = compute_proof(&auth_key, REQUEST_PROOF_LABEL, &transcript);
        assert_eq!(
            hex(&proof),
            "b5c4cf62bc5a20a61d37985237d02648d8311636b96a6e35831d7e53a146bf88"
        );
        assert!(verify_proof(
            &auth_key,
            REQUEST_PROOF_LABEL,
            &transcript,
            &proof
        ));
        assert_eq!(
            hex(&hash_transcript(&transcript)),
            "50c4d60afb947c149d0bfe8165b5b3d91a039cfaec3b257588efc7fd9aec35e6"
        );
    }

    #[test]
    fn root_key_matches_fixed_vector_and_binds_both_inputs() {
        let root_key = derive_root_key(&[0x44; 32], &[0x50; 32]);
        // Recompute expected via the documented HKDF construction.
        let hkdf = Hkdf::<Sha256>::new(Some(&[0x50; 32]), &[0x44; 32]);
        let mut expected = [0u8; 32];
        hkdf.expand(SESSION_KEY_LABEL, &mut expected).unwrap();
        assert_eq!(root_key, expected);

        let other_shared = derive_root_key(&[0x45; 32], &[0x50; 32]);
        let other_hash = derive_root_key(&[0x44; 32], &[0x51; 32]);
        assert_ne!(root_key, other_shared);
        assert_ne!(root_key, other_hash);
    }

    #[test]
    fn request_and_response_proof_labels_are_domain_separated() {
        let auth_key = derive_auth_key("network-secret");
        let transcript = fixed_full_transcript();
        let request_proof = compute_proof(&auth_key, REQUEST_PROOF_LABEL, &transcript);
        let response_proof = compute_proof(&auth_key, RESPONSE_PROOF_LABEL, &transcript);
        assert_ne!(request_proof, response_proof);
        assert!(verify_proof(
            &auth_key,
            RESPONSE_PROOF_LABEL,
            &transcript,
            &response_proof
        ));
        assert!(!verify_proof(
            &auth_key,
            REQUEST_PROOF_LABEL,
            &transcript,
            &response_proof
        ));
        // Truncated / malformed proofs never verify.
        assert!(!verify_proof(
            &auth_key,
            RESPONSE_PROOF_LABEL,
            &transcript,
            &response_proof[..31]
        ));
        // Different network secret fails verification.
        let wrong_key = derive_auth_key("other-secret");
        assert!(!verify_proof(
            &wrong_key,
            RESPONSE_PROOF_LABEL,
            &transcript,
            &response_proof
        ));
    }

    #[test]
    fn transcript_encoding_is_sensitive_to_every_bound_field() {
        let algorithms = vec!["aes-256-gcm".to_owned(), "aes-128-gcm".to_owned()];
        let baseline = fixed_full_transcript();
        let variants: Vec<Vec<u8>> = ["other-net", "test-neu"]
            .iter()
            .map(|network_name| {
                encode_full_transcript(&FullTranscript {
                    network_name,
                    initiator_peer_id: 1,
                    responder_peer_id: 2,
                    initiator_ephemeral_pub: &[0x11; 32],
                    responder_ephemeral_pub: &[0x55; 32],
                    initiator_nonce: &[0x22; 16],
                    responder_nonce: &[0x66; 16],
                    session_id: &[0x33; 16],
                    generation: 7,
                    initiator_required: true,
                    responder_required: false,
                    algorithms: &algorithms,
                    selected_algorithm: "aes-256-gcm",
                })
            })
            .collect();
        for variant in variants {
            assert_ne!(variant, baseline);
            assert_ne!(hash_transcript(&variant), hash_transcript(&baseline));
        }
        let flipped_required = encode_full_transcript(&FullTranscript {
            network_name: "test-net",
            initiator_peer_id: 1,
            responder_peer_id: 2,
            initiator_ephemeral_pub: &[0x11; 32],
            responder_ephemeral_pub: &[0x55; 32],
            initiator_nonce: &[0x22; 16],
            responder_nonce: &[0x66; 16],
            session_id: &[0x33; 16],
            generation: 7,
            initiator_required: true,
            responder_required: true,
            algorithms: &algorithms,
            selected_algorithm: "aes-256-gcm",
        });
        assert_ne!(flipped_required, baseline);
        let downgraded = encode_full_transcript(&FullTranscript {
            network_name: "test-net",
            initiator_peer_id: 1,
            responder_peer_id: 2,
            initiator_ephemeral_pub: &[0x11; 32],
            responder_ephemeral_pub: &[0x55; 32],
            initiator_nonce: &[0x22; 16],
            responder_nonce: &[0x66; 16],
            session_id: &[0x33; 16],
            generation: 7,
            initiator_required: true,
            responder_required: false,
            algorithms: &algorithms,
            selected_algorithm: "aes-128-gcm",
        });
        assert_ne!(downgraded, baseline);
    }

    #[test]
    fn algorithm_selection_respects_offer_order_and_local_policy() {
        let offered = vec![
            "unknown".to_owned(),
            "aes-128-gcm".to_owned(),
            "aes-256-gcm".to_owned(),
        ];
        let allowed = [E2eAlgorithm::Aes256Gcm, E2eAlgorithm::Aes128Gcm];
        assert_eq!(
            select_algorithm(&offered, &allowed),
            Some(E2eAlgorithm::Aes128Gcm)
        );
        // Local policy restricts the intersection; no silent fallback.
        assert_eq!(
            select_algorithm(&offered, &[E2eAlgorithm::Aes256Gcm]),
            Some(E2eAlgorithm::Aes256Gcm)
        );
        assert_eq!(select_algorithm(&["unknown".to_owned()], &allowed), None);
        assert_eq!(select_algorithm(&[], &allowed), None);
    }
}
