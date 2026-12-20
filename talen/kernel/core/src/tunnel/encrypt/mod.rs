use crate::{
    config::EncryptionAlgorithm,
    packet::{StandardAeadTail, ZCPacket},
};
use rand::Rng as _;
use std::{
    collections::hash_map::DefaultHasher,
    hash::Hasher,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

#[cfg(feature = "aes-gcm")]
#[cfg_attr(
    any(feature = "openssl-crypto", feature = "ring-crypto"),
    allow(dead_code)
)]
pub mod aes_gcm;
#[cfg(feature = "chacha20")]
#[cfg_attr(
    any(feature = "openssl-crypto", feature = "ring-crypto"),
    allow(dead_code)
)]
pub mod chacha20;
#[cfg(feature = "openssl-crypto")]
mod openssl;
#[cfg(all(feature = "ring-crypto", any(not(feature = "openssl-crypto"), test)))]
mod ring;
#[cfg(all(target_os = "wasi", feature = "wasi-crypto-offload"))]
mod wasi_host;

pub mod xor;

// The disabled backends keep the same error Interface as the AEAD backends.
#[allow(dead_code)]
#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("packet is too short. len: {0}")]
    PacketTooShort(usize),
    #[error("decryption failed")]
    DecryptionFailed,
    #[error("encryption failed")]
    EncryptionFailed,
    #[error("invalid encryption algorithm: {0}")]
    InvalidAlgorithm(String),
    #[error("encryption algorithm is unavailable in this build: {0}")]
    AlgorithmUnavailable(String),
}

/// Generates per-cipher-instance network-key nonces as
/// `effective_prefix(8B) || counter(4B)`.
///
/// A fresh random boot prefix is chosen when the cipher instance is created.
/// The effective prefix is `boot_prefix XOR generation`, where `generation`
/// lives in the high 32 bits of the same atomic word as the 32-bit counter.
/// One `fetch_add` advances both at once: when the counter reaches
/// `u32::MAX` it carries into the generation, rotating the effective prefix
/// and restarting at counter 0. That `u32::MAX` slot is never emitted, so a
/// long-lived process never reuses a nonce with the same key. The wire format
/// is unchanged: receivers only read the 12-byte nonce from
/// `StandardAeadTail`.
///
/// `generation` only changes the low 32 bits of the prefix, so every prefix
/// of one instance shares the high 32 bits of `boot_prefix`. This is still
/// collision-free within an instance, and the cross-instance / restart
/// collision probability (`G_a * G_b / 2^64`) matches re-randomizing the full
/// prefix on wrap; nonces travel in clear, so predictability is irrelevant.
pub(crate) struct NonceGenerator {
    boot_prefix: u64,
    /// `(generation << 32) | counter`; one `fetch_add` per packet.
    state: AtomicU64,
}

impl NonceGenerator {
    pub(crate) fn new() -> Self {
        Self::with_prefix(random_nonce_prefix())
    }

    fn with_prefix(prefix: [u8; 8]) -> Self {
        Self {
            boot_prefix: u64::from_be_bytes(prefix),
            state: AtomicU64::new(0),
        }
    }

    #[cfg(test)]
    fn with_prefix_and_counter(prefix: [u8; 8], counter: u32) -> Self {
        Self {
            boot_prefix: u64::from_be_bytes(prefix),
            state: AtomicU64::new(u64::from(counter)),
        }
    }

    pub(crate) fn next_nonce(&self) -> [u8; StandardAeadTail::NONCE_SIZE] {
        loop {
            let current = self.state.fetch_add(1, Ordering::Relaxed);
            if current == u64::MAX {
                panic!("nonce space exhausted");
            }
            let counter = current as u32;
            if counter == u32::MAX {
                // The `u32::MAX` counter value is never emitted. `fetch_add`
                // already carried the packed word into `(generation + 1, 0)`,
                // rotating the effective prefix; loop to claim counter 0.
                continue;
            }
            let generation = (current >> 32) as u32;
            let mut nonce = [0u8; StandardAeadTail::NONCE_SIZE];
            let prefix = self.boot_prefix ^ u64::from(generation);
            nonce[..8].copy_from_slice(&prefix.to_be_bytes());
            nonce[8..].copy_from_slice(&counter.to_be_bytes());
            return nonce;
        }
    }
}

fn random_nonce_prefix() -> [u8; 8] {
    let mut prefix = [0u8; 8];
    rand::rng().fill_bytes(&mut prefix);
    prefix
}

pub(crate) fn resolve_nonce(
    generator: &NonceGenerator,
    nonce: Option<&[u8]>,
) -> Result<[u8; StandardAeadTail::NONCE_SIZE], Error> {
    match nonce {
        Some(nonce) => <[u8; StandardAeadTail::NONCE_SIZE]>::try_from(nonce)
            .map_err(|_| Error::EncryptionFailed),
        None => Ok(generator.next_nonce()),
    }
}

pub trait Encryptor: Send + Sync + 'static {
    fn decrypt(&self, zc_packet: &mut ZCPacket) -> Result<(), Error>;
    fn encrypt(&self, zc_packet: &mut ZCPacket) -> Result<(), Error>;
    fn encrypt_with_nonce(
        &self,
        zc_packet: &mut ZCPacket,
        _nonce: Option<&[u8]>,
    ) -> Result<(), Error> {
        self.encrypt(zc_packet)
    }
}

pub struct NullCipher;

struct UnsupportedCipher {
    algorithm: String,
    unavailable: bool,
}

pub fn derive_key_128(secret: &str) -> [u8; 16] {
    let mut key = [0u8; 16];
    let mut hasher = DefaultHasher::new();
    hasher.write(secret.as_bytes());
    key[0..8].copy_from_slice(&hasher.finish().to_be_bytes());
    hasher.write(&key[0..8]);
    key[8..16].copy_from_slice(&hasher.finish().to_be_bytes());
    hasher.write(&key);
    key
}

pub fn derive_key_256(secret: &str) -> [u8; 32] {
    let mut key = [0u8; 32];
    let mut hasher = DefaultHasher::new();
    hasher.write(secret.as_bytes());
    hasher.write(b"easytier-256bit-key");
    for i in 0..4 {
        let chunk_start = i * 8;
        let chunk_end = chunk_start + 8;
        hasher.write(&key[0..chunk_start]);
        hasher.write(&[i as u8]);
        key[chunk_start..chunk_end].copy_from_slice(&hasher.finish().to_be_bytes());
    }
    key
}

impl Encryptor for NullCipher {
    fn decrypt(&self, zc_packet: &mut ZCPacket) -> Result<(), Error> {
        let pm_header = zc_packet.peer_manager_header().unwrap();
        if pm_header.is_encrypted() {
            Err(Error::DecryptionFailed)
        } else {
            Ok(())
        }
    }

    fn encrypt(&self, _zc_packet: &mut ZCPacket) -> Result<(), Error> {
        Ok(())
    }
}

impl UnsupportedCipher {
    fn error(&self) -> Error {
        if self.unavailable {
            Error::AlgorithmUnavailable(self.algorithm.clone())
        } else {
            Error::InvalidAlgorithm(self.algorithm.clone())
        }
    }
}

impl Encryptor for UnsupportedCipher {
    fn decrypt(&self, _zc_packet: &mut ZCPacket) -> Result<(), Error> {
        Err(self.error())
    }

    fn encrypt(&self, _zc_packet: &mut ZCPacket) -> Result<(), Error> {
        Err(self.error())
    }
}

fn invalid_encryptor(algorithm: &str) -> Arc<dyn Encryptor> {
    Arc::new(UnsupportedCipher {
        algorithm: algorithm.to_owned(),
        unavailable: false,
    })
}

#[allow(dead_code)] // Selected disabled backends call this in reduced profiles.
fn unavailable_encryptor(algorithm: &str) -> Arc<dyn Encryptor> {
    Arc::new(UnsupportedCipher {
        algorithm: algorithm.to_owned(),
        unavailable: true,
    })
}

pub(crate) fn algorithm_is_available(algorithm: EncryptionAlgorithm) -> bool {
    match algorithm {
        EncryptionAlgorithm::Xor => true,
        EncryptionAlgorithm::AesGcm | EncryptionAlgorithm::Aes256Gcm => cfg!(any(
            feature = "aes-gcm",
            feature = "openssl-crypto",
            feature = "ring-crypto"
        )),
        EncryptionAlgorithm::ChaCha20 => cfg!(any(
            feature = "chacha20",
            feature = "openssl-crypto",
            feature = "ring-crypto"
        )),
    }
}

fn is_aead_algorithm(algorithm: EncryptionAlgorithm) -> bool {
    matches!(
        algorithm,
        EncryptionAlgorithm::AesGcm
            | EncryptionAlgorithm::Aes256Gcm
            | EncryptionAlgorithm::ChaCha20
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AeadBackend {
    #[cfg(feature = "openssl-crypto")]
    OpenSsl,
    #[cfg(all(not(feature = "openssl-crypto"), feature = "ring-crypto"))]
    Ring,
    #[cfg(all(
        not(feature = "openssl-crypto"),
        not(feature = "ring-crypto"),
        any(feature = "aes-gcm", feature = "chacha20")
    ))]
    RustCrypto,
}

#[cfg(feature = "openssl-crypto")]
fn preferred_aead_backend(algorithm: EncryptionAlgorithm) -> Option<AeadBackend> {
    is_aead_algorithm(algorithm).then_some(AeadBackend::OpenSsl)
}

#[cfg(all(not(feature = "openssl-crypto"), feature = "ring-crypto"))]
fn preferred_aead_backend(algorithm: EncryptionAlgorithm) -> Option<AeadBackend> {
    is_aead_algorithm(algorithm).then_some(AeadBackend::Ring)
}

#[cfg(all(
    not(feature = "openssl-crypto"),
    not(feature = "ring-crypto"),
    any(feature = "aes-gcm", feature = "chacha20")
))]
fn preferred_aead_backend(algorithm: EncryptionAlgorithm) -> Option<AeadBackend> {
    (is_aead_algorithm(algorithm) && algorithm_is_available(algorithm))
        .then_some(AeadBackend::RustCrypto)
}

#[cfg(not(any(
    feature = "openssl-crypto",
    feature = "ring-crypto",
    feature = "aes-gcm",
    feature = "chacha20"
)))]
fn preferred_aead_backend(_algorithm: EncryptionAlgorithm) -> Option<AeadBackend> {
    None
}

#[allow(unreachable_patterns)]
fn create_aes_128(key: [u8; 16]) -> Arc<dyn Encryptor> {
    let fallback = match preferred_aead_backend(EncryptionAlgorithm::AesGcm) {
        #[cfg(feature = "openssl-crypto")]
        Some(AeadBackend::OpenSsl) => Arc::new(openssl::OpenSslCipher::new_aes128_gcm(key)),
        #[cfg(all(not(feature = "openssl-crypto"), feature = "ring-crypto"))]
        Some(AeadBackend::Ring) => Arc::new(ring::RingCipher::new_aes128_gcm(key)),
        #[cfg(all(
            not(feature = "openssl-crypto"),
            not(feature = "ring-crypto"),
            feature = "aes-gcm"
        ))]
        Some(AeadBackend::RustCrypto) => Arc::new(aes_gcm::AesGcmCipher::new_128(key)),
        _ => unavailable_encryptor("aes-gcm"),
    };
    maybe_offload_aead(EncryptionAlgorithm::AesGcm, &key, fallback)
}

#[allow(unreachable_patterns)]
fn create_aes_256(key: [u8; 32]) -> Arc<dyn Encryptor> {
    let fallback = match preferred_aead_backend(EncryptionAlgorithm::Aes256Gcm) {
        #[cfg(feature = "openssl-crypto")]
        Some(AeadBackend::OpenSsl) => Arc::new(openssl::OpenSslCipher::new_aes256_gcm(key)),
        #[cfg(all(not(feature = "openssl-crypto"), feature = "ring-crypto"))]
        Some(AeadBackend::Ring) => Arc::new(ring::RingCipher::new_aes256_gcm(key)),
        #[cfg(all(
            not(feature = "openssl-crypto"),
            not(feature = "ring-crypto"),
            feature = "aes-gcm"
        ))]
        Some(AeadBackend::RustCrypto) => Arc::new(aes_gcm::AesGcmCipher::new_256(key)),
        _ => unavailable_encryptor("aes-256-gcm"),
    };
    maybe_offload_aead(EncryptionAlgorithm::Aes256Gcm, &key, fallback)
}

#[allow(unreachable_patterns)]
fn create_chacha20(key: [u8; 32]) -> Arc<dyn Encryptor> {
    let fallback = match preferred_aead_backend(EncryptionAlgorithm::ChaCha20) {
        #[cfg(feature = "openssl-crypto")]
        Some(AeadBackend::OpenSsl) => Arc::new(openssl::OpenSslCipher::new_chacha20(key)),
        #[cfg(all(not(feature = "openssl-crypto"), feature = "ring-crypto"))]
        Some(AeadBackend::Ring) => Arc::new(ring::RingCipher::new_chacha20(key)),
        #[cfg(all(
            not(feature = "openssl-crypto"),
            not(feature = "ring-crypto"),
            feature = "chacha20"
        ))]
        Some(AeadBackend::RustCrypto) => Arc::new(chacha20::ChaCha20Cipher::new(key)),
        _ => unavailable_encryptor("chacha20"),
    };
    maybe_offload_aead(EncryptionAlgorithm::ChaCha20, &key, fallback)
}

#[cfg(all(target_os = "wasi", feature = "wasi-crypto-offload"))]
fn maybe_offload_aead(
    algorithm: EncryptionAlgorithm,
    key: &[u8],
    fallback: Arc<dyn Encryptor>,
) -> Arc<dyn Encryptor> {
    Arc::new(wasi_host::WasiHostAead::new(algorithm, key, fallback))
}

#[cfg(not(all(target_os = "wasi", feature = "wasi-crypto-offload")))]
fn maybe_offload_aead(
    _algorithm: EncryptionAlgorithm,
    _key: &[u8],
    fallback: Arc<dyn Encryptor>,
) -> Arc<dyn Encryptor> {
    fallback
}

pub(crate) fn validate_algorithm(algorithm: &str) -> Result<(), Error> {
    let parsed = algorithm
        .parse::<EncryptionAlgorithm>()
        .map_err(|_| Error::InvalidAlgorithm(algorithm.to_owned()))?;
    if algorithm_is_available(parsed) {
        Ok(())
    } else {
        Err(Error::AlgorithmUnavailable(parsed.to_string()))
    }
}

pub(super) fn effective_algorithm_uses_xor(algorithm: &str) -> bool {
    algorithm.parse() == Ok(EncryptionAlgorithm::Xor)
}

/// Create an encryptor based on the algorithm name.
///
/// Callers that accept user configuration validate it during construction.
/// Protocol paths remain infallible here and receive an encryptor that returns
/// an explicit error if a peer names an invalid or unavailable algorithm.
pub fn create_encryptor(
    algorithm: &str,
    key_128: [u8; 16],
    key_256: [u8; 32],
) -> Arc<dyn Encryptor> {
    let Ok(algorithm) = algorithm.parse::<EncryptionAlgorithm>() else {
        return invalid_encryptor(algorithm);
    };

    match algorithm {
        EncryptionAlgorithm::Xor => Arc::new(xor::XorCipher::new(&key_128)),
        EncryptionAlgorithm::AesGcm => create_aes_128(key_128),
        EncryptionAlgorithm::Aes256Gcm => create_aes_256(key_256),
        EncryptionAlgorithm::ChaCha20 => create_chacha20(key_256),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{StandardAeadTail, ZCPacket};

    fn assert_interoperable(left: &dyn Encryptor, right: &dyn Encryptor) {
        let plaintext = b"cross-backend compatibility";
        let nonce = [9; StandardAeadTail::NONCE_SIZE];
        let mut left_packet = ZCPacket::new_with_payload(plaintext);
        left_packet.fill_peer_manager_hdr(1, 2, 1);
        let mut right_packet = ZCPacket::new_with_payload(plaintext);
        right_packet.fill_peer_manager_hdr(1, 2, 1);

        left.encrypt_with_nonce(&mut left_packet, Some(&nonce))
            .unwrap();
        right
            .encrypt_with_nonce(&mut right_packet, Some(&nonce))
            .unwrap();
        assert_eq!(left_packet.payload(), right_packet.payload());

        left.decrypt(&mut right_packet).unwrap();
        right.decrypt(&mut left_packet).unwrap();
        assert_eq!(left_packet.payload(), plaintext);
        assert_eq!(right_packet.payload(), plaintext);
    }

    #[test]
    fn network_nonce_uses_boot_prefix_and_incrementing_counter() {
        let generator = NonceGenerator::with_prefix([0x11; 8]);
        let first = generator.next_nonce();
        let second = generator.next_nonce();

        assert_eq!(&first[..8], &[0x11; 8]);
        assert_eq!(&second[..8], &[0x11; 8]);
        assert_eq!(u32::from_be_bytes(first[8..].try_into().unwrap()), 0);
        assert_eq!(u32::from_be_bytes(second[8..].try_into().unwrap()), 1);
    }

    #[test]
    fn network_nonce_rotates_prefix_before_counter_wrap() {
        let generator = NonceGenerator::with_prefix_and_counter([0x22; 8], u32::MAX - 1);
        let last_old_prefix = generator.next_nonce();
        assert_eq!(&last_old_prefix[..8], &[0x22; 8]);
        assert_eq!(
            u32::from_be_bytes(last_old_prefix[8..].try_into().unwrap()),
            u32::MAX - 1
        );

        let after_wrap = generator.next_nonce();
        assert_eq!(u32::from_be_bytes(after_wrap[8..].try_into().unwrap()), 0);
        assert_ne!(&after_wrap[..8], &[0x22; 8]);
    }

    fn nonce_bytes(prefix: [u8; 8], counter: u32) -> [u8; StandardAeadTail::NONCE_SIZE] {
        let mut nonce = [0u8; StandardAeadTail::NONCE_SIZE];
        nonce[..8].copy_from_slice(&prefix);
        nonce[8..].copy_from_slice(&counter.to_be_bytes());
        nonce
    }

    #[test]
    fn network_nonce_rotation_is_unique_across_threads() {
        const THREADS: usize = 8;
        const PER_THREAD: usize = 64;
        const INITIAL_COUNTER: u32 = u32::MAX - 5;
        let generator = Arc::new(NonceGenerator::with_prefix_and_counter(
            [0x22; 8],
            INITIAL_COUNTER,
        ));
        let mut handles = Vec::new();
        for _ in 0..THREADS {
            let generator = generator.clone();
            handles.push(std::thread::spawn(move || {
                let mut nonces = Vec::with_capacity(PER_THREAD);
                for _ in 0..PER_THREAD {
                    nonces.push(generator.next_nonce());
                }
                nonces
            }));
        }
        let mut nonces: Vec<[u8; StandardAeadTail::NONCE_SIZE]> = Vec::new();
        for handle in handles {
            nonces.extend(handle.join().unwrap());
        }
        let total = THREADS * PER_THREAD;

        // Exact nonce set regardless of thread interleaving: counters up to
        // `u32::MAX - 1` under the boot prefix, then counter 0.. under the
        // rotated prefix (`0x22..22 XOR 1`).
        let old_prefix = [0x22; 8];
        let mut rotated_prefix = old_prefix;
        rotated_prefix[7] ^= 1;
        let mut expected = Vec::with_capacity(total);
        for counter in INITIAL_COUNTER..u32::MAX {
            expected.push(nonce_bytes(old_prefix, counter));
        }
        let rotated = total - expected.len();
        for counter in 0..rotated as u32 {
            expected.push(nonce_bytes(rotated_prefix, counter));
        }
        assert_eq!(expected.len(), total);

        nonces.sort_unstable();
        expected.sort_unstable();
        assert_eq!(nonces, expected);
    }

    #[test]
    fn network_nonce_exhaustion_panics_instead_of_reusing_nonces() {
        let generator = NonceGenerator::with_prefix([0x33; 8]);
        // Last emit of the last generation: `(u32::MAX, u32::MAX - 1)`.
        generator.state.store(
            (u64::from(u32::MAX) << 32) | u64::from(u32::MAX - 1),
            std::sync::atomic::Ordering::Relaxed,
        );
        let last = generator.next_nonce();
        assert_eq!(
            u32::from_be_bytes(last[8..].try_into().unwrap()),
            u32::MAX - 1
        );

        let panic =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| generator.next_nonce()))
                .expect_err("nonce exhaustion must panic instead of wrapping to zero");
        let message = panic
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
            .unwrap_or_default();
        assert!(message.contains("nonce space exhausted"), "{message}");
    }

    #[test]
    fn network_secret_key_derivation_is_stable() {
        assert_eq!(
            derive_key_128("secret"),
            [
                86, 90, 25, 219, 78, 240, 193, 33, 168, 172, 88, 14, 218, 248, 78, 166,
            ]
        );
        assert_eq!(
            derive_key_256("secret"),
            [
                199, 205, 248, 94, 194, 101, 97, 138, 79, 69, 167, 248, 140, 5, 165, 163, 192, 139,
                166, 217, 166, 152, 28, 230, 146, 109, 150, 196, 66, 242, 231, 140,
            ]
        );
    }

    #[test]
    fn effective_algorithm_only_reports_explicit_xor() {
        assert!(effective_algorithm_uses_xor("xor"));
        assert!(!effective_algorithm_uses_xor(""));
        assert!(!effective_algorithm_uses_xor("unsupported"));
        assert!(!effective_algorithm_uses_xor("aes-gcm"));
    }

    #[cfg(not(any(
        feature = "aes-gcm",
        feature = "openssl-crypto",
        feature = "ring-crypto"
    )))]
    #[test]
    fn unavailable_aes_is_known_but_rejected() {
        assert_eq!(
            validate_algorithm("aes-gcm").unwrap_err().to_string(),
            "encryption algorithm is unavailable in this build: aes-gcm"
        );
    }

    #[cfg(any(
        feature = "aes-gcm",
        feature = "openssl-crypto",
        feature = "ring-crypto"
    ))]
    #[test]
    fn compiled_aes_is_available() {
        validate_algorithm("aes-gcm").unwrap();
        validate_algorithm("aes-256-gcm").unwrap();
    }

    #[cfg(not(any(
        feature = "chacha20",
        feature = "openssl-crypto",
        feature = "ring-crypto"
    )))]
    #[test]
    fn unavailable_chacha20_is_known_but_rejected() {
        assert_eq!(
            validate_algorithm("chacha20-poly1305")
                .unwrap_err()
                .to_string(),
            "encryption algorithm is unavailable in this build: chacha20"
        );
    }

    #[cfg(any(
        feature = "chacha20",
        feature = "openssl-crypto",
        feature = "ring-crypto"
    ))]
    #[test]
    fn compiled_chacha20_is_available() {
        validate_algorithm("chacha20").unwrap();
    }

    #[test]
    fn accelerated_backends_take_precedence_over_rustcrypto() {
        #[cfg(feature = "openssl-crypto")]
        assert_eq!(
            preferred_aead_backend(EncryptionAlgorithm::AesGcm),
            Some(AeadBackend::OpenSsl)
        );

        #[cfg(all(not(feature = "openssl-crypto"), feature = "ring-crypto"))]
        assert_eq!(
            preferred_aead_backend(EncryptionAlgorithm::AesGcm),
            Some(AeadBackend::Ring)
        );

        #[cfg(all(
            not(feature = "openssl-crypto"),
            not(feature = "ring-crypto"),
            feature = "aes-gcm"
        ))]
        assert_eq!(
            preferred_aead_backend(EncryptionAlgorithm::AesGcm),
            Some(AeadBackend::RustCrypto)
        );
    }

    #[cfg(all(feature = "ring-crypto", feature = "aes-gcm"))]
    #[test]
    fn ring_and_rustcrypto_aes_are_interoperable() {
        assert_interoperable(
            &ring::RingCipher::new_aes128_gcm([1; 16]),
            &aes_gcm::AesGcmCipher::new_128([1; 16]),
        );
        assert_interoperable(
            &ring::RingCipher::new_aes256_gcm([2; 32]),
            &aes_gcm::AesGcmCipher::new_256([2; 32]),
        );
    }

    #[cfg(all(feature = "ring-crypto", feature = "chacha20"))]
    #[test]
    fn ring_and_rustcrypto_chacha20_are_interoperable() {
        assert_interoperable(
            &ring::RingCipher::new_chacha20([3; 32]),
            &chacha20::ChaCha20Cipher::new([3; 32]),
        );
    }

    #[cfg(all(feature = "openssl-crypto", feature = "aes-gcm"))]
    #[test]
    fn openssl_and_rustcrypto_aes_are_interoperable() {
        assert_interoperable(
            &openssl::OpenSslCipher::new_aes128_gcm([1; 16]),
            &aes_gcm::AesGcmCipher::new_128([1; 16]),
        );
        assert_interoperable(
            &openssl::OpenSslCipher::new_aes256_gcm([2; 32]),
            &aes_gcm::AesGcmCipher::new_256([2; 32]),
        );
    }

    #[cfg(all(feature = "openssl-crypto", feature = "chacha20"))]
    #[test]
    fn openssl_and_rustcrypto_chacha20_are_interoperable() {
        assert_interoperable(
            &openssl::OpenSslCipher::new_chacha20([3; 32]),
            &chacha20::ChaCha20Cipher::new([3; 32]),
        );
    }

    #[cfg(all(feature = "openssl-crypto", feature = "ring-crypto"))]
    #[test]
    fn openssl_and_ring_algorithms_are_interoperable() {
        assert_interoperable(
            &openssl::OpenSslCipher::new_aes128_gcm([1; 16]),
            &ring::RingCipher::new_aes128_gcm([1; 16]),
        );
        assert_interoperable(
            &openssl::OpenSslCipher::new_aes256_gcm([2; 32]),
            &ring::RingCipher::new_aes256_gcm([2; 32]),
        );
        assert_interoperable(
            &openssl::OpenSslCipher::new_chacha20([3; 32]),
            &ring::RingCipher::new_chacha20([3; 32]),
        );
    }

    #[test]
    fn invalid_algorithm_is_rejected() {
        assert_eq!(
            validate_algorithm("rot13").unwrap_err().to_string(),
            "invalid encryption algorithm: rot13"
        );
    }
}
