//! End-to-end encryption policy (`[e2e]` TOML section).

use std::{str::FromStr, time::Duration};

use serde::{Deserialize, Serialize};

use crate::{config::EncryptionAlgorithm, tunnel::encrypt::algorithm_is_available};

/// Capability string advertised unconditionally in every handshake.
pub const E2E_FEATURE: &str = "talen-e2e-v1";

pub const E2E_ALGORITHM_AES_256_GCM: &str = "aes-256-gcm";
pub const E2E_ALGORITHM_AES_128_GCM: &str = "aes-128-gcm";

const DEFAULT_SESSION_MAX_LIFETIME_SEC: u64 = 3600;
const DEFAULT_REKEY_GRACE_SEC: u64 = 30;
const DEFAULT_COMPRESS_MIN_PAYLOAD_BYTES: usize = 256;
const DEFAULT_PENDING_QUEUE_MAX_PACKETS: usize = 16;
const DEFAULT_PENDING_QUEUE_MAX_BYTES: usize = 65536;
const DEFAULT_PENDING_QUEUE_TTL_MS: u64 = 2000;

/// AEAD algorithm vocabulary accepted by the E2E session layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum E2eAlgorithm {
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
    #[serde(rename = "aes-128-gcm")]
    Aes128Gcm,
}

impl E2eAlgorithm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aes256Gcm => E2E_ALGORITHM_AES_256_GCM,
            Self::Aes128Gcm => E2E_ALGORITHM_AES_128_GCM,
        }
    }

    /// Existing tunnel encryptor spelling for the same AEAD.
    pub const fn encryption_algorithm(self) -> EncryptionAlgorithm {
        match self {
            Self::Aes256Gcm => EncryptionAlgorithm::Aes256Gcm,
            Self::Aes128Gcm => EncryptionAlgorithm::AesGcm,
        }
    }

    pub fn is_available(self) -> bool {
        algorithm_is_available(self.encryption_algorithm())
    }
}

impl std::fmt::Display for E2eAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for E2eAlgorithm {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            E2E_ALGORITHM_AES_256_GCM => Ok(Self::Aes256Gcm),
            E2E_ALGORITHM_AES_128_GCM => Ok(Self::Aes128Gcm),
            other => Err(format!("unknown e2e algorithm: {other}")),
        }
    }
}

/// `[e2e]` configuration section. Absence of the section means defaults
/// (`require = false`, i.e. E2E disabled).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct E2eConfig {
    pub require: bool,
    pub algorithms: Vec<E2eAlgorithm>,
    pub session_max_lifetime_sec: u64,
    pub rekey_grace_sec: u64,
    pub compress_min_payload_bytes: usize,
    pub pending_queue_max_packets: usize,
    pub pending_queue_max_bytes: usize,
    pub pending_queue_ttl_ms: u64,
}

impl Default for E2eConfig {
    fn default() -> Self {
        Self {
            require: false,
            algorithms: vec![E2eAlgorithm::Aes256Gcm, E2eAlgorithm::Aes128Gcm],
            session_max_lifetime_sec: DEFAULT_SESSION_MAX_LIFETIME_SEC,
            rekey_grace_sec: DEFAULT_REKEY_GRACE_SEC,
            compress_min_payload_bytes: DEFAULT_COMPRESS_MIN_PAYLOAD_BYTES,
            pending_queue_max_packets: DEFAULT_PENDING_QUEUE_MAX_PACKETS,
            pending_queue_max_bytes: DEFAULT_PENDING_QUEUE_MAX_BYTES,
            pending_queue_ttl_ms: DEFAULT_PENDING_QUEUE_TTL_MS,
        }
    }
}

/// Scalar policy fields of [`E2eConfig`] without the algorithm list.
///
/// `Copy` and free of heap allocations: the data path and the periodic sync
/// loop read it on every packet/tick, while `e2e_config()` clones the
/// algorithm list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct E2eHotConfig {
    pub require: bool,
    pub session_max_lifetime_sec: u64,
    pub rekey_grace_sec: u64,
    pub compress_min_payload_bytes: usize,
    pub pending_queue_max_packets: usize,
    pub pending_queue_max_bytes: usize,
    pub pending_queue_ttl_ms: u64,
}

impl E2eHotConfig {
    pub fn from_config(config: &E2eConfig) -> Self {
        Self {
            require: config.require,
            session_max_lifetime_sec: config.session_max_lifetime_sec,
            rekey_grace_sec: config.rekey_grace_sec,
            compress_min_payload_bytes: config.compress_min_payload_bytes,
            pending_queue_max_packets: config.pending_queue_max_packets,
            pending_queue_max_bytes: config.pending_queue_max_bytes,
            pending_queue_ttl_ms: config.pending_queue_ttl_ms,
        }
    }

    /// Age at which an installed session starts pre-negotiating its successor
    /// (remaining 10% of the lifetime, capped at 5 minutes).
    pub fn rekey_deadline_after_install(&self) -> Duration {
        let lifetime = Duration::from_secs(self.session_max_lifetime_sec.max(1));
        let pre_negotiate = (lifetime / 10).min(Duration::from_secs(300));
        lifetime.saturating_sub(pre_negotiate)
    }
}

impl From<&E2eConfig> for E2eHotConfig {
    fn from(config: &E2eConfig) -> Self {
        Self::from_config(config)
    }
}

impl E2eConfig {
    /// Validates the algorithm list independently of the declaration switch.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.algorithms.is_empty(),
            "[e2e] algorithms must not be empty"
        );
        for algorithm in &self.algorithms {
            anyhow::ensure!(
                algorithm.is_available(),
                "[e2e] algorithm {algorithm} is not available in this build"
            );
        }
        Ok(())
    }

    /// Validates the configuration against the network identity and build.
    ///
    /// `require = true` additionally demands a non-empty `network_secret` (the
    /// negotiation proof key) and `aes-256-gcm` backend support.
    pub fn validate_for_network(&self, network_secret: Option<&str>) -> anyhow::Result<()> {
        self.validate()?;
        if self.require {
            anyhow::ensure!(
                network_secret.is_some_and(|secret| !secret.is_empty()),
                "[e2e] require = true requires a non-empty network_secret"
            );
            anyhow::ensure!(
                E2eAlgorithm::Aes256Gcm.is_available(),
                "[e2e] require = true requires aes-256-gcm support in this build"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_disables_e2e_and_matches_documented_values() {
        let config = E2eConfig::default();
        assert!(!config.require);
        assert_eq!(
            config.algorithms,
            vec![E2eAlgorithm::Aes256Gcm, E2eAlgorithm::Aes128Gcm]
        );
        assert_eq!(config.session_max_lifetime_sec, 3600);
        assert_eq!(config.rekey_grace_sec, 30);
        assert_eq!(config.compress_min_payload_bytes, 256);
        assert_eq!(config.pending_queue_max_packets, 16);
        assert_eq!(config.pending_queue_max_bytes, 65536);
        assert_eq!(config.pending_queue_ttl_ms, 2000);
        config.validate().unwrap();
    }

    #[test]
    fn algorithm_names_round_trip_and_reject_unknown() {
        for (name, algorithm) in [
            ("aes-256-gcm", E2eAlgorithm::Aes256Gcm),
            ("aes-128-gcm", E2eAlgorithm::Aes128Gcm),
        ] {
            assert_eq!(name.parse::<E2eAlgorithm>(), Ok(algorithm));
            assert_eq!(algorithm.to_string(), name);
            assert_eq!(
                serde_json::to_string(&algorithm).unwrap(),
                format!("\"{name}\"")
            );
        }
        assert!("chacha20".parse::<E2eAlgorithm>().is_err());
        assert!("xor".parse::<E2eAlgorithm>().is_err());
        assert!("AES-256-GCM".parse::<E2eAlgorithm>().is_err());
    }

    #[test]
    fn missing_fields_fall_back_to_defaults_and_unknown_rejected() {
        let parsed: E2eConfig = toml::from_str("require = true").unwrap();
        assert!(parsed.require);
        assert_eq!(parsed.algorithms, E2eConfig::default().algorithms);
        assert_eq!(parsed.session_max_lifetime_sec, 3600);
        assert!(toml::from_str::<E2eConfig>("unknown_key = 1").is_err());
    }

    #[test]
    fn algorithm_list_must_be_non_empty() {
        let config = E2eConfig {
            algorithms: Vec::new(),
            ..Default::default()
        };
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("algorithms must not be empty"), "{error}");
    }

    #[test]
    fn require_needs_non_empty_network_secret() {
        let config = E2eConfig {
            require: true,
            ..Default::default()
        };
        assert!(config.validate_for_network(Some("secret")).is_ok());
        for secret in [None, Some("")] {
            let error = config.validate_for_network(secret).unwrap_err().to_string();
            assert!(error.contains("network_secret"), "{error}");
        }
        let disabled = E2eConfig::default();
        assert!(disabled.validate_for_network(None).is_ok());
        assert!(disabled.validate_for_network(Some("")).is_ok());
    }
}
