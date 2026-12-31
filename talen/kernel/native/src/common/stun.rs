//! Legacy STUN server defaults.
//!
//! The periodic external-STUN NAT classifier was removed in favor of in-band
//! public-address observation from same-network `mode = "reflector"` peers.
//! The CLI/config fields stay accepted for backward compatibility but default
//! to empty and have no effect.

pub fn default_udp_stun_servers() -> Vec<String> {
    Vec::new()
}

pub fn default_tcp_stun_servers() -> Vec<String> {
    Vec::new()
}

pub fn default_udp_v6_stun_servers() -> Vec<String> {
    Vec::new()
}
