//! P2P / direct-connect policy model (`[p2p]` TOML section).
//!
//! One explicit role (`mode`) + up to two direct methods (`udp_method` /
//! `tcp_method`) + three behaviour switches. Legacy `[flags]` p2p fields are
//! mapped into the same model only when no `[p2p]` section exists.

use std::fmt;
use std::str::FromStr;

use anyhow::{anyhow, bail};
use serde::{Deserialize, Serialize};
use talen_proto::common::{Flags, FlagsPatch};

/// Role of this node in P2P direct connectivity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum P2pMode {
    /// Default: no direct attempts, no reflection service.
    #[default]
    Off,
    /// Initiate and accept direct connections (by the enabled methods).
    Direct,
    /// Provide the in-band reflection service to same-network members.
    Reflector,
    /// Both [`P2pMode::Direct`] and [`P2pMode::Reflector`].
    Both,
}

impl P2pMode {
    pub const ALL: [P2pMode; 4] = [
        P2pMode::Off,
        P2pMode::Direct,
        P2pMode::Reflector,
        P2pMode::Both,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Direct => "direct",
            Self::Reflector => "reflector",
            Self::Both => "both",
        }
    }

    /// Whether this node participates in direct connections (as initiator or
    /// responder).
    pub fn allows_direct(self) -> bool {
        matches!(self, Self::Direct | Self::Both)
    }

    /// Whether this node serves the in-band observation service.
    pub fn serves_reflector(self) -> bool {
        matches!(self, Self::Reflector | Self::Both)
    }
}

impl fmt::Display for P2pMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for P2pMode {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "off" => Ok(Self::Off),
            "direct" => Ok(Self::Direct),
            "reflector" => Ok(Self::Reflector),
            "both" => Ok(Self::Both),
            other => Err(anyhow!(
                "invalid p2p mode `{other}`; expected one of \"off\", \"direct\", \"reflector\", \"both\""
            )),
        }
    }
}

/// Raw `[p2p]` TOML section. Fields are `Option` so explicit values can be
/// told apart from defaults during validation and serialization.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct P2pConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<P2pMode>,
    /// Accept inbound hole-punch requests without initiating any direct
    /// attempts. Only meaningful with `mode = "off"/"reflector"`; methods
    /// select which protocols are accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passive: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_method: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_method: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preconnect: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_port_mapping: Option<bool>,
    /// Optional HTTP(S) endpoints queried by a reflector to obtain its own
    /// public IPv4 as a low-priority hint (only valid with mode reflector/both).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reflector_public_ip_urls: Option<Vec<String>>,
}

impl P2pConfig {
    /// Canonical form for `dump()` / config export: only fields that deviate
    /// from their default (or are meaningful for the chosen mode) are kept.
    pub fn normalized_for_dump(&self) -> Self {
        let accepts_direct =
            self.mode.map(P2pMode::allows_direct).unwrap_or(false) || self.passive.unwrap_or(false);
        let mut out = Self {
            mode: self.mode,
            passive: (self.passive == Some(true)).then_some(true),
            ..Self::default()
        };
        if accepts_direct {
            if self.udp_method == Some(false) {
                out.udp_method = Some(false);
            }
            if self.tcp_method == Some(true) {
                out.tcp_method = Some(true);
            }
        }
        if self.preconnect == Some(true) {
            out.preconnect = Some(true);
        }
        if self.fallback == Some(false) {
            out.fallback = Some(false);
        }
        if self.udp_port_mapping == Some(false) {
            out.udp_port_mapping = Some(false);
        }
        if self.mode.map(P2pMode::serves_reflector).unwrap_or(false) {
            out.reflector_public_ip_urls = self.reflector_public_ip_urls.clone();
        }
        out
    }
}

/// Effective P2P policy (all values are resolved; defaults filled in).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct P2pPolicy {
    pub mode: P2pMode,
    /// Accept inbound direct/punch requests without initiating any local
    /// attempts. Valid only when `mode` does not allow direct.
    pub passive: bool,
    /// Effective value; always `false` when the node neither allows direct nor
    /// is passive.
    pub udp_method: bool,
    /// Effective value; always `false` when the node neither allows direct nor
    /// is passive.
    pub tcp_method: bool,
    /// `true` = proactively punch for all eligible peers in the background;
    /// `false` (default) = only for peers this node recently sent data to.
    pub preconnect: bool,
    /// `true` (default) = fall back to relay when no direct path is available;
    /// `false` = drop instead of relaying.
    pub fallback: bool,
    /// Whether the node may ask its local gateway for a UDP port mapping.
    pub udp_port_mapping: bool,
    /// `true` when this node serves the reflector role and has at least one
    /// `udp://` listener, so it can observe UDP candidate ports
    /// (`inband_reflector` bit).
    pub udp_reflector: bool,
    /// `true` when this node serves the reflector role and has at least one
    /// `tcp://` listener, so it can observe TCP candidate ports
    /// (`ReflectProbeRequest.observe_tcp` / `inband_tcp_reflector` bit).
    pub tcp_reflector: bool,
}

impl Default for P2pPolicy {
    fn default() -> Self {
        Self {
            mode: P2pMode::Off,
            passive: false,
            udp_method: false,
            tcp_method: false,
            preconnect: false,
            fallback: true,
            udp_port_mapping: true,
            udp_reflector: false,
            tcp_reflector: false,
        }
    }
}

impl P2pPolicy {
    /// Whether this node initiates direct connections (`mode` allows direct
    /// and the node is not passive).
    pub fn initiates_direct(&self) -> bool {
        self.mode.allows_direct() && !self.passive
    }

    /// Whether this node participates in direct connections at all (actively
    /// or passively).
    pub fn accepts_direct(&self) -> bool {
        self.mode.allows_direct() || self.passive
    }

    /// Whether this node accepts inbound UDP direct punch requests.
    pub fn accepts_udp(&self) -> bool {
        self.accepts_direct() && self.udp_method
    }

    /// Whether this node accepts inbound TCP direct punch requests.
    pub fn accepts_tcp(&self) -> bool {
        self.accepts_direct() && self.tcp_method
    }

    /// Whether this node starts local UDP punch attempts.
    pub fn initiates_udp(&self) -> bool {
        self.initiates_direct() && self.udp_method
    }

    /// Whether this node starts local TCP punch attempts.
    pub fn initiates_tcp(&self) -> bool {
        self.initiates_direct() && self.tcp_method
    }

    pub fn serves_reflector(&self) -> bool {
        self.mode.serves_reflector()
    }

    /// Whether this node serves UDP in-band reflection for same-network peers:
    /// reflector role enabled and at least one `udp://` listener present.
    pub fn serves_udp_reflector(&self) -> bool {
        self.mode.serves_reflector() && self.udp_reflector
    }

    /// Whether this node observes TCP probes for same-network peers: reflector
    /// role enabled and at least one `tcp://` listener present.
    pub fn serves_tcp_reflector(&self) -> bool {
        self.mode.serves_reflector() && self.tcp_reflector
    }

    /// Whether UDP port mapping is actually used by this policy.
    pub fn udp_port_mapping_active(&self) -> bool {
        self.accepts_udp() && self.udp_port_mapping
    }

    /// Policy derived from already-normalized effective legacy flags.
    ///
    /// Used only where a standalone `Flags` snapshot is available without the
    /// explicit policy (foreign/attached contexts, tests). A node is only
    /// considered direct-capable when `inband_direct` is set, so all-default
    /// protobuf flags yield `mode = off`.
    pub fn from_flags(flags: &Flags) -> Self {
        // Keep the same gates as the legacy branch of `resolve_p2p_policy`:
        // `disable_udp_hole_punching` turns direct off entirely, and `tcp_method`
        // is never derived when the binary lacks `tcp-hole-punch`.
        let udp = flags.inband_direct && !flags.disable_p2p && !flags.disable_udp_hole_punching;
        let tcp = udp && !flags.disable_tcp_hole_punching && cfg!(feature = "tcp-hole-punch");
        let reflector = flags.inband_reflector && !flags.disable_udp_hole_punching;
        let mode = match (udp || tcp, reflector) {
            (true, true) => P2pMode::Both,
            (true, false) => P2pMode::Direct,
            (false, true) => P2pMode::Reflector,
            (false, false) => P2pMode::Off,
        };
        Self {
            mode,
            passive: false,
            udp_method: mode.allows_direct() && udp,
            tcp_method: mode.allows_direct() && tcp,
            preconnect: mode.allows_direct() && !flags.lazy_p2p,
            fallback: !(mode.allows_direct() && flags.p2p_only),
            udp_port_mapping: !flags.disable_upnp,
            // `from_flags` mirrors the legacy path with a `udp://` listener
            // (the topology legacy flags assumed); the explicit `[p2p]`
            // resolver is the only one that can observe real listeners.
            udp_reflector: reflector,
            tcp_reflector: false,
        }
    }

    /// One-line startup summary (info level), reflecting effective values.
    pub fn startup_summary(&self, udp_listeners: usize) -> String {
        let method_or_inactive = |enabled: bool| {
            if self.accepts_direct() {
                enabled.to_string()
            } else {
                "inactive".to_owned()
            }
        };
        let mapping = if self.udp_port_mapping_active() {
            "true".to_owned()
        } else if self.accepts_direct() && self.accepts_udp() {
            "false".to_owned()
        } else {
            "inactive".to_owned()
        };
        let mut summary = format!(
            "mode={} passive={} udp_method={} tcp_method={} preconnect={} fallback={} udp_port_mapping={} udp_listeners={}",
            self.mode,
            self.passive,
            method_or_inactive(self.accepts_udp()),
            method_or_inactive(self.accepts_tcp()),
            self.preconnect,
            self.fallback,
            mapping,
            udp_listeners,
        );
        if self.accepts_tcp() {
            summary.push_str(" tcp_observe=reflector");
        }
        summary
    }
}

/// Result of resolving `[p2p]` (or legacy flags) into one effective policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2pResolution {
    pub policy: P2pPolicy,
    /// Validated HTTPS URLs a reflector may query for its own public IPv4.
    pub reflector_public_ip_urls: Vec<String>,
    /// Human-readable diagnostics to log at `warn` level (legacy downgrades).
    pub warnings: Vec<String>,
    /// Whether the policy was derived from legacy flags instead of `[p2p]`.
    pub legacy_mapped: bool,
    /// Legacy flags existed but were ignored because `[p2p]` is present.
    pub legacy_ignored: bool,
    /// Nothing p2p-related was configured at all (defaults apply).
    pub defaulted_off: bool,
}

/// Names of legacy p2p flags supplied in the raw `[flags]` patch.
pub fn legacy_p2p_flags_present(patch: &FlagsPatch) -> bool {
    patch.disable_p2p.is_some()
        || patch.disable_udp_hole_punching.is_some()
        || patch.disable_tcp_hole_punching.is_some()
        || patch.disable_sym_hole_punching.is_some()
        || patch.disable_upnp.is_some()
        || patch.lazy_p2p.is_some()
        || patch.p2p_only.is_some()
        || patch.need_p2p.is_some()
        || patch.inband_direct.is_some()
        || patch.inband_reflector.is_some()
        || patch.legacy_stun_responder.is_some()
}

/// Resolve the effective policy from the optional `[p2p]` section and the
/// resolved legacy flags.
///
/// `raw_flags` are the resolved `Flags` (host capability overrides already
/// applied); `raw_patch` is the user-supplied flag patch used to tell whether
/// any legacy p2p flag was written. `tcp_build_supported` reports whether this
/// build can do TCP hole punching at all, and `upnp_supported` reports whether
/// the host supports UDP port mapping.
pub fn resolve_p2p_policy(
    p2p: Option<&P2pConfig>,
    raw_flags: &Flags,
    raw_patch: &FlagsPatch,
    has_udp_listener: bool,
    has_tcp_listener: bool,
    tcp_build_supported: bool,
    upnp_supported: bool,
) -> anyhow::Result<P2pResolution> {
    let legacy_present = legacy_p2p_flags_present(raw_patch);

    if let Some(cfg) = p2p {
        let (policy, reflector_public_ip_urls) = resolve_explicit(
            cfg,
            has_udp_listener,
            has_tcp_listener,
            tcp_build_supported,
            upnp_supported,
        )?;
        return Ok(P2pResolution {
            policy,
            reflector_public_ip_urls,
            warnings: Vec::new(),
            legacy_mapped: false,
            legacy_ignored: legacy_present,
            defaulted_off: false,
        });
    }

    let mut warnings = Vec::new();
    let mode_direct =
        raw_flags.inband_direct && !raw_flags.disable_p2p && !raw_flags.disable_udp_hole_punching;
    let mode_reflect = raw_flags.inband_reflector
        && !raw_flags.disable_udp_hole_punching
        && (has_udp_listener || has_tcp_listener);
    if raw_flags.inband_reflector
        && !raw_flags.disable_udp_hole_punching
        && !has_udp_listener
        && !has_tcp_listener
    {
        warnings.push(
            "flags.inband_reflector requires at least one udp:// or tcp:// listener; disabling the in-band reflection service".to_owned(),
        );
    }
    let mode = match (mode_direct, mode_reflect) {
        (true, true) => P2pMode::Both,
        (true, false) => P2pMode::Direct,
        (false, true) => P2pMode::Reflector,
        (false, false) => P2pMode::Off,
    };
    let allows_direct = mode.allows_direct();
    let udp_method = allows_direct;
    let legacy_tcp_requested = raw_patch.disable_tcp_hole_punching == Some(false)
        && !raw_flags.disable_p2p
        && !raw_flags.disable_tcp_hole_punching;
    let tcp_method = allows_direct
        && !raw_flags.disable_p2p
        && !raw_flags.disable_tcp_hole_punching
        && tcp_build_supported;
    if allows_direct
        && !raw_flags.disable_p2p
        && !raw_flags.disable_tcp_hole_punching
        && !tcp_build_supported
    {
        warnings.push(
            "legacy TCP hole punching was requested but this build lacks the `tcp-hole-punch` feature; tcp_method is disabled".to_owned(),
        );
    } else if !allows_direct && legacy_tcp_requested {
        warnings.push(
            "legacy TCP hole punching is ignored because P2P direct is disabled (mode does not include direct); tcp_method is disabled".to_owned(),
        );
    }
    let preconnect = allows_direct && !raw_flags.lazy_p2p;
    let mut fallback = true;
    if allows_direct && raw_flags.p2p_only {
        fallback = false;
    } else if raw_flags.p2p_only {
        warnings.push(
            "flags.p2p_only = true is ignored because P2P direct is disabled (mode = off); fallback stays true".to_owned(),
        );
    }
    let udp_port_mapping = !raw_flags.disable_upnp;

    Ok(P2pResolution {
        reflector_public_ip_urls: Vec::new(),
        policy: P2pPolicy {
            mode,
            passive: false,
            udp_method,
            tcp_method,
            preconnect,
            fallback,
            udp_port_mapping,
            udp_reflector: mode_reflect && has_udp_listener,
            tcp_reflector: mode_reflect && has_tcp_listener,
        },
        warnings,
        legacy_mapped: legacy_present,
        legacy_ignored: false,
        defaulted_off: !legacy_present,
    })
}

const MAX_REFLECTOR_PUBLIC_IP_URLS: usize = 4;

fn resolve_reflector_public_ip_urls(cfg: &P2pConfig, mode: P2pMode) -> anyhow::Result<Vec<String>> {
    let Some(urls) = cfg.reflector_public_ip_urls.as_ref() else {
        return Ok(Vec::new());
    };
    if !mode.serves_reflector() {
        bail!(
            "reflector_public_ip_urls requires mode \"reflector\" or \"both\"; \
             remove the field or change mode"
        );
    }
    let mut normalized = Vec::new();
    for raw in urls {
        let raw = raw.trim();
        if raw.is_empty() {
            bail!("reflector_public_ip_urls must not contain empty entries");
        }
        let url = url::Url::parse(raw)
            .map_err(|error| anyhow!("invalid reflector_public_ip_urls entry `{raw}`: {error}"))?;
        if !matches!(url.scheme(), "http" | "https") {
            bail!("reflector_public_ip_urls entry `{raw}` must be an http or https URL");
        }
        if url.host_str().is_none() {
            bail!("reflector_public_ip_urls entry `{raw}` is missing a host");
        }
        if !normalized.iter().any(|existing| existing == raw) {
            normalized.push(raw.to_owned());
        }
    }
    if normalized.len() > MAX_REFLECTOR_PUBLIC_IP_URLS {
        bail!("reflector_public_ip_urls accepts at most {MAX_REFLECTOR_PUBLIC_IP_URLS} entries");
    }
    Ok(normalized)
}

fn resolve_explicit(
    cfg: &P2pConfig,
    has_udp_listener: bool,
    has_tcp_listener: bool,
    tcp_build_supported: bool,
    upnp_supported: bool,
) -> anyhow::Result<(P2pPolicy, Vec<String>)> {
    let mode = cfg.mode.unwrap_or(P2pMode::Off);
    let passive = cfg.passive.unwrap_or(false);
    let allows_direct = mode.allows_direct();

    if passive && allows_direct {
        bail!(
            "passive = true conflicts with mode \"{mode}\"; use mode \"off\"/\"reflector\" \
             for accept-only, or remove passive for active direct"
        );
    }

    let accepts_direct = allows_direct || passive;
    if !accepts_direct && (cfg.udp_method.is_some() || cfg.tcp_method.is_some()) {
        bail!(
            "udp_method/tcp_method only apply to mode \"direct\" or \"both\" (or passive = true); \
             remove the method field or change mode/passive \
             (methods control direct connection methods only, not the reflector service)"
        );
    }

    let udp_method = if accepts_direct {
        cfg.udp_method.unwrap_or(true)
    } else {
        false
    };
    let tcp_method = if accepts_direct {
        cfg.tcp_method.unwrap_or(false)
    } else {
        false
    };

    if accepts_direct && !udp_method && !tcp_method {
        bail!(
            "at least one of udp_method / tcp_method must be true when mode allows direct or passive = true"
        );
    }

    if tcp_method && !tcp_build_supported {
        bail!(
            "tcp_method = true requires a build with the `tcp-hole-punch` feature; \
             use such a build or set tcp_method = false"
        );
    }

    let preconnect = cfg.preconnect.unwrap_or(false);
    if preconnect && passive {
        bail!("preconnect = true conflicts with passive = true (passive never initiates)");
    }
    if preconnect && !allows_direct {
        bail!("preconnect = true requires mode \"direct\" or \"both\" (or remove preconnect)");
    }

    let fallback = cfg.fallback.unwrap_or(true);
    if !fallback && !allows_direct {
        bail!("fallback = false requires mode \"direct\" or \"both\" (or remove fallback)");
    }

    if mode.serves_reflector() && !has_udp_listener && !has_tcp_listener {
        bail!(
            "mode = \"{mode}\" requires at least one udp:// or tcp:// listener; add one to listeners or change mode to \"off\"/\"direct\""
        );
    }

    let reflector_public_ip_urls = resolve_reflector_public_ip_urls(cfg, mode)?;

    Ok((
        P2pPolicy {
            mode,
            passive,
            udp_method,
            tcp_method,
            preconnect,
            fallback,
            // Host capability is an upper bound; legacy `disable_upnp` stays ignored.
            udp_port_mapping: upnp_supported && cfg.udp_port_mapping.unwrap_or(true),
            udp_reflector: mode.serves_reflector() && has_udp_listener,
            tcp_reflector: mode.serves_reflector() && has_tcp_listener,
        },
        reflector_public_ip_urls,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(mode: P2pMode) -> P2pConfig {
        P2pConfig {
            mode: Some(mode),
            ..Default::default()
        }
    }

    fn resolve(
        p2p: Option<&P2pConfig>,
        flags: &Flags,
        patch: &FlagsPatch,
        has_udp_listener: bool,
        tcp_build_supported: bool,
    ) -> anyhow::Result<P2pResolution> {
        resolve_p2p_policy(
            p2p,
            flags,
            patch,
            has_udp_listener,
            false,
            tcp_build_supported,
            true,
        )
    }

    fn direct_policy(udp_method: bool, tcp_method: bool) -> P2pPolicy {
        P2pPolicy {
            mode: P2pMode::Direct,
            udp_method,
            tcp_method,
            ..P2pPolicy::default()
        }
    }

    #[test]
    fn mode_helpers_and_parsing() {
        assert_eq!(P2pMode::default(), P2pMode::Off);
        assert!(P2pMode::Direct.allows_direct());
        assert!(P2pMode::Both.allows_direct());
        assert!(P2pMode::Both.serves_reflector());
        assert!(P2pMode::Reflector.serves_reflector());
        assert!(!P2pMode::Reflector.allows_direct());
        assert!(!P2pMode::Direct.serves_reflector());
        assert!(!P2pMode::Off.allows_direct());
        assert!(!P2pMode::Off.serves_reflector());

        for mode in P2pMode::ALL {
            assert_eq!(mode.as_str().parse::<P2pMode>().unwrap(), mode);
            assert_eq!(mode.to_string(), mode.as_str());
        }
        let error = "bogus".parse::<P2pMode>().unwrap_err().to_string();
        assert!(
            error.contains("off")
                && error.contains("direct")
                && error.contains("reflector")
                && error.contains("both"),
            "{error}"
        );
    }

    #[test]
    fn explicit_mode_defaults_and_validation() {
        let off = resolve(
            Some(&config(P2pMode::Off)),
            &Flags::default(),
            &FlagsPatch::default(),
            false,
            true,
        )
        .unwrap();
        assert_eq!(off.policy, P2pPolicy::default());
        assert!(!off.legacy_mapped);
        assert!(!off.defaulted_off);

        let direct = resolve(
            Some(&config(P2pMode::Direct)),
            &Flags::default(),
            &FlagsPatch::default(),
            false,
            true,
        )
        .unwrap();
        assert_eq!(direct.policy, direct_policy(true, false));
        assert!(direct.policy.initiates_udp());
        assert!(!direct.policy.initiates_tcp());

        let reflector = resolve(
            Some(&config(P2pMode::Reflector)),
            &Flags::default(),
            &FlagsPatch::default(),
            true,
            true,
        )
        .unwrap();
        assert_eq!(
            reflector.policy,
            P2pPolicy {
                mode: P2pMode::Reflector,
                udp_reflector: true,
                ..P2pPolicy::default()
            }
        );
        assert!(reflector.policy.serves_reflector());
        assert!(reflector.policy.serves_udp_reflector());
        assert!(!reflector.policy.initiates_direct());

        let both = resolve(
            Some(&config(P2pMode::Both)),
            &Flags::default(),
            &FlagsPatch::default(),
            true,
            true,
        )
        .unwrap();
        assert_eq!(both.policy.mode, P2pMode::Both);
        assert_eq!(both.policy.udp_method, true);

        let error = resolve(
            Some(&config(P2pMode::Reflector)),
            &Flags::default(),
            &FlagsPatch::default(),
            false,
            true,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("udp:// or tcp:// listener"), "{error}");

        let error = resolve(
            Some(&config(P2pMode::Both)),
            &Flags::default(),
            &FlagsPatch::default(),
            false,
            true,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("udp:// or tcp:// listener"), "{error}");
    }

    #[test]
    fn method_fields_require_direct_mode() {
        for mode in [P2pMode::Off, P2pMode::Reflector, P2pMode::Both] {
            for field in ["udp_method", "tcp_method"] {
                let mut cfg = config(mode);
                let allowed = mode == P2pMode::Both;
                let value = if field == "udp_method" {
                    cfg.udp_method = Some(allowed);
                    Some(allowed)
                } else {
                    cfg.tcp_method = Some(allowed);
                    Some(allowed)
                };
                let result = resolve(
                    Some(&cfg),
                    &Flags::default(),
                    &FlagsPatch::default(),
                    true,
                    true,
                );
                if allowed {
                    if let Err(error) = result {
                        assert!(
                            !error.to_string().contains("only apply to mode"),
                            "{field} should not be rejected for mode both: {error}"
                        );
                    }
                } else {
                    let error = result.unwrap_err().to_string();
                    assert!(
                        error.contains("only apply to mode \"direct\" or \"both\""),
                        "{mode} {value:?}: {error}"
                    );
                }
            }
        }

        let omitted_mode = P2pConfig {
            udp_method: Some(true),
            ..Default::default()
        };
        let error = resolve(
            Some(&omitted_mode),
            &Flags::default(),
            &FlagsPatch::default(),
            false,
            true,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("only apply to mode"), "{error}");
    }

    #[test]
    fn direct_requires_at_least_one_method_and_lists_tcp_limits() {
        let mut cfg = config(P2pMode::Direct);
        cfg.udp_method = Some(false);
        cfg.tcp_method = Some(false);
        let error = resolve(
            Some(&cfg),
            &Flags::default(),
            &FlagsPatch::default(),
            false,
            true,
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("at least one of udp_method / tcp_method must be true"),
            "{error}"
        );

        // TCP-only direct is accepted when the build supports it; TCP candidate
        // observation comes from in-network reflectors (`observe_tcp`).
        cfg.udp_method = Some(false);
        cfg.tcp_method = Some(true);
        let tcp_only = resolve(
            Some(&cfg),
            &Flags::default(),
            &FlagsPatch::default(),
            false,
            true,
        )
        .unwrap();
        assert_eq!(tcp_only.policy.mode, P2pMode::Direct);
        assert!(!tcp_only.policy.udp_method);
        assert!(tcp_only.policy.tcp_method);
        assert!(tcp_only.policy.initiates_tcp());
        let error = resolve(
            Some(&cfg),
            &Flags::default(),
            &FlagsPatch::default(),
            false,
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("tcp-hole-punch"), "{error}");
    }

    #[test]
    fn auxiliary_switches_are_checked_against_mode() {
        for mode in [P2pMode::Off, P2pMode::Reflector] {
            let mut cfg = config(mode);
            cfg.fallback = Some(false);
            let error = resolve(
                Some(&cfg),
                &Flags::default(),
                &FlagsPatch::default(),
                mode == P2pMode::Reflector,
                true,
            )
            .unwrap_err()
            .to_string();
            assert!(
                error.contains("fallback = false requires mode"),
                "{mode}: {error}"
            );

            let mut cfg = config(mode);
            cfg.preconnect = Some(true);
            let error = resolve(
                Some(&cfg),
                &Flags::default(),
                &FlagsPatch::default(),
                mode == P2pMode::Reflector,
                true,
            )
            .unwrap_err()
            .to_string();
            assert!(
                error.contains("preconnect = true requires mode"),
                "{mode}: {error}"
            );

            let mut cfg = config(mode);
            cfg.fallback = Some(true);
            cfg.preconnect = Some(false);
            cfg.udp_port_mapping = Some(false);
            let resolved = resolve(
                Some(&cfg),
                &Flags::default(),
                &FlagsPatch::default(),
                mode == P2pMode::Reflector,
                true,
            )
            .unwrap();
            assert!(resolved.policy.fallback);
            assert!(!resolved.policy.preconnect);
            assert!(!resolved.policy.udp_port_mapping);
            assert!(!resolved.policy.udp_port_mapping_active());
        }

        let mut cfg = config(P2pMode::Direct);
        cfg.preconnect = Some(true);
        cfg.fallback = Some(false);
        let resolved = resolve(
            Some(&cfg),
            &Flags::default(),
            &FlagsPatch::default(),
            false,
            true,
        )
        .unwrap();
        assert!(resolved.policy.preconnect);
        assert!(!resolved.policy.fallback);
    }

    #[test]
    fn toml_parsing_accepts_all_fields_and_rejects_bad_input() {
        let parsed: P2pConfig = toml::from_str(
            r#"
mode = "both"
udp_method = false
tcp_method = true
preconnect = true
fallback = false
udp_port_mapping = false
"#,
        )
        .unwrap();
        assert_eq!(parsed.mode, Some(P2pMode::Both));
        assert_eq!(parsed.udp_method, Some(false));
        assert_eq!(parsed.tcp_method, Some(true));
        assert_eq!(parsed.preconnect, Some(true));
        assert_eq!(parsed.fallback, Some(false));
        assert_eq!(parsed.udp_port_mapping, Some(false));

        for mode in ["off", "direct", "reflector", "both"] {
            let parsed: P2pConfig = toml::from_str(&format!("mode = \"{mode}\"")).unwrap();
            assert_eq!(parsed.mode.unwrap().as_str(), mode);
        }

        let error = toml::from_str::<P2pConfig>("mode = \"bogus\"")
            .unwrap_err()
            .to_string();
        for expected in ["off", "direct", "reflector", "both"] {
            assert!(error.contains(expected), "{error}");
        }
        assert!(
            toml::from_str::<P2pConfig>("tcp_stun_servers = [\"stun.example.com:3478\"]").is_err()
        );
        assert!(toml::from_str::<P2pConfig>("methods = [\"udp\"]").is_err());
        assert!(toml::from_str::<P2pConfig>("mode = \"direct\"\nunknown = true").is_err());
        assert!(toml::from_str::<P2pConfig>("mode = 1").is_err());
    }

    #[test]
    fn normalized_dump_drops_defaults_and_methods_without_direct() {
        let noisy = P2pConfig {
            mode: Some(P2pMode::Off),
            udp_method: Some(false),
            tcp_method: Some(false),
            preconnect: Some(false),
            fallback: Some(true),
            udp_port_mapping: Some(true),
            ..Default::default()
        };
        assert_eq!(
            noisy.normalized_for_dump(),
            P2pConfig {
                mode: Some(P2pMode::Off),
                ..Default::default()
            }
        );

        let direct_defaults = P2pConfig {
            mode: Some(P2pMode::Direct),
            udp_method: Some(true),
            tcp_method: Some(false),
            preconnect: Some(false),
            fallback: Some(true),
            udp_port_mapping: Some(true),
            ..Default::default()
        };
        assert_eq!(
            direct_defaults.normalized_for_dump(),
            P2pConfig {
                mode: Some(P2pMode::Direct),
                ..Default::default()
            }
        );

        let explicit = P2pConfig {
            mode: Some(P2pMode::Both),
            udp_method: Some(false),
            tcp_method: Some(true),
            preconnect: Some(true),
            fallback: Some(false),
            udp_port_mapping: Some(false),
            ..Default::default()
        };
        assert_eq!(explicit.normalized_for_dump(), explicit);
    }

    #[test]
    fn reflector_public_ip_urls_accept_both_schemes_and_require_reflector_mode() {
        let mut cfg = config(P2pMode::Reflector);
        cfg.reflector_public_ip_urls = Some(vec![
            "https://api.example.com/ip".to_owned(),
            "http://api.example.com/ip".to_owned(),
            "https://api.example.com/ip".to_owned(),
            "https://backup.example.com/ip".to_owned(),
        ]);
        let resolved = resolve(
            Some(&cfg),
            &Flags::default(),
            &FlagsPatch::default(),
            true,
            false,
        )
        .unwrap();
        assert_eq!(
            resolved.reflector_public_ip_urls,
            vec![
                "https://api.example.com/ip".to_owned(),
                "http://api.example.com/ip".to_owned(),
                "https://backup.example.com/ip".to_owned()
            ]
        );

        let mut direct = config(P2pMode::Direct);
        direct.reflector_public_ip_urls = Some(vec!["https://api.example.com/ip".to_owned()]);
        assert!(
            resolve(
                Some(&direct),
                &Flags::default(),
                &FlagsPatch::default(),
                true,
                false
            )
            .unwrap_err()
            .to_string()
            .contains("requires mode")
        );

        let mut bad_scheme = config(P2pMode::Both);
        bad_scheme.reflector_public_ip_urls = Some(vec!["ftp://api.example.com/ip".to_owned()]);
        assert!(
            resolve(
                Some(&bad_scheme),
                &Flags::default(),
                &FlagsPatch::default(),
                true,
                false
            )
            .unwrap_err()
            .to_string()
            .contains("http")
        );

        let mut empty = config(P2pMode::Reflector);
        empty.reflector_public_ip_urls = Some(vec!["  ".to_owned()]);
        assert!(
            resolve(
                Some(&empty),
                &Flags::default(),
                &FlagsPatch::default(),
                true,
                false
            )
            .unwrap_err()
            .to_string()
            .contains("empty")
        );
    }

    #[test]
    fn normalized_dump_keeps_reflector_public_ip_urls_only_for_reflector() {
        let mut cfg = config(P2pMode::Reflector);
        cfg.reflector_public_ip_urls = Some(vec!["https://api.example.com/ip".to_owned()]);
        let dumped = cfg.normalized_for_dump();
        assert_eq!(
            dumped.reflector_public_ip_urls,
            cfg.reflector_public_ip_urls
        );

        let mut off = config(P2pMode::Off);
        off.reflector_public_ip_urls = Some(vec!["https://api.example.com/ip".to_owned()]);
        assert!(off.normalized_for_dump().reflector_public_ip_urls.is_none());
    }

    #[test]
    fn startup_summary_reports_effective_values() {
        assert_eq!(
            P2pPolicy::default().startup_summary(0),
            "mode=off passive=false udp_method=inactive tcp_method=inactive preconnect=false fallback=true udp_port_mapping=inactive udp_listeners=0"
        );
        assert_eq!(
            direct_policy(true, false).startup_summary(1),
            "mode=direct passive=false udp_method=true tcp_method=false preconnect=false fallback=true udp_port_mapping=true udp_listeners=1"
        );
        let mut no_mapping = direct_policy(true, false);
        no_mapping.udp_port_mapping = false;
        assert_eq!(
            no_mapping.startup_summary(2),
            "mode=direct passive=false udp_method=true tcp_method=false preconnect=false fallback=true udp_port_mapping=false udp_listeners=2"
        );
        let tcp_only = direct_policy(false, true);
        assert_eq!(
            tcp_only.startup_summary(0),
            "mode=direct passive=false udp_method=false tcp_method=true preconnect=false fallback=true udp_port_mapping=inactive udp_listeners=0 tcp_observe=reflector"
        );
        let passive = resolve(
            Some(&P2pConfig {
                passive: Some(true),
                ..Default::default()
            }),
            &Flags::default(),
            &FlagsPatch::default(),
            true,
            true,
        )
        .unwrap()
        .policy;
        assert_eq!(
            passive.startup_summary(0),
            "mode=off passive=true udp_method=true tcp_method=false preconnect=false fallback=true udp_port_mapping=true udp_listeners=0"
        );
    }

    #[test]
    fn passive_mode_semantics_and_validation() {
        let passive_udp = resolve(
            Some(&P2pConfig {
                passive: Some(true),
                ..Default::default()
            }),
            &Flags::default(),
            &FlagsPatch::default(),
            true,
            true,
        )
        .unwrap()
        .policy;
        assert!(passive_udp.accepts_direct());
        assert!(passive_udp.accepts_udp());
        assert!(!passive_udp.accepts_tcp());
        assert!(!passive_udp.initiates_direct());
        assert!(!passive_udp.initiates_udp());
        assert!(!passive_udp.initiates_tcp());
        assert!(!passive_udp.serves_reflector());
        assert_eq!(
            passive_udp
                .startup_summary(0)
                .split_whitespace()
                .find(|part| part.starts_with("passive=")),
            Some("passive=true")
        );

        let passive_both = resolve(
            Some(&P2pConfig {
                passive: Some(true),
                tcp_method: Some(true),
                ..Default::default()
            }),
            &Flags::default(),
            &FlagsPatch::default(),
            true,
            true,
        )
        .unwrap()
        .policy;
        assert!(passive_both.accepts_udp());
        assert!(passive_both.accepts_tcp());
        assert!(!passive_both.initiates_tcp());

        let passive_tcp_only = resolve(
            Some(&P2pConfig {
                passive: Some(true),
                udp_method: Some(false),
                tcp_method: Some(true),
                ..Default::default()
            }),
            &Flags::default(),
            &FlagsPatch::default(),
            true,
            true,
        )
        .unwrap()
        .policy;
        assert!(!passive_tcp_only.accepts_udp());
        assert!(passive_tcp_only.accepts_tcp());

        let conflict = resolve(
            Some(&P2pConfig {
                mode: Some(P2pMode::Direct),
                passive: Some(true),
                ..Default::default()
            }),
            &Flags::default(),
            &FlagsPatch::default(),
            true,
            true,
        )
        .unwrap_err()
        .to_string();
        assert!(
            conflict.contains("passive = true conflicts with mode"),
            "{conflict}"
        );

        let preconnect_conflict = resolve(
            Some(&P2pConfig {
                passive: Some(true),
                preconnect: Some(true),
                ..Default::default()
            }),
            &Flags::default(),
            &FlagsPatch::default(),
            true,
            true,
        )
        .unwrap_err()
        .to_string();
        assert!(
            preconnect_conflict.contains("preconnect = true conflicts with passive = true"),
            "{preconnect_conflict}"
        );

        let fallback_conflict = resolve(
            Some(&P2pConfig {
                passive: Some(true),
                fallback: Some(false),
                ..Default::default()
            }),
            &Flags::default(),
            &FlagsPatch::default(),
            true,
            true,
        )
        .unwrap_err()
        .to_string();
        assert!(
            fallback_conflict.contains("fallback = false requires"),
            "{fallback_conflict}"
        );

        let reflector_passive = P2pPolicy {
            mode: P2pMode::Reflector,
            passive: true,
            udp_method: true,
            tcp_method: true,
            udp_reflector: true,
            tcp_reflector: true,
            ..Default::default()
        };
        assert!(reflector_passive.serves_reflector());
        assert!(reflector_passive.accepts_udp());
        assert!(reflector_passive.accepts_tcp());
        assert!(!reflector_passive.initiates_udp());

        let dump = P2pConfig {
            passive: Some(true),
            tcp_method: Some(true),
            ..Default::default()
        }
        .normalized_for_dump();
        assert_eq!(dump.passive, Some(true));
        assert_eq!(dump.tcp_method, Some(true));
        assert_eq!(dump.udp_method, None);

        // A passive policy never initiates even if a hand-built struct carries
        // an active mode alongside `passive = true`.
        let inconsistent = P2pPolicy {
            mode: P2pMode::Direct,
            passive: true,
            udp_method: true,
            tcp_method: true,
            ..Default::default()
        };
        assert!(inconsistent.accepts_direct());
        assert!(inconsistent.accepts_udp());
        assert!(inconsistent.accepts_tcp());
        assert!(!inconsistent.initiates_direct());
        assert!(!inconsistent.initiates_udp());
        assert!(!inconsistent.initiates_tcp());
    }

    #[test]
    fn legacy_flags_map_into_policy() {
        let mut flags = Flags::default();
        let empty = resolve(None, &flags, &FlagsPatch::default(), false, true).unwrap();
        assert_eq!(empty.policy, P2pPolicy::default());
        assert!(empty.defaulted_off);
        assert!(!empty.legacy_mapped);
        assert!(empty.warnings.is_empty());

        flags.inband_direct = true;
        let patch = FlagsPatch {
            inband_direct: Some(true),
            ..Default::default()
        };
        let mapped = resolve(None, &flags, &patch, false, true).unwrap();
        assert_eq!(mapped.policy.mode, P2pMode::Direct);
        assert!(mapped.policy.udp_method);
        assert!(mapped.policy.tcp_method);
        assert!(mapped.policy.preconnect);
        assert!(mapped.policy.fallback);
        assert!(mapped.policy.udp_port_mapping);
        assert!(mapped.legacy_mapped);
        assert!(!mapped.defaulted_off);

        let mapped_without_tcp_build = resolve(None, &flags, &patch, false, false).unwrap();
        assert!(!mapped_without_tcp_build.policy.tcp_method);
        assert!(
            mapped_without_tcp_build
                .warnings
                .iter()
                .any(|warning| warning.contains("lacks the `tcp-hole-punch` feature"))
        );

        flags.inband_reflector = true;
        flags.lazy_p2p = true;
        flags.p2p_only = true;
        flags.disable_upnp = true;
        let patch = FlagsPatch {
            inband_direct: Some(true),
            inband_reflector: Some(true),
            lazy_p2p: Some(true),
            p2p_only: Some(true),
            disable_upnp: Some(true),
            ..Default::default()
        };
        let both = resolve(None, &flags, &patch, true, true).unwrap();
        assert_eq!(both.policy.mode, P2pMode::Both);
        assert_eq!(both.policy.udp_method, true);
        assert_eq!(both.policy.tcp_method, true);
        assert!(!both.policy.preconnect);
        assert!(!both.policy.fallback);
        assert!(!both.policy.udp_port_mapping);
        assert!(!both.policy.udp_port_mapping_active());
    }

    #[test]
    fn legacy_reflector_without_listener_degrades_with_warning() {
        let mut flags = Flags::default();
        flags.inband_reflector = true;
        let patch = FlagsPatch {
            inband_reflector: Some(true),
            ..Default::default()
        };
        let resolved = resolve(None, &flags, &patch, false, true).unwrap();
        assert_eq!(resolved.policy.mode, P2pMode::Off);
        assert!(resolved.legacy_mapped);
        assert!(
            resolved
                .warnings
                .iter()
                .any(|warning| warning.contains("requires at least one udp:// or tcp:// listener"))
        );

        // A `tcp://` listener alone satisfies the legacy reflector flag and
        // enables TCP observation without claiming UDP reflection.
        let mut flags = Flags::default();
        flags.inband_reflector = true;
        let resolved = resolve_p2p_policy(None, &flags, &patch, false, true, true, true).unwrap();
        assert_eq!(resolved.policy.mode, P2pMode::Reflector);
        assert!(resolved.policy.serves_tcp_reflector());
        assert!(!resolved.policy.serves_udp_reflector());
        assert!(resolved.warnings.is_empty());
    }

    #[test]
    fn legacy_switches_without_direct_do_not_fail_and_only_p2p_only_warns() {
        let flags = Flags::default();
        let patch = FlagsPatch {
            lazy_p2p: Some(false),
            ..Default::default()
        };
        let resolved = resolve(None, &flags, &patch, false, true).unwrap();
        assert_eq!(resolved.policy.mode, P2pMode::Off);
        assert!(!resolved.policy.preconnect);
        assert!(resolved.policy.fallback);
        assert!(resolved.warnings.is_empty(), "{:?}", resolved.warnings);
        assert!(resolved.legacy_mapped);

        let mut flags = Flags::default();
        flags.p2p_only = true;
        let patch = FlagsPatch {
            p2p_only: Some(true),
            ..Default::default()
        };
        let resolved = resolve(None, &flags, &patch, false, true).unwrap();
        assert_eq!(resolved.policy.mode, P2pMode::Off);
        assert!(resolved.policy.fallback);
        assert!(
            resolved
                .warnings
                .iter()
                .any(|warning| warning.contains("p2p_only"))
        );

        let patch = FlagsPatch {
            disable_tcp_hole_punching: Some(false),
            ..Default::default()
        };
        let resolved = resolve(None, &flags, &patch, false, true).unwrap();
        assert_eq!(resolved.policy.mode, P2pMode::Off);
        assert!(
            resolved
                .warnings
                .iter()
                .any(|warning| warning.contains("TCP hole punching is ignored"))
        );
    }

    #[test]
    fn legacy_disable_flags_turn_direct_off() {
        let mut flags = Flags::default();
        flags.inband_direct = true;
        flags.disable_p2p = true;
        let patch = FlagsPatch {
            inband_direct: Some(true),
            disable_p2p: Some(true),
            ..Default::default()
        };
        let resolved = resolve(None, &flags, &patch, false, true).unwrap();
        assert_eq!(resolved.policy.mode, P2pMode::Off);
        assert!(resolved.policy.fallback);

        let mut flags = Flags::default();
        flags.inband_direct = true;
        flags.disable_udp_hole_punching = true;
        let patch = FlagsPatch {
            inband_direct: Some(true),
            disable_udp_hole_punching: Some(true),
            ..Default::default()
        };
        let resolved = resolve(None, &flags, &patch, false, true).unwrap();
        assert_eq!(resolved.policy.mode, P2pMode::Off);
        assert!(resolved.warnings.is_empty());
    }

    #[test]
    fn explicit_p2p_ignores_legacy_flags() {
        let mut flags = Flags::default();
        flags.inband_direct = false;
        flags.disable_p2p = true;
        flags.p2p_only = true;
        let patch = FlagsPatch {
            inband_direct: Some(false),
            disable_p2p: Some(true),
            p2p_only: Some(true),
            ..Default::default()
        };
        let resolved =
            resolve(Some(&config(P2pMode::Direct)), &flags, &patch, false, true).unwrap();
        assert_eq!(resolved.policy, direct_policy(true, false));
        assert!(resolved.legacy_ignored);
        assert!(!resolved.legacy_mapped);
        assert!(resolved.warnings.is_empty());
    }

    #[test]
    fn from_flags_matches_effective_legacy_semantics() {
        assert_eq!(
            P2pPolicy::from_flags(&Flags::default()),
            P2pPolicy::default()
        );

        let mut flags = Flags::default();
        flags.inband_direct = true;
        flags.inband_reflector = true;
        flags.lazy_p2p = true;
        flags.p2p_only = true;
        flags.disable_upnp = true;
        let policy = P2pPolicy::from_flags(&flags);
        assert_eq!(policy.mode, P2pMode::Both);
        assert!(policy.udp_method && policy.tcp_method);
        assert!(!policy.preconnect);
        assert!(!policy.fallback);
        assert!(!policy.udp_port_mapping);

        let mut flags = Flags::default();
        flags.inband_reflector = true;
        flags.disable_udp_hole_punching = true;
        let policy = P2pPolicy::from_flags(&flags);
        assert_eq!(policy.mode, P2pMode::Off);
        assert!(!policy.serves_reflector());
    }

    #[test]
    fn explicit_udp_port_mapping_respects_host_capability_only() {
        let mut cfg = config(P2pMode::Direct);
        cfg.udp_port_mapping = Some(true);
        let mut legacy_flags = Flags::default();
        legacy_flags.disable_upnp = true;
        let legacy_patch = FlagsPatch {
            disable_upnp: Some(true),
            ..Default::default()
        };

        // Host supports UPnP: user legacy `disable_upnp` is still ignored by `[p2p]`.
        let capable = resolve_p2p_policy(
            Some(&cfg),
            &legacy_flags,
            &legacy_patch,
            false,
            false,
            true,
            true,
        )
        .unwrap();
        assert!(capable.policy.udp_port_mapping_active());
        assert!(capable.legacy_ignored);

        // Host lacks UPnP: capability bounds the effective value even with explicit `true`.
        let unsupported = resolve_p2p_policy(
            Some(&cfg),
            &Flags::default(),
            &FlagsPatch::default(),
            false,
            false,
            true,
            false,
        )
        .unwrap();
        assert!(!unsupported.policy.udp_port_mapping);
        assert!(!unsupported.policy.udp_port_mapping_active());
    }

    #[test]
    fn reflector_accepts_tcp_only_listener_and_records_tcp_reflector() {
        // mode = reflector with only a tcp:// listener is valid and enables
        // TCP observation; a udp-only reflector does not claim TCP service.
        let tcp_only = resolve_p2p_policy(
            Some(&config(P2pMode::Reflector)),
            &Flags::default(),
            &FlagsPatch::default(),
            false,
            true,
            true,
            true,
        )
        .unwrap();
        assert!(tcp_only.policy.serves_reflector());
        assert!(tcp_only.policy.serves_tcp_reflector());
        assert!(!tcp_only.policy.serves_udp_reflector());
        assert!(!tcp_only.policy.accepts_udp());
        assert!(!tcp_only.policy.initiates_tcp());

        let udp_only = resolve_p2p_policy(
            Some(&config(P2pMode::Reflector)),
            &Flags::default(),
            &FlagsPatch::default(),
            true,
            false,
            true,
            true,
        )
        .unwrap();
        assert!(udp_only.policy.serves_reflector());
        assert!(udp_only.policy.serves_udp_reflector());
        assert!(!udp_only.policy.serves_tcp_reflector());

        let both = resolve_p2p_policy(
            Some(&config(P2pMode::Both)),
            &Flags::default(),
            &FlagsPatch::default(),
            true,
            true,
            true,
            true,
        )
        .unwrap();
        assert!(both.policy.serves_tcp_reflector());
        assert!(both.policy.serves_udp_reflector());
        assert!(both.policy.initiates_udp());
    }

    #[test]
    fn from_flags_matches_canonical_legacy_mapping_matrix() {
        let tcp_build_supported = cfg!(feature = "tcp-hole-punch");
        for bits in 0u32..256 {
            let flag = |bit: u32| bits & (1 << bit) != 0;
            let flags = Flags {
                inband_direct: flag(0),
                inband_reflector: flag(1),
                disable_p2p: flag(2),
                disable_udp_hole_punching: flag(3),
                disable_tcp_hole_punching: flag(4),
                lazy_p2p: flag(5),
                p2p_only: flag(6),
                disable_upnp: flag(7),
                ..Default::default()
            };
            let patch = FlagsPatch {
                inband_direct: Some(flags.inband_direct),
                inband_reflector: Some(flags.inband_reflector),
                disable_p2p: Some(flags.disable_p2p),
                disable_udp_hole_punching: Some(flags.disable_udp_hole_punching),
                disable_tcp_hole_punching: Some(flags.disable_tcp_hole_punching),
                lazy_p2p: Some(flags.lazy_p2p),
                p2p_only: Some(flags.p2p_only),
                disable_upnp: Some(flags.disable_upnp),
                ..Default::default()
            };
            let canonical = resolve(None, &flags, &patch, true, tcp_build_supported)
                .unwrap()
                .policy;
            assert_eq!(
                P2pPolicy::from_flags(&flags),
                canonical,
                "from_flags diverged from resolve_p2p_policy for flags: {flags:?}"
            );
        }
    }
}
