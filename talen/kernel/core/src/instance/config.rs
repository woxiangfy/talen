//! Portable normalization from the shared TOML model into one core instance.

use std::collections::BTreeSet;

use crate::{
    config::{
        EncryptionAlgorithm, IpPrefix, NodeConfig, ProxyNetworkConfig, RouteConfig,
        gateway::{GatewayRuntimeConfig, ProxyRuntimeConfig},
        peers::{AclRuleConfig, HostRoutingPolicy, PublicIpv6ProviderConfig},
        runtime::CoreRuntimeConfig,
        toml::{ConfigLoader as _, Flags, TomlConfig},
    },
    connectivity::{
        direct::DirectConnectorOptions,
        manual::{ManualConnectorOptions, discovery::ManualEndpointDiscoveryConfig},
        stun::StunServerConfig,
    },
    gateway::vpn_portal::{PortalClientConfig, PortalRuntimeConfig},
    listener::plan::ListenerRuntimeConfig,
    packet::CompressorAlgo,
    peers::{
        context::PeerRuntimeSnapshotInput,
        peer_manager::{PortablePeerManagerConfig, RouteAlgoType},
    },
    socket::{NetNamespace, SocketContext, tcp::TcpBindOptions, udp::UdpBindOptions},
    tunnel::encrypt::algorithm_is_available,
};

use talen_proto::common::CompressionAlgoPb;

use super::{CoreConnectivityConfig, CoreConnectivityMode, CoreInstanceConfig};

const OSPF_UPDATE_MY_FOREIGN_NETWORK_INTERVAL_SEC: u64 = 10;
const MAX_DIRECT_CONNS_PER_PEER_IN_FOREIGN_NETWORK: usize = 3;

/// Host facts and policy that cannot be derived from the shared TOML model.
///
/// This input deliberately contains no routes, ACL, peer, gateway, listener,
/// or other portable configuration. Core combines it with TOML through one
/// normalization path for both initial construction and runtime patching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreInstanceHostConfig {
    pub hostname_fallback: Option<String>,
    pub host_routing: HostRoutingPolicy,
    pub force_exit_node: bool,
    pub allow_interface_bind: bool,
    pub smoltcp_available: bool,
    pub requires_smoltcp: bool,
    pub icmp_failure_is_fatal: bool,
    pub public_ipv6_provider_supported: bool,
    pub gateway_enabled: bool,
    pub proxy_enabled: bool,
    pub vpn_portal_enabled: bool,
    pub magic_dns_enabled: bool,
    pub kcp_enabled: bool,
    pub quic_enabled: bool,
    pub udp_broadcast_enabled: bool,
    pub upnp_enabled: bool,
    pub tcp_hole_punching_enabled: bool,
    pub ignore_unsupported_config: bool,
    pub connectivity: CoreConnectivityMode,
    pub easytier_version: String,
    pub endpoint_protocols: Vec<String>,
}

impl Default for CoreInstanceHostConfig {
    fn default() -> Self {
        Self {
            hostname_fallback: None,
            host_routing: HostRoutingPolicy::default(),
            force_exit_node: false,
            allow_interface_bind: true,
            smoltcp_available: false,
            requires_smoltcp: false,
            icmp_failure_is_fatal: false,
            public_ipv6_provider_supported: false,
            gateway_enabled: true,
            proxy_enabled: true,
            vpn_portal_enabled: true,
            magic_dns_enabled: true,
            kcp_enabled: true,
            quic_enabled: true,
            udp_broadcast_enabled: true,
            upnp_enabled: true,
            tcp_hole_punching_enabled: true,
            ignore_unsupported_config: false,
            connectivity: CoreConnectivityMode::Full,
            easytier_version: env!("CARGO_PKG_VERSION").to_owned(),
            endpoint_protocols: ManualEndpointDiscoveryConfig::default().srv_protocols,
        }
    }
}

impl CoreInstanceHostConfig {
    /// Record whether this host can serve the TCP subnet proxy from a user-space TCP stack.
    ///
    /// Hosts without an OS TUN device (WASI guests, sandboxes) can only forward proxied TCP
    /// through such a stack, so they must advertise it for the proxy runtime to pick that path.
    /// `requires_smoltcp` is sticky: once the host needs the stack it keeps needing it.
    pub fn set_smoltcp_stack(&mut self, available: bool) {
        self.smoltcp_available = available;
        self.requires_smoltcp |= available;
    }

    pub(crate) fn accepts_runtime_url(&self, url: &url::Url) -> bool {
        !self.ignore_unsupported_config
            || self
                .endpoint_protocols
                .iter()
                .any(|scheme| scheme.eq_ignore_ascii_case(url.scheme()))
    }

    fn runtime_flags(&self, mut flags: Flags) -> Flags {
        if !self.ignore_unsupported_config {
            return flags;
        }

        if !self.smoltcp_available {
            flags.no_tun = false;
            flags.use_smoltcp = false;
        }
        if !self.proxy_enabled {
            flags.enable_exit_node = false;
        }
        if !self.magic_dns_enabled {
            flags.accept_dns = false;
        }
        if !self.kcp_enabled {
            flags.enable_kcp_proxy = false;
            flags.disable_kcp_input = true;
            flags.disable_relay_kcp = true;
            flags.enable_relay_foreign_network_kcp = false;
        }
        if !self.quic_enabled {
            flags.enable_quic_proxy = false;
            flags.disable_quic_input = true;
            flags.disable_relay_quic = true;
            flags.enable_relay_foreign_network_quic = false;
        }
        if !self.udp_broadcast_enabled {
            flags.enable_udp_broadcast_relay = false;
        }
        if !self.upnp_enabled {
            flags.disable_upnp = true;
        }
        if !self.tcp_hole_punching_enabled {
            flags.disable_tcp_hole_punching = true;
        }
        if CompressionAlgoPb::try_from(flags.data_compress_algo)
            .ok()
            .and_then(|algorithm| CompressorAlgo::try_from(algorithm).ok())
            .is_some_and(|algorithm| !algorithm.is_available())
        {
            flags.data_compress_algo = CompressionAlgoPb::None as i32;
        }

        if flags
            .encryption_algorithm
            .parse::<EncryptionAlgorithm>()
            .is_ok_and(|algorithm| !algorithm_is_available(algorithm))
            && algorithm_is_available(EncryptionAlgorithm::AesGcm)
        {
            flags.encryption_algorithm = EncryptionAlgorithm::AesGcm.to_string();
        }

        flags
    }
}

impl CoreInstanceConfig {
    /// Normalizes the complete shared TOML model using OS-independent defaults.
    ///
    /// A Host may still project runtime facts such as a fallback hostname or
    /// platform capability after parsing, but it does not need another network
    /// configuration schema.
    pub fn from_toml(config: &TomlConfig) -> anyhow::Result<Self> {
        Self::from_toml_with_host(config, &CoreInstanceHostConfig::default())
    }

    /// Normalizes TOML with explicit Host facts and policy.
    pub fn from_toml_with_host(
        config: &TomlConfig,
        host: &CoreInstanceHostConfig,
    ) -> anyhow::Result<Self> {
        let mut flags = host.runtime_flags(config.get_flags());
        let listener_uris = config.get_listener_uris();
        let udp_listener_count = listener_uris
            .iter()
            .filter(|url| url.scheme().eq_ignore_ascii_case("udp"))
            .count();
        let has_udp_listener = udp_listener_count > 0;
        let has_tcp_listener = listener_uris
            .iter()
            .any(|url| url.scheme().eq_ignore_ascii_case("tcp"));
        let raw_p2p = config.get_p2p_config();
        let raw_patch = config.get_flags_patch();
        let tcp_build_supported =
            cfg!(feature = "tcp-hole-punch") && host.tcp_hole_punching_enabled;
        let p2p_resolution = crate::config::resolve_p2p_policy(
            raw_p2p.as_ref(),
            &flags,
            &raw_patch,
            has_udp_listener,
            has_tcp_listener,
            tcp_build_supported,
            host.upnp_enabled,
        )?;
        let p2p = p2p_resolution.policy;
        for warning in &p2p_resolution.warnings {
            tracing::warn!(target: "p2p", "{warning}");
        }
        if p2p_resolution.legacy_ignored {
            tracing::debug!(
                target: "p2p",
                "legacy P2P flags are ignored because [p2p] is configured"
            );
        }
        if p2p_resolution.legacy_mapped {
            tracing::info!(
                target: "p2p",
                "legacy flags mapped: mode={} (udp_method={}, tcp_method={}); remove deprecated flags in the next release",
                p2p.mode,
                p2p.accepts_udp(),
                p2p.accepts_tcp()
            );
        }
        tracing::info!(target: "p2p", "{}", p2p.startup_summary(udp_listener_count));
        if p2p_resolution.defaulted_off {
            tracing::info!(
                target: "p2p",
                "direct is disabled by default (mode=off); add [p2p] mode = \"direct\"/\"reflector\" if you need direct connections"
            );
        }
        // Apply the resolved policy to the effective flags so downstream
        // components keep one source of truth (the snapshot carries `p2p`
        // explicitly; these fields preserve legacy consumers).
        flags.inband_direct = p2p.accepts_udp();
        flags.inband_reflector = p2p.serves_udp_reflector();
        flags.disable_p2p = !p2p.accepts_direct();
        flags.need_p2p = false;
        flags.disable_udp_hole_punching = false;
        flags.disable_sym_hole_punching = false;
        flags.disable_tcp_hole_punching = !p2p.accepts_tcp();
        flags.lazy_p2p = !p2p.preconnect;
        flags.p2p_only = !p2p.fallback;
        flags.disable_upnp = !p2p.udp_port_mapping_active();
        flags.legacy_stun_responder = false;
        if flags.enable_udp_fec {
            let overhead = crate::packet::FEC_MAX_OVERHEAD as u32
                + if flags.enable_encryption {
                    crate::packet::StandardAeadTail::SIZE as u32
                } else {
                    0
                };
            anyhow::ensure!(
                flags.mtu.checked_sub(overhead).is_some(),
                "MTU must be at least {overhead} bytes when UDP FEC is enabled"
            );
        }
        let instance_id = config.get_id();
        let identity: crate::config::NetworkIdentity = config.get_network_identity().into();
        let network_name = identity.network_name.clone();
        let e2e = config.get_e2e_config();
        e2e.validate_for_network(identity.network_secret.as_deref())?;
        let socket_context = SocketContext::default()
            .with_socket_mark(flags.socket_mark)
            .with_netns(config.get_netns().map(NetNamespace::new));
        let hostname = match config.get_hostname() {
            hostname if !hostname.is_empty() => hostname,
            _ => host.hostname_fallback.clone().unwrap_or_default(),
        };
        let acl = config.get_acl();
        let access_control = config.get_access_control();
        let peers = config
            .get_peers()
            .into_iter()
            .filter(|peer| host.accepts_runtime_url(&peer.uri))
            .collect::<Vec<_>>();
        let proxy_networks = if host.ignore_unsupported_config && !host.proxy_enabled {
            Vec::new()
        } else {
            config.get_proxy_cidrs()
        };

        let peer_snapshot =
            crate::config::peers::PeerRuntimeSnapshot::from_host_input(PeerRuntimeSnapshotInput {
                node: NodeConfig {
                    peer_id: None,
                    instance_id: Some(*instance_id.as_bytes()),
                    hostname: (!hostname.is_empty()).then_some(hostname),
                    network_name: network_name.clone(),
                },
                routes: RouteConfig {
                    ipv4: config
                        .get_ipv4()
                        .filter(|_| !config.get_dhcp())
                        .map(|value| IpPrefix {
                            address: value.address().into(),
                            prefix_len: value.network_length(),
                        }),
                    ipv6: config
                        .get_ipv6()
                        .filter(|_| !config.get_dhcpv6())
                        .map(|value| IpPrefix {
                            address: value.address().into(),
                            prefix_len: value.network_length(),
                        }),
                    proxy_networks: proxy_networks
                        .into_iter()
                        .map(|proxy| ProxyNetworkConfig {
                            real: IpPrefix {
                                address: proxy.cidr.first_address().into(),
                                prefix_len: proxy.cidr.network_length(),
                            },
                            mapped: proxy.mapped_cidr.map(|mapped| IpPrefix {
                                address: mapped.first_address().into(),
                                prefix_len: mapped.network_length(),
                            }),
                        })
                        .collect(),
                    ..Default::default()
                },
                network_identity: identity,
                stun_info: Default::default(),
                flags: flags.clone(),
                host_routing: host.host_routing,
                acl: acl.clone(),
                easytier_version: host.easytier_version.clone(),
                ospf_update_my_foreign_network_interval_sec:
                    OSPF_UPDATE_MY_FOREIGN_NETWORK_INTERVAL_SEC,
                max_direct_conns_per_peer_in_foreign_network:
                    MAX_DIRECT_CONNS_PER_PEER_IN_FOREIGN_NETWORK,
                hmac_secret_digest: false,
                access_control: access_control.clone(),
                e2e: e2e.clone(),
                p2p,
                reflector_public_ip_urls: p2p_resolution.reflector_public_ip_urls.clone(),
            });
        if let Some(access_control) = &access_control {
            let policy_enabled =
                access_control.require_card || access_control.verify_card_on_outbound;
            if policy_enabled && access_control.card_store_file.is_none() {
                anyhow::bail!(
                    "[access_control] card admission is enabled but card_store_file is not configured"
                );
            }
        }
        let peer = PortablePeerManagerConfig {
            snapshot: peer_snapshot,
            route_algo: RouteAlgoType::Ospf,
            exit_nodes: if host.ignore_unsupported_config && !host.proxy_enabled {
                Vec::new()
            } else {
                config.get_exit_nodes()
            },
            foreign_context_default_flags: host.runtime_flags(TomlConfig::default().get_flags()),
        };

        let tcp_bind = TcpBindOptions::default().with_context(socket_context.clone());
        let udp_bind = UdpBindOptions::direct_connect().with_context(socket_context.clone());
        let listeners = Some(ListenerRuntimeConfig::new(
            config
                .get_listener_uris()
                .into_iter()
                .filter(|url| host.accepts_runtime_url(url))
                .collect(),
            flags.enable_ipv6,
            socket_context.clone(),
        ));
        let socks5_bind = (!host.ignore_unsupported_config || host.gateway_enabled)
            .then(|| config.get_socks5_portal())
            .flatten()
            .map(|url| {
                let host = url
                    .host_str()
                    .ok_or_else(|| anyhow::anyhow!("SOCKS5 portal host is missing"))?;
                let port = url
                    .port()
                    .ok_or_else(|| anyhow::anyhow!("SOCKS5 portal port is missing"))?;
                format!("{host}:{port}")
                    .parse()
                    .map_err(|error| anyhow::anyhow!("invalid SOCKS5 portal address: {error}"))
            })
            .transpose()?;
        let runtime = CoreRuntimeConfig {
            acl: AclRuleConfig {
                acl,
                tcp_whitelist: config.get_tcp_whitelist(),
                udp_whitelist: config.get_udp_whitelist(),
                whitelist_priority: None,
            },
            dhcp_ipv4: config.get_dhcp(),
            dhcp_ipv4_cidr: config.get_dhcp_config().cidr(),
            dhcp_ipv6: config.get_dhcpv6(),
            dhcp_ipv6_cidr: config.get_dhcpv6_config().cidr(),
            gateway: GatewayRuntimeConfig {
                socks5_bind,
                port_forwards: if host.ignore_unsupported_config && !host.gateway_enabled {
                    Vec::new()
                } else {
                    config.get_port_forwards()
                },
            },
            manual_routes: config
                .get_routes()
                .map(|routes| routes.into_iter().collect::<BTreeSet<_>>()),
            proxy: ProxyRuntimeConfig {
                enable_exit_node: flags.enable_exit_node || host.force_exit_node,
                no_tun: flags.no_tun,
                forward_by_system: flags.proxy_forward_by_system,
                force_smoltcp: host.smoltcp_available
                    && (flags.use_smoltcp || flags.no_tun || host.requires_smoltcp),
                icmp_failure_is_fatal: host.icmp_failure_is_fatal,
                udp_response_ipv4_mtu: 1280,
            },
            public_ipv6_auto: config.get_ipv6_public_addr_auto()
                && (!host.ignore_unsupported_config || host.public_ipv6_provider_supported),
            public_ipv6_provider: PublicIpv6ProviderConfig {
                provider_enabled: config.get_ipv6_public_addr_provider()
                    && (!host.ignore_unsupported_config || host.public_ipv6_provider_supported),
                configured_prefix: (!host.ignore_unsupported_config
                    || host.public_ipv6_provider_supported)
                    .then(|| config.get_ipv6_public_addr_prefix())
                    .flatten(),
                provider_supported: host.public_ipv6_provider_supported,
            },
        };
        // A configuration using the new `[p2p]` section never consumes
        // external STUN servers: public address observation comes from
        // same-network reflectors. Legacy configs keep the old transition.
        let legacy_stun_allowed = raw_p2p.is_none();
        let stun_servers = if legacy_stun_allowed {
            config.get_stun_servers()
        } else {
            None
        };
        let default_stun = StunServerConfig::default();
        let tcp_stun_servers = if legacy_stun_allowed {
            config
                .get_tcp_stun_servers()
                .or_else(|| stun_servers.clone())
        } else {
            None
        };
        let udp_v6_servers = if legacy_stun_allowed {
            config
                .get_stun_servers_v6()
                .or_else(|| stun_servers.as_ref().map(|_| Vec::new()))
        } else {
            None
        };
        let tcp_v6_servers = if tcp_stun_servers.is_none() && udp_v6_servers.is_none() {
            default_stun.tcp_v6_servers
        } else {
            Vec::new()
        };

        Ok(Self {
            instance_name: config.get_inst_name(),
            peer,
            vpn_portal: (!host.ignore_unsupported_config || host.vpn_portal_enabled)
                .then(|| config.get_vpn_portal_config())
                .flatten()
                .filter(|config| config.enabled != Some(false))
                .map(|config| PortalRuntimeConfig {
                    clients: config
                        .clients
                        .into_iter()
                        .map(|client| PortalClientConfig {
                            name: client.name,
                            virtual_ip: client.virtual_ip,
                            groups: client.groups,
                        })
                        .collect(),
                }),
            connectivity: CoreConnectivityConfig {
                initial_peers: peers.into_iter().map(|peer| peer.uri).collect(),
                listeners,
                runtime,
                startup_plan: super::CoreInstanceStartupPlan {
                    gateway: host.gateway_enabled,
                    packet_proxy: host.proxy_enabled,
                    connectivity: host.connectivity,
                },
                stun: StunServerConfig {
                    udp_servers: stun_servers.unwrap_or(default_stun.udp_servers),
                    tcp_servers: tcp_stun_servers.unwrap_or(default_stun.tcp_servers),
                    udp_v6_servers: udp_v6_servers.unwrap_or(default_stun.udp_v6_servers),
                    tcp_v6_servers,
                },
                endpoint_discovery: ManualEndpointDiscoveryConfig {
                    user_agent: format!("talen/{}", host.easytier_version),
                    network_name: network_name.clone(),
                    http_tcp_bind: tcp_bind.clone(),
                    dns_record_context: socket_context,
                    srv_protocols: host.endpoint_protocols.clone(),
                    ..Default::default()
                },
                manual: ManualConnectorOptions {
                    bind_device: flags.bind_device,
                    allow_interface_bind: host.allow_interface_bind,
                    tcp_bind: tcp_bind.clone(),
                    udp_bind: udp_bind.clone(),
                    ..Default::default()
                },
                direct: DirectConnectorOptions {
                    default_protocol: flags.default_protocol,
                    enable_ipv6: flags.enable_ipv6,
                    allow_public_server: true,
                    bind_device: flags.bind_device,
                    allow_interface_bind: host.allow_interface_bind,
                    tcp_bind,
                    udp_bind,
                    testing: false,
                },
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{P2pMode, P2pPolicy};

    #[test]
    fn udp_fec_rejects_mtu_overhead_underflow() {
        for (encryption, overhead) in [(false, 16), (true, 44)] {
            let config = TomlConfig::default();
            let mut flags = config.get_flags();
            flags.enable_udp_fec = true;
            flags.enable_encryption = encryption;
            for mtu in [0, overhead - 1] {
                flags.mtu = mtu;
                config.set_flags(flags.clone());
                assert!(CoreInstanceConfig::from_toml(&config).is_err());
            }
            for mtu in [overhead, 1280, 1380] {
                flags.mtu = mtu;
                config.set_flags(flags.clone());
                assert!(CoreInstanceConfig::from_toml(&config).is_ok());
                assert_eq!(config.get_flags().mtu, mtu);
            }
            flags.enable_udp_fec = false;
            flags.mtu = 0;
            config.set_flags(flags);
            assert!(CoreInstanceConfig::from_toml(&config).is_ok());
        }
    }

    #[test]
    fn dhcp_initial_routes_ignore_static_addresses_of_managed_families() {
        for dhcp_ipv4 in [false, true] {
            for dhcp_ipv6 in [false, true] {
                let config =
                    TomlConfig::new_from_str("ipv4 = '10.20.0.7/24'\nipv6 = 'fd12::7/64'").unwrap();
                config.set_dhcp(dhcp_ipv4);
                config.set_dhcpv6(dhcp_ipv6);
                let normalized = CoreInstanceConfig::from_toml(&config).unwrap();
                let routes = &normalized.peer.snapshot.runtime.core.routes;
                assert_eq!(routes.ipv4.is_some(), !dhcp_ipv4);
                assert_eq!(routes.ipv6.is_some(), !dhcp_ipv6);
                assert_eq!(config.get_ipv4().unwrap(), "10.20.0.7/24".parse().unwrap());
                assert_eq!(config.get_ipv6().unwrap(), "fd12::7/64".parse().unwrap());
            }
        }
    }

    #[test]
    fn tcp_stun_servers_follow_toml_override_rules() {
        let normalized = CoreInstanceConfig::from_toml(&TomlConfig::default()).unwrap();
        assert!(normalized.connectivity.stun.udp_servers.is_empty());
        assert!(normalized.connectivity.stun.tcp_servers.is_empty());
        assert!(normalized.connectivity.stun.udp_v6_servers.is_empty());
        assert!(normalized.connectivity.stun.tcp_v6_servers.is_empty());

        let fallback = TomlConfig::new_from_str(
            r#"
stun_servers = ["fallback.example.com:3478"]
"#,
        )
        .unwrap();
        let normalized = CoreInstanceConfig::from_toml(&fallback).unwrap();
        assert_eq!(
            normalized.connectivity.stun.tcp_servers,
            ["fallback.example.com:3478"]
        );
        assert!(normalized.connectivity.stun.tcp_v6_servers.is_empty());

        let overridden = TomlConfig::new_from_str(
            r#"
stun_servers = ["fallback.example.com:3478"]
stun_servers_v6 = ["udp-v6.example.com:3478"]
tcp_stun_servers = ["tcp.example.com:3478"]
"#,
        )
        .unwrap();
        let normalized = CoreInstanceConfig::from_toml(&overridden).unwrap();
        assert_eq!(
            normalized.connectivity.stun.tcp_servers,
            ["tcp.example.com:3478"]
        );
        assert!(normalized.connectivity.stun.tcp_v6_servers.is_empty());

        let disabled = TomlConfig::new_from_str(
            r#"
tcp_stun_servers = []
"#,
        )
        .unwrap();
        let normalized = CoreInstanceConfig::from_toml(&disabled).unwrap();
        assert!(normalized.connectivity.stun.tcp_servers.is_empty());
        assert!(normalized.connectivity.stun.tcp_v6_servers.is_empty());

        let ipv6_overridden =
            TomlConfig::new_from_str(r#"stun_servers_v6 = ["udp-v6.example.com:3478"]"#).unwrap();
        let normalized = CoreInstanceConfig::from_toml(&ipv6_overridden).unwrap();
        assert_eq!(
            normalized.connectivity.stun.udp_v6_servers,
            ["udp-v6.example.com:3478"]
        );
        assert!(normalized.connectivity.stun.tcp_v6_servers.is_empty());

        let ipv6_disabled = TomlConfig::new_from_str("stun_servers_v6 = []").unwrap();
        let normalized = CoreInstanceConfig::from_toml(&ipv6_disabled).unwrap();
        assert!(normalized.connectivity.stun.tcp_servers.is_empty());
        assert!(normalized.connectivity.stun.tcp_v6_servers.is_empty());
    }

    #[test]
    fn custom_udp_stun_servers_disable_default_ipv6_servers() {
        let config = TomlConfig::new_from_str(
            r#"
stun_servers = ["custom.example.com:3478"]
"#,
        )
        .unwrap();
        let normalized = CoreInstanceConfig::from_toml(&config).unwrap();
        assert!(normalized.connectivity.stun.udp_v6_servers.is_empty());

        let config = TomlConfig::new_from_str(
            r#"
stun_servers = ["custom.example.com:3478"]
stun_servers_v6 = ["custom-v6.example.com:3478"]
"#,
        )
        .unwrap();
        let normalized = CoreInstanceConfig::from_toml(&config).unwrap();
        assert_eq!(
            normalized.connectivity.stun.udp_v6_servers,
            ["custom-v6.example.com:3478"]
        );
    }

    #[cfg(feature = "config-write")]
    #[test]
    fn explicit_stun_servers_survive_dump_reload() {
        let assert_roundtrip = |config: TomlConfig| {
            let before = CoreInstanceConfig::from_toml(&config)
                .unwrap()
                .connectivity
                .stun;
            let reloaded = TomlConfig::new_from_str(&config.dump()).unwrap();
            let after = CoreInstanceConfig::from_toml(&reloaded)
                .unwrap()
                .connectivity
                .stun;

            assert_eq!(after, before);
        };

        let defaults = StunServerConfig::default();
        let config = TomlConfig::default();
        config.set_stun_servers(Some(defaults.udp_servers.clone()));
        assert_roundtrip(config);

        let config = TomlConfig::default();
        config.set_stun_servers(Some(vec!["custom.example.com:3478".to_string()]));
        config.set_tcp_stun_servers(Some(defaults.tcp_servers));
        config.set_stun_servers_v6(Some(defaults.udp_v6_servers));
        assert_roundtrip(config);
    }

    #[test]
    fn shared_toml_normalizes_instance_identity_and_connectivity() {
        let config = TomlConfig::new_from_str(
            r#"
instance_id = "018f4fb1-7a2c-7d1f-9d89-935b0ad7e135"
instance_name = "wasi-test"
hostname = "portable-host"
ipv4 = "10.144.0.2/24"
listeners = ["tcp://0.0.0.0:11010"]

[[peer]]
uri = "tcp://127.0.0.1:11010"

[network_identity]
network_name = "portable"
network_secret = "secret"

[flags]
disable_p2p = true
"#,
        )
        .unwrap();

        let normalized = CoreInstanceConfig::from_toml(&config).unwrap();
        assert_eq!(normalized.instance_name, "wasi-test");
        assert_eq!(
            normalized.peer.snapshot.runtime.core.node.instance_id,
            Some(*config.get_id().as_bytes())
        );
        assert_eq!(normalized.peer.snapshot.runtime.core.node.peer_id, None);
        assert_eq!(
            normalized
                .peer
                .snapshot
                .runtime
                .core
                .node
                .hostname
                .as_deref(),
            Some("portable-host")
        );
        assert_eq!(
            normalized.peer.snapshot.runtime.core.node.network_name,
            "portable"
        );
        assert_eq!(normalized.connectivity.initial_peers.len(), 1);
        assert_eq!(
            normalized
                .connectivity
                .listeners
                .as_ref()
                .unwrap()
                .urls
                .len(),
            1
        );
        assert!(normalized.peer.snapshot.flags.disable_p2p);
    }

    #[test]
    fn inband_opt_in_flags_require_udp_listener_for_reflector() {
        let tcp_only = TomlConfig::new_from_str(
            r#"
listeners = ["tcp://0.0.0.0:11010"]

[network_identity]
network_name = "inband"
network_secret = "secret"

[flags]
inband_direct = true
inband_reflector = true
"#,
        )
        .unwrap();
        let normalized = CoreInstanceConfig::from_toml(&tcp_only).unwrap();
        assert!(normalized.peer.snapshot.flags.inband_direct);
        assert!(!normalized.peer.snapshot.flags.inband_reflector);
        let feature_flags = normalized.peer.snapshot.runtime.feature_flags;
        assert!(feature_flags.support_inband_direct);
        assert!(feature_flags.inband_direct);
        assert!(!feature_flags.inband_reflector);

        let with_udp = TomlConfig::new_from_str(
            r#"
listeners = ["tcp://0.0.0.0:11010", "udp://0.0.0.0:11010"]

[network_identity]
network_name = "inband"
network_secret = "secret"

[flags]
inband_reflector = true
"#,
        )
        .unwrap();
        let normalized = CoreInstanceConfig::from_toml(&with_udp).unwrap();
        assert!(!normalized.peer.snapshot.flags.inband_direct);
        assert!(normalized.peer.snapshot.flags.inband_reflector);
        let feature_flags = normalized.peer.snapshot.runtime.feature_flags;
        assert!(!feature_flags.inband_direct);
        assert!(feature_flags.inband_reflector);
    }

    #[test]
    fn e2e_require_requires_network_secret_and_maps_to_route_feature_flag() {
        let config = TomlConfig::new_from_str(
            r#"
[network_identity]
network_name = "e2e-net"
network_secret = "e2e-secret"

[e2e]
require = true
"#,
        )
        .unwrap();
        let normalized = CoreInstanceConfig::from_toml(&config).unwrap();
        assert!(normalized.peer.snapshot.e2e.require);
        assert!(normalized.peer.snapshot.runtime.feature_flags.require_e2e);

        let without_secret = TomlConfig::new_from_str(
            r#"
[network_identity]
network_name = "e2e-net"
network_secret = ""

[e2e]
require = true
"#,
        )
        .unwrap();
        let error = CoreInstanceConfig::from_toml(&without_secret).unwrap_err();
        assert!(error.to_string().contains("network_secret"), "{error}");

        let default = CoreInstanceConfig::from_toml(&TomlConfig::default()).unwrap();
        assert!(!default.peer.snapshot.e2e.require);
        assert!(!default.peer.snapshot.runtime.feature_flags.require_e2e);
    }

    #[test]
    fn e2e_rejects_empty_or_unknown_algorithm_lists() {
        let config = TomlConfig::new_from_str(
            r#"
[network_identity]
network_name = "e2e-net"
network_secret = "e2e-secret"

[e2e]
algorithms = []
"#,
        )
        .unwrap();
        let error = CoreInstanceConfig::from_toml(&config).unwrap_err();
        assert!(error.to_string().contains("algorithms"), "{error}");

        let unknown = TomlConfig::new_from_str(
            r#"
[e2e]
algorithms = ["chacha20"]
"#,
        );
        assert!(unknown.is_err());
    }

    #[test]
    fn host_config_supplies_only_platform_policy() {
        let config = TomlConfig::default();
        let host = CoreInstanceHostConfig {
            hostname_fallback: Some("host-fallback".to_owned()),
            host_routing: HostRoutingPolicy {
                local_exit_node_fallback: true,
            },
            force_exit_node: true,
            allow_interface_bind: false,
            smoltcp_available: true,
            requires_smoltcp: true,
            icmp_failure_is_fatal: true,
            public_ipv6_provider_supported: true,
            gateway_enabled: false,
            connectivity: CoreConnectivityMode::InboundOnly,
            easytier_version: "host-version".to_owned(),
            endpoint_protocols: vec!["host-protocol".to_owned()],
            ..Default::default()
        };

        let normalized = CoreInstanceConfig::from_toml_with_host(&config, &host).unwrap();

        assert_eq!(
            normalized
                .peer
                .snapshot
                .runtime
                .core
                .node
                .hostname
                .as_deref(),
            Some("host-fallback")
        );
        assert_eq!(
            normalized.connectivity.startup_plan.connectivity,
            CoreConnectivityMode::InboundOnly
        );
        assert!(
            normalized
                .peer
                .snapshot
                .runtime
                .host_routing
                .local_exit_node_fallback
        );
        assert_eq!(normalized.peer.snapshot.easytier_version, "host-version");
        assert!(normalized.connectivity.runtime.proxy.enable_exit_node);
        assert!(normalized.connectivity.runtime.proxy.force_smoltcp);
        assert!(normalized.connectivity.runtime.proxy.icmp_failure_is_fatal);
        assert!(
            normalized
                .connectivity
                .runtime
                .public_ipv6_provider
                .provider_supported
        );
        assert!(!normalized.connectivity.startup_plan.gateway);
        assert!(!normalized.connectivity.manual.allow_interface_bind);
        assert!(!normalized.connectivity.direct.allow_interface_bind);
        assert_eq!(
            normalized.connectivity.endpoint_discovery.srv_protocols,
            ["host-protocol"]
        );
    }

    #[test]
    fn ignored_capabilities_stay_in_toml_but_not_runtime_config() {
        let config = TomlConfig::new_from_str(
            r#"
listeners = ["tcp://127.0.0.1:11010", "quic://127.0.0.1:11011"]
proxy_network = [{ cidr = "10.20.0.0/16" }]

[[peer]]
uri = "tcp://127.0.0.1:11010"

[[peer]]
uri = "quic://127.0.0.1:11011"

[flags]
enable_exit_node = true
enable_kcp_proxy = true
accept_dns = true
encryption_algorithm = "chacha20"
data_compress_algo = "Zstd"
"#,
        )
        .unwrap();
        config.set_exit_nodes(vec!["10.144.144.2".parse().unwrap()]);
        config.set_ipv6_public_addr_provider(true);
        config.get_id();
        let before = config.dump();

        let host = CoreInstanceHostConfig {
            ignore_unsupported_config: true,
            smoltcp_available: true,
            proxy_enabled: false,
            gateway_enabled: false,
            public_ipv6_provider_supported: false,
            magic_dns_enabled: false,
            kcp_enabled: false,
            quic_enabled: false,
            endpoint_protocols: vec!["tcp".to_owned(), "udp".to_owned()],
            ..Default::default()
        };

        let normalized = CoreInstanceConfig::from_toml_with_host(&config, &host).unwrap();

        assert_eq!(config.dump(), before);
        assert!(!normalized.connectivity.startup_plan.packet_proxy);
        assert_eq!(normalized.connectivity.initial_peers.len(), 1);
        assert_eq!(
            normalized
                .connectivity
                .listeners
                .as_ref()
                .unwrap()
                .urls
                .len(),
            1
        );
        assert!(
            normalized
                .peer
                .snapshot
                .runtime
                .core
                .routes
                .proxy_networks
                .is_empty()
        );
        assert!(normalized.peer.exit_nodes.is_empty());
        assert!(!normalized.connectivity.runtime.proxy.enable_exit_node);
        assert!(
            !normalized
                .connectivity
                .runtime
                .public_ipv6_provider
                .provider_enabled
        );
        let flags = &normalized.peer.snapshot.flags;
        assert!(!flags.enable_kcp_proxy);
        assert!(flags.disable_kcp_input);
        assert!(!flags.accept_dns);
        let expected_encryption = if algorithm_is_available(EncryptionAlgorithm::ChaCha20) {
            EncryptionAlgorithm::ChaCha20
        } else {
            EncryptionAlgorithm::AesGcm
        };
        assert_eq!(flags.encryption_algorithm, expected_encryption.to_string());
        assert_eq!(
            flags.data_compress_algo,
            if CompressorAlgo::ZstdDefault.is_available() {
                CompressionAlgoPb::Zstd as i32
            } else {
                CompressionAlgoPb::None as i32
            }
        );
    }

    #[test]
    fn passive_p2p_section_mirrors_accept_bits_without_legacy_active_flags() {
        let config = TomlConfig::new_from_str(
            r#"
[network_identity]
network_name = "p2p"
network_secret = "secret"

[p2p]
mode = "off"
passive = true
"#,
        )
        .unwrap();
        let normalized = CoreInstanceConfig::from_toml(&config).unwrap();
        let policy = normalized.peer.snapshot.p2p;
        assert!(policy.passive);
        assert!(policy.accepts_direct());
        assert!(policy.accepts_udp());
        assert!(!policy.accepts_tcp());
        assert!(!policy.initiates_direct());
        assert!(!policy.initiates_udp());

        let features = normalized.peer.snapshot.runtime.feature_flags;
        assert!(features.support_inband_direct);
        assert!(features.inband_direct);
        assert!(features.direct_passive);
        assert!(!features.tcp_direct);
        assert!(!features.disable_p2p);

        let flags = &normalized.peer.snapshot.flags;
        assert!(flags.inband_direct);
        assert!(!flags.disable_p2p);
        assert!(flags.lazy_p2p);
        assert!(flags.disable_tcp_hole_punching);
    }

    #[test]
    fn p2p_section_populates_policy_features_and_legacy_flag_mirror() {
        let config = TomlConfig::new_from_str(
            r#"
listeners = ["udp://0.0.0.0:11010"]

[network_identity]
network_name = "p2p"
network_secret = "secret"

[p2p]
mode = "direct"
preconnect = true
fallback = false
udp_port_mapping = false
"#,
        )
        .unwrap();
        let normalized = CoreInstanceConfig::from_toml(&config).unwrap();
        let policy = normalized.peer.snapshot.p2p;
        assert_eq!(policy.mode, P2pMode::Direct);
        assert!(policy.initiates_udp());
        assert!(!policy.initiates_tcp());
        assert!(policy.preconnect);
        assert!(!policy.fallback);
        assert!(!policy.udp_port_mapping);
        assert!(!policy.udp_port_mapping_active());

        let features = normalized.peer.snapshot.runtime.feature_flags;
        assert!(features.support_inband_direct);
        assert!(features.inband_direct);
        assert!(!features.inband_reflector);
        assert!(!features.tcp_direct);
        assert!(!features.disable_p2p);
        assert!(!features.need_p2p);

        let flags = &normalized.peer.snapshot.flags;
        assert!(flags.inband_direct);
        assert!(!flags.inband_reflector);
        assert!(!flags.disable_p2p);
        assert!(flags.p2p_only);
        assert!(!flags.lazy_p2p);
        assert!(flags.disable_upnp);
        assert!(flags.disable_tcp_hole_punching);
        assert!(!flags.disable_udp_hole_punching);
        assert!(!flags.disable_sym_hole_punching);

        let both = TomlConfig::new_from_str(
            r#"
listeners = ["udp://0.0.0.0:11010"]

[network_identity]
network_name = "p2p"
network_secret = "secret"

[p2p]
mode = "both"
"#,
        )
        .unwrap();
        let normalized = CoreInstanceConfig::from_toml(&both).unwrap();
        let policy = normalized.peer.snapshot.p2p;
        assert_eq!(policy.mode, P2pMode::Both);
        assert!(policy.initiates_udp());
        assert!(policy.serves_reflector());
        assert!(policy.fallback);
        assert!(!policy.preconnect);
        assert!(policy.udp_port_mapping);
        let features = normalized.peer.snapshot.runtime.feature_flags;
        assert!(features.inband_direct);
        assert!(features.inband_reflector);
        assert!(normalized.peer.snapshot.flags.inband_reflector);
    }

    #[test]
    fn p2p_section_rejects_invalid_configurations() {
        let header = "[network_identity]\nnetwork_name = \"p2p\"\nnetwork_secret = \"secret\"\n";
        let listen_udp = "listeners = [\"udp://0.0.0.0:11010\"]\n";
        let cases = [
            (
                format!("{header}[p2p]\nmode = \"reflector\"\n"),
                "udp:// or tcp:// listener",
            ),
            (
                format!("{listen_udp}{header}[p2p]\nmode = \"reflector\"\nudp_method = false\n"),
                "only apply to mode",
            ),
            (
                format!("{header}[p2p]\nmode = \"off\"\ntcp_method = false\n"),
                "only apply to mode",
            ),
            (
                format!(
                    "{listen_udp}{header}[p2p]\nmode = \"direct\"\nudp_method = false\ntcp_method = false\n"
                ),
                "at least one of udp_method / tcp_method must be true",
            ),
            (
                format!("{header}[p2p]\nmode = \"off\"\nfallback = false\n"),
                "fallback = false requires mode",
            ),
            (
                format!("{header}[p2p]\nmode = \"off\"\npreconnect = true\n"),
                "preconnect = true requires mode",
            ),
        ];
        for (text, expected) in cases {
            let config = TomlConfig::new_from_str(&text).unwrap();
            let error = CoreInstanceConfig::from_toml(&config)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains(expected),
                "expected `{expected}` in `{error}` for:\n{text}"
            );
        }

        let error = TomlConfig::new_from_str(
            "[network_identity]\nnetwork_name = \"p2p\"\nnetwork_secret = \"secret\"\n[p2p]\nmode = \"direct\"\ntcp_stun_servers = [\"stun.example.com:3478\"]\n",
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("[p2p] does not accept tcp_stun_servers"),
            "{error}"
        );

        let error = TomlConfig::new_from_str(
            "[network_identity]\nnetwork_name = \"p2p\"\nnetwork_secret = \"secret\"\n[p2p]\nmode = \"both\"\nmethods = [\"udp\"]\n",
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("unknown field"), "{error}");

        let error = TomlConfig::new_from_str(
            "[network_identity]\nnetwork_name = \"p2p\"\nnetwork_secret = \"secret\"\n[p2p]\nmode = \"sideways\"\n",
        )
        .unwrap_err()
        .to_string();
        for expected in ["off", "direct", "reflector", "both"] {
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn p2p_section_ignores_legacy_flags_and_external_stun() {
        let config = TomlConfig::new_from_str(
            r#"
listeners = ["udp://0.0.0.0:11010"]
stun_servers = ["external.example.com:3478"]
tcp_stun_servers = ["tcp.external.example.com:3478"]

[network_identity]
network_name = "p2p"
network_secret = "secret"

[p2p]
mode = "direct"
udp_method = false
tcp_method = true

[flags]
inband_direct = false
disable_p2p = true
lazy_p2p = true
p2p_only = true
disable_upnp = true
"#,
        )
        .unwrap();
        // Explicit tcp_method is accepted now that TCP direct is implemented;
        // the legacy flags and external STUN lists are still ignored.
        let normalized = CoreInstanceConfig::from_toml(&config).unwrap();
        let policy = normalized.peer.snapshot.p2p;
        assert_eq!(policy.mode, P2pMode::Direct);
        assert!(!policy.accepts_udp());
        assert!(policy.initiates_tcp());
        assert!(!policy.serves_tcp_reflector());
        let features = normalized.peer.snapshot.runtime.feature_flags;
        assert!(features.support_inband_direct);
        assert!(!features.inband_tcp_reflector);

        let config = TomlConfig::new_from_str(
            r#"
listeners = ["udp://0.0.0.0:11010"]
stun_servers = ["external.example.com:3478"]
tcp_stun_servers = ["tcp.external.example.com:3478"]

[network_identity]
network_name = "p2p"
network_secret = "secret"

[p2p]
mode = "direct"

[flags]
inband_direct = false
disable_p2p = true
lazy_p2p = true
p2p_only = true
disable_upnp = true
"#,
        )
        .unwrap();
        let normalized = CoreInstanceConfig::from_toml(&config).unwrap();
        let policy = normalized.peer.snapshot.p2p;
        assert_eq!(policy.mode, P2pMode::Direct);
        assert!(policy.initiates_udp());
        assert!(!policy.preconnect);
        assert!(policy.fallback);
        assert!(policy.udp_port_mapping);
        let features = normalized.peer.snapshot.runtime.feature_flags;
        assert!(features.inband_direct);
        assert!(!features.disable_p2p);
        assert!(normalized.connectivity.stun.udp_servers.is_empty());
        assert!(normalized.connectivity.stun.tcp_servers.is_empty());
        assert!(normalized.connectivity.stun.udp_v6_servers.is_empty());
    }

    #[test]
    fn legacy_flags_without_p2p_are_mapped_and_default_is_off() {
        let default = CoreInstanceConfig::from_toml(&TomlConfig::default()).unwrap();
        assert_eq!(default.peer.snapshot.p2p, P2pPolicy::default());
        assert!(!default.peer.snapshot.flags.inband_direct);
        assert!(default.peer.snapshot.flags.disable_p2p);
        assert!(!default.peer.snapshot.runtime.feature_flags.inband_direct);

        let legacy = TomlConfig::new_from_str(
            r#"
listeners = ["udp://0.0.0.0:11010"]

[network_identity]
network_name = "p2p"
network_secret = "secret"

[flags]
inband_direct = true
inband_reflector = true
lazy_p2p = true
p2p_only = true
disable_upnp = true
"#,
        )
        .unwrap();
        let normalized = CoreInstanceConfig::from_toml(&legacy).unwrap();
        let policy = normalized.peer.snapshot.p2p;
        assert_eq!(policy.mode, P2pMode::Both);
        assert!(policy.initiates_udp());
        assert_eq!(policy.initiates_tcp(), cfg!(feature = "tcp-hole-punch"));
        assert!(!policy.preconnect);
        assert!(!policy.fallback);
        assert!(!policy.udp_port_mapping);
        let features = normalized.peer.snapshot.runtime.feature_flags;
        assert!(features.inband_direct);
        assert!(features.inband_reflector);
        assert!(!features.disable_p2p);
        assert!(!features.need_p2p);
        assert_eq!(features.tcp_direct, cfg!(feature = "tcp-hole-punch"));
    }

    #[cfg(feature = "config-write")]
    #[test]
    fn p2p_dump_reload_roundtrip_keeps_effective_policy() {
        let config = TomlConfig::new_from_str(
            r#"
listeners = ["udp://0.0.0.0:11010"]

[network_identity]
network_name = "p2p"
network_secret = "secret"

[p2p]
mode = "direct"
preconnect = true
fallback = false
udp_port_mapping = false
"#,
        )
        .unwrap();
        let before = CoreInstanceConfig::from_toml(&config)
            .unwrap()
            .peer
            .snapshot
            .p2p;
        let dumped = config.dump();
        assert!(dumped.contains("[p2p]"), "{dumped}");
        assert!(dumped.contains("mode = \"direct\""), "{dumped}");
        assert!(dumped.contains("preconnect = true"), "{dumped}");
        assert!(dumped.contains("fallback = false"), "{dumped}");
        assert!(dumped.contains("udp_port_mapping = false"), "{dumped}");
        let reloaded = TomlConfig::new_from_str(&dumped).unwrap();
        let after = CoreInstanceConfig::from_toml(&reloaded)
            .unwrap()
            .peer
            .snapshot
            .p2p;
        assert_eq!(before, after);

        let explicit_off = TomlConfig::new_from_str(
            r#"
[network_identity]
network_name = "p2p"
network_secret = "secret"

[p2p]
mode = "off"
"#,
        )
        .unwrap();
        let dumped = explicit_off.dump();
        assert!(dumped.contains("[p2p]"), "{dumped}");
        assert!(dumped.contains("mode = \"off\""), "{dumped}");
        let reloaded = TomlConfig::new_from_str(&dumped).unwrap();
        assert_eq!(
            CoreInstanceConfig::from_toml(&reloaded)
                .unwrap()
                .peer
                .snapshot
                .p2p,
            P2pPolicy::default()
        );
    }

    #[test]
    fn p2p_udp_port_mapping_respects_host_capability() {
        let config = TomlConfig::new_from_str(
            r#"
[network_identity]
network_name = "p2p"
network_secret = "secret"

[p2p]
mode = "direct"
udp_port_mapping = true
"#,
        )
        .unwrap();

        let supported = CoreInstanceConfig::from_toml_with_host(
            &config,
            &CoreInstanceHostConfig {
                upnp_enabled: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(supported.peer.snapshot.p2p.udp_port_mapping_active());
        assert!(!supported.peer.snapshot.flags.disable_upnp);

        let unsupported = CoreInstanceConfig::from_toml_with_host(
            &config,
            &CoreInstanceHostConfig {
                upnp_enabled: false,
                ignore_unsupported_config: true,
                ..Default::default()
            },
        )
        .unwrap();
        let policy = unsupported.peer.snapshot.p2p;
        assert!(!policy.udp_port_mapping);
        assert!(!policy.udp_port_mapping_active());
        assert!(unsupported.peer.snapshot.flags.disable_upnp);
        assert!(
            policy.startup_summary(0).contains("udp_port_mapping=false"),
            "{}",
            policy.startup_summary(0)
        );
    }
}

#[cfg(test)]
mod host_capability_tests {
    use super::CoreInstanceHostConfig;

    #[test]
    fn set_smoltcp_stack_marks_the_host_as_capable_and_dependent() {
        let mut config = CoreInstanceHostConfig::default();
        config.set_smoltcp_stack(true);
        assert!(config.smoltcp_available);
        assert!(config.requires_smoltcp);
    }

    #[test]
    fn set_smoltcp_stack_does_not_claim_a_missing_stack() {
        let mut config = CoreInstanceHostConfig::default();
        config.set_smoltcp_stack(false);
        assert!(!config.smoltcp_available);
        assert!(!config.requires_smoltcp);
    }
}
