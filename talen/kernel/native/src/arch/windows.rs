use std::{io, mem::ManuallyDrop, net::SocketAddr, os::windows::io::AsRawSocket};

use anyhow::Context;
use network_interface::NetworkInterfaceConfig;
use windows::{
    Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, FALSE, SysFreeString, VARIANT_TRUE},
        NetworkManagement::WindowsFirewall::{
            INetFwPolicy2, INetFwRule, NET_FW_ACTION_ALLOW, NET_FW_PROFILE2_DOMAIN,
            NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC, NET_FW_RULE_DIR_IN,
            NET_FW_RULE_DIR_OUT,
        },
        Networking::WinSock::{
            IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SIO_UDP_CONNRESET, SOCKET,
            SOCKET_ERROR, WSAGetLastError, WSAIoctl, htonl, setsockopt,
        },
        System::{
            Com::{
                CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
            },
            Ole::{
                SafeArrayCreateVector, SafeArrayGetElement, SafeArrayGetLBound, SafeArrayGetUBound,
                SafeArrayPutElement,
            },
            Variant::{VARENUM, VARIANT, VT_ARRAY, VT_BSTR, VT_VARIANT},
        },
    },
    core::{BOOL, BSTR},
};

mod tun_name;
pub(crate) use tun_name::{reserve_tun_name, tun_device_guid};

pub fn disable_connection_reset<S: AsRawSocket>(socket: &S) -> io::Result<()> {
    let handle = SOCKET(socket.as_raw_socket() as usize);

    unsafe {
        // Ignoring UdpSocket's WSAECONNRESET error
        // https://github.com/shadowsocks/shadowsocks-rust/issues/179
        // https://stackoverflow.com/questions/30749423/is-winsock-error-10054-wsaeconnreset-normal-with-udp-to-from-localhost
        //
        // This is because `UdpSocket::recv_from` may return WSAECONNRESET
        // if you called `UdpSocket::send_to` a destination that is not existed (may be closed).
        //
        // It is not an error. Could be ignored completely.
        // We have to ignore it here because it will crash the server.

        let mut bytes_returned: u32 = 0;
        let enable: BOOL = FALSE;

        let ret = WSAIoctl(
            handle,
            SIO_UDP_CONNRESET,
            Some(&enable as *const _ as *const std::ffi::c_void),
            std::mem::size_of_val(&enable) as u32,
            None,
            0,
            &mut bytes_returned as *mut _,
            None,
            None,
        );

        if ret == SOCKET_ERROR {
            let err_code = WSAGetLastError();
            return Err(std::io::Error::from_raw_os_error(err_code.0));
        }
    }

    Ok(())
}

// Configuration operations must see newly created or recreated adapters immediately.
pub fn find_interface_index(iface_name: &str) -> io::Result<u32> {
    let ifaces = network_interface::NetworkInterface::show().map_err(|e| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("Failed to get interfaces. {}, error: {}", iface_name, e),
        )
    })?;
    if let Some(iface) = ifaces.iter().find(|iface| iface.name == iface_name) {
        return Ok(iface.index);
    }
    tracing::error!("Failed to find interface index for {}", iface_name);
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        iface_name.to_string(),
    ))
}

fn find_interface_index_for_bind(iface_name: &str) -> io::Result<u32> {
    let ifaces = crate::common::network::get_interfaces_cached().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("Failed to get interfaces for {}", iface_name),
        )
    })?;
    ifaces
        .iter()
        .find(|iface| iface.name == iface_name)
        .map(|iface| iface.index)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, iface_name.to_string()))
}

pub fn set_ip_unicast_if(socket: SOCKET, addr: &SocketAddr, iface: &str) -> io::Result<()> {
    let if_index = find_interface_index_for_bind(iface)?;

    unsafe {
        // https://docs.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options
        let ret = match addr {
            SocketAddr::V4(..) => {
                let if_index = htonl(if_index);
                let if_index_bytes = if_index.to_ne_bytes();
                setsockopt(socket, IPPROTO_IP.0, IP_UNICAST_IF, Some(&if_index_bytes))
            }
            SocketAddr::V6(..) => {
                let if_index_bytes = if_index.to_ne_bytes();
                setsockopt(
                    socket,
                    IPPROTO_IPV6.0,
                    IPV6_UNICAST_IF,
                    Some(&if_index_bytes),
                )
            }
        };

        if ret == SOCKET_ERROR {
            let err = std::io::Error::from_raw_os_error(WSAGetLastError().0);
            tracing::error!(
                "set IP_UNICAST_IF / IPV6_UNICAST_IF interface: {}, index: {}, error: {}",
                iface,
                if_index,
                err
            );
            return Err(err);
        }
    }

    Ok(())
}

pub fn setup_socket_for_win<S: AsRawSocket>(
    socket: &S,
    bind_addr: &SocketAddr,
    bind_dev: Option<String>,
    is_udp: bool,
) -> io::Result<()> {
    if is_udp {
        disable_connection_reset(socket)?;
    }

    let socket = SOCKET(socket.as_raw_socket() as usize);

    // let optval = 1_i32.to_ne_bytes();
    // unsafe {
    //     if setsockopt(socket, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, Some(&optval)) == SOCKET_ERROR {
    //         return Err(io::Error::last_os_error());
    //     }
    // }

    if let Some(iface) = bind_dev {
        set_ip_unicast_if(socket, bind_addr, &iface)?;
    }

    Ok(())
}

struct ComInitializer;

impl ComInitializer {
    fn new() -> windows::core::Result<Self> {
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok()? };
        Ok(Self)
    }
}

impl Drop for ComInitializer {
    fn drop(&mut self) {
        unsafe {
            CoUninitialize();
        }
    }
}

const FIREWALL_RULE_GROUP: &str = "talen";
const FIREWALL_RULE_PREFIX: &str = "talen";
const LEGACY_FIREWALL_RULE_PREFIX: &str = "EasyTier";
const FIREWALL_RULE_PROFILES: i32 =
    NET_FW_PROFILE2_PRIVATE.0 | NET_FW_PROFILE2_PUBLIC.0 | NET_FW_PROFILE2_DOMAIN.0;
const FIREWALL_PROTOCOL_ANY: i32 = 256;

fn firewall_direction_suffix(inbound: bool) -> &'static str {
    if inbound { "Inbound" } else { "Outbound" }
}

fn app_rule_name(exe_path: &str, inbound: bool) -> String {
    format!(
        "{FIREWALL_RULE_PREFIX} {exe_path} ({})",
        firewall_direction_suffix(inbound)
    )
}

fn legacy_app_rule_name(exe_path: &str, inbound: bool) -> String {
    format!(
        "{LEGACY_FIREWALL_RULE_PREFIX} {exe_path} ({})",
        firewall_direction_suffix(inbound)
    )
}

fn interface_rule_name(interface_name: &str) -> String {
    format!("{FIREWALL_RULE_PREFIX} {interface_name} (Inbound)")
}

/// Names created by older releases: one rule per protocol in both directions.
fn legacy_interface_rule_names(interface_name: &str) -> impl Iterator<Item = String> + '_ {
    ["TCP", "UDP", "ICMP", "ALL"]
        .into_iter()
        .flat_map(move |protocol| {
            ["Inbound", "Outbound"]
                .into_iter()
                .map(move |direction| {
                    format!(
                        "{LEGACY_FIREWALL_RULE_PREFIX} {interface_name} - {protocol} Protocol ({direction})"
                    )
                })
        })
}

struct ExpectedRule<'a> {
    inbound: bool,
    application: Option<&'a str>,
    interface: Option<&'a str>,
}

fn rule_interfaces(rule: &INetFwRule) -> Vec<String> {
    unsafe {
        let Ok(interfaces) = rule.Interfaces() else {
            return Vec::new();
        };
        if interfaces.Anonymous.Anonymous.vt != VARENUM(VT_ARRAY.0 | VT_VARIANT.0) {
            return Vec::new();
        }
        let array = interfaces.Anonymous.Anonymous.Anonymous.parray;
        if array.is_null() {
            return Vec::new();
        }
        let Ok(lower) = SafeArrayGetLBound(array, 1) else {
            return Vec::new();
        };
        let Ok(upper) = SafeArrayGetUBound(array, 1) else {
            return Vec::new();
        };
        let mut names = Vec::new();
        for index in lower..=upper {
            let mut interface = VARIANT::default();
            if SafeArrayGetElement(array, &index, &mut interface as *mut _ as *mut _).is_err() {
                continue;
            }
            if interface.Anonymous.Anonymous.vt == VT_BSTR {
                names.push(interface.Anonymous.Anonymous.Anonymous.bstrVal.to_string());
                SysFreeString(&interface.Anonymous.Anonymous.Anonymous.bstrVal);
            }
        }
        names
    }
}

fn interfaces_match(rule: &INetFwRule, expected: Option<&str>) -> bool {
    let interfaces = rule_interfaces(rule);
    match expected {
        // Rules without an interface filter report an empty list (or "*").
        None => interfaces.is_empty() || (interfaces.len() == 1 && interfaces[0] == "*"),
        Some(name) => interfaces.len() == 1 && interfaces[0].eq_ignore_ascii_case(name),
    }
}

/// Whether an existing rule already has exactly the properties we would set.
/// Unchanged rules are left alone so starting the node does not rewrite the
/// firewall configuration.
fn rule_matches(rule: &INetFwRule, expected: &ExpectedRule<'_>) -> bool {
    unsafe {
        let Ok(action) = rule.Action() else {
            return false;
        };
        if action != NET_FW_ACTION_ALLOW {
            return false;
        }
        let expected_direction = if expected.inbound {
            NET_FW_RULE_DIR_IN
        } else {
            NET_FW_RULE_DIR_OUT
        };
        let Ok(direction) = rule.Direction() else {
            return false;
        };
        if direction != expected_direction {
            return false;
        }
        let Ok(enabled) = rule.Enabled() else {
            return false;
        };
        if enabled != VARIANT_TRUE {
            return false;
        }
        let Ok(profiles) = rule.Profiles() else {
            return false;
        };
        if profiles != FIREWALL_RULE_PROFILES {
            return false;
        }
        let Ok(protocol) = rule.Protocol() else {
            return false;
        };
        if protocol != FIREWALL_PROTOCOL_ANY {
            return false;
        }
        let Ok(grouping) = rule.Grouping() else {
            return false;
        };
        if grouping.to_string() != FIREWALL_RULE_GROUP {
            return false;
        }
        let wildcard = |value: windows::core::Result<BSTR>| {
            value.map(|value| value.to_string() == "*").unwrap_or(false)
        };
        if !wildcard(rule.LocalPorts())
            || !wildcard(rule.RemotePorts())
            || !wildcard(rule.LocalAddresses())
            || !wildcard(rule.RemoteAddresses())
        {
            return false;
        }
        let application_matches = match expected.application {
            Some(path) => rule
                .ApplicationName()
                .map(|value| value.to_string().eq_ignore_ascii_case(path))
                .unwrap_or(false),
            None => rule
                .ApplicationName()
                .map(|value| value.is_empty())
                .unwrap_or(false),
        };
        application_matches && interfaces_match(rule, expected.interface)
    }
}

fn remove_rule_and_report(
    rules: &windows::Win32::NetworkManagement::WindowsFirewall::INetFwRules,
    rule_name: &str,
    failures: &mut Vec<String>,
) {
    if let Err(error) = unsafe { rules.Remove(&BSTR::from(rule_name)) } {
        failures.push(format!("{rule_name}: {error}"));
    }
}

pub fn do_add_self_to_firewall_allowlist(inbound: bool) -> anyhow::Result<()> {
    let _com = ComInitializer::new()?;
    // Create firewall policy instance
    let policy: INetFwPolicy2 = unsafe {
        CoCreateInstance(
            &windows::Win32::NetworkManagement::WindowsFirewall::NetFwPolicy2,
            None,
            CLSCTX_ALL,
        )
    }?;

    // Set rule properties
    let exe_path = std::env::current_exe()
        .with_context(|| "Failed to get current executable path when adding firewall rule")?
        .to_string_lossy()
        .replace(r"\\?\", "");

    let name = app_rule_name(&exe_path, inbound);
    let legacy_name = legacy_app_rule_name(&exe_path, inbound);
    let name_bstr = BSTR::from(&name);
    let rules = unsafe { policy.Rules()? };

    // Retire the rule created by older releases with the old prefix.
    let mut legacy_failures = Vec::new();
    remove_rule_and_report(&rules, &legacy_name, &mut legacy_failures);
    for failure in legacy_failures {
        tracing::warn!(%failure, "failed to remove legacy firewall rule");
    }

    let expected = ExpectedRule {
        inbound,
        application: Some(&exe_path),
        interface: None,
    };
    if let Ok(existing) = unsafe { rules.Item(&name_bstr) } {
        if rule_matches(&existing, &expected) {
            tracing::debug!(%name, "firewall rule unchanged, keeping existing rule");
            return Ok(());
        }
    }

    // Create firewall rule instance
    let rule: INetFwRule = unsafe {
        CoCreateInstance(
            &windows::Win32::NetworkManagement::WindowsFirewall::NetFwRule,
            None,
            CLSCTX_ALL,
        )
    }?;

    let desc = BSTR::from("Allow talen to do subnet proxy and kcp proxy");
    let app_path = BSTR::from(&exe_path);

    unsafe {
        rule.SetName(&name_bstr)?;
        rule.SetDescription(&desc)?;
        rule.SetApplicationName(&app_path)?;
        rule.SetAction(NET_FW_ACTION_ALLOW)?;
        if inbound {
            rule.SetDirection(NET_FW_RULE_DIR_IN)?; // Allow inbound connections
        } else {
            rule.SetDirection(NET_FW_RULE_DIR_OUT)?; // Allow outbound connections
        }
        rule.SetEnabled(VARIANT_TRUE)?;
        rule.SetProfiles(FIREWALL_RULE_PROFILES)?;
        rule.SetGrouping(&BSTR::from(FIREWALL_RULE_GROUP))?;

        // Get rule collection and add new rule
        rules.Remove(&name_bstr)?;
        rules.Add(&rule)?;
    }

    Ok(())
}

pub fn add_self_to_firewall_allowlist() -> anyhow::Result<()> {
    do_add_self_to_firewall_allowlist(true)?;
    do_add_self_to_firewall_allowlist(false)?;
    Ok(())
}

/// Allow all inbound traffic on the virtual interface.
///
/// The application rule only covers sockets owned by our process. ICMP replies
/// and services of other processes reached through the virtual address need an
/// interface-scoped rule. `ALL` already covers every protocol, so no per-protocol
/// or outbound rules are needed.
pub fn add_interface_to_firewall_allowlist(interface_name: &str) -> anyhow::Result<()> {
    let _com = ComInitializer::new()?;

    // Create firewall policy instance
    let policy: INetFwPolicy2 = unsafe {
        CoCreateInstance(
            &windows::Win32::NetworkManagement::WindowsFirewall::NetFwPolicy2,
            None,
            CLSCTX_ALL,
        )
    }?;

    let rules = unsafe { policy.Rules()? };

    // Retire the rules created by older releases with the old prefix and the
    // per-protocol layout.
    let mut legacy_failures = Vec::new();
    for legacy_name in legacy_interface_rule_names(interface_name) {
        remove_rule_and_report(&rules, &legacy_name, &mut legacy_failures);
    }
    for failure in legacy_failures {
        tracing::warn!(%failure, "failed to remove legacy firewall rule");
    }

    let rule_name = interface_rule_name(interface_name);
    let name_bstr = BSTR::from(&rule_name);
    let expected = ExpectedRule {
        inbound: true,
        application: None,
        interface: Some(interface_name),
    };
    if let Ok(existing) = unsafe { rules.Item(&name_bstr) } {
        if rule_matches(&existing, &expected) {
            tracing::debug!(%rule_name, "firewall rule unchanged, keeping existing rule");
            return Ok(());
        }
    }

    tracing::info!("Adding firewall rule for interface: {}", interface_name);

    let rule: INetFwRule = unsafe {
        CoCreateInstance(
            &windows::Win32::NetworkManagement::WindowsFirewall::NetFwRule,
            None,
            CLSCTX_ALL,
        )
    }?;
    let description = format!(
        "Allow all inbound traffic on talen interface {}",
        interface_name
    );
    let desc_bstr = BSTR::from(&description);

    unsafe {
        rule.SetName(&name_bstr)?;
        rule.SetDescription(&desc_bstr)?;
        // Leave Protocol unset: the default (256, ANY) covers every protocol.
        rule.SetAction(NET_FW_ACTION_ALLOW)?;
        rule.SetDirection(NET_FW_RULE_DIR_IN)?;
        rule.SetEnabled(VARIANT_TRUE)?;
        rule.SetProfiles(FIREWALL_RULE_PROFILES)?;
        rule.SetGrouping(&BSTR::from(FIREWALL_RULE_GROUP))?;

        // Set the interface for this rule to apply to the specific network interface
        // According to Microsoft docs, interfaces should be represented by their friendly name
        // We need to create a SAFEARRAY of VARIANT strings containing the interface name
        let interface_bstr = BSTR::from(interface_name);

        // Create a SAFEARRAY containing one interface name
        let interface_array = SafeArrayCreateVector(VT_VARIANT, 0, 1);
        if interface_array.is_null() {
            return Err(anyhow::anyhow!("Failed to create SAFEARRAY"));
        }

        let index = 0i32;
        let mut variant_interface = VARIANT::default();
        (*variant_interface.Anonymous.Anonymous).vt = VT_BSTR;
        (*variant_interface.Anonymous.Anonymous).Anonymous.bstrVal =
            ManuallyDrop::new(interface_bstr);

        SafeArrayPutElement(
            interface_array,
            &index as *const _,
            &variant_interface as *const _ as *const std::ffi::c_void,
        )?;

        // Create the VARIANT that contains the SAFEARRAY
        let mut interface_variant = VARIANT::default();
        (*interface_variant.Anonymous.Anonymous).vt = VARENUM(VT_ARRAY.0 | VT_VARIANT.0);
        (*interface_variant.Anonymous.Anonymous).Anonymous.parray = interface_array;

        rule.SetInterfaces(&interface_variant)?;

        // Get rule collection and add new rule
        rules.Remove(&name_bstr)?;
        rules.Add(&rule)?;
    }

    tracing::info!(
        "Successfully configured firewall rule for interface: {}",
        interface_name
    );

    Ok(())
}

/// Remove firewall rules for specified interface
pub fn remove_interface_firewall_rules(interface_name: &str) -> anyhow::Result<()> {
    let _com = ComInitializer::new()?;

    let policy: INetFwPolicy2 = unsafe {
        CoCreateInstance(
            &windows::Win32::NetworkManagement::WindowsFirewall::NetFwPolicy2,
            None,
            CLSCTX_ALL,
        )
    }?;

    let rules = unsafe { policy.Rules()? };
    let mut failures = Vec::new();

    // Current rule name plus the names older releases created.
    let names = std::iter::once(interface_rule_name(interface_name))
        .chain(legacy_interface_rule_names(interface_name));
    for rule_name in names {
        // Removing a missing rule succeeds. Keep trying the remaining
        // rules on failure, but report failures to the caller.
        remove_rule_and_report(&rules, &rule_name, &mut failures);
    }

    anyhow::ensure!(
        failures.is_empty(),
        "failed to remove firewall rules: {}",
        failures.join("; ")
    );
    Ok(())
}

/// List current talen and legacy EasyTier firewall rules for the interface (debugging).
#[allow(dead_code)]
pub fn list_interface_firewall_rules(interface_name: &str) -> anyhow::Result<Vec<String>> {
    let _com = ComInitializer::new()?;

    let policy: INetFwPolicy2 = unsafe {
        CoCreateInstance(
            &windows::Win32::NetworkManagement::WindowsFirewall::NetFwPolicy2,
            None,
            CLSCTX_ALL,
        )
    }?;

    let rules = unsafe { policy.Rules()? };
    let mut found_rules = Vec::new();

    // Check the current rule name and the names older releases created.
    let names = std::iter::once(interface_rule_name(interface_name))
        .chain(legacy_interface_rule_names(interface_name));
    for rule_name in names {
        if check_rule_exists(&rules, &rule_name)? {
            found_rules.push(rule_name);
        }
    }

    Ok(found_rules)
}

/// Check if a firewall rule with specified name exists
fn check_rule_exists(
    rules: &windows::Win32::NetworkManagement::WindowsFirewall::INetFwRules,
    rule_name: &str,
) -> anyhow::Result<bool> {
    let name_bstr = BSTR::from(rule_name);
    unsafe {
        match rules.Item(&name_bstr) {
            Ok(_) => Ok(true),
            Err(error) if error.code() == ERROR_FILE_NOT_FOUND.to_hresult() => Ok(false),
            Err(error) => {
                Err(error).with_context(|| format!("failed to inspect firewall rule {rule_name}"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_add_self_to_firewall_allowlist() {
        let res = add_self_to_firewall_allowlist();
        assert!(res.is_ok());
    }

    #[cfg(feature = "tun")]
    #[tokio::test]
    #[ignore = "requires Administrator privileges and wintun.dll"]
    async fn test_interface_firewall_rules() {
        use crate::{
            common::netns::NetNS,
            instance::virtual_nic::{VirtualNic, VirtualNicConfig},
        };
        use windows::Win32::System::Ole::{
            SafeArrayGetElement, SafeArrayGetLBound, SafeArrayGetUBound,
        };

        let test_interface = "et_test_firewall";
        let mut nic = VirtualNic::new(VirtualNicConfig::new(
            test_interface.to_owned(),
            1500,
            NetNS::new(None),
        ));
        let _tunnel = nic.create_dev().await.unwrap();
        guarden::defer! {
            remove_interface_firewall_rules(test_interface).unwrap();
        }

        // Removing missing rules is successful, including on repeated cleanup.
        remove_interface_firewall_rules(test_interface).unwrap();
        remove_interface_firewall_rules(test_interface).unwrap();

        // Add firewall rules
        let add_result = add_interface_to_firewall_allowlist(test_interface);
        assert!(
            add_result.is_ok(),
            "Failed to add interface firewall rules: {:?}",
            add_result
        );

        println!(
            "✓ Added firewall rule for interface: {}",
            test_interface
        );

        // Verify the single rule was created with the expected name.
        let rules = list_interface_firewall_rules(test_interface).unwrap();
        let rule_name = format!("talen {} (Inbound)", test_interface);
        assert_eq!(rules, vec![rule_name.clone()]);
        println!("Created {} firewall rules:", rules.len());
        for rule in &rules {
            println!("  - {}", rule);
        }

        // Verify the rule allows all protocols inbound on the virtual interface.
        let _com = ComInitializer::new().unwrap();
        let policy: INetFwPolicy2 = unsafe {
            CoCreateInstance(
                &windows::Win32::NetworkManagement::WindowsFirewall::NetFwPolicy2,
                None,
                CLSCTX_ALL,
            )
            .unwrap()
        };
        let collection = unsafe { policy.Rules().unwrap() };

        unsafe {
            let rule = collection.Item(&BSTR::from(&rule_name)).unwrap();
            assert_eq!(rule.Protocol().unwrap(), FIREWALL_PROTOCOL_ANY);
            assert_eq!(rule.Direction().unwrap(), NET_FW_RULE_DIR_IN);
            assert_eq!(rule.Action().unwrap(), NET_FW_ACTION_ALLOW);
            assert_eq!(rule.Enabled().unwrap(), VARIANT_TRUE);
            assert_eq!(rule.Profiles().unwrap(), 7);
            assert_eq!(rule.Grouping().unwrap().to_string(), FIREWALL_RULE_GROUP);
            assert!(rule.ApplicationName().unwrap().is_empty());
            assert_eq!(rule.LocalAddresses().unwrap().to_string(), "*");
            assert_eq!(rule.RemoteAddresses().unwrap().to_string(), "*");
            let interfaces = rule.Interfaces().unwrap();
            assert_eq!(
                interfaces.Anonymous.Anonymous.vt,
                VARENUM(VT_ARRAY.0 | VT_VARIANT.0)
            );
            let array = interfaces.Anonymous.Anonymous.Anonymous.parray;
            let index = SafeArrayGetLBound(array, 1).unwrap();
            assert_eq!(SafeArrayGetUBound(array, 1).unwrap(), index);
            let mut interface = VARIANT::default();
            SafeArrayGetElement(array, &index, &mut interface as *mut _ as *mut _).unwrap();
            assert_eq!(interface.Anonymous.Anonymous.vt, VT_BSTR);
            assert_eq!(
                interface.Anonymous.Anonymous.Anonymous.bstrVal.to_string(),
                test_interface
            );
        }

        println!("✓ Single all-protocol rule and its properties are correct");

        // Repeated starts retain the same rule names.
        add_interface_to_firewall_allowlist(test_interface).unwrap();
        assert_eq!(
            list_interface_firewall_rules(test_interface).unwrap(),
            rules
        );

        // Remove firewall rules
        let remove_result = remove_interface_firewall_rules(test_interface);
        assert!(
            remove_result.is_ok(),
            "Failed to remove interface firewall rules: {:?}",
            remove_result
        );

        // Verify rules were removed
        let remaining_rules = list_interface_firewall_rules(test_interface).unwrap();
        assert!(
            remaining_rules.is_empty(),
            "Some rules were not removed: {:?}",
            remaining_rules
        );

        println!(
            "✓ Successfully removed all firewall rules for interface: {}",
            test_interface
        );
    }

    #[test]
    #[ignore = "requires a non-administrator token and preinstalled interface rules"]
    fn firewall_permission_failures_are_reported() {
        let interface = std::env::var("EASYTIER_TEST_FIREWALL_INTERFACE").unwrap();
        assert!(interface.starts_with("et_test_"));
        let before = list_interface_firewall_rules(&interface).unwrap();
        assert!(
            !before.is_empty(),
            "an administrator must install test rules first"
        );

        assert!(add_interface_to_firewall_allowlist(&interface).is_err());
        let error = remove_interface_firewall_rules(&interface).unwrap_err();
        for name in &before {
            assert!(error.to_string().contains(name));
        }
        assert_eq!(list_interface_firewall_rules(&interface).unwrap(), before);
    }
}
