//
// Port of wireguard-windows/tunnel/winipcfg/luid.go, as used by
// wireguard-go. DNS() and SetDNS() are intentionally not ported.
//

use super::types::*;
use cidr::Ipv4Inet;
use cidr::Ipv6Inet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ptr;
use windows::Win32::Foundation::{ERROR_NOT_FOUND, NO_ERROR, WIN32_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceIndexToLuid, CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
    DeleteIpForwardEntry2, DeleteUnicastIpAddressEntry, FreeMibTable, GetIpForwardEntry2,
    GetIpInterfaceEntry, GetUnicastIpAddressTable, InitializeIpForwardEntry,
    InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
    MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE, SetIpInterfaceEntry,
};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::{ADDRESS_FAMILY, AF_INET, AF_INET6, IpDadStatePreferred};

/// Flattens a `WIN32_ERROR` into the raw `u32` status code that this module
/// returns and `format_win_error` consumes.
fn status(err: WIN32_ERROR) -> u32 {
    err.0
}

pub struct InterfaceLuid {
    luid: NET_LUID_LH,
}

impl InterfaceLuid {
    /// Converts a local interface index to the interface's LUID.
    ///
    /// Wraps [`ConvertInterfaceIndexToLuid`].
    pub fn luid_from_index(interface_index: u32) -> Result<Self, u32> {
        let mut interface_luid = NET_LUID_LH::default();

        let result = unsafe { ConvertInterfaceIndexToLuid(interface_index, &mut interface_luid) };

        if result == NO_ERROR {
            Ok(Self {
                luid: interface_luid,
            })
        } else {
            Err(status(result))
        }
    }

    /// Adds an IPv4 unicast address to the interface.
    ///
    /// Wraps [`CreateUnicastIpAddressEntry`].
    pub fn add_ipv4_address(&self, address: &Ipv4Inet) -> Result<(), u32> {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };

        row.InterfaceLuid = self.luid;
        row.DadState = IpDadStatePreferred;
        row.ValidLifetime = 0xffffffff;
        row.PreferredLifetime = 0xffffffff;

        row.Address.Ipv4 = convert_ipv4addr_to_sockaddr(&address.address());
        row.OnLinkPrefixLength = address.network_length();

        let result = unsafe { CreateUnicastIpAddressEntry(&row) };

        if result == NO_ERROR {
            Ok(())
        } else {
            Err(status(result))
        }
    }

    /// Adds an IPv6 unicast address to the interface.
    ///
    /// Wraps [`CreateUnicastIpAddressEntry`].
    pub fn add_ipv6_address(&self, address: &Ipv6Inet) -> Result<(), u32> {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };

        row.InterfaceLuid = self.luid;
        row.DadState = IpDadStatePreferred;
        row.ValidLifetime = 0xffffffff;
        row.PreferredLifetime = 0xffffffff;

        row.Address.Ipv6 = convert_ipv6addr_to_sockaddr(&address.address());
        row.OnLinkPrefixLength = address.network_length();

        let result = unsafe { CreateUnicastIpAddressEntry(&row) };

        if result == NO_ERROR {
            Ok(())
        } else {
            Err(status(result))
        }
    }

    /// Deletes an IPv4 unicast address from the interface.
    ///
    /// Wraps [`DeleteUnicastIpAddressEntry`].
    pub fn delete_ipv4_address(&self, address: &Ipv4Inet) -> Result<(), u32> {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };

        row.InterfaceLuid = self.luid;
        row.DadState = IpDadStatePreferred;
        row.ValidLifetime = 0xffffffff;
        row.PreferredLifetime = 0xffffffff;

        row.Address.Ipv4 = convert_ipv4addr_to_sockaddr(&address.address());
        row.OnLinkPrefixLength = address.network_length();

        let result = unsafe { DeleteUnicastIpAddressEntry(&row) };

        if result == NO_ERROR {
            Ok(())
        } else {
            Err(status(result))
        }
    }

    /// Deletes an IPv6 unicast address from the interface.
    ///
    /// Wraps [`DeleteUnicastIpAddressEntry`].
    pub fn delete_ipv6_address(&self, address: &Ipv6Inet) -> Result<(), u32> {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };

        row.InterfaceLuid = self.luid;
        row.DadState = IpDadStatePreferred;
        row.ValidLifetime = 0xffffffff;
        row.PreferredLifetime = 0xffffffff;

        row.Address.Ipv6 = convert_ipv6addr_to_sockaddr(&address.address());
        row.OnLinkPrefixLength = address.network_length();

        let result = unsafe { DeleteUnicastIpAddressEntry(&row) };

        if result == NO_ERROR {
            Ok(())
        } else {
            Err(status(result))
        }
    }

    /// Deletes all unicast addresses of `address_family` on the interface.
    pub fn flush_ip_addresses(&self, address_family: ADDRESS_FAMILY) -> Result<(), u32> {
        let mut p_table: *mut MIB_UNICASTIPADDRESS_TABLE = ptr::null_mut();
        let result = unsafe { GetUnicastIpAddressTable(address_family, &mut p_table) };
        if result != NO_ERROR {
            return Err(status(result));
        }

        assert!(!p_table.is_null());
        // SAFETY: GetUnicastIpAddressTable succeeded, so p_table points at a table with
        // NumEntries rows. Borrow the table in place: `*p_table` would copy the
        // Copy-able header struct (one-row flexible array) onto the stack and leave
        // `Table.as_ptr()` dangling past this statement.
        let table = unsafe { &*p_table };
        let num_entries = table.NumEntries;
        let x_table = table.Table.as_ptr();
        let self_luid = unsafe { self.luid.Value };
        for i in 0..num_entries {
            let current_entry = unsafe { x_table.add(i as _) };
            if unsafe { (*current_entry).InterfaceLuid.Value } == self_luid {
                unsafe {
                    let _ = DeleteUnicastIpAddressEntry(current_entry);
                }
            }
        }

        unsafe { FreeMibTable(p_table as _) };

        Ok(())
    }

    /// Deletes all IPv4 unicast addresses on the interface.
    pub fn flush_ipv4_addresses(&self) -> Result<(), u32> {
        self.flush_ip_addresses(AF_INET)
    }

    /// Deletes all IPv6 unicast addresses on the interface.
    pub fn flush_ipv6_addresses(&self) -> Result<(), u32> {
        self.flush_ip_addresses(AF_INET6)
    }

    /// Adds an IPv4 route to the interface.
    ///
    /// Wraps [`CreateIpForwardEntry2`].
    pub fn add_route_ipv4(
        &self,
        destination: &Ipv4Inet,
        next_hop: &Ipv4Addr,
        metric: u32,
    ) -> Result<(), u32> {
        let mut row = MIB_IPFORWARD_ROW2::default();
        unsafe { InitializeIpForwardEntry(&mut row) };

        row.InterfaceLuid = self.luid;
        row.ValidLifetime = 0xffffffff;
        row.PreferredLifetime = 0xffffffff;

        row.DestinationPrefix.Prefix.Ipv4 = convert_ipv4addr_to_sockaddr(&destination.address());
        row.DestinationPrefix.PrefixLength = destination.network_length();

        row.NextHop.Ipv4 = convert_ipv4addr_to_sockaddr(next_hop);

        row.Metric = metric;

        let result = unsafe { CreateIpForwardEntry2(&row) };

        if result == NO_ERROR {
            Ok(())
        } else {
            Err(status(result))
        }
    }

    /// Adds an IPv6 route to the interface.
    ///
    /// Wraps [`CreateIpForwardEntry2`].
    pub fn add_route_ipv6(
        &self,
        destination: &Ipv6Inet,
        next_hop: &Ipv6Addr,
        metric: u32,
    ) -> Result<(), u32> {
        let mut row = MIB_IPFORWARD_ROW2::default();
        unsafe { InitializeIpForwardEntry(&mut row) };

        row.InterfaceLuid = self.luid;
        row.ValidLifetime = 0xffffffff;
        row.PreferredLifetime = 0xffffffff;

        row.DestinationPrefix.Prefix.Ipv6 = convert_ipv6addr_to_sockaddr(&destination.address());
        row.DestinationPrefix.PrefixLength = destination.network_length();

        row.NextHop.Ipv6 = convert_ipv6addr_to_sockaddr(next_hop);

        row.Metric = metric;

        let result = unsafe { CreateIpForwardEntry2(&row) };

        if result == NO_ERROR {
            Ok(())
        } else {
            Err(status(result))
        }
    }

    /// Adds multiple IPv4 routes to the interface, stopping at the first error.
    pub fn add_routes_ipv4(
        &self,
        routes_data: impl IntoIterator<Item = RouteDataIpv4>,
    ) -> Result<(), u32> {
        for rd in routes_data.into_iter().enumerate() {
            self.add_route_ipv4(&rd.1.destination, &rd.1.next_hop, rd.1.metric)?;
        }
        Ok(())
    }

    /// Adds multiple IPv6 routes to the interface, stopping at the first error.
    pub fn add_routes_ipv6(
        &self,
        routes_data: impl IntoIterator<Item = RouteDataIpv6>,
    ) -> Result<(), u32> {
        for rd in routes_data.into_iter().enumerate() {
            self.add_route_ipv6(&rd.1.destination, &rd.1.next_hop, rd.1.metric)?;
        }
        Ok(())
    }

    /// Deletes the IPv4 route matching `destination` and `next_hop`.
    ///
    /// Wraps [`GetIpForwardEntry2`] + [`DeleteIpForwardEntry2`].
    pub fn delete_route_ipv4(
        &self,
        destination: &Ipv4Inet,
        next_hop: &Ipv4Addr,
    ) -> Result<(), u32> {
        let mut row = MIB_IPFORWARD_ROW2::default();
        unsafe { InitializeIpForwardEntry(&mut row) };

        row.InterfaceLuid = self.luid;

        row.DestinationPrefix.Prefix.Ipv4 = convert_ipv4addr_to_sockaddr(&destination.address());
        row.DestinationPrefix.PrefixLength = destination.network_length();

        row.NextHop.Ipv4 = convert_ipv4addr_to_sockaddr(next_hop);

        let result = unsafe { GetIpForwardEntry2(&mut row) };
        if result != NO_ERROR {
            return Err(status(result));
        }

        let result = unsafe { DeleteIpForwardEntry2(&row) };
        if result == NO_ERROR {
            Ok(())
        } else {
            Err(status(result))
        }
    }

    /// Deletes the IPv6 route matching `destination` and `next_hop`.
    ///
    /// Wraps [`GetIpForwardEntry2`] + [`DeleteIpForwardEntry2`].
    pub fn delete_route_ipv6(
        &self,
        destination: &Ipv6Inet,
        next_hop: &Ipv6Addr,
    ) -> Result<(), u32> {
        let mut row = MIB_IPFORWARD_ROW2::default();
        unsafe { InitializeIpForwardEntry(&mut row) };

        row.InterfaceLuid = self.luid;

        row.DestinationPrefix.Prefix.Ipv6 = convert_ipv6addr_to_sockaddr(&destination.address());
        row.DestinationPrefix.PrefixLength = destination.network_length();

        row.NextHop.Ipv6 = convert_ipv6addr_to_sockaddr(next_hop);

        let result = unsafe { GetIpForwardEntry2(&mut row) };
        if result != NO_ERROR {
            return Err(status(result));
        }

        let result = unsafe { DeleteIpForwardEntry2(&row) };

        if result == NO_ERROR {
            Ok(())
        } else {
            Err(status(result))
        }
    }

    /// Sets the IPv4 and IPv6 MTU of the interface.
    pub fn set_iface_config(&self, mtu: u32) -> Result<(), u32> {
        if let Err(e) = self.try_set_mtu(AF_INET, mtu) {
            tracing::warn!("Failed to set IPv4 MTU: {e}");
        }
        if let Err(e) = self.try_set_mtu(AF_INET6, mtu) {
            tracing::warn!("Failed to set IPv6 MTU: {e}");
        }
        Ok(())
    }

    fn try_set_mtu(&self, family: ADDRESS_FAMILY, mut mtu: u32) -> Result<(), u32> {
        let mut row = MIB_IPINTERFACE_ROW {
            Family: family,
            InterfaceLuid: self.luid,
            ..Default::default()
        };

        // SAFETY: `row` carries the address family and LUID; the API fills in the
        // remaining fields of the row.
        let error = unsafe { GetIpInterfaceEntry(&mut row) };
        if error != NO_ERROR {
            if family == AF_INET6 && error == ERROR_NOT_FOUND {
                tracing::debug!(?family, "Couldn't set MTU, maybe IPv6 is disabled.");
            } else {
                tracing::warn!(?family, "Couldn't set MTU: {}", status(error));
            }
            return Err(status(error));
        }

        if family == AF_INET6 {
            // IPv6 requires an MTU of at least 1280.
            mtu = 1280.max(mtu);
        }

        // https://stackoverflow.com/questions/54857292/setipinterfaceentry-returns-error-invalid-parameter
        row.SitePrefixLength = 0;

        row.NlMtu = mtu;

        // SAFETY: `row` was fully populated by the successful GetIpInterfaceEntry.
        let ret = unsafe { SetIpInterfaceEntry(&mut row) };
        if ret == NO_ERROR {
            Ok(())
        } else {
            Err(status(ret))
        }
    }
}
