//
// Port of parts of wireguard-windows/tunnel/winipcfg/types.go.
//

use cidr::{Ipv4Inet, Ipv6Inet};
use std::net::{Ipv4Addr, Ipv6Addr};
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN_ADDR_0_0, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN,
    SOCKADDR_IN6,
};

#[derive(Hash, Eq, PartialEq, Debug)]
pub struct RouteDataIpv4 {
    pub destination: Ipv4Inet,
    pub next_hop: Ipv4Addr,
    pub metric: u32,
}

#[derive(Hash, Eq, PartialEq, Debug)]
pub struct RouteDataIpv6 {
    pub destination: Ipv6Inet,
    pub next_hop: Ipv6Addr,
    pub metric: u32,
}

/// Converts an IPv4 address to a WinSock `IN_ADDR`.
#[inline]
pub fn convert_ipv4addr_to_inaddr(ip: &Ipv4Addr) -> IN_ADDR {
    let octets = ip.octets();
    IN_ADDR {
        S_un: IN_ADDR_0 {
            S_un_b: IN_ADDR_0_0 {
                s_b1: octets[0],
                s_b2: octets[1],
                s_b3: octets[2],
                s_b4: octets[3],
            },
        },
    }
}

/// Converts an IPv6 address to a WinSock `IN6_ADDR`.
#[inline]
pub fn convert_ipv6addr_to_inaddr(ip: &Ipv6Addr) -> IN6_ADDR {
    IN6_ADDR {
        u: IN6_ADDR_0 { Byte: ip.octets() },
    }
}

/// Converts an IPv4 address to a WinSock `SOCKADDR_IN`.
pub fn convert_ipv4addr_to_sockaddr(ip: &Ipv4Addr) -> SOCKADDR_IN {
    SOCKADDR_IN {
        sin_family: AF_INET,
        sin_addr: convert_ipv4addr_to_inaddr(ip),
        ..Default::default()
    }
}

/// Converts an IPv6 address to a WinSock `SOCKADDR_IN6`.
pub fn convert_ipv6addr_to_sockaddr(ip: &Ipv6Addr) -> SOCKADDR_IN6 {
    SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        sin6_addr: convert_ipv6addr_to_inaddr(ip),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_sockaddr_carries_octets() {
        let ip = Ipv4Addr::new(192, 168, 1, 10);
        let sockaddr = convert_ipv4addr_to_sockaddr(&ip);

        assert_eq!(sockaddr.sin_family, AF_INET);
        assert_eq!(
            unsafe { sockaddr.sin_addr.S_un.S_addr },
            u32::from_ne_bytes(ip.octets())
        );
    }

    #[test]
    fn ipv6_sockaddr_carries_octets() {
        let ip: Ipv6Addr = "fd00::1234".parse().unwrap();
        let sockaddr = convert_ipv6addr_to_sockaddr(&ip);

        assert_eq!(sockaddr.sin6_family, AF_INET6);
        assert_eq!(unsafe { sockaddr.sin6_addr.u.Byte }, ip.octets());
    }
}
