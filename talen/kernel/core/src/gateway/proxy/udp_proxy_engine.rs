use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};
use dashmap::{DashMap, mapref::entry::Entry};
use smoltcp::wire::{IPV4_HEADER_LEN, UDP_HEADER_LEN, IpProtocol, Ipv4Packet, UdpPacket};

use crate::{
    config::PeerId,
    packet::{PacketType, ZCPacket, ZCPacketType},
};

use super::{
    cidr_table::ProxyCidrTable,
    ip_reassembler::IpReassembler,
    traits::UdpProxyRuntime,
};

#[derive(Debug, Hash, Eq, PartialEq, Clone, Copy)]
pub struct UdpNatKey {
    pub src_socket: SocketAddr,
    pub dst_socket: SocketAddr,
}

impl UdpNatKey {
    pub fn new(src_socket: SocketAddr, dst_socket: SocketAddr) -> Self {
        Self {
            src_socket,
            dst_socket,
        }
    }
}

#[derive(Debug, Clone, Copy, Hash, Eq, PartialEq)]
pub struct UdpNatEntryId(uuid::Uuid);

impl UdpNatEntryId {
    pub fn new() -> Self {
        Self(uuid::Uuid::new_v4())
    }
}

impl Default for UdpNatEntryId {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
pub struct UdpNatEntry {
    id: UdpNatEntryId,
    src_peer_id: PeerId,
    my_peer_id: PeerId,
    src_socket: SocketAddr,
    real_dst_ip: Ipv4Addr,
    mapped_dst_ip: Ipv4Addr,
    virtual_ipv4: Ipv4Addr,
    last_active_time: parking_lot::Mutex<Instant>,
    stopped: AtomicBool,
    denied: bool,
}

impl UdpNatEntry {
    fn new(
        src_peer_id: PeerId,
        my_peer_id: PeerId,
        src_socket: SocketAddr,
        real_dst_ip: Ipv4Addr,
        mapped_dst_ip: Ipv4Addr,
        virtual_ipv4: Ipv4Addr,
        denied: bool,
    ) -> Self {
        Self {
            id: UdpNatEntryId::new(),
            src_peer_id,
            my_peer_id,
            src_socket,
            real_dst_ip,
            mapped_dst_ip,
            virtual_ipv4,
            last_active_time: parking_lot::Mutex::new(Instant::now()),
            stopped: AtomicBool::new(false),
            denied,
        }
    }

    pub fn id(&self) -> UdpNatEntryId {
        self.id
    }

    pub fn is_denied(&self) -> bool {
        self.denied
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Relaxed)
    }

    fn mark_active(&self) {
        *self.last_active_time.lock() = Instant::now();
    }

    fn is_active(&self, ttl: Duration) -> bool {
        self.last_active_time.lock().elapsed() < ttl && !self.is_stopped()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct UdpProxyPeerContext {
    pub virtual_ipv4: Option<Ipv4Addr>,
    pub enable_exit_node: bool,
    pub no_tun: bool,
}

#[derive(Debug)]
pub enum UdpProxyPayload {
    /// Non-fragmented request: the UDP payload is a slice of the original
    /// packet, starting at `offset` bytes after `ZCPacket::payload()` (i.e.
    /// the start of the IPv4 header) with byte length `len`. The service side
    /// consumes the packet and extracts the payload zero-copy.
    InPacket {
        offset: usize,
        len: usize,
    },
    /// Reassembled IP fragments: the local reassembly buffer must be owned.
    Owned(Bytes),
}

#[derive(Debug)]
pub enum UdpProxyAction {
    ForwardToSocket {
        entry_id: UdpNatEntryId,
        dst: SocketAddr,
        payload: UdpProxyPayload,
    },
    Drop,
    Pass,
}

#[derive(Debug)]
pub struct UdpProxyEngine {
    cidr_table: Arc<ProxyCidrTable>,
    nat_table: DashMap<UdpNatKey, Arc<UdpNatEntry>>,
    nat_ids: DashMap<UdpNatEntryId, UdpNatKey>,
    ip_reassembler: IpReassembler,
    entry_ttl: Duration,
    next_ip_id: AtomicU16,
}

impl UdpProxyEngine {
    pub fn new(cidr_table: Arc<ProxyCidrTable>, fragment_timeout: Duration) -> Self {
        Self {
            cidr_table,
            nat_table: DashMap::new(),
            nat_ids: DashMap::new(),
            ip_reassembler: IpReassembler::new(fragment_timeout),
            entry_ttl: Duration::from_secs(180),
            next_ip_id: AtomicU16::new(1),
        }
    }

    pub fn entry_ids(&self) -> Vec<UdpNatEntryId> {
        self.nat_ids.iter().map(|entry| *entry.key()).collect()
    }

    pub fn remove_expired_entries(&self) -> Vec<UdpNatEntryId> {
        let mut removed = Vec::new();
        self.nat_table.retain(|_, entry| {
            if entry.is_active(self.entry_ttl) {
                true
            } else {
                tracing::info!(?entry, "udp nat table entry removed");
                entry.stop();
                self.nat_ids.remove(&entry.id());
                removed.push(entry.id());
                false
            }
        });
        self.nat_table.shrink_to_fit();
        self.nat_ids.shrink_to_fit();
        removed
    }

    pub fn remove_entry(&self, entry_id: UdpNatEntryId) {
        if let Some((_, key)) = self.nat_ids.remove(&entry_id)
            && let Some((_, entry)) = self.nat_table.remove(&key)
        {
            entry.stop();
        }
    }

    pub fn remove_expired_fragments(&self) {
        self.ip_reassembler.remove_expired_packets();
    }

    pub fn handle_peer_packet(
        &self,
        packet: &ZCPacket,
        ctx: UdpProxyPeerContext,
        runtime: &impl UdpProxyRuntime,
    ) -> UdpProxyAction {
        if self.cidr_table.is_empty() && !ctx.enable_exit_node && !ctx.no_tun {
            return UdpProxyAction::Pass;
        }

        let Some(virtual_ipv4) = ctx.virtual_ipv4 else {
            return UdpProxyAction::Pass;
        };
        let Some(hdr) = packet.peer_manager_header() else {
            return UdpProxyAction::Pass;
        };
        let is_exit_node = hdr.is_exit_node();
        if hdr.packet_type != PacketType::Data as u8 || hdr.is_no_proxy() {
            return UdpProxyAction::Pass;
        };

        let Ok(ipv4) = Ipv4Packet::new_checked(packet.payload()) else {
            return UdpProxyAction::Pass;
        };
        if ipv4.version() != 4 || ipv4.next_header() != IpProtocol::Udp {
            return UdpProxyAction::Pass;
        }

        let origin_dst_ip = ipv4.dst_addr();
        let mut real_dst_ip = origin_dst_ip;
        let no_tun_local_virtual_ip =
            ctx.no_tun && Some(origin_dst_ip) == ctx.virtual_ipv4.as_ref().copied();
        if let Some(mapped_real_ip) = self.cidr_table.lookup_v4(origin_dst_ip) {
            real_dst_ip = mapped_real_ip;
        } else if !is_exit_node && !no_tun_local_virtual_ip {
            return UdpProxyAction::Pass;
        }

        let reassembled_buf;
        let (udp_packet, is_reassembled) =
            if IpReassembler::is_packet_fragmented(&ipv4) {
                let Some(buf) = self.ip_reassembler.add_fragment(&ipv4) else {
                    return UdpProxyAction::Drop;
                };
                reassembled_buf = buf;
                let Ok(udp_packet) = UdpPacket::new_checked(reassembled_buf.as_slice()) else {
                    return UdpProxyAction::Pass;
                };
                (udp_packet, true)
            } else {
                let Ok(udp_packet) = UdpPacket::new_checked(ipv4.payload()) else {
                    return UdpProxyAction::Pass;
                };
                (udp_packet, false)
            };

        let dst_socket = if runtime.is_ip_local_virtual_ip(&IpAddr::V4(real_dst_ip)) {
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), udp_packet.dst_port())
        } else {
            SocketAddr::new(real_dst_ip.into(), udp_packet.dst_port())
        };

        tracing::trace!(
            ?packet,
            ?ipv4,
            ?udp_packet,
            "udp nat packet request received"
        );

        let nat_key = UdpNatKey::new(
            SocketAddr::new(ipv4.src_addr().into(), udp_packet.src_port()),
            SocketAddr::new(origin_dst_ip.into(), udp_packet.dst_port()),
        );
        let deny_dst = SocketAddr::new(real_dst_ip.into(), udp_packet.dst_port());
        let nat_entry = match self.nat_table.entry(nat_key) {
            Entry::Occupied(entry) => entry.get().clone(),
            Entry::Vacant(entry) => {
                let denied = runtime.should_deny_udp_proxy(deny_dst);
                let nat_entry = Arc::new(UdpNatEntry::new(
                    hdr.from_peer_id.get(),
                    hdr.to_peer_id.get(),
                    nat_key.src_socket,
                    real_dst_ip,
                    origin_dst_ip,
                    virtual_ipv4,
                    denied,
                ));
                self.nat_ids.insert(nat_entry.id(), nat_key);
                tracing::debug!(?packet, ?ipv4, ?udp_packet, "udp nat table entry created");
                entry.insert(nat_entry).clone()
            }
        };

        if nat_entry.is_denied() {
            tracing::debug!(
                dst_port = udp_packet.dst_port(),
                "dst socket is in running listeners, ignore it"
            );
            return UdpProxyAction::Drop;
        }

        nat_entry.mark_active();
        let payload = if is_reassembled {
            UdpProxyPayload::Owned(Bytes::copy_from_slice(udp_packet.payload()))
        } else {
            // Non-fragmented: record where the UDP payload lives inside the
            // original packet so the service side can extract it zero-copy
            // after consuming the packet. IPv4 may carry options, so use
            // `header_len()` instead of a fixed 20.
            UdpProxyPayload::InPacket {
                offset: ipv4.header_len() as usize + UDP_HEADER_LEN,
                len: udp_packet.payload().len(),
            }
        };
        UdpProxyAction::ForwardToSocket {
            entry_id: nat_entry.id(),
            dst: dst_socket,
            payload,
        }
    }

    pub fn handle_socket_response(
        &self,
        entry_id: UdpNatEntryId,
        src_socket: SocketAddr,
        payload: &[u8],
        ipv4_mtu: usize,
    ) -> anyhow::Result<UdpProxyResponsePackets> {
        let Some(key) = self.nat_ids.get(&entry_id).map(|entry| *entry.value()) else {
            return Ok(UdpProxyResponsePackets::empty());
        };
        let Some(entry) = self.nat_table.get(&key).map(|entry| entry.clone()) else {
            return Ok(UdpProxyResponsePackets::empty());
        };
        entry.mark_active();

        let SocketAddr::V4(mut src_v4) = src_socket else {
            return Ok(UdpProxyResponsePackets::empty());
        };
        let SocketAddr::V4(nat_src_v4) = entry.src_socket else {
            return Ok(UdpProxyResponsePackets::empty());
        };

        let has_mapped_dst = entry.real_dst_ip != entry.mapped_dst_ip;
        let mut reply_src_ip = *src_v4.ip();
        if has_mapped_dst && reply_src_ip == entry.real_dst_ip {
            reply_src_ip = entry.mapped_dst_ip;
        } else if reply_src_ip.is_loopback() {
            reply_src_ip = entry.virtual_ipv4;
        }
        if has_mapped_dst && reply_src_ip == entry.real_dst_ip {
            reply_src_ip = entry.mapped_dst_ip;
        }
        src_v4.set_ip(reply_src_ip);

        let payload_mtu = ipv4_mtu
            .saturating_sub(IPV4_HEADER_LEN)
            .max(8);
        let payload_mtu = payload_mtu - (payload_mtu % 8);
        let ip_id = self.next_ip_id.fetch_add(1, Ordering::Relaxed);
        compose_udp_ipv4_response(&entry, &src_v4, &nat_src_v4, payload, payload_mtu, ip_id)
    }
}

/// Response packets for a single datagram. `Single` (the common case: the
/// payload fits one IPv4 fragment) avoids allocating a `Vec`.
#[derive(Debug)]
pub enum UdpProxyResponsePackets {
    Single(ZCPacket),
    Fragmented(Vec<ZCPacket>),
}

impl UdpProxyResponsePackets {
    fn empty() -> Self {
        Self::Fragmented(Vec::new())
    }
}

enum UdpProxyResponsePacketsInner {
    Single(Option<ZCPacket>),
    Fragmented(std::vec::IntoIter<ZCPacket>),
}

pub struct UdpProxyResponsePacketsIter {
    inner: UdpProxyResponsePacketsInner,
}

impl Iterator for UdpProxyResponsePacketsIter {
    type Item = ZCPacket;

    fn next(&mut self) -> Option<ZCPacket> {
        match &mut self.inner {
            UdpProxyResponsePacketsInner::Single(slot) => slot.take(),
            UdpProxyResponsePacketsInner::Fragmented(iter) => iter.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.inner {
            UdpProxyResponsePacketsInner::Single(slot) => {
                let n = slot.is_some() as usize;
                (n, Some(n))
            }
            UdpProxyResponsePacketsInner::Fragmented(iter) => iter.size_hint(),
        }
    }
}

impl IntoIterator for UdpProxyResponsePackets {
    type Item = ZCPacket;
    type IntoIter = UdpProxyResponsePacketsIter;

    fn into_iter(self) -> Self::IntoIter {
        let inner = match self {
            Self::Single(packet) => UdpProxyResponsePacketsInner::Single(Some(packet)),
            Self::Fragmented(packets) => {
                UdpProxyResponsePacketsInner::Fragmented(packets.into_iter())
            }
        };
        Self::IntoIter { inner }
    }
}

/// One's-complement partial sum (RFC 1071): sum 16-bit big-endian words of
/// `data` into `sum` without folding carries yet. An odd trailing byte is
/// padded with a zero byte (it becomes the high-order byte of the final word),
/// matching smoltcp's `checksum::data` semantics.
fn checksum_sum(sum: &mut u32, data: &[u8]) {
    let mut i = 0;
    while i + 1 < data.len() {
        *sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        *sum += (data[i] as u32) << 8;
    }
}

/// UDP checksum over an IPv4 pseudo-header plus `udp_header` (8 bytes, with
/// the checksum field zeroed) and `payload`. Bit-exact with smoltcp's
/// `UdpPacket::fill_checksum` over the same stream (covered by tests),
/// needed because the checksum spans the whole datagram while the per-fragment
/// packets are built directly without a contiguous temporary buffer.
fn udp_checksum(
    src_ip: &std::net::Ipv4Addr,
    dst_ip: &std::net::Ipv4Addr,
    udp_len: u16,
    udp_header: &[u8; UDP_HEADER_LEN],
    payload: &[u8],
) -> u16 {
    let mut sum: u32 = 0;
    checksum_sum(&mut sum, &src_ip.octets());
    checksum_sum(&mut sum, &dst_ip.octets());
    checksum_sum(&mut sum, &[0, u8::from(IpProtocol::Udp)]);
    checksum_sum(&mut sum, &udp_len.to_be_bytes());
    checksum_sum(&mut sum, udp_header);
    checksum_sum(&mut sum, payload);
    while sum >> 16 != 0 {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    // A computed checksum of zero must be transmitted as 0xFFFF (zero means
    // "no checksum" on the wire), same as smoltcp's `fill_checksum`.
    let checksum = !(sum as u16);
    if checksum == 0 {
        0xffff
    } else {
        checksum
    }
}

fn compose_udp_ipv4_response(
    entry: &UdpNatEntry,
    src_v4: &SocketAddrV4,
    nat_src_v4: &SocketAddrV4,
    payload: &[u8],
    payload_mtu: usize,
    ip_id: u16,
) -> anyhow::Result<UdpProxyResponsePackets> {
    assert_eq!(0, payload_mtu % 8);

    let udp_len = UDP_HEADER_LEN + payload.len();
    let total_pieces = udp_len.div_ceil(payload_mtu);
    let payload_off = ZCPacketType::NIC.get_packet_offsets().payload_offset;

    // Build the 8-byte UDP header once; the checksum field is zero while the
    // checksum is computed over the whole datagram (header + payload), then
    // filled in. The 8-byte header always lands in the first fragment since
    // payload_mtu >= 8.
    let mut udp_header = [0u8; UDP_HEADER_LEN];
    udp_header[0..2].copy_from_slice(&src_v4.port().to_be_bytes());
    udp_header[2..4].copy_from_slice(&nat_src_v4.port().to_be_bytes());
    udp_header[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    let checksum = udp_checksum(
        src_v4.ip(),
        nat_src_v4.ip(),
        udp_len as u16,
        &udp_header,
        payload,
    );
    udp_header[6..8].copy_from_slice(&checksum.to_be_bytes());

    // Build each fragment directly into its final ZCPacket buffer: no
    // temporary `[u8]` staging buffer and no second copy through
    // `ZCPacket::new_with_payload`.
    let compose_fragment = |off: usize, frag_len: usize| -> anyhow::Result<ZCPacket> {
        let ip_total_len = IPV4_HEADER_LEN + frag_len;
        let mut inner = BytesMut::with_capacity(payload_off + ip_total_len);
        unsafe { inner.set_len(payload_off + ip_total_len) };
        // Same contract as `ZCPacket::new_with_payload`: zero the header area
        // so `peer_manager_header()` classification stays deterministic until
        // `fill_peer_manager_hdr` writes it; the payload area is fully
        // written below before any read.
        inner[..payload_off].fill(0);
        {
            let mut ipv4 = Ipv4Packet::new_unchecked(&mut inner[payload_off..]);
            ipv4.set_version(4);
            ipv4.set_header_len(IPV4_HEADER_LEN as u8);
            ipv4.set_total_len(ip_total_len as u16);
            ipv4.set_ident(ip_id);
            ipv4.clear_flags();
            if total_pieces > 1 {
                ipv4.set_more_frags(off + frag_len < udp_len);
                ipv4.set_frag_offset(off as u16);
            } else {
                ipv4.set_dont_frag(true);
                ipv4.set_frag_offset(0);
            }
            ipv4.set_dscp(0);
            ipv4.set_ecn(0);
            ipv4.set_hop_limit(32);
            ipv4.set_src_addr(*src_v4.ip());
            ipv4.set_dst_addr(*nat_src_v4.ip());
            ipv4.set_next_header(IpProtocol::Udp);
            ipv4.fill_checksum();
        }
        {
            // The UDP stream is the 8-byte header followed by the payload;
            // fragments slice into it at byte offset `off`.
            let udp_region =
                &mut inner[payload_off + IPV4_HEADER_LEN..payload_off + ip_total_len];
            if off == 0 {
                udp_region[..UDP_HEADER_LEN].copy_from_slice(&udp_header);
                udp_region[UDP_HEADER_LEN..frag_len].copy_from_slice(&payload[..frag_len - UDP_HEADER_LEN]);
            } else {
                let start = off - UDP_HEADER_LEN;
                udp_region[..frag_len].copy_from_slice(&payload[start..start + frag_len]);
            }
        }

        let mut packet = ZCPacket::new_from_buf(inner, ZCPacketType::NIC);
        packet.fill_peer_manager_hdr(
            entry.my_peer_id,
            entry.src_peer_id,
            PacketType::Data as u8,
        );
        packet
            .mut_peer_manager_header()
            .expect("peer manager header")
            .set_no_proxy(true);
        Ok(packet)
    };

    if total_pieces == 1 {
        Ok(UdpProxyResponsePackets::Single(compose_fragment(0, udp_len)?))
    } else {
        let mut packets = Vec::with_capacity(total_pieces);
        let mut off = 0;
        while off < udp_len {
            let frag_len = (udp_len - off).min(payload_mtu);
            packets.push(compose_fragment(off, frag_len)?);
            off += frag_len;
        }
        Ok(UdpProxyResponsePackets::Fragmented(packets))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::proxy::{
        cidr_table::{ProxyCidrRule, ProxyCidrSnapshot},
        ip_reassembler::{ComposeIpv4PacketArgs, compose_ipv4_packet},
        traits::{ProxyRuntimeError, ProxyRuntimeInfo, ProxyRuntimeSnapshot, UdpProxyResponseSink},
    };
    use smoltcp::wire::IpAddress;

    struct TestRuntime;

    impl ProxyRuntimeInfo for TestRuntime {
        fn proxy_runtime_snapshot(&self) -> ProxyRuntimeSnapshot {
            ProxyRuntimeSnapshot::default()
        }

        fn is_ip_local_virtual_ip(&self, ip: &IpAddr) -> bool {
            matches!(ip, IpAddr::V4(ip) if *ip == Ipv4Addr::new(10, 144, 144, 204))
        }
    }

    impl UdpProxyRuntime for TestRuntime {
        fn should_deny_udp_proxy(&self, _dst_socket: SocketAddr) -> bool {
            false
        }

        fn udp_response_ipv4_mtu(&self) -> usize {
            1280
        }

        async fn send_udp_to_socket(
            &self,
            _entry_id: UdpNatEntryId,
            _dst: SocketAddr,
            _payload: bytes::Bytes,
            _response_sink: std::sync::Weak<dyn UdpProxyResponseSink>,
        ) -> Result<(), ProxyRuntimeError> {
            Ok(())
        }

        fn close_udp_socket(&self, _entry_id: UdpNatEntryId) {}
    }

    #[test]
    fn socket_response_uses_mapped_source_for_mapped_destination() {
        let table = Arc::new(ProxyCidrTable::from_snapshot(ProxyCidrSnapshot {
            rules: vec![ProxyCidrRule {
                cidr: "10.144.144.204/32".parse().unwrap(),
                mapped_cidr: Some("10.10.10.3/32".parse().unwrap()),
            }],
        }));
        let engine = UdpProxyEngine::new(table, Duration::from_secs(10));

        let mut request =
            vec![0; smoltcp::wire::IPV4_HEADER_LEN + smoltcp::wire::UDP_HEADER_LEN + 7];
        {
            let mut ipv4 = Ipv4Packet::new_unchecked(&mut request);
            ipv4.set_version(4);
            ipv4.set_header_len(smoltcp::wire::IPV4_HEADER_LEN as u8);
            ipv4.set_total_len(
                (smoltcp::wire::IPV4_HEADER_LEN + smoltcp::wire::UDP_HEADER_LEN + 7) as u16,
            );
            ipv4.set_hop_limit(64);
            ipv4.set_next_header(IpProtocol::Udp);
            ipv4.set_src_addr("10.144.144.206".parse().unwrap());
            ipv4.set_dst_addr("10.10.10.3".parse().unwrap());
            ipv4.fill_checksum();
        }
        {
            let mut udp = UdpPacket::new_unchecked(&mut request[smoltcp::wire::IPV4_HEADER_LEN..]);
            udp.set_src_port(53864);
            udp.set_dst_port(12345);
            udp.set_len((smoltcp::wire::UDP_HEADER_LEN + 7) as u16);
            udp.payload_mut().copy_from_slice(b"request");
            udp.fill_checksum(
                &IpAddress::Ipv4("10.144.144.206".parse().unwrap()),
                &IpAddress::Ipv4("10.10.10.3".parse().unwrap()),
            );
        }

        let mut zc = ZCPacket::new_with_payload(&request);
        zc.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);

        let action = engine.handle_peer_packet(
            &zc,
            UdpProxyPeerContext {
                virtual_ipv4: Some("10.144.144.204".parse().unwrap()),
                enable_exit_node: false,
                no_tun: false,
            },
            &TestRuntime,
        );
        let UdpProxyAction::ForwardToSocket {
            entry_id,
            dst: _,
            payload,
        } = action
        else {
            panic!("expected forward action");
        };
        let UdpProxyPayload::InPacket { offset, len } = payload else {
            panic!("expected in-packet payload");
        };
        assert_eq!(offset, smoltcp::wire::IPV4_HEADER_LEN + smoltcp::wire::UDP_HEADER_LEN);
        assert_eq!(len, 7);

        let packets = engine
            .handle_socket_response(entry_id, "127.0.0.1:12345".parse().unwrap(), b"reply", 1280)
            .unwrap();
        let mut packets = packets.into_iter();
        let packet = packets.next().unwrap();
        assert!(packets.next().is_none(), "expected single response packet");
        let ipv4 = Ipv4Packet::new_checked(packet.payload()).unwrap();
        assert_eq!(ipv4.src_addr(), Ipv4Addr::new(10, 10, 10, 3));
        assert_eq!(ipv4.dst_addr(), Ipv4Addr::new(10, 144, 144, 206));
        let udp = UdpPacket::new_checked(ipv4.payload()).unwrap();
        assert_eq!(udp.src_port(), 12345);
        assert_eq!(udp.dst_port(), 53864);
        assert_eq!(udp.payload(), b"reply");
    }

    #[test]
    fn udp_checksum_matches_smoltcp_bit_for_bit() {
        let src: std::net::Ipv4Addr = "10.0.0.1".parse().unwrap();
        let dst: std::net::Ipv4Addr = "192.168.1.2".parse().unwrap();
        for &len in &[0usize, 1, 7, 8, 1232, 1247, 1248, 1249, 4000] {
            let payload: Vec<u8> = (0..len).map(|i| (i * 31 + len * 7) as u8).collect();
            let udp_len = UDP_HEADER_LEN + len;

            let mut header = [0u8; UDP_HEADER_LEN];
            header[0..2].copy_from_slice(&5353u16.to_be_bytes());
            header[2..4].copy_from_slice(&53u16.to_be_bytes());
            header[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            let ours = udp_checksum(&src, &dst, udp_len as u16, &header, &payload);

            let mut buf = vec![0u8; udp_len];
            {
                let mut udp = UdpPacket::new_unchecked(&mut buf);
                udp.set_src_port(5353);
                udp.set_dst_port(53);
                udp.set_len(udp_len as u16);
                udp.payload_mut().copy_from_slice(&payload);
                udp.fill_checksum(
                    &IpAddress::Ipv4(src.into()),
                    &IpAddress::Ipv4(dst.into()),
                );
            }
            let theirs = u16::from_be_bytes([buf[6], buf[7]]);
            assert_eq!(ours, theirs, "checksum mismatch for payload len {len}");
        }
    }

    /// The pre-optimization implementation, kept as a byte-for-byte reference
    /// for the direct-write compose.
    fn compose_udp_ipv4_response_legacy(
        entry: &UdpNatEntry,
        src_v4: &SocketAddrV4,
        nat_src_v4: &SocketAddrV4,
        payload: &[u8],
        payload_mtu: usize,
        ip_id: u16,
    ) -> anyhow::Result<Vec<ZCPacket>> {
        let mut buf = vec![0; IPV4_HEADER_LEN + UDP_HEADER_LEN + payload.len()];
        let udp_start = IPV4_HEADER_LEN;
        let udp_len = UDP_HEADER_LEN + payload.len();
        {
            let mut udp_packet = UdpPacket::new_unchecked(&mut buf[udp_start..udp_start + udp_len]);
            udp_packet.set_src_port(src_v4.port());
            udp_packet.set_dst_port(nat_src_v4.port());
            udp_packet.set_len(udp_len as u16);
            udp_packet.payload_mut().copy_from_slice(payload);
            udp_packet.fill_checksum(
                &IpAddress::Ipv4(*src_v4.ip()),
                &IpAddress::Ipv4(*nat_src_v4.ip()),
            );
        }

        let mut packets = Vec::new();
        compose_ipv4_packet(
            ComposeIpv4PacketArgs {
                buf: &mut buf,
                src_v4: src_v4.ip(),
                dst_v4: nat_src_v4.ip(),
                next_protocol: IpProtocol::Udp,
                payload_len: udp_len,
                payload_mtu,
                ip_id,
            },
            |buf| {
                let mut packet = ZCPacket::new_with_payload(buf);
                packet.fill_peer_manager_hdr(
                    entry.my_peer_id,
                    entry.src_peer_id,
                    PacketType::Data as u8,
                );
                packet
                    .mut_peer_manager_header()
                    .expect("peer manager header")
                    .set_no_proxy(true);
                packets.push(packet);
                Ok(())
            },
        )?;

        Ok(packets)
    }

    #[test]
    fn compose_matches_legacy_implementation_byte_for_byte() {
        let entry = UdpNatEntry::new(
            1,
            2,
            "10.144.144.206:53864".parse().unwrap(),
            "10.10.10.3".parse().unwrap(),
            "10.10.10.3".parse().unwrap(),
            "10.144.144.204".parse().unwrap(),
            false,
        );
        let src_v4 = SocketAddrV4::new("10.0.0.5".parse().unwrap(), 12345);
        let nat_src_v4 = SocketAddrV4::new("10.144.144.206".parse().unwrap(), 53864);
        for &payload_len in &[1232usize, 1248, 1249, 2000, 4000] {
            let payload: Vec<u8> = (0..payload_len).map(|i| (i * 13 + 7) as u8).collect();

            let new = compose_udp_ipv4_response(
                &entry, &src_v4, &nat_src_v4, &payload, 1256, 42,
            )
            .unwrap();
            let legacy = compose_udp_ipv4_response_legacy(
                &entry, &src_v4, &nat_src_v4, &payload, 1256, 42,
            )
            .unwrap();

            let new: Vec<Vec<u8>> = new.into_iter().map(|p| p.inner().to_vec()).collect();
            let legacy: Vec<Vec<u8>> = legacy.into_iter().map(|p| p.inner().to_vec()).collect();
            assert_eq!(new.len(), legacy.len(), "payload len {payload_len}");
            assert_eq!(new, legacy, "payload len {payload_len}");
        }
    }

    #[test]
    fn single_fragment_response_uses_single_variant() {
        let entry = UdpNatEntry::new(
            1,
            2,
            "10.144.144.206:53864".parse().unwrap(),
            "10.10.10.3".parse().unwrap(),
            "10.10.10.3".parse().unwrap(),
            "10.144.144.204".parse().unwrap(),
            false,
        );
        let src_v4 = SocketAddrV4::new("10.0.0.5".parse().unwrap(), 12345);
        let nat_src_v4 = SocketAddrV4::new("10.144.144.206".parse().unwrap(), 53864);
        let packets = compose_udp_ipv4_response(
            &entry,
            &src_v4,
            &nat_src_v4,
            &[0u8; 1232],
            1256,
            1,
        )
        .unwrap();
        assert!(matches!(packets, UdpProxyResponsePackets::Single(_)));
        assert_eq!(packets.into_iter().count(), 1);
    }

    #[test]
    fn fragmented_request_forwards_owned_reassembled_payload() {
        let table = Arc::new(ProxyCidrTable::from_snapshot(ProxyCidrSnapshot {
            rules: vec![ProxyCidrRule {
                cidr: "10.144.144.204/32".parse().unwrap(),
                mapped_cidr: Some("10.10.10.3/32".parse().unwrap()),
            }],
        }));
        let engine = UdpProxyEngine::new(table, Duration::from_secs(10));

        let udp_payload: Vec<u8> = (0..3000).map(|i| (i * 11 + 3) as u8).collect();
        let udp_len = UDP_HEADER_LEN + udp_payload.len();
        let mut udp_stream = vec![0u8; udp_len];
        {
            let mut udp = UdpPacket::new_unchecked(&mut udp_stream);
            udp.set_src_port(53864);
            udp.set_dst_port(12345);
            udp.set_len(udp_len as u16);
            udp.payload_mut().copy_from_slice(&udp_payload);
            udp.fill_checksum(
                &IpAddress::Ipv4("10.144.144.206".parse().unwrap()),
                &IpAddress::Ipv4("10.10.10.3".parse().unwrap()),
            );
        }

        let build_fragment = |off: usize, frag_len: usize, more_frags: bool| -> Vec<u8> {
            let ip_total_len = IPV4_HEADER_LEN + frag_len;
            let mut buf = vec![0u8; ip_total_len];
            let mut ipv4 = Ipv4Packet::new_unchecked(&mut buf);
            ipv4.set_version(4);
            ipv4.set_header_len(IPV4_HEADER_LEN as u8);
            ipv4.set_total_len(ip_total_len as u16);
            ipv4.set_ident(7);
            ipv4.clear_flags();
            ipv4.set_more_frags(more_frags);
            ipv4.set_frag_offset(off as u16);
            ipv4.set_hop_limit(64);
            ipv4.set_src_addr("10.144.144.206".parse().unwrap());
            ipv4.set_dst_addr("10.10.10.3".parse().unwrap());
            ipv4.set_next_header(IpProtocol::Udp);
            ipv4.fill_checksum();
            buf[IPV4_HEADER_LEN..].copy_from_slice(&udp_stream[off..off + frag_len]);
            buf
        };

        let make_packet = |bytes: &[u8]| {
            let mut zc = ZCPacket::new_with_payload(bytes);
            zc.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
            zc
        };
        let ctx = UdpProxyPeerContext {
            virtual_ipv4: Some("10.144.144.204".parse().unwrap()),
            enable_exit_node: false,
            no_tun: false,
        };

        // First fragment: reassembly is incomplete, so the packet is dropped.
        let first = make_packet(&build_fragment(0, 1256, true));
        assert!(matches!(
            engine.handle_peer_packet(&first, ctx, &TestRuntime),
            UdpProxyAction::Drop
        ));

        // Second fragment completes reassembly and forwards the full UDP
        // payload as owned bytes.
        let second = make_packet(&build_fragment(1256, udp_len - 1256, false));
        let action = engine.handle_peer_packet(&second, ctx, &TestRuntime);
        let UdpProxyAction::ForwardToSocket { payload, .. } = action else {
            panic!("expected forward action after reassembly");
        };
        match payload {
            UdpProxyPayload::Owned(bytes) => assert_eq!(bytes.as_ref(), udp_payload.as_slice()),
            other => panic!("expected owned reassembled payload, got {other:?}"),
        }
    }
}
