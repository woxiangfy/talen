use std::sync::Arc;

use dashmap::DashMap;
use prost::Message;
use quanta::Instant;
use snow::params::NoiseParams;
use tokio::sync::{Mutex, OwnedMutexGuard, oneshot};

use crate::{
    config::PeerId,
    foundation::small_map_shard_amount,
    foundation::time::{Duration, timeout},
    packet::{PacketType, ZCPacket},
    peers::{
        conn::{
            peer_map::PeerMap,
            peer_session::{PeerSession, PeerSessionAction, PeerSessionStore, SessionKey},
        },
        context::ArcPeerContext,
        error::Error,
        foreign_network::client::ForeignNetworkClient,
        route::{NextHopPolicy, RoutePeerIdentity},
        util::shrink_dashmap,
    },
    proto::peer_rpc::{PeerConnSessionActionPb, RelayNoiseMsg1Pb, RelayNoiseMsg2Pb},
};

const RELAY_NOISE_VERSION: u32 = 1;
const RELAY_NOISE_PROLOGUE: &[u8] = b"easytier-relay-noise";
const HANDSHAKE_TIMEOUT_SECS: u64 = 5;
const HANDSHAKE_RETRY_BASE_MS: u64 = 200;
const HANDSHAKE_MAX_ATTEMPTS: u32 = 3;
const MAX_PENDING_PACKETS_PER_PEER: usize = 32;
const CAPABILITY_CACHE_TTL: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelayPeerSecureCapability {
    Capable,
    Legacy,
    Unknown,
}

#[derive(Clone, Copy)]
struct CachedPeerCapability {
    capability: RelayPeerSecureCapability,
    fetched_at: Instant,
}

#[derive(Clone)]
pub struct RelayPeerState {
    pub last_active_at: Instant,
    pub failure_count: u32,
    pub next_retry_at: Option<Instant>,
}

impl Default for RelayPeerState {
    fn default() -> Self {
        Self {
            last_active_at: Instant::now(),
            failure_count: 0,
            next_retry_at: None,
        }
    }
}

pub struct RelayPeerMap {
    route_transport: Arc<dyn RelayRouteTransport>,
    context: ArcPeerContext,
    network_name: Arc<str>,
    my_peer_id: PeerId,
    peer_session_store: Arc<PeerSessionStore>,
    states: DashMap<PeerId, RelayPeerState>,
    pending_handshakes: DashMap<PeerId, oneshot::Sender<ZCPacket>>,
    handshake_locks: DashMap<PeerId, Arc<Mutex<()>>>,
    pub(crate) pending_packets: DashMap<PeerId, Vec<(ZCPacket, NextHopPolicy)>>,
    capabilities: DashMap<PeerId, CachedPeerCapability>,

    is_secure_mode_enabled: bool,
    fallback_cipher: Option<Arc<dyn crate::tunnel::encrypt::Encryptor>>,
}

#[async_trait::async_trait]
#[auto_impl::auto_impl(Arc)]
pub trait RelayRouteTransport: Send + Sync {
    async fn get_route_peer_identity(&self, peer_id: PeerId) -> Option<RoutePeerIdentity>;

    async fn send_msg_to_next_hop(
        &self,
        msg: ZCPacket,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<(), Error>;
}

pub struct PeerMapRelayRouteTransport {
    peer_map: Arc<PeerMap>,
    foreign_network_client: Option<Arc<ForeignNetworkClient>>,
}

#[async_trait::async_trait]
impl RelayRouteTransport for PeerMapRelayRouteTransport {
    async fn get_route_peer_identity(&self, peer_id: PeerId) -> Option<RoutePeerIdentity> {
        self.peer_map.get_route_peer_identity(peer_id).await
    }

    async fn send_msg_to_next_hop(
        &self,
        msg: ZCPacket,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<(), Error> {
        let Some(next_hop) = self.peer_map.get_gateway_peer_id(dst_peer_id, policy).await else {
            return Err(Error::RouteError(Some(format!(
                "next hop not found in route for peer {dst_peer_id:?}"
            ))));
        };
        if self.peer_map.has_peer(next_hop) {
            self.peer_map.send_msg_directly(msg, next_hop).await
        } else if let Some(foreign_network_client) = &self.foreign_network_client {
            foreign_network_client.send_msg(msg, next_hop).await
        } else {
            Err(Error::RouteError(Some(format!(
                "next hop not found in direct peer map: {next_hop:?}"
            ))))
        }
    }
}

pub fn new_relay_peer_map(
    peer_map: Arc<PeerMap>,
    foreign_network_client: Option<Arc<ForeignNetworkClient>>,
    context: ArcPeerContext,
    my_peer_id: PeerId,
    peer_session_store: Arc<PeerSessionStore>,
) -> Arc<RelayPeerMap> {
    RelayPeerMap::new(
        Arc::new(PeerMapRelayRouteTransport {
            peer_map,
            foreign_network_client,
        }),
        context,
        my_peer_id,
        peer_session_store,
    )
}

impl RelayPeerMap {
    pub(crate) fn new(
        route_transport: Arc<dyn RelayRouteTransport>,
        context: ArcPeerContext,
        my_peer_id: PeerId,
        peer_session_store: Arc<PeerSessionStore>,
    ) -> Arc<Self> {
        let is_secure_mode_enabled = context
            .secure_mode()
            .map(|cfg| cfg.enabled)
            .unwrap_or(false);
        let fallback_cipher = crate::peers::context::legacy_fallback_encryptor(context.as_ref());
        let network_name: Arc<str> = context.network_name().into();
        Arc::new(Self {
            route_transport,
            context,
            network_name,
            my_peer_id,
            peer_session_store,
            states: DashMap::with_shard_amount(small_map_shard_amount()),
            pending_handshakes: DashMap::with_shard_amount(small_map_shard_amount()),
            handshake_locks: DashMap::with_shard_amount(small_map_shard_amount()),
            pending_packets: DashMap::with_shard_amount(small_map_shard_amount()),
            capabilities: DashMap::with_shard_amount(small_map_shard_amount()),
            is_secure_mode_enabled,
            fallback_cipher,
        })
    }

    pub fn is_secure_mode_enabled(&self) -> bool {
        self.is_secure_mode_enabled
    }

    async fn peer_secure_capability(&self, peer_id: PeerId) -> RelayPeerSecureCapability {
        if let Some(cached) = self.capabilities.get(&peer_id) {
            if Instant::now().duration_since(cached.fetched_at) < CAPABILITY_CACHE_TTL {
                return cached.capability;
            }
        }
        let capability = match self.route_transport.get_route_peer_identity(peer_id).await {
            Some(identity) => match identity.secure_mode {
                Some(true) => RelayPeerSecureCapability::Capable,
                Some(false) => RelayPeerSecureCapability::Legacy,
                None => RelayPeerSecureCapability::Unknown,
            },
            None => RelayPeerSecureCapability::Unknown,
        };
        self.capabilities.insert(
            peer_id,
            CachedPeerCapability {
                capability,
                fetched_at: Instant::now(),
            },
        );
        capability
    }

    pub async fn is_peer_confirmed_legacy(&self, peer_id: PeerId) -> bool {
        self.peer_secure_capability(peer_id).await == RelayPeerSecureCapability::Legacy
    }

    fn get_local_keypair(&self) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let cfg = self
            .context
            .secure_mode()
            .ok_or_else(|| Error::RouteError(Some("secure mode config not set".to_string())))?;
        let private = cfg
            .private_key()
            .map_err(|e| Error::RouteError(Some(format!("invalid private key: {e:?}"))))?;
        let public = cfg
            .public_key()
            .map_err(|e| Error::RouteError(Some(format!("invalid public key: {e:?}"))))?;
        Ok((private.as_bytes().to_vec(), public.as_bytes().to_vec()))
    }

    async fn get_remote_static_pubkey(&self, peer_id: PeerId) -> Result<Vec<u8>, Error> {
        let info = self
            .route_transport
            .get_route_peer_identity(peer_id)
            .await
            .ok_or_else(|| Error::RouteError(Some("route peer info not found".to_string())))?;
        if info.peer_id != peer_id {
            return Err(Error::RouteError(Some(
                "invalid relay peer or static pubkey".to_string(),
            )));
        }
        let pubkey = info
            .noise_static_pubkey
            .ok_or_else(|| Error::RouteError(Some("remote static pubkey not found".to_string())))?;
        Ok(pubkey.to_vec())
    }

    fn get_handshake_lock(&self, peer_id: PeerId) -> Arc<Mutex<()>> {
        self.handshake_locks
            .entry(peer_id)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    async fn send_handshake_packet(
        &self,
        payload: Vec<u8>,
        packet_type: PacketType,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<(), Error> {
        let mut pkt = ZCPacket::new_with_payload(&payload);
        pkt.fill_peer_manager_hdr(self.my_peer_id, dst_peer_id, packet_type as u8);
        pkt.mut_peer_manager_header()
            .unwrap()
            .set_latency_first(matches!(&policy, NextHopPolicy::LeastCost));
        let pkt_len = pkt.buf_len() as u64;
        self.send_via_next_hop(pkt, dst_peer_id, policy).await?;
        self.context.record_control_tx(&self.network_name, pkt_len);
        Ok(())
    }

    async fn send_via_next_hop(
        &self,
        msg: ZCPacket,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<(), Error> {
        self.route_transport
            .send_msg_to_next_hop(msg, dst_peer_id, policy)
            .await
    }

    pub async fn send_msg(
        self: &Arc<Self>,
        mut msg: ZCPacket,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<(), Error> {
        // Forwarded packets belong to the original sender's end-to-end session.
        // Do not establish another session or encrypt them at this hop. Packets
        // already encrypted end-to-end (e.g. legacy RPC fallback) pass through
        // unchanged as well.
        if msg.peer_manager_header().is_some_and(|hdr| {
            hdr.from_peer_id.get() != self.my_peer_id || hdr.is_encrypted()
        }) {
            return self.send_via_next_hop(msg, dst_peer_id, policy).await;
        }

        let now = Instant::now();

        self.states.entry(dst_peer_id).or_default().last_active_at = now;

        if self.is_secure_mode_enabled() {
            let capability = self.peer_secure_capability(dst_peer_id).await;
            if capability == RelayPeerSecureCapability::Legacy {
                let Some(cipher) = self.fallback_cipher.as_ref() else {
                    return Err(Error::RouteError(Some(format!(
                        "peer {dst_peer_id:?} does not support secure mode and relay fallback is disabled"
                    ))));
                };
                let mut encrypt_error = None;
                msg.for_each_packet_mut(|packet| {
                    if encrypt_error.is_none()
                        && let Err(e) = cipher.encrypt(packet)
                    {
                        encrypt_error = Some(e);
                    }
                });
                if let Some(e) = encrypt_error {
                    return Err(Error::RouteError(Some(format!(
                        "legacy relay fallback encrypt failed: {e:?}"
                    ))));
                }
                if self.context.note_legacy_fallback(dst_peer_id) {
                    tracing::warn!(
                        ?dst_peer_id,
                        "secure mode relay peer did not negotiate noise; using network-key legacy fallback"
                    );
                }
            } else {
                match self.ensure_session(dst_peer_id, policy.clone()).await {
                    Ok(session) => {
                        // Allocate sequence numbers only when each fragment reaches
                        // the connection writer, including after pending flush.
                        msg.for_each_packet_mut(|packet| {
                            packet.peer_session = Some(session.clone())
                        });
                    }
                    Err(_) => {
                        // Handshake in progress, buffer the packet instead of dropping it
                        self.buffer_pending_packet(dst_peer_id, msg, policy);
                        return Ok(());
                    }
                }
            }
        }

        self.send_via_next_hop(msg, dst_peer_id, policy).await
    }

    fn buffer_pending_packet(&self, dst_peer_id: PeerId, pkt: ZCPacket, policy: NextHopPolicy) {
        let mut entry = self.pending_packets.entry(dst_peer_id).or_default();
        for packet in pkt.into_batch() {
            if entry.len() >= MAX_PENDING_PACKETS_PER_PEER {
                break;
            }
            entry.push((packet, policy.clone()));
        }
        // silently drop when buffer is full
    }

    async fn flush_pending_packets(&self, dst_peer_id: PeerId, session: Arc<PeerSession>) {
        let packets = self.pending_packets.remove(&dst_peer_id).map(|(_, v)| v);
        let Some(packets) = packets else { return };
        if packets.is_empty() {
            return;
        }

        tracing::debug!(
            ?dst_peer_id,
            count = packets.len(),
            "flushing pending packets after relay handshake"
        );

        for (mut pkt, policy) in packets {
            pkt.peer_session = Some(session.clone());
            let _ = self.send_via_next_hop(pkt, dst_peer_id, policy).await;
        }
    }

    pub fn has_session(&self, dst_peer_id: PeerId) -> bool {
        self.peer_session_store
            .get(&SessionKey::new(self.network_name.clone(), dst_peer_id))
            .is_some()
    }

    pub async fn ensure_session(
        self: &Arc<Self>,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<Arc<PeerSession>, Error> {
        let key = SessionKey::new(self.network_name.clone(), dst_peer_id);
        if let Some(session) = self.peer_session_store.get(&key) {
            return Ok(session);
        }
        if self.peer_secure_capability(dst_peer_id).await == RelayPeerSecureCapability::Legacy
        {
            return Err(Error::RouteError(Some(format!(
                "peer {dst_peer_id:?} does not support secure mode; relay noise handshake skipped"
            ))));
        }

        let lock = self.get_handshake_lock(dst_peer_id);
        if let Ok(guard) = lock.try_lock_owned() {
            let self_clone = self.clone();
            tokio::spawn(async move {
                self_clone
                    .handshake_session(dst_peer_id, policy, Some(guard))
                    .await
            });
        };
        Err(Error::RouteError(Some(
            "relay handshake in progress".to_string(),
        )))
    }

    #[tracing::instrument(skip(self, _lock_guard), level = "debug", ret)]
    pub async fn handshake_session(
        &self,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
        _lock_guard: Option<OwnedMutexGuard<()>>,
    ) -> Result<(), Error> {
        let key = SessionKey::new(self.network_name.clone(), dst_peer_id);
        if let Some(session) = self.peer_session_store.get(&key) {
            self.flush_pending_packets(dst_peer_id, session).await;
            return Ok(());
        }

        if let Some(next_retry_at) = self.states.get(&dst_peer_id).and_then(|v| v.next_retry_at)
            && Instant::now() < next_retry_at
        {
            self.pending_packets.remove(&dst_peer_id);
            return Err(Error::RouteError(Some(
                "relay handshake backoff".to_string(),
            )));
        }

        let mut last_err = None;
        for attempt in 0..HANDSHAKE_MAX_ATTEMPTS {
            let ret = self
                .handshake_session_once(dst_peer_id, policy.clone())
                .await;
            match ret {
                Ok(session) => {
                    self.register_handshake_success(dst_peer_id);
                    self.flush_pending_packets(dst_peer_id, session).await;
                    return Ok(());
                }
                Err(e) => {
                    last_err = Some(e);
                    self.register_handshake_failure(dst_peer_id, attempt);
                    if attempt + 1 < HANDSHAKE_MAX_ATTEMPTS {
                        let backoff = HANDSHAKE_RETRY_BASE_MS.saturating_mul(1 << attempt);
                        crate::foundation::time::sleep(Duration::from_millis(backoff)).await;
                    }
                }
            }
        }

        // All attempts failed, drop buffered packets
        self.pending_packets.remove(&dst_peer_id);

        Err(last_err
            .unwrap_or_else(|| Error::RouteError(Some("relay handshake failed".to_string()))))
    }

    #[tracing::instrument(skip(self), level = "debug", ret)]
    async fn handshake_session_once(
        &self,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<Arc<PeerSession>, Error> {
        let session_key = SessionKey::new(self.network_name.clone(), dst_peer_id);
        let (local_private_key, _local_public_key) = self.get_local_keypair()?;
        let remote_static = self.get_remote_static_pubkey(dst_peer_id).await?;
        let params: NoiseParams = "Noise_IK_25519_ChaChaPoly_SHA256"
            .parse()
            .map_err(|e| Error::RouteError(Some(format!("parse noise params failed: {e:?}"))))?;

        let builder = snow::Builder::new(params);
        let mut hs = builder
            .prologue(RELAY_NOISE_PROLOGUE)
            .map_err(|e| Error::RouteError(Some(format!("set prologue failed: {e:?}"))))?
            .local_private_key(&local_private_key)
            .map_err(|e| Error::RouteError(Some(format!("set local key failed: {e:?}"))))?
            .remote_public_key(&remote_static)
            .map_err(|e| Error::RouteError(Some(format!("set remote key failed: {e:?}"))))?
            .build_initiator()
            .map_err(|e| Error::RouteError(Some(format!("build initiator failed: {e:?}"))))?;

        let a_session_generation = self
            .peer_session_store
            .get(&session_key)
            .map(|s| s.session_generation());
        let a_conn_id = uuid::Uuid::new_v4();
        let msg1_pb = RelayNoiseMsg1Pb {
            version: RELAY_NOISE_VERSION,
            a_session_generation,
            a_conn_id: Some(a_conn_id.into()),
            client_encryption_algorithm: self.context.flags().encryption_algorithm,
        };
        let payload = msg1_pb.encode_to_vec();
        let mut out = vec![0u8; 4096];
        let out_len = hs
            .write_message(&payload, &mut out)
            .map_err(|e| Error::RouteError(Some(format!("noise write msg1 failed: {e:?}"))))?;
        let (tx, rx) = oneshot::channel();
        self.pending_handshakes.insert(dst_peer_id, tx);

        let send_res = self
            .send_handshake_packet(
                out[..out_len].to_vec(),
                PacketType::RelayHandshake,
                dst_peer_id,
                policy,
            )
            .await;

        if send_res.is_err() {
            self.pending_handshakes.remove(&dst_peer_id);
        }
        send_res?;
        let msg2_pkt = match timeout(Duration::from_secs(HANDSHAKE_TIMEOUT_SECS), rx).await {
            Ok(Ok(pkt)) => pkt,
            Ok(Err(_)) => {
                self.pending_handshakes.remove(&dst_peer_id);
                return Err(Error::RouteError(Some(
                    "relay handshake canceled".to_string(),
                )));
            }
            Err(_) => {
                self.pending_handshakes.remove(&dst_peer_id);
                return Err(Error::RouteError(Some(
                    "relay handshake timeout".to_string(),
                )));
            }
        };

        let msg2_pb = self.decode_handshake_message::<RelayNoiseMsg2Pb>(
            PacketType::RelayHandshakeAck,
            &mut hs,
            msg2_pkt,
        )?;
        if msg2_pb.a_conn_id_echo != Some(a_conn_id.into()) {
            return Err(Error::RouteError(Some(
                "relay msg2 conn_id_echo mismatch".to_string(),
            )));
        }

        let action = PeerConnSessionActionPb::try_from(msg2_pb.action)
            .map_err(|_| Error::RouteError(Some("invalid session action".to_string())))?;
        let session_action = match action {
            PeerConnSessionActionPb::Join => PeerSessionAction::Join,
            PeerConnSessionActionPb::Sync => PeerSessionAction::Sync,
            PeerConnSessionActionPb::Create => PeerSessionAction::Create,
        };
        let remote_static_key = if remote_static.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&remote_static);
            Some(key)
        } else {
            None
        };
        let root_key_bytes = msg2_pb
            .root_key_32
            .as_deref()
            .filter(|v| v.len() == 32)
            .map(|v| {
                let mut key_bytes = [0u8; 32];
                key_bytes.copy_from_slice(v);
                key_bytes
            });
        let algo = self.context.flags().encryption_algorithm;
        let session = self
            .peer_session_store
            .apply_initiator_action(
                &session_key,
                session_action,
                msg2_pb.b_session_generation,
                root_key_bytes,
                msg2_pb.initial_epoch,
                algo,
                msg2_pb.server_encryption_algorithm.clone(),
                remote_static_key,
            )
            .map_err(|e| Error::RouteError(Some(format!("{e:?}"))))?;

        Ok(session)
    }

    fn register_handshake_success(&self, dst_peer_id: PeerId) {
        let mut entry = self.states.entry(dst_peer_id).or_default();
        entry.failure_count = 0;
        entry.next_retry_at = None;
    }

    fn register_handshake_failure(&self, dst_peer_id: PeerId, attempt: u32) {
        let mut entry = self.states.entry(dst_peer_id).or_default();
        entry.failure_count = entry.failure_count.saturating_add(1);
        let backoff = HANDSHAKE_RETRY_BASE_MS.saturating_mul(1 << attempt);
        entry.next_retry_at = Some(Instant::now() + Duration::from_millis(backoff));
    }

    fn decode_handshake_message<MsgT: Message + Default>(
        &self,
        expected_type: PacketType,
        hs: &mut snow::HandshakeState,
        pkt: ZCPacket,
    ) -> Result<MsgT, Error> {
        let hdr = pkt.peer_manager_header().ok_or_else(|| {
            Error::RouteError(Some("packet without peer manager header".to_string()))
        })?;
        if hdr.packet_type != expected_type as u8 {
            return Err(Error::RouteError(Some("packet type mismatch".to_string())));
        }
        let mut out = vec![0u8; 4096];
        let out_len = hs
            .read_message(pkt.payload(), &mut out)
            .map_err(|e| Error::RouteError(Some(format!("noise read msg failed: {e:?}"))))?;
        let msg = MsgT::decode(&out[..out_len])
            .map_err(|e| Error::RouteError(Some(format!("decode message failed: {e:?}"))))?;
        Ok(msg)
    }

    pub async fn handle_handshake_packet(&self, packet: ZCPacket) -> Result<(), Error> {
        let hdr = packet
            .peer_manager_header()
            .ok_or_else(|| Error::RouteError(Some("packet without header".to_string())))?;
        let src_peer_id = hdr.from_peer_id.get();
        self.context
            .record_control_rx(&self.network_name, packet.buf_len() as u64);
        match hdr.packet_type {
            x if x == PacketType::RelayHandshake as u8 => {
                tracing::debug!("handle_relay_msg1 from {:?}", src_peer_id);
                self.handle_relay_msg1(packet, src_peer_id).await
            }
            x if x == PacketType::RelayHandshakeAck as u8 => {
                if let Some((_, sender)) = self.pending_handshakes.remove(&src_peer_id) {
                    let _ = sender.send(packet);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    async fn handle_relay_msg1(&self, msg1: ZCPacket, remote_peer_id: PeerId) -> Result<(), Error> {
        if !self.is_secure_mode_enabled() {
            tracing::debug!(
                ?remote_peer_id,
                "secure mode disabled locally, rejecting relay handshake"
            );
            return Err(Error::RouteError(Some(
                "secure mode disabled locally, rejecting relay handshake".to_string(),
            )));
        }
        if self.peer_secure_capability(remote_peer_id).await
            == RelayPeerSecureCapability::Legacy
        {
            tracing::debug!(
                ?remote_peer_id,
                "relay handshake initiator does not advertise secure mode, rejecting"
            );
            return Err(Error::RouteError(Some(
                "relay handshake initiator does not advertise secure mode".to_string(),
            )));
        }
        let header = msg1
            .peer_manager_header()
            .ok_or_else(|| Error::RouteError(Some("packet without header".to_string())))?;
        let ack_policy = if header.is_latency_first() || header.forward_counter > 0 {
            // Older peers do not mark latency-first handshakes. A forwarded
            // request must still avoid the stale direct-peer shortcut.
            NextHopPolicy::LeastCost
        } else {
            NextHopPolicy::LeastHop
        };

        // Check for bidirectional handshake race condition.
        // If we are also waiting for a RelayHandshakeAck from this peer,
        // use deterministic rule: the peer with smaller peer_id becomes initiator.
        if self.pending_handshakes.contains_key(&remote_peer_id) {
            // We have a pending handshake as initiator.
            // If remote_peer_id < my_peer_id, remote should be initiator, we should be responder.
            // Cancel our pending handshake and proceed as responder.
            if remote_peer_id < self.my_peer_id {
                tracing::debug!(
                    ?remote_peer_id,
                    my_peer_id = ?self.my_peer_id,
                    "bidirectional handshake race: yielding initiator role to smaller peer_id"
                );
                // Remove our pending handshake
                self.pending_handshakes.remove(&remote_peer_id);
            } else {
                // We have smaller peer_id, we should remain initiator.
                // Ignore this RelayHandshake and let our initiator flow complete.
                tracing::debug!(
                    ?remote_peer_id,
                    my_peer_id = ?self.my_peer_id,
                    "bidirectional handshake race: keeping initiator role due to smaller peer_id"
                );
                return Err(Error::RouteError(Some(
                    "bidirectional handshake race: we are initiator".to_string(),
                )));
            }
        }

        let (local_private_key, _local_public_key) = self.get_local_keypair()?;
        let params: NoiseParams = "Noise_IK_25519_ChaChaPoly_SHA256"
            .parse()
            .map_err(|e| Error::RouteError(Some(format!("parse noise params failed: {e:?}"))))?;
        let builder = snow::Builder::new(params);
        let mut hs = builder
            .prologue(RELAY_NOISE_PROLOGUE)
            .map_err(|e| Error::RouteError(Some(format!("set prologue failed: {e:?}"))))?
            .local_private_key(&local_private_key)
            .map_err(|e| Error::RouteError(Some(format!("set local key failed: {e:?}"))))?
            .build_responder()
            .map_err(|e| Error::RouteError(Some(format!("build responder failed: {e:?}"))))?;

        let msg1_pb = self.decode_handshake_message::<RelayNoiseMsg1Pb>(
            PacketType::RelayHandshake,
            &mut hs,
            msg1,
        )?;
        let remote_static = hs
            .get_remote_static()
            .map(|x: &[u8]| x.to_vec())
            .unwrap_or_default();
        let remote_static_key = if remote_static.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&remote_static);
            Some(key)
        } else {
            None
        };

        // Verify initiator's static public key matches the expected key from route info
        let expected_pubkey = self.get_remote_static_pubkey(remote_peer_id).await?;
        if remote_static != expected_pubkey {
            return Err(Error::RouteError(Some(format!(
                "responder: initiator static pubkey mismatch for peer {}, expected {} bytes, got {} bytes",
                remote_peer_id,
                expected_pubkey.len(),
                remote_static.len()
            ))));
        }

        let algo = self.context.flags().encryption_algorithm;
        let key = SessionKey::new(self.network_name.clone(), remote_peer_id);
        let upsert = self
            .peer_session_store
            .upsert_responder_session(
                &key,
                msg1_pb.a_session_generation,
                algo.clone(),
                msg1_pb.client_encryption_algorithm.clone(),
                remote_static_key,
            )
            .map_err(|e| Error::RouteError(Some(format!("{e:?}"))))?;
        let msg2_pb = RelayNoiseMsg2Pb {
            action: match upsert.action {
                PeerSessionAction::Join => PeerConnSessionActionPb::Join as i32,
                PeerSessionAction::Sync => PeerConnSessionActionPb::Sync as i32,
                PeerSessionAction::Create => PeerConnSessionActionPb::Create as i32,
            },
            b_session_generation: upsert.session_generation,
            root_key_32: upsert.root_key.map(|k| k.to_vec()),
            initial_epoch: upsert.initial_epoch,
            b_conn_id: Some(uuid::Uuid::new_v4().into()),
            a_conn_id_echo: msg1_pb.a_conn_id,
            server_encryption_algorithm: algo,
        };
        let payload = msg2_pb.encode_to_vec();
        let mut out = vec![0u8; 4096];
        let out_len = hs
            .write_message(&payload, &mut out)
            .map_err(|e| Error::RouteError(Some(format!("noise write msg2 failed: {e:?}"))))?;

        self.register_handshake_success(remote_peer_id);

        self.send_handshake_packet(
            out[..out_len].to_vec(),
            PacketType::RelayHandshakeAck,
            remote_peer_id,
            ack_policy,
        )
        .await?;

        // Flush any packets buffered while waiting for the handshake to complete
        self.flush_pending_packets(remote_peer_id, upsert.session)
            .await;

        Ok(())
    }

    pub async fn decrypt_if_needed(self: &Arc<Self>, packet: &mut ZCPacket) -> Result<bool, Error> {
        if !self.is_secure_mode_enabled() {
            return Ok(false);
        }
        let hdr = packet
            .peer_manager_header()
            .ok_or_else(|| Error::RouteError(Some("packet without header".to_string())))?;
        let from_peer_id = hdr.from_peer_id.get();
        let handshake_policy = if hdr.is_latency_first() || hdr.forward_counter > 0 {
            NextHopPolicy::LeastCost
        } else {
            NextHopPolicy::LeastHop
        };
        let key = SessionKey::new(self.network_name.clone(), from_peer_id);
        let Some(session) = self.peer_session_store.get(&key) else {
            tracing::debug!(
                "relay session not found for peer {}, try handshake",
                from_peer_id
            );
            self.ensure_session(from_peer_id, handshake_policy).await?;
            return Ok(false);
        };
        let now = Instant::now();
        let mut entry = self.states.entry(from_peer_id).or_default();
        entry.last_active_at = now;
        session.decrypt_payload(from_peer_id, self.my_peer_id, packet)?;
        Ok(true)
    }

    pub fn evict_idle_sessions(&self, idle: Duration) {
        let now = Instant::now();
        let mut to_remove = Vec::new();
        for entry in self.states.iter() {
            if now.duration_since(entry.last_active_at) > idle {
                to_remove.push(*entry.key());
            }
        }
        for peer_id in to_remove {
            self.states.remove(&peer_id);
            self.pending_handshakes.remove(&peer_id);
            self.handshake_locks.remove(&peer_id);
            self.pending_packets.remove(&peer_id);
            self.capabilities.remove(&peer_id);
        }
        shrink_dashmap(&self.states, None);
        shrink_dashmap(&self.pending_handshakes, None);
        shrink_dashmap(&self.handshake_locks, None);
        shrink_dashmap(&self.pending_packets, None);
        shrink_dashmap(&self.capabilities, None);
    }

    pub fn has_state(&self, peer_id: PeerId) -> bool {
        self.states.contains_key(&peer_id)
    }

    /// Remove relay-specific state for a specific peer.
    /// This does NOT remove the session from PeerSessionStore, because the
    /// session lifecycle is independent of any particular connection type
    /// (relay or direct). The session may still be used by direct connections
    /// or for fast reconnection (Join instead of Create).
    pub fn remove_peer(&self, peer_id: PeerId) {
        self.states.remove(&peer_id);
        self.pending_handshakes.remove(&peer_id);
        self.handshake_locks.remove(&peer_id);
        self.pending_packets.remove(&peer_id);
        self.capabilities.remove(&peer_id);
        shrink_dashmap(&self.states, None);
        shrink_dashmap(&self.pending_handshakes, None);
        shrink_dashmap(&self.handshake_locks, None);
        shrink_dashmap(&self.pending_packets, None);
        shrink_dashmap(&self.capabilities, None);

        tracing::debug!(?peer_id, "RelayPeerMap removed peer relay state");
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex as StdMutex, Weak};

    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
    use x25519_dalek::{PublicKey, StaticSecret};

    use super::*;
    use crate::{
        peers::conn::peer_conn::PeerSessionTunnelFilter,
        peers::context::{ArcPeerContext, NetworkIdentity, PeerContext},
        proto::common::{Flags, SecureModeConfig},
        tunnel::filter::TunnelFilter,
    };

    struct RelayTestContext {
        network_identity: NetworkIdentity,
        secure_mode: SecureModeConfig,
        flags: Flags,
    }

    impl PeerContext for RelayTestContext {
        fn network_identity(&self) -> NetworkIdentity {
            self.network_identity.clone()
        }

        fn secure_mode(&self) -> Option<SecureModeConfig> {
            Some(self.secure_mode.clone())
        }

        fn flags(&self) -> Flags {
            self.flags.clone()
        }
    }

    struct TestRelayTransport {
        remote: StdMutex<Option<Weak<RelayPeerMap>>>,
        remote_pubkey: Vec<u8>,
        ack_policies: StdMutex<Vec<NextHopPolicy>>,
        packets: StdMutex<Vec<ZCPacket>>,
        batch_lengths: StdMutex<Vec<usize>>,
        packet_gate: StdMutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
        capability: StdMutex<Option<bool>>,
    }

    impl TestRelayTransport {
        fn new(remote_pubkey: Vec<u8>) -> Self {
            Self {
                remote: StdMutex::new(None),
                remote_pubkey,
                ack_policies: StdMutex::new(Vec::new()),
                packets: StdMutex::new(Vec::new()),
                batch_lengths: StdMutex::new(Vec::new()),
                packet_gate: StdMutex::new(None),
                capability: StdMutex::new(Some(true)),
            }
        }

        fn set_capability(&self, capability: Option<bool>) {
            *self.capability.lock().unwrap() = capability;
        }

        fn set_remote(&self, remote: &Arc<RelayPeerMap>) {
            *self.remote.lock().unwrap() = Some(Arc::downgrade(remote));
        }

        fn pause_next_packet(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
            let (entered_tx, entered_rx) = oneshot::channel();
            let (resume_tx, resume_rx) = oneshot::channel();
            *self.packet_gate.lock().unwrap() = Some((entered_tx, resume_rx));
            (entered_rx, resume_tx)
        }
    }

    #[async_trait::async_trait]
    impl RelayRouteTransport for TestRelayTransport {
        async fn get_route_peer_identity(&self, peer_id: PeerId) -> Option<RoutePeerIdentity> {
            Some(RoutePeerIdentity {
                peer_id,
                noise_static_pubkey: self.remote_pubkey.as_slice().try_into().ok(),
                is_credential_peer: false,
                secure_mode: *self.capability.lock().unwrap(),
            })
        }

        async fn send_msg_to_next_hop(
            &self,
            msg: ZCPacket,
            _dst_peer_id: PeerId,
            policy: NextHopPolicy,
        ) -> Result<(), Error> {
            let packet_type = msg.peer_manager_header().unwrap().packet_type;
            if packet_type != PacketType::RelayHandshake as u8
                && packet_type != PacketType::RelayHandshakeAck as u8
            {
                let gate = self.packet_gate.lock().unwrap().take();
                if let Some((entered, resume)) = gate {
                    entered.send(()).unwrap();
                    resume.await.unwrap();
                }
                self.batch_lengths.lock().unwrap().push(msg.batch_len());
                let filter = PeerSessionTunnelFilter::new_with_peer(0, false);
                for packet in msg.into_batch() {
                    if let Some(packet) = filter.before_send(packet) {
                        self.packets.lock().unwrap().push(packet);
                    }
                }
                return Ok(());
            }
            if packet_type == PacketType::RelayHandshakeAck as u8 {
                self.ack_policies.lock().unwrap().push(policy.clone());
                if matches!(policy, NextHopPolicy::LeastHop) {
                    return Ok(());
                }
            }

            let remote = self
                .remote
                .lock()
                .unwrap()
                .as_ref()
                .and_then(Weak::upgrade)
                .ok_or_else(|| Error::RouteError(Some("test relay is unavailable".to_owned())))?;
            remote.handle_handshake_packet(msg).await
        }
    }

    fn relay_test_context(seed: u8) -> (ArcPeerContext, Vec<u8>) {
        let private = StaticSecret::from([seed; 32]);
        let public = PublicKey::from(&private);
        let context = RelayTestContext {
            network_identity: NetworkIdentity {
                network_name: "test".to_owned(),
                network_secret: Some("secret".to_owned()),
                network_secret_digest: None,
            },
            secure_mode: SecureModeConfig {
                enabled: true,
                local_private_key: Some(BASE64_STANDARD.encode(private.as_bytes())),
                local_public_key: Some(BASE64_STANDARD.encode(public.as_bytes())),
                strict: false,
            },
            flags: Flags {
                enable_encryption: true,
                encryption_algorithm: "aes-gcm".to_owned(),
                ..Default::default()
            },
        };
        (Arc::new(context), public.as_bytes().to_vec())
    }

    fn relay_test_pair() -> (
        Arc<RelayPeerMap>,
        Arc<RelayPeerMap>,
        Arc<TestRelayTransport>,
        Arc<TestRelayTransport>,
    ) {
        let (context_a, pubkey_a) = relay_test_context(1);
        let (context_b, pubkey_b) = relay_test_context(2);
        let transport_a = Arc::new(TestRelayTransport::new(pubkey_b));
        let transport_b = Arc::new(TestRelayTransport::new(pubkey_a));
        let relay_a = RelayPeerMap::new(
            transport_a.clone(),
            context_a,
            1,
            Arc::new(PeerSessionStore::new()),
        );
        let relay_b = RelayPeerMap::new(
            transport_b.clone(),
            context_b,
            2,
            Arc::new(PeerSessionStore::new()),
        );
        transport_a.set_remote(&relay_b);
        transport_b.set_remote(&relay_a);
        (relay_a, relay_b, transport_a, transport_b)
    }

    #[derive(Default)]
    struct ForwardedPacketTransport {
        packets: StdMutex<Vec<(ZCPacket, PeerId, NextHopPolicy)>>,
    }

    #[async_trait::async_trait]
    impl RelayRouteTransport for ForwardedPacketTransport {
        async fn get_route_peer_identity(&self, _peer_id: PeerId) -> Option<RoutePeerIdentity> {
            None
        }

        async fn send_msg_to_next_hop(
            &self,
            msg: ZCPacket,
            dst_peer_id: PeerId,
            policy: NextHopPolicy,
        ) -> Result<(), Error> {
            self.packets
                .lock()
                .unwrap()
                .push((msg, dst_peer_id, policy));
            Ok(())
        }
    }

    #[tokio::test]
    async fn secure_relay_forwards_remote_packets_without_changing_payload() {
        let (context, _) = relay_test_context(2);
        let transport = Arc::new(ForwardedPacketTransport::default());
        let relay = RelayPeerMap::new(
            transport.clone(),
            context,
            2,
            Arc::new(PeerSessionStore::new()),
        );

        for packet_type in [
            PacketType::RelayHandshake,
            PacketType::RelayHandshakeAck,
            PacketType::Data,
        ] {
            let mut packet = ZCPacket::new_with_payload(b"end-to-end payload");
            packet.fill_peer_manager_hdr(1, 3, packet_type as u8);
            if matches!(packet_type, PacketType::Data) {
                packet
                    .mut_peer_manager_header()
                    .unwrap()
                    .set_encrypted(true);
            }
            let expected = packet.clone();
            relay
                .send_msg(packet, 3, NextHopPolicy::LeastCost)
                .await
                .unwrap();

            let mut packets = transport.packets.lock().unwrap();
            assert_eq!(
                packets.len(),
                1,
                "forwarded packet was held for a local handshake"
            );
            let (forwarded, destination, policy) = packets.pop().unwrap();
            assert_eq!(forwarded.into_bytes(), expected.into_bytes());
            assert_eq!(destination, 3);
            assert!(matches!(policy, NextHopPolicy::LeastCost));
        }
    }

    #[tokio::test]
    async fn latency_first_handshake_returns_ack_over_least_cost_route() {
        let (relay_a, relay_b, _, transport_b) = relay_test_pair();

        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            relay_a.handshake_session(2, NextHopPolicy::LeastCost, None),
        )
        .await
        .expect("relay handshake ack used the blackholed least-hop route")
        .unwrap();

        assert!(relay_a.has_session_without_touch(2));
        assert!(relay_b.has_session_without_touch(1));
        assert!(
            transport_b
                .ack_policies
                .lock()
                .unwrap()
                .iter()
                .all(|policy| matches!(policy, NextHopPolicy::LeastCost))
        );
    }

    #[tokio::test]
    async fn secure_relay_batches_established_sessions_but_bounds_pending_fragments() {
        let (relay_a, relay_b, transport_a, _transport_b) = relay_test_pair();

        for pending in [true, false] {
            let payloads: Vec<_> = (0..207u32)
                .map(|sequence| {
                    let mut payload = vec![u8::from(pending); 1024];
                    payload[..4].copy_from_slice(&sequence.to_le_bytes());
                    payload
                })
                .collect();
            let batch = ZCPacket::batch(
                payloads
                    .iter()
                    .map(|payload| {
                        let mut packet = ZCPacket::new_with_payload(payload);
                        packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
                        packet
                    })
                    .collect(),
            );
            if pending {
                // Preserve the existing per-packet pending limit while the
                // handshake is unavailable, including its overflow behavior.
                let guard = relay_a.get_handshake_lock(2).lock_owned().await;
                relay_a
                    .send_msg(batch, 2, NextHopPolicy::LeastCost)
                    .await
                    .unwrap();
                assert!(!relay_a.has_session_without_touch(2));
                {
                    let queued = relay_a.pending_packets.get(&2).unwrap();
                    assert_eq!(queued.len(), MAX_PENDING_PACKETS_PER_PEER);
                    assert!(queued.iter().all(|(packet, _)| packet.batch_len() == 1));
                }
                assert!(transport_a.packets.lock().unwrap().is_empty());
                drop(guard);
                tokio::time::timeout(
                    Duration::from_secs(5),
                    relay_a.handshake_session(2, NextHopPolicy::LeastCost, None),
                )
                .await
                .expect("pending relay batch handshake timed out")
                .unwrap();
            } else {
                assert!(relay_a.has_session_without_touch(2));
                relay_a
                    .send_msg(batch, 2, NextHopPolicy::LeastCost)
                    .await
                    .unwrap();
            }
            assert!(!relay_a.pending_packets.contains_key(&2));
            let packets = {
                let mut packets = transport_a.packets.lock().unwrap();
                std::mem::take(&mut *packets)
            };
            let expected_len = if pending {
                MAX_PENDING_PACKETS_PER_PEER
            } else {
                payloads.len()
            };
            assert_eq!(packets.len(), expected_len);
            let batch_lengths = std::mem::take(&mut *transport_a.batch_lengths.lock().unwrap());
            assert_eq!(
                batch_lengths,
                if pending {
                    vec![1; MAX_PENDING_PACKETS_PER_PEER]
                } else {
                    vec![payloads.len()]
                }
            );
            let mut received = 0;
            for (sequence, mut packet) in packets.into_iter().enumerate() {
                assert_eq!(packet.batch_len(), 1);
                assert!(packet.peer_session.is_none());
                let header = packet.peer_manager_header().unwrap();
                assert_eq!(header.from_peer_id.get(), 1);
                assert_eq!(header.to_peer_id.get(), 2);
                assert_eq!(header.packet_type, PacketType::RpcReq as u8);
                assert!(header.is_encrypted());
                assert!(relay_b.decrypt_if_needed(&mut packet).await.unwrap());
                assert!(!packet.peer_manager_header().unwrap().is_encrypted());
                assert_eq!(packet.payload(), payloads[sequence]);
                received += 1;
            }
            assert_eq!(received, expected_len);
        }
    }

    #[tokio::test]
    async fn concurrent_relay_batch_does_not_preallocate_the_replay_window() {
        for direct in [false, true] {
            let (relay_a, relay_b, transport_a, _transport_b) = relay_test_pair();
            relay_a
                .handshake_session(2, NextHopPolicy::LeastCost, None)
                .await
                .unwrap();
            let batch = ZCPacket::batch(
                (0u32..300)
                    .map(|sequence| {
                        let mut packet = ZCPacket::new_with_payload(&sequence.to_le_bytes());
                        packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
                        packet
                    })
                    .collect(),
            );
            // Pause before queue admission: the whole batch must still have
            // no sequence numbers when another sender reaches the writer.
            let (entered, resume) = transport_a.pause_next_packet();
            let sender = relay_a.clone();
            let sending =
                tokio::spawn(
                    async move { sender.send_msg(batch, 2, NextHopPolicy::LeastCost).await },
                );
            tokio::time::timeout(Duration::from_secs(1), entered)
                .await
                .unwrap()
                .unwrap();

            let mut overtaking = ZCPacket::new_with_payload(b"overtaking");
            overtaking.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
            if direct {
                // PeerConn's send filter uses this same store entry and only
                // allocates its nonce immediately before an individual send.
                let session = relay_a
                    .peer_session_store
                    .get(&SessionKey::new("test".to_owned(), 2))
                    .unwrap();
                session.encrypt_payload(1, 2, &mut overtaking).unwrap();
                transport_a
                    .send_msg_to_next_hop(overtaking, 2, NextHopPolicy::LeastCost)
                    .await
                    .unwrap();
            } else {
                relay_a
                    .send_msg(overtaking, 2, NextHopPolicy::LeastCost)
                    .await
                    .unwrap();
            }
            let mut overtaking = transport_a.packets.lock().unwrap().pop().unwrap();
            assert!(relay_b.decrypt_if_needed(&mut overtaking).await.unwrap());
            assert_eq!(overtaking.payload(), b"overtaking");

            resume.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(1), sending)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let packets = std::mem::take(&mut *transport_a.packets.lock().unwrap());
            let mut received = 0;
            for (sequence, mut packet) in packets
                .into_iter()
                .flat_map(ZCPacket::into_batch)
                .enumerate()
            {
                assert!(relay_b.decrypt_if_needed(&mut packet).await.unwrap());
                assert_eq!(packet.payload(), (sequence as u32).to_le_bytes());
                received += 1;
            }
            assert_eq!(received, 300);
        }
    }

    #[tokio::test]
    async fn relay_legacy_peer_falls_back_to_network_key_encryption() {
        use crate::tunnel::encrypt::{create_encryptor, derive_key_128, derive_key_256};

        let (context, _) = relay_test_context(1);
        let transport = Arc::new(TestRelayTransport::new(Vec::new()));
        transport.set_capability(Some(false));
        let relay = RelayPeerMap::new(
            transport.clone(),
            context,
            1,
            Arc::new(PeerSessionStore::new()),
        );

        let mut packet = ZCPacket::new_with_payload(b"legacy-relay");
        packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        relay
            .send_msg(packet, 2, NextHopPolicy::LeastCost)
            .await
            .unwrap();

        assert!(relay.pending_packets.is_empty());
        let mut packets = transport.packets.lock().unwrap();
        assert_eq!(packets.len(), 1);
        let mut sent = packets.pop().unwrap();
        assert!(sent.peer_manager_header().unwrap().is_encrypted());
        let cipher = create_encryptor(
            "aes-gcm",
            derive_key_128("secret"),
            derive_key_256("secret"),
        );
        cipher.decrypt(&mut sent).unwrap();
        assert_eq!(sent.payload(), b"legacy-relay");
    }

    #[tokio::test]
    async fn relay_peer_capability_distinguishes_unknown_and_legacy_and_caches() {
        let (context, _) = relay_test_context(1);
        let transport = Arc::new(TestRelayTransport::new(Vec::new()));
        transport.set_capability(None);
        let relay = RelayPeerMap::new(
            transport.clone(),
            context,
            1,
            Arc::new(PeerSessionStore::new()),
        );

        assert_eq!(
            relay.peer_secure_capability(2).await,
            RelayPeerSecureCapability::Unknown
        );
        transport.set_capability(Some(false));
        assert_eq!(
            relay.peer_secure_capability(2).await,
            RelayPeerSecureCapability::Unknown,
            "unknown result should stay cached within the TTL"
        );
        relay.capabilities.remove(&2);
        assert_eq!(
            relay.peer_secure_capability(2).await,
            RelayPeerSecureCapability::Legacy
        );
        transport.set_capability(Some(true));
        assert_eq!(
            relay.peer_secure_capability(2).await,
            RelayPeerSecureCapability::Legacy,
            "confirmed legacy result should stay cached within the TTL"
        );
        relay.capabilities.remove(&2);
        assert_eq!(
            relay.peer_secure_capability(2).await,
            RelayPeerSecureCapability::Capable
        );
    }

    #[tokio::test]
    async fn relay_responder_rejects_handshake_when_disabled_or_initiator_legacy() {
        let identity = NetworkIdentity {
            network_name: "test".to_owned(),
            network_secret: Some("secret".to_owned()),
            network_secret_digest: None,
        };
        let disabled_context = Arc::new(RelayTestContext {
            network_identity: identity.clone(),
            secure_mode: SecureModeConfig {
                enabled: false,
                ..Default::default()
            },
            flags: Flags {
                encryption_algorithm: "aes-gcm".to_owned(),
                ..Default::default()
            },
        });
        let transport = Arc::new(TestRelayTransport::new(vec![7; 32]));
        transport.set_capability(Some(true));
        let relay = RelayPeerMap::new(
            transport,
            disabled_context,
            2,
            Arc::new(PeerSessionStore::new()),
        );
        let mut packet = ZCPacket::new_with_payload(b"handshake");
        packet.fill_peer_manager_hdr(1, 2, PacketType::RelayHandshake as u8);
        let err = relay
            .handle_handshake_packet(packet)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("disabled"), "{err}");

        let (context, _) = relay_test_context(2);
        let transport = Arc::new(TestRelayTransport::new(vec![7; 32]));
        transport.set_capability(Some(false));
        let relay = RelayPeerMap::new(
            transport,
            context,
            2,
            Arc::new(PeerSessionStore::new()),
        );
        let mut packet = ZCPacket::new_with_payload(b"handshake");
        packet.fill_peer_manager_hdr(1, 2, PacketType::RelayHandshake as u8);
        let err = relay
            .handle_handshake_packet(packet)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not advertise"), "{err}");
    }
}

#[cfg(any(test, feature = "test-utils"))]
mod test_utils {
    use super::*;

    impl RelayPeerMap {
        #[doc(hidden)]
        pub(crate) fn has_session_without_touch(&self, dst_peer_id: PeerId) -> bool {
            self.peer_session_store
                .contains_valid(&SessionKey::new(self.network_name.clone(), dst_peer_id))
        }
    }
}
