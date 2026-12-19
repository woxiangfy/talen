use arc_swap::ArcSwapOption;
use crossbeam_utils::atomic::AtomicCell;
use futures::{StreamExt, TryFutureExt};
use std::{
    any::Any,
    fmt::Debug,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
    time::Instant,
};

use tokio::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use guarden::guard;
use hmac::Mac;
use prost::Message;

use tokio::{sync::broadcast, task::JoinSet};
use uuid::Uuid;

use tracing::Instrument;

use snow::{HandshakeState, params::NoiseParams};

use crate::foundation::time::{Duration, timeout};

use super::{
    fec::{PeerConnFec, PeerConnFecIo},
    peer_conn_liveness::{FEATURE as LIVENESS_ECHO_FEATURE, PeerConnLiveness},
    peer_conn_ping::{PeerConnPinger, PingpongExit},
    peer_session::{PeerSession, PeerSessionAction},
};
use crate::peers::{
    PacketRecvChan, PeerConnectionOrigin, PeerPacketIngress,
    context::{ArcPeerContext, NetworkIdentity, NetworkSecretDigest},
    send_peer_packet_to_chan,
    traffic_metrics::data_packet_payload_len,
};
use crate::{
    config::PeerId,
    foundation::stats::CounterHandle,
    packet::{PacketType, ZCPacket},
    peers::conn::peer_session::{PeerSessionStore, SessionKey, UpsertResponderSessionReturn},
    peers::error::Error,
    proto::{
        common::{SecureModeConfig, TunnelInfo},
        core_peer::peer::{PeerConnInfo, PeerConnStats},
        peer_rpc::{
            CardAuthChallengePb, CardAuthResponsePb, CardAuthResultPb, HandshakeRequest,
            PeerConnNoiseMsg1Pb, PeerConnNoiseMsg2Pb, PeerConnNoiseMsg3Pb, PeerConnSessionActionPb,
            PeerIdentityType, SecureAuthLevel,
        },
    },
    tunnel::{
        Tunnel, TunnelError, ZCPacketStream,
        filter::{StatsRecorderTunnelFilter, TunnelFilter, TunnelFilterChain, TunnelWithFilter},
        mpsc::{MpscTunnel, MpscTunnelSender, is_heartbeat},
        stats::{Throughput, WindowLatency},
    },
};

pub type PeerConnId = uuid::Uuid;

const MAGIC: u32 = 0xd1e1a5e1;
const VERSION: u32 = 1;
pub(crate) const SECURE_MODE_FEATURE: &str = "secure-mode";

use crate::peers::access_card_manager::{
    ACCESS_CARD_FEATURE, CARD_AUTH_MAX_ATTEMPTS, CARD_AUTH_TOTAL_TIMEOUT_SECS,
    CARD_CHALLENGE_TTL_SECS, CardProofContext, REASON_MALFORMED, REASON_NO_CARD, REASON_TIMEOUT,
    REASON_TOO_MANY_ATTEMPTS, REASON_UNSUPPORTED_PEER, compute_card_proof, decode_secret,
};

/// The proof of client secret.
#[derive(Debug)]
struct SecretProof {
    challenge: Vec<u8>,
    proof: Vec<u8>,
}

/// The result of noise handshake.
#[derive(Debug)]
#[allow(dead_code)]
struct NoiseHandshakeResult {
    peer_id: PeerId,
    session: Arc<PeerSession>,
    local_static_pubkey: Vec<u8>,
    remote_static_pubkey: Vec<u8>,
    secure_auth_level: SecureAuthLevel,
    peer_identity_type: PeerIdentityType,
    remote_network_name: String,

    secret_digest: NetworkSecretDigest,

    // foreign network manager use this to verify peer.
    // the challenge will be sent to authorized peer and compare the proof against it.
    client_secret_proof: Option<SecretProof>,
    remote_features: Vec<String>,
    /// Remote's `card_auth_required` from the authoritative handshake
    /// (Noise msg1 on server, msg2 on client; legacy handshake otherwise).
    remote_card_auth_required: bool,
}

#[derive(Clone)]
pub(crate) struct PeerSessionTunnelFilter {
    enabled: bool,
    my_peer_id: Arc<AtomicCell<PeerId>>,
    peer_id: Arc<AtomicCell<Option<PeerId>>>,
    session: Arc<ArcSwapOption<PeerSession>>,
    fallback_cipher: Option<Arc<dyn crate::tunnel::encrypt::Encryptor>>,
    legacy_fallback: Arc<AtomicBool>,
}

impl PeerSessionTunnelFilter {
    pub(crate) fn new_with_peer(my_peer_id: PeerId, enabled: bool) -> Self {
        Self {
            enabled,
            my_peer_id: Arc::new(AtomicCell::new(my_peer_id)),
            peer_id: Arc::new(AtomicCell::new(None)),
            session: Arc::new(ArcSwapOption::empty()),
            fallback_cipher: None,
            legacy_fallback: Arc::new(AtomicBool::new(false)),
        }
    }

    fn with_fallback_cipher(
        mut self,
        fallback_cipher: Option<Arc<dyn crate::tunnel::encrypt::Encryptor>>,
    ) -> Self {
        self.fallback_cipher = fallback_cipher;
        self
    }

    fn set_my_peer_id(&self, my_peer_id: PeerId) {
        self.my_peer_id.store(my_peer_id);
    }

    fn set_peer_id(&self, peer_id: PeerId) {
        self.peer_id.store(Some(peer_id));
    }

    fn set_session(&self, session: Arc<PeerSession>) {
        self.session.store(Some(session));
    }

    fn set_legacy_fallback(&self, enabled: bool) {
        self.legacy_fallback.store(enabled, Ordering::Release);
    }

    fn legacy_fallback_enabled(&self) -> bool {
        self.legacy_fallback.load(Ordering::Acquire)
    }

    fn should_skip_encrypt(&self, hdr: &crate::packet::PeerManagerHeader) -> bool {
        hdr.packet_type == PacketType::HandShake as u8
            || hdr.packet_type == PacketType::NoiseHandshakeMsg1 as u8
            || hdr.packet_type == PacketType::NoiseHandshakeMsg2 as u8
            || hdr.packet_type == PacketType::NoiseHandshakeMsg3 as u8
            || hdr.packet_type == PacketType::RelayHandshake as u8
            || hdr.packet_type == PacketType::RelayHandshakeAck as u8
            || hdr.packet_type == PacketType::Ping as u8
            || hdr.packet_type == PacketType::Pong as u8
    }
}

impl TunnelFilter for PeerSessionTunnelFilter {
    type FilterOutput = ();

    fn before_send(&self, mut data: crate::tunnel::SinkItem) -> Option<crate::tunnel::SinkItem> {
        let relay_session = data.peer_session.take();
        if !self.enabled && relay_session.is_none() {
            return Some(data);
        }

        let Some(hdr) = data.peer_manager_header() else {
            if relay_session.is_some() {
                return None;
            }
            return Some(data);
        };

        if self.should_skip_encrypt(hdr) || hdr.is_encrypted() {
            return Some(data);
        }

        let from_peer_id = hdr.from_peer_id.get();
        let to_peer_id = hdr.to_peer_id.get();
        let session_guard = self.session.load();
        if let Some(session) = relay_session.as_deref() {
            if let Err(e) = session.encrypt_payload(from_peer_id, to_peer_id, &mut data) {
                tracing::warn!(
                    ?from_peer_id,
                    ?to_peer_id,
                    ?e,
                    "PeerSessionTunnelFilter: encrypt failed, dropping packet"
                );
                return None;
            }
            return Some(data);
        }

        if from_peer_id != self.my_peer_id.load() || Some(to_peer_id) != self.peer_id.load() {
            return Some(data);
        }
        if let Some(session) = session_guard.as_deref() {
            if let Err(e) = session.encrypt_payload(from_peer_id, to_peer_id, &mut data) {
                tracing::warn!(
                    ?from_peer_id,
                    ?to_peer_id,
                    ?e,
                    "PeerSessionTunnelFilter: encrypt failed, dropping packet"
                );
                return None;
            }
            return Some(data);
        }
        if self.legacy_fallback_enabled()
            && let Some(cipher) = &self.fallback_cipher
        {
            if let Err(e) = cipher.encrypt(&mut data) {
                tracing::warn!(
                    ?from_peer_id,
                    ?to_peer_id,
                    ?e,
                    "PeerSessionTunnelFilter: legacy network-key encrypt failed, dropping packet"
                );
                return None;
            }
        }

        Some(data)
    }

    fn after_received(&self, data: crate::tunnel::StreamItem) -> Option<crate::tunnel::StreamItem> {
        if !self.enabled {
            return Some(data);
        }

        let mut data = match data {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };

        let Some(hdr) = data.peer_manager_header() else {
            return Some(Ok(data));
        };

        if self.should_skip_encrypt(hdr) {
            return Some(Ok(data));
        }

        let from_peer_id = hdr.from_peer_id.get();
        if from_peer_id == 0 {
            return Some(Ok(data));
        }

        let Some(peer_id) = self.peer_id.load() else {
            return Some(Ok(data));
        };

        if from_peer_id != peer_id {
            return Some(Ok(data));
        }

        let my_peer_id = self.my_peer_id.load();
        if hdr.to_peer_id.get() != my_peer_id {
            return Some(Ok(data));
        }
        let encrypted = hdr.is_encrypted();

        let session_guard = self.session.load();
        if let Some(session) = session_guard.as_deref() {
            if let Err(e) = session.decrypt_payload(from_peer_id, my_peer_id, &mut data) {
                if !session.is_valid() {
                    // Session auto-invalidated after sustained high-rate failures.
                    // Close the connection to trigger reconnection with a fresh handshake.
                    tracing::error!(?e, "session invalidated, closing connection");
                    return Some(Err(TunnelError::InternalError(
                        "session invalidated due to sustained decrypt failures".to_string(),
                    )));
                }
                // Transient failure, drop this packet but keep the connection alive.
                return None;
            }
            return Some(Ok(data));
        }

        if !self.legacy_fallback_enabled() || !encrypted {
            return Some(Ok(data));
        }
        let Some(cipher) = &self.fallback_cipher else {
            return Some(Ok(data));
        };
        if let Err(e) = cipher.decrypt(&mut data) {
            tracing::warn!(
                ?from_peer_id,
                ?my_peer_id,
                ?e,
                "PeerSessionTunnelFilter: legacy network-key decrypt failed, dropping packet"
            );
            return None;
        }

        Some(Ok(data))
    }

    fn filter_output(&self) {}
}

pub struct PeerConnCloseNotify {
    conn_id: PeerConnId,
    sender: Arc<std::sync::Mutex<Option<broadcast::Sender<()>>>>,
}

impl PeerConnCloseNotify {
    fn new(conn_id: PeerConnId) -> Self {
        let (sender, _) = broadcast::channel(1);
        Self {
            conn_id,
            sender: Arc::new(std::sync::Mutex::new(Some(sender))),
        }
    }

    fn notify_close(&self) {
        self.sender.lock().unwrap().take();
    }

    pub async fn get_waiter(&self) -> Option<broadcast::Receiver<()>> {
        if let Some(sender) = self.sender.lock().unwrap().as_mut() {
            let receiver = sender.subscribe();
            return Some(receiver);
        }
        None
    }

    pub fn get_conn_id(&self) -> PeerConnId {
        self.conn_id
    }

    pub fn is_closed(&self) -> bool {
        self.sender.lock().unwrap().is_none()
    }
}

pub struct PeerConn {
    conn_id: PeerConnId,
    origin: PeerConnectionOrigin,

    my_peer_id: PeerId,
    peer_id_hint: Option<PeerId>,
    context: ArcPeerContext,

    secure_mode_cfg: Option<SecureModeConfig>,
    session_filter: PeerSessionTunnelFilter,
    noise_handshake_result: Option<NoiseHandshakeResult>,

    #[allow(dead_code)]
    tunnel: Arc<Mutex<Box<dyn Any + Send + 'static>>>,
    sink: MpscTunnelSender,
    send_queue_full: Option<CounterHandle>,
    recv: Mutex<Option<Pin<Box<dyn ZCPacketStream>>>>,
    tunnel_info: Option<TunnelInfo>,

    tasks: JoinSet<Result<(), TunnelError>>,

    info: Option<HandshakeRequest>,
    is_client: Option<bool>,

    close_event_notifier: Arc<PeerConnCloseNotify>,

    ctrl_resp_sender: broadcast::Sender<ZCPacket>,

    latency_stats: Arc<WindowLatency>,
    pub(super) fast_ping: Arc<AtomicBool>,
    throughput: Arc<Throughput>,
    loss_rate_stats: Arc<AtomicU32>,
    liveness: PeerConnLiveness,
    fec: Option<Arc<PeerConnFec>>,

    peer_session_store: Arc<PeerSessionStore>,
    my_encrypt_algo: String,
    /// Challenge TTL for the card-auth challenger direction; constant in
    /// production, shortened by tests to exercise timeout retries quickly.
    card_challenge_ttl: Duration,
}

impl Debug for PeerConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerConn")
            .field("conn_id", &self.conn_id)
            .field("my_peer_id", &self.my_peer_id)
            .field("info", &self.info)
            .finish()
    }
}

impl PeerConn {
    #[cfg(test)]
    pub(crate) fn new(
        my_peer_id: PeerId,
        context: ArcPeerContext,
        tunnel: Box<dyn Tunnel>,
        peer_session_store: Arc<PeerSessionStore>,
    ) -> Self {
        Self::new_with_peer_id_hint_and_origin(
            my_peer_id,
            context,
            tunnel,
            None,
            peer_session_store,
            PeerConnectionOrigin::Manual,
        )
    }

    pub(crate) fn new_with_peer_id_hint_and_origin(
        my_peer_id: PeerId,
        context: ArcPeerContext,
        tunnel: Box<dyn Tunnel>,
        peer_id_hint: Option<PeerId>,
        peer_session_store: Arc<PeerSessionStore>,
        origin: PeerConnectionOrigin,
    ) -> Self {
        let flags = context.flags();
        let tunnel_info = tunnel.info();
        let (ctrl_sender, _ctrl_receiver) = broadcast::channel(8);

        let secure_mode_cfg = context.secure_mode();
        let fallback_cipher = crate::peers::context::legacy_fallback_encryptor(context.as_ref());
        let session_filter = PeerSessionTunnelFilter::new_with_peer(
            my_peer_id,
            secure_mode_cfg
                .as_ref()
                .map(|cfg| cfg.enabled)
                .unwrap_or(false),
        )
        .with_fallback_cipher(fallback_cipher);

        let peer_conn_tunnel_filter = StatsRecorderTunnelFilter::new();
        let throughput = peer_conn_tunnel_filter.filter_output();
        let liveness = PeerConnLiveness::new();
        let filter_chain = TunnelFilterChain::new(session_filter.clone(), peer_conn_tunnel_filter)
            .chain(liveness.clone());
        let fec = tunnel_info
            .as_ref()
            .is_some_and(|info| info.tunnel_type == "udp")
            .then(|| Arc::new(PeerConnFec::new(&flags, context.udp_fec_metrics())));
        let (recv, sink, tunnel_owner): (_, _, Box<dyn Any + Send>) = if let Some(fec) = &fec {
            let mut io = PeerConnFecIo::new(tunnel, filter_chain, fec.clone());
            (io.get_stream(), io.get_sink(), Box::new(io))
        } else {
            let peer_conn_tunnel = TunnelWithFilter::new(tunnel, filter_chain);
            let mut mpsc_tunnel =
                MpscTunnel::new_peer_conn(peer_conn_tunnel, Duration::from_secs(7));
            (
                mpsc_tunnel.get_stream(),
                mpsc_tunnel.get_sink(),
                Box::new(guard!([mut mpsc_tunnel] mpsc_tunnel.close())),
            )
        };

        let conn_id = PeerConnId::new_v4();
        let my_encrypt_algo = flags.encryption_algorithm;

        PeerConn {
            conn_id,
            origin,

            my_peer_id,
            peer_id_hint,
            context,

            secure_mode_cfg,
            session_filter,
            noise_handshake_result: None,

            tunnel: Arc::new(Mutex::new(tunnel_owner)),
            sink,
            send_queue_full: None,
            recv: Mutex::new(Some(recv)),
            tunnel_info,

            tasks: JoinSet::new(),

            info: None,
            is_client: None,

            close_event_notifier: Arc::new(PeerConnCloseNotify::new(conn_id)),

            ctrl_resp_sender: ctrl_sender,

            latency_stats: Arc::new(WindowLatency::new(15)),
            fast_ping: Arc::new(AtomicBool::new(false)),
            throughput,
            loss_rate_stats: Arc::new(AtomicU32::new(0)),
            liveness,
            fec,

            peer_session_store,
            my_encrypt_algo,
            card_challenge_ttl: Duration::from_secs(CARD_CHALLENGE_TTL_SECS),
        }
    }

    fn local_features(&self) -> Vec<String> {
        let mut features = vec![
            LIVENESS_ECHO_FEATURE.to_owned(),
            ACCESS_CARD_FEATURE.to_owned(),
        ];
        if let Some(fec) = &self.fec {
            features.extend_from_slice(fec.local_features());
        }
        if self.is_secure_mode_enabled() {
            features.push(SECURE_MODE_FEATURE.to_owned());
        }
        features
    }

    /// Local `card_auth_required` for the current handshake role: the client
    /// (outbound) gates on `verify_card_on_outbound`, the server (inbound) on
    /// `require_card`. The role must be passed explicitly because `is_client`
    /// is only finalized after the handshake completes.
    fn card_auth_required_as(&self, is_client: bool) -> bool {
        match self.context.access_control() {
            Some(policy) => {
                if is_client {
                    policy.verify_card_on_outbound
                } else {
                    policy.require_card
                }
            }
            None => false,
        }
    }

    fn is_secure_mode_strict(&self) -> bool {
        self.secure_mode_cfg
            .as_ref()
            .is_some_and(|cfg| cfg.enabled && cfg.strict)
    }

    fn can_fallback_to_legacy(&self, peer_network_name: &str) -> bool {
        self.session_filter.fallback_cipher.is_some()
            && peer_network_name == self.context.network_name()
            && self.get_pinned_remote_static_pubkey_b64().is_none()
    }

    fn enable_legacy_fallback(&self, peer_id: PeerId) {
        self.session_filter.set_legacy_fallback(true);
        self.session_filter.set_peer_id(peer_id);
        if self.context.note_legacy_fallback(peer_id) {
            tracing::warn!(
                ?peer_id,
                "secure mode peer did not negotiate noise; using network-key legacy fallback"
            );
        }
    }

    pub(crate) fn is_legacy_fallback_enabled(&self) -> bool {
        self.session_filter.legacy_fallback_enabled()
    }

    pub(crate) fn notify_close(&self) {
        self.close_event_notifier.notify_close();
    }

    /// Clone of the close notifier used to wait for connection shutdown, e.g.
    /// to clean up card-binding indexes after the connection dies.
    pub(crate) fn close_notifier(&self) -> Arc<PeerConnCloseNotify> {
        self.close_event_notifier.clone()
    }

    fn get_peer_session_store(&self) -> &Arc<PeerSessionStore> {
        &self.peer_session_store
    }

    pub fn is_secure_mode_enabled(&self) -> bool {
        self.secure_mode_cfg
            .as_ref()
            .map(|cfg| cfg.enabled)
            .unwrap_or(false)
    }

    // pri, pub
    fn get_keypair(&self) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let cfg = self
            .secure_mode_cfg
            .as_ref()
            .ok_or_else(|| Error::WaitRespError("secure mode config not set".to_owned()))?;
        Ok((
            cfg.private_key()?.as_bytes().to_vec(),
            cfg.public_key()?.as_bytes().to_vec(),
        ))
    }

    pub fn get_conn_id(&self) -> PeerConnId {
        self.conn_id
    }

    pub(crate) fn is_attached(&self) -> bool {
        self.origin == PeerConnectionOrigin::Attached
    }

    pub fn is_hole_punched(&self) -> bool {
        matches!(
            self.origin,
            PeerConnectionOrigin::TcpHolePunch | PeerConnectionOrigin::UdpHolePunch
        )
    }

    fn max_ping_interval(&self) -> Duration {
        match self.origin {
            // TCP hole-punched connections need frequent traffic to stay alive.
            PeerConnectionOrigin::TcpHolePunch => Duration::from_secs(1),
            PeerConnectionOrigin::Manual
            | PeerConnectionOrigin::Direct
            | PeerConnectionOrigin::Listener
            | PeerConnectionOrigin::UdpHolePunch
            | PeerConnectionOrigin::Attached => Duration::from_secs(32),
        }
    }

    pub fn is_closed(&self) -> bool {
        self.close_event_notifier.is_closed()
    }

    async fn wait_handshake(&self, need_retry: &mut bool) -> Result<HandshakeRequest, Error> {
        *need_retry = false;

        let mut locked = self.recv.lock().await;
        let recv = locked.as_mut().unwrap();
        let rsp = match recv.next().await {
            Some(Ok(rsp)) => rsp,
            Some(Err(e)) => {
                return Err(Error::WaitRespError(format!(
                    "conn recv error during wait handshake response, err: {:?}",
                    e
                )));
            }
            None => {
                return Err(Error::WaitRespError(
                    "conn closed during wait handshake response".to_owned(),
                ));
            }
        };

        *need_retry = true;
        let rsp_len = rsp.buf_len() as u64;

        let Some(peer_mgr_hdr) = rsp.peer_manager_header() else {
            return Err(Error::WaitRespError(format!(
                "unexpected packet: {:?}, cannot decode peer manager hdr",
                rsp
            )));
        };

        if peer_mgr_hdr.packet_type != PacketType::HandShake as u8 {
            return Err(Error::WaitRespError(format!(
                "unexpected packet type: {:?}, packet: {:?}",
                peer_mgr_hdr.packet_type, rsp
            )));
        }

        let rsp = HandshakeRequest::decode(rsp.payload()).map_err(|e| {
            Error::WaitRespError(format!("decode handshake response error: {:?}", e))
        })?;

        if rsp.network_secret_digest.len() != std::mem::size_of::<NetworkSecretDigest>() {
            return Err(Error::WaitRespError(
                "invalid network secret digest".to_owned(),
            ));
        }

        self.record_control_rx(&rsp.network_name, rsp_len);

        Ok(rsp)
    }

    async fn wait_handshake_loop(&self) -> Result<HandshakeRequest, Error> {
        timeout(Duration::from_secs(5), async move {
            loop {
                let mut need_retry = true;
                match self.wait_handshake(&mut need_retry).await {
                    Ok(rsp) => return Ok(rsp),
                    Err(e) => {
                        tracing::warn!("wait handshake error: {:?}", e);
                        if !need_retry {
                            return Err(e);
                        }
                    }
                }
            }
        })
        .map_err(|e| Error::WaitRespError(format!("wait handshake timeout: {:?}", e)))
        .await?
    }

    async fn send_handshake(
        &self,
        send_secret_digest: bool,
        metric_network_name: &str,
        network_name_override: Option<String>,
        is_client: bool,
    ) -> Result<(), Error> {
        let network = self.context.network_identity();
        let mut req = HandshakeRequest {
            magic: MAGIC,
            my_peer_id: self.my_peer_id,
            version: VERSION,
            features: self.local_features(),
            network_name: network_name_override.unwrap_or_else(|| network.network_name.clone()),
            card_auth_required: Some(self.card_auth_required_as(is_client)),
            ..Default::default()
        };

        // only send network secret digest if the network is the same
        if send_secret_digest {
            req.network_secret_digest
                .extend_from_slice(&network.secret_digest().unwrap_or_default());
        } else {
            // fill zero
            req.network_secret_digest
                .extend_from_slice(&[0u8; std::mem::size_of::<NetworkSecretDigest>()]);
        }

        let hs_req = req.encode_to_vec();
        let mut zc_packet = ZCPacket::new_with_payload(hs_req.as_slice());
        zc_packet.fill_peer_manager_hdr(
            self.my_peer_id,
            PeerId::default(),
            PacketType::HandShake as u8,
        );
        let pkt_len = zc_packet.buf_len() as u64;

        self.sink.send(zc_packet).await.map_err(|e| {
            tracing::warn!("send handshake request error: {:?}", e);
            Error::WaitRespError("send handshake request error".to_owned())
        })?;
        self.record_control_tx(metric_network_name, pkt_len);

        // yield to send the response packet
        tokio::task::yield_now().await;

        Ok(())
    }

    fn decode_handshake_packet(pkt: &ZCPacket) -> Result<HandshakeRequest, Error> {
        let Some(peer_mgr_hdr) = pkt.peer_manager_header() else {
            return Err(Error::WaitRespError(
                "unexpected packet: cannot decode peer manager hdr".to_owned(),
            ));
        };

        if peer_mgr_hdr.packet_type != PacketType::HandShake as u8 {
            return Err(Error::WaitRespError(format!(
                "unexpected packet type: {:?}",
                peer_mgr_hdr.packet_type
            )));
        }

        let rsp = HandshakeRequest::decode(pkt.payload()).map_err(|e| {
            Error::WaitRespError(format!("decode handshake response error: {:?}", e))
        })?;

        if rsp.network_secret_digest.len() != std::mem::size_of::<NetworkSecretDigest>() {
            return Err(Error::WaitRespError(
                "invalid network secret digest".to_owned(),
            ));
        }

        Ok(rsp)
    }

    async fn recv_next_peer_manager_packet(
        &self,
        expected_pkt_type: Option<PacketType>,
    ) -> Result<ZCPacket, Error> {
        let mut locked = self.recv.lock().await;
        let recv = locked.as_mut().unwrap();

        loop {
            let Some(ret) = recv.next().await else {
                return Err(Error::WaitRespError(
                    "conn closed during wait handshake response".to_owned(),
                ));
            };
            let pkt = match ret {
                Ok(v) => v,
                Err(e) => {
                    return Err(Error::WaitRespError(format!(
                        "conn recv error during wait handshake response, err: {:?}",
                        e
                    )));
                }
            };

            let Some(peer_mgr_hdr) = pkt.peer_manager_header() else {
                continue;
            };

            if expected_pkt_type.is_none()
                || peer_mgr_hdr.packet_type == *expected_pkt_type.as_ref().unwrap() as u8
            {
                return Ok(pkt);
            }
        }
    }

    async fn wait_for_noise_upgrade_msg1(
        &self,
        window: Duration,
    ) -> Result<Option<ZCPacket>, Error> {
        let dropped = Arc::new(AtomicU64::new(0));
        let dropped_inner = dropped.clone();
        let wait = async move {
            let mut locked = self.recv.lock().await;
            let recv = locked.as_mut().unwrap();
            loop {
                let Some(ret) = recv.next().await else {
                    return Err(Error::WaitRespError(
                        "conn closed during secure mode upgrade window".to_owned(),
                    ));
                };
                let pkt = match ret {
                    Ok(v) => v,
                    Err(e) => {
                        return Err(Error::WaitRespError(format!(
                            "conn recv error during secure mode upgrade window: {e:?}"
                        )));
                    }
                };
                let Some(hdr) = pkt.peer_manager_header() else {
                    dropped_inner.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                if hdr.packet_type == PacketType::NoiseHandshakeMsg1 as u8 {
                    return Ok(pkt);
                }
                dropped_inner.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(
                    packet_type = hdr.packet_type,
                    "dropping non-noise-msg1 packet during secure mode upgrade window"
                );
            }
        };
        let result = timeout(window, wait).await;
        let dropped_count = dropped.load(Ordering::Relaxed);
        if dropped_count > 0 {
            tracing::warn!(
                dropped_count,
                "dropped packets during secure mode upgrade window"
            );
        }
        match result {
            Ok(Ok(pkt)) => Ok(Some(pkt)),
            Ok(Err(e)) => Err(e),
            Err(_) => Ok(None),
        }
    }

    fn decode_b64_32(input: &str) -> Result<Vec<u8>, Error> {
        let decoded = BASE64_STANDARD
            .decode(input)
            .map_err(|e| Error::WaitRespError(format!("base64 decode failed: {e:?}")))?;
        if decoded.len() != 32 {
            return Err(Error::WaitRespError(format!(
                "invalid key length: {}",
                decoded.len()
            )));
        }
        Ok(decoded)
    }

    fn get_pinned_remote_static_pubkey_b64(&self) -> Option<String> {
        self.context
            .pinned_remote_static_pubkey(self.tunnel_info.as_ref())
    }

    async fn send_noise_msg<Msg: prost::Message + Debug>(
        &self,
        pb: Msg,
        packet_type: PacketType,
        remote_peer_id: PeerId,
        metric_network_name: &str,
        hs: &mut snow::HandshakeState,
    ) -> Result<(), Error> {
        tracing::debug!(
            "send noise msg: {:?}, packet_type: {:?}, from: {:?}, to: {:?}",
            pb,
            packet_type,
            self.my_peer_id,
            remote_peer_id
        );
        let payload = pb.encode_to_vec();
        let mut msg = vec![0u8; 4096];
        let msg_len = hs
            .write_message(&payload, &mut msg)
            .map_err(|e| Error::WaitRespError(format!("noise write msg1 failed: {e:?}")))?;
        let mut pkt = ZCPacket::new_with_payload(&msg[..msg_len]);
        pkt.fill_peer_manager_hdr(self.my_peer_id, remote_peer_id, packet_type as u8);
        let pkt_len = pkt.buf_len() as u64;
        self.sink.send(pkt).await?;
        self.record_control_tx(metric_network_name, pkt_len);
        Ok(())
    }

    /// Unified remote peer authentication verification.
    ///
    /// Auth outcome matrix (current behavior):
    ///
    /// | Client role | Server role | Typical credential condition | Client auth level | Server auth level | Client sees server type | Server sees client type |
    /// | --- | --- | --- | --- | --- | --- | --- |
    /// | Admin | Admin | same network_secret, proof verified | NetworkSecretConfirmed | NetworkSecretConfirmed | Admin | Admin |
    /// | Credential | Admin | admin key is pinned and client key is trusted | PeerVerified | PeerVerified | Admin | Credential |
    /// | Credential | Admin | client pubkey is trusted, admin key is not pinned | EncryptedUnauthenticated | PeerVerified | Admin | Credential |
    /// | Credential | Admin | client pubkey is unknown | handshake may fail | handshake reject | unknown | unknown |
    /// | Admin | SharedNode | pinned key match | PeerVerified | EncryptedUnauthenticated | SharedNode | Admin |
    /// | Admin | SharedNode | local has no pinned key requirement | EncryptedUnauthenticated | EncryptedUnauthenticated | SharedNode | Admin |
    /// | Credential | SharedNode | no pin and not trusted | EncryptedUnauthenticated | EncryptedUnauthenticated | SharedNode | Credential |
    /// | Credential | Credential | should reject | handshake reject | handshake reject | unknown | unknown |
    ///
    /// Logic (in priority order):
    /// 1. **NetworkSecretConfirmed**: proof verification succeeds
    /// 2. **PeerVerified**: pinned_pubkey matches
    /// 3. **PeerVerified**: pubkey is in trusted list
    /// 4. **EncryptedUnauthenticated**: initiator without network_secret
    /// 5. **Reject**: none of the above
    #[allow(clippy::too_many_arguments)]
    fn verify_remote_auth(
        &self,
        proof: Option<&[u8]>,
        handshake_hash: &[u8],
        remote_pubkey: &[u8],
        pinned_pubkey: Option<&[u8]>,
        has_network_secret: bool,
        is_initiator: bool,
        remote_network_name: &str,
    ) -> Result<SecureAuthLevel, Error> {
        // 1. Verify proof
        if let Some(proof) = proof
            && let Some(mac) = self.context.secret_proof(handshake_hash)
            && mac.verify_slice(proof).is_ok()
        {
            return Ok(SecureAuthLevel::NetworkSecretConfirmed);
        }

        // 2. Check pinned pubkey
        if let Some(pinned) = pinned_pubkey {
            if pinned != remote_pubkey {
                return Err(Error::WaitRespError(
                    "pinned remote static pubkey mismatch".to_owned(),
                ));
            }
            return Ok(SecureAuthLevel::PeerVerified);
        }

        // 3. Check if pubkey is in trusted list
        if self
            .context
            .is_pubkey_trusted(remote_pubkey, remote_network_name)
        {
            return Ok(SecureAuthLevel::PeerVerified);
        }

        // 4. If we are the initiator without network_secret, keep encrypted channel only.
        if is_initiator && !has_network_secret {
            return Ok(SecureAuthLevel::EncryptedUnauthenticated);
        }

        // 5. Reject
        Err(Error::WaitRespError(
            "authentication failed: invalid proof and unknown credential".to_owned(),
        ))
    }

    fn classify_remote_identity(
        &self,
        remote_network_name: &str,
        secure_auth_level: SecureAuthLevel,
        remote_role_hint_is_same_network: bool,
        remote_sent_secret_proof: bool,
        is_client: bool,
    ) -> PeerIdentityType {
        if !remote_role_hint_is_same_network || remote_network_name != self.context.network_name() {
            if is_client {
                PeerIdentityType::SharedNode
            } else if remote_sent_secret_proof {
                PeerIdentityType::Admin
            } else {
                PeerIdentityType::Credential
            }
        } else {
            if matches!(secure_auth_level, SecureAuthLevel::NetworkSecretConfirmed)
                || remote_sent_secret_proof
            {
                return PeerIdentityType::Admin;
            }

            PeerIdentityType::Credential
        }
    }

    async fn do_noise_handshake_as_client(&self) -> Result<NoiseHandshakeResult, Error> {
        let prologue = b"easytier-peerconn-noise".to_vec();

        let params: NoiseParams = "Noise_XX_25519_ChaChaPoly_SHA256"
            .parse()
            .map_err(|e| Error::WaitRespError(format!("parse noise params failed: {e:?}")))?;

        let pinned_remote_pubkey = self
            .get_pinned_remote_static_pubkey_b64()
            .map(|v| Self::decode_b64_32(&v))
            .transpose()?;

        let builder = snow::Builder::new(params);
        let (local_private_key, local_static_pubkey) = self.get_keypair()?;

        let network = self.context.network_identity();
        let a_session_generation = self
            .peer_id_hint
            .and_then(|peer_id| {
                self.get_peer_session_store()
                    .get(&SessionKey::new(network.network_name.clone(), peer_id))
            })
            .map(|s| s.session_generation());

        let a_conn_id = uuid::Uuid::new_v4();
        let msg1_pb = PeerConnNoiseMsg1Pb {
            version: VERSION,
            a_network_name: network.network_name.clone(),
            a_session_generation,
            a_conn_id: Some(a_conn_id.into()),
            client_encryption_algorithm: self.my_encrypt_algo.clone(),
            features: self.local_features(),
            card_auth_required: Some(self.card_auth_required_as(true)),
        };

        let mut hs = builder
            .prologue(&prologue)?
            .local_private_key(&local_private_key)?
            .build_initiator()?;

        self.send_noise_msg(
            msg1_pb,
            PacketType::NoiseHandshakeMsg1,
            PeerId::default(),
            &network.network_name,
            &mut hs,
        )
        .await?;

        let server_handshake_hash = hs.get_handshake_hash().to_vec();

        let msg2 = timeout(
            Duration::from_secs(5),
            self.recv_next_peer_manager_packet(Some(PacketType::NoiseHandshakeMsg2)),
        )
        .await??;
        self.record_control_rx(&network.network_name, msg2.buf_len() as u64);
        let remote_peer_id = msg2.get_src_peer_id().expect("missing src peer id");
        if let Some(hint) = self.peer_id_hint
            && hint != remote_peer_id
        {
            return Err(Error::WaitRespError("peer_id mismatch".to_owned()));
        }
        let msg2_pb = Self::decode_handshake_message::<PeerConnNoiseMsg2Pb>(
            PacketType::NoiseHandshakeMsg2,
            Some(&mut hs),
            msg2,
        )?;
        if msg2_pb.a_conn_id_echo != Some(a_conn_id.into()) {
            return Err(Error::WaitRespError(
                "noise msg2 conn_id_echo mismatch".to_owned(),
            ));
        }
        let action = PeerConnSessionActionPb::try_from(msg2_pb.action)
            .map_err(|_| Error::WaitRespError("invalid session action".to_owned()))?;
        let remote_network_name = msg2_pb.b_network_name.clone();
        let remote_sent_secret_proof = msg2_pb.secret_proof_32.is_some();

        if remote_network_name == network.network_name && msg2_pb.role_hint != 1 {
            return Err(Error::WaitRespError(
                "role_hint must be 1 when network_name is same".to_owned(),
            ));
        }

        let handshake_hash_for_proof = hs.get_handshake_hash().to_vec();
        let secret_proof_32 = self
            .context
            .secret_proof(&handshake_hash_for_proof)
            .map(|mac| mac.finalize().into_bytes().to_vec());

        // Send a full digest even without a network secret, so servers that
        // expect exactly 32 bytes can read it.
        let secret_digest =
            Self::noise_secret_digest_from_msg3(&self.context.secret_digest(&network))?;

        let msg3_pb = PeerConnNoiseMsg3Pb {
            a_conn_id_echo: Some(a_conn_id.into()),
            b_conn_id_echo: msg2_pb.b_conn_id,
            secret_proof_32,
            secret_digest: secret_digest.to_vec(),
        };
        self.send_noise_msg(
            msg3_pb,
            PacketType::NoiseHandshakeMsg3,
            remote_peer_id,
            &network.network_name,
            &mut hs,
        )
        .await?;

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

        // Verify server authentication using unified logic
        let secure_auth_level = if msg2_pb.role_hint != 1 && pinned_remote_pubkey.is_none() {
            SecureAuthLevel::EncryptedUnauthenticated
        } else {
            self.verify_remote_auth(
                msg2_pb.secret_proof_32.as_deref(),
                &server_handshake_hash,
                &remote_static,
                pinned_remote_pubkey.as_deref(),
                network.network_secret.is_some(),
                true, // is_initiator
                &remote_network_name,
            )?
        };
        let peer_identity_type = self.classify_remote_identity(
            &remote_network_name,
            secure_auth_level,
            msg2_pb.role_hint == 1,
            remote_sent_secret_proof,
            true,
        );

        let algo = self.context.flags().encryption_algorithm.clone();
        let root_key = msg2_pb
            .root_key_32
            .as_deref()
            .filter(|v| v.len() == 32)
            .map(|v| {
                let mut key = [0u8; 32];
                key.copy_from_slice(v);
                key
            });
        let session_action = match action {
            PeerConnSessionActionPb::Join => PeerSessionAction::Join,
            PeerConnSessionActionPb::Sync => PeerSessionAction::Sync,
            PeerConnSessionActionPb::Create => PeerSessionAction::Create,
        };
        let session = self.get_peer_session_store().apply_initiator_action(
            &SessionKey::new(network.network_name.clone(), remote_peer_id),
            session_action,
            msg2_pb.b_session_generation,
            root_key,
            msg2_pb.initial_epoch,
            algo,
            msg2_pb.server_encryption_algorithm.clone(),
            remote_static_key,
        )?;

        Ok(NoiseHandshakeResult {
            peer_id: remote_peer_id,
            session,
            local_static_pubkey: local_static_pubkey.to_vec(),
            remote_static_pubkey: remote_static,
            secure_auth_level,
            peer_identity_type,
            remote_network_name,
            // we have authorized the peer with noise handshake, so just set secret digest same as us even remote is a shared node.
            secret_digest,
            client_secret_proof: None,
            remote_features: msg2_pb.features,
            remote_card_auth_required: msg2_pb.card_auth_required.unwrap_or(false),
        })
    }

    /// Converts the secret digest carried by Noise msg3 into a full network digest.
    ///
    /// An initiator without a network secret sends an empty digest when HMAC
    /// digests are enabled. Treat it like the all-zero digest, which already
    /// means "no digest". Any other length is malformed.
    fn noise_secret_digest_from_msg3(digest: &[u8]) -> Result<NetworkSecretDigest, Error> {
        if digest.is_empty() {
            return Ok(NetworkSecretDigest::default());
        }

        NetworkSecretDigest::try_from(digest).map_err(|_| {
            Error::WaitRespError(format!(
                "invalid network secret digest length: {}",
                digest.len()
            ))
        })
    }

    fn decode_handshake_message<MsgT>(
        expected_pkt_type: PacketType,
        hs: Option<&mut HandshakeState>,
        pkt: ZCPacket,
    ) -> Result<MsgT, Error>
    where
        MsgT: prost::Message + Default,
    {
        tracing::debug!(
            "decode_handshake_message: {:?}, expected_pkt_type: {:?}",
            pkt,
            expected_pkt_type
        );
        let Some(hdr) = pkt.peer_manager_header() else {
            return Err(Error::WaitRespError(
                "packet without peer manager header".to_owned(),
            ));
        };

        if hdr.packet_type != expected_pkt_type as u8 {
            return Err(Error::WaitRespError(format!(
                "packet type not {:?}",
                expected_pkt_type
            )));
        }

        let msg = match hs {
            Some(hs) => {
                let mut out = vec![0u8; 4096];
                let out_len = hs
                    .read_message(pkt.payload(), &mut out)
                    .map_err(|e| Error::WaitRespError(format!("noise read msg failed: {e:?}")))?;
                MsgT::decode(&out[..out_len])
                    .map_err(|e| Error::WaitRespError(format!("decode message failed: {e:?}")))?
            }
            None => MsgT::decode(pkt.payload())
                .map_err(|e| Error::WaitRespError(format!("decode message failed: {e:?}")))?,
        };

        Ok(msg)
    }

    async fn do_noise_handshake_as_server<Fn>(
        &mut self,
        first_msg1: ZCPacket,
        mut handshake_recved: Fn,
        expected_legacy: Option<(PeerId, String)>,
    ) -> Result<NoiseHandshakeResult, Error>
    where
        Fn: FnMut(&mut PeerConn, &str) -> Result<(), Error> + Send,
    {
        let prologue = b"easytier-peerconn-noise".to_vec();

        let params: NoiseParams = "Noise_XX_25519_ChaChaPoly_SHA256"
            .parse()
            .map_err(|e| Error::WaitRespError(format!("parse noise params failed: {e:?}")))?;
        let builder = snow::Builder::new(params);

        let (local_static_private_key, local_static_pubkey) = self.get_keypair()?;

        let mut hs = builder
            .prologue(&prologue)?
            .local_private_key(&local_static_private_key)?
            .build_responder()?;

        let remote_peer_id = first_msg1
            .get_src_peer_id()
            .expect("msg1 must have src peer id");
        let first_msg1_len = first_msg1.buf_len() as u64;

        let msg1_pb = Self::decode_handshake_message::<PeerConnNoiseMsg1Pb>(
            PacketType::NoiseHandshakeMsg1,
            Some(&mut hs),
            first_msg1,
        )?;
        let remote_network_name = msg1_pb.a_network_name.clone();
        self.record_control_rx(&remote_network_name, first_msg1_len);

        if let Some((expected_peer_id, expected_network_name)) = expected_legacy {
            if remote_peer_id != expected_peer_id || msg1_pb.a_network_name != expected_network_name
            {
                return Err(Error::WaitRespError(format!(
                    "noise upgrade identity mismatch: expected peer {expected_peer_id} network {expected_network_name}, got peer {remote_peer_id} network {}",
                    msg1_pb.a_network_name
                )));
            }
        } else {
            // this may update my peer id
            handshake_recved(self, &remote_network_name)?;
        }

        let server_network_name = self.context.network_name();
        let name_matches = msg1_pb.a_network_name == server_network_name;
        // Reply with our real name only to a peer that already declared it (the
        // normal same-network join). Any other peer gets an echo of its own declared
        // name instead: msg2 is sent before the secret proof in msg3 is verified, so
        // it must not disclose ours.
        // The "fg-" prefix keeps the echo from ever matching the peer's own name,
        // which would trip the peer-side check that a matching name requires
        // role_hint == 1.
        let b_network_name_for_reply = if name_matches {
            server_network_name.clone()
        } else {
            format!("fg-{}", msg1_pb.a_network_name)
        };
        let (role_hint, secret_proof_32) = if name_matches {
            (
                1,
                self.context
                    .secret_proof(hs.get_handshake_hash())
                    .map(|m| m.finalize().into_bytes().to_vec()),
            )
        } else {
            (2, None)
        };

        let algo = self.context.flags().encryption_algorithm.clone();
        let UpsertResponderSessionReturn {
            session,
            action,
            session_generation: b_session_generation,
            root_key: root_key_32,
            initial_epoch,
        } = self.get_peer_session_store().upsert_responder_session(
            &SessionKey::new(remote_network_name.clone(), remote_peer_id),
            msg1_pb.a_session_generation,
            algo.clone(),
            msg1_pb.client_encryption_algorithm.clone(),
            None,
        )?;

        let b_conn_id = uuid::Uuid::new_v4();
        let msg2_pb = PeerConnNoiseMsg2Pb {
            b_network_name: b_network_name_for_reply,
            role_hint,
            action: match action {
                PeerSessionAction::Join => PeerConnSessionActionPb::Join as i32,
                PeerSessionAction::Sync => PeerConnSessionActionPb::Sync as i32,
                PeerSessionAction::Create => PeerConnSessionActionPb::Create as i32,
            },
            b_session_generation,
            root_key_32: root_key_32.map(|k| k.to_vec()),
            initial_epoch,
            b_conn_id: Some(b_conn_id.into()),
            a_conn_id_echo: msg1_pb.a_conn_id,
            secret_proof_32,
            server_encryption_algorithm: algo,
            features: self.local_features(),
            card_auth_required: Some(self.card_auth_required_as(false)),
        };
        self.send_noise_msg(
            msg2_pb,
            PacketType::NoiseHandshakeMsg2,
            remote_peer_id,
            &remote_network_name,
            &mut hs,
        )
        .await?;

        let handshake_hash_for_proof = hs.get_handshake_hash().to_vec();

        let msg3_pkt = timeout(
            Duration::from_secs(5),
            self.recv_next_peer_manager_packet(Some(PacketType::NoiseHandshakeMsg3)),
        )
        .await??;
        self.record_control_rx(&remote_network_name, msg3_pkt.buf_len() as u64);
        let msg3_pb = Self::decode_handshake_message::<PeerConnNoiseMsg3Pb>(
            PacketType::NoiseHandshakeMsg3,
            Some(&mut hs),
            msg3_pkt,
        )?;

        if msg3_pb.a_conn_id_echo != msg1_pb.a_conn_id {
            return Err(Error::WaitRespError(
                "noise msg3 a_conn_id mismatch".to_owned(),
            ));
        }
        if msg3_pb.b_conn_id_echo != Some(b_conn_id.into()) {
            return Err(Error::WaitRespError(
                "noise msg3 b_conn_id mismatch".to_owned(),
            ));
        }
        let secret_digest = Self::noise_secret_digest_from_msg3(&msg3_pb.secret_digest)?;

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
        session.check_or_set_peer_static_pubkey(remote_static_key)?;

        // Verify client authentication using unified logic
        // Note: Server doesn't use pinned_pubkey since it's the responder
        let secure_auth_level = if role_hint == 1 {
            self.verify_remote_auth(
                msg3_pb.secret_proof_32.as_deref(),
                &handshake_hash_for_proof,
                &remote_static,
                None, // Server doesn't have pinned_remote_pubkey
                self.context.network_identity().network_secret.is_some(),
                false, // is_initiator
                &remote_network_name,
            )?
        } else {
            SecureAuthLevel::EncryptedUnauthenticated
        };
        let peer_identity_type = self.classify_remote_identity(
            &remote_network_name,
            secure_auth_level,
            role_hint == 1,
            msg3_pb.secret_proof_32.is_some(),
            false,
        );

        Ok(NoiseHandshakeResult {
            peer_id: remote_peer_id,
            session,
            local_static_pubkey: local_static_pubkey.to_vec(),
            remote_static_pubkey: remote_static,
            secure_auth_level,
            peer_identity_type,
            remote_network_name,
            secret_digest,
            client_secret_proof: msg3_pb.secret_proof_32.as_ref().map(|p| SecretProof {
                challenge: handshake_hash_for_proof,
                proof: p.clone(),
            }),
            remote_features: msg1_pb.features,
            remote_card_auth_required: msg1_pb.card_auth_required.unwrap_or(false),
        })
    }

    fn build_handshake_rsp(&self, noise: &NoiseHandshakeResult) -> HandshakeRequest {
        tracing::debug!("build_handshake_rsp: {:?}", noise);
        HandshakeRequest {
            magic: MAGIC,
            my_peer_id: noise.peer_id,
            version: VERSION,
            network_name: noise.remote_network_name.clone(),

            features: noise.remote_features.clone(),
            network_secret_digest: noise.secret_digest.to_vec(),
            card_auth_required: Some(noise.remote_card_auth_required),
        }
    }

    #[tracing::instrument(skip(handshake_recved))]
    pub async fn do_handshake_as_server_ext<Fn>(
        &mut self,
        mut handshake_recved: Fn,
    ) -> Result<(), Error>
    where
        Fn: FnMut(&mut PeerConn, &str) -> Result<(), Error> + Send,
    {
        let first_pkt = timeout(
            Duration::from_secs(5),
            self.recv_next_peer_manager_packet(None),
        )
        .await??;
        let Some(hdr) = first_pkt.peer_manager_header() else {
            return Err(Error::WaitRespError(
                "first packet must have peer manager header".to_owned(),
            ));
        };

        let secure_enabled = self.is_secure_mode_enabled();
        if secure_enabled && hdr.packet_type == PacketType::NoiseHandshakeMsg1 as u8 {
            let noise = self
                .do_noise_handshake_as_server(first_pkt, handshake_recved, None)
                .await?;
            // construct handshake rsp from noise result for compat.
            let handshake_rsp = self.build_handshake_rsp(&noise);
            self.session_filter.set_session(noise.session.clone());
            self.session_filter.set_peer_id(noise.peer_id);
            self.noise_handshake_result = Some(noise);

            self.info = Some(handshake_rsp);
            self.is_client = Some(false);
        } else if hdr.packet_type == PacketType::HandShake as u8 {
            if secure_enabled && self.is_secure_mode_strict() {
                return Err(Error::WaitRespError(
                    "legacy handshake rejected: secure mode strict is enabled".to_owned(),
                ));
            }
            let rsp = Self::decode_handshake_packet(&first_pkt)?;
            handshake_recved(self, &rsp.network_name)?;
            tracing::debug!("handshake request: {:?}", rsp);
            self.record_control_rx(&rsp.network_name, first_pkt.buf_len() as u64);
            self.info = Some(rsp);
            self.is_client = Some(false);

            let send_digest = self.get_network_identity() == self.context.network_identity();
            // Same rule as the noise msg2 path: reply with the real name only to a
            // peer that already declared it, echo from the peer's own name otherwise.
            let my_name = self.context.network_identity().network_name;
            let peer_name = self
                .info
                .as_ref()
                .map(|i| i.network_name.clone())
                .unwrap_or_default();
            let reply_name = if peer_name == my_name {
                None
            } else {
                Some(format!("fg-{}", peer_name))
            };
            self.send_handshake(
                send_digest,
                &self.get_network_identity().network_name,
                reply_name,
                false,
            )
            .await?;

            if secure_enabled {
                let info = self.info.as_ref().unwrap();
                let peer_declares_secure = info
                    .features
                    .iter()
                    .any(|feature| feature == SECURE_MODE_FEATURE);
                let peer_id = info.my_peer_id;
                let peer_network_name = info.network_name.clone();
                let same_network = peer_network_name == self.context.network_name();

                if peer_declares_secure {
                    match self
                        .wait_for_noise_upgrade_msg1(Duration::from_secs(3))
                        .await?
                    {
                        Some(msg1_pkt) => {
                            let noise = self
                                .do_noise_handshake_as_server(
                                    msg1_pkt,
                                    &mut handshake_recved,
                                    Some((peer_id, peer_network_name.clone())),
                                )
                                .await?;
                            let handshake_rsp = self.build_handshake_rsp(&noise);
                            self.session_filter.set_session(noise.session.clone());
                            self.session_filter.set_peer_id(noise.peer_id);
                            self.noise_handshake_result = Some(noise);
                            self.info = Some(handshake_rsp);
                            tracing::debug!(
                                ?peer_id,
                                "secure mode upgraded legacy handshake to noise on existing connection"
                            );
                        }
                        None => {
                            tracing::warn!(
                                ?peer_id,
                                same_network,
                                "secure mode upgrade window timed out"
                            );
                            if same_network && self.can_fallback_to_legacy(&peer_network_name) {
                                self.enable_legacy_fallback(peer_id);
                                tracing::warn!(
                                    ?peer_id,
                                    "secure mode upgrade window timed out; keeping legacy connection"
                                );
                            } else if !same_network {
                                return Err(Error::WaitRespError(
                                    "secure mode upgrade timed out for foreign network peer"
                                        .to_owned(),
                                ));
                            } else {
                                return Err(Error::WaitRespError(
                                    "secure mode legacy fallback is not allowed for this peer"
                                        .to_owned(),
                                ));
                            }
                        }
                    }
                } else if same_network {
                    if self.can_fallback_to_legacy(&peer_network_name) {
                        self.enable_legacy_fallback(peer_id);
                    } else {
                        return Err(Error::WaitRespError(
                            "secure mode legacy fallback is not allowed for this peer".to_owned(),
                        ));
                    }
                }
            }
        } else {
            return Err(Error::WaitRespError(format!(
                "unexpected packet type during handshake: {}",
                hdr.packet_type
            )));
        }

        self.liveness
            .set_remote_features(&self.info.as_ref().unwrap().features);
        if let Some(fec) = &self.fec {
            fec.set_remote_features(&self.info.as_ref().unwrap().features);
        }

        if self.get_peer_id() == self.my_peer_id {
            Err(Error::WaitRespError("peer id conflict".to_owned()))
        } else {
            Ok(())
        }
    }

    #[tracing::instrument]
    pub async fn do_handshake_as_client(&mut self) -> Result<(), Error> {
        if self.is_secure_mode_enabled() && self.is_secure_mode_strict() {
            let noise = self.do_noise_handshake_as_client().await?;
            self.session_filter.set_session(noise.session.clone());
            self.session_filter.set_peer_id(noise.peer_id);

            let handshake_rsp = self.build_handshake_rsp(&noise);
            self.noise_handshake_result = Some(noise);
            self.info = Some(handshake_rsp);
            self.is_client = Some(true);
        } else if self.is_secure_mode_enabled() {
            let network = self.context.network_identity();
            self.send_handshake(true, &network.network_name, None, true)
                .await?;
            tracing::info!("waiting for handshake request from server");
            let rsp = self.wait_handshake_loop().await?;
            tracing::debug!("handshake response: {:?}", rsp);
            let peer_declares_secure = rsp
                .features
                .iter()
                .any(|feature| feature == SECURE_MODE_FEATURE);
            if peer_declares_secure {
                let noise = self.do_noise_handshake_as_client().await?;
                self.session_filter.set_session(noise.session.clone());
                self.session_filter.set_peer_id(noise.peer_id);
                let handshake_rsp = self.build_handshake_rsp(&noise);
                self.noise_handshake_result = Some(noise);
                self.info = Some(handshake_rsp);
                self.is_client = Some(true);
            } else {
                let peer_id = rsp.my_peer_id;
                let peer_network_name = rsp.network_name.clone();
                let same_network = peer_network_name == network.network_name;
                self.info = Some(rsp);
                self.is_client = Some(true);
                if self.can_fallback_to_legacy(&peer_network_name) {
                    self.enable_legacy_fallback(peer_id);
                } else if same_network {
                    return Err(Error::WaitRespError(
                        "secure mode legacy fallback is not allowed for this peer".to_owned(),
                    ));
                }
            }
        } else {
            let network = self.context.network_identity();
            self.send_handshake(true, &network.network_name, None, true)
                .await?;
            tracing::info!("waiting for handshake request from server");
            let rsp = self.wait_handshake_loop().await?;
            tracing::debug!("handshake response: {:?}", rsp);
            self.info = Some(rsp);
            self.is_client = Some(true);
        }

        self.liveness
            .set_remote_features(&self.info.as_ref().unwrap().features);
        if let Some(fec) = &self.fec {
            fec.set_remote_features(&self.info.as_ref().unwrap().features);
        }

        if self.get_peer_id() == self.my_peer_id {
            Err(Error::WaitRespError(
                "peer id conflict, are you connecting to yourself?".to_owned(),
            ))
        } else {
            Ok(())
        }
    }

    fn record_control_tx(&self, network_name: &str, bytes: u64) {
        self.context.record_control_tx(network_name, bytes);
    }

    fn record_control_rx(&self, network_name: &str, bytes: u64) {
        self.context.record_control_rx(network_name, bytes);
    }

    pub async fn start_recv_loop(&mut self, packet_recv_chan: PacketRecvChan) {
        let mut stream = self.recv.lock().await.take().unwrap();
        let sink = self.sink.clone();
        let sender = packet_recv_chan.clone();
        let close_event_notifier = self.close_event_notifier.clone();
        let ctrl_sender = self.ctrl_resp_sender.clone();
        let conn_info_for_instrument = self.get_conn_info();
        let context = self.context.clone();
        let ingress = PeerPacketIngress::Peer {
            peer_id: self.get_peer_id(),
            conn_id: self.conn_id,
            origin: self.origin,
        };
        let control_network_name = conn_info_for_instrument.network_name.clone();

        let is_foreign_network =
            conn_info_for_instrument.network_name != self.context.network_identity().network_name;
        let recv_limiter = self
            .context
            .recv_limiter(&conn_info_for_instrument.network_name, is_foreign_network);

        self.tasks.spawn(
            async move {
                tracing::info!("start recving peer conn packet");
                let mut task_ret = Ok(());
                while let Some(ret) = stream.next().await {
                    if ret.is_err() {
                        tracing::error!(error = ?ret, "peer conn recv error");
                        task_ret = Err(ret.err().unwrap());
                        break;
                    }

                    let mut zc_packet = ret.unwrap();
                    let buf_len = zc_packet.buf_len() as u64;
                    if let Some(payload_len) = data_packet_payload_len(&zc_packet)
                        && let Some(limiter) = recv_limiter.as_ref()
                        && !limiter.try_consume(payload_len)
                    {
                        continue;
                    }
                    let Some(peer_mgr_hdr) = zc_packet.mut_peer_manager_header() else {
                        tracing::error!(
                            "unexpected packet: {:?}, cannot decode peer manager hdr",
                            zc_packet
                        );
                        break;
                    };

                    let packet_type = peer_mgr_hdr.packet_type;
                    if packet_type == PacketType::NoiseHandshakeMsg1 as u8
                        || packet_type == PacketType::NoiseHandshakeMsg2 as u8
                        || packet_type == PacketType::NoiseHandshakeMsg3 as u8
                    {
                        tracing::warn!(
                            packet_type,
                            "noise handshake packet received after handshake completed, closing connection"
                        );
                        task_ret = Err(TunnelError::InternalError(
                            "noise handshake packet received after handshake completed".to_owned(),
                        ));
                        break;
                    }

                    if peer_mgr_hdr.packet_type == PacketType::Ping as u8 {
                        context.record_control_rx(&control_network_name, buf_len);
                        peer_mgr_hdr.packet_type = PacketType::Pong as u8;
                        if let Err(e) = sink.send(zc_packet).await {
                            tracing::error!(?e, "peer conn send req error");
                        } else {
                            context.record_control_tx(&control_network_name, buf_len);
                        }
                    } else if peer_mgr_hdr.packet_type == PacketType::Pong as u8 {
                        context.record_control_rx(&control_network_name, buf_len);
                        // No subscriber means the ping task already timed out
                        // or exited; the late Pong is harmless, not an error.
                        if ctrl_sender.receiver_count() > 0
                            && let Err(e) = ctrl_sender.send(zc_packet)
                        {
                            tracing::debug!(?e, "peer conn pong receiver gone before delivery");
                        }
                    } else if send_peer_packet_to_chan(&sender, zc_packet, ingress)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }

                tracing::info!("end recving peer conn packet");

                drop(sink);
                close_event_notifier.notify_close();

                task_ret
            }
            .instrument(
                tracing::info_span!("peer conn recv loop", conn_info = ?conn_info_for_instrument),
            ),
        );
    }

    pub fn start_pingpong(&mut self) {
        let mut pingpong = PeerConnPinger::new(
            self.my_peer_id,
            self.get_peer_id(),
            self.sink.clone(),
            self.ctrl_resp_sender.clone(),
            self.latency_stats.clone(),
            self.loss_rate_stats.clone(),
            self.throughput.clone(),
            self.context.clone(),
            self.get_conn_info().network_name,
            self.liveness.clone(),
            self.max_ping_interval(),
        );
        pingpong.fast_ping = self.fast_ping.clone();

        let close_event_notifier = self.close_event_notifier.clone();
        let conn_id = self.conn_id;

        self.tasks.spawn(
            async move {
                let exit = pingpong.pingpong().await;
                match &exit {
                    PingpongExit::ConsecutiveFailures {
                        consecutive,
                        failed_for,
                    } => {
                        tracing::warn!(
                            ?pingpong,
                            consecutive,
                            failed_ms = failed_for.as_millis() as u64,
                            "closing peer connection after consecutive pingpong timeouts"
                        );
                    }
                    PingpongExit::TransportClosed { error } => {
                        tracing::info!(
                            ?pingpong,
                            error = %error,
                            "pingpong stopped because peer connection transport closed"
                        );
                    }
                    PingpongExit::ControlLoopClosed => {
                        tracing::debug!(?pingpong, "pingpong control loop closed");
                    }
                }

                close_event_notifier.notify_close();

                Ok(())
            }
            .instrument(tracing::info_span!("peer_conn_pingpong", ?conn_id)),
        );
    }

    pub(super) fn set_network_queue_slots(&mut self, slots: Arc<tokio::sync::Semaphore>) {
        self.sink.set_network_slots(slots);
    }

    pub(super) fn set_send_queue_full_counter(&mut self, counter: CounterHandle) {
        self.send_queue_full = Some(counter);
    }

    pub async fn send_msg(&self, msg: ZCPacket) -> Result<(), Error> {
        // A slow ordinary queue must not stall a shared packet dispatcher.
        // Drop the current item (including its whole RPC batch) on overflow.
        let result = if is_heartbeat(&msg) {
            self.sink.send(msg).await
        } else {
            let result = self.sink.try_send(msg);
            if result.is_ok() && self.sink.should_yield_after_send() {
                // Let the writer run before a ready producer fills the next
                // turn with drops. Do not wait for capacity or retry the item.
                tokio::task::yield_now().await;
            }
            result
        };
        if let Err(error) = result {
            if matches!(error, TunnelError::BufferFull) {
                if let Some(counter) = &self.send_queue_full {
                    counter.inc();
                }
            } else {
                self.close_event_notifier.notify_close();
            }
            return Err(error.into());
        }
        Ok(())
    }

    pub fn get_peer_id(&self) -> PeerId {
        self.info.as_ref().unwrap().my_peer_id
    }

    pub fn get_network_identity(&self) -> NetworkIdentity {
        let info = self.info.as_ref().unwrap();
        let mut ret = NetworkIdentity {
            network_name: info.network_name.clone(),
            network_secret: None,
            network_secret_digest: Some([0u8; 32]),
        };
        ret.network_secret_digest
            .as_mut()
            .unwrap()
            .copy_from_slice(&info.network_secret_digest);
        ret
    }

    fn network_secret_digest_is_empty(network: &NetworkIdentity) -> bool {
        network
            .secret_digest()
            .as_ref()
            .is_none_or(|digest| digest.iter().all(|byte| *byte == 0))
    }

    fn matches_local_secret_proof(&self) -> bool {
        let Some(secret_proof) = self
            .noise_handshake_result
            .as_ref()
            .and_then(|noise| noise.client_secret_proof.as_ref())
        else {
            return false;
        };

        self.context
            .secret_proof(&secret_proof.challenge)
            .is_some_and(|mac| mac.verify_slice(&secret_proof.proof).is_ok())
    }

    pub fn matches_local_network_secret(&self) -> bool {
        if self.matches_local_secret_proof() {
            return true;
        }

        let my_identity = self.context.network_identity();
        let peer_identity = self.get_network_identity();

        !Self::network_secret_digest_is_empty(&my_identity)
            && !Self::network_secret_digest_is_empty(&peer_identity)
            && my_identity.secret_digest() == peer_identity.secret_digest()
    }

    pub fn get_close_notifier(&self) -> Arc<PeerConnCloseNotify> {
        self.close_event_notifier.clone()
    }

    #[cfg(test)]
    pub(super) fn record_latency_for_test(&self, latency_us: u32) {
        self.latency_stats.record_latency(latency_us);
    }

    pub fn get_stats(&self) -> PeerConnStats {
        PeerConnStats {
            latency_us: self.latency_stats.get_latency_us(),

            tx_bytes: self.throughput.tx_bytes(),
            rx_bytes: self.throughput.rx_bytes(),

            tx_packets: self.throughput.tx_packets(),
            rx_packets: self.throughput.rx_packets(),
        }
    }

    pub fn get_conn_info(&self) -> PeerConnInfo {
        let info = self.info.as_ref().unwrap();
        PeerConnInfo {
            conn_id: self.conn_id.to_string(),
            my_peer_id: self.my_peer_id,
            peer_id: self.get_peer_id(),
            features: info.features.clone(),
            tunnel: self.tunnel_info.clone(),
            stats: Some(self.get_stats()),
            fec: self.fec.as_ref().map(|fec| fec.stats()),
            loss_rate: (f64::from(self.loss_rate_stats.load(Ordering::Relaxed)) / 100.0) as f32,
            is_client: self.is_client.unwrap_or_default(),
            network_name: info.network_name.clone(),
            is_closed: self.close_event_notifier.is_closed(),
            noise_local_static_pubkey: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.local_static_pubkey.clone())
                .unwrap_or_default(),
            noise_remote_static_pubkey: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.remote_static_pubkey.clone())
                .unwrap_or_default(),
            secure_auth_level: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.secure_auth_level as i32)
                .unwrap_or_default(),
            peer_identity_type: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.peer_identity_type as i32)
                .unwrap_or(PeerIdentityType::Admin as i32),
        }
    }

    pub fn get_peer_identity_type(&self) -> PeerIdentityType {
        self.noise_handshake_result
            .as_ref()
            .map(|x| x.peer_identity_type)
            .unwrap_or(PeerIdentityType::Admin)
    }

    pub fn set_peer_id(&mut self, peer_id: PeerId) {
        if self.info.is_some() {
            panic!("set_peer_id should only be called before handshake");
        }
        self.my_peer_id = peer_id;
        self.session_filter.set_my_peer_id(peer_id);
    }

    pub fn get_my_peer_id(&self) -> PeerId {
        self.my_peer_id
    }
}

// ==================== access-card authentication ====================
//
// Runs after the base handshake and identity checks, before PeerMap
// registration. Both directions are full-duplex: each side may simultaneously
// act as challenger (issuing challenges against locally issued cards) and
// holder (answering challenges with proof computed from outbound cards).

impl PeerConn {
    fn remote_declares_card_feature(&self) -> bool {
        self.info
            .as_ref()
            .is_some_and(|info| info.features.iter().any(|f| f == ACCESS_CARD_FEATURE))
    }

    async fn send_card_packet<T: Message + Debug>(
        &self,
        payload: T,
        packet_type: PacketType,
    ) -> Result<(), Error> {
        let payload = payload.encode_to_vec();
        let mut pkt = ZCPacket::new_with_payload(&payload);
        pkt.fill_peer_manager_hdr(self.my_peer_id, self.get_peer_id(), packet_type as u8);
        self.sink
            .send(pkt)
            .await
            .map_err(|e| Error::WaitRespError(format!("send card auth packet failed: {e:?}")))
    }

    /// Counts a card-auth rejection for observability. Reasons match the
    /// codes returned to the peer (`reject_reason` label).
    fn record_card_reject(&self, reason: &'static str) {
        if let Some(counter) = self.context.card_auth_reject_counter(reason) {
            counter.inc();
        }
    }

    async fn send_card_failure(&self, reason: &'static str, retryable: bool) -> Result<(), Error> {
        self.record_card_reject(reason);
        self.send_card_packet(
            CardAuthResultPb {
                ok: false,
                reason: reason.to_string(),
                retryable,
            },
            PacketType::CardAuthResult,
        )
        .await
    }

    /// Receives the next card-auth packet, dropping anything else that may
    /// arrive while the connection is not yet registered.
    async fn recv_card_auth_packet(&self) -> Result<ZCPacket, Error> {
        let mut locked = self.recv.lock().await;
        let recv = locked.as_mut().unwrap();
        loop {
            let Some(ret) = recv.next().await else {
                return Err(Error::WaitRespError(
                    "conn closed during card auth".to_owned(),
                ));
            };
            let pkt = ret.map_err(|e| {
                Error::WaitRespError(format!("conn recv error during card auth: {e:?}"))
            })?;
            let Some(hdr) = pkt.peer_manager_header() else {
                continue;
            };
            if hdr.packet_type == PacketType::CardAuthChallenge as u8
                || hdr.packet_type == PacketType::CardAuthResponse as u8
                || hdr.packet_type == PacketType::CardAuthResult as u8
            {
                return Ok(pkt);
            }
            tracing::debug!(
                packet_type = hdr.packet_type,
                "dropping non-card packet during card auth"
            );
        }
    }

    async fn send_card_challenge(&self, issuer_id: Uuid, challenge: [u8; 32]) -> Result<(), Error> {
        self.send_card_packet(
            CardAuthChallengePb {
                issuer_id: issuer_id.as_bytes().to_vec(),
                challenge: challenge.to_vec(),
            },
            PacketType::CardAuthChallenge,
        )
        .await
    }

    /// Executes the card-auth phase. Returns the card verified by our
    /// challenger direction (for admission binding), or `None` when no
    /// challenge was issued or required in either direction.
    ///
    /// Caller responsibility: only invoke for same-network, non-attached
    /// connections (foreign/attached ring are exempt, see plan section 4.4).
    pub(crate) async fn run_card_auth(&mut self) -> Result<Option<Uuid>, Error> {
        let is_client = self.is_client.unwrap_or(true);
        let local_challenges = self.context.access_control().is_some_and(|policy| {
            if is_client {
                policy.verify_card_on_outbound
            } else {
                policy.require_card
            }
        });
        let remote_challenges = self
            .info
            .as_ref()
            .and_then(|info| info.card_auth_required)
            .unwrap_or(false);
        if !local_challenges && !remote_challenges {
            return Ok(None);
        }

        let Some(manager) = self.context.access_card_manager() else {
            return Err(Error::WaitRespError(
                "access-card auth required but card store is not configured".to_owned(),
            ));
        };
        if !self.remote_declares_card_feature() {
            tracing::info!(
                peer_id = ?self.get_peer_id(),
                "peer does not support {ACCESS_CARD_FEATURE}; rejecting card-auth-required connection"
            );
            self.record_card_reject(REASON_UNSUPPORTED_PEER);
            return Err(Error::WaitRespError(REASON_UNSUPPORTED_PEER.to_string()));
        }

        let network_name = self.context.network_name();
        let remote_peer_id = self.get_peer_id();
        let my_issuer_id = manager.issuer_id();
        let started_at = Instant::now();
        let total_timeout = Duration::from_secs(CARD_AUTH_TOTAL_TIMEOUT_SECS);
        let challenge_ttl = self.card_challenge_ttl;

        // Challenger direction (we verify the peer's card).
        let mut outstanding: Option<([u8; 32], Instant)> = None;
        let mut attempts = 0usize;
        let mut challenger_done = !local_challenges;
        let mut verified_card_id: Option<Uuid> = None;

        // Holder direction (we answer the peer's challenge).
        let mut tried_cards: Vec<Uuid> = Vec::new();
        // Card used in the last response; pushed onto `tried_cards` only when
        // the challenger rejects the card itself (`invalid_proof` etc.), not
        // on `timeout` retries — a lost response must not disqualify a valid
        // card, otherwise a single-card holder answers every retry with an
        // empty response and gets rejected.
        let mut last_answered_card: Option<Uuid> = None;
        let mut holder_attempts = 0usize;
        let mut holder_done = !remote_challenges;

        if local_challenges {
            let challenge = Self::new_card_challenge();
            self.send_card_challenge(my_issuer_id, challenge).await?;
            outstanding = Some((challenge, Instant::now()));
            attempts = 1;
        }

        loop {
            if challenger_done && holder_done {
                break;
            }
            let now = Instant::now();
            let total_elapsed = now.saturating_duration_since(started_at);
            if total_elapsed >= total_timeout {
                self.record_card_reject(REASON_TIMEOUT);
                return Err(Error::WaitRespError(format!(
                    "card auth timed out after {CARD_AUTH_TOTAL_TIMEOUT_SECS}s"
                )));
            }

            // Enforce the per-challenge TTL even when the peer never replies:
            // rotate to a fresh challenge (or fail) instead of burning the
            // whole phase budget on one lost packet.
            if !challenger_done
                && let Some((_, sent_at)) = outstanding
                && now.saturating_duration_since(sent_at) >= challenge_ttl
            {
                tracing::debug!("card auth challenge timed out; retrying");
                if attempts < CARD_AUTH_MAX_ATTEMPTS {
                    self.send_card_failure(REASON_TIMEOUT, true).await?;
                    attempts += 1;
                    let new_challenge = Self::new_card_challenge();
                    self.send_card_challenge(my_issuer_id, new_challenge)
                        .await?;
                    outstanding = Some((new_challenge, Instant::now()));
                    continue;
                }
                self.send_card_failure(REASON_TIMEOUT, false).await?;
                return Err(Error::WaitRespError(REASON_TOO_MANY_ATTEMPTS.to_string()));
            }

            let mut wait = total_timeout - total_elapsed;
            if !challenger_done && let Some((_, sent_at)) = outstanding {
                let ttl_remaining =
                    challenge_ttl.saturating_sub(now.saturating_duration_since(sent_at));
                wait = wait.min(ttl_remaining);
            }
            if wait.is_zero() {
                continue;
            }
            let pkt = match timeout(wait, self.recv_card_auth_packet()).await {
                Ok(Ok(pkt)) => pkt,
                Ok(Err(e)) => return Err(e),
                Err(_) => continue,
            };
            let Some(hdr) = pkt.peer_manager_header() else {
                continue;
            };

            match hdr.packet_type {
                t if t == PacketType::CardAuthResponse as u8 => {
                    let Ok(response) = CardAuthResponsePb::decode(pkt.payload()) else {
                        self.record_card_reject(REASON_MALFORMED);
                        return Err(Error::WaitRespError(REASON_MALFORMED.to_string()));
                    };

                    // A response answers one specific challenge. Peers that
                    // send the echo let us discard stale/reordered responses
                    // without burning an attempt on invalid_proof; peers
                    // without the echo (older versions) keep the strict
                    // pre-echo handling below.
                    let echoed_challenge =
                        <[u8; 32]>::try_from(response.challenge_echo.as_slice()).ok();
                    match echoed_challenge {
                        Some(echo) => {
                            let matches_outstanding = outstanding
                                .as_ref()
                                .is_some_and(|(challenge, _)| *challenge == echo);
                            if !matches_outstanding {
                                tracing::debug!(
                                    "discarding card auth response for a non-outstanding challenge"
                                );
                                continue;
                            }
                        }
                        None => {
                            if challenger_done || outstanding.is_none() {
                                return Err(Error::WaitRespError(
                                    "unexpected card auth response".to_owned(),
                                ));
                            }
                        }
                    }
                    let Some((challenge, sent_at)) = outstanding else {
                        return Err(Error::WaitRespError(
                            "card auth response without outstanding challenge".to_owned(),
                        ));
                    };

                    let retryable = attempts < CARD_AUTH_MAX_ATTEMPTS;

                    // Challenge expired: treat like a timeout attempt.
                    if sent_at.elapsed() > challenge_ttl {
                        tracing::debug!("card auth challenge expired; retrying");
                        if retryable {
                            self.send_card_failure(REASON_TIMEOUT, true).await?;
                            attempts += 1;
                            let new_challenge = Self::new_card_challenge();
                            self.send_card_challenge(my_issuer_id, new_challenge)
                                .await?;
                            outstanding = Some((new_challenge, Instant::now()));
                        } else {
                            self.send_card_failure(REASON_TIMEOUT, false).await?;
                            return Err(Error::WaitRespError(REASON_TOO_MANY_ATTEMPTS.to_string()));
                        }
                        continue;
                    }

                    // Empty card_id: no matching outbound card, final failure.
                    if response.card_id.is_empty() {
                        self.send_card_failure(REASON_NO_CARD, false).await?;
                        return Err(Error::WaitRespError(REASON_NO_CARD.to_string()));
                    }

                    let (Ok(card_id), Ok(proof_arr)) = (
                        Uuid::from_slice(&response.card_id),
                        <[u8; 32]>::try_from(response.proof.as_slice()),
                    ) else {
                        self.record_card_reject(REASON_MALFORMED);
                        return Err(Error::WaitRespError(REASON_MALFORMED.to_string()));
                    };
                    let ctx = CardProofContext {
                        network_name: network_name.clone(),
                        issuer_id: my_issuer_id,
                        issuer_peer_id: self.my_peer_id,
                        holder_peer_id: remote_peer_id,
                        card_id,
                        challenge,
                    };
                    match manager.verify_proof(&ctx, &proof_arr) {
                        Ok(()) => {
                            self.send_card_packet(
                                CardAuthResultPb {
                                    ok: true,
                                    reason: String::new(),
                                    retryable: false,
                                },
                                PacketType::CardAuthResult,
                            )
                            .await?;
                            verified_card_id = Some(card_id);
                            challenger_done = true;
                            outstanding = None;
                        }
                        Err(crate::peers::access_card_manager::CardVerifyError::Rejected(
                            reason,
                        )) => {
                            if retryable {
                                self.send_card_failure(reason, true).await?;
                                attempts += 1;
                                let new_challenge = Self::new_card_challenge();
                                self.send_card_challenge(my_issuer_id, new_challenge)
                                    .await?;
                                outstanding = Some((new_challenge, Instant::now()));
                            } else {
                                self.send_card_failure(reason, false).await?;
                                return Err(Error::WaitRespError(
                                    REASON_TOO_MANY_ATTEMPTS.to_string(),
                                ));
                            }
                        }
                        Err(e) => {
                            return Err(Error::WaitRespError(format!("card verify failed: {e}")));
                        }
                    }
                }
                t if t == PacketType::CardAuthChallenge as u8 => {
                    if holder_done {
                        return Err(Error::WaitRespError(
                            "unexpected card auth challenge".to_owned(),
                        ));
                    }
                    holder_attempts += 1;
                    if holder_attempts > CARD_AUTH_MAX_ATTEMPTS {
                        return Err(Error::WaitRespError(REASON_TOO_MANY_ATTEMPTS.to_string()));
                    }
                    let Ok(challenge_pb) = CardAuthChallengePb::decode(pkt.payload()) else {
                        self.record_card_reject(REASON_MALFORMED);
                        return Err(Error::WaitRespError(REASON_MALFORMED.to_string()));
                    };
                    let (Ok(issuer_id), Ok(challenge)) = (
                        Uuid::from_slice(&challenge_pb.issuer_id),
                        <[u8; 32]>::try_from(challenge_pb.challenge.as_slice()),
                    ) else {
                        self.record_card_reject(REASON_MALFORMED);
                        return Err(Error::WaitRespError(REASON_MALFORMED.to_string()));
                    };

                    match manager.pick_outbound_card(issuer_id, &tried_cards) {
                        None => {
                            last_answered_card = None;
                            self.send_card_packet(
                                CardAuthResponsePb {
                                    card_id: Vec::new(),
                                    proof: Vec::new(),
                                    challenge_echo: challenge.to_vec(),
                                },
                                PacketType::CardAuthResponse,
                            )
                            .await?;
                        }
                        Some(card) => {
                            let secret = decode_secret(&card.secret).map_err(|_| {
                                Error::WaitRespError("corrupted outbound card secret".to_owned())
                            })?;
                            let ctx = CardProofContext {
                                network_name: network_name.clone(),
                                issuer_id,
                                issuer_peer_id: remote_peer_id,
                                holder_peer_id: self.my_peer_id,
                                card_id: card.card_id,
                                challenge,
                            };
                            let proof = compute_card_proof(&secret, &ctx);
                            last_answered_card = Some(card.card_id);
                            self.send_card_packet(
                                CardAuthResponsePb {
                                    card_id: card.card_id.as_bytes().to_vec(),
                                    proof: proof.to_vec(),
                                    challenge_echo: challenge.to_vec(),
                                },
                                PacketType::CardAuthResponse,
                            )
                            .await?;
                        }
                    }
                }
                t if t == PacketType::CardAuthResult as u8 => {
                    if holder_done {
                        return Err(Error::WaitRespError(
                            "unexpected card auth result".to_owned(),
                        ));
                    }
                    let Ok(result) = CardAuthResultPb::decode(pkt.payload()) else {
                        self.record_card_reject(REASON_MALFORMED);
                        return Err(Error::WaitRespError(REASON_MALFORMED.to_string()));
                    };
                    if result.ok {
                        if holder_attempts == 0 {
                            return Err(Error::WaitRespError(
                                "unexpected card auth result".to_owned(),
                            ));
                        }
                        holder_done = true;
                    } else if result.retryable {
                        // Only a rejection of the card itself advances to the
                        // next card; `timeout` means the response never
                        // arrived, so the same card must be offered again.
                        if result.reason != REASON_TIMEOUT
                            && let Some(card_id) = last_answered_card.take()
                        {
                            tried_cards.push(card_id);
                        }
                        tracing::debug!(
                            reason = %result.reason,
                            "card auth rejected with retryable reason; waiting for new challenge"
                        );
                    } else {
                        return Err(Error::WaitRespError(format!(
                            "card auth rejected: {}",
                            result.reason
                        )));
                    }
                }
                _ => {
                    return Err(Error::WaitRespError(format!(
                        "unexpected packet type during card auth: {}",
                        hdr.packet_type
                    )));
                }
            }
        }

        Ok(verified_card_id)
    }

    fn new_card_challenge() -> [u8; 32] {
        let mut challenge = [0u8; 32];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut challenge);
        challenge
    }

    #[cfg(test)]
    pub(crate) fn set_card_challenge_ttl_for_test(&mut self, ttl: Duration) {
        self.card_challenge_ttl = ttl;
    }
}

impl Drop for PeerConn {
    fn drop(&mut self) {
        // if someone drop a conn manually, the notifier is not called.
        self.close_event_notifier.notify_close();
    }
}

#[cfg(test)]
#[path = "peer_conn_fec_tests.rs"]
mod fec_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        foundation::stats::{LabelSet, MetricName, StatsManager},
        peers::test_support::NoopPeerContext,
        tunnel::ring::create_ring_tunnel_pair,
    };
    use futures::FutureExt;

    #[test]
    fn noise_msg3_secret_digest_accepts_only_empty_or_full_length() {
        assert_eq!(
            PeerConn::noise_secret_digest_from_msg3(&[]).unwrap(),
            NetworkSecretDigest::default()
        );
        assert_eq!(
            PeerConn::noise_secret_digest_from_msg3(&[7; 32]).unwrap(),
            [7; 32]
        );

        for digest_len in [1, 31, 33, 64] {
            let ret = PeerConn::noise_secret_digest_from_msg3(&vec![7; digest_len]);
            assert!(
                matches!(&ret, Err(Error::WaitRespError(message))
                    if message.contains("invalid network secret digest length")),
                "digest_len={digest_len}, ret={ret:?}"
            );
        }
    }

    #[tokio::test]
    async fn full_ordinary_queue_drops_items_without_blocking_other_connections() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

        for tunnel_type in ["tcp", "ws", "wss", "quic", "udp"] {
            let (local, _remote) = create_ring_socket_pair(1);
            let info = TunnelInfo {
                tunnel_type: tunnel_type.to_owned(),
                ..Default::default()
            };
            let mut conn = PeerConn::new(
                1,
                Arc::new(NoopPeerContext::default()),
                Box::new(RingTunnel::new(local, Some(info))),
                Arc::new(PeerSessionStore::new()),
            );
            let network_slots = Arc::new(tokio::sync::Semaphore::new(1));
            conn.set_network_queue_slots(network_slots.clone());
            let stats = StatsManager::new();
            conn.set_send_queue_full_counter(
                stats.get_counter(MetricName::PeerSendQueueFull, LabelSet::new()),
            );
            let packet = |kind| {
                let mut packet = ZCPacket::new_with_payload(b"queued");
                packet.fill_peer_manager_hdr(1, 2, kind as u8);
                packet
            };
            // Pre-fill without yielding to the writer, then exercise the
            // connection's admission policy with its ordinary queue full.
            for _ in 0..32 {
                conn.sink.try_send(packet(PacketType::Data)).unwrap();
            }
            assert_eq!(network_slots.available_permits(), 1);
            conn.send_msg(packet(PacketType::Data))
                .now_or_never()
                .unwrap()
                .unwrap();
            assert_eq!(network_slots.available_permits(), 0, "{tunnel_type}");
            let session = Arc::new(PeerSession::new(
                2,
                [7; 32],
                0,
                0,
                "aes-gcm".to_owned(),
                "aes-gcm".to_owned(),
                None,
            ));
            let weak = Arc::downgrade(&session);
            let batch = ZCPacket::batch(
                (0..207)
                    .map(|_| {
                        let mut fragment = packet(PacketType::RpcReq);
                        fragment.peer_session = Some(session.clone());
                        fragment
                    })
                    .collect(),
            );
            drop(session);
            for rejected in [packet(PacketType::Data), batch] {
                assert!(matches!(
                    conn.send_msg(rejected).now_or_never(),
                    Some(Err(Error::Tunnel(TunnelError::BufferFull)))
                ));
                assert!(!conn.is_closed(), "{tunnel_type}");
            }
            assert!(
                weak.upgrade().is_none(),
                "rejected batch retained its session"
            );

            let (other, _remote) = create_ring_tunnel_pair();
            let other = PeerConn::new(
                1,
                Arc::new(NoopPeerContext::default()),
                other,
                Arc::new(PeerSessionStore::new()),
            );
            other
                .send_msg(packet(PacketType::Data))
                .now_or_never()
                .expect("the next connection must not wait for the full queue")
                .unwrap();

            for kind in [PacketType::Ping, PacketType::Pong]
                .into_iter()
                .cycle()
                .take(8)
            {
                conn.send_msg(packet(kind)).now_or_never().unwrap().unwrap();
            }
            assert!(
                conn.send_msg(packet(PacketType::Pong))
                    .now_or_never()
                    .is_none(),
                "a full heartbeat queue must keep its waiting behavior"
            );
            assert!(!conn.is_closed(), "{tunnel_type}");
            // One per rejected send, a whole batch included; waiting
            // heartbeats are not rejections.
            assert!(
                stats
                    .export_prometheus()
                    .contains("peer_send_queue_full 2\n"),
                "{tunnel_type}"
            );
        }
    }

    #[tokio::test]
    async fn closed_writer_still_marks_connection_closed() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

        for tunnel_type in ["tcp", "ws", "wss", "quic", "udp"] {
            let (local, remote) = create_ring_socket_pair(1);
            drop(remote);
            let conn = PeerConn::new(
                1,
                Arc::new(NoopPeerContext::default()),
                Box::new(RingTunnel::new(
                    local,
                    Some(TunnelInfo {
                        tunnel_type: tunnel_type.to_owned(),
                        ..Default::default()
                    }),
                )),
                Arc::new(PeerSessionStore::new()),
            );
            timeout(Duration::from_secs(1), async {
                loop {
                    let mut packet = ZCPacket::new_with_payload(b"closed");
                    packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                    match conn.send_msg(packet).await {
                        Err(Error::Tunnel(TunnelError::Shutdown)) => break,
                        Err(Error::Tunnel(TunnelError::BufferFull)) => {
                            assert!(!conn.is_closed(), "{tunnel_type}");
                        }
                        Ok(()) => {}
                        other => panic!("unexpected send result: {other:?}"),
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert!(conn.is_closed(), "{tunnel_type}");
        }
    }

    #[test]
    fn relay_session_is_consumed_once_and_invalid_sessions_fail_closed() {
        let session = Arc::new(PeerSession::new(
            2,
            [7; 32],
            0,
            0,
            "aes-gcm".to_owned(),
            "aes-gcm".to_owned(),
            None,
        ));
        let receiver = PeerSession::new(
            1,
            [7; 32],
            0,
            0,
            "aes-gcm".to_owned(),
            "aes-gcm".to_owned(),
            None,
        );
        let filter = PeerSessionTunnelFilter::new_with_peer(1, true);
        filter.set_peer_id(2);
        filter.set_session(session.clone());
        let mut packet = ZCPacket::new_with_payload(b"relay");
        packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
        packet.peer_session = Some(session.clone());

        let encrypted = filter.before_send(packet).unwrap();
        assert!(encrypted.peer_session.is_none());
        // A route may now be direct. Do not allocate another nonce or encrypt
        // twice, including when an already encrypted packet is forwarded.
        let mut encrypted = filter.before_send(encrypted).unwrap();
        receiver.decrypt_payload(1, 2, &mut encrypted).unwrap();
        assert_eq!(encrypted.payload(), b"relay");

        let mut packet = ZCPacket::new_with_payload(b"invalid");
        packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
        packet.peer_session = Some(session.clone());
        session.invalidate();
        assert!(filter.before_send(packet).is_none());

        let mut heartbeat = ZCPacket::new_with_payload(b"pong");
        heartbeat.fill_peer_manager_hdr(1, 2, PacketType::Pong as u8);
        assert!(filter.before_send(heartbeat).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_writer_releases_queued_relay_sessions() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

        let (local, _remote) = create_ring_socket_pair(1);
        let filter = PeerSessionTunnelFilter::new_with_peer(1, false);
        let tunnel = MpscTunnel::new_peer_conn(
            TunnelWithFilter::new(RingTunnel::new(local, None), filter),
            Duration::from_secs(7),
        );
        let session = Arc::new(PeerSession::new(
            3,
            [7; 32],
            0,
            0,
            "aes-gcm".to_owned(),
            "aes-gcm".to_owned(),
            None,
        ));
        let weak = Arc::downgrade(&session);
        let batch = ZCPacket::batch(
            (0..207)
                .map(|_| {
                    let mut packet = ZCPacket::new_with_payload(b"queued");
                    packet.fill_peer_manager_hdr(1, 3, PacketType::RpcReq as u8);
                    packet.peer_session = Some(session.clone());
                    packet
                })
                .collect(),
        );
        drop(session);
        let sender = tunnel.get_sink();
        sender.send(batch).await.unwrap();
        tokio::task::yield_now().await;
        assert!(weak.upgrade().is_some());
        tokio::time::advance(Duration::from_secs(8)).await;
        tokio::task::yield_now().await;
        assert!(weak.upgrade().is_none());
        let mut packet = ZCPacket::new_with_payload(b"closed");
        packet.fill_peer_manager_hdr(1, 3, PacketType::RpcReq as u8);
        assert!(matches!(
            sender.try_send(packet),
            Err(TunnelError::Shutdown)
        ));
    }

    #[test]
    fn legacy_fallback_filter_encrypts_and_decrypts_data_and_rpc_with_network_key() {
        use crate::tunnel::encrypt::{create_encryptor, derive_key_128, derive_key_256};

        let local_cipher = create_encryptor(
            "aes-gcm",
            derive_key_128("secret"),
            derive_key_256("secret"),
        );
        let remote_cipher = create_encryptor(
            "aes-gcm",
            derive_key_128("secret"),
            derive_key_256("secret"),
        );
        let filter = PeerSessionTunnelFilter::new_with_peer(1, true)
            .with_fallback_cipher(Some(local_cipher));
        filter.set_peer_id(2);
        filter.set_legacy_fallback(true);

        for packet_type in [PacketType::Data, PacketType::RpcReq, PacketType::RpcResp] {
            let mut packet = ZCPacket::new_with_payload(b"legacy-payload");
            packet.fill_peer_manager_hdr(1, 2, packet_type as u8);
            let mut sent = filter.before_send(packet).unwrap();
            assert!(sent.peer_manager_header().unwrap().is_encrypted());
            remote_cipher.decrypt(&mut sent).unwrap();
            assert_eq!(sent.payload(), b"legacy-payload");

            let mut inbound = ZCPacket::new_with_payload(b"legacy-payload");
            inbound.fill_peer_manager_hdr(2, 1, packet_type as u8);
            remote_cipher.encrypt(&mut inbound).unwrap();
            assert!(inbound.peer_manager_header().unwrap().is_encrypted());
            let received = filter.after_received(Ok(inbound)).unwrap().unwrap();
            assert!(!received.peer_manager_header().unwrap().is_encrypted());
            assert_eq!(received.payload(), b"legacy-payload");
        }
    }

    #[tokio::test]
    async fn connection_origin_determines_hole_punch_and_ping_policy() {
        for (origin, is_hole_punched, max_interval) in [
            (PeerConnectionOrigin::Manual, false, 32),
            (PeerConnectionOrigin::Direct, false, 32),
            (PeerConnectionOrigin::Listener, false, 32),
            (PeerConnectionOrigin::TcpHolePunch, true, 1),
            (PeerConnectionOrigin::UdpHolePunch, true, 32),
            (PeerConnectionOrigin::Attached, false, 32),
        ] {
            // Admission determines the policy even when the transport is a ring.
            let (tunnel, _remote_tunnel) = create_ring_tunnel_pair();
            let conn = PeerConn::new_with_peer_id_hint_and_origin(
                1,
                Arc::new(NoopPeerContext::default()),
                tunnel,
                None,
                Arc::new(PeerSessionStore::new()),
                origin,
            );

            assert_eq!(conn.is_hole_punched(), is_hole_punched, "{origin:?}");
            assert_eq!(
                conn.max_ping_interval(),
                Duration::from_secs(max_interval),
                "{origin:?}",
            );
            assert_eq!(conn.is_attached(), origin == PeerConnectionOrigin::Attached);
        }
    }
}
