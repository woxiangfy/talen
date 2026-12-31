use futures::{StreamExt, TryFutureExt};
use std::{
    any::Any,
    fmt::Debug,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::Instant,
};

use tokio::sync::Mutex;

use guarden::guard;
use prost::Message;

use tokio::{sync::broadcast, task::JoinSet};
use uuid::Uuid;

use tracing::Instrument;
use zeroize::Zeroize as _;

use crate::foundation::time::{Duration, timeout};

use super::{
    fec::{PeerConnFec, PeerConnFecIo},
    peer_conn_liveness::{FEATURE as LIVENESS_ECHO_FEATURE, PeerConnLiveness},
    peer_conn_ping::{PeerConnPinger, PingpongExit},
};
use crate::peers::{
    PacketRecvChan, PeerConnectionOrigin, PeerPacketIngress,
    context::{ArcPeerContext, NetworkIdentity, NetworkSecretDigest},
    send_peer_packet_to_chan,
    traffic_metrics::data_packet_payload_len,
};
use crate::{
    config::{E2E_FEATURE, PeerId},
    foundation::stats::CounterHandle,
    packet::{PacketType, ZCPacket},
    peers::error::Error,
    proto::{
        common::TunnelInfo,
        core_peer::peer::{PeerConnInfo, PeerConnStats},
        peer_rpc::{CardAuthChallengePb, CardAuthResponsePb, CardAuthResultPb, HandshakeRequest},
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

use crate::peers::access_card_manager::{
    ACCESS_CARD_FEATURE, CARD_AUTH_MAX_ATTEMPTS, CARD_AUTH_TOTAL_TIMEOUT_SECS,
    CARD_CHALLENGE_TTL_SECS, CardProofContext, REASON_MALFORMED, REASON_NO_CARD, REASON_TIMEOUT,
    REASON_TOO_MANY_ATTEMPTS, REASON_UNSUPPORTED_PEER, compute_card_proof, decode_secret,
};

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
    context: ArcPeerContext,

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
    ) -> Self {
        Self::new_with_peer_id_hint_and_origin(
            my_peer_id,
            context,
            tunnel,
            None,
            PeerConnectionOrigin::Manual,
        )
    }

    pub(crate) fn new_with_peer_id_hint_and_origin(
        my_peer_id: PeerId,
        context: ArcPeerContext,
        tunnel: Box<dyn Tunnel>,
        _peer_id_hint: Option<PeerId>,
        origin: PeerConnectionOrigin,
    ) -> Self {
        let flags = context.flags();
        let tunnel_info = tunnel.info();
        let (ctrl_sender, _ctrl_receiver) = broadcast::channel(8);

        let conn_id = PeerConnId::new_v4();
        let close_event_notifier = Arc::new(PeerConnCloseNotify::new(conn_id));
        let on_writer_close: Option<Arc<dyn Fn() + Send + Sync>> = {
            let notifier = close_event_notifier.clone();
            Some(Arc::new(move || notifier.notify_close()))
        };
        let drop_counter = context.sink_drop_counter();

        let peer_conn_tunnel_filter = StatsRecorderTunnelFilter::new();
        let throughput = peer_conn_tunnel_filter.filter_output();
        let liveness = PeerConnLiveness::new();
        let filter_chain = TunnelFilterChain::new(peer_conn_tunnel_filter, liveness.clone());
        let fec = tunnel_info
            .as_ref()
            .is_some_and(|info| info.tunnel_type == "udp")
            .then(|| Arc::new(PeerConnFec::new(&flags, context.udp_fec_metrics())));
        let (recv, sink, tunnel_owner): (_, _, Box<dyn Any + Send>) = if let Some(fec) = &fec {
            let mut io = PeerConnFecIo::new(
                tunnel,
                filter_chain,
                fec.clone(),
                drop_counter,
                on_writer_close,
            );
            (io.get_stream(), io.get_sink(), Box::new(io))
        } else {
            let peer_conn_tunnel = TunnelWithFilter::new(tunnel, filter_chain);
            let mut mpsc_tunnel = MpscTunnel::new_peer_conn_with(
                peer_conn_tunnel,
                Duration::from_secs(7),
                drop_counter,
                on_writer_close,
            );
            (
                mpsc_tunnel.get_stream(),
                mpsc_tunnel.get_sink(),
                Box::new(guard!([mut mpsc_tunnel] mpsc_tunnel.close())),
            )
        };

        PeerConn {
            conn_id,
            origin,

            my_peer_id,
            context,

            tunnel: Arc::new(Mutex::new(tunnel_owner)),
            sink,
            send_queue_full: None,
            recv: Mutex::new(Some(recv)),
            tunnel_info,

            tasks: JoinSet::new(),

            info: None,
            is_client: None,

            close_event_notifier,

            ctrl_resp_sender: ctrl_sender,

            latency_stats: Arc::new(WindowLatency::new(15)),
            fast_ping: Arc::new(AtomicBool::new(false)),
            throughput,
            loss_rate_stats: Arc::new(AtomicU32::new(0)),
            liveness,
            fec,

            card_challenge_ttl: Duration::from_secs(CARD_CHALLENGE_TTL_SECS),
        }
    }

    fn local_features(&self) -> Vec<String> {
        let mut features = vec![
            LIVENESS_ECHO_FEATURE.to_owned(),
            ACCESS_CARD_FEATURE.to_owned(),
            E2E_FEATURE.to_owned(),
        ];
        if let Some(fec) = &self.fec {
            features.extend_from_slice(fec.local_features());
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

    /// Clone of the close notifier used to wait for connection shutdown, e.g.
    /// to clean up card-binding indexes after the connection dies.
    pub(crate) fn close_notifier(&self) -> Arc<PeerConnCloseNotify> {
        self.close_event_notifier.clone()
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
        let network_name = network_name_override.unwrap_or_else(|| network.network_name.clone());
        // Declare the local requirement only for same-network handshakes; a
        // foreign-network reply (`fg-*` echo name) never carries `require_e2e`.
        let e2e_required = network_name == network.network_name && self.context.require_e2e();
        let mut req = HandshakeRequest {
            magic: MAGIC,
            my_peer_id: self.my_peer_id,
            version: VERSION,
            features: self.local_features(),
            network_name,
            card_auth_required: Some(self.card_auth_required_as(is_client)),
            e2e_required: Some(e2e_required),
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

        if hdr.packet_type != PacketType::HandShake as u8 {
            return Err(Error::WaitRespError(format!(
                "unexpected packet type during handshake: {}",
                hdr.packet_type
            )));
        }
        let rsp = Self::decode_handshake_packet(&first_pkt)?;
        handshake_recved(self, &rsp.network_name)?;
        tracing::debug!("handshake request: {:?}", rsp);
        self.record_control_rx(&rsp.network_name, first_pkt.buf_len() as u64);
        self.info = Some(rsp);
        self.is_client = Some(false);

        let send_digest = self.get_network_identity() == self.context.network_identity();
        // Reply with the real name only to a peer that already declared it,
        // echo from the peer's own name otherwise (foreign-network join).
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
        let network = self.context.network_identity();
        self.send_handshake(true, &network.network_name, None, true)
            .await?;
        tracing::info!("waiting for handshake request from server");
        let rsp = self.wait_handshake_loop().await?;
        tracing::debug!("handshake response: {:?}", rsp);
        self.info = Some(rsp);
        self.is_client = Some(true);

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

    pub fn matches_local_network_secret(&self) -> bool {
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
        }
    }

    pub fn set_peer_id(&mut self, peer_id: PeerId) {
        if self.info.is_some() {
            panic!("set_peer_id should only be called before handshake");
        }
        self.my_peer_id = peer_id;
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

    pub(crate) fn remote_supports_e2e(&self) -> bool {
        self.info
            .as_ref()
            .is_some_and(|info| info.features.iter().any(|f| f == E2E_FEATURE))
    }

    /// The peer's `e2e_required` declaration learned from the handshake.
    /// Combined with route/negotiation-learned declarations when evaluating
    /// outbound E2E policy.
    pub(crate) fn remote_e2e_required(&self) -> bool {
        self.info
            .as_ref()
            .and_then(|info| info.e2e_required)
            .unwrap_or(false)
    }

    /// Direct-connection admission for the E2E declaration: a node that
    /// requires E2E rejects peers whose handshake lacks `talen-e2e-v1`.
    /// Runs before access-card auth and PeerMap registration; attached-ring
    /// connections are exempt.
    pub(crate) fn check_e2e_direct_admission(&self) -> Result<(), Error> {
        if self.is_attached() || !self.context.require_e2e() {
            return Ok(());
        }
        if self.remote_supports_e2e() {
            return Ok(());
        }
        tracing::info!(
            peer_id = ?self.get_peer_id(),
            "peer does not support {E2E_FEATURE}; rejecting e2e-required connection"
        );
        Err(Error::WaitRespError(format!(
            "peer does not support {E2E_FEATURE}; rejecting e2e-required connection"
        )))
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
    async fn recv_card_auth_packet(
        recv: &mut Pin<Box<dyn ZCPacketStream>>,
    ) -> Result<ZCPacket, Error> {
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
        // Take the stream out of the slot for the whole auth phase so no
        // mutex guard is held across the per-round `recv.next().await`
        // timeouts above.
        let mut recv = self.recv.lock().await.take().unwrap();
        let ret = self.run_card_auth_with_stream(&mut recv).await;
        *self.recv.lock().await = Some(recv);
        ret
    }

    async fn run_card_auth_with_stream(
        &mut self,
        recv: &mut Pin<Box<dyn ZCPacketStream>>,
    ) -> Result<Option<Uuid>, Error> {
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
            let pkt = match timeout(wait, Self::recv_card_auth_packet(&mut *recv)).await {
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
                            let mut secret = decode_secret(&card.secret).map_err(|_| {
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
                            secret.zeroize();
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
            let batch = ZCPacket::batch(
                (0..207)
                    .map(|_| {
                        let fragment = packet(PacketType::RpcReq);
                        fragment
                    })
                    .collect(),
            );
            for rejected in [packet(PacketType::Data), batch] {
                assert!(matches!(
                    conn.send_msg(rejected).now_or_never(),
                    Some(Err(Error::Tunnel(TunnelError::BufferFull)))
                ));
                assert!(!conn.is_closed(), "{tunnel_type}");
            }

            let (other, _remote) = create_ring_tunnel_pair();
            let other = PeerConn::new(1, Arc::new(NoopPeerContext::default()), other);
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

    #[tokio::test]
    async fn connection_origin_determines_hole_punch_and_ping_policy() {
        for (origin, is_hole_punched, max_interval) in [
            (PeerConnectionOrigin::Manual, false, 32),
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

    #[tokio::test]
    async fn e2e_direct_admission_rejects_legacy_peers_and_exempts_attached() {
        use crate::config::E2eConfig;

        let require_ctx = || {
            NoopPeerContext::default().with_e2e_config(E2eConfig {
                require: true,
                ..Default::default()
            })
        };
        let make = |ctx: NoopPeerContext, origin: PeerConnectionOrigin| {
            let (tunnel, _remote_tunnel) = create_ring_tunnel_pair();
            PeerConn::new_with_peer_id_hint_and_origin(1, Arc::new(ctx), tunnel, None, origin)
        };
        let remote_info = |features: Vec<&str>| HandshakeRequest {
            magic: MAGIC,
            my_peer_id: 2,
            version: VERSION,
            features: features.into_iter().map(ToOwned::to_owned).collect(),
            network_secret_digest: vec![0u8; std::mem::size_of::<NetworkSecretDigest>()],
            ..Default::default()
        };

        let mut conn = make(require_ctx(), PeerConnectionOrigin::Listener);
        assert!(conn.check_e2e_direct_admission().is_err());
        conn.info = Some(remote_info(vec!["liveness-echo-v1"]));
        assert!(!conn.remote_supports_e2e());
        assert!(conn.check_e2e_direct_admission().is_err());
        conn.info = Some(remote_info(vec![E2E_FEATURE]));
        assert!(conn.remote_supports_e2e());
        assert!(conn.check_e2e_direct_admission().is_ok());

        let mut attached = make(require_ctx(), PeerConnectionOrigin::Attached);
        attached.info = Some(remote_info(Vec::new()));
        assert!(attached.check_e2e_direct_admission().is_ok());

        let mut relaxed = make(NoopPeerContext::default(), PeerConnectionOrigin::Listener);
        relaxed.info = Some(remote_info(Vec::new()));
        assert!(relaxed.check_e2e_direct_admission().is_ok());
    }

    #[tokio::test]
    async fn local_features_advertise_e2e_capability_and_required_flag_tracks_context() {
        let (tunnel, _remote_tunnel) = create_ring_tunnel_pair();
        let conn = PeerConn::new(1, Arc::new(NoopPeerContext::default()), tunnel);
        assert!(conn.local_features().iter().any(|f| f == E2E_FEATURE));
        assert!(!conn.context.require_e2e());
    }
}
