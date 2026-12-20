use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use arc_swap::ArcSwapOption;
use dashmap::{DashMap, DashSet};
use parking_lot::Mutex;

use tokio::{select, sync::mpsc};

use tracing::Instrument;

use super::{
    peer_conn::{PeerConn, PeerConnId},
    peer_flow::FlowBindings,
};
use crate::peers::{
    PacketRecvChan,
    context::{ArcPeerContext, PeerEvent},
    util::shrink_dashmap,
};
use crate::{
    config::PeerId,
    foundation::small_map_shard_amount,
    packet::{FlowHash, ZCPacket},
    peers::error::Error,
    proto::core_peer::peer::PeerConnInfo,
};
use tokio_util::task::AbortOnDropHandle;

type ArcPeerConn = Arc<PeerConn>;
type ConnMap = Arc<DashMap<PeerConnId, ArcPeerConn>>;

fn conn_selection_key(conn: &PeerConn) -> (u8, u64) {
    let latency = conn.get_stats().latency_us;
    (
        if latency > 0 {
            0
        } else if conn.is_hole_punched() {
            // Prefer regular connections until hole punching has a measured RTT.
            2
        } else {
            1
        },
        latency,
    )
}

pub struct Peer {
    pub peer_node_id: PeerId,
    pub(super) pending_admissions: AtomicUsize,
    pub(super) announced: AtomicBool,
    conns: ConnMap,
    context: ArcPeerContext,

    packet_recv_chan: PacketRecvChan,

    close_event_sender: mpsc::Sender<PeerConnId>,
    #[allow(dead_code)]
    close_event_listener: AbortOnDropHandle<()>,

    shutdown_notifier: Arc<tokio::sync::Notify>,

    default_conn: Arc<ArcSwapOption<PeerConn>>,
    default_conn_update_lock: Arc<Mutex<()>>,
    flow_bindings: Mutex<FlowBindings>,
    data_active: Arc<AtomicBool>,
    /// Lazily started while the peer has more than one connection; an idle
    /// single-connection peer no longer wakes every 5 seconds.
    default_conn_clear_task: Arc<Mutex<Option<AbortOnDropHandle<()>>>>,
}

fn reset_clear_task_state(conns: &ConnMap, data_active: &AtomicBool) {
    data_active.store(false, Ordering::Relaxed);
    for conn in conns.iter() {
        conn.fast_ping.store(false, Ordering::Relaxed);
    }
}

/// Stops the clear task when a connection close left the peer with at most one
/// connection.
///
/// The connection-count check and the task-slot transition happen under the
/// same lock as `ensure_default_conn_clear_task`, so a concurrent
/// `add_peer_conn` either observes the empty slot and starts a fresh task or
/// keeps the running task in place. The aborted task is awaited before state
/// is cleared, so an in-flight tick cannot leave `fast_ping` set after stop.
async fn stop_default_conn_clear_task(
    task: &Mutex<Option<AbortOnDropHandle<()>>>,
    conns: &ConnMap,
    data_active: &AtomicBool,
) {
    let handle = {
        let mut slot = task.lock();
        if conns.len() > 1 {
            return;
        }
        slot.take()
    };
    if let Some(handle) = handle {
        handle.abort();
        let _ = handle.await;
    }
    if conns.len() <= 1 && task.lock().is_none() {
        reset_clear_task_state(conns, data_active);
    }
}

/// Unconditional stop used when the peer shuts down, regardless of how many
/// connections are still present.
async fn shutdown_default_conn_clear_task(
    task: &Mutex<Option<AbortOnDropHandle<()>>>,
    conns: &ConnMap,
    data_active: &AtomicBool,
) {
    let handle = task.lock().take();
    if let Some(handle) = handle {
        handle.abort();
        let _ = handle.await;
    }
    reset_clear_task_state(conns, data_active);
}

impl Peer {
    pub(crate) fn new(
        peer_node_id: PeerId,
        packet_recv_chan: PacketRecvChan,
        context: ArcPeerContext,
    ) -> Self {
        let conns: ConnMap = Arc::new(DashMap::with_shard_amount(small_map_shard_amount()));
        let (close_event_sender, mut close_event_receiver) = mpsc::channel(10);
        let shutdown_notifier = Arc::new(tokio::sync::Notify::new());
        let default_conn = Arc::new(ArcSwapOption::empty());
        let default_conn_update_lock = Arc::new(Mutex::new(()));
        let data_active = Arc::new(AtomicBool::new(false));
        let flow_bindings = Mutex::new(FlowBindings::default());
        let default_conn_clear_task: Arc<Mutex<Option<AbortOnDropHandle<()>>>> =
            Arc::new(Mutex::new(None));

        let conns_copy = conns.clone();
        let shutdown_notifier_copy = shutdown_notifier.clone();
        let context_copy = context.clone();
        let default_conn_copy = default_conn.clone();
        let default_conn_update_lock_copy = default_conn_update_lock.clone();
        let default_conn_clear_task_copy = default_conn_clear_task.clone();
        let data_active_for_listener = data_active.clone();
        let close_event_listener = AbortOnDropHandle::new(tokio::spawn(
            async move {
                enum CloseEvent {
                    Conn(Option<PeerConnId>),
                    Shutdown,
                }
                loop {
                    // State transitions that may await (awaiting the aborted
                    // clear task) happen outside `select!` handlers.
                    let event = select! {
                        ret = close_event_receiver.recv() => CloseEvent::Conn(ret),
                        _ = shutdown_notifier_copy.notified() => CloseEvent::Shutdown,
                    };
                    let ret = match event {
                        CloseEvent::Shutdown => {
                            close_event_receiver.close();
                            tracing::warn!(?peer_node_id, "peer close event listener notified");
                            shutdown_default_conn_clear_task(
                                &default_conn_clear_task_copy,
                                &conns_copy,
                                &data_active_for_listener,
                            )
                            .await;
                            continue;
                        }
                        CloseEvent::Conn(None) => break,
                        CloseEvent::Conn(Some(ret)) => ret,
                    };

                    tracing::warn!(?peer_node_id, ?ret, "notified that peer conn is closed",);

                    let removed_conn = {
                        let _update_guard = default_conn_update_lock_copy.lock();
                        let removed_conn = conns_copy.remove(&ret);
                        if let Some((_, conn)) = removed_conn.as_ref() {
                            let cached_conn = default_conn_copy.load();
                            if cached_conn
                                .as_ref()
                                .is_some_and(|cached| Arc::ptr_eq(cached, conn))
                            {
                                default_conn_copy.store(None);
                            }
                        }
                        removed_conn
                    };

                    if let Some((_, conn)) = removed_conn {
                        context_copy.issue_event(PeerEvent::PeerConnRemoved(conn.get_conn_info()));
                        shrink_dashmap(&conns_copy, Some(4));
                    }

                    stop_default_conn_clear_task(
                        &default_conn_clear_task_copy,
                        &conns_copy,
                        &data_active_for_listener,
                    )
                    .await;
                }
                tracing::info!("peer {} close event listener exit", peer_node_id);
            }
            .instrument(tracing::info_span!(
                "peer_close_event_listener",
                ?peer_node_id,
            )),
        ));

        Peer {
            peer_node_id,
            pending_admissions: AtomicUsize::new(0),
            announced: AtomicBool::new(false),
            conns,
            packet_recv_chan,
            context,

            close_event_sender,
            close_event_listener,

            shutdown_notifier,
            default_conn,
            default_conn_update_lock,
            flow_bindings,
            data_active,
            default_conn_clear_task,
        }
    }

    pub async fn add_peer_conn(&self, mut conn: PeerConn) -> Result<(), Error> {
        let conn_info = conn.get_conn_info();
        let conn_id = conn.get_conn_id();
        let close_notifier = conn.get_close_notifier();
        conn.start_recv_loop(self.packet_recv_chan.clone()).await;
        conn.start_pingpong();
        self.conns.insert(conn_id, Arc::new(conn));
        if self.conns.len() > 1 {
            self.ensure_default_conn_clear_task();
        }

        let close_event_sender = self.close_event_sender.clone();
        tokio::spawn(async move {
            let conn_id = close_notifier.get_conn_id();
            if let Some(mut waiter) = close_notifier.get_waiter().await {
                let _ = waiter.recv().await;
            }
            if let Err(e) = close_event_sender.send(conn_id).await {
                tracing::warn!(?conn_id, "failed to send close event: {}", e);
            }
        });

        self.context
            .issue_event(PeerEvent::PeerConnAdded(conn_info));
        Ok(())
    }

    fn ensure_default_conn_clear_task(&self) {
        let mut slot = self.default_conn_clear_task.lock();
        // Re-check the connection count under the task lock: a close listener
        // may have removed a connection after the caller observed `len() > 1`.
        if self.conns.len() <= 1 || slot.is_some() {
            return;
        }
        // Traffic while the peer had a single connection set `data_active` with
        // nobody to consume it; clear it so the first 5s tick only reflects
        // activity from the newly started multi-connection window.
        self.data_active.store(false, Ordering::Relaxed);
        let conns = self.conns.clone();
        let default_conn = self.default_conn.clone();
        let data_active = self.data_active.clone();
        *slot = Some(AbortOnDropHandle::new(tokio::spawn(async move {
            loop {
                crate::foundation::time::sleep(Duration::from_secs(5)).await;
                if conns.len() > 1 {
                    default_conn.store(None);
                }
                let active = data_active.swap(false, Ordering::Relaxed);
                let fast_ping = conns.len() > 1 && active;
                for conn in conns.iter() {
                    conn.fast_ping.store(fast_ping, Ordering::Relaxed);
                }
            }
        })));
    }

    fn select_conn(&self) -> Option<ArcPeerConn> {
        let _update_guard = self.default_conn_update_lock.lock();
        if let Some(conn) = self.default_conn.load_full()
            && !conn.is_closed()
        {
            return Some(conn);
        }

        // Unmeasured paths are usable for startup/recovery, but cannot outrank a
        // measured path merely because their RTT is still zero.
        let selected = self
            .conns
            .iter()
            .filter(|conn| !conn.is_closed())
            .min_by_key(|conn| conn_selection_key(conn.value()))
            .map(|conn| conn.value().clone());

        if let Some(conn) = selected.as_ref() {
            self.default_conn.store(Some(conn.clone()));
        }
        selected
    }

    fn select_flow_conn(&self, flow_hash: FlowHash) -> Option<ArcPeerConn> {
        let mut flows = self.flow_bindings.lock();
        let bucket = flows.bucket(flow_hash);
        if let Some(binding) = flows.buckets.get_mut(&bucket)
            && binding.last_active.elapsed() < FlowBindings::IDLE_TIMEOUT
        {
            let bound = self
                .conns
                .get(&binding.conn_id)
                .map(|conn| conn.value().clone());
            if let Some(conn) = bound.filter(|conn| !conn.is_closed()) {
                binding.last_active = Instant::now();
                drop(flows);
                tracing::trace!(target: "talen_core::flow", ?flow_hash, peer_id = self.peer_node_id,
                    bucket, conn_id = ?conn.get_conn_id(), "reused flow binding");
                return Some(conn);
            }
        }
        let Some(conn) = self.select_conn() else {
            drop(flows);
            tracing::trace!(target: "talen_core::flow", ?flow_hash, peer_id = self.peer_node_id,
                bucket, "no usable flow connection");
            return None;
        };
        // A collision joins the bucket's active binding rather than evicting an
        // existing flow. This bounds memory without migrating flows under load.
        flows.bind(bucket, conn.get_conn_id(), Instant::now());
        drop(flows);
        tracing::trace!(target: "talen_core::flow", ?flow_hash, peer_id = self.peer_node_id,
            bucket, conn_id = ?conn.get_conn_id(), "created flow binding");
        Some(conn)
    }

    pub async fn send_msg(&self, msg: ZCPacket) -> Result<(), Error> {
        match self.try_send_msg(msg).await? {
            None => Ok(()),
            Some(_) => Err(Error::PeerNoConnectionError(self.peer_node_id)),
        }
    }

    /// Returns the unsent packet only when no usable connection can be selected.
    pub(crate) async fn try_send_msg(&self, msg: ZCPacket) -> Result<Option<ZCPacket>, Error> {
        if crate::peers::traffic_metrics::data_packet_payload_len(&msg).is_some() {
            self.data_active.store(true, Ordering::Relaxed);
        }
        if let Some(key) = msg.flow_hash {
            let Some(conn) = self.select_flow_conn(key) else {
                return Ok(Some(msg));
            };
            conn.send_msg(msg).await?;
            return Ok(None);
        }
        let default_conn = self.default_conn.load();
        if let Some(conn) = default_conn.as_ref()
            && !conn.is_closed()
        {
            conn.send_msg(msg).await?;
            return Ok(None);
        }
        drop(default_conn);

        let Some(conn) = self.select_conn() else {
            return Ok(Some(msg));
        };
        conn.send_msg(msg).await?;

        Ok(None)
    }

    pub async fn close_peer_conn(&self, conn_id: &PeerConnId) -> Result<(), Error> {
        let has_key = self.conns.contains_key(conn_id);
        if !has_key {
            return Err(Error::NotFound);
        }
        let _ = self.close_event_sender.send(*conn_id).await;
        Ok(())
    }

    /// Remote E2E capability and declaration learned from handshakes of the
    /// live connections to this peer.
    pub(crate) fn e2e_advertisement(&self) -> (bool, bool) {
        let mut supports = false;
        let mut required = false;
        for conn in self.conns.iter() {
            let conn = conn.value();
            supports |= conn.remote_supports_e2e();
            required |= conn.remote_e2e_required();
        }
        (supports, required)
    }

    pub async fn list_peer_conns(&self) -> Vec<PeerConnInfo> {
        let mut conns = vec![];
        for conn in self.conns.iter() {
            // do not lock here, otherwise it will cause dashmap deadlock
            conns.push(conn.clone());
        }

        let mut ret = Vec::new();
        for conn in conns {
            let info = conn.get_conn_info();
            if !info.is_closed {
                ret.push(info);
            } else {
                let conn_id = info.conn_id.parse().unwrap();
                let _ = self.close_peer_conn(&conn_id).await;
            }
        }
        ret
    }

    pub fn has_live_conns(&self) -> bool {
        if self
            .default_conn
            .load()
            .as_ref()
            .is_some_and(|conn| !conn.is_closed())
        {
            return true;
        }
        self.conns.iter().any(|entry| !entry.value().is_closed())
    }

    pub fn has_directly_connected_conn(&self) -> bool {
        self.conns
            .iter()
            .any(|entry| !entry.value().is_closed() && !entry.value().is_hole_punched())
    }

    pub(crate) fn has_direct_attached_conn(&self) -> bool {
        self.conns.iter().any(|entry| {
            let conn = entry.value();
            !conn.is_closed() && !conn.is_hole_punched() && conn.is_attached()
        })
    }

    pub fn get_directly_connections(&self) -> DashSet<uuid::Uuid> {
        self.conns
            .iter()
            .filter(|entry| !(entry.value()).is_hole_punched())
            .map(|entry| (entry.value()).get_conn_id())
            .collect()
    }

    pub fn get_default_conn_id(&self) -> PeerConnId {
        self.default_conn
            .load()
            .as_ref()
            .map(|conn| conn.get_conn_id())
            .unwrap_or_default()
    }
}

// pritn on drop
impl Drop for Peer {
    fn drop(&mut self) {
        self.conns.retain(|_, conn| {
            self.context
                .issue_event(PeerEvent::PeerConnRemoved(conn.get_conn_info()));
            false
        });
        self.shutdown_notifier.notify_one();
        tracing::info!("peer {} drop", self.peer_node_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        packet::PacketType,
        peers::{
            PeerConnectionOrigin, create_packet_recv_chan, recv_packet_envelope_from_chan,
            test_support::NoopPeerContext,
        },
        tunnel::ring::create_ring_tunnel_pair,
    };

    fn flow(port: u16) -> FlowHash {
        crate::packet::FlowKey {
            src: ([10, 0, 0, 1], port).into(),
            dst: ([10, 0, 0, 2], 5000).into(),
            protocol: 17,
        }
        .into()
    }

    async fn add_connection(
        peer: &Peer,
        recv: PacketRecvChan,
        rtt: Option<u32>,
    ) -> (PeerConnId, PeerConn) {
        let (left, right) = create_ring_tunnel_pair();
        let context = Arc::new(NoopPeerContext::default());
        let mut client = PeerConn::new(1, context.clone(), left);
        let mut server = PeerConn::new(2, context, right);
        let (left, right) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        left.unwrap();
        right.unwrap();
        server.start_recv_loop(recv).await;
        if let Some(rtt) = rtt {
            client.record_latency_for_test(rtt);
        }
        let id = client.get_conn_id();
        peer.add_peer_conn(client).await.unwrap();
        (id, server)
    }

    fn new_peer() -> Peer {
        let (sender, _receiver) = create_packet_recv_chan();
        Peer::new(2, sender, Arc::new(NoopPeerContext::default()))
    }

    #[tokio::test]
    async fn close_peer_conn_does_not_panic_after_close_listener_exit() {
        let peer = new_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (conn_id, _server) = add_connection(&peer, sender, None).await;
        peer.close_event_listener.abort();
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            while !peer.close_event_sender.is_closed() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        peer.close_peer_conn(&conn_id).await.unwrap();
    }

    #[tokio::test]
    async fn default_conn_clear_task_runs_only_while_multiple_conns_exist() {
        let peer = Arc::new(new_peer());
        assert!(peer.default_conn_clear_task.lock().is_none());

        let (sender, _receiver) = create_packet_recv_chan();
        let (first_id, _first_server) = add_connection(&peer, sender.clone(), Some(1_000)).await;
        assert!(peer.default_conn_clear_task.lock().is_none());

        let (_second_id, _second_server) = add_connection(&peer, sender, Some(2_000)).await;
        assert!(peer.default_conn_clear_task.lock().is_some());

        peer.close_peer_conn(&first_id).await.unwrap();
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            while peer.default_conn_clear_task.lock().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        assert!(
            peer.conns
                .iter()
                .all(|conn| !conn.fast_ping.load(Ordering::Relaxed))
        );
        assert!(!peer.data_active.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn starting_clear_task_discards_stale_activity_and_shutdown_clears_fast_ping() {
        let peer = Arc::new(new_peer());
        let (sender, _receiver) = create_packet_recv_chan();
        let (_first_id, _first_server) = add_connection(&peer, sender.clone(), Some(1_000)).await;
        // Single-connection traffic sets `data_active` while no task consumes it.
        peer.data_active.store(true, Ordering::Relaxed);

        let (_second_id, _second_server) = add_connection(&peer, sender, Some(2_000)).await;
        assert!(
            !peer.data_active.load(Ordering::Relaxed),
            "stale single-conn activity must not leak into the first tick"
        );

        for conn in peer.conns.iter() {
            conn.fast_ping.store(true, Ordering::Relaxed);
        }
        peer.shutdown_notifier.notify_one();
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            while peer.default_conn_clear_task.lock().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(
            peer.conns
                .iter()
                .all(|conn| !conn.fast_ping.load(Ordering::Relaxed))
        );
        assert!(!peer.data_active.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn clear_task_transitions_are_guarded_by_connection_count() {
        let peer = Arc::new(new_peer());
        let (sender, _receiver) = create_packet_recv_chan();
        let (first_id, _first_server) = add_connection(&peer, sender.clone(), Some(1_000)).await;

        // A stale "multiple connections" observation must not start the task
        // once only one connection remains.
        peer.ensure_default_conn_clear_task();
        assert!(peer.default_conn_clear_task.lock().is_none());

        let (_second_id, _second_server) = add_connection(&peer, sender.clone(), Some(2_000)).await;
        assert!(peer.default_conn_clear_task.lock().is_some());

        // A stale "single connection" observation must not stop a task that is
        // still needed by two live connections.
        for conn in peer.conns.iter() {
            conn.fast_ping.store(true, Ordering::Relaxed);
        }
        stop_default_conn_clear_task(
            &peer.default_conn_clear_task,
            &peer.conns,
            &peer.data_active,
        )
        .await;
        assert!(peer.default_conn_clear_task.lock().is_some());
        assert!(
            peer.conns
                .iter()
                .all(|conn| conn.fast_ping.load(Ordering::Relaxed))
        );

        // Dropping back to one connection stops the task and clears state;
        // adding a second connection again restarts it with a clean window.
        peer.close_peer_conn(&first_id).await.unwrap();
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            while peer.default_conn_clear_task.lock().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(!peer.data_active.load(Ordering::Relaxed));

        let (_third_id, _third_server) = add_connection(&peer, sender, Some(3_000)).await;
        assert!(peer.default_conn_clear_task.lock().is_some());
        assert!(!peer.data_active.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn cached_live_connection_does_not_scan_connection_map() {
        let peer = Arc::new(new_peer());
        assert!(!peer.has_live_conns());
        let (sender, _receiver) = create_packet_recv_chan();
        let (conn_id, _server) = add_connection(&peer, sender, Some(1_000)).await;
        assert!(peer.has_live_conns());
        peer.select_conn().unwrap();

        // Cached availability must not wait for the connection map's shard lock.
        let conn_guard = peer.conns.get_mut(&conn_id).unwrap();
        let check_peer = peer.clone();
        let check = tokio::task::spawn_blocking(move || check_peer.has_live_conns());
        let result = crate::foundation::time::timeout(Duration::from_secs(1), check).await;
        drop(conn_guard);
        assert!(result.unwrap().unwrap());
    }

    #[tokio::test]
    async fn send_failure_marks_connection_closed_without_waiting_for_ping() {
        let (left, right) = create_ring_tunnel_pair();
        let (stream, _sink) = right.split();
        drop(stream);
        let conn = PeerConn::new(1, Arc::new(NoopPeerContext::default()), left);
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            loop {
                let mut packet = ZCPacket::new_with_payload(b"closed sink");
                packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                if conn.send_msg(packet).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(conn.is_closed());
    }

    async fn packet_skips_failed_connection_before_cache_cleanup(flow_key: Option<FlowHash>) {
        let peer = new_peer();
        let (sender, mut receiver) = create_packet_recv_chan();
        let (old, old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let (_, new_server) = add_connection(&peer, sender, Some(1_000)).await;
        let old_conn = peer.conns.get(&old).unwrap().value().clone();
        peer.default_conn.store(Some(old_conn.clone()));
        if let Some(key) = flow_key {
            assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        }
        // Keep the stale cache entry so the result cannot depend on task ordering.
        peer.close_event_listener.abort();
        drop(old_server);
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            loop {
                let mut packet = ZCPacket::new_with_payload(b"closed sink");
                packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                if old_conn.send_msg(packet).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(old_conn.is_closed());
        assert!(peer.has_live_conns());
        assert_eq!(peer.get_default_conn_id(), old);

        let mut packet = ZCPacket::new_with_payload(b"packet after failure");
        packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        packet.flow_hash = flow_key;
        peer.send_msg(packet).await.unwrap();
        let envelope = crate::foundation::time::timeout(
            Duration::from_secs(1),
            recv_packet_envelope_from_chan(&mut receiver),
        )
        .await
        .unwrap()
        .unwrap();
        let (packet, ingress) = envelope.into_parts();
        assert_eq!(packet.payload(), b"packet after failure");
        assert_eq!(
            ingress.peer_connection().unwrap().1,
            new_server.get_conn_id()
        );
    }

    #[tokio::test]
    async fn unkeyed_packet_skips_failed_connection_before_cache_cleanup() {
        packet_skips_failed_connection_before_cache_cleanup(None).await;
    }

    #[tokio::test]
    async fn active_flow_skips_failed_connection_before_cache_cleanup() {
        packet_skips_failed_connection_before_cache_cleanup(Some(flow(1234))).await;
    }

    #[tokio::test]
    async fn unmeasured_regular_connection_precedes_unverified_hole_punch() {
        let (tunnel, _remote) = create_ring_tunnel_pair();
        let regular = PeerConn::new(1, Arc::new(NoopPeerContext::default()), tunnel);
        for origin in [
            PeerConnectionOrigin::TcpHolePunch,
            PeerConnectionOrigin::UdpHolePunch,
        ] {
            let (tunnel, _remote) = create_ring_tunnel_pair();
            let hole_punched = PeerConn::new_with_peer_id_hint_and_origin(
                1,
                Arc::new(NoopPeerContext::default()),
                tunnel,
                None,
                origin,
            );
            assert!(conn_selection_key(&regular) < conn_selection_key(&hole_punched));
            hole_punched.record_latency_for_test(1_000);
            assert!(conn_selection_key(&hole_punched) < conn_selection_key(&regular));
        }
    }

    fn distinct_flow(peer: &Peer, existing: FlowHash) -> FlowHash {
        let flows = peer.flow_bindings.lock();
        (1..=u16::MAX)
            .map(flow)
            .find(|key| flows.bucket(*key) != flows.bucket(existing))
            .unwrap()
    }

    #[tokio::test]
    async fn active_flow_survives_new_connection_and_periodic_reselection() {
        let peer = new_peer();
        let (sender, mut receiver) = create_packet_recv_chan();
        let (old, old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let key = flow(1234);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let (new, new_server) = add_connection(&peer, sender, Some(1_000)).await;
        // A slow but open connection must keep its existing flow.
        for _ in 0..15 {
            peer.conns
                .get(&old)
                .unwrap()
                .record_latency_for_test(500_000);
        }
        peer.default_conn.store(None);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let new_key = distinct_flow(&peer, key);
        assert_eq!(peer.select_flow_conn(new_key).unwrap().get_conn_id(), new);

        for (key, expected) in [
            (key, old_server.get_conn_id()),
            (new_key, new_server.get_conn_id()),
        ] {
            let mut packet = ZCPacket::new_with_payload(b"business data");
            packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
            packet.flow_hash = Some(key);
            peer.send_msg(packet).await.unwrap();
            let envelope = crate::foundation::time::timeout(
                Duration::from_secs(1),
                recv_packet_envelope_from_chan(&mut receiver),
            )
            .await
            .unwrap()
            .unwrap();
            let (packet, ingress) = envelope.into_parts();
            assert_eq!(packet.payload(), b"business data");
            assert_eq!(ingress.peer_connection().unwrap().1, expected);
        }
    }

    #[tokio::test]
    async fn idle_flow_can_rebind_and_closed_connection_cannot_trap_active_flow() {
        let peer = new_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (old, _old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let key = flow(1234);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let (new, _new_server) = add_connection(&peer, sender, Some(1_000)).await;
        peer.default_conn.store(None);
        // Activity renews the idle timeout even across repeated intervals.
        for _ in 0..2 {
            {
                let mut flows = peer.flow_bindings.lock();
                let bucket = flows.bucket(key);
                flows.buckets.get_mut(&bucket).unwrap().last_active -=
                    FlowBindings::IDLE_TIMEOUT - Duration::from_secs(1);
            }
            assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        }
        {
            let mut flows = peer.flow_bindings.lock();
            let bucket = flows.bucket(key);
            flows.buckets.get_mut(&bucket).unwrap().last_active -= FlowBindings::IDLE_TIMEOUT;
        }
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), new);
        peer.close_peer_conn(&new).await.unwrap();
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            while peer.conns.contains_key(&new) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
    }

    #[tokio::test]
    async fn bucket_collisions_and_capacity_never_evict_an_active_binding() {
        let peer = new_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (old, _old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        for port in 1..=u16::MAX {
            assert_eq!(
                peer.select_flow_conn(flow(port)).unwrap().get_conn_id(),
                old
            );
        }
        assert!(peer.flow_bindings.lock().buckets.len() <= FlowBindings::BUCKETS);
        let (_new, _new_server) = add_connection(&peer, sender, Some(1_000)).await;
        peer.default_conn.store(None);
        for port in 1..=u16::MAX {
            assert_eq!(
                peer.select_flow_conn(flow(port)).unwrap().get_conn_id(),
                old
            );
        }
    }
}
