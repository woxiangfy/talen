use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use dashmap::{DashMap, mapref::entry::Entry};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio_util::task::AbortOnDropHandle;

use crate::{
    foundation::time,
    socket::udp::{UdpBindOptions, VirtualUdpSocket, VirtualUdpSocketFactory},
};

use super::{
    traits::{
        ProxyRuntimeError, ProxyRuntimeInfo, ProxyRuntimeSnapshot, UdpProxyPolicy,
        UdpProxyResponseSink, UdpProxyRuntime,
    },
    udp_proxy_engine::UdpNatEntryId,
};

const UDP_PROXY_RECEIVE_BUFFER_SIZE: usize = 64 * 1024;
// Cap on the number of receive tasks that may keep a dedicated 64 KB buffer
// alive across `recv_from` iterations (128 * 64 KB = 8 MB resident ceiling).
// Receivers beyond the budget fall back to allocating per datagram, matching
// the pre-hoist behavior, so idle or maliciously-many NAT entries cannot
// linearly grow resident memory.
const UDP_PROXY_RECEIVE_BUFFER_PERMITS: usize = 128;
const UDP_PROXY_RECEIVE_MAX_CONSECUTIVE_TRANSIENT_ERRORS: u32 = 5;
const UDP_PROXY_RECEIVE_ERROR_BACKOFF_MIN: Duration = Duration::from_millis(1);
const UDP_PROXY_RECEIVE_ERROR_BACKOFF_MAX: Duration = Duration::from_millis(50);
// Initial socket creation plus at most two receiver-death rebuilds.
const UDP_PROXY_SOCKET_MAX_ATTEMPTS: usize = 3;

fn is_transient_udp_receive_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::TimedOut
    )
}

fn udp_receive_error_backoff(consecutive_errors: u32) -> Duration {
    let exponent = consecutive_errors.saturating_sub(1).min(6);
    (UDP_PROXY_RECEIVE_ERROR_BACKOFF_MIN * (1u32 << exponent))
        .min(UDP_PROXY_RECEIVE_ERROR_BACKOFF_MAX)
}

struct ReceiverAliveGuard {
    alive: Arc<AtomicBool>,
}

impl Drop for ReceiverAliveGuard {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
    }
}

struct UdpSocketNatEntry<S>
where
    S: VirtualUdpSocket,
{
    socket: Arc<S>,
    receive_task: std::sync::Mutex<Option<AbortOnDropHandle<()>>>,
    receiver_alive: Arc<AtomicBool>,
    closed: AtomicBool,
}

struct UdpSocketEntryState<S>
where
    S: VirtualUdpSocket,
{
    entry: Option<Arc<UdpSocketNatEntry<S>>>,
    error: Option<String>,
}

struct UdpSocketEntrySlot<S>
where
    S: VirtualUdpSocket,
{
    state: std::sync::Mutex<UdpSocketEntryState<S>>,
    changed: Notify,
    closed: AtomicBool,
    // Set when the slot is retired because its receiver died. Waiters that
    // raced with retirement may retry; explicit closes must still fail.
    receiver_retired: AtomicBool,
}

impl<S> UdpSocketEntrySlot<S>
where
    S: VirtualUdpSocket,
{
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: std::sync::Mutex::new(UdpSocketEntryState {
                entry: None,
                error: None,
            }),
            changed: Notify::new(),
            closed: AtomicBool::new(false),
            receiver_retired: AtomicBool::new(false),
        })
    }

    async fn wait_for_entry(&self) -> Result<Arc<UdpSocketNatEntry<S>>, ProxyRuntimeError> {
        loop {
            let changed = self.changed.notified();
            {
                let state = self.state.lock().unwrap();
                if let Some(entry) = &state.entry {
                    return Ok(entry.clone());
                }
                if let Some(error) = &state.error {
                    return Err(ProxyRuntimeError::Other(anyhow::anyhow!(error.clone())));
                }
                if self.closed.load(Ordering::Acquire) {
                    return Err(ProxyRuntimeError::Other(anyhow::anyhow!(
                        "UDP proxy socket entry was closed while being created"
                    )));
                }
            }
            changed.await;
        }
    }

    fn fail(&self, error: &ProxyRuntimeError) {
        self.state.lock().unwrap().error = Some(error.to_string());
        self.changed.notify_waiters();
    }

    fn cancel_creation(&self) {
        self.closed.store(true, Ordering::Release);
        self.state.lock().unwrap().error =
            Some("UDP proxy socket creation was cancelled".to_owned());
        self.changed.notify_waiters();
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        if let Some(entry) = self.state.lock().unwrap().entry.take() {
            entry.stop();
        }
        self.changed.notify_waiters();
    }

    fn retire_receiver(&self) {
        self.receiver_retired.store(true, Ordering::Release);
        self.close();
    }
}

fn remove_entry_slot<S>(
    entries: &DashMap<UdpNatEntryId, Arc<UdpSocketEntrySlot<S>>>,
    entry_id: UdpNatEntryId,
    slot: &Arc<UdpSocketEntrySlot<S>>,
) where
    S: VirtualUdpSocket,
{
    if let Entry::Occupied(entry) = entries.entry(entry_id)
        && Arc::ptr_eq(entry.get(), slot)
    {
        entry.remove();
    }
}

struct UdpSocketCreationGuard<S>
where
    S: VirtualUdpSocket,
{
    entries: Arc<DashMap<UdpNatEntryId, Arc<UdpSocketEntrySlot<S>>>>,
    entry_id: UdpNatEntryId,
    slot: Arc<UdpSocketEntrySlot<S>>,
    armed: bool,
}

impl<S> UdpSocketCreationGuard<S>
where
    S: VirtualUdpSocket,
{
    fn new(
        entries: Arc<DashMap<UdpNatEntryId, Arc<UdpSocketEntrySlot<S>>>>,
        entry_id: UdpNatEntryId,
        slot: Arc<UdpSocketEntrySlot<S>>,
    ) -> Self {
        Self {
            entries,
            entry_id,
            slot,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<S> Drop for UdpSocketCreationGuard<S>
where
    S: VirtualUdpSocket,
{
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.slot.cancel_creation();
        remove_entry_slot(&self.entries, self.entry_id, &self.slot);
    }
}

impl<S> UdpSocketNatEntry<S>
where
    S: VirtualUdpSocket,
{
    fn new(socket: Arc<S>) -> Arc<Self> {
        Arc::new(Self {
            socket,
            receive_task: std::sync::Mutex::new(None),
            receiver_alive: Arc::new(AtomicBool::new(false)),
            closed: AtomicBool::new(false),
        })
    }

    fn is_receiver_alive(&self) -> bool {
        self.receiver_alive.load(Ordering::Acquire)
    }

    fn start_receive_task(
        self: &Arc<Self>,
        entry_id: UdpNatEntryId,
        response_sink: Weak<dyn UdpProxyResponseSink>,
        receive_timeout: Duration,
        buffer_permit: Option<OwnedSemaphorePermit>,
    ) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }

        let receiver_alive = self.receiver_alive.clone();
        receiver_alive.store(true, Ordering::Release);
        // Capture the guard outside the async body so an abort before the
        // task's first poll still clears receiver_alive when the future drops.
        let alive_guard = ReceiverAliveGuard {
            alive: receiver_alive,
        };
        let socket = self.socket.clone();
        let task = AbortOnDropHandle::new(tokio::spawn(async move {
            let _alive_guard = alive_guard;
            let mut consecutive_transient_errors = 0u32;
            // When the global permit budget admits this receiver, keep one
            // 64 KB buffer alive across recv_from calls (the permit lives as
            // long as the task). Beyond the budget, allocate per datagram
            // exactly as before: same behavior, bounded resident memory.
            // The buffer is not re-zeroed between iterations: recv_from only
            // writes bytes that are subsequently read via buffer[..length].
            let mut hoisted_buffer = buffer_permit.map(|permit| (permit, vec![0u8; UDP_PROXY_RECEIVE_BUFFER_SIZE]));
            loop {
                let mut fallback_buffer: Vec<u8>;
                let buffer: &mut [u8] = match hoisted_buffer.as_mut() {
                    Some((_, hoisted)) => hoisted.as_mut_slice(),
                    None => {
                        fallback_buffer = vec![0u8; UDP_PROXY_RECEIVE_BUFFER_SIZE];
                        fallback_buffer.as_mut_slice()
                    }
                };
                let (length, source) = match time::timeout(
                    receive_timeout,
                    socket.recv_from(&mut *buffer),
                )
                .await
                {
                    Ok(Ok(received)) => {
                        consecutive_transient_errors = 0;
                        received
                    }
                    Ok(Err(error)) if is_transient_udp_receive_error(&error) => {
                        consecutive_transient_errors =
                            consecutive_transient_errors.saturating_add(1);
                        if consecutive_transient_errors
                            >= UDP_PROXY_RECEIVE_MAX_CONSECUTIVE_TRANSIENT_ERRORS
                        {
                            tracing::warn!(
                                ?error,
                                ?entry_id,
                                consecutive_transient_errors,
                                "UDP proxy receive failed repeatedly with transient errors, stopping socket receiver"
                            );
                            break;
                        }
                        let backoff = udp_receive_error_backoff(consecutive_transient_errors);
                        tracing::debug!(
                            ?error,
                            ?entry_id,
                            ?backoff,
                            "UDP proxy receive transient error, retrying"
                        );
                        time::sleep(backoff).await;
                        continue;
                    }
                    Ok(Err(error)) => {
                        tracing::warn!(
                            ?error,
                            ?entry_id,
                            "UDP proxy receive failed, stopping socket receiver"
                        );
                        break;
                    }
                    Err(_elapsed) => {
                        // Idle timeout is expected for a quiet NAT entry.
                        // Keep the receiver alive: the entry stays reusable
                        // until the NAT table closes it, and a dead receiver
                        // here would silently drop responses for that socket.
                        consecutive_transient_errors = 0;
                        tracing::trace!(
                            ?entry_id,
                            idle_secs = receive_timeout.as_secs(),
                            "UDP proxy socket idle"
                        );
                        continue;
                    }
                };

                let Some(response_sink) = response_sink.upgrade() else {
                    tracing::debug!(
                        ?entry_id,
                        "UDP proxy response sink is gone, stopping socket receiver"
                    );
                    break;
                };
                response_sink.handle_socket_response(entry_id, source, &buffer[..length]);
            }
        }));

        let mut receive_task = self.receive_task.lock().unwrap();
        if self.closed.load(Ordering::Acquire) {
            drop(task);
        } else {
            receive_task.replace(task);
        }
    }

    fn stop(&self) {
        self.closed.store(true, Ordering::Release);
        self.receive_task.lock().unwrap().take();
    }
}

pub struct UdpSocketProxyRuntime<F, P>
where
    F: VirtualUdpSocketFactory,
    P: UdpProxyPolicy,
{
    factory: Arc<F>,
    policy: Arc<P>,
    bind_options: UdpBindOptions,
    receive_timeout: Duration,
    entries: Arc<DashMap<UdpNatEntryId, Arc<UdpSocketEntrySlot<F::Socket>>>>,
    receive_buffer_permits: Arc<Semaphore>,
    closing: AtomicBool,
}

impl<F, P> UdpSocketProxyRuntime<F, P>
where
    F: VirtualUdpSocketFactory,
    P: UdpProxyPolicy,
{
    pub fn new(
        factory: Arc<F>,
        policy: Arc<P>,
        bind_options: UdpBindOptions,
        receive_timeout: Duration,
    ) -> Self {
        Self::with_receive_buffer_permits(
            factory,
            policy,
            bind_options,
            receive_timeout,
            UDP_PROXY_RECEIVE_BUFFER_PERMITS,
        )
    }

    fn with_receive_buffer_permits(
        factory: Arc<F>,
        policy: Arc<P>,
        bind_options: UdpBindOptions,
        receive_timeout: Duration,
        receive_buffer_permits: usize,
    ) -> Self {
        Self {
            factory,
            policy,
            bind_options,
            receive_timeout,
            entries: Arc::new(DashMap::new()),
            receive_buffer_permits: Arc::new(Semaphore::new(receive_buffer_permits)),
            closing: AtomicBool::new(false),
        }
    }

    async fn ensure_socket_entry(
        &self,
        entry_id: UdpNatEntryId,
        response_sink: Weak<dyn UdpProxyResponseSink>,
    ) -> Result<Arc<UdpSocketNatEntry<F::Socket>>, ProxyRuntimeError> {
        for attempt in 0..UDP_PROXY_SOCKET_MAX_ATTEMPTS {
            if self.closing.load(Ordering::Acquire) {
                return Err(ProxyRuntimeError::Other(anyhow::anyhow!(
                    "UDP proxy runtime is closing"
                )));
            }

            let (slot, create) = match self.entries.entry(entry_id) {
                Entry::Occupied(entry) => (entry.get().clone(), false),
                Entry::Vacant(entry) => {
                    let slot = UdpSocketEntrySlot::new();
                    entry.insert(slot.clone());
                    (slot, true)
                }
            };
            if self.closing.load(Ordering::Acquire) {
                slot.close();
                self.remove_slot(entry_id, &slot);
                return Err(ProxyRuntimeError::Other(anyhow::anyhow!(
                    "UDP proxy runtime is closing"
                )));
            }

            let entry = if create {
                self.create_socket_entry(entry_id, &slot, response_sink.clone())
                    .await?
            } else {
                match slot.wait_for_entry().await {
                    Ok(entry) => entry,
                    Err(error) => {
                        if slot.receiver_retired.load(Ordering::Acquire)
                            && attempt + 1 < UDP_PROXY_SOCKET_MAX_ATTEMPTS
                        {
                            continue;
                        }
                        return Err(error);
                    }
                }
            };

            if entry.closed.load(Ordering::Acquire) {
                return Err(ProxyRuntimeError::Other(anyhow::anyhow!(
                    "UDP proxy socket entry is closed"
                )));
            }
            if entry.is_receiver_alive() {
                return Ok(entry);
            }

            if attempt + 1 >= UDP_PROXY_SOCKET_MAX_ATTEMPTS {
                tracing::warn!(
                    ?entry_id,
                    attempt,
                    "UDP proxy socket receiver exited and rebuild attempts were exhausted"
                );
                self.remove_slot(entry_id, &slot);
                slot.retire_receiver();
                return Err(ProxyRuntimeError::Other(anyhow::anyhow!(
                    "UDP proxy socket receiver exited unexpectedly and could not be rebuilt"
                )));
            }

            tracing::warn!(
                ?entry_id,
                attempt,
                "UDP proxy socket receiver exited unexpectedly, rebuilding socket entry"
            );
            // Remove before retiring so concurrent senders do not keep finding
            // the dead slot; waiters on it are released and retry instead.
            self.remove_slot(entry_id, &slot);
            slot.retire_receiver();
        }

        Err(ProxyRuntimeError::Other(anyhow::anyhow!(
            "UDP proxy socket entry could not be established"
        )))
    }

    async fn create_socket_entry(
        &self,
        entry_id: UdpNatEntryId,
        slot: &Arc<UdpSocketEntrySlot<F::Socket>>,
        response_sink: Weak<dyn UdpProxyResponseSink>,
    ) -> Result<Arc<UdpSocketNatEntry<F::Socket>>, ProxyRuntimeError> {
        let mut creation =
            UdpSocketCreationGuard::new(self.entries.clone(), entry_id, slot.clone());

        let socket = match self.factory.bind_udp(self.bind_options.clone()).await {
            Ok(socket) => socket,
            Err(error) => {
                let error = ProxyRuntimeError::Other(error);
                slot.fail(&error);
                self.remove_slot(entry_id, slot);
                creation.disarm();
                return Err(error);
            }
        };
        let candidate = UdpSocketNatEntry::new(socket);
        // Try to reserve one slot of the global receive-buffer budget. The
        // permit (if acquired) lives as long as the receive task, so aborts
        // and task exit return it automatically. On budget exhaustion the
        // receiver falls back to per-datagram allocation.
        let buffer_permit = self
            .receive_buffer_permits
            .clone()
            .try_acquire_owned()
            .ok();
        {
            let mut state = slot.state.lock().unwrap();
            if slot.closed.load(Ordering::Acquire) || self.closing.load(Ordering::Acquire) {
                candidate.stop();
                drop(state);
                slot.changed.notify_waiters();
                self.remove_slot(entry_id, slot);
                creation.disarm();
                return Err(ProxyRuntimeError::Other(anyhow::anyhow!(
                    "UDP proxy socket entry was closed while being created"
                )));
            }
            candidate.start_receive_task(entry_id, response_sink, self.receive_timeout, buffer_permit);
            state.entry = Some(candidate.clone());
        }
        slot.changed.notify_waiters();
        creation.disarm();
        Ok(candidate)
    }

    fn remove_slot(&self, entry_id: UdpNatEntryId, slot: &Arc<UdpSocketEntrySlot<F::Socket>>) {
        remove_entry_slot(&self.entries, entry_id, slot);
    }

    pub fn close_all(&self) {
        self.closing.store(true, Ordering::Release);
        for slot in self.entries.iter() {
            slot.close();
        }
        self.entries.clear();
        self.entries.shrink_to_fit();
    }
}

impl<F, P> ProxyRuntimeInfo for UdpSocketProxyRuntime<F, P>
where
    F: VirtualUdpSocketFactory,
    P: UdpProxyPolicy,
{
    fn proxy_runtime_snapshot(&self) -> ProxyRuntimeSnapshot {
        self.policy.proxy_runtime_snapshot()
    }

    fn is_ip_local_virtual_ip(&self, ip: &IpAddr) -> bool {
        self.policy.is_ip_local_virtual_ip(ip)
    }
}

impl<F, P> UdpProxyRuntime for UdpSocketProxyRuntime<F, P>
where
    F: VirtualUdpSocketFactory,
    P: UdpProxyPolicy,
{
    fn should_deny_udp_proxy(&self, dst: SocketAddr) -> bool {
        self.policy.should_deny_udp_proxy(dst)
    }

    fn udp_response_ipv4_mtu(&self) -> usize {
        self.policy.udp_response_ipv4_mtu()
    }

    async fn send_udp_to_socket(
        &self,
        entry_id: UdpNatEntryId,
        dst: SocketAddr,
        payload: Bytes,
        response_sink: Weak<dyn UdpProxyResponseSink>,
    ) -> Result<(), ProxyRuntimeError> {
        let entry = self.ensure_socket_entry(entry_id, response_sink).await?;
        if entry.closed.load(Ordering::Acquire) {
            return Err(ProxyRuntimeError::Other(anyhow::anyhow!(
                "UDP proxy socket entry is closed"
            )));
        }
        entry.socket.send_to(&payload, dst).await?;
        Ok(())
    }

    fn close_udp_socket(&self, entry_id: UdpNatEntryId) {
        if let Some((_, slot)) = self.entries.remove(&entry_id) {
            slot.close();
        }
        self.entries.shrink_to_fit();
    }
}

impl<F, P> Drop for UdpSocketProxyRuntime<F, P>
where
    F: VirtualUdpSocketFactory,
    P: UdpProxyPolicy,
{
    fn drop(&mut self) {
        self.close_all();
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        io,
        net::Ipv4Addr,
        sync::atomic::{AtomicUsize, Ordering as AtomicOrdering},
    };

    use super::*;
    use crate::socket::udp::UdpSocketPurpose;

    #[derive(Default)]
    struct RecordingSocket {
        sent: std::sync::Mutex<Vec<(Vec<u8>, SocketAddr)>>,
        recv_calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl VirtualUdpSocket for RecordingSocket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok("127.0.0.1:40000".parse().unwrap())
        }

        async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
            self.sent.lock().unwrap().push((data.to_vec(), addr));
            Ok(data.len())
        }

        async fn recv_from(&self, _buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            self.recv_calls.fetch_add(1, AtomicOrdering::AcqRel);
            std::future::pending().await
        }
    }

    #[derive(Default)]
    struct RecordingFactory {
        options: std::sync::Mutex<Vec<UdpBindOptions>>,
        socket: Arc<RecordingSocket>,
    }

    #[async_trait::async_trait]
    impl VirtualUdpSocketFactory for RecordingFactory {
        type Socket = RecordingSocket;

        async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
            self.options.lock().unwrap().push(options);
            Ok(self.socket.clone())
        }
    }

    #[derive(Default)]
    struct DelayedFactory {
        socket: Arc<RecordingSocket>,
        bind_calls: AtomicUsize,
        bind_started: Notify,
        release_bind: Notify,
    }

    #[async_trait::async_trait]
    impl VirtualUdpSocketFactory for DelayedFactory {
        type Socket = RecordingSocket;

        async fn bind_udp(&self, _options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
            self.bind_calls.fetch_add(1, AtomicOrdering::AcqRel);
            self.bind_started.notify_one();
            self.release_bind.notified().await;
            Ok(self.socket.clone())
        }
    }

    struct TestPolicy;

    impl ProxyRuntimeInfo for TestPolicy {
        fn proxy_runtime_snapshot(&self) -> ProxyRuntimeSnapshot {
            ProxyRuntimeSnapshot::default()
        }

        fn is_ip_local_virtual_ip(&self, _ip: &IpAddr) -> bool {
            false
        }
    }

    impl UdpProxyPolicy for TestPolicy {
        fn should_deny_udp_proxy(&self, _dst: SocketAddr) -> bool {
            false
        }

        fn udp_response_ipv4_mtu(&self) -> usize {
            1280
        }
    }

    struct NoopResponseSink;

    impl UdpProxyResponseSink for NoopResponseSink {
        fn handle_socket_response(
            &self,
            _entry_id: UdpNatEntryId,
            _src: SocketAddr,
            _payload: &[u8],
        ) {
        }
    }

    #[derive(Default)]
    struct RecordingResponseSink {
        responses: std::sync::Mutex<Vec<(UdpNatEntryId, SocketAddr, Vec<u8>)>>,
    }

    impl UdpProxyResponseSink for RecordingResponseSink {
        fn handle_socket_response(
            &self,
            entry_id: UdpNatEntryId,
            src: SocketAddr,
            payload: &[u8],
        ) {
            self.responses
                .lock()
                .unwrap()
                .push((entry_id, src, payload.to_vec()));
        }
    }

    enum RecvStep {
        Pending,
        Error(io::ErrorKind),
        Datagram {
            payload: &'static [u8],
            source: SocketAddr,
        },
    }

    #[derive(Default)]
    struct ScriptedSocket {
        sent: std::sync::Mutex<Vec<(Vec<u8>, SocketAddr)>>,
        recv_script: std::sync::Mutex<VecDeque<RecvStep>>,
        recv_calls: AtomicUsize,
    }

    impl ScriptedSocket {
        fn new(steps: impl IntoIterator<Item = RecvStep>) -> Arc<Self> {
            Arc::new(Self {
                recv_script: std::sync::Mutex::new(steps.into_iter().collect()),
                ..Default::default()
            })
        }
    }

    #[async_trait::async_trait]
    impl VirtualUdpSocket for ScriptedSocket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok("127.0.0.1:40000".parse().unwrap())
        }

        async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
            self.sent.lock().unwrap().push((data.to_vec(), addr));
            Ok(data.len())
        }

        async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            self.recv_calls.fetch_add(1, AtomicOrdering::AcqRel);
            let step = self.recv_script.lock().unwrap().pop_front();
            match step {
                Some(RecvStep::Error(kind)) => Err(io::Error::new(kind, "scripted recv error")),
                Some(RecvStep::Datagram { payload, source }) => {
                    let length = payload.len().min(buf.len());
                    buf[..length].copy_from_slice(&payload[..length]);
                    Ok((length, source))
                }
                Some(RecvStep::Pending) | None => std::future::pending().await,
            }
        }
    }

    struct SequencedFactory {
        sockets: std::sync::Mutex<VecDeque<Arc<ScriptedSocket>>>,
        bind_calls: AtomicUsize,
    }

    impl SequencedFactory {
        fn new(sockets: impl IntoIterator<Item = Arc<ScriptedSocket>>) -> Self {
            Self {
                sockets: std::sync::Mutex::new(sockets.into_iter().collect()),
                bind_calls: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait::async_trait]
    impl VirtualUdpSocketFactory for SequencedFactory {
        type Socket = ScriptedSocket;

        async fn bind_udp(&self, _options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
            self.bind_calls.fetch_add(1, AtomicOrdering::AcqRel);
            self.sockets
                .lock()
                .unwrap()
                .pop_front()
                .ok_or_else(|| anyhow::anyhow!("scripted factory has no socket left"))
        }
    }

    struct BlockingSecondBindFactory {
        first_socket: Arc<ScriptedSocket>,
        second_socket: Arc<ScriptedSocket>,
        bind_calls: AtomicUsize,
        second_bind_started: Notify,
        release_second_bind: Notify,
    }

    #[async_trait::async_trait]
    impl VirtualUdpSocketFactory for BlockingSecondBindFactory {
        type Socket = ScriptedSocket;

        async fn bind_udp(&self, _options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
            let call = self.bind_calls.fetch_add(1, AtomicOrdering::AcqRel) + 1;
            match call {
                1 => Ok(self.first_socket.clone()),
                2 => {
                    self.second_bind_started.notify_one();
                    self.release_second_bind.notified().await;
                    Ok(self.second_socket.clone())
                }
                _ => Err(anyhow::anyhow!("unexpected extra bind")),
            }
        }
    }

    async fn wait_for_receiver_exit<F, P>(
        runtime: &UdpSocketProxyRuntime<F, P>,
        entry_id: UdpNatEntryId,
    ) where
        F: VirtualUdpSocketFactory,
        P: UdpProxyPolicy,
    {
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        loop {
            let alive = match runtime.entries.get(&entry_id) {
                Some(slot) => {
                    let state = slot.state.lock().unwrap();
                    state
                        .entry
                        .as_ref()
                        .is_some_and(|entry| entry.is_receiver_alive())
                }
                None => false,
            };
            if !alive {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "receiver did not exit before timeout"
            );
            tokio::task::yield_now().await;
        }
    }

    async fn wait_for_responses(sink: &RecordingResponseSink, expected: usize) {
        time::timeout(Duration::from_secs(1), async {
            loop {
                if sink.responses.lock().unwrap().len() >= expected {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("timed out waiting for responses");
    }

    #[tokio::test]
    async fn receiver_fatal_error_rebuilds_socket_on_next_send() {
        let first_socket = ScriptedSocket::new([RecvStep::Error(io::ErrorKind::Other)]);
        let second_socket = ScriptedSocket::new([RecvStep::Pending]);
        let factory = Arc::new(SequencedFactory::new([
            first_socket.clone(),
            second_socket.clone(),
        ]));
        let runtime = UdpSocketProxyRuntime::new(
            factory.clone(),
            Arc::new(TestPolicy),
            UdpBindOptions::proxy_nat(),
            Duration::from_secs(120),
        );
        let sink: Arc<dyn UdpProxyResponseSink> = Arc::new(NoopResponseSink);
        let entry_id = UdpNatEntryId::new();
        let destination = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));

        runtime
            .send_udp_to_socket(
                entry_id,
                destination,
                Bytes::from_static(b"first"),
                Arc::downgrade(&sink),
            )
            .await
            .unwrap();
        wait_for_receiver_exit(&runtime, entry_id).await;
        assert_eq!(factory.bind_calls.load(AtomicOrdering::Acquire), 1);

        runtime
            .send_udp_to_socket(
                entry_id,
                destination,
                Bytes::from_static(b"second"),
                Arc::downgrade(&sink),
            )
            .await
            .unwrap();
        assert_eq!(factory.bind_calls.load(AtomicOrdering::Acquire), 2);
        assert_eq!(first_socket.sent.lock().unwrap().len(), 1);
        assert_eq!(second_socket.sent.lock().unwrap().len(), 1);

        runtime
            .send_udp_to_socket(
                entry_id,
                destination,
                Bytes::from_static(b"third"),
                Arc::downgrade(&sink),
            )
            .await
            .unwrap();
        assert_eq!(factory.bind_calls.load(AtomicOrdering::Acquire), 2);
        assert_eq!(second_socket.sent.lock().unwrap().len(), 2);
        runtime.close_udp_socket(entry_id);
    }

    #[tokio::test]
    async fn transient_receive_errors_keep_receiver_alive() {
        let source = SocketAddr::from((Ipv4Addr::LOCALHOST, 40001));
        let socket = ScriptedSocket::new([
            RecvStep::Error(io::ErrorKind::ConnectionReset),
            RecvStep::Datagram {
                payload: b"reply",
                source,
            },
            RecvStep::Pending,
        ]);
        let factory = Arc::new(SequencedFactory::new([socket.clone()]));
        let runtime = UdpSocketProxyRuntime::new(
            factory.clone(),
            Arc::new(TestPolicy),
            UdpBindOptions::proxy_nat(),
            Duration::from_secs(120),
        );
        let sink = Arc::new(RecordingResponseSink::default());
        let sink_dyn: Arc<dyn UdpProxyResponseSink> = sink.clone();
        let entry_id = UdpNatEntryId::new();
        let destination = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));

        runtime
            .send_udp_to_socket(
                entry_id,
                destination,
                Bytes::from_static(b"request"),
                Arc::downgrade(&sink_dyn),
            )
            .await
            .unwrap();

        wait_for_responses(&sink, 1).await;
        {
            let responses = sink.responses.lock().unwrap();
            assert_eq!(responses[0].0, entry_id);
            assert_eq!(responses[0].1, source);
            assert_eq!(responses[0].2, b"reply");
        }
        assert!(socket.recv_calls.load(AtomicOrdering::Acquire) >= 2);
        assert_eq!(factory.bind_calls.load(AtomicOrdering::Acquire), 1);

        runtime
            .send_udp_to_socket(
                entry_id,
                destination,
                Bytes::from_static(b"second"),
                Arc::downgrade(&sink_dyn),
            )
            .await
            .unwrap();
        assert_eq!(factory.bind_calls.load(AtomicOrdering::Acquire), 1);
        assert_eq!(socket.sent.lock().unwrap().len(), 2);
        assert!({
            let slot = runtime.entries.get(&entry_id).unwrap();
            let state = slot.state.lock().unwrap();
            state
                .entry
                .as_ref()
                .is_some_and(|entry| entry.is_receiver_alive())
        });
        runtime.close_udp_socket(entry_id);
    }

    #[tokio::test]
    async fn response_sink_gone_rebuilds_socket_on_next_send() {
        let source = SocketAddr::from((Ipv4Addr::LOCALHOST, 40002));
        let first_socket = ScriptedSocket::new([RecvStep::Datagram {
            payload: b"dropped",
            source,
        }]);
        let second_socket = ScriptedSocket::new([RecvStep::Datagram {
            payload: b"delivered",
            source,
        }]);
        let factory = Arc::new(SequencedFactory::new([
            first_socket.clone(),
            second_socket.clone(),
        ]));
        let runtime = UdpSocketProxyRuntime::new(
            factory.clone(),
            Arc::new(TestPolicy),
            UdpBindOptions::proxy_nat(),
            Duration::from_secs(120),
        );
        let entry_id = UdpNatEntryId::new();
        let destination = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));

        {
            let dead_sink: Arc<dyn UdpProxyResponseSink> = Arc::new(NoopResponseSink);
            runtime
                .send_udp_to_socket(
                    entry_id,
                    destination,
                    Bytes::from_static(b"request"),
                    Arc::downgrade(&dead_sink),
                )
                .await
                .unwrap();
        }
        wait_for_receiver_exit(&runtime, entry_id).await;
        assert_eq!(factory.bind_calls.load(AtomicOrdering::Acquire), 1);

        let sink = Arc::new(RecordingResponseSink::default());
        let sink_dyn: Arc<dyn UdpProxyResponseSink> = sink.clone();
        runtime
            .send_udp_to_socket(
                entry_id,
                destination,
                Bytes::from_static(b"request2"),
                Arc::downgrade(&sink_dyn),
            )
            .await
            .unwrap();

        wait_for_responses(&sink, 1).await;
        assert_eq!(factory.bind_calls.load(AtomicOrdering::Acquire), 2);
        assert_eq!(first_socket.sent.lock().unwrap().len(), 1);
        assert_eq!(second_socket.sent.lock().unwrap().len(), 1);
        assert_eq!(sink.responses.lock().unwrap()[0].2, b"delivered");
        runtime.close_udp_socket(entry_id);
    }

    #[tokio::test]
    async fn concurrent_sends_after_receiver_exit_rebuild_socket_once() {
        let first_socket = ScriptedSocket::new([RecvStep::Error(io::ErrorKind::Other)]);
        let second_socket = ScriptedSocket::new([RecvStep::Pending]);
        let factory = Arc::new(BlockingSecondBindFactory {
            first_socket: first_socket.clone(),
            second_socket: second_socket.clone(),
            bind_calls: AtomicUsize::new(0),
            second_bind_started: Notify::new(),
            release_second_bind: Notify::new(),
        });
        let runtime = Arc::new(UdpSocketProxyRuntime::new(
            factory.clone(),
            Arc::new(TestPolicy),
            UdpBindOptions::proxy_nat(),
            Duration::from_secs(120),
        ));
        let sink: Arc<dyn UdpProxyResponseSink> = Arc::new(NoopResponseSink);
        let entry_id = UdpNatEntryId::new();
        let destination = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));

        runtime
            .send_udp_to_socket(
                entry_id,
                destination,
                Bytes::from_static(b"first"),
                Arc::downgrade(&sink),
            )
            .await
            .unwrap();
        wait_for_receiver_exit(&runtime, entry_id).await;

        let first = tokio::spawn({
            let runtime = runtime.clone();
            let sink = Arc::downgrade(&sink);
            async move {
                runtime
                    .send_udp_to_socket(entry_id, destination, Bytes::from_static(b"one"), sink)
                    .await
            }
        });
        let second = tokio::spawn({
            let runtime = runtime.clone();
            let sink = Arc::downgrade(&sink);
            async move {
                runtime
                    .send_udp_to_socket(entry_id, destination, Bytes::from_static(b"two"), sink)
                    .await
            }
        });

        time::timeout(
            Duration::from_secs(1),
            factory.second_bind_started.notified(),
        )
        .await
        .expect("rebuild bind did not start");
        tokio::task::yield_now().await;
        factory.release_second_bind.notify_one();

        time::timeout(Duration::from_secs(1), first)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        time::timeout(Duration::from_secs(1), second)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(factory.bind_calls.load(AtomicOrdering::Acquire), 2);
        assert_eq!(first_socket.sent.lock().unwrap().len(), 1);
        assert_eq!(second_socket.sent.lock().unwrap().len(), 2);
        runtime.close_udp_socket(entry_id);
    }

    #[tokio::test]
    async fn idle_receive_timeout_keeps_socket_receiver_alive() {
        let factory = Arc::new(RecordingFactory::default());
        let runtime = UdpSocketProxyRuntime::new(
            factory.clone(),
            Arc::new(TestPolicy),
            UdpBindOptions::proxy_nat(),
            Duration::from_millis(20),
        );
        let sink: Arc<dyn UdpProxyResponseSink> = Arc::new(NoopResponseSink);
        let entry_id = UdpNatEntryId::new();
        let destination = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));

        runtime
            .send_udp_to_socket(
                entry_id,
                destination,
                Bytes::from_static(b"request"),
                Arc::downgrade(&sink),
            )
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_millis(90)).await;
        let calls = factory.socket.recv_calls.load(AtomicOrdering::Acquire);
        assert!(
            calls >= 2,
            "receiver exited after idle timeout instead of continuing (recv calls: {calls})"
        );
        runtime.close_udp_socket(entry_id);
    }

    #[tokio::test]
    async fn reuses_one_host_socket_per_nat_entry_and_recreates_after_close() {
        let factory = Arc::new(RecordingFactory::default());
        let runtime = UdpSocketProxyRuntime::new(
            factory.clone(),
            Arc::new(TestPolicy),
            UdpBindOptions::proxy_nat(),
            Duration::from_secs(120),
        );
        let sink: Arc<dyn UdpProxyResponseSink> = Arc::new(NoopResponseSink);
        let entry_id = UdpNatEntryId::new();
        let destination = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));

        runtime
            .send_udp_to_socket(
                entry_id,
                destination,
                Bytes::from_static(b"first"),
                Arc::downgrade(&sink),
            )
            .await
            .unwrap();
        runtime
            .send_udp_to_socket(
                entry_id,
                destination,
                Bytes::from_static(b"second"),
                Arc::downgrade(&sink),
            )
            .await
            .unwrap();

        assert_eq!(factory.options.lock().unwrap().len(), 1);
        assert_eq!(
            factory.options.lock().unwrap()[0].purpose,
            UdpSocketPurpose::ProxyNat
        );
        assert_eq!(factory.socket.sent.lock().unwrap().len(), 2);

        runtime.close_udp_socket(entry_id);
        runtime
            .send_udp_to_socket(
                entry_id,
                destination,
                Bytes::from_static(b"third"),
                Arc::downgrade(&sink),
            )
            .await
            .unwrap();
        assert_eq!(factory.options.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn close_all_cancels_an_inflight_socket_creation() {
        let factory = Arc::new(DelayedFactory::default());
        let runtime = Arc::new(UdpSocketProxyRuntime::new(
            factory.clone(),
            Arc::new(TestPolicy),
            UdpBindOptions::proxy_nat(),
            Duration::from_secs(120),
        ));
        let sink: Arc<dyn UdpProxyResponseSink> = Arc::new(NoopResponseSink);
        let entry_id = UdpNatEntryId::new();
        let destination = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
        let send_task = tokio::spawn({
            let runtime = runtime.clone();
            let sink = Arc::downgrade(&sink);
            async move {
                runtime
                    .send_udp_to_socket(entry_id, destination, Bytes::from_static(b"request"), sink)
                    .await
            }
        });

        factory.bind_started.notified().await;
        runtime.close_all();
        factory.release_bind.notify_one();

        let error = send_task.await.unwrap().unwrap_err();
        assert!(error.to_string().contains("closed while being created"));
        assert_eq!(factory.bind_calls.load(AtomicOrdering::Acquire), 1);
        assert!(factory.socket.sent.lock().unwrap().is_empty());
        assert!(runtime.entries.is_empty());
    }

    #[tokio::test]
    async fn cancelled_creator_releases_the_slot_for_retry() {
        let factory = Arc::new(DelayedFactory::default());
        let runtime = Arc::new(UdpSocketProxyRuntime::new(
            factory.clone(),
            Arc::new(TestPolicy),
            UdpBindOptions::proxy_nat(),
            Duration::from_secs(120),
        ));
        let sink: Arc<dyn UdpProxyResponseSink> = Arc::new(NoopResponseSink);
        let entry_id = UdpNatEntryId::new();
        let destination = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
        let first_send = tokio::spawn({
            let runtime = runtime.clone();
            let sink = Arc::downgrade(&sink);
            async move {
                runtime
                    .send_udp_to_socket(entry_id, destination, Bytes::from_static(b"first"), sink)
                    .await
            }
        });

        factory.bind_started.notified().await;
        first_send.abort();
        assert!(first_send.await.unwrap_err().is_cancelled());

        let retry = tokio::spawn({
            let runtime = runtime.clone();
            let sink = Arc::downgrade(&sink);
            async move {
                runtime
                    .send_udp_to_socket(entry_id, destination, Bytes::from_static(b"retry"), sink)
                    .await
            }
        });
        factory.bind_started.notified().await;
        factory.release_bind.notify_one();

        time::timeout(Duration::from_secs(1), retry)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(factory.bind_calls.load(AtomicOrdering::Acquire), 2);
        assert_eq!(factory.socket.sent.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn receive_buffer_permit_exhaustion_falls_back_to_per_datagram_allocation() {
        let source = SocketAddr::from((Ipv4Addr::LOCALHOST, 40003));
        let socket = ScriptedSocket::new([RecvStep::Datagram {
            payload: b"reply",
            source,
        }]);
        let factory = Arc::new(SequencedFactory::new([socket.clone()]));
        // Zero permits: every receiver must take the per-datagram fallback
        // path and still work.
        let runtime = UdpSocketProxyRuntime::with_receive_buffer_permits(
            factory.clone(),
            Arc::new(TestPolicy),
            UdpBindOptions::proxy_nat(),
            Duration::from_secs(120),
            0,
        );
        let sink = Arc::new(RecordingResponseSink::default());
        let sink_dyn: Arc<dyn UdpProxyResponseSink> = sink.clone();
        let entry_id = UdpNatEntryId::new();
        let destination = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));

        runtime
            .send_udp_to_socket(
                entry_id,
                destination,
                Bytes::from_static(b"request"),
                Arc::downgrade(&sink_dyn),
            )
            .await
            .unwrap();

        wait_for_responses(&sink, 1).await;
        assert_eq!(sink.responses.lock().unwrap()[0].2, b"reply");
        runtime.close_udp_socket(entry_id);
    }
}
