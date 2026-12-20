//! In-process event ring fed by each kernel instance's event bus.
//!
//! The kernel already broadcasts lifecycle events (`GlobalCtxEvent`) from its
//! per-instance `GlobalCtx`. `EventJournal` behind the management feature caps
//! at 20 JSON strings and is compiled out of the shipped builds, so this module
//! subscribes through the public `subscribe_native_instance_event` boundary
//! instead: one task per live instance, a process-wide monotonic `seq`, and a
//! fixed-capacity ring. It is a read-only, observer-only capability shared by
//! every process variant (both the query channel and the management UI read
//! from the same ring).

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use talen_native::{
    common::global_ctx::GlobalCtxEvent,
    instance::factory::{NativeInstanceManager, subscribe_native_instance_event},
    proto::api::instance::PeerConnInfo,
};
use tokio::{sync::broadcast::error::RecvError, task::JoinHandle};

/// Maximum records kept per process; oldest dropped first.
pub(crate) const EVENT_CAPACITY: usize = 1024;

/// One event as exposed to the management UI and the `events` query command.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct EventView {
    /// Process-wide monotonic sequence; stable key and ordering.
    pub seq: u64,
    /// Wall-clock capture time in milliseconds since the Unix epoch.
    pub unix_ms: u64,
    /// Instance name at capture time; survives a same-name restart.
    pub instance: String,
    /// Instance UUID; distinguishes an instance from its replacement.
    pub instance_id: String,
    pub category: String,
    pub kind: String,
    /// Peer the event refers to, when one is involved (used for UI linkage).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<u32>,
    pub summary: String,
    /// Error text for events that report a failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Small scalar extras (ids, tunnel type, changed values).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<serde_json::Value>,
}

#[derive(Debug, Clone)]
enum Stored {
    Kernel(Box<GlobalCtxEvent>),
    /// Synthetic record written when the broadcast buffer overflowed and
    /// `skipped` events could not be captured.
    Dropped {
        skipped: u64,
    },
}

#[derive(Debug, Clone)]
struct Record {
    seq: u64,
    unix_ms: u64,
    instance: String,
    instance_id: String,
    event: Stored,
}

#[derive(Debug, Default)]
struct Inner {
    ring: VecDeque<Record>,
    next_seq: u64,
}

/// Process-wide event ring. Cheap to share behind an `Arc`.
#[derive(Default)]
pub(crate) struct EventLog {
    inner: Mutex<Inner>,
    /// One subscription task per live instance, keyed by instance UUID.
    tasks: Mutex<HashMap<String, JoinHandle<()>>>,
}

impl EventLog {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Brings subscriptions in line with the manager's current instances.
    ///
    /// Called at startup and from the periodic reconcile task, so instances
    /// added or replaced by a configuration save are picked up without
    /// restarting the process. Events from an instance that disappears stay
    /// in the ring — the timeline shows them before the restart separator.
    pub(crate) fn sync(self: &Arc<Self>, manager: &NativeInstanceManager) {
        let instances = manager.instances();
        let live: std::collections::HashSet<String> = instances
            .iter()
            .map(|instance| instance.instance_id().to_string())
            .collect();

        // Hold the task map across subscribe+spawn so two concurrent syncs
        // cannot both subscribe the same instance.
        let mut tasks = self
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        tasks.retain(|instance_id, task| {
            if live.contains(instance_id) {
                true
            } else {
                task.abort();
                false
            }
        });

        for instance in instances {
            let instance_id = instance.instance_id().to_string();
            if tasks.contains_key(&instance_id) {
                continue;
            }
            let Some(mut receiver) = subscribe_native_instance_event(&instance) else {
                // The runtime host is not available yet; the next reconcile
                // retries instead of marking the instance as subscribed.
                continue;
            };
            let instance_name = instance.instance_name().to_owned();
            let log = Arc::clone(self);
            let task_instance_id = instance_id.clone();
            let task = tokio::spawn(async move {
                loop {
                    match receiver.recv().await {
                        Ok(event) => log.push(
                            &instance_name,
                            &task_instance_id,
                            Stored::Kernel(Box::new(event)),
                            now_unix_ms(),
                        ),
                        Err(RecvError::Lagged(skipped)) => log.push(
                            &instance_name,
                            &task_instance_id,
                            Stored::Dropped { skipped },
                            now_unix_ms(),
                        ),
                        Err(RecvError::Closed) => break,
                    }
                }
            });
            tasks.insert(instance_id, task);
        }
    }

    /// Stops all subscription tasks (shutdown and tests).
    pub(crate) fn shutdown(&self) {
        let mut tasks = self
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (_, task) in tasks.drain() {
            task.abort();
        }
    }

    /// Recent events, newest first.
    pub(crate) fn views(&self) -> Vec<EventView> {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.ring.iter().rev().map(describe).collect()
    }

    fn push(&self, instance: &str, instance_id: &str, event: Stored, unix_ms: u64) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.next_seq = inner.next_seq.wrapping_add(1).max(1);
        let seq = inner.next_seq;
        inner.ring.push_back(Record {
            seq,
            unix_ms,
            instance: instance.to_owned(),
            instance_id: instance_id.to_owned(),
            event,
        });
        while inner.ring.len() > EVENT_CAPACITY {
            inner.ring.pop_front();
        }
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or_default()
}

struct Described {
    category: &'static str,
    kind: String,
    peer_id: Option<u32>,
    summary: String,
    error: Option<String>,
    detail: Option<serde_json::Value>,
}

fn describe(record: &Record) -> EventView {
    let (category, kind, peer_id, summary, error, detail) = match &record.event {
        Stored::Dropped { skipped } => (
            "internal",
            "EventsDropped".to_owned(),
            None,
            format!("事件积压，丢弃 {skipped} 条"),
            None,
            Some(serde_json::json!({ "skipped": skipped })),
        ),
        Stored::Kernel(event) => {
            let described = describe_kernel(event);
            (
                described.category,
                described.kind,
                described.peer_id,
                described.summary,
                described.error,
                described.detail,
            )
        }
    };
    EventView {
        seq: record.seq,
        unix_ms: record.unix_ms,
        instance: record.instance.clone(),
        instance_id: record.instance_id.clone(),
        category: category.to_owned(),
        kind,
        peer_id,
        summary,
        error,
        detail,
    }
}

fn display_opt<T: std::fmt::Display>(value: Option<&T>) -> String {
    value
        .map(ToString::to_string)
        .unwrap_or_else(|| "无".to_owned())
}

fn tunnel_label(info: &PeerConnInfo) -> String {
    info.tunnel
        .as_ref()
        .map(|tunnel| tunnel.tunnel_type.clone())
        .filter(|tunnel| !tunnel.is_empty())
        .unwrap_or_else(|| "未知传输".to_owned())
}

fn conn_role(info: &PeerConnInfo) -> &'static str {
    if info.is_client { "主动" } else { "被动" }
}

fn list_len(list: &[impl Sized]) -> usize {
    list.len()
}

/// First identifier segment of a `Debug` rendering, used when a kernel update
/// adds an event variant this build does not know yet.
fn debug_kind(rendered: &str) -> String {
    rendered
        .split(['(', '{', ' '])
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or("Event")
        .to_owned()
}

fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut shortened: String = text.chars().take(max).collect();
    shortened.push('…');
    shortened
}

fn describe_kernel(event: &GlobalCtxEvent) -> Described {
    use serde_json::json;

    match event {
        GlobalCtxEvent::TunDeviceReady(device) => Described {
            category: "misc",
            kind: "TunDeviceReady".to_owned(),
            peer_id: None,
            summary: format!("虚拟网卡就绪：{device}"),
            error: None,
            detail: Some(json!({ "device": device })),
        },
        GlobalCtxEvent::TunDeviceError(error) => Described {
            category: "misc",
            kind: "TunDeviceError".to_owned(),
            peer_id: None,
            summary: format!("虚拟网卡错误：{error}"),
            error: Some(error.clone()),
            detail: None,
        },
        GlobalCtxEvent::PeerAdded(peer_id) => Described {
            category: "peer",
            kind: "PeerAdded".to_owned(),
            peer_id: Some(*peer_id),
            summary: format!("节点 {peer_id} 加入网络"),
            error: None,
            detail: None,
        },
        GlobalCtxEvent::PeerRemoved(peer_id) => Described {
            category: "peer",
            kind: "PeerRemoved".to_owned(),
            peer_id: Some(*peer_id),
            summary: format!("节点 {peer_id} 离开网络"),
            error: None,
            detail: None,
        },
        GlobalCtxEvent::PeerConnAdded(info) => {
            let tunnel = tunnel_label(info);
            let role = conn_role(info);
            Described {
                category: "conn",
                kind: "PeerConnAdded".to_owned(),
                peer_id: Some(info.peer_id),
                summary: format!("与节点 {} 建立连接（{tunnel}，{role}）", info.peer_id),
                error: None,
                detail: Some(json!({
                    "conn_id": info.conn_id,
                    "tunnel": tunnel,
                    "is_client": info.is_client,
                    "network_name": info.network_name,
                })),
            }
        }
        GlobalCtxEvent::PeerConnRemoved(info) => {
            let tunnel = tunnel_label(info);
            let role = conn_role(info);
            Described {
                category: "conn",
                kind: "PeerConnRemoved".to_owned(),
                peer_id: Some(info.peer_id),
                summary: format!("与节点 {} 断开连接（{tunnel}，{role}）", info.peer_id),
                error: None,
                detail: Some(json!({
                    "conn_id": info.conn_id,
                    "tunnel": tunnel,
                    "is_client": info.is_client,
                    "network_name": info.network_name,
                })),
            }
        }
        GlobalCtxEvent::ListenerAdded(url) => Described {
            category: "listener",
            kind: "ListenerAdded".to_owned(),
            peer_id: None,
            summary: format!("监听已启动：{url}"),
            error: None,
            detail: Some(json!({ "url": url.to_string() })),
        },
        GlobalCtxEvent::ListenerAddFailed(url, message) => Described {
            category: "listener",
            kind: "ListenerAddFailed".to_owned(),
            peer_id: None,
            summary: format!("监听启动失败：{url}（{message}）"),
            error: Some(message.clone()),
            detail: Some(json!({ "url": url.to_string() })),
        },
        GlobalCtxEvent::ListenerAcceptFailed(url, message) => Described {
            category: "listener",
            kind: "ListenerAcceptFailed".to_owned(),
            peer_id: None,
            summary: format!("接受连接失败：{url}（{message}）"),
            error: Some(message.clone()),
            detail: Some(json!({ "url": url.to_string() })),
        },
        GlobalCtxEvent::ConnectionAccepted(local, remote) => Described {
            category: "listener",
            kind: "ConnectionAccepted".to_owned(),
            peer_id: None,
            summary: format!("接受来自 {remote} 的连接（本地 {local}）"),
            error: None,
            detail: Some(json!({ "local": local, "remote": remote })),
        },
        GlobalCtxEvent::ConnectionError(local, remote, message) => Described {
            category: "listener",
            kind: "ConnectionError".to_owned(),
            peer_id: None,
            summary: format!("连接错误：{remote} → {local}（{message}）"),
            error: Some(message.clone()),
            detail: Some(json!({ "local": local, "remote": remote })),
        },
        GlobalCtxEvent::ListenerPortMappingEstablished {
            local_listener,
            mapped_listener,
            backend,
        } => Described {
            category: "listener",
            kind: "ListenerPortMappingEstablished".to_owned(),
            peer_id: None,
            summary: format!("端口映射已建立：{local_listener} ↔ {mapped_listener}（{backend}）"),
            error: None,
            detail: Some(json!({
                "local_listener": local_listener.to_string(),
                "mapped_listener": mapped_listener.to_string(),
                "backend": backend,
            })),
        },
        GlobalCtxEvent::Connecting(url) => Described {
            category: "outbound",
            kind: "Connecting".to_owned(),
            peer_id: None,
            summary: format!("正在连接：{url}"),
            error: None,
            detail: Some(json!({ "dst": url.to_string() })),
        },
        GlobalCtxEvent::ConnectError(dst, ip_version, message) => Described {
            category: "outbound",
            kind: "ConnectError".to_owned(),
            peer_id: None,
            summary: format!("连接失败：{dst}（{ip_version}）：{message}"),
            error: Some(message.clone()),
            detail: Some(json!({ "dst": dst, "ip_version": ip_version })),
        },
        GlobalCtxEvent::VpnPortalStarted(portal) => Described {
            category: "misc",
            kind: "VpnPortalStarted".to_owned(),
            peer_id: None,
            summary: format!("VPN 门户已启动：{portal}"),
            error: None,
            detail: Some(json!({ "portal": portal })),
        },
        GlobalCtxEvent::VpnPortalClientConnected(portal, client) => Described {
            category: "misc",
            kind: "VpnPortalClientConnected".to_owned(),
            peer_id: None,
            summary: format!("VPN 客户端接入：{client}（门户 {portal}）"),
            error: None,
            detail: Some(json!({ "portal": portal, "client": client })),
        },
        GlobalCtxEvent::VpnPortalClientDisconnected(portal, client) => Described {
            category: "misc",
            kind: "VpnPortalClientDisconnected".to_owned(),
            peer_id: None,
            summary: format!("VPN 客户端断开：{client}（门户 {portal}）"),
            error: None,
            detail: Some(json!({ "portal": portal, "client": client })),
        },
        GlobalCtxEvent::DhcpIpv4Changed(old, new) => Described {
            category: "address",
            kind: "DhcpIpv4Changed".to_owned(),
            peer_id: None,
            summary: format!(
                "IPv4 地址变更：{} → {}",
                display_opt(old.as_ref()),
                display_opt(new.as_ref())
            ),
            error: None,
            detail: Some(json!({
                "old": old.as_ref().map(ToString::to_string),
                "new": new.as_ref().map(ToString::to_string),
            })),
        },
        GlobalCtxEvent::DhcpIpv6Changed(old, new) => Described {
            category: "address",
            kind: "DhcpIpv6Changed".to_owned(),
            peer_id: None,
            summary: format!(
                "IPv6 地址变更：{} → {}",
                display_opt(old.as_ref()),
                display_opt(new.as_ref())
            ),
            error: None,
            detail: Some(json!({
                "old": old.as_ref().map(ToString::to_string),
                "new": new.as_ref().map(ToString::to_string),
            })),
        },
        GlobalCtxEvent::DhcpIpv4Conflicted(ip) => Described {
            category: "address",
            kind: "DhcpIpv4Conflicted".to_owned(),
            peer_id: None,
            summary: format!("IPv4 地址冲突：{}", display_opt(ip.as_ref())),
            error: Some("地址冲突".to_owned()),
            detail: Some(json!({ "ip": ip.as_ref().map(ToString::to_string) })),
        },
        GlobalCtxEvent::DhcpIpv6Conflicted(ip) => Described {
            category: "address",
            kind: "DhcpIpv6Conflicted".to_owned(),
            peer_id: None,
            summary: format!("IPv6 地址冲突：{}", display_opt(ip.as_ref())),
            error: Some("地址冲突".to_owned()),
            detail: Some(json!({ "ip": ip.as_ref().map(ToString::to_string) })),
        },
        GlobalCtxEvent::PublicIpv6Changed(old, new) => Described {
            category: "address",
            kind: "PublicIpv6Changed".to_owned(),
            peer_id: None,
            summary: format!(
                "公网 IPv6 变更：{} → {}",
                display_opt(old.as_ref()),
                display_opt(new.as_ref())
            ),
            error: None,
            detail: None,
        },
        GlobalCtxEvent::PublicIpv6RoutesUpdated(added, removed) => Described {
            category: "address",
            kind: "PublicIpv6RoutesUpdated".to_owned(),
            peer_id: None,
            summary: format!(
                "公网 IPv6 路由更新：+{} -{}",
                list_len(added),
                list_len(removed)
            ),
            error: None,
            detail: Some(json!({
                "added": added.len(),
                "removed": removed.len(),
            })),
        },
        GlobalCtxEvent::PortForwardAdded(config) => {
            let bind = config
                .bind_addr
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_else(|| "-".to_owned());
            let dst = config
                .dst_addr
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_else(|| "-".to_owned());
            let proto = config.socket_type().as_str_name();
            Described {
                category: "misc",
                kind: "PortForwardAdded".to_owned(),
                peer_id: None,
                summary: format!("端口转发已添加：{bind} → {dst}（{proto}）"),
                error: None,
                detail: Some(json!({ "bind": bind, "dst": dst, "proto": proto })),
            }
        }
        GlobalCtxEvent::ProxyCidrsUpdated(added, removed) => {
            let added_text = joined_or_none(added);
            let removed_text = joined_or_none(removed);
            Described {
                category: "address",
                kind: "ProxyCidrsUpdated".to_owned(),
                peer_id: None,
                summary: format!("代理网段更新：+[{added_text}] -[{removed_text}]"),
                error: None,
                detail: Some(json!({
                    "added": added.len(),
                    "removed": removed.len(),
                })),
            }
        }
        GlobalCtxEvent::UdpBroadcastRelayStartResult {
            capture_backend,
            error,
        } => {
            let backend = capture_backend.as_deref().unwrap_or("未知后端");
            match error {
                Some(message) => Described {
                    category: "misc",
                    kind: "UdpBroadcastRelayStartResult".to_owned(),
                    peer_id: None,
                    summary: format!("UDP 广播中继启动失败（{backend}）：{message}"),
                    error: Some(message.clone()),
                    detail: Some(json!({ "capture_backend": capture_backend })),
                },
                None => Described {
                    category: "misc",
                    kind: "UdpBroadcastRelayStartResult".to_owned(),
                    peer_id: None,
                    summary: format!("UDP 广播中继已启动（{backend}）"),
                    error: None,
                    detail: Some(json!({ "capture_backend": capture_backend })),
                },
            }
        }
        #[allow(unreachable_patterns)]
        other => {
            // Kernel update added a variant this build does not name yet.
            let rendered = format!("{other:?}");
            Described {
                category: "misc",
                kind: debug_kind(&rendered),
                peer_id: None,
                summary: truncate_chars(&rendered, 120),
                error: None,
                detail: None,
            }
        }
    }
}

fn joined_or_none(list: &[impl std::fmt::Display]) -> String {
    if list.is_empty() {
        return "无".to_owned();
    }
    list.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    fn url(text: &str) -> url::Url {
        text.parse().unwrap()
    }

    fn record(event: GlobalCtxEvent) -> EventView {
        let log = EventLog::new();
        log.push(
            "node-a",
            "id-1",
            Stored::Kernel(Box::new(event)),
            1_797_730_000_123,
        );
        log.views().into_iter().next().unwrap()
    }

    fn described(event: GlobalCtxEvent) -> EventView {
        record(event)
    }

    #[test]
    fn ring_keeps_the_newest_and_seq_stays_monotonic() {
        let log = EventLog::new();
        for n in 0..(EVENT_CAPACITY as u64 + 6) {
            log.push(
                "node-a",
                "id-1",
                Stored::Kernel(Box::new(GlobalCtxEvent::PeerAdded(n as u32))),
                n,
            );
        }
        let views = log.views();
        assert_eq!(views.len(), EVENT_CAPACITY);
        // Newest first, contiguous seq at the tail of the window.
        assert_eq!(views[0].seq, EVENT_CAPACITY as u64 + 6);
        assert_eq!(views[0].unix_ms, EVENT_CAPACITY as u64 + 5);
        assert_eq!(views.last().unwrap().seq, 7);
        assert_eq!(views.last().unwrap().unix_ms, 6);
        assert!(views.windows(2).all(|pair| pair[0].seq > pair[1].seq));
    }

    #[test]
    fn lagged_events_are_recorded_not_silently_dropped() {
        let log = EventLog::new();
        log.push("node-a", "id-1", Stored::Dropped { skipped: 9 }, 10);
        let view = log.views().remove(0);
        assert_eq!(view.category, "internal");
        assert_eq!(view.kind, "EventsDropped");
        assert!(view.summary.contains('9'), "{}", view.summary);
        assert_eq!(view.detail, Some(serde_json::json!({ "skipped": 9 })));
        assert!(view.error.is_none());
        assert!(view.peer_id.is_none());
    }

    #[test]
    fn peer_events_are_classified_with_peer_id() {
        let added = described(GlobalCtxEvent::PeerAdded(1002));
        assert_eq!(added.category, "peer");
        assert_eq!(added.kind, "PeerAdded");
        assert_eq!(added.peer_id, Some(1002));
        assert_eq!(added.summary, "节点 1002 加入网络");
        assert!(added.error.is_none());

        let removed = described(GlobalCtxEvent::PeerRemoved(1002));
        assert_eq!(removed.kind, "PeerRemoved");
        assert_eq!(removed.summary, "节点 1002 离开网络");
    }

    #[test]
    fn connection_events_carry_tunnel_role_and_conn_id() {
        let info = PeerConnInfo {
            conn_id: "conn-7".to_owned(),
            my_peer_id: 1001,
            peer_id: 1002,
            tunnel: Some(talen_native::proto::common::TunnelInfo {
                tunnel_type: "tcp".to_owned(),
                ..Default::default()
            }),
            is_client: true,
            network_name: "office".to_owned(),
            ..Default::default()
        };
        let added = described(GlobalCtxEvent::PeerConnAdded(info.clone()));
        assert_eq!(added.category, "conn");
        assert_eq!(added.kind, "PeerConnAdded");
        assert_eq!(added.peer_id, Some(1002));
        assert_eq!(added.summary, "与节点 1002 建立连接（tcp，主动）");
        assert_eq!(
            added.detail,
            Some(serde_json::json!({
                "conn_id": "conn-7",
                "tunnel": "tcp",
                "is_client": true,
                "network_name": "office",
            }))
        );

        let removed = described(GlobalCtxEvent::PeerConnRemoved(PeerConnInfo {
            is_client: false,
            tunnel: None,
            ..info
        }));
        assert_eq!(removed.kind, "PeerConnRemoved");
        assert_eq!(removed.summary, "与节点 1002 断开连接（未知传输，被动）");
    }

    #[test]
    fn listener_and_outbound_errors_are_flagged_red() {
        let started = described(GlobalCtxEvent::ListenerAdded(url("tcp://0.0.0.0:11010")));
        assert_eq!(started.category, "listener");
        assert_eq!(started.summary, "监听已启动：tcp://0.0.0.0:11010");
        assert!(started.error.is_none());

        let failed = described(GlobalCtxEvent::ListenerAddFailed(
            url("tcp://0.0.0.0:11010"),
            "address in use".to_owned(),
        ));
        assert_eq!(failed.kind, "ListenerAddFailed");
        assert_eq!(failed.error.as_deref(), Some("address in use"));
        assert!(
            failed.summary.contains("address in use"),
            "{}",
            failed.summary
        );

        let accept = described(GlobalCtxEvent::ListenerAcceptFailed(
            url("udp://0.0.0.0:11010"),
            "too many files".to_owned(),
        ));
        assert_eq!(accept.error.as_deref(), Some("too many files"));

        let accepted = described(GlobalCtxEvent::ConnectionAccepted(
            "tcp://127.0.0.1:11010".to_owned(),
            "tcp://10.0.0.2:5000".to_owned(),
        ));
        assert_eq!(accepted.category, "listener");
        assert!(
            accepted.summary.contains("10.0.0.2:5000"),
            "{}",
            accepted.summary
        );

        let conn_error = described(GlobalCtxEvent::ConnectionError(
            "local".to_owned(),
            "remote".to_owned(),
            "reset".to_owned(),
        ));
        assert_eq!(conn_error.error.as_deref(), Some("reset"));

        let mapped = described(GlobalCtxEvent::ListenerPortMappingEstablished {
            local_listener: url("tcp://0.0.0.0:11010"),
            mapped_listener: url("tcp://203.0.113.5:11010"),
            backend: "upnp".to_owned(),
        });
        assert_eq!(mapped.kind, "ListenerPortMappingEstablished");
        assert!(mapped.summary.contains("upnp"), "{}", mapped.summary);

        let connecting = described(GlobalCtxEvent::Connecting(url("udp://10.0.0.9:11010")));
        assert_eq!(connecting.category, "outbound");
        assert!(connecting.error.is_none());

        let connect_error = described(GlobalCtxEvent::ConnectError(
            "udp://10.0.0.9:11010".to_owned(),
            "IPv4".to_owned(),
            "timeout".to_owned(),
        ));
        assert_eq!(connect_error.kind, "ConnectError");
        assert_eq!(connect_error.error.as_deref(), Some("timeout"));
        assert!(
            connect_error.summary.contains("IPv4"),
            "{}",
            connect_error.summary
        );
    }

    #[test]
    fn address_changes_and_conflicts_are_classified_as_address() {
        let old: cidr::Ipv4Inet = "10.144.144.1/24".parse().unwrap();
        let new: cidr::Ipv4Inet = "10.144.144.2/24".parse().unwrap();
        let changed = described(GlobalCtxEvent::DhcpIpv4Changed(Some(old), Some(new)));
        assert_eq!(changed.category, "address");
        assert_eq!(
            changed.summary,
            "IPv4 地址变更：10.144.144.1/24 → 10.144.144.2/24"
        );
        assert!(changed.error.is_none());

        let conflicted = described(GlobalCtxEvent::DhcpIpv4Conflicted(None));
        assert_eq!(conflicted.kind, "DhcpIpv4Conflicted");
        assert_eq!(conflicted.error.as_deref(), Some("地址冲突"));
        assert!(conflicted.summary.contains('无'), "{}", conflicted.summary);

        let old6: cidr::Ipv6Inet = "fd00::1/64".parse().unwrap();
        let new6: cidr::Ipv6Inet = "fd00::2/64".parse().unwrap();
        let v6_changed = described(GlobalCtxEvent::DhcpIpv6Changed(Some(old6), None));
        assert_eq!(v6_changed.kind, "DhcpIpv6Changed");
        assert!(
            v6_changed.summary.contains("fd00::1/64"),
            "{}",
            v6_changed.summary
        );

        let v6_conflict = described(GlobalCtxEvent::DhcpIpv6Conflicted(Some(new6)));
        assert_eq!(v6_conflict.error.as_deref(), Some("地址冲突"));

        let public_changed = described(GlobalCtxEvent::PublicIpv6Changed(None, None));
        assert_eq!(public_changed.kind, "PublicIpv6Changed");

        let routes = described(GlobalCtxEvent::PublicIpv6RoutesUpdated(
            vec!["fd00::1/64".parse().unwrap()],
            vec![],
        ));
        assert_eq!(routes.summary, "公网 IPv6 路由更新：+1 -0");

        let proxy = described(GlobalCtxEvent::ProxyCidrsUpdated(
            vec!["10.0.0.0/24".parse().unwrap()],
            vec![],
        ));
        assert_eq!(proxy.kind, "ProxyCidrsUpdated");
        assert!(proxy.summary.contains("10.0.0.0/24"), "{}", proxy.summary);
    }

    #[test]
    fn misc_events_keep_their_shape() {
        let ready = described(GlobalCtxEvent::TunDeviceReady("tun0".to_owned()));
        assert_eq!(ready.category, "misc");
        assert_eq!(ready.summary, "虚拟网卡就绪：tun0");

        let tun_error = described(GlobalCtxEvent::TunDeviceError("open failed".to_owned()));
        assert_eq!(tun_error.error.as_deref(), Some("open failed"));

        let portal = described(GlobalCtxEvent::VpnPortalStarted(
            "wg://0.0.0.0:11013".to_owned(),
        ));
        assert_eq!(portal.kind, "VpnPortalStarted");
        let joined = described(GlobalCtxEvent::VpnPortalClientConnected(
            "wg://0.0.0.0:11013".to_owned(),
            "10.14.14.2".to_owned(),
        ));
        assert!(joined.summary.contains("10.14.14.2"), "{}", joined.summary);
        let left = described(GlobalCtxEvent::VpnPortalClientDisconnected(
            "wg://0.0.0.0:11013".to_owned(),
            "10.14.14.2".to_owned(),
        ));
        assert_eq!(left.kind, "VpnPortalClientDisconnected");

        let forward = described(GlobalCtxEvent::PortForwardAdded(Default::default()));
        assert_eq!(forward.kind, "PortForwardAdded");
        assert!(
            forward.summary.contains("端口转发已添加"),
            "{}",
            forward.summary
        );

        let relay_ok = described(GlobalCtxEvent::UdpBroadcastRelayStartResult {
            capture_backend: Some("pcap".to_owned()),
            error: None,
        });
        assert!(relay_ok.summary.contains("pcap"), "{}", relay_ok.summary);
        assert!(relay_ok.error.is_none());

        let relay_failed = described(GlobalCtxEvent::UdpBroadcastRelayStartResult {
            capture_backend: None,
            error: Some("no permission".to_owned()),
        });
        assert_eq!(relay_failed.error.as_deref(), Some("no permission"));
        assert!(
            relay_failed.summary.contains("未知后端"),
            "{}",
            relay_failed.summary
        );
    }

    #[test]
    fn unknown_variant_falls_back_to_debug_first_segment() {
        assert_eq!(debug_kind("FutureEvent(7, \"x\")"), "FutureEvent");
        assert_eq!(debug_kind("FutureStruct { a: 1 }"), "FutureStruct");
        assert_eq!(debug_kind(""), "Event");
        assert_eq!(truncate_chars("abcdef", 4), "abcd…");
        assert_eq!(truncate_chars("abc", 4), "abc");
        // Keep the IPv4/IPv6 imports used so the type paths stay documented.
        let _ = Ipv4Addr::LOCALHOST;
        let _ = Ipv6Addr::LOCALHOST;
    }

    #[test]
    fn views_round_trip_through_json_and_omit_empty_optionals() {
        let view = record(GlobalCtxEvent::PeerAdded(1002));
        let text = serde_json::to_string(&view).unwrap();
        assert!(!text.contains("error"), "{text}");
        assert!(!text.contains("detail"), "{text}");
        assert!(!text.contains('\n'), "{text}");
        let parsed: EventView = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed, view);

        // An older/leaner payload without optional keys still parses.
        let lean = r#"{"seq":1,"unix_ms":2,"instance":"a","instance_id":"id",
            "category":"peer","kind":"PeerAdded","summary":"x"}"#;
        let parsed: EventView = serde_json::from_str(lean).unwrap();
        assert!(parsed.peer_id.is_none());
        assert!(parsed.error.is_none());
        assert!(parsed.detail.is_none());
    }

    #[test]
    fn shutdown_aborts_subscription_tasks() {
        let log = EventLog::new();
        // No instances in tests, but the task map lifecycle must stay sane.
        log.shutdown();
        assert!(log.views().is_empty());
    }
}
