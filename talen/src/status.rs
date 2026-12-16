//! Read-only status snapshot of a running node.
//!
//! The snapshot is collected in-process and handed to a client over the query
//! channel, so nothing is written to disk unless the operator explicitly asks
//! for an exported copy with `--state-file`.

use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use talen_native::instance::factory::NativeInstanceManager;

use crate::fsutil;

/// Flat, serializable view of one running instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstanceStatus {
    pub instance_id: String,
    pub instance_name: String,
    /// This node's own peer id. `peers` lists everyone else, so without this
    /// there is no way to tell which side of a link the output describes.
    #[serde(default)]
    pub peer_id: u32,
    #[serde(default)]
    pub hostname: String,
    pub running: bool,
    pub ipv4: Option<String>,
    pub peer_count: usize,
    /// Peers this node reaches in one hop, including successful NAT hole
    /// punching. Derived from the route table, plus live connections whose
    /// route has not been advertised yet: `directly_connected_conns` excludes
    /// hole-punched connections, so counting that would report a working punch
    /// as a relay.
    #[serde(default)]
    pub direct_peer_count: usize,
    pub listeners: Vec<String>,
    /// Why the instance is not running, when the kernel reported one. Absent
    /// from older exports; omitted when there is nothing to report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Read-only snapshot of the whole process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusSnapshot {
    pub pid: u32,
    pub updated_unix: u64,
    pub instances: Vec<InstanceStatus>,
}

/// Collects a status snapshot from the instance manager.
pub async fn collect_status(manager: &NativeInstanceManager) -> StatusSnapshot {
    let mut instances = Vec::new();
    for instance in manager.instances() {
        let node = instance.node_snapshot().await;
        let peers = instance.peer_snapshots().await;
        // Merge both tables: a peer behind a relay has a route but no
        // connection of its own, a freshly connected one may be the other way
        // round, and `status` must agree with what `peers` lists.
        let routes = instance.route_snapshots().await;
        let routed: std::collections::BTreeSet<u32> =
            routes.iter().map(|route| route.peer_id).collect();
        let peer_count = crate::projection::merge_peer_ids(
            routes.iter().map(|route| route.peer_id),
            peers.iter().map(|peer| peer.peer_id),
        )
        .len();
        // A connected peer whose route has not been advertised yet is still a
        // one-hop neighbour, so it counts as direct too.
        let direct_peer_count = routes
            .iter()
            .filter(|route| crate::projection::route_is_direct(route))
            .count()
            + peers
                .iter()
                .filter(|peer| {
                    !routed.contains(&peer.peer_id) && peer.conns.iter().any(|conn| !conn.is_closed)
                })
                .count();
        instances.push(InstanceStatus {
            instance_id: instance.instance_id().to_string(),
            instance_name: instance.instance_name().to_owned(),
            peer_id: node.peer_id,
            hostname: node.hostname.clone(),
            running: instance.is_ready(),
            ipv4: node.ipv4_addr.map(|addr| addr.to_string()),
            peer_count,
            direct_peer_count,
            listeners: node.listeners.iter().map(ToString::to_string).collect(),
            error: instance.latest_error(),
        });
    }
    StatusSnapshot {
        pid: std::process::id(),
        updated_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default(),
        instances,
    }
}

const EXPORT_INTERVAL: Duration = Duration::from_secs(2);

/// Optional status-file exporter, enabled only by an explicit `--state-file`.
///
/// The query channel is the default read path because polling a file costs a
/// serialization and a write every interval even when nobody is looking.
pub(crate) async fn export_loop(manager: Arc<NativeInstanceManager>, path: PathBuf) {
    let mut tick = tokio::time::interval(EXPORT_INTERVAL);
    // Only the instance projection changes between snapshots; the timestamp
    // changes on every tick and is therefore excluded from the comparison.
    let mut last_instances: Option<Vec<u8>> = None;
    loop {
        tick.tick().await;
        let snapshot = collect_status(&manager).await;
        let instances = match serde_json::to_vec_pretty(&snapshot.instances) {
            Ok(instances) => instances,
            Err(error) => {
                log::warn!("failed to serialize status: {error:#}");
                continue;
            }
        };
        if last_instances.as_deref() == Some(instances.as_slice()) && fsutil::touch(&path).is_ok() {
            continue;
        }
        match serde_json::to_vec_pretty(&snapshot)
            .map_err(anyhow::Error::from)
            .and_then(|body| fsutil::write_atomic(&path, &body, true))
        {
            Ok(()) => last_instances = Some(instances),
            Err(error) => log::warn!("{error:#}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshots_survive_a_json_round_trip() {
        let snapshot = StatusSnapshot {
            pid: 7,
            updated_unix: 1_797_000_000,
            instances: vec![InstanceStatus {
                instance_id: "id".to_owned(),
                instance_name: "node-a".to_owned(),
                peer_id: 3_499_082_391,
                hostname: "node-a".to_owned(),
                running: true,
                ipv4: Some("10.144.144.1/24".to_owned()),
                peer_count: 2,
                direct_peer_count: 1,
                listeners: vec!["tcp://0.0.0.0:11010".to_owned()],
                error: None,
            }],
        };
        let text = serde_json::to_string(&snapshot).unwrap();
        let parsed: StatusSnapshot = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed.instances[0].direct_peer_count, 1);
        assert_eq!(parsed.instances[0].peer_count, 2);
        assert_eq!(parsed.instances[0].peer_id, 3_499_082_391);
    }

    #[test]
    fn older_exports_without_the_direct_count_still_parse() {
        let text = r#"{"pid":7,"updated_unix":1,"instances":[
            {"instance_id":"id","instance_name":"n","running":true,
             "ipv4":null,"peer_count":3,"listeners":[]}]}"#;
        let parsed: StatusSnapshot = serde_json::from_str(text).unwrap();
        assert_eq!(parsed.instances[0].direct_peer_count, 0);
        // A snapshot written before the local peer id was recorded still loads.
        assert_eq!(parsed.instances[0].peer_id, 0);
        assert_eq!(parsed.instances[0].error, None);
    }

    #[test]
    fn failed_instance_error_round_trips_and_is_omitted_when_absent() {
        let failed = InstanceStatus {
            instance_id: "id".to_owned(),
            instance_name: "node-b".to_owned(),
            peer_id: 1,
            hostname: "node-b".to_owned(),
            running: false,
            ipv4: None,
            peer_count: 0,
            direct_peer_count: 0,
            listeners: Vec::new(),
            error: Some("listener bound failed".to_owned()),
        };
        let text = serde_json::to_string(&failed).unwrap();
        assert!(
            text.contains(r#""error":"listener bound failed""#),
            "{text}"
        );
        let parsed: InstanceStatus = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed.error.as_deref(), Some("listener bound failed"));

        let healthy = InstanceStatus {
            error: None,
            running: true,
            ..failed
        };
        let text = serde_json::to_string(&healthy).unwrap();
        assert!(!text.contains("error"), "{text}");
    }
}
