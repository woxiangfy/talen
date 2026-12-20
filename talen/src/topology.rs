//! Topology projection for the management UI.
//!
//! The route table alone cannot say which nodes a peer's traffic crosses: each
//! row only names this node's next hop. The peer center's cached global map
//! has the missing links, so the view merges both with this node's live direct
//! set and derives every path with the same rules as `trace_path` (hop count
//! first, latency tie-break, relay-avoidance penalty, 500 ms placeholder).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use talen_native::{instance::factory::NativeInstanceManager, proto::core_peer::peer::Route};

use crate::projection::{
    build_adjacency, ipv4_cidr, path_latency_ms, route_is_direct, shortest_path_in,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub(crate) struct TopologyView {
    pub instance: String,
    pub local_peer_id: u32,
    /// Whether the peer-center global map had any entries.
    pub global_map: bool,
    /// The global map's view of this node's direct links disagrees with the
    /// live route/connection tables; the live set wins in this view.
    pub stale_self_report: bool,
    /// Nodes with no path from this node (unreachable in the merged graph).
    pub islands: Vec<u32>,
    pub nodes: Vec<TopologyNode>,
    pub edges: Vec<TopologyEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub(crate) struct TopologyNode {
    pub peer_id: u32,
    pub hostname: String,
    pub ipv4: Option<String>,
    pub local: bool,
    pub direct: bool,
    pub routed: bool,
    /// This node's chosen next hop for the peer (itself when local).
    pub next_hop: Option<u32>,
    pub cost: Option<i32>,
    pub path_latency_ms: Option<f64>,
    /// Hop count to the peer; `None` when unreachable.
    pub hops: Option<usize>,
    /// Peer ids after this node along the selected path (`[]` for local,
    /// `None` when unreachable).
    pub path: Option<Vec<u32>>,
    pub avoid_relay: bool,
    pub public_server: bool,
    pub in_global_map: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub(crate) struct TopologyEdge {
    pub a: u32,
    pub b: u32,
    /// `None` when neither side measured a latency for this link.
    pub latency_ms: Option<i32>,
    /// `"local"` for this node's live direct links, `"global"` otherwise.
    pub source: String,
}

/// What the topology needs to know about one connected peer, distilled from
/// `PeerSnapshot` without naming the kernel type here.
#[derive(Debug, Clone)]
pub(crate) struct LocalPeer {
    pub peer_id: u32,
    /// Holds at least one connection that is not closed.
    pub connected: bool,
    /// Latency of the preferred connection, when measured.
    pub latency_ms: Option<i32>,
}

/// Collects one view per running instance.
pub(crate) async fn collect_topology(manager: &NativeInstanceManager) -> Vec<TopologyView> {
    let mut out = Vec::new();
    for instance in manager.instances() {
        let node = instance.node_snapshot().await;
        let routes = instance.route_snapshots().await;
        let peers: Vec<LocalPeer> = instance
            .peer_snapshots()
            .await
            .into_iter()
            .map(|peer| {
                let default_label = peer.default_conn_id.as_ref().map(ToString::to_string);
                let connected = peer.conns.iter().any(|conn| !conn.is_closed);
                let conn = peer
                    .conns
                    .iter()
                    .find(|conn| Some(&conn.conn_id) == default_label.as_ref())
                    .or_else(|| peer.conns.iter().find(|conn| !conn.is_closed))
                    .or_else(|| peer.conns.first());
                let latency_ms = conn.and_then(|conn| conn.stats.as_ref()).and_then(|stats| {
                    (stats.latency_us > 0).then(|| {
                        i32::try_from((stats.latency_us / 1000).max(1)).unwrap_or(i32::MAX)
                    })
                });
                LocalPeer {
                    peer_id: peer.peer_id,
                    connected,
                    latency_ms,
                }
            })
            .collect();
        let global: HashMap<u32, HashMap<u32, i32>> = instance
            .global_peer_map_snapshot()
            .global_peer_map
            .into_iter()
            .map(|(peer_id, info)| {
                let neighbours = info
                    .direct_peers
                    .into_iter()
                    .map(|(neighbour, connected)| (neighbour, connected.latency_ms))
                    .collect();
                (peer_id, neighbours)
            })
            .collect();
        out.push(build_topology(
            instance.instance_name(),
            node.peer_id,
            &node.hostname,
            node.ipv4_addr.map(|addr| addr.to_string()),
            node.feature_flags.avoid_relay_data,
            node.feature_flags.is_public_server,
            routes,
            &peers,
            &global,
        ));
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_topology(
    instance: &str,
    local: u32,
    node_hostname: &str,
    node_ipv4: Option<String>,
    node_avoid_relay: bool,
    node_public_server: bool,
    routes: Vec<Route>,
    peers: &[LocalPeer],
    global: &HashMap<u32, HashMap<u32, i32>>,
) -> TopologyView {
    let routes: HashMap<u32, &Route> = routes.iter().map(|route| (route.peer_id, route)).collect();

    // Live one-hop set: route table says direct, or a connection is still up
    // even if its route has not been advertised yet. Mirrors `trace_path`.
    let mut live_direct: BTreeSet<u32> = routes
        .values()
        .filter(|route| route_is_direct(route))
        .map(|route| route.peer_id)
        .collect();
    live_direct.extend(
        peers
            .iter()
            .filter(|peer| peer.connected)
            .map(|peer| peer.peer_id),
    );
    live_direct.remove(&local);

    let local_latencies: HashMap<u32, i32> = peers
        .iter()
        .filter(|peer| live_direct.contains(&peer.peer_id))
        .filter_map(|peer| peer.latency_ms.map(|ms| (peer.peer_id, ms)))
        .collect();

    let mut global_nodes: BTreeSet<u32> = global.keys().copied().collect();
    for neighbours in global.values() {
        global_nodes.extend(neighbours.keys().copied());
    }
    let global_map = !global.is_empty();

    // The peer center caches reports for up to a minute; its picture of this
    // node's own links can be behind the live tables. Only the live set is
    // rendered as direct edges (and `build_adjacency` strips the stale ones).
    let reported_local_neighbours: BTreeSet<u32> = global
        .get(&local)
        .map(|neighbours| {
            neighbours
                .keys()
                .copied()
                .filter(|neighbour| *neighbour != local)
                .collect()
        })
        .unwrap_or_default();
    let stale_self_report = global_map && reported_local_neighbours != live_direct;

    let avoid_relay: BTreeSet<u32> = routes
        .values()
        .filter(|route| {
            route
                .feature_flag
                .as_ref()
                .is_some_and(|flags| flags.avoid_relay_data)
        })
        .map(|route| route.peer_id)
        .collect();

    let adjacency = build_adjacency(local, &live_direct, global);

    let mut ids: BTreeSet<u32> = global_nodes.clone();
    ids.extend(routes.keys().copied());
    ids.extend(peers.iter().map(|peer| peer.peer_id));
    ids.remove(&local);

    let mut islands = Vec::new();
    let mut nodes = Vec::with_capacity(ids.len() + 1);
    let ordered = std::iter::once(local).chain(ids);
    for peer_id in ordered {
        let is_local = peer_id == local;
        let route = routes.get(&peer_id).copied();
        let path = if is_local {
            Some(Vec::new())
        } else {
            shortest_path_in(
                &adjacency,
                local,
                peer_id,
                &avoid_relay,
                global,
                &local_latencies,
            )
        };
        if !is_local && path.is_none() {
            islands.push(peer_id);
        }
        let (hostname, ipv4) = if is_local {
            (node_hostname.to_owned(), node_ipv4.clone())
        } else {
            (
                route
                    .map(|route| route.hostname.clone())
                    .unwrap_or_default(),
                route.and_then(ipv4_cidr),
            )
        };
        let flags = route.and_then(|route| route.feature_flag.as_ref());
        let (avoid_relay, public_server) = if is_local {
            (node_avoid_relay, node_public_server)
        } else {
            (
                flags.is_some_and(|flags| flags.avoid_relay_data),
                flags.is_some_and(|flags| flags.is_public_server),
            )
        };
        let hops = path.as_ref().map(Vec::len);
        nodes.push(TopologyNode {
            peer_id,
            hostname,
            ipv4,
            local: is_local,
            direct: is_local || live_direct.contains(&peer_id),
            routed: is_local || route.is_some(),
            next_hop: if is_local {
                Some(local)
            } else {
                route.map(|route| route.next_hop_peer_id)
            },
            cost: if is_local {
                Some(0)
            } else {
                route.map(|route| route.cost)
            },
            path_latency_ms: if is_local {
                Some(0.0)
            } else {
                route.map(path_latency_ms)
            },
            hops,
            path,
            avoid_relay,
            public_server,
            in_global_map: global_nodes.contains(&peer_id),
        });
    }

    let mut edges: BTreeMap<(u32, u32), TopologyEdge> = BTreeMap::new();
    for peer_id in &live_direct {
        let (a, b) = ordered_pair(local, *peer_id);
        edges.insert(
            (a, b),
            TopologyEdge {
                a,
                b,
                latency_ms: local_latencies.get(peer_id).copied(),
                source: "local".to_owned(),
            },
        );
    }
    for (from, neighbours) in global {
        for (to, latency) in neighbours {
            if from == to || *from == local || *to == local {
                continue;
            }
            let (a, b) = ordered_pair(*from, *to);
            let latency = (*latency >= 0).then_some(*latency);
            match edges.get_mut(&(a, b)) {
                Some(existing) => match (existing.latency_ms, latency) {
                    (Some(old), Some(new)) => existing.latency_ms = Some(old.min(new)),
                    (None, Some(new)) => existing.latency_ms = Some(new),
                    _ => {}
                },
                None => {
                    edges.insert(
                        (a, b),
                        TopologyEdge {
                            a,
                            b,
                            latency_ms: latency,
                            source: "global".to_owned(),
                        },
                    );
                }
            }
        }
    }

    TopologyView {
        instance: instance.to_owned(),
        local_peer_id: local,
        global_map,
        stale_self_report,
        islands,
        nodes,
        edges: edges.into_values().collect(),
    }
}

fn ordered_pair(left: u32, right: u32) -> (u32, u32) {
    if left <= right {
        (left, right)
    } else {
        (right, left)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(peer_id: u32, next_hop: u32, cost: i32) -> Route {
        Route {
            peer_id,
            next_hop_peer_id: next_hop,
            cost,
            ..Default::default()
        }
    }

    fn topology(edges: &[(u32, &[(u32, i32)])]) -> HashMap<u32, HashMap<u32, i32>> {
        edges
            .iter()
            .map(|(node, neighbours)| {
                (
                    *node,
                    neighbours.iter().copied().collect::<HashMap<u32, i32>>(),
                )
            })
            .collect()
    }

    fn peer(peer_id: u32, connected: bool, latency_ms: Option<i32>) -> LocalPeer {
        LocalPeer {
            peer_id,
            connected,
            latency_ms,
        }
    }

    fn view(
        local: u32,
        routes: Vec<Route>,
        peers: &[LocalPeer],
        global: &HashMap<u32, HashMap<u32, i32>>,
    ) -> TopologyView {
        build_topology(
            "node-a",
            local,
            "node-a",
            Some("10.144.144.1/24".to_owned()),
            false,
            false,
            routes,
            peers,
            global,
        )
    }

    fn node(view: &TopologyView, peer_id: u32) -> &TopologyNode {
        view.nodes
            .iter()
            .find(|node| node.peer_id == peer_id)
            .unwrap_or_else(|| panic!("node {peer_id} missing"))
    }

    fn edge(view: &TopologyView, left: u32, right: u32) -> &TopologyEdge {
        let (a, b) = ordered_pair(left, right);
        view.edges
            .iter()
            .find(|edge| edge.a == a && edge.b == b)
            .unwrap_or_else(|| panic!("edge {left}-{right} missing"))
    }

    #[test]
    fn three_node_chain_reports_paths_latency_and_edge_sources() {
        // 1 (local) - 2 - 3: 3 is reachable only through 2.
        let mut direct = route(2, 2, 1);
        direct.hostname = "hub".to_owned();
        let mut relayed = route(3, 2, 2);
        relayed.hostname = "leaf".to_owned();
        let global = topology(&[(1, &[(2, 3)]), (2, &[(1, 3), (3, 9)]), (3, &[(2, 9)])]);
        let view = view(
            1,
            vec![direct, relayed],
            &[peer(2, true, Some(3)), peer(3, false, None)],
            &global,
        );

        assert_eq!(view.instance, "node-a");
        assert_eq!(view.local_peer_id, 1);
        assert!(view.global_map);
        assert!(!view.stale_self_report);
        assert!(view.islands.is_empty());

        let local = node(&view, 1);
        assert!(local.local && local.direct && local.routed);
        assert_eq!(local.path, Some(vec![]));
        assert_eq!(local.hops, Some(0));
        assert_eq!(local.next_hop, Some(1));
        assert_eq!(local.cost, Some(0));
        assert_eq!(local.path_latency_ms, Some(0.0));
        assert_eq!(local.hostname, "node-a");
        assert_eq!(local.ipv4.as_deref(), Some("10.144.144.1/24"));

        let hub = node(&view, 2);
        assert!(hub.direct && !hub.local);
        assert_eq!(hub.path, Some(vec![2]));
        assert_eq!(hub.hops, Some(1));
        assert_eq!(hub.hostname, "hub");

        let leaf = node(&view, 3);
        assert!(!leaf.direct);
        assert_eq!(leaf.path, Some(vec![2, 3]));
        assert_eq!(leaf.hops, Some(2));
        assert_eq!(leaf.next_hop, Some(2));

        // Local edge comes from live stats; global edge from the peer center.
        let local_edge = edge(&view, 1, 2);
        assert_eq!(local_edge.source, "local");
        assert_eq!(local_edge.latency_ms, Some(3));
        let global_edge = edge(&view, 2, 3);
        assert_eq!(global_edge.source, "global");
        assert_eq!(global_edge.latency_ms, Some(9));

        // Deterministic order: local first, then ascending peer id.
        let order: Vec<u32> = view.nodes.iter().map(|node| node.peer_id).collect();
        assert_eq!(order, vec![1, 2, 3]);
    }

    #[test]
    fn disconnected_nodes_are_islands_without_paths() {
        // 8 and 9 know each other but have no edge to this node.
        let global = topology(&[
            (1, &[(2, 1)]),
            (2, &[(1, 1)]),
            (8, &[(9, 4)]),
            (9, &[(8, 4)]),
        ]);
        let view = view(1, vec![route(2, 2, 1)], &[peer(2, true, Some(1))], &global);
        assert_eq!(view.islands, vec![8, 9]);
        for id in [8, 9] {
            let node = node(&view, id);
            assert!(!node.direct && !node.routed);
            assert_eq!(node.path, None);
            assert_eq!(node.hops, None);
            assert_eq!(node.next_hop, None);
            assert_eq!(node.cost, None);
            assert_eq!(node.path_latency_ms, None);
            assert!(node.in_global_map);
        }
    }

    #[test]
    fn stale_global_local_edges_lose_to_the_live_set() {
        // The cached map still says 1-2 is direct, but 2 dropped and 3 is the
        // live neighbour. The old direct edge must not survive.
        let global = topology(&[
            (1, &[(2, 3)]),
            (2, &[(1, 3), (3, 4)]),
            (3, &[(1, 11), (2, 4)]),
        ]);
        let routes = vec![route(3, 3, 1), route(2, 3, 2)];
        let view = view(
            1,
            routes,
            &[peer(3, true, Some(11)), peer(2, false, None)],
            &global,
        );
        assert!(view.stale_self_report);
        assert!(!node(&view, 2).direct);
        assert!(node(&view, 3).direct);
        // Path to 2 now goes through 3 (two hops), not a stale one-hop link.
        assert_eq!(node(&view, 2).path, Some(vec![3, 2]));
        assert_eq!(edge(&view, 1, 3).source, "local");
        assert_eq!(edge(&view, 1, 3).latency_ms, Some(11));
        // No local edge to 2 exists; edges to 1 only come from the live set.
        assert!(view.edges.iter().all(|edge| !(edge.a == 1 && edge.b == 2)));
        assert_eq!(edge(&view, 2, 3).source, "global");
    }

    #[test]
    fn empty_global_map_degrades_to_local_links_and_relay_next_hops() {
        let routes = vec![
            route(2, 2, 1),
            route(5, 2, 2), // relayed peer without global edges
        ];
        let view = view(1, routes, &[peer(2, true, Some(7))], &HashMap::new());
        assert!(!view.global_map);
        assert!(!view.stale_self_report);
        // 5 is routed but has no graph path without the global map.
        assert_eq!(view.islands, vec![5]);
        let relayed = node(&view, 5);
        assert!(relayed.routed && !relayed.direct);
        assert_eq!(relayed.path, None);
        assert_eq!(relayed.next_hop, Some(2));
        // Direct peer is still reachable through the live edge.
        assert_eq!(node(&view, 2).path, Some(vec![2]));
        assert_eq!(node(&view, 2).hops, Some(1));
        assert!(!node(&view, 2).in_global_map);
    }

    #[test]
    fn a_single_node_has_no_edges_or_islands() {
        let view = view(1, Vec::new(), &[], &HashMap::new());
        assert_eq!(view.nodes.len(), 1);
        assert!(view.nodes[0].local);
        assert!(view.edges.is_empty());
        assert!(view.islands.is_empty());
        assert!(!view.global_map);
    }

    #[test]
    fn edge_dedup_keeps_the_smaller_latency_and_drops_self_loops() {
        // Both sides report 2-3 with different latencies; a self loop is noise.
        let global = topology(&[
            (1, &[(2, 1)]),
            (2, &[(1, 1), (3, 20), (2, 5)]),
            (3, &[(2, 8)]),
        ]);
        let view = view(1, vec![route(2, 2, 1)], &[peer(2, true, Some(1))], &global);
        let merged = edge(&view, 2, 3);
        assert_eq!(merged.latency_ms, Some(8));
        assert_eq!(merged.source, "global");
        assert!(view.edges.iter().all(|edge| edge.a != edge.b));
        // Each undirected pair appears once.
        let mut pairs: Vec<(u32, u32)> = view.edges.iter().map(|edge| (edge.a, edge.b)).collect();
        let total = pairs.len();
        pairs.dedup();
        assert_eq!(pairs.len(), total);
    }

    #[test]
    fn feature_flags_and_local_latency_are_derived_from_the_right_source() {
        let mut public = route(2, 2, 1);
        public.feature_flag = Some(talen_native::proto::common::PeerFeatureFlag {
            is_public_server: true,
            avoid_relay_data: true,
            ..Default::default()
        });
        let global = topology(&[(1, &[(2, 1)]), (2, &[(1, 1)])]);
        let view = build_topology(
            "node-a",
            1,
            "node-a",
            None,
            true, // local avoid_relay
            false,
            vec![public],
            &[peer(2, true, None)],
            &global,
        );
        let local = node(&view, 1);
        assert!(local.avoid_relay);
        assert!(!local.public_server);
        let peer = node(&view, 2);
        assert!(peer.avoid_relay);
        assert!(peer.public_server);
        // A direct link with no measured stats is still drawn, just without
        // a fabricated latency number.
        assert_eq!(edge(&view, 1, 2).latency_ms, None);
    }

    #[test]
    fn a_direct_route_counts_as_direct_without_an_open_connection() {
        // A peer whose route is direct (cost 1) counts as direct even when the
        // connection snapshot has no open connection (e.g. just closed).
        let global = topology(&[(1, &[(2, 1)]), (2, &[(1, 1)])]);
        let view = view(1, vec![route(2, 2, 1)], &[peer(2, false, None)], &global);
        assert!(node(&view, 2).direct);
        assert_eq!(node(&view, 2).path, Some(vec![2]));
    }

    #[test]
    fn path_avoids_relay_nodes_when_an_alternative_exists() {
        // Diamond: 2 is cheaper but refuses to relay; path must take 3.
        let mut avoid = route(2, 2, 1);
        avoid.feature_flag = Some(talen_native::proto::common::PeerFeatureFlag {
            avoid_relay_data: true,
            ..Default::default()
        });
        let routes = vec![avoid, route(3, 3, 1), route(4, 2, 2)];
        let global = topology(&[
            (1, &[(2, 1), (3, 1)]),
            (2, &[(1, 2), (4, 1)]),
            (3, &[(1, 3), (4, 1)]),
            (4, &[(2, 1), (3, 1)]),
        ]);
        let view = view(
            1,
            routes,
            &[peer(2, true, Some(1)), peer(3, true, Some(1))],
            &global,
        );
        assert_eq!(node(&view, 4).path, Some(vec![3, 4]));
        assert!(node(&view, 2).avoid_relay);
    }

    #[test]
    fn merged_view_is_deterministic_across_rebuilds() {
        let global = topology(&[(1, &[(2, 2)]), (2, &[(1, 2), (3, 5)]), (3, &[(2, 5)])]);
        let routes = vec![route(2, 2, 1), route(3, 2, 2)];
        let peers = [peer(2, true, Some(2))];
        let first = view(1, routes.clone(), &peers, &global);
        let second = view(1, routes, &peers, &global);
        assert_eq!(first, second);
        let json = serde_json::to_string(&first).unwrap();
        let parsed: TopologyView = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, first);
    }
}
