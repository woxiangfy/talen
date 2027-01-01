//! Read-only peer and route projections.
//!
//! Both the management UI (`/api/peers`, `/api/routes`) and the on-demand query
//! channel (`peers`, `routes`) read from these projections, so the
//! two surfaces cannot drift apart.

use std::collections::{BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use talen_native::common::p2p_display::{p2p_mode_label, p2p_mode_label_opt};
use talen_native::instance::factory::NativeInstanceManager;
use talen_native::proto::core_peer::peer::Route;

/// The peer set is the union of two tables: the route table lists everyone the
/// node can reach, the connection table lists everyone it holds a socket to.
/// Neither is a superset of the other — a relayed peer has a route but no
/// connection, a freshly connected peer may have a connection before its route
/// is advertised — so every surface that reports peers must merge both.
pub(crate) fn merge_peer_ids(
    routes: impl IntoIterator<Item = u32>,
    peers: impl IntoIterator<Item = u32>,
) -> Vec<u32> {
    let ids: BTreeSet<u32> = routes.into_iter().chain(peers).collect();
    ids.into_iter().collect()
}

/// Whether this node reaches the peer in one hop, i.e. its own traffic is the
/// peer's traffic. A successful NAT punch is a one-hop path, so it counts.
///
/// Deliberately **not** `directly_connected_conns`: the kernel builds that list
/// from connections whose origin is not a hole punch (`peers/conn/peer.rs`,
/// `get_directly_connections`), so a punched peer would be reported as relayed
/// while its route cost is 1. Cost 1 is exactly "next hop is the peer itself".
pub(crate) fn route_is_direct(route: &Route) -> bool {
    route.next_hop_peer_id == route.peer_id
}

/// One peer with every connection it currently holds.
// `ui`-only: the mini build has no `/api/peers`, and cfg keeps its absence from
// turning into dead-code noise in that build.
#[cfg(feature = "ui")]
#[derive(Serialize)]
pub(crate) struct PeerEntry {
    instance: String,
    peer_id: u32,
    hostname: String,
    ipv4: Option<String>,
    directly_connected: bool,
    next_hop: Option<u32>,
    cost: Option<i32>,
    tunnel: String,
    p2p: String,
    version: String,
    latency_ms: f64,
    loss_rate: f32,
    rx_bytes: u64,
    tx_bytes: u64,
    conns: Vec<ConnEntry>,
}

#[cfg(feature = "ui")]
#[derive(Serialize)]
struct ConnEntry {
    conn_id: String,
    peer_id: u32,
    network_name: String,
    tunnel: String,
    is_client: bool,
    is_closed: bool,
    loss_rate: f32,
    latency_ms: f64,
    rx_bytes: u64,
    tx_bytes: u64,
    rx_packets: u64,
    tx_packets: u64,
}

#[cfg(feature = "ui")]
pub(crate) async fn collect_peers(manager: &NativeInstanceManager) -> Vec<PeerEntry> {
    let mut out = Vec::new();
    for instance in manager.instances() {
        let instance_name = instance.instance_name().to_owned();
        let peers: HashMap<u32, _> = instance
            .peer_snapshots()
            .await
            .into_iter()
            .map(|peer| (peer.peer_id, peer))
            .collect();
        // A peer reached through a relay holds no connection of its own, so the
        // peer set cannot come from the connection table alone: it would list
        // the direct neighbours and hide everyone behind them.
        let route_vec = instance.route_snapshots().await;
        let routes: HashMap<u32, _> = route_vec
            .iter()
            .map(|route| (route.peer_id, route))
            .collect();

        for peer_id in merge_peer_ids(
            route_vec.iter().map(|route| route.peer_id),
            peers.keys().copied(),
        ) {
            let peer = peers.get(&peer_id);
            let route = routes.get(&peer_id).copied();
            let default_conn_id = peer
                .and_then(|peer| peer.default_conn_id.as_ref())
                .map(ToString::to_string);
            let preferred = peer.and_then(|peer| {
                peer.conns
                    .iter()
                    .find(|conn| Some(&conn.conn_id) == default_conn_id.as_ref())
                    .or_else(|| peer.conns.iter().find(|conn| !conn.is_closed))
                    .or_else(|| peer.conns.first())
            });
            let preferred_stats = preferred.and_then(|conn| conn.stats.as_ref());
            let conns = peer
                .map(|peer| {
                    peer.conns
                        .iter()
                        .map(|conn| {
                            let stats = conn.stats.as_ref();
                            ConnEntry {
                                conn_id: conn.conn_id.clone(),
                                peer_id: conn.peer_id,
                                network_name: conn.network_name.clone(),
                                tunnel: conn
                                    .tunnel
                                    .as_ref()
                                    .map(|tunnel| tunnel.tunnel_type.clone())
                                    .unwrap_or_default(),
                                is_client: conn.is_client,
                                is_closed: conn.is_closed,
                                loss_rate: conn.loss_rate,
                                latency_ms: stats
                                    .map(|s| s.latency_us as f64 / 1000.0)
                                    .unwrap_or(0.0),
                                rx_bytes: stats.map(|s| s.rx_bytes).unwrap_or(0),
                                tx_bytes: stats.map(|s| s.tx_bytes).unwrap_or(0),
                                rx_packets: stats.map(|s| s.rx_packets).unwrap_or(0),
                                tx_packets: stats.map(|s| s.tx_packets).unwrap_or(0),
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();
            out.push(PeerEntry {
                instance: instance_name.clone(),
                peer_id,
                hostname: route
                    .map(|route| route.hostname.clone())
                    .unwrap_or_default(),
                ipv4: route.and_then(ipv4_cidr),
                directly_connected: route.map(route_is_direct).unwrap_or_else(|| {
                    peer.is_some_and(|peer| peer.conns.iter().any(|conn| !conn.is_closed))
                }),
                next_hop: route.map(|route| route.next_hop_peer_id),
                cost: route.map(|route| route.cost),
                tunnel: preferred
                    .and_then(|conn| conn.tunnel.as_ref())
                    .map(|tunnel| tunnel.tunnel_type.clone())
                    .unwrap_or_default(),
                p2p: p2p_mode_label_opt(route.and_then(|route| route.feature_flag.as_ref())),
                version: route.map(|route| route.version.clone()).unwrap_or_default(),
                latency_ms: preferred_stats
                    .map(|stats| stats.latency_us as f64 / 1000.0)
                    .unwrap_or_default(),
                loss_rate: preferred.map(|conn| conn.loss_rate).unwrap_or_default(),
                rx_bytes: preferred_stats
                    .map(|stats| stats.rx_bytes)
                    .unwrap_or_default(),
                tx_bytes: preferred_stats
                    .map(|stats| stats.tx_bytes)
                    .unwrap_or_default(),
                conns,
            });
        }
    }
    out
}

/// The kernel's end-to-end path metric, in milliseconds.
///
/// `Route::path_latency` is the sum of the per-link costs the route cost
/// function assigned, and that function already reports **milliseconds**
/// (`peers/peer_center/instance.rs` → `directed_cost` returns
/// `DirectConnectedPeerInfo::latency_ms`, which `conn/peer_map.rs` fills with
/// `max(1, latency_us / 1000)`). Upstream `easytier-cli` prints the field as-is,
/// so the `/ 1000` that used to live here reported a 501 ms path as 0.5 ms.
///
/// One caveat worth knowing when reading the number: a link the peer center has
/// never reported a latency for costs 500, so a total that lands on a multiple
/// of 500 usually means "not measured yet" rather than "half a second".
pub(crate) fn path_latency_ms(route: &Route) -> f64 {
    route
        .path_latency_latency_first
        .unwrap_or(route.path_latency) as f64
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct RouteEntry {
    pub(crate) instance: String,
    pub(crate) peer_id: u32,
    pub(crate) hostname: String,
    pub(crate) ipv4: Option<String>,
    pub(crate) next_hop_peer_id: u32,
    pub(crate) cost: i32,
    pub(crate) path_latency_ms: f64,
    pub(crate) proxy_cidrs: Vec<String>,
    pub(crate) version: String,
}

pub(crate) async fn collect_routes(manager: &NativeInstanceManager) -> Vec<RouteEntry> {
    let mut out = Vec::new();
    for instance in manager.instances() {
        let instance_name = instance.instance_name().to_owned();
        // Neither table contains this node — the kernel's `list_routes` skips
        // `my_peer_id` and the connection table only holds sockets to peers — so
        // its own row is built from the snapshot and put first, exactly where
        // `easytier-cli` prints its `Local` row. That is also what makes every
        // `next_hop` value in the table resolve against a visible row.
        let node = instance.node_snapshot().await;
        out.push(RouteEntry {
            instance: instance_name.clone(),
            peer_id: node.peer_id,
            hostname: node.hostname,
            ipv4: node.ipv4_addr.map(|inet| inet.to_string()),
            next_hop_peer_id: node.peer_id,
            // No hop at all; every kernel route costs at least 1.
            cost: 0,
            path_latency_ms: 0.0,
            proxy_cidrs: node
                .proxy_networks
                .iter()
                .map(|network| format!("{}/{}", network.real.address, network.real.prefix_len))
                .collect(),
            version: node.version,
        });
        for route in instance.route_snapshots().await {
            let ipv4 = ipv4_cidr(&route);
            let path_latency_ms = path_latency_ms(&route);
            out.push(RouteEntry {
                instance: instance_name.clone(),
                peer_id: route.peer_id,
                hostname: route.hostname,
                ipv4,
                next_hop_peer_id: route.next_hop_peer_id,
                cost: route.cost,
                path_latency_ms,
                proxy_cidrs: route.proxy_cidrs,
                version: route.version,
            });
        }
    }
    out
}

/// One row of the `peers` table: the peer's route attributes joined with
/// the counters of its preferred connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PeerRow {
    pub instance: String,
    pub peer_id: u32,
    pub ipv4: Option<String>,
    pub hostname: String,
    /// `None` when the peer is connected but not yet in the route table; the
    /// difference matters, because 0 is a meaningful cost (the local node).
    pub cost: Option<i32>,
    pub latency_ms: f64,
    pub loss_rate: f32,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub tunnel: String,
    /// Advertised `[p2p]` role (`off`, `direct(udp)`, `reflector`, `both(...)`,
    /// `legacy` for peers without in-band direct). Reconstructed from the
    /// peer's feature bits; says nothing about whether a direct tunnel exists
    /// right now — that is `direct`.
    pub p2p: String,
    pub nat: String,
    pub version: String,
    pub direct: bool,
    /// The peer this row is reached through; equal to `peer_id` when direct.
    pub next_hop: Option<u32>,
}

/// Sorts like `easytier-cli peer`: public servers first, then by address, so
/// two outputs of the same network line up.
fn sort_key(route: Option<&Route>, peer_id: u32) -> (bool, u32, u32) {
    let public_server = route
        .and_then(|route| route.feature_flag.as_ref())
        .is_some_and(|flag| flag.is_public_server);
    let addr = route
        .and_then(|route| route.ipv4_addr.as_ref())
        .and_then(|inet| inet.address.as_ref())
        .map(|address| address.addr)
        .unwrap_or(u32::MAX);
    (!public_server, addr, peer_id)
}

pub(crate) async fn collect_peer_rows(manager: &NativeInstanceManager) -> Vec<PeerRow> {
    let mut out = Vec::new();
    for instance in manager.instances() {
        let instance_name = instance.instance_name().to_owned();
        let node = instance.node_snapshot().await;
        out.push(PeerRow {
            instance: instance_name.clone(),
            peer_id: node.peer_id,
            ipv4: node.ipv4_addr.map(|inet| inet.to_string()),
            hostname: node.hostname,
            // Cost 0 is this node: no hop at all, and every peer costs ≥ 1.
            cost: Some(0),
            latency_ms: 0.0,
            loss_rate: 0.0,
            rx_bytes: 0,
            tx_bytes: 0,
            tunnel: String::new(),
            p2p: p2p_mode_label(&node.feature_flags),
            nat: nat_type_name(node.stun_info.udp_nat_type).to_owned(),
            version: node.version,
            direct: true,
            next_hop: Some(node.peer_id),
        });
        // Routes are the authoritative peer list. Iterating connections instead
        // lists only the direct neighbours and silently drops every peer behind
        // a relay, which in a real network is most of them.
        let routes: HashMap<u32, _> = instance
            .route_snapshots()
            .await
            .into_iter()
            .map(|route| (route.peer_id, route))
            .collect();
        let peers: HashMap<u32, _> = instance
            .peer_snapshots()
            .await
            .into_iter()
            .map(|peer| (peer.peer_id, peer))
            .collect();

        let mut rows = merge_peer_ids(routes.keys().copied(), peers.keys().copied())
            .into_iter()
            .map(|peer_id| {
                let route = routes.get(&peer_id);
                let peer = peers.get(&peer_id);
                // The default connection is the one the kernel routes through;
                // when it is gone, fall back to any live connection before
                // giving up on the counters entirely.
                let default_conn_id = peer
                    .and_then(|peer| peer.default_conn_id.as_ref())
                    .map(ToString::to_string);
                let conn = peer.and_then(|peer| {
                    peer.conns
                        .iter()
                        .find(|conn| Some(&conn.conn_id) == default_conn_id.as_ref())
                        .or_else(|| peer.conns.iter().find(|conn| !conn.is_closed))
                        .or_else(|| peer.conns.first())
                });
                let stats = conn.and_then(|conn| conn.stats.as_ref());

                let cost = route.map(|route| route.cost);
                // Same rule as `easytier-cli peer`: a one-hop peer is measured
                // on its own connection, a relayed one on the path the kernel
                // picked for latency, falling back to the least-hop path when
                // the peer does not advertise that metric. Both branches are
                // already milliseconds — see `path_latency_ms`.
                let latency_ms = if cost == Some(1) {
                    stats.map(|stats| stats.latency_us as f64 / 1000.0)
                } else {
                    route.map(path_latency_ms)
                }
                .unwrap_or_default();

                let row = PeerRow {
                    instance: instance_name.clone(),
                    peer_id,
                    ipv4: route.and_then(ipv4_cidr),
                    hostname: route
                        .map(|route| route.hostname.clone())
                        .unwrap_or_default(),
                    cost,
                    latency_ms,
                    loss_rate: conn.map(|conn| conn.loss_rate).unwrap_or_default(),
                    rx_bytes: stats.map(|stats| stats.rx_bytes).unwrap_or_default(),
                    tx_bytes: stats.map(|stats| stats.tx_bytes).unwrap_or_default(),
                    tunnel: conn
                        .and_then(|conn| conn.tunnel.as_ref())
                        .map(|tunnel| tunnel.tunnel_type.clone())
                        .unwrap_or_default(),
                    p2p: p2p_mode_label_opt(route.and_then(|route| route.feature_flag.as_ref())),
                    nat: route
                        .and_then(|route| route.stun_info.as_ref())
                        .map(|stun| nat_type_name(stun.udp_nat_type).to_owned())
                        .unwrap_or_default(),
                    version: route.map(|route| route.version.clone()).unwrap_or_default(),
                    direct: route.map(route_is_direct).unwrap_or_else(|| {
                        peer.is_some_and(|peer| peer.conns.iter().any(|conn| !conn.is_closed))
                    }),
                    next_hop: route.map(|route| route.next_hop_peer_id),
                };
                (sort_key(route, peer_id), row)
            })
            .collect::<Vec<_>>();
        rows.sort_by(|left, right| left.0.cmp(&right.0));
        out.extend(rows.into_iter().map(|(_, row)| row));
    }
    out
}

pub(crate) fn ipv4_cidr(route: &talen_native::proto::core_peer::peer::Route) -> Option<String> {
    route.ipv4_addr.as_ref().and_then(|inet| {
        inet.address.as_ref().map(|address| {
            format!(
                "{}/{}",
                std::net::Ipv4Addr::from(address.addr),
                inet.network_length
            )
        })
    })
}

/// Mirrors the kernel's `AVOID_RELAY_COST` (`i32::MAX`): an edge leaving a node
/// that refuses to relay data costs this much, so the search avoids it whenever
/// any alternative exists.
const AVOID_RELAY_COST: u64 = i32::MAX as u64;

/// Rebuilds the full forwarding path from the peer center's global topology.
///
/// The route table alone cannot answer "which nodes does my traffic cross": a
/// peer's `next_hop_peer_id` is the neighbour **this** node hands traffic to, so
/// every remote peer reports the same first hop and walking that chain
/// backwards collapses any path of three hops or more into "first hop →
/// target". The intermediate nodes only exist in the global peer map, which
/// every node already caches and refreshes every 10–15 s — so the path can be
/// rebuilt locally, without asking anyone and without sending a packet.
///
/// The search mirrors the kernel's `gen_next_hop_map_with_least_hop`, which
/// minimises hop count first and latency only among the equally short paths.
/// Two details make that match rather than approximate:
///
/// * **Relay avoidance.** An edge leaving a node with `avoid_relay_data` costs
///   `AVOID_RELAY_COST` extra hops, exactly as the kernel's
///   `normalize_edge_cost` does. Without this the rebuilt path happily crosses
///   a node that will not forward the traffic — measured on a diamond topology,
///   the kernel chose one branch and an earlier version of this function chose
///   the other.
/// * **The 500 ms placeholder.** A link the peer center has never measured
///   counts as 500 ms, matching `RouteCostCalculatorImpl::calculate_cost`.
///
/// `local_neighbours` is this node's own one-hop set and overrides the cached
/// map, which lags behind connections made or dropped since the last sync.
///
/// The result can still differ from the kernel when the kernel's OSPF adjacency
/// (`conn_map`, exchanged by `SyncRouteInfo`) knows an edge the peer center's
/// report does not, or when a peer is suppressed. Callers compare the first hop
/// against `next_hop_peer_id` to catch that.
#[cfg(test)]
pub(crate) fn shortest_path(
    local: u32,
    target: u32,
    local_neighbours: &BTreeSet<u32>,
    avoid_relay: &BTreeSet<u32>,
    global: &HashMap<u32, HashMap<u32, i32>>,
) -> Option<Vec<u32>> {
    shortest_path_with_costs(
        local,
        target,
        local_neighbours,
        avoid_relay,
        global,
        &HashMap::new(),
    )
}

/// Builds the undirected merged adjacency once so a caller computing paths to
/// many targets (the topology projection) does not rebuild it per target.
///
/// Edges touching `local` come solely from `local_neighbours`: the peer
/// center's cached report also contains this node's own links, and those lag
/// behind connections made or dropped since (up to a minute plus its cleanup
/// window). Leaving a stale global copy in place would let a dead link be
/// chosen as a one-hop path.
pub(crate) fn build_adjacency(
    local: u32,
    local_neighbours: &BTreeSet<u32>,
    global: &HashMap<u32, HashMap<u32, i32>>,
) -> HashMap<u32, BTreeSet<u32>> {
    let mut adjacency: HashMap<u32, BTreeSet<u32>> = HashMap::new();
    for (from, neighbours) in global {
        for to in neighbours.keys() {
            if *from == local || *to == local || from == to {
                continue;
            }
            adjacency.entry(*from).or_default().insert(*to);
            adjacency.entry(*to).or_default().insert(*from);
        }
    }
    for peer_id in local_neighbours {
        if *peer_id == local {
            continue;
        }
        adjacency.entry(local).or_default().insert(*peer_id);
        adjacency.entry(*peer_id).or_default().insert(local);
    }
    adjacency
}

/// Dijkstra over an already-built adjacency; see [`shortest_path`] for rules.
///
/// `local_latencies` carries this node's live link latencies for its direct
/// neighbours (milliseconds), overriding the cached map just like the
/// neighbour set does; a missing entry costs the 500 ms placeholder.
pub(crate) fn shortest_path_in(
    adjacency: &HashMap<u32, BTreeSet<u32>>,
    local: u32,
    target: u32,
    avoid_relay: &BTreeSet<u32>,
    global: &HashMap<u32, HashMap<u32, i32>>,
    local_latencies: &HashMap<u32, i32>,
) -> Option<Vec<u32>> {
    if local == target {
        return Some(Vec::new());
    }

    let latency = |from: u32, to: u32| -> u64 {
        let millis = if from == local || to == local {
            let other = if from == local { to } else { from };
            local_latencies.get(&other).copied()
        } else {
            global
                .get(&from)
                .and_then(|neighbours| neighbours.get(&to))
                .or_else(|| global.get(&to).and_then(|neighbours| neighbours.get(&from)))
                .copied()
        };
        millis
            .filter(|millis| *millis >= 0)
            .map_or(500, |millis| millis as u64)
    };

    // Hops are counted on the *leaving* node, because that is where the kernel
    // puts the relay penalty: a node that will not forward data makes every
    // edge out of it expensive.
    let hop_cost = |from: u32| -> u64 {
        if avoid_relay.contains(&from) {
            AVOID_RELAY_COST
        } else {
            1
        }
    };

    // Lexicographic Dijkstra on `(hops, latency)`: a tuple compares hop count
    // first, which is exactly "shortest path, then fastest of the shortest".
    let mut best: HashMap<u32, (u64, u64)> = HashMap::new();
    let mut previous: HashMap<u32, u32> = HashMap::new();
    let mut queue = std::collections::BinaryHeap::new();

    best.insert(local, (0, 0));
    queue.push(std::cmp::Reverse((0u64, 0u64, local)));

    while let Some(std::cmp::Reverse((hops, cost, current))) = queue.pop() {
        if best.get(&current) != Some(&(hops, cost)) {
            continue; // a cheaper route to `current` was found after this entry
        }
        if current == target {
            break;
        }
        for next in adjacency.get(&current).into_iter().flatten() {
            let candidate = (hops + hop_cost(current), cost + latency(current, *next));
            if best.get(next).is_none_or(|known| candidate < *known) {
                best.insert(*next, candidate);
                previous.insert(*next, current);
                queue.push(std::cmp::Reverse((candidate.0, candidate.1, *next)));
            }
        }
    }

    best.get(&target)?;

    let mut path = Vec::new();
    let mut current = target;
    while current != local {
        path.push(current);
        current = *previous.get(&current)?;
    }
    path.reverse();
    Some(path)
}

/// One-shot [`shortest_path`] that also feeds this node's live link latencies
/// into the search (used by [`trace_path`] and the topology projection).
pub(crate) fn shortest_path_with_costs(
    local: u32,
    target: u32,
    local_neighbours: &BTreeSet<u32>,
    avoid_relay: &BTreeSet<u32>,
    global: &HashMap<u32, HashMap<u32, i32>>,
    local_latencies: &HashMap<u32, i32>,
) -> Option<Vec<u32>> {
    if local == target {
        return Some(Vec::new());
    }
    let adjacency = build_adjacency(local, local_neighbours, global);
    shortest_path_in(
        &adjacency,
        local,
        target,
        avoid_relay,
        global,
        local_latencies,
    )
}

/// Gathers the inputs [`shortest_path`] needs and runs it for one instance.
///
/// Returns `None` when the peer is unreachable, and `Some(vec![])` when the
/// target is this node itself.
pub(crate) async fn trace_path(
    manager: &NativeInstanceManager,
    instance_name: Option<&str>,
    target: u32,
) -> Option<Vec<u32>> {
    let instance = manager
        .instances()
        .into_iter()
        .find(|instance| instance_name.is_none_or(|name| instance.instance_name() == name))?;

    let local = instance.peer_id();
    if local == target {
        return Some(Vec::new());
    }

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

    let routes = instance.route_snapshots().await;
    // Live direct set: the route table's direct rows plus any peer still
    // holding an open connection (its route may not be advertised yet).
    let mut local_neighbours: BTreeSet<u32> = routes
        .iter()
        .filter(|route| route_is_direct(route))
        .map(|route| route.peer_id)
        .collect();
    let mut local_latencies: HashMap<u32, i32> = HashMap::new();
    for peer in instance.peer_snapshots().await {
        if peer.conns.iter().any(|conn| !conn.is_closed) {
            local_neighbours.insert(peer.peer_id);
        }
        let default_label = peer.default_conn_id.as_ref().map(ToString::to_string);
        let conn = peer
            .conns
            .iter()
            .find(|conn| Some(&conn.conn_id) == default_label.as_ref())
            .or_else(|| peer.conns.iter().find(|conn| !conn.is_closed))
            .or_else(|| peer.conns.first());
        if let Some(latency_us) = conn
            .and_then(|conn| conn.stats.as_ref())
            .map(|stats| stats.latency_us)
            .filter(|latency_us| *latency_us > 0)
        {
            let millis = i32::try_from((latency_us / 1000).max(1)).unwrap_or(i32::MAX);
            local_latencies.insert(peer.peer_id, millis);
        }
    }
    local_neighbours.remove(&local);
    // The kernel builds this set from `RoutePeerInfo.feature_flag`, which the
    // route table exposes; the peer center's map does not carry it.
    let avoid_relay: BTreeSet<u32> = routes
        .iter()
        .filter(|route| {
            route
                .feature_flag
                .as_ref()
                .is_some_and(|flags| flags.avoid_relay_data)
        })
        .map(|route| route.peer_id)
        .collect();

    shortest_path_with_costs(
        local,
        target,
        &local_neighbours,
        &avoid_relay,
        &global,
        &local_latencies,
    )
}

/// Mirrors `common.NatType`; unknown values stay readable instead of panicking.
fn nat_type_name(value: i32) -> &'static str {
    match value {
        1 => "OpenInternet",
        2 => "NoPAT",
        3 => "FullCone",
        4 => "Restricted",
        5 => "PortRestricted",
        6 => "Symmetric",
        7 => "SymUdpFirewall",
        8 => "SymmetricEasyInc",
        9 => "SymmetricEasyDec",
        _ => "Unknown",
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

    #[test]
    fn a_relay_only_peer_is_listed_once() {
        // Peer 7 has a route but no connection, peer 9 the other way round.
        let ids = merge_peer_ids([5, 7], [5, 9]);
        assert_eq!(ids, vec![5, 7, 9]);
    }

    #[test]
    fn a_hole_punched_peer_is_direct() {
        // A successful punch keeps its own connection origin, so the kernel
        // leaves `directly_connected_conns` empty even though the path is one
        // hop. The route is the only trustworthy source for "direct".
        let punched = route(5, 5, 1);
        assert!(route_is_direct(&punched));
        assert!(punched.cost == 1);
    }

    #[test]
    fn a_relayed_peer_is_not_direct() {
        let relayed = route(7, 5, 2);
        assert!(!route_is_direct(&relayed));
    }

    #[test]
    fn path_latency_is_reported_in_the_unit_the_kernel_uses() {
        // 501 is "500 for a link the peer center never measured, plus 1" —
        // milliseconds. Dividing by 1000 here used to print it as 0.5.
        let mut relayed = route(7, 5, 2);
        relayed.path_latency = 501;
        assert_eq!(path_latency_ms(&relayed), 501.0);

        // The latency-first table wins when the peer advertises it, same unit.
        relayed.path_latency_latency_first = Some(3);
        assert_eq!(path_latency_ms(&relayed), 3.0);
    }

    #[test]
    fn public_servers_sort_first_then_by_address() {
        let mut public = route(1, 1, 1);
        public.ipv4_addr = Some(talen_native::proto::common::Ipv4Inet {
            address: Some(talen_native::proto::common::Ipv4Addr { addr: 0x0a00_0002 }),
            network_length: 24,
        });
        public.feature_flag = Some(talen_native::proto::common::PeerFeatureFlag {
            is_public_server: true,
            ..Default::default()
        });

        let mut plain = route(2, 2, 1);
        plain.ipv4_addr = Some(talen_native::proto::common::Ipv4Inet {
            address: Some(talen_native::proto::common::Ipv4Addr { addr: 0x0a00_0001 }),
            network_length: 24,
        });

        // The plain peer has the lower address, the public one still goes first.
        assert!(sort_key(Some(&public), 1) < sort_key(Some(&plain), 2));
        // Without a route the row sorts last instead of pretending to be 0.
        assert!(sort_key(None, 3) > sort_key(Some(&plain), 2));
    }

    /// Builds a global map from `(node, [(neighbour, latency_ms)])` pairs.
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

    #[test]
    fn a_three_hop_path_keeps_its_middle_node() {
        // 1 (this node) → 2 → 3 → 4. The route table only ever says "hand it to
        // 2", so this used to collapse to [2, 4] and hide node 3.
        let global = topology(&[
            (1, &[(2, 5)]),
            (2, &[(1, 5), (3, 20)]),
            (3, &[(2, 20), (4, 7)]),
        ]);
        let path = shortest_path(1, 4, &BTreeSet::from([2]), &BTreeSet::new(), &global).unwrap();
        assert_eq!(path, vec![2, 3, 4]);
    }

    #[test]
    fn hop_count_beats_latency() {
        // 1→2→3 is two hops, 1→4→5→3 is three. The longer route is faster per
        // link, but the kernel minimises hops first and so must this.
        let global = topology(&[
            (1, &[(2, 100), (4, 1)]),
            (2, &[(3, 100)]),
            (4, &[(5, 1)]),
            (5, &[(3, 1)]),
        ]);
        let path = shortest_path(1, 3, &BTreeSet::from([2, 4]), &BTreeSet::new(), &global).unwrap();
        assert_eq!(path, vec![2, 3]);
    }

    #[test]
    fn the_fastest_of_two_equally_short_paths_wins() {
        // Both routes are two hops; the kernel's second pass picks the cheaper.
        let global = topology(&[(1, &[(2, 90), (3, 4)]), (2, &[(9, 5)]), (3, &[(9, 6)])]);
        let local_latencies = HashMap::from([(2, 90), (3, 4)]);
        let path = shortest_path_with_costs(
            1,
            9,
            &BTreeSet::from([2, 3]),
            &BTreeSet::new(),
            &global,
            &local_latencies,
        )
        .unwrap();
        assert_eq!(path, vec![3, 9]);
    }

    #[test]
    fn a_stale_global_edge_from_this_node_is_dropped() {
        // The cached map still carries 1-2 as direct, but the live neighbour
        // set only has 3. 2 is still reachable via 3, but not in one hop.
        let global = topology(&[
            (1, &[(2, 3)]),
            (2, &[(1, 3), (3, 4)]),
            (3, &[(1, 11), (2, 4)]),
        ]);
        let path = shortest_path(1, 2, &BTreeSet::from([3]), &BTreeSet::new(), &global).unwrap();
        assert_eq!(path, vec![3, 2]);

        // With no live link to 3 and no other way in, 2 is unreachable even
        // though the cached map still lists it as a direct neighbour.
        let stale_only = topology(&[(1, &[(2, 3)]), (2, &[(1, 3)])]);
        assert!(shortest_path(1, 2, &BTreeSet::new(), &BTreeSet::new(), &stale_only).is_none());
    }

    #[test]
    fn stale_global_neighbour_edges_pointing_back_at_this_node_are_dropped() {
        // 2's cached report still lists 1, which must not resurrect a link
        // when only 3 is live: the only edge touching 1 is 1-3.
        let global = topology(&[(2, &[(1, 1), (3, 2)]), (1, &[(2, 1)])]);
        let path = shortest_path(1, 2, &BTreeSet::from([3]), &BTreeSet::new(), &global).unwrap();
        assert_eq!(path, vec![3, 2]);
    }

    #[test]
    fn live_local_latency_is_preferred_over_the_placeholder() {
        // Without a live latency both one-hop edges cost 500 and the tie
        // falls to peer id; the measured values pick the right branch.
        let global = topology(&[(1, &[(2, 400), (3, 400)]), (2, &[(9, 1)]), (3, &[(9, 2)])]);
        let adjacency = build_adjacency(1, &BTreeSet::from([2, 3]), &global);
        let local_latencies = HashMap::from([(2, 60), (3, 5)]);
        let path = shortest_path_in(
            &adjacency,
            1,
            9,
            &BTreeSet::new(),
            &global,
            &local_latencies,
        )
        .unwrap();
        assert_eq!(path, vec![3, 9]);

        // With no live numbers the cached-map values are ignored for local
        // links and the 500 ms placeholder applies to both: 2 wins on id.
        let path =
            shortest_path_in(&adjacency, 1, 9, &BTreeSet::new(), &global, &HashMap::new()).unwrap();
        assert_eq!(path, vec![2, 9]);
    }

    #[test]
    fn an_unmeasured_link_costs_the_same_placeholder_the_kernel_uses() {
        // Node 2 never reported its latency to 9, so that edge costs 500 and
        // the two-hop route through 3 (4 + 6 ms) wins over it (1 + 500 ms).
        let global = topology(&[(1, &[(2, 1), (3, 4)]), (3, &[(9, 6)])]);
        let path = shortest_path(1, 9, &BTreeSet::from([2, 3]), &BTreeSet::new(), &global).unwrap();
        assert_eq!(path, vec![3, 9]);
    }

    #[test]
    fn an_edge_reported_by_one_side_only_still_connects() {
        // Node 3 knows about 4, node 4 has not reported yet.
        let global = topology(&[(1, &[(3, 2)]), (3, &[(1, 2), (4, 9)])]);
        let path = shortest_path(1, 4, &BTreeSet::from([3]), &BTreeSet::new(), &global).unwrap();
        assert_eq!(path, vec![3, 4]);
    }

    #[test]
    fn this_node_own_connections_override_a_stale_map() {
        // The cached map still has 1→2 from before the link dropped; the live
        // neighbour set says the only way out is 3.
        let global = topology(&[(1, &[(2, 3)]), (3, &[(1, 4), (5, 4)])]);
        let path = shortest_path(1, 5, &BTreeSet::from([3]), &BTreeSet::new(), &global).unwrap();
        assert_eq!(path, vec![3, 5]);
    }

    #[test]
    fn a_direct_peer_is_a_one_element_path() {
        let global = topology(&[(1, &[(2, 5)]), (2, &[(1, 5)])]);
        assert_eq!(
            shortest_path(1, 2, &BTreeSet::from([2]), &BTreeSet::new(), &global).unwrap(),
            vec![2]
        );
    }

    #[test]
    fn a_node_that_refuses_to_relay_is_routed_around() {
        // Diamond: 1→2→9 and 1→3→9. Node 2 is the faster branch, but it does
        // not forward other nodes' traffic, so the kernel detours through 3.
        // Measured on a live diamond topology before this rule existed: the
        // kernel reported 3 as the next hop while the rebuild picked 2.
        let global = topology(&[(1, &[(2, 1), (3, 1)]), (2, &[(9, 1)]), (3, &[(9, 1)])]);
        let path =
            shortest_path(1, 9, &BTreeSet::from([2, 3]), &BTreeSet::from([2]), &global).unwrap();
        assert_eq!(path, vec![3, 9]);
    }

    #[test]
    fn a_relay_node_is_still_used_when_it_is_the_only_way() {
        // Avoidance is a preference, not a ban: with no alternative the kernel
        // routes through the node anyway, and so must this.
        let global = topology(&[(1, &[(2, 1)]), (2, &[(1, 1), (9, 1)])]);
        let path =
            shortest_path(1, 9, &BTreeSet::from([2]), &BTreeSet::from([2]), &global).unwrap();
        assert_eq!(path, vec![2, 9]);
    }

    #[test]
    fn an_unreachable_peer_has_no_path() {
        let global = topology(&[(1, &[(2, 5)]), (7, &[(8, 5)])]);
        assert!(shortest_path(1, 8, &BTreeSet::from([2]), &BTreeSet::new(), &global).is_none());
    }

    #[test]
    fn tracing_this_node_yields_an_empty_path() {
        let global = HashMap::new();
        assert_eq!(
            shortest_path(1, 1, &BTreeSet::new(), &BTreeSet::new(), &global).unwrap(),
            Vec::<u32>::new()
        );
    }
}
