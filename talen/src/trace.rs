//! The `trace` subcommand: the path this node uses to reach one peer, and how
//! long each hop takes to answer.
//!
//! Two different sources are joined here, and they answer different questions:
//!
//! * the **global peer map** says which nodes the traffic crosses. The route
//!   table cannot answer this on its own: a peer's `next_hop_peer_id` is the
//!   neighbour *this* node hands traffic to, so every remote peer names the same
//!   first hop and a path of three hops or more collapses into "first hop →
//!   target". The peer center's map holds the real adjacency, every node caches
//!   it, and `projection::shortest_path` replays the kernel's own search over it.
//!   When that map is still empty the walk falls back to the next-hop chain and
//!   says so, because a silently shortened path is worse than a labelled one.
//! * a **probe** says how fast each hop answers. Route metrics are a sum of
//!   per-link costs and, on a network whose peer center has never measured a
//!   link, they degrade to a placeholder — so the only trustworthy end-to-end
//!   number is one that was just measured.
//!
//! Probing every hop (not just the target) is what makes the output a trace
//! rather than a ping: the round trip to hop *n* is cumulative, so the increase
//! between two rows is the cost of that one link.

use std::{
    collections::HashMap,
    fmt::Write as _,
    time::{Duration, Instant},
};

use anyhow::Context as _;
use serde::Serialize;
#[cfg(feature = "ui")]
use talen_native::instance::factory::NativeInstanceManager;

use crate::{cli::TraceOptions, projection, query, report};

/// Total time probing may take before the remaining hops are skipped.
///
/// Without a ceiling a five-hop path whose peers never answer would sit there
/// for `count * hops * timeout` seconds, which reads as a hung command.
const PROBE_BUDGET: Duration = Duration::from_secs(6);

/// One peer on the path, nearest to this node first.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct Hop {
    pub peer_id: u32,
    pub hostname: String,
    pub ipv4: Option<String>,
    /// Hops from this node, as the route table counts them.
    pub cost: i32,
    /// The neighbour this peer's traffic is handed to; equal to `peer_id` when
    /// the link is one hop.
    pub next_hop: u32,
    pub direct: bool,
    pub rtt: Rtt,
    /// The probe budget ran out before this hop was measured.
    pub skipped: bool,
}

/// Round-trip samples collected for one hop.
#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct Rtt {
    pub sent: u32,
    pub replies: u32,
    pub min_us: Option<u64>,
    pub avg_us: Option<u64>,
    pub max_us: Option<u64>,
}

impl Rtt {
    fn record(&mut self, rtt_us: u64) {
        self.sent += 1;
        self.replies += 1;
        self.min_us = Some(self.min_us.map_or(rtt_us, |min| min.min(rtt_us)));
        self.max_us = Some(self.max_us.map_or(rtt_us, |max| max.max(rtt_us)));
        let total = self.avg_us.unwrap_or(0) * u64::from(self.replies - 1) + rtt_us;
        self.avg_us = Some(total / u64::from(self.replies));
    }

    fn lose(&mut self) {
        self.sent += 1;
    }

    fn loss_rate(&self) -> f64 {
        if self.sent == 0 {
            return 0.0;
        }
        let lost = self.sent - self.replies;
        f64::from(lost) * 100.0 / f64::from(self.sent)
    }
}

/// The whole answer, in the shape `--json` prints it.
#[derive(Debug, Serialize)]
pub(crate) struct TraceReport {
    from: Endpoint,
    target: Endpoint,
    hops: Vec<Hop>,
    /// How the hop list was obtained, so a caller can tell a full path from a
    /// truncated one without guessing.
    source: PathSource,
    /// What the route table claims the hop count is. Disagreement with
    /// `hops.len()` means the cached topology is out of date.
    advertised_cost: Option<i32>,
    /// The neighbour the kernel says it forwards this peer's traffic to. When
    /// this differs from the first hop the search returned, the cached topology
    /// disagrees with the routing table and the path is only a best guess.
    kernel_next_hop: Option<u32>,
}

/// Where the hop list came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum PathSource {
    /// Rebuilt from the peer center's global topology — every hop is listed.
    Topology,
    /// The cached topology was empty, so only the next-hop chain was known.
    /// Intermediate nodes are missing from the list; the target may really be
    /// further away than it looks.
    FirstHopOnly,
}

#[derive(Debug, Serialize)]
struct Endpoint {
    peer_id: u32,
    hostname: String,
    ipv4: Option<String>,
}

/// Resolves `target` against the route table.
///
/// A peer id, an address, or a hostname all name the same row, and operators
/// have one of the three at hand depending on where they read it. Numeric ids
/// are tried first so a hostname made of digits still works as an id.
fn resolve<'a>(
    routes: &'a [projection::RouteEntry],
    target: &str,
) -> anyhow::Result<&'a projection::RouteEntry> {
    let wanted = target.trim();
    anyhow::ensure!(!wanted.is_empty(), "the target must not be empty");

    if let Ok(peer_id) = wanted.parse::<u32>() {
        let matches: Vec<_> = routes
            .iter()
            .filter(|route| route.peer_id == peer_id)
            .collect();
        if let Some(route) = pick_unique(matches, wanted)? {
            return Ok(route);
        }
    }

    // `10.144.199.3` and `10.144.199.3/24` both name the same peer: the route
    // table stores the address with its prefix length.
    let bare = wanted.split('/').next().unwrap_or(wanted);
    let matches: Vec<_> = routes
        .iter()
        .filter(|route| {
            route
                .ipv4
                .as_deref()
                .is_some_and(|cidr| cidr.split('/').next() == Some(bare))
        })
        .collect();
    if let Some(route) = pick_unique(matches, wanted)? {
        return Ok(route);
    }

    let matches: Vec<_> = routes
        .iter()
        .filter(|route| route.hostname.eq_ignore_ascii_case(wanted))
        .collect();
    if let Some(route) = pick_unique(matches, wanted)? {
        return Ok(route);
    }

    anyhow::bail!("no peer matches {wanted:?}{}", known_peers(routes))
}

/// Returns the only match, or reports the instances when several instances
/// claim the same name/address instead of silently tracing the first one.
/// Several instances that omit `hostname` share the machine's default name, so
/// this is a normal multi-instance situation, not a corrupted table.
fn pick_unique<'a>(
    matches: Vec<&'a projection::RouteEntry>,
    wanted: &str,
) -> anyhow::Result<Option<&'a projection::RouteEntry>> {
    match matches.as_slice() {
        [] => Ok(None),
        [only] => Ok(Some(only)),
        _ => {
            let mut instances: Vec<&str> = matches
                .iter()
                .map(|route| route.instance.as_str())
                .collect();
            instances.sort_unstable();
            instances.dedup();
            anyhow::bail!(
                "target {wanted:?} matches more than one instance ({}); use the peer id or give \
                 each instance a distinct hostname",
                instances.join(", ")
            )
        }
    }
}

/// Lists a few reachable names to help a typo fix itself.
fn known_peers(routes: &[projection::RouteEntry]) -> String {
    if routes.is_empty() {
        return "; this node has no peers yet".to_owned();
    }
    const SHOWN: usize = 8;
    let mut text = String::from("; known peers: ");
    for (index, route) in routes.iter().take(SHOWN).enumerate() {
        if index > 0 {
            text.push_str(", ");
        }
        let _ = write!(text, "{} ({})", route.hostname, route.peer_id);
    }
    if routes.len() > SHOWN {
        let _ = write!(text, ", … {} more", routes.len() - SHOWN);
    }
    text
}

/// Rebuilds the path by following each peer's next hop.
///
/// **This only works for one hop.** `next_hop_peer_id` is the neighbour this
/// node hands traffic to, not the previous node on the path, so for every remote
/// peer it names the same first hop: a three-hop path comes back as
/// `[first_hop, target]` with the middle silently missing. It survives as the
/// fallback for a node whose global peer map has not synced yet, and the caller
/// labels the result [`PathSource::FirstHopOnly`] so nobody reads it as a
/// complete path.
pub(crate) fn build_path(
    routes: &[projection::RouteEntry],
    target: u32,
) -> anyhow::Result<Vec<Hop>> {
    let by_id: HashMap<u32, &projection::RouteEntry> =
        routes.iter().map(|route| (route.peer_id, route)).collect();

    let mut chain: Vec<Hop> = Vec::new();
    let mut current = target;
    let mut seen = std::collections::HashSet::new();
    loop {
        anyhow::ensure!(
            seen.insert(current),
            "the route to {target} loops back to {current}"
        );
        anyhow::ensure!(
            chain.len() < 64,
            "the route to {target} is longer than 64 hops; the table looks wrong"
        );
        let route = by_id.get(&current).with_context(|| {
            format!("the path to {target} breaks at {current}: no route for that peer")
        })?;
        chain.push(Hop {
            peer_id: route.peer_id,
            hostname: route.hostname.clone(),
            ipv4: route.ipv4.clone(),
            cost: route.cost,
            next_hop: route.next_hop_peer_id,
            direct: route.next_hop_peer_id == route.peer_id,
            rtt: Rtt::default(),
            skipped: false,
        });
        if route.next_hop_peer_id == route.peer_id {
            break;
        }
        current = route.next_hop_peer_id;
    }
    chain.reverse();
    Ok(chain)
}

/// Turns the ids a topology search returned into displayable hops.
///
/// A node can appear in the topology before the route table advertises it (a
/// link that just came up), so a hop with no route row still gets printed —
/// with the fields it has and dashes for the rest.
fn build_path_from_ids(routes: &[projection::RouteEntry], ids: &[u32]) -> Vec<Hop> {
    let by_id: HashMap<u32, &projection::RouteEntry> =
        routes.iter().map(|route| (route.peer_id, route)).collect();

    ids.iter()
        .enumerate()
        .map(|(index, peer_id)| match by_id.get(peer_id) {
            Some(route) => Hop {
                peer_id: route.peer_id,
                hostname: route.hostname.clone(),
                ipv4: route.ipv4.clone(),
                cost: route.cost,
                next_hop: route.next_hop_peer_id,
                direct: index == 0,
                rtt: Rtt::default(),
                skipped: false,
            },
            None => Hop {
                peer_id: *peer_id,
                hostname: String::new(),
                ipv4: None,
                cost: 0,
                next_hop: 0,
                direct: index == 0,
                rtt: Rtt::default(),
                skipped: false,
            },
        })
        .collect()
}

pub(crate) async fn run(options: &TraceOptions) -> anyhow::Result<()> {
    let snapshot = query::fetch_status(&options.pipe).await?;
    let routes = query::fetch_routes(&options.pipe).await?;

    let target = resolve(&routes, &options.target)?;
    let instance = target.instance.clone();
    let target_peer = target.peer_id;
    let target_hostname = target.hostname.clone();
    let target_ipv4 = target.ipv4.clone();
    // `routes` now carries this node's own row (`cost = 0`); tracing it would
    // print an empty hop list followed by "no hop answered a probe", which
    // reads like a broken link rather than "there is nothing to trace".
    if target.cost == 0 {
        anyhow::bail!(
            "{} ({target_peer}) is this node itself, so there is no path to trace",
            or_dash(&target_hostname)
        );
    }
    // Peers are unique per instance, so narrowing to the instance that owns the
    // target keeps the walk from picking up another instance's next hop.
    let same_instance: Vec<projection::RouteEntry> = routes
        .into_iter()
        .filter(|route| route.instance == instance)
        .collect();
    let advertised_cost = same_instance
        .iter()
        .find(|route| route.peer_id == target_peer)
        .map(|route| route.cost);
    let kernel_next_hop = same_instance
        .iter()
        .find(|route| route.peer_id == target_peer)
        .map(|route| route.next_hop_peer_id);

    // The cached topology is the only source that knows which nodes sit between
    // the first hop and the target. Falling back to the next-hop chain is
    // allowed, but the result is labelled so nobody mistakes a two-row path for
    // the whole way there.
    let (mut hops, source) =
        match query::fetch_trace_path(&options.pipe, target_peer, Some(&instance)).await? {
            Some(ids) if !ids.is_empty() => (
                build_path_from_ids(&same_instance, &ids),
                PathSource::Topology,
            ),
            _ => (
                build_path(&same_instance, target_peer)?,
                PathSource::FirstHopOnly,
            ),
        };

    let local = snapshot
        .instances
        .iter()
        .find(|candidate| candidate.instance_name == instance)
        .or_else(|| snapshot.instances.first());

    let mut last_error = None;
    if options.count > 0 {
        let deadline = Instant::now() + PROBE_BUDGET;
        for hop in &mut hops {
            for _ in 0..options.count {
                if Instant::now() >= deadline {
                    hop.skipped = true;
                    break;
                }
                match query::fetch_probe(&options.pipe, hop.peer_id, Some(&instance)).await {
                    Ok(rtt_us) => hop.rtt.record(rtt_us),
                    Err(error) => {
                        hop.rtt.lose();
                        last_error = Some(format!("{error:#}"));
                    }
                }
            }
        }
    }

    let report = TraceReport {
        from: Endpoint {
            peer_id: local.map(|local| local.peer_id).unwrap_or_default(),
            hostname: local
                .map(|local| local.hostname.clone())
                .unwrap_or_else(|| instance.clone()),
            ipv4: local.and_then(|local| local.ipv4.clone()),
        },
        target: Endpoint {
            peer_id: target_peer,
            hostname: target_hostname,
            ipv4: target_ipv4,
        },
        hops,
        source,
        advertised_cost,
        kernel_next_hop,
    };

    if options.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    print_trace(&report, options.count, last_error.as_deref());
    Ok(())
}

/// Collects the same report `tl trace` prints, for the management UI's
/// path-tracing endpoint. `probe_count == 0` skips RTT probes so the answer is
/// immediate; a positive value probes every hop within the shared budget.
#[cfg(feature = "ui")]
pub(crate) async fn collect_report(
    manager: &NativeInstanceManager,
    target: &str,
    probe_count: u32,
) -> anyhow::Result<TraceReport> {
    let routes = projection::collect_routes(manager).await;
    let target_route = resolve(&routes, target)?;
    if target_route.cost == 0 {
        anyhow::bail!(
            "{} ({}) is this node itself, so there is no path to trace",
            or_dash(&target_route.hostname),
            target_route.peer_id
        );
    }
    let instance = target_route.instance.clone();
    let target_peer = target_route.peer_id;
    let target_hostname = target_route.hostname.clone();
    let target_ipv4 = target_route.ipv4.clone();
    let same_instance: Vec<projection::RouteEntry> = routes
        .into_iter()
        .filter(|route| route.instance == instance)
        .collect();
    let advertised_cost = same_instance
        .iter()
        .find(|route| route.peer_id == target_peer)
        .map(|route| route.cost);
    let kernel_next_hop = same_instance
        .iter()
        .find(|route| route.peer_id == target_peer)
        .map(|route| route.next_hop_peer_id);
    let local = same_instance.iter().find(|route| route.cost == 0);

    let (mut hops, source) =
        match projection::trace_path(manager, Some(&instance), target_peer).await {
            Some(ids) if !ids.is_empty() => (
                build_path_from_ids(&same_instance, &ids),
                PathSource::Topology,
            ),
            _ => (
                build_path(&same_instance, target_peer)?,
                PathSource::FirstHopOnly,
            ),
        };

    if probe_count > 0 {
        let instances = manager.instances();
        if let Some(instance_ref) = instances
            .iter()
            .find(|candidate| candidate.instance_name() == instance)
        {
            let deadline = Instant::now() + PROBE_BUDGET;
            for hop in &mut hops {
                for _ in 0..probe_count {
                    if Instant::now() >= deadline {
                        hop.skipped = true;
                        break;
                    }
                    match instance_ref.probe_peer(hop.peer_id).await {
                        Ok(rtt_us) => hop.rtt.record(rtt_us),
                        Err(_) => hop.rtt.lose(),
                    }
                }
            }
        }
    }

    Ok(TraceReport {
        from: Endpoint {
            peer_id: local.map(|route| route.peer_id).unwrap_or_default(),
            hostname: local
                .map(|route| route.hostname.clone())
                .unwrap_or_else(|| instance.clone()),
            ipv4: local.and_then(|route| route.ipv4.clone()),
        },
        target: Endpoint {
            peer_id: target_peer,
            hostname: target_hostname,
            ipv4: target_ipv4,
        },
        hops,
        source,
        advertised_cost,
        kernel_next_hop,
    })
}

fn print_trace(report: &TraceReport, count: u32, last_error: Option<&str>) {
    println!(
        "from    {} ({}) {}",
        or_dash(&report.from.hostname),
        report.from.peer_id,
        report.from.ipv4.as_deref().unwrap_or("-")
    );
    println!(
        "target  {} ({}) {}",
        or_dash(&report.target.hostname),
        report.target.peer_id,
        report.target.ipv4.as_deref().unwrap_or("-")
    );
    // A shortened path is worse than a labelled one: say so on the hop line
    // rather than letting the reader trust the count.
    match (report.source, report.advertised_cost) {
        (PathSource::FirstHopOnly, Some(cost)) if cost as usize > report.hops.len() => println!(
            "hops    {} (incomplete; the route table advertises {cost})",
            report.hops.len()
        ),
        _ => println!("hops    {}", report.hops.len()),
    }
    println!();

    let header = vec![
        "hop",
        "peer_id",
        "hostname",
        "ipv4",
        "link",
        "rtt min/avg/max (ms)",
        "+hop (ms)",
        "loss",
    ];
    let mut previous_avg = None;
    let body: Vec<Vec<String>> = report
        .hops
        .iter()
        .enumerate()
        .map(|(index, hop)| {
            let (rtt, step) = match (
                hop.rtt.replies,
                hop.rtt.min_us,
                hop.rtt.avg_us,
                hop.rtt.max_us,
            ) {
                (0, ..) => ("-".to_owned(), "-".to_owned()),
                (_, Some(min), Some(avg), Some(max)) => {
                    // The increase over the previous hop is this link's share of
                    // the round trip; the first hop's share is its whole round
                    // trip, because the path starts here. Jitter can make a
                    // delta negative — report that as zero rather than a
                    // nonsensical -0.1 ms.
                    let step =
                        previous_avg.map_or(avg, |previous: u64| avg.saturating_sub(previous));
                    previous_avg = Some(avg);
                    (
                        format!("{:.2}/{:.2}/{:.2}", ms(min), ms(avg), ms(max)),
                        format!("{:.2}", ms(step)),
                    )
                }
                _ => ("-".to_owned(), "-".to_owned()),
            };
            let loss = if hop.skipped {
                "skipped".to_owned()
            } else if hop.rtt.sent == 0 {
                "-".to_owned()
            } else {
                format!("{:.0}%", hop.rtt.loss_rate())
            };
            vec![
                (index + 1).to_string(),
                hop.peer_id.to_string(),
                or_dash(&hop.hostname).to_owned(),
                hop.ipv4.as_deref().unwrap_or("-").to_owned(),
                if hop.direct { "direct" } else { "relay" }.to_owned(),
                rtt,
                step,
                loss,
            ]
        })
        .collect();
    print!("{}", report::render_table(&header, &body));

    if report.source == PathSource::FirstHopOnly {
        println!(
            "\nnote: the peer center has not synced a topology yet, so only the first hop is \
             known — any node between it and the target is missing from this list. The path is \
             complete again once the global peer map fills in (10–15 s after the network settles)."
        );
    } else if let Some(kernel_hop) = report.kernel_next_hop
        && let Some(first) = report.hops.first()
        && first.peer_id != kernel_hop
    {
        // The kernel's own next hop is the ground truth; when the search
        // disagrees, the cached adjacency is missing an edge (or has a stale
        // one) and every row below the first is unreliable.
        println!(
            "\nnote: the kernel forwards this peer via {kernel_hop}, but the topology search \
             picked {}. The cached peer map is probably one sync behind — treat this path as a \
             guess, and `routes` (next_hop column) as the authority.",
            first.peer_id
        );
    } else if let Some(cost) = report.advertised_cost
        && cost as usize != report.hops.len()
    {
        println!(
            "\nnote: the route table advertises {cost} hops, the topology yields {} — the cached \
             peer map is probably one sync behind.",
            report.hops.len()
        );
    }

    if count == 0 {
        println!("\nprobing skipped (--count 0); rtt columns need samples");
        return;
    }
    if report.hops.iter().all(|hop| hop.rtt.replies == 0) {
        println!("\nno hop answered a probe");
        if let Some(error) = last_error {
            println!("  last error: {error}");
        }
        println!(
            "  a peer that answers `peers` but not probes usually blocks peer RPC in its ACL, \
             or is an older build without the lease RPC"
        );
        return;
    }
    if let Some(last) = report.hops.last()
        && let (Some(min), Some(avg), Some(max)) =
            (last.rtt.min_us, last.rtt.avg_us, last.rtt.max_us)
    {
        println!(
            "\n{count} probes per hop; end to end {:.0}% loss, min {:.2} / avg {:.2} / max {:.2} ms",
            last.rtt.loss_rate(),
            ms(min),
            ms(avg),
            ms(max)
        );
    }
}

fn ms(micros: u64) -> f64 {
    micros as f64 / 1000.0
}

fn or_dash(value: &str) -> &str {
    if value.is_empty() { "-" } else { value }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(
        peer_id: u32,
        next_hop: u32,
        cost: i32,
        hostname: &str,
        ipv4: &str,
    ) -> projection::RouteEntry {
        projection::RouteEntry {
            instance: "node-a".to_owned(),
            peer_id,
            hostname: hostname.to_owned(),
            ipv4: Some(ipv4.to_owned()),
            next_hop_peer_id: next_hop,
            cost,
            path_latency_ms: 0.0,
            proxy_cidrs: Vec::new(),
            version: "2.7.1".to_owned(),
        }
    }

    /// hub (1) ← leaf (2), and the target (3) sits behind the hub.
    fn relayed() -> Vec<projection::RouteEntry> {
        vec![
            route(1, 1, 1, "hub", "10.144.199.1/24"),
            route(3, 1, 2, "leaf-c", "10.144.199.3/24"),
        ]
    }

    #[test]
    fn the_path_is_walked_from_the_target_back_to_the_neighbour() {
        let hops = build_path(&relayed(), 3).unwrap();
        assert_eq!(hops.len(), 2);
        assert_eq!(hops[0].peer_id, 1);
        assert!(hops[0].direct);
        assert_eq!(hops[1].peer_id, 3);
        assert!(!hops[1].direct);
        assert_eq!(hops[1].next_hop, 1);
    }

    #[test]
    fn a_direct_peer_is_a_one_hop_path() {
        let hops = build_path(&relayed(), 1).unwrap();
        assert_eq!(hops.len(), 1);
        assert!(hops[0].direct);
    }

    #[test]
    fn a_broken_chain_names_the_peer_it_stops_at() {
        // Peer 3's next hop is 9, which is not in the table.
        let routes = vec![route(3, 9, 2, "leaf-c", "10.144.199.3/24")];
        let error = build_path(&routes, 3).unwrap_err().to_string();
        assert!(error.contains('9'), "{error}");
    }

    #[test]
    fn a_loop_is_reported_instead_of_spinning() {
        let routes = vec![
            route(3, 4, 2, "leaf-c", "10.144.199.3/24"),
            route(4, 3, 2, "leaf-d", "10.144.199.4/24"),
        ];
        let error = build_path(&routes, 3).unwrap_err().to_string();
        assert!(error.contains("loops"), "{error}");
    }

    #[test]
    fn a_target_can_be_named_by_id_address_or_hostname() {
        let routes = relayed();
        assert_eq!(resolve(&routes, "3").unwrap().peer_id, 3);
        assert_eq!(resolve(&routes, "10.144.199.3").unwrap().peer_id, 3);
        assert_eq!(resolve(&routes, "10.144.199.3/24").unwrap().peer_id, 3);
        assert_eq!(resolve(&routes, "LEAF-C").unwrap().peer_id, 3);
        assert_eq!(resolve(&routes, " 3 ").unwrap().peer_id, 3);
    }

    #[test]
    fn a_target_claimed_by_two_instances_is_an_error_not_a_guess() {
        let mut other = route(7, 1, 1, "hub", "10.144.144.7/24");
        other.instance = "node-b".to_owned();
        let mut routes = relayed();
        routes.push(other);

        // A hostname present in two instances is ambiguous.
        let error = resolve(&routes, "hub").unwrap_err().to_string();
        assert!(error.contains("more than one instance"), "{error}");
        assert!(error.contains("node-a"), "{error}");
        assert!(error.contains("node-b"), "{error}");

        // A peer id that exists only once still resolves normally.
        assert_eq!(resolve(&routes, "3").unwrap().peer_id, 3);
    }

    #[test]
    fn an_unknown_target_suggests_the_ones_it_knows() {
        let error = resolve(&relayed(), "leaf-z").unwrap_err().to_string();
        assert!(error.contains("hub (1)"), "{error}");
        assert!(error.contains("leaf-c (3)"), "{error}");
    }

    #[test]
    fn probe_statistics_average_the_samples() {
        let mut rtt = Rtt::default();
        rtt.record(1_000);
        rtt.record(3_000);
        assert_eq!(rtt.sent, 2);
        assert_eq!(rtt.replies, 2);
        assert_eq!(rtt.min_us, Some(1_000));
        assert_eq!(rtt.max_us, Some(3_000));
        assert_eq!(rtt.avg_us, Some(2_000));

        rtt.lose();
        assert_eq!(rtt.sent, 3);
        assert_eq!(rtt.replies, 2);
        assert!((rtt.loss_rate() - 33.33).abs() < 0.1, "{}", rtt.loss_rate());
    }

    #[test]
    fn an_unanswered_hop_reports_no_latency_rather_than_zero() {
        let mut rtt = Rtt::default();
        rtt.lose();
        assert_eq!(rtt.avg_us, None);
        assert_eq!(rtt.loss_rate(), 100.0);
    }
}
