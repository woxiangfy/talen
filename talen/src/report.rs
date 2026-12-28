//! Terminal rendering for the read-only query subcommands.
//!
//! Every printer takes an already-collected snapshot, so the same functions
//! serve both a live query and an exported status file.

use std::collections::HashMap;
use std::path::Path;

use anyhow::Context as _;
use serde::Serialize;

use crate::{projection, status::StatusSnapshot};

/// A status file whose modification time is older than this is treated as a
/// snapshot from a process that is gone or wedged.
const EXPORT_STALE_AFTER: std::time::Duration = std::time::Duration::from_secs(30);

fn print_json<T: Serialize + ?Sized>(value: &T) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn print_summary(snapshot: &StatusSnapshot) {
    println!(
        "pid={} updated={} instances={}",
        snapshot.pid,
        snapshot.updated_unix,
        snapshot.instances.len()
    );
    for instance in &snapshot.instances {
        println!(
            "- {} [{}] running={} ipv4={} peers={} direct={} listeners={}",
            instance.instance_name,
            instance.instance_id,
            instance.running,
            instance.ipv4.as_deref().unwrap_or("-"),
            instance.peer_count,
            instance.direct_peer_count,
            if instance.listeners.is_empty() {
                "-".to_owned()
            } else {
                instance.listeners.join(",")
            }
        );
        if let Some(error) = &instance.error {
            println!("  error: {error}");
        }
    }
}

/// Prints a snapshot collected on demand from a running node.
pub(crate) fn print_status(snapshot: &StatusSnapshot, json: bool) -> anyhow::Result<()> {
    if json {
        return print_json(snapshot);
    }
    print_summary(snapshot);
    Ok(())
}

/// Prints a snapshot exported by a node started with `--state-file`.
pub(crate) fn print_status_file(path: &Path, json: bool) -> anyhow::Result<()> {
    let snapshot: StatusSnapshot = match std::fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse status file {}", path.display()))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            println!("no exported status at {}", path.display());
            return Ok(());
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to read status file {}", path.display()));
        }
    };

    if json {
        return print_json(&snapshot);
    }
    print_summary(&snapshot);

    // The exporter refreshes the modification time even when the snapshot is
    // unchanged, so its age is the node's liveness signal.
    let age = std::fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|modified| modified.elapsed().ok());
    if let Some(age) = age.filter(|age| *age > EXPORT_STALE_AFTER) {
        println!(
            "warning: the exported snapshot has not been refreshed for {}s; the node may have exited",
            age.as_secs()
        );
    }
    Ok(())
}

pub(crate) fn print_peers(rows: &[projection::PeerRow], json: bool) -> anyhow::Result<()> {
    if json {
        return print_json(rows);
    }
    if rows.is_empty() {
        println!("no peers");
        return Ok(());
    }
    let (header, body) = peers_table(rows);
    print!("{}", render_table(&header, &body));
    Ok(())
}

fn peers_table(rows: &[projection::PeerRow]) -> (Vec<&'static str>, Vec<Vec<String>>) {
    // Only widen the table when there is something to disambiguate: a single
    // instance repeats the same name on every row.
    let multi_instance = distinct_instances(rows.iter().map(|row| row.instance.as_str()));
    let mut header = Vec::new();
    if multi_instance {
        header.push("instance");
    }
    header.extend([
        "ipv4", "hostname", "cost", "lat(ms)", "loss", "rx", "tx", "tunnel", "p2p", "version",
        "direct",
    ]);
    let body = rows
        .iter()
        .map(|row| {
            let mut cells = Vec::with_capacity(header.len());
            if multi_instance {
                cells.push(row.instance.clone());
            }
            // The local node has no connection of its own, so a counter or a
            // latency of 0 would read as "measured, and it is zero". `cost=0`
            // is what marks this row as the node itself.
            let local = row.cost == Some(0);
            let metric = |text: String| if local { "-".to_owned() } else { text };
            cells.extend([
                or_dash(row.ipv4.as_deref()),
                or_dash(Some(&row.hostname)),
                // A missing route is not cost 0: that would read as "local".
                row.cost
                    .map_or_else(|| "-".to_owned(), |cost| cost.to_string()),
                metric(format!("{:.1}", row.latency_ms)),
                metric(format!("{:.2}", row.loss_rate)),
                metric(human_bytes(row.rx_bytes)),
                metric(human_bytes(row.tx_bytes)),
                metric(or_dash(Some(&row.tunnel))),
                or_dash(Some(&row.p2p)),
                or_dash(Some(&row.version)),
                if row.direct { "yes" } else { "relay" }.to_owned(),
            ]);
            cells
        })
        .collect();
    (header, body)
}

pub(crate) fn print_routes(rows: &[projection::RouteEntry], json: bool) -> anyhow::Result<()> {
    if json {
        return print_json(rows);
    }
    if rows.is_empty() {
        println!("no routes");
        return Ok(());
    }
    let (header, body) = routes_table(rows);
    print!("{}", render_table(&header, &body));
    Ok(())
}

fn routes_table(rows: &[projection::RouteEntry]) -> (Vec<&'static str>, Vec<Vec<String>>) {
    let multi_instance = distinct_instances(rows.iter().map(|row| row.instance.as_str()));
    // A next hop is an internal peer id, which says nothing to a reader. Every
    // hop has a row of its own in this table, so resolve the id against those
    // rows and print the same hostname/address the other columns use.
    let hop_rows: HashMap<(&str, u32), &projection::RouteEntry> = rows
        .iter()
        .map(|row| ((row.instance.as_str(), row.peer_id), row))
        .collect();
    let mut header = Vec::new();
    if multi_instance {
        header.push("instance");
    }
    header.extend([
        "ipv4",
        "hostname",
        "cost",
        "lat(ms)",
        "next_hop",
        "version",
        "proxy_cidrs",
    ]);
    let body = rows
        .iter()
        .map(|row| {
            let mut cells = Vec::with_capacity(header.len());
            if multi_instance {
                cells.push(row.instance.clone());
            }
            cells.extend([
                or_dash(row.ipv4.as_deref()),
                or_dash(Some(&row.hostname)),
                row.cost.to_string(),
                format!("{:.1}", row.path_latency_ms),
                next_hop_cell(
                    hop_rows
                        .get(&(row.instance.as_str(), row.next_hop_peer_id))
                        .copied(),
                    row.next_hop_peer_id,
                ),
                or_dash(Some(&row.version)),
                if row.proxy_cidrs.is_empty() {
                    "-".to_owned()
                } else {
                    row.proxy_cidrs.join(",")
                },
            ]);
            cells
        })
        .collect();
    (header, body)
}

/// Names a next hop the way the rest of the table names peers: `hostname (ip)`.
///
/// The hop's own row is the source of both; when it is missing the route table
/// and connection table disagree about that peer, so the bare id is all that is
/// left to show.
fn next_hop_cell(hop: Option<&projection::RouteEntry>, peer_id: u32) -> String {
    let Some(hop) = hop else {
        return peer_id.to_string();
    };
    // `ipv4` is the peer's address with its network mask; a hop is one host, so
    // the mask is noise here.
    let ip = hop
        .ipv4
        .as_deref()
        .and_then(|cidr| cidr.split('/').next())
        .unwrap_or_default();
    match (hop.hostname.is_empty(), ip.is_empty()) {
        (false, false) => format!("{} ({ip})", hop.hostname),
        (false, true) => hop.hostname.clone(),
        (true, false) => ip.to_owned(),
        (true, true) => peer_id.to_string(),
    }
}

/// True when the rows span more than one instance.
fn distinct_instances<'a>(instances: impl Iterator<Item = &'a str>) -> bool {
    let mut seen: Option<&str> = None;
    for instance in instances {
        match seen {
            None => seen = Some(instance),
            Some(first) if first != instance => return true,
            Some(_) => {}
        }
    }
    false
}

fn or_dash(value: Option<&str>) -> String {
    match value {
        Some(text) if !text.is_empty() => text.to_owned(),
        _ => "-".to_owned(),
    }
}

/// Renders a left-aligned table with two spaces between columns.
pub(crate) fn render_table(header: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = header.iter().map(|cell| cell.chars().count()).collect();
    for row in rows {
        for (index, cell) in row.iter().enumerate() {
            if index < widths.len() {
                widths[index] = widths[index].max(cell.chars().count());
            }
        }
    }

    let mut out = String::new();
    let mut push = |cells: &[String]| {
        let line: Vec<String> = cells
            .iter()
            .enumerate()
            .map(|(index, cell)| format!("{cell:<width$}", width = widths[index]))
            .collect();
        out.push_str(line.join("  ").trim_end());
        out.push('\n');
    };

    let header_row: Vec<String> = header.iter().map(|cell| (*cell).to_owned()).collect();
    push(&header_row);
    for row in rows {
        push(row);
    }
    out
}

/// Formats a byte count so the table stays narrow.
fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Prints recent lifecycle events from the node's ring, newest first.
pub(crate) fn print_events(rows: &[crate::activity::EventView], json: bool) -> anyhow::Result<()> {
    if json {
        return print_json(rows);
    }
    if rows.is_empty() {
        println!("no events");
        return Ok(());
    }
    let (header, body) = events_table(rows);
    print!("{}", render_table(&header, &body));
    Ok(())
}

fn events_table(rows: &[crate::activity::EventView]) -> (Vec<&'static str>, Vec<Vec<String>>) {
    let multi_instance = distinct_instances(rows.iter().map(|row| row.instance.as_str()));
    let mut header = Vec::new();
    if multi_instance {
        header.push("instance");
    }
    header.extend(["time(UTC)", "category", "summary"]);
    let body = rows
        .iter()
        .map(|row| {
            let mut cells = Vec::with_capacity(header.len());
            if multi_instance {
                cells.push(row.instance.clone());
            }
            cells.push(utc_hms(row.unix_ms));
            cells.push(row.category.clone());
            cells.push(row.summary.clone());
            cells
        })
        .collect();
    (header, body)
}

/// `HH:MM:SSZ`: the page renders local time from `unix_ms`, while the terminal
/// has no timezone database dependency, so the command states UTC explicitly.
fn utc_hms(unix_ms: u64) -> String {
    let seconds = unix_ms / 1000;
    format!(
        "{:02}:{:02}:{:02}Z",
        (seconds / 3600) % 24,
        (seconds / 60) % 60,
        seconds % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_align_and_drop_trailing_space() {
        let table = render_table(
            &["ipv4", "cost"],
            &[
                vec!["10.144.144.2/24".to_owned(), "1".to_owned()],
                vec!["-".to_owned(), "3".to_owned()],
            ],
        );
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines[0], "ipv4             cost");
        assert_eq!(lines[1], "10.144.144.2/24  1");
        assert_eq!(lines[2], "-                3");
        assert!(!table.contains("  \n"));
    }

    #[test]
    fn byte_counts_stay_readable() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(999), "999 B");
        assert_eq!(human_bytes(2048), "2.0 KiB");
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.0 MiB");
    }

    #[test]
    fn empty_values_render_as_a_dash() {
        assert_eq!(or_dash(None), "-");
        assert_eq!(or_dash(Some("")), "-");
        assert_eq!(or_dash(Some("tcp")), "tcp");
    }

    fn event_row(
        instance: &str,
        seq: u64,
        unix_ms: u64,
        summary: &str,
    ) -> crate::activity::EventView {
        crate::activity::EventView {
            seq,
            unix_ms,
            instance: instance.to_owned(),
            instance_id: "id".to_owned(),
            category: "conn".to_owned(),
            kind: "PeerConnAdded".to_owned(),
            peer_id: Some(1002),
            summary: summary.to_owned(),
            error: None,
            detail: None,
        }
    }

    #[test]
    fn events_table_formats_utc_time_and_widens_for_multiple_instances() {
        assert_eq!(utc_hms(0), "00:00:00Z");
        assert_eq!(utc_hms(3_661_500), "01:01:01Z");
        assert_eq!(utc_hms(86_399_999), "23:59:59Z");

        let single = [event_row(
            "node-a",
            2,
            3_661_000,
            "与节点 1002 建立连接（tcp，主动）",
        )];
        let (header, body) = events_table(&single);
        assert_eq!(header, vec!["time(UTC)", "category", "summary"]);
        assert_eq!(body[0][0], "01:01:01Z");
        assert_eq!(body[0][1], "conn");
        assert_eq!(body[0][2], "与节点 1002 建立连接（tcp，主动）");

        let multi = [
            event_row("node-a", 3, 0, "a"),
            event_row("node-b", 2, 0, "b"),
        ];
        let (header, body) = events_table(&multi);
        assert_eq!(header[0], "instance");
        assert_eq!(body[0][0], "node-a");
        assert_eq!(body[1][0], "node-b");
        assert_eq!(body[0].len(), header.len());
    }

    #[test]
    fn a_missing_export_is_reported_not_treated_as_an_error() {
        let path = std::env::temp_dir().join("talen-report-absent.json");
        let _ = std::fs::remove_file(&path);
        print_status_file(&path, false).expect("a missing export is not an error");
    }

    fn peer_row(instance: &str, peer_id: u32, cost: Option<i32>) -> projection::PeerRow {
        projection::PeerRow {
            instance: instance.to_owned(),
            peer_id,
            ipv4: cost.map(|_| "10.144.144.2/24".to_owned()),
            hostname: if cost.is_some() {
                "node-b".to_owned()
            } else {
                String::new()
            },
            cost,
            latency_ms: 1.5,
            loss_rate: 0.0,
            rx_bytes: 0,
            tx_bytes: 0,
            tunnel: String::new(),
            p2p: String::new(),
            nat: String::new(),
            version: String::new(),
            direct: true,
            next_hop: cost.map(|_| peer_id),
        }
    }

    #[test]
    fn peers_table_shows_the_p2p_mode_instead_of_the_legacy_nat_type() {
        let mut row = peer_row("node-a", 7, Some(1));
        row.p2p = "both(udp)".to_owned();
        let (header, body) = peers_table(&[row]);
        let p2p = header.iter().position(|cell| *cell == "p2p").unwrap();
        assert_eq!(body[0][p2p], "both(udp)");
        assert!(!header.contains(&"nat"));
    }

    #[test]
    fn a_peer_without_a_route_does_not_render_cost_zero() {
        let (header, body) = peers_table(&[peer_row("node-a", 7, None)]);
        let cost = header.iter().position(|cell| *cell == "cost").unwrap();
        assert_eq!(body[0][cost], "-");
        // Peer ids and next hops are internal addressing: the table identifies a
        // peer by its hostname and address instead.
        assert!(!header.contains(&"id"));
        assert!(!header.contains(&"next_hop"));
        // No instance column for a single-instance node.
        assert_eq!(header[0], "ipv4");
    }

    #[test]
    fn the_local_row_shows_cost_zero_and_no_counters() {
        let (header, body) = peers_table(&[peer_row("node-a", 7, Some(0))]);
        let cell = |name: &str| {
            let index = header.iter().position(|cell| *cell == name).unwrap();
            body[0][index].clone()
        };
        assert_eq!(cell("cost"), "0");
        // The local node holds no connection of its own, so a latency or
        // counter of 0 would read as "measured, and it is zero".
        for column in ["lat(ms)", "loss", "rx", "tx", "tunnel"] {
            assert_eq!(cell(column), "-", "{column}");
        }
    }

    fn route_row(
        peer_id: u32,
        hostname: &str,
        ipv4: Option<&str>,
        next_hop: u32,
    ) -> projection::RouteEntry {
        projection::RouteEntry {
            instance: "node-a".to_owned(),
            peer_id,
            hostname: hostname.to_owned(),
            ipv4: ipv4.map(ToOwned::to_owned),
            next_hop_peer_id: next_hop,
            cost: 2,
            path_latency_ms: 1.0,
            proxy_cidrs: Vec::new(),
            version: "2.7.1".to_owned(),
        }
    }

    #[test]
    fn routes_name_the_next_hop_instead_of_its_id() {
        let rows = [
            route_row(4, "node-a", Some("10.144.199.11/24"), 4),
            route_row(3, "leaf-c", Some("10.144.199.13/24"), 2),
            route_row(2, "hub-b", Some("10.144.199.12/24"), 2),
        ];
        let (header, body) = routes_table(&rows);
        let cell = |row: usize, name: &str| {
            let index = header.iter().position(|cell| *cell == name).unwrap();
            body[row][index].clone()
        };
        assert_eq!(cell(0, "next_hop"), "node-a (10.144.199.11)");
        assert_eq!(cell(1, "next_hop"), "hub-b (10.144.199.12)");
    }

    #[test]
    fn a_next_hop_falls_back_to_whatever_is_known_about_it() {
        // The hop is known by name but has no address yet.
        let rows = [
            route_row(3, "leaf-c", None, 2),
            route_row(2, "hub-b", None, 2),
        ];
        let (header, body) = routes_table(&rows);
        let next_hop = header.iter().position(|cell| *cell == "next_hop").unwrap();
        assert_eq!(body[0][next_hop], "hub-b");

        // The hop has no row at all, so only its id is left.
        let rows = [route_row(3, "leaf-c", None, 99)];
        let (header, body) = routes_table(&rows);
        let next_hop = header.iter().position(|cell| *cell == "next_hop").unwrap();
        assert_eq!(body[0][next_hop], "99");
    }

    #[test]
    fn several_instances_add_a_disambiguating_column() {
        let rows = [
            peer_row("node-a", 7, Some(1)),
            peer_row("node-b", 7, Some(1)),
        ];
        let (header, body) = peers_table(&rows);
        assert_eq!(header[0], "instance");
        assert_eq!(body[0][0], "node-a");
        assert_eq!(body[1][0], "node-b");
        assert_eq!(body[0].len(), header.len());
    }
}
