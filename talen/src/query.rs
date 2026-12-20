//! Request/response protocol for the on-demand query channel.
//!
//! One line in, one line out: `{"op":"peers"}` becomes
//! `{"ok":true,"data":[…]}`. The envelope keeps protocol errors and collection
//! results distinguishable without a second round trip.

use std::sync::Arc;

use anyhow::Context as _;
use serde::{Deserialize, Serialize};
use talen_native::instance::factory::NativeInstanceManager;

use crate::{activity::EventLog, activity::EventView, ipc, projection, status};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(crate) enum Request {
    Status,
    Peers,
    Routes,
    /// Recent lifecycle events from the node's in-memory event ring, newest
    /// first. Shared by `tl/tlm events` and the management console.
    Events,
    /// One round trip to a peer, answered with the elapsed microseconds.
    ///
    /// Deliberately one probe per request: the client stays in charge of the
    /// sample count and pacing, so a peer that never answers cannot hold a
    /// single request open for longer than one probe timeout.
    Probe {
        peer_id: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        instance: Option<String>,
    },
    /// The full forwarding path to a peer, rebuilt from the cached global
    /// topology. `null` when the peer is unreachable.
    ///
    /// The search runs inside the node because the topology is kernel state;
    /// shipping the whole graph to the client would be both larger and staler
    /// than asking for the one path.
    TracePath {
        peer_id: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        instance: Option<String>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
struct Envelope {
    ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    data: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Reserves the endpoint name.
///
/// Called before the network instance starts: a duplicate `--pipe` means another
/// node already owns the name, and discovering that only after joining the
/// network would briefly put two instances on the same address.
pub(crate) async fn bind_endpoint(pipe: &str) -> anyhow::Result<ipc::Listener> {
    ipc::validate_name(pipe)?;
    ipc::bind(pipe).await
}

/// Starts serving snapshots on an already-bound endpoint.
pub(crate) fn serve(
    listener: ipc::Listener,
    manager: Arc<NativeInstanceManager>,
    events: Arc<EventLog>,
) -> tokio::task::JoinHandle<()> {
    let respond: ipc::Responder = Arc::new(move |line: String| {
        let manager = manager.clone();
        let events = events.clone();
        Box::pin(async move { answer(&manager, &events, &line).await })
    });
    ipc::spawn(listener, respond)
}

async fn answer(manager: &NativeInstanceManager, events: &EventLog, line: &str) -> String {
    let envelope = match serde_json::from_str::<Request>(line.trim()) {
        Ok(Request::Status) => ok(status::collect_status(manager).await),
        Ok(Request::Peers) => ok(projection::collect_peer_rows(manager).await),
        Ok(Request::Routes) => ok(projection::collect_routes(manager).await),
        Ok(Request::Events) => ok(events.views()),
        Ok(Request::Probe { peer_id, instance }) => {
            match probe(manager, peer_id, instance.as_deref()).await {
                Ok(rtt_us) => ok(ProbeReply { rtt_us }),
                Err(error) => fail(format!("{error:#}")),
            }
        }
        Ok(Request::TracePath { peer_id, instance }) => {
            ok(projection::trace_path(manager, instance.as_deref(), peer_id).await)
        }
        Err(error) => fail(format!("invalid request: {error}")),
    };
    serde_json::to_string(&envelope).unwrap_or_else(|error| {
        // Falling back to a hand-written envelope keeps the client's parser
        // honest: it will report a protocol error instead of hanging.
        format!(r#"{{"ok":false,"error":"response serialization failed: {error}"}}"#)
    })
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct ProbeReply {
    pub(crate) rtt_us: u64,
}

/// Sends one probe through one instance.
///
/// `instance` selects which instance probes the peer; `trace` always passes the
/// instance that owns the route target. Omitting it probes the first running
/// instance, which is enough for a single-instance node.
async fn probe(
    manager: &NativeInstanceManager,
    peer_id: u32,
    instance: Option<&str>,
) -> anyhow::Result<u64> {
    let instances = manager.instances();
    let target = match instance {
        Some(name) => instances
            .iter()
            .find(|candidate| candidate.instance_name() == name)
            .with_context(|| format!("no running instance is named {name:?}"))?,
        None => instances
            .first()
            .context("this node has no running instance")?,
    };
    target.probe_peer(peer_id).await
}

fn ok<T: Serialize>(data: T) -> Envelope {
    match serde_json::to_value(data) {
        Ok(data) => Envelope {
            ok: true,
            data: Some(data),
            error: None,
        },
        Err(error) => fail(format!("serialization failed: {error}")),
    }
}

fn fail(error: String) -> Envelope {
    Envelope {
        ok: false,
        data: None,
        error: Some(error),
    }
}

async fn fetch(pipe: &str, request: Request) -> anyhow::Result<serde_json::Value> {
    ipc::validate_name(pipe)?;
    let line = serde_json::to_string(&request)?;
    let response = ipc::request(pipe, &line).await?;
    let envelope: Envelope = serde_json::from_str(&response)
        .with_context(|| format!("malformed response from the node: {response}"))?;
    match (envelope.ok, envelope.data) {
        (true, Some(data)) => Ok(data),
        _ => anyhow::bail!(
            envelope
                .error
                .unwrap_or_else(|| "the node returned no data".to_owned())
        ),
    }
}

pub(crate) async fn fetch_status(pipe: &str) -> anyhow::Result<status::StatusSnapshot> {
    Ok(serde_json::from_value(fetch(pipe, Request::Status).await?)?)
}

pub(crate) async fn fetch_peers(pipe: &str) -> anyhow::Result<Vec<projection::PeerRow>> {
    Ok(serde_json::from_value(fetch(pipe, Request::Peers).await?)?)
}

pub(crate) async fn fetch_routes(pipe: &str) -> anyhow::Result<Vec<projection::RouteEntry>> {
    Ok(serde_json::from_value(fetch(pipe, Request::Routes).await?)?)
}

/// Recent lifecycle events from the node's in-memory ring, newest first.
pub(crate) async fn fetch_events(pipe: &str) -> anyhow::Result<Vec<EventView>> {
    Ok(serde_json::from_value(fetch(pipe, Request::Events).await?)?)
}

/// One probe round trip through the node, in microseconds.
pub(crate) async fn fetch_probe(
    pipe: &str,
    peer_id: u32,
    instance: Option<&str>,
) -> anyhow::Result<u64> {
    let request = Request::Probe {
        peer_id,
        instance: instance.map(ToOwned::to_owned),
    };
    let reply: ProbeReply = serde_json::from_value(fetch(pipe, request).await?)?;
    Ok(reply.rtt_us)
}

/// The hop ids from this node to `peer_id`, nearest first, or `None` when the
/// peer is not reachable.
pub(crate) async fn fetch_trace_path(
    pipe: &str,
    peer_id: u32,
    instance: Option<&str>,
) -> anyhow::Result<Option<Vec<u32>>> {
    let request = Request::TracePath {
        peer_id,
        instance: instance.map(ToOwned::to_owned),
    };
    Ok(serde_json::from_value(fetch(pipe, request).await?)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_tagged_single_line_json() {
        assert_eq!(
            serde_json::to_string(&Request::Peers).unwrap(),
            r#"{"op":"peers"}"#
        );
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"op":"routes"}"#).unwrap(),
            Request::Routes
        ));
        assert_eq!(
            serde_json::to_string(&Request::Events).unwrap(),
            r#"{"op":"events"}"#
        );
        assert!(serde_json::from_str::<Request>(r#"{"op":"bogus"}"#).is_err());
        assert!(serde_json::from_str::<Request>("peers").is_err());
    }

    #[test]
    fn a_probe_names_the_peer_and_optionally_the_instance() {
        assert_eq!(
            serde_json::to_string(&Request::Probe {
                peer_id: 42,
                instance: None
            })
            .unwrap(),
            r#"{"op":"probe","peer_id":42}"#
        );
        assert_eq!(
            serde_json::to_string(&Request::Probe {
                peer_id: 42,
                instance: Some("node-a".to_owned())
            })
            .unwrap(),
            r#"{"op":"probe","peer_id":42,"instance":"node-a"}"#
        );
    }

    #[test]
    fn envelopes_round_trip_without_null_noise() {
        let text = serde_json::to_string(&ok(vec![1, 2, 3])).unwrap();
        assert_eq!(text, r#"{"ok":true,"data":[1,2,3]}"#);

        let text = serde_json::to_string(&fail("boom".to_owned())).unwrap();
        assert_eq!(text, r#"{"ok":false,"error":"boom"}"#);
    }
}
