//! Use-case entry points behind the management UI endpoints.

use talen_native::instance::factory::NativeInstanceManager;

use crate::{activity::EventLog, collect_status, projection, topology, trace};

pub(crate) async fn status(manager: &NativeInstanceManager) -> anyhow::Result<Vec<u8>> {
    Ok(serde_json::to_vec(&collect_status(manager).await)?)
}

pub(crate) async fn peers(manager: &NativeInstanceManager) -> anyhow::Result<Vec<u8>> {
    Ok(serde_json::to_vec(
        &projection::collect_peers(manager).await,
    )?)
}

pub(crate) async fn routes(manager: &NativeInstanceManager) -> anyhow::Result<Vec<u8>> {
    Ok(serde_json::to_vec(
        &projection::collect_routes(manager).await,
    )?)
}

pub(crate) fn events(events: &EventLog) -> anyhow::Result<Vec<u8>> {
    Ok(serde_json::to_vec(&events.views())?)
}

pub(crate) async fn topology(manager: &NativeInstanceManager) -> anyhow::Result<Vec<u8>> {
    Ok(serde_json::to_vec(
        &topology::collect_topology(manager).await,
    )?)
}

pub(crate) async fn trace_report(
    manager: &NativeInstanceManager,
    target: &str,
    probe_count: u32,
) -> anyhow::Result<Vec<u8>> {
    let report = trace::collect_report(manager, target, probe_count).await?;
    Ok(serde_json::to_vec(&report)?)
}
