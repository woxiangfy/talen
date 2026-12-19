use std::{any::Any, net::IpAddr, sync::Arc};

use url::Url;

use crate::{
    config::peers::AclWhitelistSnapshot,
    connectivity::manual::ManualConnectorSnapshot,
    foundation::stats::MetricSnapshot,
    peers::{
        access_card_manager::{
            AccessCardManager, CardManageError, IssuedCardView, OutboundCardView,
        },
        conn::peer_conn::PeerConnId,
        credential_manager::{
            CredentialCreateOptions, CredentialInfo, CredentialUpsertOptions, GeneratedCredential,
        },
        peer_manager::PeerSnapshot,
    },
};

use super::{CoreInstance, CoreInstanceHost, CorePacketPlane};

impl<H> CoreInstance<H>
where
    H: CoreInstanceHost,
{
    pub fn instance_id(&self) -> uuid::Uuid {
        self.peer_manager.instance_id()
    }

    pub fn instance_name(&self) -> &str {
        &self.instance_name
    }

    pub fn add_connector(&self, url: Url) -> anyhow::Result<()> {
        self.manual
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("inbound-only connectivity has no outbound connectors"))?
            .add_connector(url)
    }

    pub fn remove_connector(&self, url: &Url) -> bool {
        self.manual
            .as_ref()
            .is_some_and(|manual| manual.remove_connector(url))
    }

    pub fn clear_connectors(&self) {
        if let Some(manual) = &self.manual {
            manual.clear_connectors();
        }
    }

    pub fn list_connectors(&self) -> Vec<ManualConnectorSnapshot> {
        self.manual
            .as_ref()
            .map(|manual| manual.list_connectors())
            .unwrap_or_default()
    }

    pub fn running_listeners(&self) -> Vec<Url> {
        self.running_listeners.running_listeners()
    }

    pub fn peer_id(&self) -> crate::config::PeerId {
        self.peer_manager.my_peer_id()
    }

    pub fn packet_plane(&self) -> Arc<CorePacketPlane> {
        self.packet_plane.clone()
    }

    /// Recovers the concrete Host runtime Adapter for host-specific integration.
    pub fn runtime_host<T: super::InstanceRuntimeHost>(&self) -> Option<&T> {
        let runtime_host: &dyn Any = self.instance_runtime.as_ref();
        runtime_host.downcast_ref()
    }

    pub fn attach_tun_fd(&self, fd: i32) -> anyhow::Result<()> {
        self.instance_runtime.attach_tun_fd(fd)
    }

    pub fn latest_error(&self) -> Option<String> {
        self.latest_error.read().clone()
    }

    pub fn is_ready(&self) -> bool {
        self.state() == super::CoreInstanceState::Running
    }

    pub fn management_events(&self) -> Vec<String> {
        self.instance_runtime.management_events()
    }

    pub fn global_peer_map_snapshot(&self) -> crate::proto::peer_rpc::GetGlobalPeerMapResponse {
        self.peer_center.global_peer_map_snapshot()
    }

    pub async fn peer_snapshots(&self) -> Vec<PeerSnapshot> {
        self.peer_manager.list_peer_snapshots().await
    }

    pub async fn node_snapshot(&self) -> crate::peers::peer_manager::NodeSnapshot {
        let mut snapshot = self
            .peer_manager
            .node_snapshot(self.running_listeners())
            .await;
        if let Some(direct) = &self.direct {
            snapshot.ip_list = direct
                .local_address_observations_with_stun(&snapshot.stun_info)
                .await;
        }
        snapshot
    }

    pub async fn route_snapshots(&self) -> Vec<crate::proto::core_peer::peer::Route> {
        self.peer_manager.list_route_snapshots().await
    }

    /// Round-trips one probe to `peer_id` through the mesh, returning the
    /// elapsed microseconds. `PeerManager::probe_peer` documents what is sent
    /// and why a relayed peer answers it too.
    pub async fn probe_peer(&self, peer_id: crate::config::PeerId) -> anyhow::Result<u64> {
        let elapsed = self
            .peer_manager
            .probe_peer(peer_id, std::time::Duration::from_millis(800))
            .await?;
        Ok(u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX))
    }

    pub async fn dump_route(&self) -> String {
        self.peer_manager.dump_route().await
    }

    pub async fn local_public_ipv6_info(
        &self,
    ) -> crate::proto::core_peer::peer::ListPublicIpv6InfoResponse {
        self.peer_manager.local_public_ipv6_info().await
    }

    pub async fn foreign_network_route_infos(
        &self,
    ) -> crate::proto::peer_rpc::RouteForeignNetworkInfos {
        self.peer_manager.foreign_network_route_infos().await
    }

    pub async fn foreign_network_snapshots(
        &self,
        include_trusted_keys: bool,
    ) -> std::collections::HashMap<String, crate::peers::foreign_network::ForeignNetworkEntryInfo>
    {
        self.peer_manager
            .list_foreign_network_infos(include_trusted_keys)
            .await
    }

    pub async fn foreign_network_route_summary(
        &self,
    ) -> crate::proto::peer_rpc::RouteForeignNetworkSummary {
        self.peer_manager.foreign_network_route_summary().await
    }

    pub fn acl_stats(&self) -> crate::proto::acl::AclStats {
        self.peer_manager.acl_stats()
    }

    pub fn acl_whitelist_snapshot(&self) -> AclWhitelistSnapshot {
        let config = self.runtime_config.snapshot();
        AclWhitelistSnapshot::from(&config.services.acl)
    }

    pub fn generate_credential(
        &self,
        options: CredentialCreateOptions,
    ) -> anyhow::Result<GeneratedCredential> {
        if !self.peer_manager.can_manage_credentials() {
            anyhow::bail!("only admin nodes (with network_secret) can generate credentials");
        }
        if options.ttl.is_zero() {
            anyhow::bail!("ttl_seconds must be positive");
        }
        let generated = self
            .peer_manager
            .credential_manager()
            .generate_credential_with_options(options)
            .map_err(anyhow::Error::msg)?;
        self.peer_manager.notify_credential_changed();
        Ok(generated)
    }

    pub fn revoke_credential(&self, credential_id: &str) -> anyhow::Result<bool> {
        if !self.peer_manager.can_manage_credentials() {
            anyhow::bail!("only admin nodes (with network_secret) can revoke credentials");
        }
        let revoked = self
            .peer_manager
            .credential_manager()
            .revoke_credential(credential_id)
            .map_err(anyhow::Error::msg)?;
        if revoked {
            self.peer_manager.notify_credential_changed();
        }
        Ok(revoked)
    }

    pub fn upsert_credential(&self, options: CredentialUpsertOptions) -> anyhow::Result<bool> {
        if !self.peer_manager.can_manage_credentials() {
            anyhow::bail!("only admin nodes (with network_secret) can import credentials");
        }
        let changed = self
            .peer_manager
            .credential_manager()
            .upsert_credential(options)
            .map_err(anyhow::Error::msg)?;
        if changed {
            self.peer_manager.notify_credential_changed();
        }
        Ok(changed)
    }

    pub fn credential_snapshots(&self) -> Vec<CredentialInfo> {
        self.peer_manager.credential_manager().list_credentials()
    }

    fn access_card_manager(&self) -> anyhow::Result<Arc<AccessCardManager>> {
        let manager = self
            .peer_manager
            .access_card_manager()
            .ok_or_else(|| anyhow::anyhow!("access card store is not configured"))?;
        if let Some(error) = manager.storage_load_error() {
            anyhow::bail!("access card store is unavailable: {error}");
        }
        Ok(manager)
    }

    pub async fn issue_access_card(
        &self,
        label: String,
        expires_at: Option<i64>,
    ) -> anyhow::Result<(uuid::Uuid, uuid::Uuid, String)> {
        let issued = self
            .access_card_manager()?
            .issue_card(&label, expires_at)
            .map_err(anyhow::Error::msg)?;
        Ok((issued.issuer_id, issued.card_id, issued.token))
    }

    pub fn list_issued_access_cards(&self) -> Vec<IssuedCardView> {
        self.peer_manager
            .access_card_manager()
            .map(|manager| manager.list_issued_cards())
            .unwrap_or_default()
    }

    pub async fn revoke_access_card(&self, card_id: uuid::Uuid) -> anyhow::Result<(bool, usize)> {
        let manager = self.access_card_manager()?;
        let bindings = match manager.revoke_card(&card_id) {
            Ok(bindings) => bindings,
            // Unknown / already-terminal cards are idempotent no-ops.
            Err(
                CardManageError::NotFound(_)
                | CardManageError::NotActive(_)
                | CardManageError::Expired(_),
            ) => return Ok((false, 0)),
            // Terminal state is effective in memory; still close the bound
            // connections, but surface the persistence failure to the caller.
            Err(CardManageError::Persist(_, bindings)) => {
                let closed = self.peer_manager.close_peer_conns(bindings).await;
                anyhow::bail!(
                    "card revoked in memory but persisting the card store failed; \
                     closed {closed} bound connections"
                );
            }
            Err(error) => return Err(error.into()),
        };
        let closed = self.peer_manager.close_peer_conns(bindings).await;
        Ok((true, closed))
    }

    pub async fn update_access_card(
        &self,
        card_id: uuid::Uuid,
        label: Option<String>,
        expires_at: Option<i64>,
    ) -> anyhow::Result<(bool, usize)> {
        let manager = self.access_card_manager()?;
        let bindings = match manager.update_card(&card_id, label, expires_at) {
            Ok(bindings) => bindings,
            Err(
                CardManageError::NotFound(_)
                | CardManageError::NotActive(_)
                | CardManageError::Expired(_),
            ) => return Ok((false, 0)),
            Err(CardManageError::Persist(_, bindings)) => {
                let closed = self.peer_manager.close_peer_conns(bindings).await;
                anyhow::bail!(
                    "card updated in memory but persisting the card store failed; \
                     closed {closed} bound connections"
                );
            }
            Err(error) => return Err(error.into()),
        };
        let closed = self.peer_manager.close_peer_conns(bindings).await;
        Ok((true, closed))
    }

    pub fn list_outbound_access_cards(&self) -> Vec<OutboundCardView> {
        self.peer_manager
            .access_card_manager()
            .map(|manager| manager.list_outbound_cards())
            .unwrap_or_default()
    }

    pub async fn import_outbound_access_card(
        &self,
        token: String,
        label: Option<String>,
    ) -> anyhow::Result<uuid::Uuid> {
        self.access_card_manager()?
            .import_outbound_card(&token, label)
            .map_err(anyhow::Error::msg)
    }

    pub async fn remove_outbound_access_card(
        &self,
        issuer_id: uuid::Uuid,
        card_id: uuid::Uuid,
    ) -> anyhow::Result<bool> {
        self.access_card_manager()?
            .remove_outbound_card(issuer_id, card_id)
            .map_err(anyhow::Error::msg)
    }

    #[cfg(feature = "web-client")]
    pub(crate) fn credential_manager(
        &self,
    ) -> Arc<crate::peers::credential_manager::CredentialManager> {
        self.peer_manager.credential_manager()
    }

    #[cfg(feature = "web-client")]
    pub(crate) fn notify_credential_changed(&self) {
        self.peer_manager.notify_credential_changed();
    }

    pub fn metric_snapshots(&self) -> Vec<MetricSnapshot> {
        self.peer_manager.stats_manager().get_all_metrics()
    }

    pub fn prometheus_metrics(&self) -> String {
        self.peer_manager.stats_manager().export_prometheus()
    }

    pub async fn close_peer_conn(
        &self,
        peer_id: crate::config::PeerId,
        conn_id: &PeerConnId,
    ) -> Result<(), crate::peers::error::Error> {
        self.peer_manager.close_peer_conn(peer_id, conn_id).await
    }

    pub async fn update_exit_nodes(&self, exit_nodes: Vec<IpAddr>) {
        self.peer_manager.update_exit_nodes(exit_nodes).await;
    }

    pub async fn refresh_acl_groups(&self) {
        self.peer_manager.get_route().refresh_acl_groups().await;
    }
}
