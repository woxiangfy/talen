//! Configuration readback and patching for the management UI.
//!
//! A patch is applied to the on-disk TOML document only when it changes the
//! document. A changed document is validated before it replaces the file, and a
//! failed restart restores both the previous file and the previous instances.

use std::{path::Path, time::Duration};

use anyhow::Context as _;
use serde::{Deserialize, Serialize};
use talen_native::{
    common::{
        config::{ConfigFileControl, TomlConfigLoader},
        entry::{self, EntryMode, LogOverrides},
    },
    instance::factory::NativeInstanceManager,
};

use crate::fsutil;

#[derive(Deserialize, Default)]
pub(crate) struct ConfigPatch {
    pub(crate) network_name: Option<String>,
    pub(crate) network_secret: Option<String>,
    pub(crate) ipv4: Option<String>,
    pub(crate) listeners: Option<Vec<String>>,
    pub(crate) hostname: Option<String>,
    pub(crate) mtu: Option<u32>,
}

#[derive(Serialize)]
pub(crate) struct ConfigView {
    /// `"single"` or `"manifest"`; manifest mode is read-only here.
    mode: &'static str,
    editable: bool,
    /// Raw `instance` entries in manifest mode, empty in single mode.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    instances: Vec<String>,
    network_name: Option<String>,
    ipv4: Option<String>,
    listeners: Vec<String>,
    hostname: Option<String>,
    mtu: Option<u32>,
    has_secret: bool,
}

pub(crate) fn read_config_view(path: &Path) -> anyhow::Result<ConfigView> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let parsed = entry::parse_entry(&text, &path.display().to_string())?;
    if parsed.mode() == EntryMode::Manifest {
        // A manifest has no network fields to edit here; do not invent empty
        // ones — report the mode and the instance list for display only.
        return Ok(ConfigView {
            mode: "manifest",
            editable: false,
            instances: parsed.manifest_instances().unwrap_or_default().to_vec(),
            network_name: None,
            ipv4: None,
            listeners: Vec::new(),
            hostname: None,
            mtu: None,
            has_secret: false,
        });
    }
    let root: toml::Value = toml::from_str(&text).context("config is not valid TOML")?;
    let table = root.as_table();
    let identity = table
        .and_then(|t| t.get("network_identity"))
        .and_then(|value| value.as_table());

    Ok(ConfigView {
        mode: "single",
        editable: true,
        instances: Vec::new(),
        network_name: identity
            .and_then(|t| t.get("network_name"))
            .and_then(|value| value.as_str())
            .map(str::to_owned),
        has_secret: identity
            .and_then(|t| t.get("network_secret"))
            .and_then(|value| value.as_str())
            .is_some(),
        ipv4: table
            .and_then(|t| t.get("ipv4"))
            .and_then(|value| value.as_str())
            .map(str::to_owned),
        listeners: table
            .and_then(|t| t.get("listeners"))
            .and_then(|value| value.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|value| value.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default(),
        hostname: table
            .and_then(|t| t.get("hostname"))
            .and_then(|value| value.as_str())
            .map(str::to_owned),
        mtu: table
            .and_then(|t| t.get("flags"))
            .and_then(|value| value.as_table())
            .and_then(|flags| flags.get("mtu"))
            .and_then(|value| value.as_integer())
            .map(|value| value as u32),
    })
}

/// Rejects manifest-mode writes before any file is touched: the management
/// page only edits a single-instance config.
fn ensure_single_mode(path: &Path, text: &str) -> anyhow::Result<()> {
    let parsed = entry::parse_entry(text, &path.display().to_string())?;
    if parsed.mode() == EntryMode::Manifest {
        anyhow::bail!(
            "multi-instance mode: {} only holds the instance list and logging; the management \
             page is read-only here — edit config.toml and the instance files directly",
            path.display()
        );
    }
    Ok(())
}

/// Applies a patch to a parsed TOML document without touching the filesystem.
///
/// Values are validated before they are written, so an invalid patch leaves
/// the caller's document unchanged for single-field patches.
fn apply_patch(root: &mut toml::Value, patch: ConfigPatch) -> anyhow::Result<()> {
    let table = root
        .as_table_mut()
        .context("config root must be a TOML table")?;

    if patch.network_name.is_some() || patch.network_secret.is_some() {
        let identity = table
            .entry("network_identity")
            .or_insert_with(|| toml::Value::Table(Default::default()));
        let identity = identity
            .as_table_mut()
            .context("network_identity must be a table")?;
        if let Some(name) = patch.network_name {
            let name = name.trim();
            anyhow::ensure!(!name.is_empty(), "network_name must not be empty");
            identity.insert("network_name".into(), toml::Value::String(name.to_owned()));
        }
        if let Some(secret) = patch.network_secret {
            if secret.is_empty() {
                identity.remove("network_secret");
            } else {
                identity.insert("network_secret".into(), toml::Value::String(secret));
            }
        }
    }

    if let Some(ipv4) = patch.ipv4 {
        let ipv4 = ipv4.trim();
        if ipv4.is_empty() {
            table.remove("ipv4");
        } else {
            validate_ipv4(ipv4)?;
            table.insert("ipv4".into(), toml::Value::String(ipv4.to_owned()));
        }
    }

    if let Some(listeners) = patch.listeners {
        let listeners: Vec<String> = listeners
            .into_iter()
            .map(|item| item.trim().to_owned())
            .filter(|item| !item.is_empty())
            .collect();
        for listener in &listeners {
            anyhow::ensure!(
                listener.contains("://"),
                "listener {listener:?} must use the form <scheme>://<address>"
            );
        }
        table.insert(
            "listeners".into(),
            toml::Value::Array(listeners.into_iter().map(toml::Value::String).collect()),
        );
    }

    if let Some(hostname) = patch.hostname {
        let hostname = hostname.trim();
        if hostname.is_empty() {
            table.remove("hostname");
        } else {
            table.insert("hostname".into(), toml::Value::String(hostname.to_owned()));
        }
    }

    if let Some(mtu) = patch.mtu {
        anyhow::ensure!(
            (576..=65535).contains(&mtu),
            "mtu must be between 576 and 65535"
        );
        let flags = table
            .entry("flags")
            .or_insert_with(|| toml::Value::Table(Default::default()));
        let flags = flags.as_table_mut().context("flags must be a table")?;
        flags.insert("mtu".into(), toml::Value::Integer(i64::from(mtu)));
    }

    Ok(())
}

fn validate_ipv4(value: &str) -> anyhow::Result<()> {
    let (address, prefix) = match value.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (value, None),
    };
    address
        .parse::<std::net::Ipv4Addr>()
        .with_context(|| format!("invalid IPv4 address {address:?}"))?;
    if let Some(prefix) = prefix {
        let prefix: u8 = prefix
            .parse()
            .with_context(|| format!("invalid IPv4 prefix {prefix:?}"))?;
        anyhow::ensure!(prefix <= 32, "IPv4 prefix must be 0..=32");
    }
    Ok(())
}

/// Applies a patch, persists it, and restarts the instances.
///
/// A patch that does not change the document is a no-op: the file is not
/// rewritten and the instances are not restarted.
pub(crate) async fn apply_config(
    manager: &NativeInstanceManager,
    path: &Path,
    patch: ConfigPatch,
) -> anyhow::Result<()> {
    // Serialize read-modify-write and the following restart with other
    // process-level mutations.
    let mutation_lock = manager.mutation_lock();
    let _mutation = mutation_lock.lock().await;

    let previous = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    // Multi-instance configs are read-only in the management page.
    ensure_single_mode(path, &previous)?;
    let mut root: toml::Value = toml::from_str(&previous).context("config is not valid TOML")?;
    let original = root.clone();
    apply_patch(&mut root, patch)?;
    if root == original {
        return Ok(());
    }

    let new_text = toml::to_string_pretty(&root).context("failed to serialize config")?;
    TomlConfigLoader::new_from_str(&new_text).context("edited config failed validation")?;
    // The logging sections survived the edit unchanged in shape; validate them
    // with the same parser the node uses at startup before replacing the file.
    let edited = entry::parse_entry(&new_text, &path.display().to_string())
        .context("edited config failed logging validation")?;
    entry::resolve_log_options(&edited, path, entry::DEFAULT_PIPE, &LogOverrides::default())
        .context("edited config failed logging validation")?;
    fsutil::write_atomic(path, new_text.as_bytes(), false)?;

    match restart_instances(manager, path).await {
        Ok(()) => Ok(()),
        Err(error) => {
            log::error!(
                "restart with the edited config failed, restoring previous config: {error:#}"
            );
            restore_previous(manager, path, &previous)
                .await
                .inspect_err(|restore| {
                    log::error!("restoring the previous configuration also failed: {restore:#}");
                })?;
            Err(error
                .context("edited configuration did not start; previous configuration restored"))
        }
    }
}

async fn restore_previous(
    manager: &NativeInstanceManager,
    path: &Path,
    previous: &str,
) -> anyhow::Result<()> {
    fsutil::write_atomic(path, previous.as_bytes(), false)
        .context("failed to restore the previous configuration file")?;
    restart_instances(manager, path)
        .await
        .context("failed to restart with the previous configuration")
}

/// How long a restart may take before it is treated as failed. The restarted
/// instance creates its virtual NIC again, so it shares the process startup
/// budget: a slow wintun bring-up must not roll back a valid configuration.
const RESTART_READY_TIMEOUT: Duration = crate::run::READY_TIMEOUT;

async fn restart_instances(manager: &NativeInstanceManager, path: &Path) -> anyhow::Result<()> {
    // Restarting the single instance (delete every instance, start one) is
    // only valid in single-instance mode.
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    ensure_single_mode(path, &text)?;
    // Load before deleting: an unreadable configuration must not leave the
    // process without any instance.
    let config = TomlConfigLoader::new_from_str_with_source(&path.display().to_string(), &text)?;
    let ids = manager.instance_ids();
    manager.delete_network_instances(ids).await?;
    let instance_id = manager.run_network_instance(config, ConfigFileControl::STATIC_CONFIG)?;

    // `run_network_instance` starts the instance on the runtime and returns
    // before startup completes. Observe the new instance so a failed start
    // still takes the rollback path instead of reporting success.
    crate::run::wait_until_ready(manager, &[instance_id], RESTART_READY_TIMEOUT).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> toml::Value {
        toml::from_str(
            r#"
network_identity = { network_name = "old", network_secret = "secret" }
ipv4 = "10.144.144.1/24"
listeners = ["tcp://0.0.0.0:11010"]
hostname = "old-host"

[flags]
mtu = 1380
"#,
        )
        .unwrap()
    }

    #[test]
    fn patch_updates_identity_and_network_fields() {
        let mut root = base();
        apply_patch(
            &mut root,
            ConfigPatch {
                network_name: Some(" new ".into()),
                ipv4: Some("10.0.0.2/24".into()),
                hostname: Some("  ".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            root["network_identity"]["network_name"].as_str(),
            Some("new")
        );
        assert_eq!(root["ipv4"].as_str(), Some("10.0.0.2/24"));
        assert!(root.get("hostname").is_none());
    }

    #[test]
    fn empty_secret_removes_the_key() {
        let mut root = base();
        apply_patch(
            &mut root,
            ConfigPatch {
                network_secret: Some(String::new()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            root["network_identity"]
                .as_table()
                .unwrap()
                .get("network_secret")
                .is_none()
        );
    }

    #[test]
    fn listeners_are_trimmed_and_filtered() {
        let mut root = base();
        apply_patch(
            &mut root,
            ConfigPatch {
                listeners: Some(vec![" tcp://0.0.0.0:1 ".into(), "   ".into()]),
                ..Default::default()
            },
        )
        .unwrap();
        let listeners = root["listeners"].as_array().unwrap();
        assert_eq!(listeners.len(), 1);
        assert_eq!(listeners[0].as_str(), Some("tcp://0.0.0.0:1"));
    }

    #[test]
    fn invalid_values_are_rejected() {
        for patch in [
            ConfigPatch {
                ipv4: Some("10.0.0.300".into()),
                ..Default::default()
            },
            ConfigPatch {
                mtu: Some(100),
                ..Default::default()
            },
            ConfigPatch {
                listeners: Some(vec!["127.0.0.1:11010".into()]),
                ..Default::default()
            },
            ConfigPatch {
                network_name: Some("   ".into()),
                ..Default::default()
            },
        ] {
            let mut root = base();
            assert!(apply_patch(&mut root, patch).is_err());
            assert_eq!(root, base());
        }
    }

    #[test]
    fn reapplying_identical_values_is_a_no_op() {
        let mut root = base();
        let before = root.clone();
        apply_patch(
            &mut root,
            ConfigPatch {
                network_name: Some("old".into()),
                ipv4: Some("10.144.144.1/24".into()),
                listeners: Some(vec!["tcp://0.0.0.0:11010".into()]),
                hostname: Some("old-host".into()),
                mtu: Some(1380),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(root, before);
    }

    #[test]
    fn manifest_mode_rejects_edits_but_single_mode_is_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        assert!(ensure_single_mode(&path, "instance = [\"a.toml\"]\n").is_err());
        assert!(
            ensure_single_mode(
                &path,
                "instance_name = \"office\"\n[file_logger]\nlevel = \"info\"\n"
            )
            .is_ok()
        );
    }

    #[test]
    fn config_view_reports_manifest_as_read_only_with_instance_list() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "instance = [\"a.toml\", \"b.toml\"]\n").unwrap();
        let view = read_config_view(&path).unwrap();
        assert_eq!(view.mode, "manifest");
        assert!(!view.editable);
        assert_eq!(view.instances, ["a.toml", "b.toml"]);
        assert!(view.network_name.is_none());
        assert!(view.listeners.is_empty());

        std::fs::write(
            &path,
            "network_identity = { network_name = \"office\" }\nipv4 = \"10.144.144.1/24\"\n[file_logger]\nlevel = \"warn\"\n",
        )
        .unwrap();
        let view = read_config_view(&path).unwrap();
        assert_eq!(view.mode, "single");
        assert!(view.editable);
        assert!(view.instances.is_empty());
        assert_eq!(view.network_name.as_deref(), Some("office"));
    }

    #[test]
    fn patching_keeps_logging_sections_intact() {
        let mut root: toml::Value = toml::from_str(
            "ipv4 = \"10.144.144.1/24\"\n[console_logger]\nlevel = \"warn\"\n[file_logger]\nlevel = \"debug\"\ndir = \"logs\"\ncount = 3\n",
        )
        .unwrap();
        apply_patch(
            &mut root,
            ConfigPatch {
                hostname: Some("renamed".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let rendered = toml::to_string_pretty(&root).unwrap();
        let reparsed = entry::parse_entry(&rendered, "edited.toml").unwrap();
        let resolved = entry::resolve_log_options(
            &reparsed,
            Path::new("dir/config.toml"),
            entry::DEFAULT_PIPE,
            &LogOverrides::default(),
        )
        .unwrap();
        assert_eq!(resolved.console, Some(log::LevelFilter::Warn));
        assert_eq!(resolved.file, log::LevelFilter::Debug);
        assert_eq!(resolved.dir, Path::new("dir").join("logs"));
        assert_eq!(resolved.count, 3);
        assert!(rendered.contains("hostname = \"renamed\""));
    }

    #[test]
    fn ipv4_validation_covers_address_and_prefix() {
        assert!(validate_ipv4("10.144.144.1/24").is_ok());
        assert!(validate_ipv4("10.144.144.1").is_ok());
        assert!(validate_ipv4("10.144.144.256/24").is_err());
        assert!(validate_ipv4("10.144.144.1/33").is_err());
        assert!(validate_ipv4("10.144.144.1/").is_err());
        assert!(validate_ipv4("::1/64").is_err());
    }
}
