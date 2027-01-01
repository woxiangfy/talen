//! Configuration readback and patching for the management UI.
//!
//! Edits go through `toml_edit` so comments and key order survive a save. A
//! patch or raw document is validated before it replaces the file, and a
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
use toml_edit::{Array, DocumentMut, Item, Table, TableLike, Value};

use crate::fsutil;

/// Placeholder written over `network_secret` in the masked raw view.
const SECRET_MASK: &str = "********";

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

/// Raw TOML view: masked by default, unmasked only when explicitly revealed.
#[derive(Serialize)]
pub(crate) struct RawView {
    mode: &'static str,
    editable: bool,
    redacted: bool,
    text: String,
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
    let doc: DocumentMut = text.parse().context("config is not valid TOML")?;
    let root = doc.as_table();
    let identity = root.get("network_identity").and_then(Item::as_table_like);

    Ok(ConfigView {
        mode: "single",
        editable: true,
        instances: Vec::new(),
        network_name: identity
            .and_then(|table| table.get("network_name"))
            .and_then(Item::as_str)
            .map(str::to_owned),
        has_secret: identity
            .and_then(|table| table.get("network_secret"))
            .and_then(Item::as_str)
            .is_some(),
        ipv4: root.get("ipv4").and_then(Item::as_str).map(str::to_owned),
        listeners: root
            .get("listeners")
            .and_then(Item::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|value| value.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default(),
        hostname: root
            .get("hostname")
            .and_then(Item::as_str)
            .map(str::to_owned),
        mtu: root
            .get("flags")
            .and_then(Item::as_table_like)
            .and_then(|flags| flags.get("mtu"))
            .and_then(Item::as_integer)
            .map(|value| value as u32),
    })
}

/// Reads the raw TOML text for the editor. Without `reveal` the network secret
/// is masked and `redacted` is set so the page keeps editing disabled until
/// the operator explicitly asks for the unredacted document.
pub(crate) fn read_raw_config(path: &Path, reveal: bool) -> anyhow::Result<RawView> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let parsed = entry::parse_entry(&text, &path.display().to_string())?;
    if parsed.mode() == EntryMode::Manifest {
        return Ok(RawView {
            mode: "manifest",
            editable: false,
            redacted: false,
            text,
        });
    }
    if reveal {
        return Ok(RawView {
            mode: "single",
            editable: true,
            redacted: false,
            text,
        });
    }
    let mut doc: DocumentMut = text.parse().context("config is not valid TOML")?;
    let redacted = redact_secret(&mut doc);
    Ok(RawView {
        mode: "single",
        editable: true,
        redacted,
        text: doc.to_string(),
    })
}

/// Replaces `network_identity.network_secret` with the mask, keeping decor.
fn redact_secret(doc: &mut DocumentMut) -> bool {
    let Some(secret) = doc
        .as_table_mut()
        .get_mut("network_identity")
        .and_then(Item::as_table_like_mut)
        .and_then(|identity| identity.get_mut("network_secret"))
        .and_then(Item::as_value_mut)
    else {
        return false;
    };
    if !matches!(secret, Value::String(_)) {
        return false;
    }
    replace_value_keep_decor(secret, Value::from(SECRET_MASK));
    true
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

/// Replaces an existing value while keeping its prefix/suffix decor, which is
/// where `toml_edit` stores inline comments and surrounding whitespace.
fn replace_value_keep_decor(existing: &mut Value, new: Value) {
    let decor = existing.decor().clone();
    *existing = new;
    *existing.decor_mut() = decor;
}

fn upsert_value(table: &mut dyn TableLike, key: &str, new: Value) {
    match table.get_mut(key).and_then(Item::as_value_mut) {
        Some(existing) => replace_value_keep_decor(existing, new),
        None => {
            table.insert(key, Item::Value(new));
        }
    }
}

fn ensure_table_like<'a>(root: &'a mut Table, name: &str) -> anyhow::Result<&'a mut dyn TableLike> {
    if !root.contains_key(name) {
        root.insert(name, Item::Table(Table::new()));
    }
    root.get_mut(name)
        .and_then(Item::as_table_like_mut)
        .with_context(|| format!("{name} must be a table"))
}

fn string_array(items: &[String]) -> Value {
    let mut array = Array::new();
    for item in items {
        array.push(item.as_str());
    }
    Value::Array(array)
}

/// Applies a patch to a parsed TOML document without touching the filesystem.
///
/// Values are validated before they are written, so an invalid patch leaves
/// the caller's document unchanged for single-field patches.
fn apply_patch(doc: &mut DocumentMut, patch: ConfigPatch) -> anyhow::Result<()> {
    let root = doc.as_table_mut();

    if patch.network_name.is_some() || patch.network_secret.is_some() {
        let identity = ensure_table_like(root, "network_identity")?;
        if let Some(name) = patch.network_name {
            let name = name.trim();
            anyhow::ensure!(!name.is_empty(), "network_name must not be empty");
            upsert_value(identity, "network_name", Value::from(name));
        }
        if let Some(secret) = patch.network_secret {
            if secret.is_empty() {
                identity.remove("network_secret");
            } else {
                upsert_value(identity, "network_secret", Value::from(secret));
            }
        }
    }

    if let Some(ipv4) = patch.ipv4 {
        let ipv4 = ipv4.trim();
        if ipv4.is_empty() {
            root.remove("ipv4");
        } else {
            validate_ipv4(ipv4)?;
            upsert_value(root, "ipv4", Value::from(ipv4));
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
        upsert_value(root, "listeners", string_array(&listeners));
    }

    if let Some(hostname) = patch.hostname {
        let hostname = hostname.trim();
        if hostname.is_empty() {
            root.remove("hostname");
        } else {
            upsert_value(root, "hostname", Value::from(hostname));
        }
    }

    if let Some(mtu) = patch.mtu {
        anyhow::ensure!(
            (576..=65535).contains(&mtu),
            "mtu must be between 576 and 65535"
        );
        let flags = ensure_table_like(root, "flags")?;
        upsert_value(flags, "mtu", Value::from(i64::from(mtu)));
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

/// Returns the edited document, or `None` when the patch changes nothing.
fn patch_document(previous: &str, patch: ConfigPatch) -> anyhow::Result<Option<String>> {
    let mut doc: DocumentMut = previous.parse().context("config is not valid TOML")?;
    apply_patch(&mut doc, patch)?;
    let rendered = doc.to_string();
    Ok((rendered != previous).then_some(rendered))
}

/// Validates edited TOML text with the same parsers the node uses at startup.
fn validate_config_text(text: &str, path: &Path) -> anyhow::Result<()> {
    text.parse::<DocumentMut>()
        .context("edited config is not valid TOML")?;
    ensure_single_mode(path, text)?;
    TomlConfigLoader::new_from_str(text).context("edited config failed validation")?;
    // The logging sections must still parse through the entry parser that the
    // node uses at startup before the file is replaced.
    let edited = entry::parse_entry(text, &path.display().to_string())
        .context("edited config failed logging validation")?;
    entry::resolve_log_options(&edited, path, entry::DEFAULT_PIPE, &LogOverrides::default())
        .context("edited config failed logging validation")?;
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
    let Some(new_text) = patch_document(&previous, patch)? else {
        return Ok(());
    };
    validate_config_text(&new_text, path)?;
    persist_and_restart(manager, path, &previous, &new_text).await
}

/// Replaces the whole single-instance config with raw TOML text, validates it,
/// and restarts; a failed restart restores the previous text.
pub(crate) async fn apply_raw_config(
    manager: &NativeInstanceManager,
    path: &Path,
    raw: &str,
) -> anyhow::Result<()> {
    let mutation_lock = manager.mutation_lock();
    let _mutation = mutation_lock.lock().await;

    let previous = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    ensure_single_mode(path, &previous)?;
    if raw == previous {
        return Ok(());
    }
    validate_config_text(raw, path)?;
    persist_and_restart(manager, path, &previous, raw).await
}

async fn persist_and_restart(
    manager: &NativeInstanceManager,
    path: &Path,
    previous: &str,
    new_text: &str,
) -> anyhow::Result<()> {
    fsutil::write_atomic(path, new_text.as_bytes(), false)?;
    match restart_instances(manager, path).await {
        Ok(()) => Ok(()),
        Err(error) => {
            log::error!(
                "restart with the edited config failed, restoring previous config: {error:#}"
            );
            restore_previous(manager, path, previous)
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

    fn base_text() -> &'static str {
        r#"# top comment
network_identity = { network_name = "old", network_secret = "secret" }
ipv4 = "10.144.144.1/24"
listeners = ["tcp://0.0.0.0:11010"]
hostname = "old-host" # keep me

[flags]
mtu = 1380
"#
    }

    #[test]
    fn patch_updates_identity_and_network_fields() {
        let edited = patch_document(
            base_text(),
            ConfigPatch {
                network_name: Some(" new ".into()),
                ipv4: Some("10.0.0.2/24".into()),
                hostname: Some("  ".into()),
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
        let doc: DocumentMut = edited.parse().unwrap();
        assert_eq!(
            doc.get("network_identity")
                .and_then(Item::as_table_like)
                .and_then(|table| table.get("network_name"))
                .and_then(Item::as_str),
            Some("new")
        );
        assert_eq!(doc.get("ipv4").and_then(Item::as_str), Some("10.0.0.2/24"));
        assert!(doc.get("hostname").is_none());
    }

    #[test]
    fn patch_preserves_comments_and_key_order() {
        let edited = patch_document(
            base_text(),
            ConfigPatch {
                hostname: Some("renamed".into()),
                mtu: Some(1400),
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
        assert!(edited.starts_with("# top comment\n"), "{edited}");
        assert!(
            edited.contains("hostname = \"renamed\" # keep me"),
            "{edited}"
        );
        assert!(
            edited.find("ipv4").unwrap() < edited.find("listeners").unwrap(),
            "{edited}"
        );
        assert!(edited.contains("mtu = 1400"), "{edited}");
    }

    #[test]
    fn empty_secret_removes_the_key() {
        let edited = patch_document(
            base_text(),
            ConfigPatch {
                network_secret: Some(String::new()),
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
        let doc: DocumentMut = edited.parse().unwrap();
        assert!(
            doc.get("network_identity")
                .and_then(Item::as_table_like)
                .and_then(|table| table.get("network_secret"))
                .is_none()
        );
    }

    #[test]
    fn listeners_are_trimmed_and_filtered() {
        let edited = patch_document(
            base_text(),
            ConfigPatch {
                listeners: Some(vec![" tcp://0.0.0.0:1 ".into(), "   ".into()]),
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
        let doc: DocumentMut = edited.parse().unwrap();
        let listeners = doc["listeners"].as_array().unwrap();
        assert_eq!(listeners.len(), 1);
        assert_eq!(listeners.get(0).unwrap().as_str(), Some("tcp://0.0.0.0:1"));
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
            assert!(patch_document(base_text(), patch).is_err());
        }
    }

    #[test]
    fn reapplying_identical_values_is_a_no_op() {
        let edited = patch_document(
            base_text(),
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
        assert!(edited.is_none());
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
        let previous = "ipv4 = \"10.144.144.1/24\"\n[console_logger]\nlevel = \"warn\"\n[file_logger]\nlevel = \"debug\"\ndir = \"logs\"\ncount = 3\n";
        let rendered = patch_document(
            previous,
            ConfigPatch {
                hostname: Some("renamed".into()),
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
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
    fn raw_view_masks_secret_unless_revealed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, base_text()).unwrap();

        let masked = read_raw_config(&path, false).unwrap();
        assert!(masked.redacted);
        assert!(!masked.text.contains("\"secret\""));
        assert!(masked.text.contains(SECRET_MASK));

        let full = read_raw_config(&path, true).unwrap();
        assert!(!full.redacted);
        assert!(full.text.contains("\"secret\""));
    }

    #[test]
    fn raw_validation_rejects_bad_toml_and_manifest_switch() {
        let path = Path::new("config.toml");
        assert!(validate_config_text("not = [valid", path).is_err());
        assert!(validate_config_text("instance = [\"a.toml\"]\n", path).is_err());
        assert!(validate_config_text(base_text(), path).is_ok());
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
