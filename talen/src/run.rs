//! Process lifecycle for the node: configure logging, load the entry config,
//! start one or more kernel instances, serve the query channel, and optionally
//! the management UI and a status export.

use std::{collections::HashMap, future::Future, sync::Arc, time::Duration};

use anyhow::Context as _;
use log::LevelFilter;
use talen_native::{
    common::{
        config::ConfigFileControl,
        entry::{self, EntryConfig, InstanceId, ResolvedLogOptions},
        log as et_log,
    },
    instance::factory::{NativeInstanceManager, native_compact_instance_manager_with_runtime},
};

use crate::{Variant, activity::EventLog, cli::RunOptions, status::export_loop};

/// How long all instances together get to become ready before startup fails.
///
/// The virtual NIC is the slow component: on Windows, loading `wintun.dll`
/// runs an embedded-signature check and adapter creation, which can take
/// tens of seconds on a machine whose certificate check or driver install
/// stalls (observed ~35 s). A 15 s budget turned such a slow-but-healthy start
/// into a permanent failure: the node cancelled the instance while the
/// adapter was still being created, so a service was restarted into the same
/// loop. This timeout is a hang backstop, not an adapter-creation budget.
pub(crate) const READY_TIMEOUT: Duration = Duration::from_secs(120);
const READY_POLL_INTERVAL: Duration = Duration::from_millis(100);
/// How often the running process checks whether an instance stopped.
const PATROL_INTERVAL: Duration = Duration::from_secs(1);

/// Runs the node until Ctrl-C (or, on Unix, SIGTERM) asks it to stop.
pub async fn run(variant: Variant, options: RunOptions) -> anyhow::Result<()> {
    run_until(variant, options, || {}, shutdown_signal()).await
}

/// Runs the node until `shutdown` resolves.
///
/// `on_started` fires once the query endpoint, every kernel instance and the
/// optional UI/status export are all serving — the point where a service
/// manager may report "running". Both the console path and the service path
/// share this, so a node started by the SCM/systemd behaves exactly like one
/// started from a terminal.
pub(crate) async fn run_until<S, F>(
    variant: Variant,
    options: RunOptions,
    on_started: F,
    shutdown: S,
) -> anyhow::Result<()>
where
    S: Future<Output = anyhow::Result<()>>,
    F: FnOnce(),
{
    // Fail-fast startup order: parse the entry and resolve logging, install
    // the logger (so every later failure lands in the rolling log too), then
    // expand and validate every instance before any of them starts.
    let prepared = prepare_entry(&options)?;
    init_logging(&prepared.log)?;
    // The rolling file sink buffers lines and flushes on a short timer; flush
    // explicitly on every exit path of this function (including errors).
    let _flush_log = et_log::FlushLogOnDrop;
    let instances = entry::expand_instances(&prepared.entry, &options.config)?;

    // Reserve the query endpoint before touching the network. A duplicate
    // `--pipe` means another node is already running; failing here keeps this
    // process from joining the network just to die on the next line.
    let listener = crate::query::bind_endpoint(&options.pipe).await?;
    let endpoint = listener.path();

    let manager = Arc::new(native_compact_instance_manager_with_runtime(
        tokio::runtime::Handle::current(),
    ));
    // The event ring is a node-level read-only capability shared by both
    // variants: the management UI and `events` query read the same records.
    let events = Arc::new(EventLog::new());
    let mut started: Vec<(InstanceId, String)> = Vec::with_capacity(instances.len());
    for instance in instances {
        match manager.run_network_instance(instance.config, ConfigFileControl::STATIC_CONFIG) {
            Ok(instance_id) => started.push((instance_id, instance.instance_name)),
            Err(error) => {
                let started_ids: Vec<InstanceId> = started.iter().map(|(id, _)| *id).collect();
                let _ = manager.delete_network_instances(started_ids).await;
                return Err(error.context(format!(
                    "failed to start instance {:?}",
                    instance.instance_name
                )));
            }
        }
    }
    let instance_ids: Vec<InstanceId> = started.iter().map(|(id, _)| *id).collect();
    // Subscribe before waiting for readiness so startup events (listeners,
    // initial connections, DHCP) are captured instead of being missed.
    events.sync(&manager);

    // Wait for every instance to come up before declaring the node started or
    // serving anything. A single instance failing start fails the whole node.
    if let Err(error) = wait_until_ready(&manager, &instance_ids, READY_TIMEOUT).await {
        events.shutdown();
        let _ = manager.delete_network_instances(instance_ids).await;
        return Err(error);
    }

    for (instance_id, instance_name) in &started {
        log::info!(
            target: "CORE",
            "{} started: instance={instance_name} instance_id={instance_id}",
            variant.product_name()
        );
    }

    // Started before the UI so a client that races the startup banner still
    // finds the endpoint.
    let query_task = crate::query::serve(listener, manager.clone(), events.clone());
    log::info!(
        target: "CORE",
        "query endpoint: {endpoint}  ({} status | peers | routes | events)",
        variant.binary_name()
    );

    #[cfg(feature = "ui")]
    let _ui = if variant == Variant::Full {
        let handle = crate::ui::serve(
            manager.clone(),
            events.clone(),
            std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
            options.config.clone(),
        )
        .await?;
        crate::ui::write_token_file(&options.ui_token_file, &handle.token)?;
        log::info!(
            target: "CORE",
            "management UI: http://{}  (token file: {})",
            handle.addr,
            options.ui_token_file.display()
        );
        Some(handle)
    } else {
        None
    };

    let export = options.state_file.as_ref().map(|path| {
        log::info!(target: "CORE", "status export: {}", path.display());
        tokio::spawn(export_loop(manager.clone(), path.clone()))
    });

    // Reconciles event subscriptions with the live instances, so instances
    // replaced by a configuration save are re-subscribed within a second even
    // if the caller does not sync immediately.
    let reconcile = tokio::spawn({
        let manager = manager.clone();
        let events = events.clone();
        async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                events.sync(&manager);
            }
        }
    });

    // Everything the node needs is up; a service manager can report "running".
    on_started();

    // `manager.wait()` only resolves once *every* instance stopped, so the
    // patrol ticker is what notices a single instance dying while the rest keep
    // running: log it once and keep the remaining instances.
    let mut patrol = InstancePatrol::new(
        started
            .iter()
            .map(|(id, name)| (id.to_string(), name.clone())),
    );
    tokio::pin!(shutdown);
    let mut ticker = tokio::time::interval(PATROL_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The first tick fires immediately; the readiness gate has just passed, so
    // consume it before entering the loop.
    ticker.tick().await;

    let stopped_unexpectedly = loop {
        tokio::select! {
            result = &mut shutdown => {
                result.context("failed to listen for a shutdown signal")?;
                break false;
            }
            _ = manager.wait() => break true,
            _ = ticker.tick() => {
                for event in patrol.observe(&manager, &instance_ids) {
                    match &event.error {
                        Some(error) => log::error!(
                            target: "CORE",
                            "instance {name} ({id}) stopped: {error}",
                            name = event.instance_name,
                            id = event.instance_id,
                        ),
                        None => log::error!(
                            target: "CORE",
                            "instance {name} ({id}) stopped",
                            name = event.instance_name,
                            id = event.instance_id,
                        ),
                    }
                }
            }
        }
    };

    if let Some(export) = export {
        export.abort();
    }
    reconcile.abort();
    query_task.abort();
    events.shutdown();
    for instance in manager.instances() {
        instance.stop().await;
    }
    // An exported file describes a running process; removing it on shutdown
    // keeps offline readers from treating a dead node as alive.
    if let Some(path) = &options.state_file {
        let _ = std::fs::remove_file(path);
    }
    // The token only authorizes the listener owned by this process, which is
    // already shut down; drop the file so a stale credential is not left behind.
    #[cfg(feature = "ui")]
    if variant == Variant::Full {
        let _ = std::fs::remove_file(&options.ui_token_file);
    }
    if stopped_unexpectedly {
        anyhow::bail!("network instance stopped unexpectedly");
    }
    Ok(())
}

/// Entry-level state needed before the logger exists.
#[derive(Debug)]
struct PreparedEntry {
    entry: EntryConfig,
    log: ResolvedLogOptions,
}

/// Reads the entry file once, decides single vs manifest mode and resolves the
/// logging options. Instance expansion is a separate step so the logger is
/// installed before instance validation can fail. Pure with respect to the
/// network and the logger, so it is unit-testable on its own.
fn prepare_entry(options: &RunOptions) -> anyhow::Result<PreparedEntry> {
    let source = options.config.display().to_string();
    let text = std::fs::read_to_string(&options.config)
        .with_context(|| format!("failed to read config file: {source}"))?;
    let entry = entry::parse_entry(&text, &source)?;
    let log = entry::resolve_log_options(&entry, &options.config, &options.pipe, &options.log)?;
    Ok(PreparedEntry { entry, log })
}

/// Waits until every instance is ready.
///
/// Fails on the first reported instance error, when an instance disappears, or
/// when the shared deadline passes; does not stop the instances itself (the
/// caller decides whether a failed start is rolled back or polled again).
pub(crate) async fn wait_until_ready(
    manager: &NativeInstanceManager,
    ids: &[InstanceId],
    timeout: Duration,
) -> anyhow::Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let mut pending: Option<String> = None;
        for id in ids {
            let Some(instance) = manager.instance(*id) else {
                anyhow::bail!("instance {id} disappeared before becoming ready");
            };
            if instance.is_ready() {
                continue;
            }
            if let Some(error) = instance.latest_error() {
                anyhow::bail!(
                    "instance {:?} failed to start: {error}",
                    instance.instance_name()
                );
            }
            if pending.is_none() {
                pending = Some(instance.instance_name().to_owned());
            }
        }
        match pending {
            None => return Ok(()),
            Some(name) => {
                anyhow::ensure!(
                    tokio::time::Instant::now() < deadline,
                    "instance {name:?} did not become ready within {}s",
                    timeout.as_secs()
                );
                tokio::time::sleep(READY_POLL_INTERVAL).await;
            }
        }
    }
}

/// One instance reporting that it stopped after the startup gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PatrolEvent {
    pub instance_id: String,
    pub instance_name: String,
    pub error: Option<String>,
}

/// Tracks the ready state of each instance so a `ready -> stopped` transition
/// is logged exactly once per outage.
#[derive(Debug, Default)]
pub(crate) struct InstancePatrol {
    tracked: HashMap<String, TrackedInstance>,
}

#[derive(Debug)]
struct TrackedInstance {
    name: String,
    ready: bool,
}

impl InstancePatrol {
    /// Every instance handed in is expected to be ready (the startup gate just
    /// passed).
    pub(crate) fn new(instances: impl IntoIterator<Item = (String, String)>) -> Self {
        let tracked = instances
            .into_iter()
            .map(|(id, name)| (id, TrackedInstance { name, ready: true }))
            .collect();
        Self { tracked }
    }

    /// Pure transition step: feed the latest `(id, ready, latest_error)`
    /// snapshots and get the transitions that need a log line.
    pub(crate) fn observe_health(
        &mut self,
        current: impl IntoIterator<Item = (String, bool, Option<String>)>,
    ) -> Vec<PatrolEvent> {
        let mut events = Vec::new();
        for (id, ready, error) in current {
            let Some(tracked) = self.tracked.get_mut(&id) else {
                continue;
            };
            if tracked.ready && !ready {
                tracked.ready = false;
                events.push(PatrolEvent {
                    instance_id: id,
                    instance_name: tracked.name.clone(),
                    error,
                });
            } else if !tracked.ready && ready {
                tracked.ready = true;
            }
        }
        events
    }

    fn observe(&mut self, manager: &NativeInstanceManager, ids: &[InstanceId]) -> Vec<PatrolEvent> {
        let current = ids.iter().map(|id| match manager.instance(*id) {
            Some(instance) => (id.to_string(), instance.is_ready(), instance.latest_error()),
            None => (
                id.to_string(),
                false,
                Some("instance disappeared from the manager".to_owned()),
            ),
        });
        self.observe_health(current)
    }
}

/// Resolves when the process is asked to stop: Ctrl-C everywhere, plus SIGTERM
/// on Unix so `systemctl stop` (and any other supervisor) gets a graceful
/// shutdown instead of a killed process.
async fn shutdown_signal() -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let mut terminate =
            signal(SignalKind::terminate()).context("failed to listen for SIGTERM")?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result.context("failed to listen for Ctrl-C")?,
            _ = terminate.recv() => {}
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c()
            .await
            .context("failed to listen for Ctrl-C")
    }
}

/// Installs console and rolling-file logging.
///
/// A failure here is fatal on purpose: a node that cannot write the log it was
/// asked for would look healthy while producing no evidence at all.
fn init_logging(log: &ResolvedLogOptions) -> anyhow::Result<()> {
    if log.file != LevelFilter::Off {
        std::fs::create_dir_all(&log.dir)
            .with_context(|| format!("failed to create the log directory {}", log.dir.display()))?;
    }
    et_log::init_with_file(
        log.console,
        et_log::FileLogOptions {
            level: log.file,
            dir: Some(log.dir.display().to_string()),
            file: Some(log.file_name.clone()),
            size_mb: Some(log.size_mb),
            count: Some(log.count),
        },
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use talen_native::common::entry::{LoadedInstance, LogOverrides};

    use super::*;

    fn options(config: std::path::PathBuf, log: LogOverrides) -> RunOptions {
        RunOptions {
            config,
            pipe: "talen-test".to_owned(),
            state_file: None,
            ui_token_file: std::path::PathBuf::from("talen.ui.token"),
            log,
            run_as_service: false,
        }
    }

    /// Mirrors the startup sequence: entry + logging first, then expansion.
    fn prepare(options: &RunOptions) -> anyhow::Result<(PreparedEntry, Vec<LoadedInstance>)> {
        let prepared = prepare_entry(options)?;
        let instances = entry::expand_instances(&prepared.entry, &options.config)?;
        Ok((prepared, instances))
    }

    #[test]
    fn example_config_template_loads_through_startup_path() {
        use talen_native::common::config::ConfigLoader as _;

        let path =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../config.example.toml");
        let (prepared, instances) = prepare(&options(path, LogOverrides::default())).unwrap();

        assert_eq!(prepared.entry.mode(), entry::EntryMode::Single);
        assert_eq!(instances.len(), 1);
        assert_eq!(instances[0].instance_name, "node-a");
        let config = &instances[0].config;
        assert_eq!(config.get_ipv4().unwrap().to_string(), "10.144.144.1/24");
        assert_eq!(config.get_listener_uris().len(), 2);
        assert_eq!(
            config
                .get_p2p_config()
                .unwrap()
                .mode
                .map(|mode| mode.as_str()),
            Some("off")
        );
        assert!(!config.get_e2e_config().require);
        let access_control = config.get_access_control().unwrap();
        assert!(!access_control.require_card);
        assert!(!access_control.verify_card_on_outbound);
        let flags = config.get_flags();
        assert_eq!(flags.mtu, 1380);
        assert!(!flags.no_tun);
    }

    #[test]
    fn prepare_resolves_single_config_and_logging_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        std::fs::write(
            &config,
            "instance_name = \"office\"\n[file_logger]\nlevel = \"warn\"\ndir = \"logs\"\n",
        )
        .unwrap();
        let mut opts = options(config.clone(), LogOverrides::default());
        opts.log.file = Some(LevelFilter::Debug);
        opts.log.count = Some(3);

        let (prepared, instances) = prepare(&opts).unwrap();
        assert_eq!(prepared.entry.mode(), entry::EntryMode::Single);
        assert_eq!(instances.len(), 1);
        assert_eq!(instances[0].instance_name, "office");
        assert_eq!(prepared.log.file, LevelFilter::Debug);
        assert_eq!(prepared.log.count, 3);
        assert_eq!(prepared.log.dir, dir.path().join("logs"));
        assert_eq!(prepared.log.console, Some(LevelFilter::Info));
    }

    #[test]
    fn prepare_rejects_invalid_manifest_before_any_instance_exists() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        std::fs::write(&config, "instance = [\"missing.toml\"]\n").unwrap();
        let error = prepare(&options(config.clone(), LogOverrides::default()))
            .err()
            .expect("missing instance file must be rejected");
        let message = format!("{error:#}");
        assert!(message.contains("missing.toml"), "{message}");
        assert!(message.contains("instance[0]"), "{message}");
    }

    #[test]
    fn prepare_rejects_bad_logging_section() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        std::fs::write(
            &config,
            "instance_name = \"x\"\n[file_logger]\nsize_mb = 0\n",
        )
        .unwrap();
        let error = prepare(&options(config, LogOverrides::default()))
            .err()
            .expect("zero size_mb must be rejected");
        assert!(error.to_string().contains("size_mb"), "{error:#}");
    }

    #[test]
    fn prepare_reports_missing_config_file() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("nope.toml");
        let error = prepare(&options(config, LogOverrides::default()))
            .err()
            .expect("missing entry config must be rejected");
        assert!(format!("{error:#}").contains("failed to read config file"));
    }

    #[test]
    fn prepare_expands_valid_manifest() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("a.toml"),
            "instance_name = \"node-a\"\nipv4 = \"10.144.144.1/24\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("b.toml"),
            "instance_name = \"node-b\"\nipv4 = \"10.144.145.1/24\"\n",
        )
        .unwrap();
        let config = dir.path().join("config.toml");
        std::fs::write(
            &config,
            "instance = [\"a.toml\", \"b.toml\"]\n[console_logger]\nlevel = \"warn\"\n",
        )
        .unwrap();

        let (prepared, instances) = prepare(&options(config, LogOverrides::default())).unwrap();
        let names: Vec<&str> = instances
            .iter()
            .map(|instance| instance.instance_name.as_str())
            .collect();
        assert_eq!(names, ["node-a", "node-b"]);
        assert_eq!(prepared.log.console, Some(LevelFilter::Warn));
    }

    /// An instance-file problem must surface only after the entry parser and
    /// logging resolver have produced the logger options, so the caller can
    /// install the logger before expansion fails.
    #[test]
    fn entry_and_logging_resolve_before_instance_expansion_fails() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        std::fs::write(&config, "instance = [\"missing.toml\"]\n").unwrap();
        let prepared = prepare_entry(&options(config.clone(), LogOverrides::default())).unwrap();
        assert_eq!(prepared.entry.mode(), entry::EntryMode::Manifest);
        assert_eq!(prepared.log.console, Some(LevelFilter::Info));
        assert!(entry::expand_instances(&prepared.entry, &config).is_err());
    }

    #[test]
    fn patrol_logs_each_stop_transition_once() {
        let mut patrol = InstancePatrol::new([
            ("id-a".to_owned(), "node-a".to_owned()),
            ("id-b".to_owned(), "node-b".to_owned()),
        ]);

        // Still healthy: no events.
        assert!(
            patrol
                .observe_health([
                    ("id-a".to_owned(), true, None),
                    ("id-b".to_owned(), true, None),
                ])
                .is_empty()
        );

        // node-a dies: one event carrying its error.
        let events = patrol.observe_health([
            (
                "id-a".to_owned(),
                false,
                Some("listener bound failed".to_owned()),
            ),
            ("id-b".to_owned(), true, None),
        ]);
        assert_eq!(
            events,
            vec![PatrolEvent {
                instance_id: "id-a".to_owned(),
                instance_name: "node-a".to_owned(),
                error: Some("listener bound failed".to_owned()),
            }]
        );

        // Repeated observations of the same outage stay quiet.
        assert!(
            patrol
                .observe_health([
                    (
                        "id-a".to_owned(),
                        false,
                        Some("listener bound failed".to_owned()),
                    ),
                    ("id-b".to_owned(), true, None),
                ])
                .is_empty()
        );

        // node-b dying is reported once, without touching node-a's state.
        let events = patrol.observe_health([
            (
                "id-a".to_owned(),
                false,
                Some("listener bound failed".to_owned()),
            ),
            ("id-b".to_owned(), false, None),
        ]);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].instance_name, "node-b");
        assert_eq!(events[0].error, None);

        // Recovery re-arms the transition detection.
        assert!(
            patrol
                .observe_health([("id-a".to_owned(), true, None)])
                .is_empty()
        );
        assert_eq!(
            patrol
                .observe_health([("id-a".to_owned(), false, None)])
                .len(),
            1
        );
    }
}
