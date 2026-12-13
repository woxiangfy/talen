//! Process lifecycle for the node: configure logging, load the config, start
//! the kernel, serve the query channel, and optionally the management UI and a
//! status export.

use std::future::Future;
use std::sync::Arc;

use anyhow::Context as _;
use log::LevelFilter;
use talen_native::{
    common::{
        config::{ConfigFileControl, load_toml_config_from_path},
        log as et_log,
    },
    instance::factory::native_compact_instance_manager_with_runtime,
};

use crate::{Variant, cli::RunOptions, status::export_loop};

/// Runs the node until Ctrl-C (or, on Unix, SIGTERM) asks it to stop.
pub async fn run(variant: Variant, options: RunOptions) -> anyhow::Result<()> {
    run_until(variant, options, || {}, shutdown_signal()).await
}

/// Runs the node until `shutdown` resolves.
///
/// `on_started` fires once the query endpoint, the kernel instance and the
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
    init_logging(&options)?;

    // Reserve the query endpoint before touching the network. A duplicate
    // `--pipe` means another node is already running; failing here keeps this
    // process from joining the network just to die on the next line.
    let listener = crate::query::bind_endpoint(&options.pipe).await?;
    let endpoint = listener.path();

    let config = load_toml_config_from_path(&options.config)?;
    let manager = Arc::new(native_compact_instance_manager_with_runtime(
        tokio::runtime::Handle::current(),
    ));
    let local_instance_id =
        manager.run_network_instance(config, ConfigFileControl::STATIC_CONFIG)?;

    log::info!(
        target: "CORE",
        "{} started: instance={local_instance_id}",
        variant.product_name()
    );

    // Started before the UI so a client that races the startup banner still
    // finds the endpoint.
    let query_task = crate::query::serve(listener, manager.clone());
    log::info!(
        target: "CORE",
        "query endpoint: {endpoint}  ({} status | peers | routes)",
        variant.binary_name()
    );

    #[cfg(feature = "ui")]
    let _ui = if variant == Variant::Full {
        let handle = crate::ui::serve(
            manager.clone(),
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

    // Everything the node needs is up; a service manager can report "running".
    on_started();

    let stopped_unexpectedly = tokio::select! {
        result = shutdown => {
            result.context("failed to listen for a shutdown signal")?;
            false
        }
        _ = manager.wait() => true,
    };

    if let Some(export) = export {
        export.abort();
    }
    query_task.abort();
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
fn init_logging(options: &RunOptions) -> anyhow::Result<()> {
    let log = &options.log;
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
