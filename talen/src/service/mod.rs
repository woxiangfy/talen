//! System service registration and management.
//!
//! The `service ...` subcommand registers the node as a real system service — the
//! Windows Service Control Manager on Windows, a systemd unit on Linux — so it
//! starts before anyone logs in and is restarted like any other daemon. The
//! service runs the same node as the foreground command; only the lifecycle
//! (auto-start, stop/restart, status) is owned by the platform.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use talen_native::common::entry::validate_entry_file;

use crate::{
    Variant,
    cli::{RunOptions, ServiceAction, ServiceCommand},
};

/// How the registered service starts with the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartType {
    /// Starts at boot / system start.
    Auto,
    /// Registered but left stopped; started explicitly.
    Manual,
}

impl StartType {
    pub(crate) fn parse(text: &str) -> Result<Self> {
        match text {
            "auto" => Ok(StartType::Auto),
            "manual" => Ok(StartType::Manual),
            other => anyhow::bail!("--start-type: unknown value {other:?} (auto, manual)"),
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            StartType::Auto => "auto",
            StartType::Manual => "manual",
        }
    }
}

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
use unix as platform;
#[cfg(windows)]
use windows as platform;

/// The working directory `service install` was run from.
///
/// A relative path on the command line means "relative to where the operator
/// is standing", not "relative to the executable": resolving it against the
/// executable directory would silently record a different file when the two
/// differ. The SCM starts services in `System32` and systemd starts them in a
/// directory of our choosing, so every path in the definition is stored
/// absolute.
pub(crate) fn install_base_dir() -> Result<PathBuf> {
    std::env::current_dir().context("failed to read the current working directory")
}

/// Node arguments recorded into a service definition.
///
/// The definition is exactly the node command line the operator gave to
/// `service install`, with paths made absolute — including the logging options,
/// which would otherwise be accepted and silently dropped. The state export is
/// pinned either way: a machine-wide `TALEN_STATE_FILE` must not switch exports
/// on for a service nobody asked to write files.
pub(crate) fn definition_args(
    variant: Variant,
    options: &RunOptions,
    base_dir: &Path,
) -> Vec<String> {
    let mut args = vec![
        "--config".to_owned(),
        absolute(base_dir, &options.config),
        "--pipe".to_owned(),
        options.pipe.clone(),
    ];

    match &options.state_file {
        Some(path) => {
            args.push("--state-file".to_owned());
            args.push(absolute(base_dir, path));
        }
        None => args.push("--no-state-file".to_owned()),
    }

    if variant == Variant::Full {
        args.push("--ui-token-file".to_owned());
        args.push(absolute(base_dir, &options.ui_token_file));
    }

    // Only explicitly passed logging flags are frozen into the definition;
    // everything else stays decided by the entry config.toml, so a later
    // `service restart` picks up edited logging settings.
    if let Some(console) = options.log.console {
        args.push("--log-level".to_owned());
        args.push(console.as_str().to_ascii_lowercase());
    }
    if let Some(file) = options.log.file {
        args.push("--log-file-level".to_owned());
        args.push(file.as_str().to_ascii_lowercase());
    }
    if let Some(dir) = &options.log.dir {
        args.push("--log-dir".to_owned());
        args.push(absolute(base_dir, dir));
    }
    if let Some(file) = &options.log.file_name {
        args.push("--log-file".to_owned());
        args.push(file.clone());
    }
    if let Some(size_mb) = options.log.size_mb {
        args.push("--log-size-mb".to_owned());
        args.push(size_mb.to_string());
    }
    if let Some(count) = options.log.count {
        args.push("--log-count".to_owned());
        args.push(count.to_string());
    }

    args
}

fn absolute(base_dir: &Path, path: &Path) -> String {
    if path.is_absolute() {
        path.display().to_string()
    } else {
        base_dir.join(path).display().to_string()
    }
}

/// Executes a `service ...` command.
pub fn dispatch(variant: Variant, command: ServiceCommand) -> Result<()> {
    let ServiceCommand { action, install } = command;
    match action {
        ServiceAction::Install => {
            let install = install.context("service install is missing its node options")?;
            // Refuse before touching the service manager: a definition whose
            // configuration does not load would only crash-loop, and the SCM
            // recovery actions would give up after a few attempts. The check is
            // the same full validation the node runs at startup: entry parse,
            // logging sections, manifest expansion and every instance config.
            let validated =
                validate_entry_file(&install.run.config, &install.run.pipe, &install.run.log)
                    .with_context(|| {
                        format!(
                            "refusing to install the service: configuration {} does not load",
                            install.run.config.display()
                        )
                    })?;
            platform::install(variant, &install.run, &validated.log, install.start_type)
        }
        ServiceAction::Uninstall => platform::uninstall(variant),
        ServiceAction::Start => platform::start(variant),
        ServiceAction::Stop => platform::stop(variant),
        ServiceAction::Restart => platform::restart(variant),
        ServiceAction::Status => platform::status(variant),
    }
}

/// Runs the node, hosting the platform service dispatcher when the command
/// line says this process was started by the service manager.
pub async fn run_node(variant: Variant, options: RunOptions) -> Result<()> {
    #[cfg(windows)]
    if options.run_as_service {
        // Blocks for the whole service lifetime: the dispatcher owns the thread
        // and `service_main` starts its own runtime.
        return platform::run_as_service(variant, options);
    }
    crate::run::run(variant, options).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::LogOverrides;

    fn run_options(state_file: Option<PathBuf>) -> RunOptions {
        RunOptions {
            config: PathBuf::from("config.toml"),
            pipe: "node-a".to_owned(),
            state_file,
            ui_token_file: PathBuf::from("talen.ui.token"),
            log: LogOverrides::default(),
            run_as_service: false,
        }
    }

    fn explicit_log_options() -> LogOverrides {
        LogOverrides {
            console: Some(log::LevelFilter::Info),
            file: Some(log::LevelFilter::Info),
            dir: Some(PathBuf::from("logs")),
            file_name: Some("talen-node-a.log".to_owned()),
            size_mb: Some(100),
            count: Some(10),
        }
    }

    fn value<'a>(args: &'a [String], flag: &str) -> &'a str {
        let index = args
            .iter()
            .position(|arg| arg == flag)
            .unwrap_or_else(|| panic!("{flag} missing from {args:?}"));
        &args[index + 1]
    }

    #[test]
    fn start_type_accepts_the_documented_values_only() {
        assert_eq!(StartType::parse("auto").unwrap(), StartType::Auto);
        assert_eq!(StartType::parse("manual").unwrap(), StartType::Manual);
        assert!(StartType::parse("always").is_err());
        assert!(StartType::parse("").is_err());
        assert_eq!(StartType::Auto.label(), "auto");
    }

    #[test]
    fn definition_resolves_relative_paths_against_the_install_directory() {
        let base = Path::new("/opt/talen");
        let args = definition_args(Variant::Mini, &run_options(None), base);

        assert_eq!(
            value(&args, "--config"),
            base.join("config.toml").display().to_string()
        );
        assert_eq!(value(&args, "--pipe"), "node-a");
        // No state file was requested, so the definition must say so explicitly:
        // an inherited TALEN_STATE_FILE would otherwise turn exports on.
        assert!(args.iter().any(|arg| arg == "--no-state-file"));
        assert!(!args.iter().any(|arg| arg == "--state-file"));
        // mini has no management page, so it must not record a UI token file.
        assert!(!args.iter().any(|arg| arg == "--ui-token-file"));
    }

    #[test]
    fn definition_does_not_freeze_default_logging_options() {
        // Without explicit --log-* flags the definition must leave logging to
        // config.toml; otherwise a later `service restart` could never pick up
        // an edited logging section.
        let base = Path::new("/opt/talen");
        let args = definition_args(Variant::Mini, &run_options(None), base);
        assert!(
            !args.iter().any(|arg| arg.starts_with("--log-")),
            "{args:?}"
        );
    }

    #[test]
    fn definition_keeps_explicit_logging_options() {
        let base = Path::new("/opt/talen");
        let mut options = run_options(None);
        options.log = explicit_log_options();
        let args = definition_args(Variant::Mini, &options, base);
        assert_eq!(value(&args, "--log-level"), "info");
        assert_eq!(value(&args, "--log-file-level"), "info");
        assert_eq!(
            value(&args, "--log-dir"),
            base.join("logs").display().to_string()
        );
        assert_eq!(value(&args, "--log-file"), "talen-node-a.log");
        assert_eq!(value(&args, "--log-size-mb"), "100");
        assert_eq!(value(&args, "--log-count"), "10");
    }

    #[test]
    fn install_refuses_a_configuration_that_does_not_load() {
        // Validated before any platform call, so this never touches the SCM or
        // systemd and leaves no half-registered service behind.
        let mut options = run_options(None);
        options.config = PathBuf::from("definitely-missing-talen-config.toml");
        let error = dispatch(
            Variant::Mini,
            ServiceCommand {
                action: ServiceAction::Install,
                install: Some(crate::cli::ServiceInstall {
                    run: options,
                    start_type: StartType::Auto,
                }),
            },
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("does not load"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn a_definition_parses_back_into_the_same_node_options() {
        let base = Path::new("/opt/talen");
        let options = run_options(Some(PathBuf::from("state.json")));
        let args = definition_args(Variant::Full, &options, base);
        let parsed = crate::cli::parse_args(
            Variant::Full,
            args.into_iter().map(std::ffi::OsString::from),
        )
        .unwrap();
        match parsed {
            crate::cli::Command::Run(parsed) => {
                assert_eq!(parsed.config, base.join("config.toml"));
                assert_eq!(parsed.pipe, "node-a");
                assert_eq!(parsed.state_file, Some(base.join("state.json")));
                assert_eq!(parsed.ui_token_file, base.join("talen.ui.token"));
                assert_eq!(parsed.log, LogOverrides::default());
                assert!(!parsed.run_as_service);
            }
            other => panic!("expected a run command, got {other:?}"),
        }
    }

    #[test]
    fn a_full_service_records_its_token_file_and_state_export() {
        let base = Path::new("/opt/talen");
        let args = definition_args(
            Variant::Full,
            &run_options(Some(PathBuf::from("state.json"))),
            base,
        );
        assert_eq!(
            value(&args, "--ui-token-file"),
            base.join("talen.ui.token").display().to_string()
        );
        assert_eq!(
            value(&args, "--state-file"),
            base.join("state.json").display().to_string()
        );
        assert!(!args.iter().any(|arg| arg == "--no-state-file"));
    }
}
