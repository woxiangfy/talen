//! Command-line surface shared by both delivery variants.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    str::FromStr,
};

use anyhow::Context as _;
use log::LevelFilter;

use crate::{Variant, service::StartType};

pub use talen_native::common::entry::LogOverrides;

/// Environment variable naming an explicit status-export file.
pub const STATE_FILE_ENV: &str = "TALEN_STATE_FILE";
/// Environment variable overriding the query endpoint name.
pub const PIPE_ENV: &str = "TALEN_PIPE";
/// Configuration picked up when `--config` is omitted: next to the executable,
/// so a portable copy runs by double-clicking and `service install` needs no
/// path at all.
pub const DEFAULT_CONFIG_FILE: &str = "config.toml";
const DEFAULT_PIPE: &str = "talen";
const DEFAULT_UI_TOKEN_FILE: &str = "talen.ui.token";

#[derive(Debug, Clone)]
pub struct RunOptions {
    pub config: PathBuf,
    pub pipe: String,
    /// Explicit status-export file; nothing is written when this is `None`.
    pub state_file: Option<PathBuf>,
    pub ui_token_file: PathBuf,
    /// Explicit logging flags only; unset fields fall back to the config file
    /// (or the built-in default) when the entry config is resolved.
    pub log: LogOverrides,
    /// Set on the command line the service manager launches (`--run-as-service`).
    /// The node then hosts the platform service dispatcher instead of running
    /// as an interactive console process.
    pub run_as_service: bool,
}

/// Which lifecycle operation the `service` subcommand performs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceAction {
    Install,
    Uninstall,
    Start,
    Stop,
    Restart,
    Status,
}

impl ServiceAction {
    pub fn name(self) -> &'static str {
        match self {
            ServiceAction::Install => "install",
            ServiceAction::Uninstall => "uninstall",
            ServiceAction::Start => "start",
            ServiceAction::Stop => "stop",
            ServiceAction::Restart => "restart",
            ServiceAction::Status => "status",
        }
    }
}

/// `service ...` command line.
#[derive(Debug, Clone)]
pub struct ServiceCommand {
    pub action: ServiceAction,
    /// What the registered service runs; only `install` carries it.
    pub install: Option<ServiceInstall>,
}

/// Service definition captured by `service install`.
#[derive(Debug, Clone)]
pub struct ServiceInstall {
    pub run: RunOptions,
    pub start_type: StartType,
}

/// Which snapshot a query subcommand asks the running node for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryKind {
    Status,
    Peers,
    Routes,
    Events,
}

#[derive(Debug, Clone)]
pub struct QueryOptions {
    pub kind: QueryKind,
    pub pipe: String,
    /// Read an exported snapshot instead of asking a live node (`status` only).
    pub state_file: Option<PathBuf>,
    pub json: bool,
    /// Rows to print for `events` (default [`DEFAULT_EVENTS_LIMIT`]).
    pub limit: usize,
}

/// How many recent events `events` prints unless `--limit` says otherwise.
const DEFAULT_EVENTS_LIMIT: usize = 50;
/// Upper bound matching the node's event ring capacity.
const MAX_EVENTS_LIMIT: usize = 1024;

/// How many probes `trace` sends per hop unless told otherwise.
const DEFAULT_TRACE_COUNT: u32 = 3;
/// Upper bound on `--count`: each sample is a real round trip, and a hundred of
/// them on a broken link would make the command look hung.
const MAX_TRACE_COUNT: u32 = 20;

#[derive(Debug, Clone)]
pub struct TraceOptions {
    /// Peer id, hostname, or IPv4 address of the far end.
    pub target: String,
    pub pipe: String,
    /// Round trips per hop; `0` prints the path without probing.
    pub count: u32,
    pub json: bool,
}

#[derive(Debug, Clone)]
pub enum Command {
    Run(RunOptions),
    Query(QueryOptions),
    Trace(TraceOptions),
    Service(ServiceCommand),
    Version,
    /// Kernel build identity (`EASYTIER_VERSION`), printed by `--kernel-version`.
    KernelVersion,
    Help,
}

pub(crate) fn usage(variant: Variant) -> String {
    let binary = variant.binary_name();
    let ui_option = match variant {
        Variant::Full => " [--ui-token-file <PATH>]",
        Variant::Mini => "",
    };
    format!(
        "usage: {binary} [--config <FILE>] [--pipe <NAME>] [--state-file <PATH> | --no-state-file]{ui_option}\n       \
         {binary} [--log-level <LEVEL>] [--log-file-level <LEVEL>] [--log-dir <DIR>] \
         [--log-file <NAME>] [--log-size-mb <N>] [--log-count <N>]\n       \
         {binary} status [--pipe <NAME>] [--json] [--state-file <PATH>]\n       \
         {binary} peers [--pipe <NAME>] [--json]\n       \
         {binary} routes [--pipe <NAME>] [--json]\n       \
         {binary} events [--pipe <NAME>] [--limit <N>] [--json]\n       \
         {binary} trace <PEER_ID|HOSTNAME|IPV4> [--pipe <NAME>] [--count <N>] [--json]\n       \
         {binary} service install [--config <FILE>] [--pipe <NAME>] [--state-file <PATH>] \
         [--start-type auto|manual]\n       \
         {binary} service uninstall|start|stop|restart|status\n       \
         {binary} --kernel-version\n\
         --config defaults to config.toml next to the executable"
    )
}

fn default_pipe() -> String {
    std::env::var(PIPE_ENV)
        .ok()
        .filter(|pipe| !pipe.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_PIPE.to_owned())
}

fn default_state_file() -> Option<PathBuf> {
    std::env::var_os(STATE_FILE_ENV).map(PathBuf::from)
}

fn required_value(
    args: &mut impl Iterator<Item = OsString>,
    option: &str,
) -> anyhow::Result<OsString> {
    args.next()
        .with_context(|| format!("{option} requires a value"))
}

fn parse_level(option: &str, value: &OsString) -> anyhow::Result<LevelFilter> {
    let text = value
        .to_str()
        .with_context(|| format!("{option} must be valid UTF-8"))?;
    LevelFilter::from_str(text).map_err(|_| {
        anyhow::anyhow!("{option}: unknown level {text:?} (off, error, warn, info, debug, trace)")
    })
}

fn parse_number<T: FromStr>(option: &str, value: &OsString) -> anyhow::Result<T>
where
    T::Err: std::fmt::Display,
{
    let text = value
        .to_str()
        .with_context(|| format!("{option} must be valid UTF-8"))?;
    text.parse()
        .map_err(|error| anyhow::anyhow!("{option}: {error}: {text:?}"))
}

/// Parses the process arguments (excluding argv[0]).
///
/// A leading `status` / `peers` / `routes` token selects a read-only query
/// subcommand, `trace` a path probe, and `service` a lifecycle operation on the
/// registered system service; otherwise the node options are parsed. An empty
/// argument list runs the node with the defaults, picking up `config.toml` next
/// to the executable. The UI-token option is only accepted by the `full`
/// variant.
pub fn parse_args(
    variant: Variant,
    mut args: impl Iterator<Item = OsString>,
) -> anyhow::Result<Command> {
    let usage = usage(variant);
    let Some(first) = args.next() else {
        // No arguments at all: run with the defaults, so a copied folder starts
        // by double-clicking the binary.
        return Ok(match parse_run(variant, Vec::new(), &usage)? {
            RunParse::Options(options) => Command::Run(options),
            RunParse::Help => Command::Help,
            RunParse::Version => Command::Version,
        });
    };

    if first == "service" {
        return parse_service(variant, args, &usage);
    }
    // Build identity reported to peers and in panic reports; kept separate
    // from `--version` (the product version) so release smoke tests can assert
    // the tagged build reports the tag instead of a stale `+g<hash>` suffix.
    if first == "--kernel-version" {
        return Ok(Command::KernelVersion);
    }

    let kind = match first.to_str() {
        Some("status") => Some(QueryKind::Status),
        Some("peers") => Some(QueryKind::Peers),
        Some("routes") => Some(QueryKind::Routes),
        Some("events") => Some(QueryKind::Events),
        _ => None,
    };
    if let Some(kind) = kind {
        return parse_query(kind, args, &usage);
    }
    if first == "trace" {
        return parse_trace(args, &usage);
    }

    let mut pending = vec![first];
    pending.extend(args);
    Ok(match parse_run(variant, pending, &usage)? {
        RunParse::Options(options) => Command::Run(options),
        RunParse::Help => Command::Help,
        RunParse::Version => Command::Version,
    })
}

/// Outcome of parsing the node options: they can also be `--help` / `-V`,
/// which the `service install` path has to propagate like a top-level command.
enum RunParse {
    Options(RunOptions),
    Help,
    Version,
}

fn parse_run(variant: Variant, pending: Vec<OsString>, usage: &str) -> anyhow::Result<RunParse> {
    let mut config: Option<PathBuf> = None;
    let mut pipe = default_pipe();
    let mut state_file = default_state_file();
    let mut ui_token_file: Option<PathBuf> = None;
    let mut console_level: Option<LevelFilter> = None;
    let mut file_level: Option<LevelFilter> = None;
    let mut log_dir: Option<PathBuf> = None;
    let mut log_file: Option<String> = None;
    let mut log_size_mb: Option<u64> = None;
    let mut log_count: Option<usize> = None;
    let mut run_as_service = false;

    let mut iter = pending.into_iter();

    while let Some(arg) = iter.next() {
        if arg == "-h" || arg == "--help" {
            return Ok(RunParse::Help);
        }
        if arg == "-V" || arg == "--version" {
            return Ok(RunParse::Version);
        }
        if arg == "-c" || arg == "--config" {
            if config.is_some() {
                anyhow::bail!("--config may only be specified once");
            }
            config = Some(PathBuf::from(required_value(&mut iter, "--config")?));
            continue;
        }
        if arg == "--pipe" {
            pipe = required_value(&mut iter, "--pipe")?
                .to_str()
                .context("--pipe must be valid UTF-8")?
                .to_owned();
            continue;
        }
        if arg == "--state-file" {
            state_file = Some(PathBuf::from(required_value(&mut iter, "--state-file")?));
            continue;
        }
        // `TALEN_STATE_FILE` can be inherited from the service environment, so
        // there has to be a way to say "not this run" on the command line.
        if arg == "--no-state-file" {
            state_file = None;
            continue;
        }
        if arg == "--ui-token-file" {
            if variant != Variant::Full {
                anyhow::bail!(
                    "--ui-token-file is only valid for {}; {usage}",
                    Variant::Full.binary_name()
                );
            }
            ui_token_file = Some(PathBuf::from(required_value(&mut iter, "--ui-token-file")?));
            continue;
        }
        // Internal marker written into the service definition; not a user option.
        if arg == "--run-as-service" {
            run_as_service = true;
            continue;
        }
        if arg == "--log-level" {
            let value = required_value(&mut iter, "--log-level")?;
            console_level = Some(parse_level("--log-level", &value)?);
            continue;
        }
        if arg == "--log-file-level" {
            let value = required_value(&mut iter, "--log-file-level")?;
            file_level = Some(parse_level("--log-file-level", &value)?);
            continue;
        }
        if arg == "--log-dir" {
            log_dir = Some(PathBuf::from(required_value(&mut iter, "--log-dir")?));
            continue;
        }
        if arg == "--log-file" {
            log_file = Some(
                required_value(&mut iter, "--log-file")?
                    .to_str()
                    .context("--log-file must be valid UTF-8")?
                    .to_owned(),
            );
            continue;
        }
        if arg == "--log-size-mb" {
            let value = required_value(&mut iter, "--log-size-mb")?;
            log_size_mb = Some(parse_number("--log-size-mb", &value)?);
            continue;
        }
        if arg == "--log-count" {
            let value = required_value(&mut iter, "--log-count")?;
            log_count = Some(parse_number("--log-count", &value)?);
            continue;
        }
        anyhow::bail!("unknown argument {arg:?}; {usage}");
    }

    let config = match config {
        Some(config) => config,
        None => default_config_path()?,
    };
    crate::ipc::validate_name(&pipe)?;
    // Explicit flags are checked here so a bad value fails before any file is
    // read; config-file values are validated by the native resolver with the
    // config path in the error message.
    if log_count == Some(0) {
        anyhow::bail!("--log-count must be at least 1");
    }
    if log_size_mb == Some(0) {
        anyhow::bail!("--log-size-mb must be at least 1");
    }

    // The UI token defaults next to the configuration so a shortcut launched
    // from any working directory still finds it beside the config that owns
    // the listener. Logging defaults are resolved with the entry config.
    let ui_token_file =
        ui_token_file.unwrap_or_else(|| parent_or_current(&config).join(DEFAULT_UI_TOKEN_FILE));

    Ok(RunParse::Options(RunOptions {
        config,
        pipe,
        state_file,
        ui_token_file,
        log: LogOverrides {
            console: console_level,
            file: file_level,
            dir: log_dir,
            file_name: log_file,
            size_mb: log_size_mb,
            count: log_count,
        },
        run_as_service,
    }))
}

/// Parses `service <action> [node options]`.
///
/// Only `install` takes node options — they become the service definition.
/// `--start-type` belongs to the install command rather than the node, so it is
/// peeled off before the rest is handed to [`parse_run`].
fn parse_service(
    variant: Variant,
    mut args: impl Iterator<Item = OsString>,
    usage: &str,
) -> anyhow::Result<Command> {
    let action_arg = args.next().with_context(|| {
        format!(
            "service requires an action (install, uninstall, start, stop, restart, status); {usage}"
        )
    })?;
    if action_arg == "-h" || action_arg == "--help" {
        return Ok(Command::Help);
    }
    let action = match action_arg.to_str() {
        Some("install") => ServiceAction::Install,
        Some("uninstall") => ServiceAction::Uninstall,
        Some("start") => ServiceAction::Start,
        Some("stop") => ServiceAction::Stop,
        Some("restart") => ServiceAction::Restart,
        Some("status") => ServiceAction::Status,
        Some(other) => anyhow::bail!("unknown service action {other:?}; {usage}"),
        None => anyhow::bail!("the service action must be valid UTF-8; {usage}"),
    };

    if action != ServiceAction::Install {
        if let Some(extra) = args.next() {
            anyhow::bail!(
                "service {} takes no options, got {extra:?}; {usage}",
                action.name()
            );
        }
        return Ok(Command::Service(ServiceCommand {
            action,
            install: None,
        }));
    }

    let mut start_type = StartType::Auto;
    let mut node_args = Vec::new();
    while let Some(arg) = args.next() {
        if arg == "--start-type" {
            let value = required_value(&mut args, "--start-type")?;
            let text = value.to_str().context("--start-type must be valid UTF-8")?;
            start_type = StartType::parse(text)?;
            continue;
        }
        node_args.push(arg);
    }

    let run = match parse_run(variant, node_args, usage)? {
        RunParse::Options(run) => run,
        RunParse::Help => return Ok(Command::Help),
        RunParse::Version => return Ok(Command::Version),
    };
    Ok(Command::Service(ServiceCommand {
        action,
        install: Some(ServiceInstall { run, start_type }),
    }))
}

fn parent_or_current(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// Falls back to `<exe dir>/config.toml`.
///
/// The executable directory, not the working directory: a service is started in
/// `System32` and a shortcut can start anywhere, but the configuration that
/// belongs to a portable copy sits next to the binary.
fn default_config_path() -> anyhow::Result<PathBuf> {
    let exe = std::env::current_exe().context("failed to locate the running executable")?;
    let dir = exe
        .parent()
        .context("the executable path has no parent directory")?;
    Ok(dir.join(DEFAULT_CONFIG_FILE))
}

fn parse_query(
    kind: QueryKind,
    mut args: impl Iterator<Item = OsString>,
    usage: &str,
) -> anyhow::Result<Command> {
    let mut pipe = default_pipe();
    let mut state_file = None;
    let mut json = false;
    let mut limit = DEFAULT_EVENTS_LIMIT;

    while let Some(arg) = args.next() {
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        }
        if arg == "--pipe" {
            pipe = required_value(&mut args, "--pipe")?
                .to_str()
                .context("--pipe must be valid UTF-8")?
                .to_owned();
            continue;
        }
        if arg == "--state-file" {
            if kind != QueryKind::Status {
                anyhow::bail!(
                    "--state-file only applies to `status`; other queries read a live node; {usage}"
                );
            }
            state_file = Some(PathBuf::from(required_value(&mut args, "--state-file")?));
            continue;
        }
        if arg == "--json" {
            json = true;
            continue;
        }
        if arg == "--limit" {
            if kind != QueryKind::Events {
                anyhow::bail!("--limit only applies to `events`; {usage}");
            }
            let value = required_value(&mut args, "--limit")?;
            limit = parse_number("--limit", &value)?;
            anyhow::ensure!(
                (1..=MAX_EVENTS_LIMIT).contains(&limit),
                "--limit must be between 1 and {MAX_EVENTS_LIMIT}; {usage}"
            );
            continue;
        }
        anyhow::bail!("unknown argument {arg:?}; {usage}");
    }

    crate::ipc::validate_name(&pipe)?;
    Ok(Command::Query(QueryOptions {
        kind,
        pipe,
        state_file,
        json,
        limit,
    }))
}

fn parse_trace(mut args: impl Iterator<Item = OsString>, usage: &str) -> anyhow::Result<Command> {
    let mut pipe = default_pipe();
    let mut count = DEFAULT_TRACE_COUNT;
    let mut json = false;
    let mut target: Option<String> = None;

    while let Some(arg) = args.next() {
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        }
        if arg == "--pipe" {
            pipe = required_value(&mut args, "--pipe")?
                .to_str()
                .context("--pipe must be valid UTF-8")?
                .to_owned();
            continue;
        }
        if arg == "--json" {
            json = true;
            continue;
        }
        if arg == "--count" {
            let value = required_value(&mut args, "--count")?;
            count = parse_number("--count", &value)?;
            anyhow::ensure!(
                count <= MAX_TRACE_COUNT,
                "--count must be at most {MAX_TRACE_COUNT} (each sample is a real round trip)"
            );
            continue;
        }
        // A value that does not start with '-' is the target; anything else is
        // an unknown option, which must not be mistaken for a hostname.
        let text = arg.to_str().context("the target must be valid UTF-8")?;
        if text.starts_with('-') {
            anyhow::bail!("unknown argument {arg:?}; {usage}");
        }
        anyhow::ensure!(target.is_none(), "trace takes exactly one target; {usage}");
        target = Some(text.to_owned());
    }

    crate::ipc::validate_name(&pipe)?;
    let target = target.with_context(|| format!("trace needs a target; {usage}"))?;
    Ok(Command::Trace(TraceOptions {
        target,
        pipe,
        count,
        json,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> impl Iterator<Item = OsString> {
        items
            .iter()
            .map(OsString::from)
            .collect::<Vec<_>>()
            .into_iter()
    }

    fn parse(items: &[&str]) -> anyhow::Result<Command> {
        parse_args(Variant::Full, args(items))
    }

    fn run_options(items: &[&str]) -> RunOptions {
        match parse(items).unwrap() {
            Command::Run(options) => options,
            other => panic!("expected a run command, got {other:?}"),
        }
    }

    fn query_options(items: &[&str]) -> QueryOptions {
        match parse(items).unwrap() {
            Command::Query(options) => options,
            other => panic!("expected a query command, got {other:?}"),
        }
    }

    fn trace_options(items: &[&str]) -> TraceOptions {
        match parse(items).unwrap() {
            Command::Trace(options) => options,
            other => panic!("expected a trace command, got {other:?}"),
        }
    }

    #[test]
    fn trace_takes_one_target_and_counts_samples() {
        let options = trace_options(&["trace", "relay-c", "--count", "5", "--json"]);
        assert_eq!(options.target, "relay-c");
        assert_eq!(options.count, 5);
        assert!(options.json);

        // The default is a handful of samples, not an endless ping.
        assert_eq!(
            trace_options(&["trace", "10.144.199.3"]).count,
            DEFAULT_TRACE_COUNT
        );
        // Zero is allowed: show the path without spending any traffic on it.
        assert_eq!(trace_options(&["trace", "1", "--count", "0"]).count, 0);
    }

    #[test]
    fn trace_rejects_a_missing_or_duplicated_target() {
        assert!(parse(&["trace"]).is_err());
        assert!(parse(&["trace", "a", "b"]).is_err());
        assert!(parse(&["trace", "--bogus"]).is_err());
        assert!(parse(&["trace", "a", "--count", "99"]).is_err());
    }

    #[test]
    fn query_subcommands_parse_their_flags() {
        let status = query_options(&["status", "--pipe", "node-a", "--json"]);
        assert_eq!(status.kind, QueryKind::Status);
        assert_eq!(status.pipe, "node-a");
        assert!(status.json);
        assert!(status.state_file.is_none());

        assert_eq!(query_options(&["peers"]).kind, QueryKind::Peers);
        assert_eq!(query_options(&["routes"]).kind, QueryKind::Routes);

        let events = query_options(&["events", "--pipe", "node-b", "--limit", "200", "--json"]);
        assert_eq!(events.kind, QueryKind::Events);
        assert_eq!(events.pipe, "node-b");
        assert_eq!(events.limit, 200);
        assert!(events.json);
        assert_eq!(query_options(&["events"]).limit, DEFAULT_EVENTS_LIMIT);
    }

    #[test]
    fn events_limit_is_validated_and_only_applies_to_events() {
        assert!(parse(&["events", "--limit", "0"]).is_err());
        assert!(parse(&["events", "--limit", "1025"]).is_err());
        assert!(parse(&["events", "--limit", "many"]).is_err());
        assert!(parse(&["peers", "--limit", "5"]).is_err());
        assert!(matches!(parse(&["events", "-h"]).unwrap(), Command::Help));
    }

    #[test]
    fn only_status_reads_an_exported_snapshot() {
        let status = query_options(&["status", "--state-file", "s.json"]);
        assert_eq!(status.state_file, Some(PathBuf::from("s.json")));
        assert!(parse(&["peers", "--state-file", "s.json"]).is_err());
    }

    #[test]
    fn config_defaults_to_the_binary_directory() {
        // A portable copy runs by double-clicking: no arguments at all, with the
        // configuration picked up next to the executable.
        let options = run_options(&[]);
        assert!(options.config.is_absolute());
        assert!(options.config.ends_with(DEFAULT_CONFIG_FILE));
        assert_eq!(
            options.ui_token_file,
            options.config.parent().unwrap().join(DEFAULT_UI_TOKEN_FILE)
        );

        // Options without `--config` are fine too; a malformed `--config` is not.
        assert!(parse(&["--state-file", "s.json"]).is_ok());
        assert!(parse(&["--config"]).is_err());
        assert!(parse(&["--config", "a.toml", "--config", "b.toml"]).is_err());
        assert!(parse(&["--bogus"]).is_err());
        assert!(parse(&["status", "--bogus"]).is_err());
    }

    #[test]
    fn run_command_parses_paths() {
        let options = run_options(&[
            "--config",
            "t.toml",
            "--pipe",
            "node-a",
            "--state-file",
            "s.json",
            "--ui-token-file",
            "t.token",
        ]);
        assert_eq!(options.config, PathBuf::from("t.toml"));
        assert_eq!(options.pipe, "node-a");
        assert_eq!(options.state_file, Some(PathBuf::from("s.json")));
        assert_eq!(options.ui_token_file, PathBuf::from("t.token"));
    }

    #[test]
    fn state_export_is_opt_in() {
        // Nothing is written unless the operator asks for it.
        assert!(run_options(&["--config", "t.toml"]).state_file.is_none());
    }

    #[test]
    fn state_export_can_be_refused_on_the_command_line() {
        // The last option wins, so an inherited TALEN_STATE_FILE is escapable.
        assert!(
            run_options(&[
                "--config",
                "t.toml",
                "--state-file",
                "s.json",
                "--no-state-file"
            ])
            .state_file
            .is_none()
        );
        assert_eq!(
            run_options(&[
                "--config",
                "t.toml",
                "--no-state-file",
                "--state-file",
                "s.json"
            ])
            .state_file,
            Some(PathBuf::from("s.json"))
        );
    }

    #[test]
    fn logging_flags_default_to_none_so_the_config_can_decide() {
        // Without --log-* flags the resolver keeps deciding from config.toml
        // (or the built-in defaults); nothing is frozen at parse time.
        let log = run_options(&["--config", "t.toml"]).log;
        assert_eq!(log, LogOverrides::default());
    }

    #[test]
    fn logging_flags_are_recorded_only_when_explicit() {
        let log = run_options(&[
            "--config",
            "t.toml",
            "--log-level",
            "warn",
            "--log-file-level",
            "debug",
            "--log-dir",
            "logs",
            "--log-file",
            "node.log",
            "--log-size-mb",
            "8",
            "--log-count",
            "3",
        ])
        .log;
        assert_eq!(log.console, Some(LevelFilter::Warn));
        assert_eq!(log.file, Some(LevelFilter::Debug));
        assert_eq!(log.dir, Some(PathBuf::from("logs")));
        assert_eq!(log.file_name.as_deref(), Some("node.log"));
        assert_eq!(log.size_mb, Some(8));
        assert_eq!(log.count, Some(3));
    }

    #[test]
    fn file_logging_can_be_switched_off() {
        let log = run_options(&["--config", "t.toml", "--log-file-level", "off"]).log;
        assert_eq!(log.file, Some(LevelFilter::Off));
    }

    #[test]
    fn invalid_levels_and_counts_are_rejected() {
        assert!(parse(&["--config", "t.toml", "--log-file-level", "loud"]).is_err());
        assert!(parse(&["--config", "t.toml", "--log-count", "0"]).is_err());
        assert!(parse(&["--config", "t.toml", "--log-size-mb", "0"]).is_err());
        assert!(parse(&["--config", "t.toml", "--log-size-mb", "big"]).is_err());
    }

    #[test]
    fn pipe_names_are_validated() {
        assert!(parse(&["--config", "t.toml", "--pipe", "bad/name"]).is_err());
        assert!(parse(&["--config", "t.toml", "--pipe", ""]).is_err());
    }

    #[test]
    fn mini_rejects_the_ui_token_option() {
        let error = parse_args(
            Variant::Mini,
            args(&["--config", "t.toml", "--ui-token-file", "t"]),
        )
        .unwrap_err();
        assert!(error.to_string().contains("--ui-token-file"));
    }

    #[test]
    fn help_and_version_short_circuit() {
        assert!(matches!(parse(&["--help"]).unwrap(), Command::Help));
        assert!(matches!(parse(&["-V"]).unwrap(), Command::Version));
        assert!(matches!(
            parse(&["--kernel-version"]).unwrap(),
            Command::KernelVersion
        ));
        assert!(matches!(parse(&["status", "-h"]).unwrap(), Command::Help));
        assert!(matches!(
            parse(&["peers", "--help"]).unwrap(),
            Command::Help
        ));
        assert!(matches!(parse(&["trace", "-h"]).unwrap(), Command::Help));
        assert!(matches!(
            parse(&["service", "--help"]).unwrap(),
            Command::Help
        ));
        assert!(matches!(parse(&["service", "-h"]).unwrap(), Command::Help));
    }

    #[test]
    fn service_install_records_the_node_options() {
        match parse(&[
            "service",
            "install",
            "--config",
            "t.toml",
            "--pipe",
            "node-a",
            "--start-type",
            "manual",
        ])
        .unwrap()
        {
            Command::Service(ServiceCommand {
                action: ServiceAction::Install,
                install: Some(install),
            }) => {
                assert_eq!(install.run.config, PathBuf::from("t.toml"));
                assert_eq!(install.run.pipe, "node-a");
                assert_eq!(install.start_type, StartType::Manual);
                assert!(!install.run.run_as_service);
            }
            other => panic!("expected a service install command, got {other:?}"),
        }

        // Auto start is the default, matching the documented "开机自启".
        match parse(&["service", "install", "--config", "t.toml"]).unwrap() {
            Command::Service(ServiceCommand {
                install: Some(install),
                ..
            }) => assert_eq!(install.start_type, StartType::Auto),
            other => panic!("expected a service install command, got {other:?}"),
        }
    }

    #[test]
    fn service_lifecycle_commands_take_no_options() {
        for action in ["uninstall", "start", "stop", "restart", "status"] {
            match parse(&["service", action]).unwrap() {
                Command::Service(ServiceCommand { install: None, .. }) => {}
                other => panic!("expected a bare service action, got {other:?}"),
            }
            assert!(parse(&["service", action, "--config", "t.toml"]).is_err());
        }
        assert!(parse(&["service"]).is_err());
        assert!(parse(&["service", "bogus"]).is_err());
        // `install` without `--config` uses the default next to the binary; the
        // start type is still validated before anything reaches the service manager.
        match parse(&["service", "install"]).unwrap() {
            Command::Service(ServiceCommand {
                install: Some(install),
                ..
            }) => {
                assert!(install.run.config.is_absolute());
                assert!(install.run.config.ends_with(DEFAULT_CONFIG_FILE));
            }
            other => panic!("expected a service install command, got {other:?}"),
        }
        assert!(
            parse(&[
                "service",
                "install",
                "--config",
                "t.toml",
                "--start-type",
                "sometimes"
            ])
            .is_err()
        );
        assert!(parse(&["service", "install", "--config"]).is_err());
    }

    #[test]
    fn run_as_service_is_accepted_on_the_node_command_line() {
        assert!(run_options(&["--config", "t.toml", "--run-as-service"]).run_as_service);
        assert!(!run_options(&["--config", "t.toml"]).run_as_service);
    }
}
