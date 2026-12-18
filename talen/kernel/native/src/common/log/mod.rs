use std::{
    fmt::{self, Write as _},
    io::{self, IsTerminal, Write as _},
    sync::{
        OnceLock,
        atomic::{AtomicU8, Ordering},
    },
};

use anyhow::Context as _;
use log::{Level, LevelFilter, Metadata as LogMetadata, Record as LogRecord};
use paste::paste;
use tracing::{
    Event,
    field::{Field, Visit},
};

mod file;
#[cfg(feature = "management")]
mod management;
#[cfg(feature = "management")]
pub use management::{init, init_with_default_console_targets};
mod tracing_backend;

use file::FileSink;

macro_rules! __log__ {
    (const $var:ident = $target:expr) => {
        const $var: &'static str = $target;
        __log__!(@impl $target, $);
    };

    (@impl $target:expr, $_:tt) => {
        __log__!(@impl $_, $target, error, warn, info, debug, trace);
    };

    (@impl $_:tt, $target:expr, $($lvl:ident),+) => {
        paste! {
            $(
                macro_rules! [< __ $lvl __ >] {
                    (category: $cat:expr, $_ ($arg:tt)+) => {
                        tracing::$lvl!(target: concat!($target, "::", $cat), $_ ($arg)+)
                    };
                    ($_ ($arg:tt)+) => {
                        tracing::$lvl!(target: $target, $_ ($arg)+)
                    };
                }

                #[allow(unused_imports)]
                pub(crate) use [< __ $lvl __ >] as $lvl;
            )+
        }
    };
}

__log__!(const LOG_TARGET = "CORE");

static LOGGER: OnceLock<Logger> = OnceLock::new();

pub fn init_console() -> anyhow::Result<()> {
    install(Logger::new(
        TargetFilter::console(Some(LevelFilter::Info))?,
        FileSink::disabled(),
    ))
}

/// Rolling-file sink options for [`init_with_file`].
#[derive(Debug, Clone)]
pub struct FileLogOptions {
    /// Level written to the file; [`LevelFilter::Off`] disables the sink.
    pub level: LevelFilter,
    pub dir: Option<String>,
    pub file: Option<String>,
    pub size_mb: Option<u64>,
    pub count: Option<usize>,
}

impl FileLogOptions {
    pub fn new(level: LevelFilter) -> Self {
        Self {
            level,
            dir: None,
            file: None,
            size_mb: None,
            count: None,
        }
    }
}

/// Installs the process logger with both a console sink and a rolling file
/// sink.
///
/// [`init_console`] deliberately leaves the file sink disabled. This variant
/// keeps the file sink available without the `management` feature, so a
/// product binary can ship a log file without pulling in the management
/// surface (RPC portal, service manager, web client).
pub fn init_with_file(
    console_level: Option<LevelFilter>,
    file: FileLogOptions,
) -> anyhow::Result<()> {
    let console = TargetFilter::console(console_level)?;
    let sink = FileSink::from_config(
        crate::common::config::FileLoggerConfig {
            level: Some(file.level.to_string()),
            file: file.file,
            dir: file.dir,
            size_mb: file.size_mb,
            count: file.count,
        },
        false,
    )?;
    install(Logger::new(console, sink))
}

pub fn set_file_level(level: &str) -> anyhow::Result<()> {
    let level = parse_level(level).context("invalid file log level")?;
    LOGGER
        .get()
        .context("logger is not initialized")?
        .set_file_level(level)
}

pub fn file_level() -> String {
    LOGGER
        .get()
        .map(Logger::file_level)
        .unwrap_or(LevelFilter::Info)
        .to_string()
        .to_ascii_lowercase()
}

fn install(logger: Logger) -> anyhow::Result<()> {
    LOGGER
        .set(logger)
        .map_err(|_| anyhow::anyhow!("logger is already initialized"))?;
    let logger = LOGGER.get().expect("logger was just initialized");

    log::set_logger(logger).map_err(|_| anyhow::anyhow!("a log logger is already installed"))?;
    log::set_max_level(logger.max_level());
    tracing_backend::install(logger).context("failed to install tracing subscriber")
}

fn parse_level(level: &str) -> anyhow::Result<LevelFilter> {
    level
        .parse()
        .map_err(|error| anyhow::anyhow!("{error}: {level:?}"))
}

#[derive(Clone, Debug)]
struct TargetFilter {
    default: LevelFilter,
    targets: Vec<(Box<str>, LevelFilter)>,
}

impl TargetFilter {
    fn console(level: Option<LevelFilter>) -> anyhow::Result<Self> {
        Self::console_with_default_targets(level, &[LOG_TARGET])
    }

    fn console_with_default_targets(
        level: Option<LevelFilter>,
        default_targets: &[&str],
    ) -> anyhow::Result<Self> {
        if level == Some(LevelFilter::Off) {
            return Ok(Self::off());
        }

        let fallback = match level {
            Some(level) => Self::with_default(level),
            None => Self {
                default: LevelFilter::Off,
                targets: default_targets
                    .iter()
                    .map(|target| ((*target).into(), LevelFilter::Info))
                    .collect(),
            },
        };
        Self::from_environment(fallback)
    }

    fn off() -> Self {
        Self::with_default(LevelFilter::Off)
    }

    fn with_default(default: LevelFilter) -> Self {
        Self {
            default,
            targets: Vec::new(),
        }
    }

    fn from_environment(fallback: Self) -> anyhow::Result<Self> {
        let spec = std::env::var("RUST_LOG").unwrap_or_default();
        Self::parse(&spec).map(|filter| filter.unwrap_or(fallback))
    }

    fn parse(spec: &str) -> anyhow::Result<Option<Self>> {
        let mut filter = Self::off();
        let mut found = false;

        for directive in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            found = true;
            if directive.contains(['[', ']', '{', '}']) {
                anyhow::bail!(
                    "span and field filters are not supported in RUST_LOG: {directive:?}"
                );
            }

            if let Some((target, level)) = directive.rsplit_once('=') {
                let target = target.trim();
                if target.is_empty() {
                    anyhow::bail!("missing target in RUST_LOG directive: {directive:?}");
                }
                filter
                    .targets
                    .push((target.into(), parse_level(level.trim())?));
            } else if let Ok(level) = directive.parse() {
                filter.default = level;
            } else {
                if directive.chars().any(char::is_whitespace) {
                    anyhow::bail!("invalid RUST_LOG directive: {directive:?}");
                }
                filter.targets.push((directive.into(), LevelFilter::Trace));
            }
        }

        Ok(found.then_some(filter))
    }

    fn enabled(&self, target: &str, level: Level) -> bool {
        let mut selected = self.default;
        let mut selected_len = 0;
        for (prefix, filter) in &self.targets {
            if prefix.len() >= selected_len && target.starts_with(prefix.as_ref()) {
                selected = *filter;
                selected_len = prefix.len();
            }
        }
        selected >= level.to_level_filter()
    }

    fn max_level(&self) -> LevelFilter {
        self.targets
            .iter()
            .map(|(_, level)| *level)
            .fold(self.default, std::cmp::max)
    }
}

struct Logger {
    console: TargetFilter,
    console_max_level: u8,
    active_max_level: AtomicU8,
    color: bool,
    file: FileSink,
}

impl Logger {
    fn new(console: TargetFilter, file: FileSink) -> Self {
        let console_max_level = level_rank(console.max_level());
        let active_max_level = console_max_level.max(file.max_level_rank());
        Self {
            console,
            console_max_level,
            active_max_level: AtomicU8::new(active_max_level),
            color: io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none(),
            file,
        }
    }

    fn enabled(&self, target: &str, level: Level) -> bool {
        level_is_enabled(self.active_max_level.load(Ordering::Acquire), level)
            && (self.console_enabled(target, level) || self.file.enabled(target, level))
    }

    fn console_enabled(&self, target: &str, level: Level) -> bool {
        level_is_enabled(self.console_max_level, level) && self.console.enabled(target, level)
    }

    fn max_level(&self) -> LevelFilter {
        self.console.max_level().max(self.file.max_level())
    }

    fn emit(&self, level: Level, target: &str, message: &str) {
        let console_enabled = self.console_enabled(target, level);
        let file_enabled = self.file.enabled(target, level);
        if !console_enabled && !file_enabled {
            return;
        }

        let timestamp = timestamp_rfc3339_local();
        if console_enabled {
            let line = format_line(&timestamp, level, target, message, self.color);
            let _ = if matches!(level, Level::Error | Level::Warn) {
                io::stderr().lock().write_all(line.as_bytes())
            } else {
                io::stdout().lock().write_all(line.as_bytes())
            };
        }

        if file_enabled {
            self.file.emit(&timestamp, level, target, message);
        }
    }

    fn set_file_level(&self, level: LevelFilter) -> anyhow::Result<()> {
        self.file
            .set_level(level, self.console.max_level(), &self.active_max_level)
    }

    fn file_level(&self) -> LevelFilter {
        self.file.level()
    }

    fn flush_file(&self) {
        self.file.flush();
    }
}

fn level_rank(level: LevelFilter) -> u8 {
    match level {
        LevelFilter::Off => 0,
        LevelFilter::Error => 1,
        LevelFilter::Warn => 2,
        LevelFilter::Info => 3,
        LevelFilter::Debug => 4,
        LevelFilter::Trace => 5,
    }
}

fn level_is_enabled(max_level: u8, level: Level) -> bool {
    max_level >= level_rank(level.to_level_filter())
}

/// wintun.dll reports the adapter-name lookup miss of rust-tun's
/// open-or-create probe at ERROR level. The probe is expected to miss when no
/// adapter exists yet, after which rust-tun creates a new one, so keep the
/// record for debug runs without letting it surface as an error.
const WINTUN_LOG_TARGET: &str = "wintun::log";
/// Emitted by wintun.dll itself; the trailing OS error text is localized, so
/// only the locale-independent English prefix is matched.
const WINTUN_ADAPTER_PROBE_MISS_PREFIX: &str = "WinTun: Failed to find matching adapter name";

fn downgrade_wintun_log(target: &str, level: Level, message: &str) -> Level {
    if target == WINTUN_LOG_TARGET
        && level == Level::Error
        && message.starts_with(WINTUN_ADAPTER_PROBE_MISS_PREFIX)
    {
        Level::Debug
    } else {
        level
    }
}

impl log::Log for Logger {
    fn enabled(&self, metadata: &LogMetadata<'_>) -> bool {
        self.enabled(metadata.target(), metadata.level())
    }

    fn log(&self, record: &LogRecord<'_>) {
        let target = record.target();
        let level = record.level();
        if target == WINTUN_LOG_TARGET && level == Level::Error {
            let message = record.args().to_string();
            let level = downgrade_wintun_log(target, level, &message);
            if self.enabled(target, level) {
                self.emit(level, target, &message);
            }
            return;
        }
        if self.enabled(target, level) {
            self.emit(level, target, &record.args().to_string());
        }
    }

    fn flush(&self) {
        self.flush_file();
    }
}

fn format_line(timestamp: &str, level: Level, target: &str, message: &str, color: bool) -> String {
    let mut line = String::with_capacity(timestamp.len() + target.len() + message.len() + 32);
    if color {
        let color = match level {
            Level::Error => "\x1b[31m",
            Level::Warn => "\x1b[33m",
            Level::Info => "\x1b[32m",
            Level::Debug => "\x1b[34m",
            Level::Trace => "\x1b[90m",
        };
        let _ = writeln!(
            line,
            "{timestamp} {color}{level:<5}\x1b[0m {target}: {message}"
        );
    } else {
        let _ = writeln!(line, "{timestamp} {level:<5} {target}: {message}");
    }
    line
}

/// 日志时间戳跟随本机时区，并显式写出 UTC 偏移，便于跨时区比对。
fn timestamp_rfc3339_local() -> String {
    chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, false)
}

fn tracing_level(level: &tracing::Level) -> Level {
    match *level {
        tracing::Level::ERROR => Level::Error,
        tracing::Level::WARN => Level::Warn,
        tracing::Level::INFO => Level::Info,
        tracing::Level::DEBUG => Level::Debug,
        tracing::Level::TRACE => Level::Trace,
    }
}

fn emit_event(logger: &Logger, event: &Event<'_>) {
    let metadata = event.metadata();
    let level = tracing_level(metadata.level());
    if !logger.enabled(metadata.target(), level) {
        return;
    }

    let mut fields = EventFields::default();
    event.record(&mut fields);
    logger.emit(level, metadata.target(), &fields.finish());
}

#[derive(Default)]
struct EventFields {
    message: Option<String>,
    fields: String,
}

impl EventFields {
    fn write_field(&mut self, field: &Field, value: impl fmt::Display) {
        if !self.fields.is_empty() {
            self.fields.push(' ');
        }
        let _ = write!(self.fields, "{}={value}", field.name());
    }

    fn finish(self) -> String {
        match (self.message, self.fields.is_empty()) {
            (Some(message), false) => format!("{message} {}", self.fields),
            (Some(message), true) => message,
            (None, _) => self.fields,
        }
    }
}

impl Visit for EventFields {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.message = Some(format!("{value:?}"));
        } else {
            self.write_field(field, format_args!("{value:?}"));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_owned());
        } else {
            self.write_field(field, format_args!("{value:?}"));
        }
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.write_field(field, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "management")]
    use crate::common::config::FileLoggerConfig;

    struct EnvVarGuard {
        previous: Option<std::ffi::OsString>,
    }

    impl EnvVarGuard {
        fn set(value: Option<&str>) -> Self {
            let previous = std::env::var_os("RUST_LOG");
            match value {
                Some(value) => unsafe { std::env::set_var("RUST_LOG", value) },
                None => unsafe { std::env::remove_var("RUST_LOG") },
            }
            Self { previous }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match &self.previous {
                Some(value) => unsafe { std::env::set_var("RUST_LOG", value) },
                None => unsafe { std::env::remove_var("RUST_LOG") },
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn default_console_only_enables_core_info() {
        let _env = EnvVarGuard::set(None);
        let filter = TargetFilter::console(None).unwrap();

        assert!(filter.enabled("CORE::peer", Level::Info));
        assert!(!filter.enabled("CORE", Level::Debug));
        assert!(!filter.enabled("other", Level::Error));
    }

    #[test]
    #[serial_test::serial]
    fn additional_default_console_targets_are_scoped() {
        let _env = EnvVarGuard::set(None);
        let filter =
            TargetFilter::console_with_default_targets(None, &[LOG_TARGET, "easytier_web"])
                .unwrap();

        assert!(filter.enabled("CORE::peer", Level::Info));
        assert!(filter.enabled("easytier_web::client_manager", Level::Info));
        assert!(!filter.enabled("easytier_web", Level::Debug));
        assert!(!filter.enabled("other", Level::Error));
    }

    #[test]
    fn rust_log_supports_global_and_target_levels() {
        let filter = TargetFilter::parse("warn,talen_core=debug,hyper=off")
            .unwrap()
            .unwrap();

        assert!(filter.enabled("talen_core::peers", Level::Debug));
        assert!(!filter.enabled("hyper::client", Level::Error));
        assert!(!filter.enabled("other", Level::Info));
        assert!(filter.enabled("other", Level::Warn));
    }

    #[test]
    fn rust_log_target_without_level_enables_trace() {
        let filter = TargetFilter::parse("talen_core").unwrap().unwrap();

        assert!(filter.enabled("talen_core::peer", Level::Trace));
        assert!(!filter.enabled("other", Level::Error));
    }

    #[test]
    fn benign_wintun_adapter_probe_miss_is_downgraded_to_debug() {
        let message =
            "WinTun: Failed to find matching adapter name: 找不到元素。 (Code 0x00000490)";
        assert_eq!(
            downgrade_wintun_log(WINTUN_LOG_TARGET, Level::Error, message),
            Level::Debug
        );
        assert_eq!(
            downgrade_wintun_log(
                WINTUN_LOG_TARGET,
                Level::Error,
                "WinTun: Failed to create adapter"
            ),
            Level::Error
        );
        assert_eq!(
            downgrade_wintun_log("wintun::other", Level::Error, message),
            Level::Error
        );
        assert_eq!(
            downgrade_wintun_log(WINTUN_LOG_TARGET, Level::Warn, message),
            Level::Warn
        );
    }

    #[test]
    fn formatting_is_compact_and_color_is_optional() {
        let plain = format_line(
            "2026-07-22T12:00:00+08:00",
            Level::Info,
            "CORE",
            "ready",
            false,
        );
        let colored = format_line(
            "2026-07-22T12:00:00+08:00",
            Level::Info,
            "CORE",
            "ready",
            true,
        );

        assert_eq!(plain, "2026-07-22T12:00:00+08:00 INFO  CORE: ready\n");
        assert!(colored.contains("\x1b[32mINFO \x1b[0m"));
    }

    #[test]
    fn timestamp_carries_local_offset_instead_of_utc_zulu() {
        let timestamp = timestamp_rfc3339_local();

        assert!(chrono::DateTime::parse_from_rfc3339(&timestamp).is_ok());
        assert!(!timestamp.ends_with('Z'));
        assert_eq!(timestamp.len(), "2026-07-22T12:00:00.000+08:00".len());
    }

    #[test]
    #[cfg(feature = "management")]
    fn default_file_logger_is_not_opened_without_reload() {
        let file = FileSink::from_config(FileLoggerConfig::default(), false).unwrap();
        assert!(!file.is_open());
    }

    #[test]
    #[cfg(feature = "management")]
    #[serial_test::serial]
    fn file_logger_ignores_rust_log_and_keeps_its_own_level() {
        let _env = EnvVarGuard::set(Some("debug"));
        let temp_dir = tempfile::tempdir().unwrap();
        let log_path = temp_dir.path().join("env-filter.log");
        let config = FileLoggerConfig {
            level: Some("info".to_owned()),
            file: Some("env-filter.log".to_owned()),
            dir: Some(temp_dir.path().to_string_lossy().into_owned()),
            ..Default::default()
        };
        let file = FileSink::from_config(config, true).unwrap();
        let logger = Logger::new(TargetFilter::off(), file);

        // `RUST_LOG=debug` must not raise the file level: the explicit level is
        // the operator's instruction and the only one the log file obeys.
        logger.emit(Level::Debug, LOG_TARGET, "env-only-marker");
        logger.emit(Level::Info, LOG_TARGET, "file-level-marker");
        logger.flush_file();

        let content = std::fs::read_to_string(log_path).unwrap();
        assert!(!content.contains("env-only-marker"));
        assert!(content.contains("file-level-marker"));
    }

    #[test]
    #[cfg(feature = "management")]
    #[serial_test::serial]
    fn reloading_file_logger_switches_levels_and_supports_off() {
        let _env = EnvVarGuard::set(Some("debug"));
        let temp_dir = tempfile::tempdir().unwrap();
        let log_path = temp_dir.path().join("reload.log");
        let config = FileLoggerConfig {
            file: Some("reload.log".to_owned()),
            dir: Some(temp_dir.path().to_string_lossy().into_owned()),
            ..Default::default()
        };
        let file = FileSink::from_config(config, true).unwrap();
        let logger = std::sync::Arc::new(Logger::new(TargetFilter::off(), file));

        assert_eq!(
            logger.active_max_level.load(Ordering::Relaxed),
            level_rank(LevelFilter::Off)
        );

        let barrier = std::sync::Arc::new(std::sync::Barrier::new(9));
        let threads = (0..8)
            .map(|thread_index| {
                let logger = logger.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    for iteration in 0..500 {
                        let level = if (thread_index + iteration) % 2 == 0 {
                            LevelFilter::Info
                        } else {
                            LevelFilter::Off
                        };
                        logger.set_file_level(level).unwrap();
                    }
                })
            })
            .collect::<Vec<_>>();
        barrier.wait();
        for thread in threads {
            thread.join().unwrap();
        }

        logger.file.assert_level_state(
            logger.console_max_level,
            logger.active_max_level.load(Ordering::Relaxed),
        );

        logger.set_file_level(LevelFilter::Debug).unwrap();
        assert_eq!(
            logger.active_max_level.load(Ordering::Relaxed),
            level_rank(LevelFilter::Debug)
        );
        assert_eq!(logger.file.max_level_rank(), level_rank(LevelFilter::Debug));
        logger.emit(Level::Debug, LOG_TARGET, "enabled-by-level");
        logger.set_file_level(LevelFilter::Info).unwrap();
        assert_eq!(
            logger.active_max_level.load(Ordering::Relaxed),
            level_rank(LevelFilter::Info)
        );
        logger.emit(Level::Debug, LOG_TARGET, "filtered-at-info");
        logger.set_file_level(LevelFilter::Off).unwrap();
        assert_eq!(
            logger.active_max_level.load(Ordering::Relaxed),
            level_rank(LevelFilter::Off)
        );
        logger.emit(Level::Error, LOG_TARGET, "disabled-despite-level");
        logger.flush_file();

        let content = std::fs::read_to_string(log_path).unwrap();
        assert!(content.contains("enabled-by-level"));
        assert!(!content.contains("filtered-at-info"));
        assert!(!content.contains("disabled-despite-level"));
        assert_eq!(logger.file_level(), LevelFilter::Off);
    }

    #[test]
    #[cfg(all(feature = "management", not(feature = "tracing")))]
    #[serial_test::serial]
    fn tracing_events_and_direct_log_records_share_the_file_sink() {
        let _env = EnvVarGuard::set(None);
        let temp_dir = tempfile::tempdir().unwrap();
        let log_path = temp_dir.path().join("shared-sink.log");
        let config = FileLoggerConfig {
            level: Some("info".to_owned()),
            file: Some("shared-sink.log".to_owned()),
            dir: Some(temp_dir.path().to_string_lossy().into_owned()),
            ..Default::default()
        };
        let file = FileSink::from_config(config, false).unwrap();
        let logger = Box::leak(Box::new(Logger::new(TargetFilter::off(), file)));
        let dispatch = tracing::Dispatch::new(tracing_backend::EventSubscriber::new(logger));

        tracing::dispatcher::with_default(&dispatch, || {
            let span = tracing::info_span!(target: LOG_TARGET, "ignored-span", peer = 7);
            let _entered = span.enter();
            tracing::info!(target: LOG_TARGET, answer = 42, "tracing-event");
        });
        log::Log::log(
            logger,
            &LogRecord::builder()
                .level(Level::Info)
                .target("dependency")
                .args(format_args!("direct-log-record"))
                .build(),
        );
        logger.flush_file();

        let content = std::fs::read_to_string(log_path).unwrap();
        assert!(content.contains("tracing-event answer=42"));
        assert!(content.contains("direct-log-record"));
        assert!(!content.contains("ignored-span"));
    }
}
