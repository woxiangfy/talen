use std::sync::atomic::AtomicU8;

use anyhow::Context as _;
use log::{Level, LevelFilter};
use std::sync::atomic::Ordering;

use crate::common::{
    config::FileLoggerConfig,
    tracing_rolling_appender::{FileAppenderWrapper, RollingFileAppenderBase},
};

use super::level_rank;
use super::{level_is_enabled, parse_level};

pub(super) struct FileSink {
    output: Option<FileOutput>,
    reload: bool,
}

struct FileOutput {
    appender: FileAppenderWrapper,
    max_level: AtomicU8,
    state: parking_lot::RwLock<FileState>,
}

struct FileState {
    level: LevelFilter,
}

impl FileSink {
    pub(super) fn disabled() -> Self {
        Self {
            output: None,
            reload: false,
        }
    }

    pub(super) fn from_config(config: FileLoggerConfig, reload: bool) -> anyhow::Result<Self> {
        // The file level comes from the explicit setting alone. `RUST_LOG` is a
        // console convenience; letting it reach the file sink means an operator
        // who asked for `info` gets an almost empty log file because the
        // environment happens to set `RUST_LOG=warn`, with nothing in the log
        // to explain why. For the same reason the file sink uses no target
        // prefix filters: one default level for every target.
        let level = config
            .level
            .as_deref()
            .map(parse_level)
            .transpose()
            .context("invalid file log level")?
            .unwrap_or(LevelFilter::Off);
        if level == LevelFilter::Off && !reload {
            return Ok(Self::disabled());
        }

        let dir = config.dir.as_deref().unwrap_or(".");
        let file = config.file.as_deref().unwrap_or("talen.log");
        let path = std::path::Path::new(dir).join(file);
        let file_appender = RollingFileAppenderBase::builder()
            .filename(path.to_string_lossy().into_owned())
            .condition_daily()
            .max_filecount(config.count.unwrap_or(10))
            .condition_max_file_size(config.size_mb.unwrap_or(100) * 1024 * 1024)
            .build()
            .context("failed to initialize rolling file appender")?;

        let max_level = AtomicU8::new(level_rank(level));
        Ok(Self {
            output: Some(FileOutput {
                appender: FileAppenderWrapper::new(file_appender),
                max_level,
                state: parking_lot::RwLock::new(FileState { level }),
            }),
            reload,
        })
    }

    pub(super) fn enabled(&self, _target: &str, level: Level) -> bool {
        // The file sink always uses a single default level for every target,
        // so reading `state` would only repeat the cached atomic rank check
        // below. Skipping the RwLock keeps the per-event path lock-free.
        self.output
            .as_ref()
            .is_some_and(|output| level_is_enabled(output.max_level.load(Ordering::Acquire), level))
    }

    pub(super) fn max_level_rank(&self) -> u8 {
        self.output
            .as_ref()
            .map(|output| output.max_level.load(Ordering::Relaxed))
            .unwrap_or_else(|| level_rank(LevelFilter::Off))
    }

    pub(super) fn dynamic(&self) -> bool {
        self.reload && self.output.is_some()
    }

    pub(super) fn emit_line(&self, line: &[u8], now: &chrono::DateTime<chrono::Local>) {
        if let Some(output) = &self.output {
            let _ = output.appender.write_line(line, now);
        }
    }

    pub(super) fn set_level(
        &self,
        level: LevelFilter,
        console_max_level: LevelFilter,
        active_max_level: &AtomicU8,
    ) -> anyhow::Result<()> {
        let output = self
            .output
            .as_ref()
            .filter(|_| self.reload)
            .context("logger reloader is not initialized")?;
        let file_max_level = level_rank(level);
        let active_max_filter = console_max_level.max(level);

        let mut state = output.state.write();
        *state = FileState { level };
        output.max_level.store(file_max_level, Ordering::Release);
        active_max_level.store(level_rank(active_max_filter), Ordering::Release);
        log::set_max_level(active_max_filter);
        drop(state);
        Ok(())
    }

    pub(super) fn level(&self) -> LevelFilter {
        self.output
            .as_ref()
            .map(|output| output.state.read().level)
            .unwrap_or(LevelFilter::Info)
    }

    pub(super) fn flush(&self) {
        if let Some(output) = &self.output {
            let _ = output.appender.flush();
        }
    }

    /// Bounded line write for panic paths; see
    /// [`FileAppenderWrapper::try_write_line`].
    pub(super) fn try_emit_line(&self, line: &[u8], now: &chrono::DateTime<chrono::Local>) {
        if let Some(output) = &self.output {
            let _ = output.appender.try_write_line(line, now);
        }
    }

    /// Bounded flush for panic paths; never waits indefinitely for the
    /// appender lock.
    pub(super) fn try_flush(&self) {
        if let Some(output) = &self.output {
            let _ = output.appender.try_flush();
        }
    }

    #[cfg(test)]
    pub(super) fn is_open(&self) -> bool {
        self.output.is_some()
    }

    #[cfg(test)]
    pub(super) fn assert_level_state(&self, console_max_level: u8, active_max_level: u8) {
        let output = self.output.as_ref().expect("file logger is open");
        let state = output.state.read();
        let file_max_level = level_rank(state.level);
        assert_eq!(output.max_level.load(Ordering::Relaxed), file_max_level);
        assert_eq!(active_max_level, console_max_level.max(file_max_level));
        assert_eq!(
            level_rank(log::max_level()),
            console_max_level.max(file_max_level)
        );
    }
}
