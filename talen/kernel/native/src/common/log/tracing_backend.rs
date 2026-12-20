#[cfg(not(feature = "tracing"))]
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(feature = "tracing")]
use tracing::{Event, subscriber::SetGlobalDefaultError};
#[cfg(not(feature = "tracing"))]
use tracing::{
    Metadata,
    span::{Attributes, Id, Record as SpanRecord},
    subscriber::{Interest, SetGlobalDefaultError},
};
#[cfg(feature = "tracing")]
use tracing_subscriber::prelude::*;

#[cfg(not(feature = "tracing"))]
use super::tracing_level;
use super::{Logger, emit_event};

#[cfg(not(feature = "tracing"))]
pub(super) fn install(logger: &'static Logger) -> Result<(), SetGlobalDefaultError> {
    tracing::subscriber::set_global_default(EventSubscriber::new(logger))
}

#[cfg(feature = "tracing")]
pub(super) fn install(logger: &'static Logger) -> Result<(), SetGlobalDefaultError> {
    let subscriber = tracing_subscriber::registry()
        .with(console_subscriber::ConsoleLayer::builder().spawn())
        .with(EventLayer(logger));
    tracing::subscriber::set_global_default(subscriber)
}

#[cfg(feature = "tracing")]
struct EventLayer(&'static Logger);

// This layer intentionally only forwards events. It shares the dispatch with
// `ConsoleLayer`, a plain layer without per-layer filtering that registers
// `Interest::always()` for every span and event (debug/trace included, for
// tokio-console instrumentation). Adding `enabled`/`max_level_hint`/
// `register_callsite` here is a plain-layer global filter: it would either be
// ignored by the interest combiner or suppress console telemetry, and wrapping
// this layer in `with_filter` would still re-check every event because the
// console layer keeps the callsite alive. `emit_event` already applies
// `Logger::enabled`, so the only cost in this diagnostic-only build is the
// subscriber round-trip for events the logger filters out.
#[cfg(feature = "tracing")]
impl<S> tracing_subscriber::Layer<S> for EventLayer
where
    S: tracing::Subscriber,
{
    fn on_event(&self, event: &Event<'_>, _ctx: tracing_subscriber::layer::Context<'_, S>) {
        emit_event(self.0, event);
    }
}

#[cfg(not(feature = "tracing"))]
pub(super) struct EventSubscriber {
    logger: &'static Logger,
    next_span_id: AtomicUsize,
}

#[cfg(not(feature = "tracing"))]
impl EventSubscriber {
    pub(super) fn new(logger: &'static Logger) -> Self {
        Self {
            logger,
            next_span_id: AtomicUsize::new(1),
        }
    }
}

#[cfg(not(feature = "tracing"))]
impl tracing::Subscriber for EventSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.is_event()
            && self
                .logger
                .enabled(metadata.target(), tracing_level(metadata.level()))
    }

    fn new_span(&self, _attributes: &Attributes<'_>) -> Id {
        let id = self
            .next_span_id
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| {
                Some(if id == usize::MAX { 1 } else { id + 1 })
            })
            .expect("span id update always succeeds");
        Id::from_u64(id as u64)
    }

    fn record(&self, _span: &Id, _values: &SpanRecord<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        emit_event(self.logger, event);
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}

    fn register_callsite(&self, metadata: &'static Metadata<'static>) -> Interest {
        if !metadata.is_event() {
            return Interest::never();
        }
        // When neither sink can be reloaded at runtime, a callsite's enabled
        // state is fixed for the process lifetime. Caching it here lets
        // tracing skip disabled callsites (e.g. debug/trace at the default
        // info level) without an `enabled` round-trip on every event.
        if self.logger.file.dynamic() {
            return Interest::sometimes();
        }
        if self
            .logger
            .enabled(metadata.target(), tracing_level(metadata.level()))
        {
            Interest::always()
        } else {
            Interest::never()
        }
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        if self.logger.file.dynamic() {
            return Some(tracing::level_filters::LevelFilter::TRACE);
        }
        Some(match self.logger.max_level() {
            log::LevelFilter::Off => tracing::level_filters::LevelFilter::OFF,
            log::LevelFilter::Error => tracing::level_filters::LevelFilter::ERROR,
            log::LevelFilter::Warn => tracing::level_filters::LevelFilter::WARN,
            log::LevelFilter::Info => tracing::level_filters::LevelFilter::INFO,
            log::LevelFilter::Debug => tracing::level_filters::LevelFilter::DEBUG,
            log::LevelFilter::Trace => tracing::level_filters::LevelFilter::TRACE,
        })
    }

    fn clone_span(&self, id: &Id) -> Id {
        id.clone()
    }

    fn try_close(&self, _id: Id) -> bool {
        true
    }
}
