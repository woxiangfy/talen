//! Service-shaped runtime: `windows-service` dispatcher, SCM status reporting
//! and the bridge to the node's graceful shutdown.

use std::ffi::OsString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{Context, Result};
use tokio::sync::oneshot;
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
    service_dispatcher,
};

use crate::{Variant, cli::RunOptions};

use super::service_name;

/// How long the SCM should wait for startup before calling the service hung.
const START_WAIT_HINT_SECS: u64 = 30;
/// How long the SCM should wait for the shutdown path to finish.
const STOP_WAIT_HINT_SECS: u64 = 30;
/// Interval between StopPending checkpoints. The SCM kills a service that keeps
/// it waiting without a fresh checkpoint, taking the node's cleanup with it.
const STOP_REPORT_INTERVAL_MS: u64 = 2_000;
/// Poll granularity for the stop flag, so a fast shutdown does not wait a full
/// reporting interval before the final state is reported.
const STOP_FLAG_POLL_MS: u64 = 50;

static SERVICE_RUN: OnceLock<(Variant, RunOptions)> = OnceLock::new();
static STATUS_HANDLE: OnceLock<ServiceStatusHandle> = OnceLock::new();
static SHUTDOWN_TX: Mutex<Option<oneshot::Sender<()>>> = Mutex::new(None);
static STOP_REPORTER: Mutex<Option<StopProgressReporter>> = Mutex::new(None);

define_windows_service!(ffi_service_main, service_main);

/// Hands the process to the SCM dispatcher. Blocks until the service stops.
pub(crate) fn run_as_service(variant: Variant, options: RunOptions) -> Result<()> {
    SERVICE_RUN
        .set((variant, options))
        .map_err(|_| anyhow::anyhow!("the service runtime was already initialised"))?;
    service_dispatcher::start(service_name(variant), ffi_service_main)
        .context("failed to start the service dispatcher")?;
    Ok(())
}

fn service_main(_arguments: Vec<OsString>) {
    // The final "service stopped"/"service failed" lines are written after
    // `run::run_until` has returned (and flushed), so the service entry point
    // holds its own guard.
    let _flush_log = talen_native::common::log::FlushLogOnDrop;
    if let Err(error) = run_service() {
        // In session 0 stderr goes nowhere; the rolling log written by the node
        // (and the SCM event log entry) is the record of a failed start.
        log::error!("service stopped with an error: {error:#}");
    }
}

fn run_service() -> Result<()> {
    let (variant, options) = SERVICE_RUN
        .get()
        .cloned()
        .context("the service runtime was not initialised")?;

    let status_handle = service_control_handler::register(service_name(variant), handle_control)
        .context("failed to register the service control handler")?;
    let _ = STATUS_HANDLE.set(status_handle);

    // Checkpoint 1: the control handler is live, startup begins. The node then
    // reports Running through `on_started`, only once it is actually serving.
    report_start_pending(&status_handle, 1)?;

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    // Recover from a poisoned lock: the shutdown channel must always be set,
    // otherwise a stop request has no way to reach the node.
    *SHUTDOWN_TX
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(shutdown_tx);

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => {
            report_stopped_with_error(&status_handle);
            return Err(anyhow::Error::new(error).context("failed to create the Tokio runtime"));
        }
    };

    let running_handle = status_handle;
    let result = runtime.block_on(crate::run::run_until(
        variant,
        options,
        move || {
            if let Err(error) = running_handle.set_service_status(running_status()) {
                log::warn!("failed to report the running state to the service manager: {error}");
            }
        },
        async move {
            let _ = shutdown_rx.await;
            Ok(())
        },
    ));

    // Stop the checkpointer before the final state: reporting Stopped and then
    // StopPending out of order makes the SCM treat the service as hung.
    if let Some(mut reporter) = take_stop_reporter() {
        reporter.finish();
    }

    match result {
        Ok(()) => {
            status_handle
                .set_service_status(stopped_status(ServiceExitCode::Win32(0)))
                .context("failed to report the stopped state to the service manager")?;
            log::info!("service stopped");
            Ok(())
        }
        Err(error) => {
            log::error!("service failed: {error:#}");
            report_stopped_with_error(&status_handle);
            Err(error)
        }
    }
}

fn handle_control(control: ServiceControl) -> ServiceControlHandlerResult {
    match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            log::info!(
                "received the {} control",
                if control == ServiceControl::Stop {
                    "stop"
                } else {
                    "shutdown"
                }
            );
            start_stop_reporter();
            // Take the sender: a second Stop must not re-trigger the shutdown.
            let mut sender = SHUTDOWN_TX
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(sender) = sender.take() {
                let _ = sender.send(());
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    }
}

fn start_stop_reporter() {
    let Some(handle) = STATUS_HANDLE.get().copied() else {
        return;
    };
    let mut slot = STOP_REPORTER
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if slot.is_none() {
        *slot = Some(StopProgressReporter::start(handle));
    }
}

fn take_stop_reporter() -> Option<StopProgressReporter> {
    STOP_REPORTER
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
}

fn report_start_pending(status_handle: &ServiceStatusHandle, checkpoint: u32) -> Result<()> {
    status_handle
        .set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::StartPending,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint,
            wait_hint: std::time::Duration::from_secs(START_WAIT_HINT_SECS),
            process_id: None,
        })
        .context("failed to report the start-pending state to the service manager")?;
    Ok(())
}

/// Reports Stopped with a non-zero exit code, so the SCM and the event viewer
/// show "failed to start" instead of a process that merely vanished.
fn report_stopped_with_error(status_handle: &ServiceStatusHandle) {
    let _ = status_handle.set_service_status(stopped_status(ServiceExitCode::Win32(
        windows_sys::Win32::Foundation::ERROR_EXCEPTION_IN_SERVICE,
    )));
}

fn running_status() -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: std::time::Duration::default(),
        process_id: None,
    }
}

fn stopped_status(exit_code: ServiceExitCode) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code,
        checkpoint: 0,
        wait_hint: std::time::Duration::default(),
        process_id: None,
    }
}

/// `checkpoint` must be non-zero: zero means "no checkpoint", and the SCM reads
/// a zero or decreasing value as a hung service.
fn stop_pending_status(checkpoint: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StopPending,
        // STOP has already been received; SHUTDOWN stays accepted because the
        // machine may be shutting down while the node cleans up.
        controls_accepted: ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint,
        wait_hint: std::time::Duration::from_secs(STOP_WAIT_HINT_SECS),
        process_id: None,
    }
}

/// Increments the checkpoint, skipping 0 (reserved for "no checkpoint").
fn next_checkpoint(current: u32) -> u32 {
    current.wrapping_add(1).max(1)
}

/// Background StopPending reporter.
///
/// The SCM waits one `wait_hint` after the stop control and then kills the
/// process if no fresh checkpoint arrives; node cleanup would lose its last
/// moments. A dedicated thread keeps the shutdown path itself linear.
struct StopProgressReporter {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl StopProgressReporter {
    fn start(status_handle: ServiceStatusHandle) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            let mut checkpoint = 0u32;
            loop {
                checkpoint = next_checkpoint(checkpoint);
                let _ = status_handle.set_service_status(stop_pending_status(checkpoint));
                let mut waited = 0u64;
                while waited < STOP_REPORT_INTERVAL_MS {
                    if stop_flag.load(Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(STOP_FLAG_POLL_MS));
                    waited += STOP_FLAG_POLL_MS;
                }
            }
        });
        Self {
            stop,
            handle: Some(handle),
        }
    }

    /// Stops reporting and waits for the thread (idempotent).
    fn finish(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for StopProgressReporter {
    fn drop(&mut self) {
        self.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_handler_semantics() {
        // Stop: signal the shutdown and take the sender with it.
        let (tx, mut rx) = oneshot::channel();
        *SHUTDOWN_TX
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(tx);
        assert!(matches!(
            handle_control(ServiceControl::Stop),
            ServiceControlHandlerResult::NoError
        ));
        assert!(rx.try_recv().is_ok(), "Stop must signal the node");

        // A second Stop must neither panic nor signal again.
        assert!(matches!(
            handle_control(ServiceControl::Stop),
            ServiceControlHandlerResult::NoError
        ));

        assert!(matches!(
            handle_control(ServiceControl::Interrogate),
            ServiceControlHandlerResult::NoError
        ));
        assert!(matches!(
            handle_control(ServiceControl::Pause),
            ServiceControlHandlerResult::NotImplemented
        ));

        // Shutdown (machine going down) must reach the same graceful path.
        let (tx, mut rx) = oneshot::channel();
        *SHUTDOWN_TX
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(tx);
        assert!(matches!(
            handle_control(ServiceControl::Shutdown),
            ServiceControlHandlerResult::NoError
        ));
        assert!(rx.try_recv().is_ok(), "Shutdown must signal the node");
    }

    #[test]
    fn stop_pending_carries_an_increasing_non_zero_checkpoint() {
        let first = stop_pending_status(next_checkpoint(0));
        assert_eq!(first.current_state, ServiceState::StopPending);
        assert_eq!(first.checkpoint, 1, "the first checkpoint must be 1");
        assert_eq!(
            first.wait_hint,
            std::time::Duration::from_secs(STOP_WAIT_HINT_SECS)
        );
        assert!(!first.controls_accepted.contains(ServiceControlAccept::STOP));
        assert!(
            first
                .controls_accepted
                .contains(ServiceControlAccept::SHUTDOWN)
        );

        let mut checkpoint = 1u32;
        for expected in 2..=5 {
            checkpoint = next_checkpoint(checkpoint);
            assert_eq!(checkpoint, expected);
        }
        // 0 means "no checkpoint"; wraparound must skip it.
        assert_eq!(next_checkpoint(0), 1);
        assert_eq!(next_checkpoint(u32::MAX), 1);
    }
}
