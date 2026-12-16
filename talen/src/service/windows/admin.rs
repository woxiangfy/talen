//! Service Control Manager administration: install / uninstall / start /
//! stop / restart / status.
//!
//! Every command opens the SCM and the service through the RAII helpers in the
//! parent module, so no error path can leak a handle.

use std::path::Path;

use anyhow::{Context, Result};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST,
        ERROR_SERVICE_EXISTS,
    },
    System::Services::{
        ChangeServiceConfig2W, ChangeServiceConfigW, ControlService, CreateServiceW, DeleteService,
        QUERY_SERVICE_CONFIGW, QueryServiceConfigW, QueryServiceStatus, SC_ACTION,
        SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE,
        SERVICE_ALL_ACCESS, SERVICE_CONFIG_DESCRIPTION, SERVICE_CONFIG_FAILURE_ACTIONS,
        SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW,
        SERVICE_NO_CHANGE, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
        SERVICE_START, SERVICE_START_PENDING, SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED,
        SERVICE_WIN32_OWN_PROCESS, StartServiceW,
    },
};

use talen_native::common::entry::ResolvedLogOptions;

use crate::{Variant, cli::RunOptions, service::StartType};

use super::{
    ScHandle, empty_status, open_scm, open_service, service_description, service_display_name,
    service_name, start_type_label, start_type_raw, state_label, to_wide,
};

/// Stop/start polling: every 100 ms, at most 60 times ≈ 6 s.
const SERVICE_STATUS_POLL_INTERVAL_MS: u64 = 100;
const SERVICE_STATUS_POLL_ATTEMPTS: u32 = 60;

/// Registers the running executable as a service (or updates the existing
/// definition in place, without deleting the service).
pub(crate) fn install(
    variant: Variant,
    options: &RunOptions,
    log: &ResolvedLogOptions,
    start_type: StartType,
) -> Result<()> {
    let exe_path = std::env::current_exe().context("failed to locate the running executable")?;
    let base_dir = crate::service::install_base_dir()?;
    log::debug!("executable path: {}", exe_path.display());

    let bin_path = service_bin_path(variant, &exe_path, &base_dir, options);
    log::debug!("service binPath: {bin_path}");

    let sc_manager = open_scm_for(SC_MANAGER_CREATE_SERVICE)?;
    let spec = ServiceSpec {
        variant,
        bin_path: &bin_path,
        start_type,
    };
    let created = ensure_service_configured(sc_manager.0, &spec)?;

    let name = service_name(variant);
    if created {
        println!("service installed: {name}");
    } else {
        println!("service updated in place: {name}");
    }
    println!("start type: {}", start_type.label());
    println!("configuration: {}", options.config.display());
    println!("log directory: {}", log.dir.display());
    Ok(())
}

pub(crate) fn uninstall(variant: Variant) -> Result<()> {
    let name = service_name(variant);
    let sc_manager = open_scm_for(SC_MANAGER_CONNECT)?;
    let service = match open_service(sc_manager.0, name, SERVICE_ALL_ACCESS) {
        Ok(service) => service,
        Err(error) if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => {
            println!("service status: not installed ({name})");
            return Ok(());
        }
        Err(error) => return Err(anyhow::anyhow!("failed to open service {name}: {error}")),
    };

    // Covers RUNNING / StartPending / StopPending; an already stopped service
    // returns immediately, so there is no need to pre-check the state.
    println!("waiting for the service to stop...");
    if !unsafe { stop_and_wait_service(service.0) } {
        eprintln!(
            "[WARNING] service did not stop within {}s, deleting it anyway",
            poll_timeout_secs()
        );
    }

    if unsafe { DeleteService(service.0) } == 0 {
        let error = std::io::Error::last_os_error();
        let code = error.raw_os_error().unwrap_or(0);
        if code == ERROR_ACCESS_DENIED as i32 {
            eprintln!(
                "[INFO] access denied: run as Administrator, and make sure no process holds a handle to the service"
            );
        }
        return Err(anyhow::anyhow!(
            "failed to delete service {name}: {error} (code: {code})"
        ));
    }

    println!("service uninstalled: {name}");
    Ok(())
}

pub(crate) fn start(variant: Variant) -> Result<()> {
    let name = service_name(variant);
    let sc_manager = open_scm_for(SC_MANAGER_CONNECT)?;
    let service = open_service(sc_manager.0, name, SERVICE_START)
        .map_err(|error| anyhow::anyhow!("failed to open service {name}: {error}"))?;

    if unsafe { StartServiceW(service.0, 0, std::ptr::null()) } == 0 {
        let error = std::io::Error::last_os_error();
        // `service start` on an already running node is not a failure; scripts
        // that ensure "started" would otherwise have to tolerate code 1056.
        if error.raw_os_error() == Some(ERROR_SERVICE_ALREADY_RUNNING as i32) {
            println!("service is already running: {name}");
            return Ok(());
        }
        return Err(anyhow::anyhow!("failed to start service {name}: {error}"));
    }

    println!("service started: {name}");
    Ok(())
}

pub(crate) fn stop(variant: Variant) -> Result<()> {
    let name = service_name(variant);
    // QUERY_STATUS is required as well: stop_and_wait polls the state to know
    // when the shutdown has actually finished.
    let sc_manager = open_scm_for(SC_MANAGER_CONNECT)?;
    let service = open_service(sc_manager.0, name, SERVICE_STOP | SERVICE_QUERY_STATUS)
        .map_err(|error| anyhow::anyhow!("failed to open service {name}: {error}"))?;

    if !unsafe { stop_and_wait_service(service.0) } {
        return Err(anyhow::anyhow!(
            "failed to stop service {name}: it did not reach STOPPED within {}s",
            poll_timeout_secs()
        ));
    }

    println!("service stopped: {name}");
    Ok(())
}

pub(crate) fn restart(variant: Variant) -> Result<()> {
    let name = service_name(variant);
    match query_state(variant)? {
        None => anyhow::bail!("service is not installed ({name})"),
        // A stopped service has nothing to restart; sending STOP would make the
        // SCM answer ERROR_SERVICE_NOT_ACTIVE and look like a failed command.
        Some(SERVICE_STOPPED) => {
            println!("service is already stopped, starting it directly");
            start(variant)
        }
        Some(_) => {
            stop(variant)?;
            start(variant)?;
            println!("service restarted: {name}");
            Ok(())
        }
    }
}

pub(crate) fn status(variant: Variant) -> Result<()> {
    let name = service_name(variant);
    let sc_manager = open_scm_for(SC_MANAGER_CONNECT)?;
    let service = match open_service(
        sc_manager.0,
        name,
        SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
    ) {
        Ok(service) => service,
        Err(error) if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => {
            println!("service status: not installed ({name})");
            return Ok(());
        }
        Err(error) => {
            let hint = if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
                "; run as Administrator"
            } else {
                ""
            };
            return Err(anyhow::anyhow!(
                "failed to open service {name}: {error}{hint}"
            ));
        }
    };

    let mut status = empty_status();
    if unsafe { QueryServiceStatus(service.0, &mut status) } == 0 {
        return Err(anyhow::anyhow!(
            "failed to query service status: {}",
            std::io::Error::last_os_error()
        ));
    }

    println!("service name: {name}");
    println!("display name: {}", service_display_name(variant));
    println!("state: {}", state_label(status.dwCurrentState));
    println!("start type: {}", query_start_type(service.0)?);
    Ok(())
}

/// Command line recorded as `lpBinaryPathName`: the executable (quoted),
/// `--run-as-service`, and every node option the definition captures.
fn service_bin_path(
    variant: Variant,
    exe_path: &Path,
    base_dir: &Path,
    options: &RunOptions,
) -> String {
    render_bin_path(
        exe_path,
        &crate::service::definition_args(variant, options, base_dir),
    )
}

fn render_bin_path(exe_path: &Path, args: &[String]) -> String {
    let mut bin_path = quote_arg(&exe_path.to_string_lossy());
    push_arg(&mut bin_path, "--run-as-service");
    for arg in args {
        push_arg(&mut bin_path, arg);
    }
    bin_path
}

fn push_arg(bin_path: &mut String, arg: &str) {
    bin_path.push(' ');
    bin_path.push_str(&quote_arg(arg));
}

/// Quotes one argument per the Windows command-line rules the C runtime and
/// the SCM use: only when needed, escaping embedded quotes and the backslashes
/// in front of them.
fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|ch| ch.is_whitespace() || ch == '"') {
        return arg.to_owned();
    }

    let mut quoted = String::with_capacity(arg.len() + 2);
    quoted.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => {
                backslashes += 1;
                quoted.push('\\');
            }
            '"' => {
                // Backslashes before a quote must be doubled, then the quote
                // itself is escaped.
                for _ in 0..backslashes {
                    quoted.push('\\');
                }
                backslashes = 0;
                quoted.push('\\');
                quoted.push('"');
            }
            _ => {
                backslashes = 0;
                quoted.push(ch);
            }
        }
    }
    // Trailing backslashes would otherwise escape the closing quote.
    for _ in 0..backslashes {
        quoted.push('\\');
    }
    quoted.push('"');
    quoted
}

/// One service definition: creation and in-place update share these fields.
struct ServiceSpec<'a> {
    variant: Variant,
    /// `lpBinaryPathName`
    bin_path: &'a str,
    start_type: StartType,
}

/// Creates the service, or updates the existing one **in place**.
///
/// The old "stop → delete → recreate" path left a window with no service at all
/// whenever a step failed, and dropped every extra setting. `ChangeServiceConfig`
/// keeps the service identity and only rewrites the fields this command owns;
/// the process is restarted when it was running, because a new binary path does
/// not affect an already running process.
fn ensure_service_configured(sc_manager: SC_HANDLE, spec: &ServiceSpec<'_>) -> Result<bool> {
    let name = service_name(spec.variant);
    let name_w = to_wide(name);
    let display_w = to_wide(service_display_name(spec.variant));
    let bin_path_w = to_wide(spec.bin_path);

    let service = unsafe {
        CreateServiceW(
            sc_manager,
            name_w.as_ptr(),
            display_w.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            start_type_raw(spec.start_type),
            SERVICE_ERROR_NORMAL,
            bin_path_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };

    if !service.is_null() {
        apply_extended_config(service, spec.variant);
        drop(ScHandle(service));
        return Ok(true);
    }

    let error = std::io::Error::last_os_error();
    let code = error.raw_os_error().unwrap_or(0);
    if code != ERROR_SERVICE_EXISTS as i32 {
        return Err(anyhow::anyhow!(
            "failed to create service {name}: {error} (code: {code})"
        ));
    }

    println!("service already exists, updating it in place");
    let service = open_service(sc_manager, name, SERVICE_ALL_ACCESS)
        .map_err(|error| anyhow::anyhow!("failed to open the existing service: {error}"))?;

    let mut status = empty_status();
    if unsafe { QueryServiceStatus(service.0, &mut status) } == 0 {
        return Err(anyhow::anyhow!(
            "failed to query the existing service: {}",
            std::io::Error::last_os_error()
        ));
    }
    // StartPending also counts as "should be running": the update restarts it.
    let was_active = matches!(
        status.dwCurrentState,
        SERVICE_RUNNING | SERVICE_START_PENDING
    );

    if was_active {
        println!("service is running, stopping it to apply the new command line");
        if !unsafe { stop_and_wait_service(service.0) } {
            return Err(anyhow::anyhow!(
                "service did not stop within {}s; stop it manually and retry",
                poll_timeout_secs()
            ));
        }
    }

    let changed = unsafe {
        ChangeServiceConfigW(
            service.0,
            SERVICE_NO_CHANGE,
            start_type_raw(spec.start_type),
            SERVICE_NO_CHANGE,
            bin_path_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            // lpDisplayName: leave the existing display name untouched.
            std::ptr::null(),
        )
    };
    if changed == 0 {
        let error = std::io::Error::last_os_error();
        // The service was stopped to apply the update; a failed update must not
        // leave a previously running node down until someone notices.
        if was_active {
            eprintln!("[WARNING] update failed, restarting the service with its old command line");
            if unsafe { StartServiceW(service.0, 0, std::ptr::null()) } == 0 {
                eprintln!(
                    "[WARNING] the service did not restart either; start it manually: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
        return Err(anyhow::anyhow!(
            "failed to update the service command line: {error}"
        ));
    }

    // Independent of the process state, so it runs outside the stop/start window.
    apply_extended_config(service.0, spec.variant);

    if was_active {
        println!("restarting the service with the new command line");
        if unsafe { StartServiceW(service.0, 0, std::ptr::null()) } == 0 {
            // The definition itself is already updated; do not roll it back.
            return Err(anyhow::anyhow!(
                "command line updated, but the service did not restart (start it manually): {}",
                std::io::Error::last_os_error()
            ));
        }
    }

    Ok(false)
}

/// Description plus recovery actions. A failure here is logged but never blocks
/// the install: the service itself is already usable.
fn apply_extended_config(service: SC_HANDLE, variant: Variant) {
    if let Err(error) = set_description(service, service_description(variant)) {
        eprintln!("[WARNING] service description not applied: {error}");
    }
    if let Err(error) = set_failure_actions(service) {
        eprintln!("[WARNING] service recovery actions not applied: {error}");
    }
}

fn set_description(service: SC_HANDLE, text: &str) -> std::io::Result<()> {
    let mut text = to_wide(text);
    let info = SERVICE_DESCRIPTIONW {
        lpDescription: text.as_mut_ptr(),
    };
    let result = unsafe {
        ChangeServiceConfig2W(
            service,
            SERVICE_CONFIG_DESCRIPTION,
            &info as *const _ as *const std::ffi::c_void,
        )
    };
    if result == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn set_failure_actions(service: SC_HANDLE) -> std::io::Result<()> {
    // Restart on crash with a short backoff, and reset the failure counter after
    // a day of healthy uptime.
    let mut actions = [
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 5_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 15_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 60_000,
        },
    ];
    let info = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 86_400,
        lpRebootMsg: std::ptr::null_mut(),
        lpCommand: std::ptr::null_mut(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    let result = unsafe {
        ChangeServiceConfig2W(
            service,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            &info as *const _ as *const std::ffi::c_void,
        )
    };
    if result == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Requests STOP and polls until STOPPED (about [`poll_timeout_secs`] seconds).
///
/// StartPending keeps receiving STOP until the service accepts the control;
/// StopPending is only observed, never signalled again. A query failure returns
/// early so the caller can decide whether to continue (uninstall deletes anyway).
///
/// # Safety
/// `service` must be a valid, still open SCM service handle.
unsafe fn stop_and_wait_service(service: SC_HANDLE) -> bool {
    let mut status = empty_status();
    for _ in 0..SERVICE_STATUS_POLL_ATTEMPTS {
        if unsafe { QueryServiceStatus(service, &mut status) } == 0 {
            return false;
        }
        match status.dwCurrentState {
            SERVICE_STOPPED => return true,
            SERVICE_STOP_PENDING => {
                // The SCM is already stopping it; just wait for the final state.
            }
            _ => unsafe {
                ControlService(service, SERVICE_CONTROL_STOP, &mut status);
            },
        }
        std::thread::sleep(std::time::Duration::from_millis(
            SERVICE_STATUS_POLL_INTERVAL_MS,
        ));
    }
    // The last sleep may have landed exactly after the final transition.
    (unsafe { QueryServiceStatus(service, &mut status) }) != 0
        && status.dwCurrentState == SERVICE_STOPPED
}

fn poll_timeout_secs() -> u64 {
    SERVICE_STATUS_POLL_ATTEMPTS as u64 * SERVICE_STATUS_POLL_INTERVAL_MS / 1000
}

fn query_state(variant: Variant) -> Result<Option<u32>> {
    let sc_manager = open_scm_for(SC_MANAGER_CONNECT)?;
    let service = match open_service(sc_manager.0, service_name(variant), SERVICE_QUERY_STATUS) {
        Ok(service) => service,
        Err(error) if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => {
            return Ok(None);
        }
        Err(error) => {
            return Err(anyhow::anyhow!(
                "failed to open service {}: {error}",
                service_name(variant)
            ));
        }
    };
    let mut status = empty_status();
    if unsafe { QueryServiceStatus(service.0, &mut status) } == 0 {
        return Err(anyhow::anyhow!(
            "failed to query service status: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(Some(status.dwCurrentState))
}

fn query_start_type(service: SC_HANDLE) -> Result<&'static str> {
    let mut bytes_needed = 0u32;
    // The probe call is documented to fail with ERROR_INSUFFICIENT_BUFFER and
    // report the required size; its return value is intentionally ignored.
    unsafe { QueryServiceConfigW(service, std::ptr::null_mut(), 0, &mut bytes_needed) };
    anyhow::ensure!(
        bytes_needed > 0,
        "the service reported no configuration size"
    );

    // u64 words keep the buffer aligned for QUERY_SERVICE_CONFIGW.
    let mut buffer = vec![0u64; bytes_needed as usize / 8 + 1];
    let capacity = (buffer.len() * 8) as u32;
    let result = unsafe {
        QueryServiceConfigW(
            service,
            buffer.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW,
            capacity,
            &mut bytes_needed,
        )
    };
    anyhow::ensure!(
        result != 0,
        "failed to query the service configuration: {}",
        std::io::Error::last_os_error()
    );

    let config = unsafe { &*(buffer.as_ptr() as *const QUERY_SERVICE_CONFIGW) };
    Ok(start_type_label(config.dwStartType))
}

fn open_scm_for(access: u32) -> Result<ScHandle> {
    open_scm(access).map_err(|error| {
        let code = error.raw_os_error().unwrap_or(0);
        anyhow::anyhow!(
            "failed to open the service control manager: {error} (code: {code}); run as Administrator"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn bin_path_starts_with_the_executable_and_the_service_marker() {
        // The captured options themselves are covered by the platform-neutral
        // tests in `service::tests`; here only the SCM command line shape.
        let bin_path = render_bin_path(
            &PathBuf::from(r"C:\talen\tlm.exe"),
            &[
                "--config".to_owned(),
                r"C:\talen\config.toml".to_owned(),
                "--pipe".to_owned(),
                "node-a".to_owned(),
            ],
        );
        assert_eq!(
            bin_path,
            r"C:\talen\tlm.exe --run-as-service --config C:\talen\config.toml --pipe node-a"
        );
    }

    #[test]
    fn bin_path_quotes_the_executable_and_any_argument_with_spaces() {
        // Without the quotes the SCM splits the executable path at the space.
        let bin_path = render_bin_path(
            &PathBuf::from(r"C:\Program Files\talen\tl.exe"),
            &[
                "--config".to_owned(),
                r"C:\some dir\config.toml".to_owned(),
                "--pipe".to_owned(),
                "node-a".to_owned(),
            ],
        );
        assert_eq!(
            bin_path,
            r#""C:\Program Files\talen\tl.exe" --run-as-service --config "C:\some dir\config.toml" --pipe node-a"#
        );
    }

    #[test]
    fn quote_arg_leaves_plain_arguments_alone() {
        assert_eq!(quote_arg("C:\\talen\\tl.exe"), r"C:\talen\tl.exe");
        assert_eq!(quote_arg("node-a"), "node-a");
        // An empty argument must still be visible to the program.
        assert_eq!(quote_arg(""), r#""""#);
    }

    #[test]
    fn quote_arg_escapes_quotes_and_preceding_backslashes() {
        assert_eq!(quote_arg(r#"a b"#), r#""a b""#);
        assert_eq!(quote_arg(r#"say "hi""#), r#""say \"hi\"""#);
        // A trailing backslash must not escape the closing quote.
        assert_eq!(quote_arg(r"C:\dir with space\"), r#""C:\dir with space\\""#);
    }
}
