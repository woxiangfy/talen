//! Windows service support: SCM registration (`admin`) and the service
//! dispatcher runtime (`runtime`).

mod admin;
mod runtime;

pub(crate) use admin::{install, restart, start, status, stop, uninstall};
pub(crate) use runtime::run_as_service;

use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_HANDLE, SERVICE_AUTO_START,
    SERVICE_BOOT_START, SERVICE_CONTINUE_PENDING, SERVICE_DEMAND_START, SERVICE_DISABLED,
    SERVICE_PAUSE_PENDING, SERVICE_PAUSED, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_SYSTEM_START,
};

use crate::{Variant, service::StartType};

/// RAII wrapper: every SCM handle is closed exactly once, on all error paths.
pub(crate) struct ScHandle(pub(crate) SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        unsafe { CloseServiceHandle(self.0) };
    }
}

/// SCM service name; one service per delivery variant, so installing `full`
/// and `mini` side by side does not overwrite either definition.
pub(crate) fn service_name(variant: Variant) -> &'static str {
    variant.service_name()
}

pub(crate) fn service_display_name(variant: Variant) -> &'static str {
    match variant {
        Variant::Full => "Talen VPN Node (full)",
        Variant::Mini => "Talen VPN Node (mini)",
    }
}

pub(crate) fn service_description(variant: Variant) -> &'static str {
    match variant {
        Variant::Full => {
            "Talen single-file VPN node (full), with a loopback management page. \
             Registers this executable as a service; configuration and logs stay next to the config file."
        }
        Variant::Mini => {
            "Talen single-file VPN node (mini), headless. \
             Registers this executable as a service; configuration and logs stay next to the config file."
        }
    }
}

/// UTF-16 with a trailing NUL, as every `*W` SCM entry point expects.
pub(crate) fn to_wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn start_type_raw(start_type: StartType) -> u32 {
    match start_type {
        StartType::Auto => SERVICE_AUTO_START,
        StartType::Manual => SERVICE_DEMAND_START,
    }
}

pub(crate) fn open_scm(access: u32) -> std::io::Result<ScHandle> {
    let handle = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), access) };
    if handle.is_null() {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(ScHandle(handle))
    }
}

pub(crate) fn open_service(
    sc_manager: SC_HANDLE,
    name: &str,
    access: u32,
) -> std::io::Result<ScHandle> {
    let name = to_wide(name);
    let handle = unsafe { OpenServiceW(sc_manager, name.as_ptr(), access) };
    if handle.is_null() {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(ScHandle(handle))
    }
}

pub(crate) fn empty_status() -> SERVICE_STATUS {
    // SAFETY: all-zero is the documented "no status yet" representation and is
    // immediately overwritten by QueryServiceStatus.
    unsafe { std::mem::zeroed() }
}

pub(crate) fn state_label(state: u32) -> &'static str {
    match state {
        SERVICE_STOPPED => "stopped",
        SERVICE_START_PENDING => "start pending",
        SERVICE_STOP_PENDING => "stop pending",
        SERVICE_RUNNING => "running",
        SERVICE_CONTINUE_PENDING => "continue pending",
        SERVICE_PAUSE_PENDING => "pause pending",
        SERVICE_PAUSED => "paused",
        _ => "unknown",
    }
}

pub(crate) fn start_type_label(raw: u32) -> &'static str {
    match raw {
        SERVICE_BOOT_START => "boot",
        SERVICE_SYSTEM_START => "system",
        SERVICE_AUTO_START => "auto",
        SERVICE_DEMAND_START => "manual",
        SERVICE_DISABLED => "disabled",
        _ => "unknown",
    }
}
