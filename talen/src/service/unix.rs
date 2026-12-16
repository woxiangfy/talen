//! systemd service registration and management.
//!
//! `service install` writes a unit into `/etc/systemd/system` and drives
//! it through `systemctl`, so the node starts before anyone logs in and survives
//! reboots. Installing needs root once; the unit itself only keeps
//! `CAP_NET_ADMIN` / `CAP_NET_RAW` instead of the full capability set.
//!
//! The node needs no special entry point here: `systemctl stop` sends SIGTERM,
//! which the node already treats as a graceful shutdown request.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};

use talen_native::common::entry::ResolvedLogOptions;

use crate::{Variant, cli::RunOptions, service::StartType};

/// Where systemd looks for administrator-provided units.
const UNIT_DIR: &str = "/etc/systemd/system";

pub(crate) fn install(
    variant: Variant,
    options: &RunOptions,
    log: &ResolvedLogOptions,
    start_type: StartType,
) -> Result<()> {
    let name = unit_name(variant);
    let unit_path = unit_path(variant);
    let unit = render_unit(variant, options)?;

    // Reinstalling must behave like the Windows path: keep the service identity,
    // and if it is currently running, restart it so the new definition is live.
    let created = !unit_path.exists();
    let was_active = !created && systemctl_query(&["is-active", name.as_str()]) == "active";

    if let Err(error) = std::fs::create_dir_all(UNIT_DIR) {
        return Err(permission_hint(error, Path::new(UNIT_DIR)));
    }
    write_unit(&unit_path, &unit)?;
    if created {
        println!("service installed: {name}");
    } else {
        println!("service updated in place: {name}");
    }
    println!("unit file: {}", unit_path.display());

    run_systemctl(&["daemon-reload"])?;
    match start_type {
        StartType::Auto => run_systemctl(&["enable", name.as_str()])?,
        // Registered but not enabled: `service start` still works, and a reboot
        // leaves it stopped, which is what "manual" means.
        StartType::Manual => {
            let _ = Command::new("systemctl")
                .args(["disable", name.as_str()])
                .output();
        }
    }

    if was_active {
        run_systemctl(&["restart", name.as_str()])?;
        println!("service restarted with the new definition");
    }

    println!("start type: {}", start_type.label());
    println!("configuration: {}", options.config.display());
    println!("log directory: {}", log.dir.display());
    println!("next: systemctl start {name}");
    Ok(())
}

pub(crate) fn uninstall(variant: Variant) -> Result<()> {
    let name = unit_name(variant);
    let unit_path = unit_path(variant);
    if !unit_path.exists() {
        println!("service status: not installed ({name})");
        return Ok(());
    }

    // Best effort: a unit that refuses to stop must not block its removal.
    let _ = Command::new("systemctl")
        .args(["disable", "--now", name.as_str()])
        .output();
    std::fs::remove_file(&unit_path).map_err(|error| permission_hint(error, &unit_path))?;
    run_systemctl(&["daemon-reload"])?;

    println!("service uninstalled: {name}");
    Ok(())
}

pub(crate) fn start(variant: Variant) -> Result<()> {
    let name = unit_name(variant);
    ensure_installed(variant)?;
    run_systemctl(&["start", name.as_str()])?;
    println!("service started: {name}");
    Ok(())
}

pub(crate) fn stop(variant: Variant) -> Result<()> {
    let name = unit_name(variant);
    ensure_installed(variant)?;
    // systemd reports a stop request on an already stopped unit as success.
    run_systemctl(&["stop", name.as_str()])?;
    println!("service stopped: {name}");
    Ok(())
}

pub(crate) fn restart(variant: Variant) -> Result<()> {
    let name = unit_name(variant);
    ensure_installed(variant)?;
    run_systemctl(&["restart", name.as_str()])?;
    println!("service restarted: {name}");
    Ok(())
}

pub(crate) fn status(variant: Variant) -> Result<()> {
    let name = unit_name(variant);
    let unit_path = unit_path(variant);
    if !unit_path.exists() {
        println!("service status: not installed ({name})");
        return Ok(());
    }

    let state = systemctl_query(&["is-active", name.as_str()]);
    let enabled = systemctl_query(&["is-enabled", name.as_str()]);
    println!("service name: {name}");
    println!("unit file: {}", unit_path.display());
    println!("state: {state}");
    println!(
        "start type: {}",
        if enabled == "enabled" {
            "auto"
        } else {
            "manual"
        }
    );
    Ok(())
}

fn unit_name(variant: Variant) -> String {
    // systemd unit names are lowercase by convention; the registered name is
    // still the product name, not the two-letter binary name.
    format!("{}.service", variant.service_name().to_ascii_lowercase())
}

fn unit_path(variant: Variant) -> PathBuf {
    Path::new(UNIT_DIR).join(unit_name(variant))
}

fn ensure_installed(variant: Variant) -> Result<()> {
    anyhow::ensure!(
        unit_path(variant).exists(),
        "service is not installed ({}); run `service install` first",
        unit_name(variant)
    );
    Ok(())
}

/// Renders the unit file. Every path in the definition comes from
/// [`crate::service::definition_args`], already absolute. The unit also pins the
/// executable directory as the working directory, mirroring the Windows
/// behaviour.
fn render_unit(variant: Variant, options: &RunOptions) -> Result<String> {
    let exe_path = std::env::current_exe().context("failed to locate the running executable")?;
    let exe_dir = exe_path
        .parent()
        .context("the executable path has no parent directory")?;
    let base_dir = crate::service::install_base_dir()?;

    let mut exec_start = systemd_quote(&exe_path.display().to_string());
    for arg in crate::service::definition_args(variant, options, &base_dir) {
        exec_start.push(' ');
        exec_start.push_str(&systemd_quote(&arg));
    }

    let description = match variant {
        Variant::Full => "Talen VPN node (full)",
        Variant::Mini => "Talen VPN node (mini)",
    };

    Ok(format!(
        "[Unit]
Description={description}
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
WorkingDirectory={working_dir}
ExecStart={exec_start}
Restart=on-failure
RestartSec=3
# Only the capabilities the node needs; everything else is dropped.
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
LimitNOFILE=65535
KillSignal=SIGTERM
TimeoutStopSec=30

[Install]
WantedBy=multi-user.target
",
        working_dir = systemd_quote(&exe_dir.display().to_string()),
    ))
}

fn write_unit(path: &Path, contents: &str) -> Result<()> {
    // Write next to the target and rename, so systemd never reads a half-written
    // unit (and an interrupted install leaves the previous one intact).
    let temp = path.with_extension("service.tmp");
    let mut file = std::fs::File::create(&temp)
        .map_err(|error| permission_hint(error, &temp))
        .with_context(|| format!("failed to create {}", temp.display()))?;
    file.write_all(contents.as_bytes())
        .with_context(|| format!("failed to write {}", temp.display()))?;
    file.sync_all()
        .with_context(|| format!("failed to flush {}", temp.display()))?;
    std::fs::rename(&temp, path)
        .map_err(|error| permission_hint(error, path))
        .with_context(|| format!("failed to install {}", path.display()))?;
    Ok(())
}

/// Quotes one `ExecStart` argument the way systemd parses it: whitespace splits
/// arguments, so anything unusual goes into double quotes with C-style escapes.
/// `%` is doubled because systemd expands specifiers even inside quotes.
fn systemd_quote(text: &str) -> String {
    if !text.is_empty()
        && !text
            .chars()
            .any(|ch| ch.is_whitespace() || matches!(ch, '"' | '\\' | '%'))
    {
        return text.to_owned();
    }

    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for ch in text.chars() {
        match ch {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            '%' => quoted.push_str("%%"),
            _ => quoted.push(ch),
        }
    }
    quoted.push('"');
    quoted
}

fn run_systemctl(args: &[&str]) -> Result<()> {
    let output = Command::new("systemctl")
        .args(args)
        .output()
        .with_context(|| format!("failed to run `systemctl {}`", args.join(" ")))?;
    anyhow::ensure!(
        output.status.success(),
        "`systemctl {}` failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

fn systemctl_query(args: &[&str]) -> String {
    match Command::new("systemctl").args(args).output() {
        Ok(output) => {
            let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            if text.is_empty() {
                "unknown".to_owned()
            } else {
                text
            }
        }
        Err(error) => format!("unknown ({error})"),
    }
}

/// Turns a permission failure into the actionable form: the fix is `sudo`.
fn permission_hint(error: std::io::Error, path: &Path) -> anyhow::Error {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        anyhow::anyhow!(
            "cannot write {}: service management needs root, retry with sudo",
            path.display()
        )
    } else {
        anyhow::Error::new(error).context(format!("failed to write {}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_names_follow_the_binary() {
        assert_eq!(unit_name(Variant::Full), "talen.service");
        assert_eq!(unit_name(Variant::Mini), "talen-mini.service");
    }

    #[test]
    fn quoting_keeps_plain_arguments_bare() {
        assert_eq!(
            systemd_quote("/usr/local/bin/talen"),
            "/usr/local/bin/talen"
        );
        assert_eq!(systemd_quote("node-a"), "node-a");
    }

    #[test]
    fn quoting_escapes_spaces_backslashes_and_specifiers() {
        assert_eq!(
            systemd_quote("/opt/talen dir/talen"),
            r#""/opt/talen dir/talen""#
        );
        assert_eq!(systemd_quote(r"C:\talen"), r#""C:\\talen""#);
        // A bare % would be expanded as a systemd specifier.
        assert_eq!(systemd_quote("/srv/100%/talen"), r#""/srv/100%%/talen""#);
        assert_eq!(systemd_quote(""), r#""""#);
    }
}
