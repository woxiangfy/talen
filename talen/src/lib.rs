//! Talen product layer.
//!
//! Both delivery variants share this crate and the same kernel feature set.
//! `full` additionally compiles the `ui` feature (embedded management page,
//! served on loopback HTTP); `mini` has no presentation layer but exposes the
//! same read-only query channel, so both can answer `status` / `peers` /
//! `routes` / `events` on demand without writing anything to disk while idle.

mod activity;
mod cli;
mod fsutil;
mod ipc;
mod projection;
mod query;
mod report;
mod run;
mod service;
mod status;
#[cfg(feature = "ui")]
mod topology;
mod trace;

#[cfg(all(windows, feature = "ui"))]
mod win_acl;

#[cfg(feature = "ui")]
pub mod ui;

pub use cli::{
    Command, LogOverrides, PIPE_ENV, QueryKind, QueryOptions, RunOptions, STATE_FILE_ENV,
    ServiceAction, ServiceCommand, ServiceInstall, TraceOptions, parse_args,
};
pub use service::StartType;
pub use status::{InstanceStatus, StatusSnapshot, collect_status};

/// Delivery variant selected by the binary entry point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variant {
    /// Built-in loopback management UI (requires the `ui` feature).
    Full,
    /// Headless node with read-only status output.
    Mini,
}

impl Variant {
    pub fn product_name(self) -> &'static str {
        match self {
            Variant::Full => "Talen (full)",
            Variant::Mini => "Talen (mini)",
        }
    }

    pub fn binary_name(self) -> &'static str {
        match self {
            Variant::Full => "tl",
            Variant::Mini => "tlm",
        }
    }

    /// Name registered with the platform service manager. Deliberately not the
    /// binary name: SCM and systemd names are machine-wide, and a two-letter
    /// name collides too easily with unrelated software.
    pub fn service_name(self) -> &'static str {
        match self {
            Variant::Full => "Talen",
            Variant::Mini => "Talen-mini",
        }
    }
}

/// Entry point shared by both binaries.
pub async fn main_with_variant(variant: Variant) -> anyhow::Result<()> {
    match parse_args(variant, std::env::args_os().skip(1))? {
        Command::Help => {
            println!("{}\n{}", variant.product_name(), cli::usage(variant));
            Ok(())
        }
        Command::Version => {
            println!("{} {}", variant.binary_name(), env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::KernelVersion => {
            println!("{}", talen_native::VERSION);
            Ok(())
        }
        Command::Query(options) => run_query(options).await,
        Command::Trace(options) => match trace::run(&options).await {
            Ok(()) => Ok(()),
            Err(error) => report_query_error(error, &options.pipe, options.json),
        },
        Command::Service(command) => service::dispatch(variant, command),
        Command::Run(options) => service::run_node(variant, options).await,
    }
}

async fn run_query(options: QueryOptions) -> anyhow::Result<()> {
    match options.kind {
        QueryKind::Status => {
            // An explicit file means "read this export", not "ask a node".
            if let Some(path) = &options.state_file {
                return report::print_status_file(path, options.json);
            }
            match query::fetch_status(&options.pipe).await {
                Ok(snapshot) => report::print_status(&snapshot, options.json),
                Err(error) => report_query_error(error, &options.pipe, options.json),
            }
        }
        QueryKind::Peers => match query::fetch_peers(&options.pipe).await {
            Ok(rows) => report::print_peers(&rows, options.json),
            Err(error) => report_query_error(error, &options.pipe, options.json),
        },
        QueryKind::Routes => match query::fetch_routes(&options.pipe).await {
            Ok(rows) => report::print_routes(&rows, options.json),
            Err(error) => report_query_error(error, &options.pipe, options.json),
        },
        QueryKind::Events => match query::fetch_events(&options.pipe).await {
            Ok(rows) => {
                let shown = rows.len().min(options.limit);
                report::print_events(&rows[..shown], options.json)
            }
            Err(error) => report_query_error(error, &options.pipe, options.json),
        },
    }
}

/// Turns "nothing is listening" into a one-line answer, and "you are not
/// allowed in" into an actionable one. Every other failure stays loud: a
/// malformed response must not look like a stopped node.
fn report_query_error(error: anyhow::Error, pipe: &str, json: bool) -> anyhow::Result<()> {
    if error.downcast_ref::<ipc::NotRunning>().is_some() {
        if json {
            println!(r#"{{"running":false,"pipe":"{pipe}"}}"#);
        } else {
            println!("not running (no node is listening on pipe {pipe:?})");
        }
        return Ok(());
    }
    if let Some(denied) = error.downcast_ref::<ipc::AccessDenied>() {
        // Exit non-zero: unlike "not running", this one is a failed command.
        if json {
            println!(r#"{{"running":null,"error":"access_denied","pipe":"{pipe}"}}"#);
        }
        return Err(anyhow::anyhow!(
            "{denied}: {} may not connect to it\n\
             the node is probably running under another account (a system service, for \
             example); retry from an elevated prompt or from the account that started the node, \
             or start it with --state-file and read the export via `status --state-file <PATH>`",
            current_account()
        ));
    }
    Err(error)
}

/// Best-effort `account DOMAIN\user` for the message above; never a decision.
fn current_account() -> String {
    match (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) {
        (Ok(domain), Ok(user)) if !domain.is_empty() && !user.is_empty() => {
            format!("account {domain}\\{user}")
        }
        _ => "the current account".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_permission_problem_is_not_reported_as_a_stopped_node() {
        let denied = anyhow::Error::new(ipc::AccessDenied {
            path: r"\\.\pipe\talen-x".to_owned(),
        });
        let text = format!("{}", report_query_error(denied, "x", false).unwrap_err());
        assert!(text.contains("may not connect"), "{text}");
        assert!(!text.contains("not running"), "{text}");
    }

    #[test]
    fn a_missing_endpoint_is_not_a_failed_command() {
        let error = anyhow::Error::new(ipc::NotRunning);
        assert!(report_query_error(error, "x", false).is_ok());
    }

    #[test]
    fn service_names_are_not_the_two_letter_binary_names() {
        assert_eq!(Variant::Full.service_name(), "Talen");
        assert_eq!(Variant::Mini.service_name(), "Talen-mini");
    }
}
