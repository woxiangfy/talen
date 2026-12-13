//! Local, on-demand query transport.
//!
//! The node serves read-only snapshots over a local IPC endpoint: a named pipe
//! on Windows, a unix socket elsewhere. Nothing is written to disk while the
//! endpoint is idle — a snapshot is collected only when a client asks for one,
//! which is why the status file is opt-in rather than the default read path.
//!
//! One request is one connection carrying one line in and one line out. That is
//! enough for `talen status` / `peers` / `routes` and keeps the server free of
//! framing state.

use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

/// How long a client waits for an answer before giving up.
///
/// A node that is alive but wedged must not turn `talen status` into a hang:
/// a monitor script cannot tell "still working" from "never coming back".
const REPLY_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a connection may stay silent before the server drops it.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Pause before retrying an endpoint that could not be re-armed.
const RETRY_DELAY: Duration = Duration::from_secs(1);

/// Turns a request line into a response line.
pub(crate) type Responder =
    Arc<dyn Fn(String) -> Pin<Box<dyn Future<Output = String> + Send>> + Send + Sync>;

/// The node is not running: nothing is listening on the endpoint.
#[derive(Debug)]
pub(crate) struct NotRunning;

impl std::fmt::Display for NotRunning {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("no node is listening on the query endpoint")
    }
}

impl std::error::Error for NotRunning {}

/// The endpoint exists, but this account is not allowed to talk to it.
///
/// A node started as `SYSTEM` — or as any other user — creates its endpoint
/// with that account's default access control, so an ordinary caller is refused
/// while the node is perfectly healthy. This is deliberately *not* folded into
/// `NotRunning`: reporting a permission problem as "the node is down" sends
/// whoever is on call looking for a dead process that is actually running.
#[derive(Debug)]
pub(crate) struct AccessDenied {
    pub(crate) path: String,
}

impl std::fmt::Display for AccessDenied {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "access to {} was denied", self.path)
    }
}

impl std::error::Error for AccessDenied {}

/// Endpoint name for `--pipe`; rejects names that would escape the namespace.
pub(crate) fn validate_name(name: &str) -> anyhow::Result<()> {
    anyhow::ensure!(!name.is_empty(), "--pipe requires a non-empty name");
    anyhow::ensure!(
        name.chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.')),
        "--pipe name may only contain letters, digits, '-', '_' and '.': {name:?}"
    );
    Ok(())
}

#[cfg(windows)]
mod platform {
    use super::*;
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions};

    /// ERROR_FILE_NOT_FOUND: no pipe with that name exists.
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    /// ERROR_ACCESS_DENIED, meaning depends on the call site: on `create` a
    /// first instance already owns the name, on `open` the caller lacks access.
    const ERROR_ACCESS_DENIED: i32 = 5;

    pub(crate) struct Listener {
        path: String,
        server: NamedPipeServer,
    }

    impl Listener {
        pub(crate) fn path(&self) -> String {
            self.path.clone()
        }
    }

    pub(crate) fn endpoint(name: &str) -> String {
        format!(r"\\.\pipe\talen-{name}")
    }

    pub(crate) async fn bind(name: &str) -> anyhow::Result<Listener> {
        let path = endpoint(name);
        // The first instance owns the name: creating a second one fails, which
        // is exactly the duplicate-node signal we want at startup.
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&path)
            .map_err(|error| match error.raw_os_error() {
                Some(ERROR_ACCESS_DENIED) => anyhow::anyhow!(
                    "another node is already serving {}; pass a different --pipe name",
                    path
                ),
                _ => anyhow::Error::new(error)
                    .context(format!("failed to create the query endpoint {path}")),
            })?;
        Ok(Listener { path, server })
    }

    pub(crate) fn spawn(listener: Listener, respond: Responder) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let Listener { path, mut server } = listener;
            let mut warned = false;
            loop {
                // Arm the next instance *before* accepting on the current one:
                // the name must always have a listening instance, otherwise a
                // client arriving in the gap is told "not running" while the
                // node is perfectly healthy.
                let next = match ServerOptions::new().create(&path) {
                    Ok(next) => {
                        warned = false;
                        next
                    }
                    Err(error) => {
                        if !warned {
                            log::error!(
                                "query endpoint {path} could not be re-armed: {error}; \
                                 retrying every {}s",
                                RETRY_DELAY.as_secs()
                            );
                            warned = true;
                        }
                        tokio::time::sleep(RETRY_DELAY).await;
                        continue;
                    }
                };
                if let Err(error) = server.connect().await {
                    // The instance we meant to serve is unusable, but the one
                    // armed above still owns the name. Recover instead of
                    // returning, which would leave a live node answering
                    // nothing at all.
                    log::warn!("query endpoint {path} accept failed: {error}; rebuilding");
                    server = next;
                    continue;
                }
                let respond = respond.clone();
                let current = server;
                tokio::spawn(async move {
                    if let Err(error) = serve_connection(current, respond).await {
                        log::debug!("query connection ended: {error:#}");
                    }
                });
                server = next;
            }
        })
    }

    pub(crate) async fn request(name: &str, line: &str) -> anyhow::Result<String> {
        let path = endpoint(name);
        let client = ClientOptions::new().open(&path).map_err(|error| {
            match error.raw_os_error() {
                Some(ERROR_FILE_NOT_FOUND) => anyhow::Error::new(NotRunning),
                // The raw OS message is localised into the console code page and
                // arrives mojibaked; report the condition instead of the string.
                Some(ERROR_ACCESS_DENIED) => {
                    anyhow::Error::new(AccessDenied { path: path.clone() })
                }
                _ => anyhow::Error::new(error)
                    .context(format!("failed to connect to the query endpoint {path}")),
            }
        })?;
        exchange(client, line).await
    }
}

#[cfg(unix)]
mod platform {
    use super::*;
    use anyhow::Context as _;
    use std::{io::ErrorKind, path::PathBuf};
    use tokio::net::{UnixListener, UnixStream};

    pub(crate) struct Listener {
        path: PathBuf,
        listener: UnixListener,
    }

    impl Listener {
        pub(crate) fn path(&self) -> String {
            self.path.display().to_string()
        }
    }

    pub(crate) fn endpoint(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("talen-{name}.sock"))
    }

    pub(crate) async fn bind(name: &str) -> anyhow::Result<Listener> {
        let path = endpoint(name);
        if path.exists() {
            // A socket file left behind by a killed process is common; only
            // remove it when nothing answers, otherwise the name is in use.
            match UnixStream::connect(&path).await {
                Ok(_) => anyhow::bail!(
                    "another node is already serving {}; pass a different --pipe name",
                    path.display()
                ),
                Err(_) => {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        let listener = UnixListener::bind(&path)
            .with_context(|| format!("failed to bind the query endpoint {}", path.display()))?;
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("failed to restrict {}", path.display()))?;
        }
        Ok(Listener { path, listener })
    }

    pub(crate) fn spawn(listener: Listener, respond: Responder) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                let (stream, _) = match listener.listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        log::warn!("query endpoint accept failed: {error}");
                        return;
                    }
                };
                let respond = respond.clone();
                tokio::spawn(async move {
                    if let Err(error) = serve_connection(stream, respond).await {
                        log::debug!("query connection ended: {error:#}");
                    }
                });
            }
        })
    }

    pub(crate) async fn request(name: &str, line: &str) -> anyhow::Result<String> {
        let path = endpoint(name);
        let client = UnixStream::connect(&path).await.map_err(|error| {
            match error.kind() {
                ErrorKind::NotFound | ErrorKind::ConnectionRefused => {
                    anyhow::Error::new(NotRunning)
                }
                // Socket mode is 0600, so a node owned by another user answers
                // with EACCES rather than "not running".
                ErrorKind::PermissionDenied => anyhow::Error::new(AccessDenied {
                    path: path.display().to_string(),
                }),
                _ => anyhow::Error::new(error).context(format!(
                    "failed to connect to the query endpoint {}",
                    path.display()
                )),
            }
        })?;
        exchange(client, line).await
    }
}

pub(crate) use platform::{Listener, bind, request, spawn};

async fn exchange<S>(stream: S, line: &str) -> anyhow::Result<String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

    let exchange = async move {
        let mut stream = stream;
        stream.write_all(line.as_bytes()).await?;
        stream.write_all(b"\n").await?;
        stream.flush().await?;

        let mut response = String::new();
        let read = BufReader::new(stream).read_line(&mut response).await?;
        anyhow::ensure!(
            read > 0,
            "the node closed the connection without a response"
        );
        Ok(response.trim_end().to_owned())
    };

    tokio::time::timeout(REPLY_TIMEOUT, exchange)
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "the node did not answer within {}s; it may be wedged (check its log)",
                REPLY_TIMEOUT.as_secs()
            )
        })?
}

async fn serve_connection<S>(stream: S, respond: Responder) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

    let (read_half, mut write_half) = tokio::io::split(stream);
    // A client that connects and says nothing would otherwise pin this task
    // forever; the accept loop would keep running but leak a task per attempt.
    let line = tokio::time::timeout(
        REQUEST_TIMEOUT,
        tokio::io::BufReader::new(read_half).lines().next_line(),
    )
    .await
    .map_err(|_| {
        anyhow::anyhow!(
            "client sent no request within {}s",
            REQUEST_TIMEOUT.as_secs()
        )
    })??;
    let Some(line) = line else {
        return Ok(());
    };
    let response = respond(line).await;
    tokio::time::timeout(REPLY_TIMEOUT, async {
        write_half.write_all(response.as_bytes()).await?;
        write_half.write_all(b"\n").await?;
        write_half.flush().await
    })
    .await
    .map_err(|_| {
        anyhow::anyhow!(
            "client did not read the response within {}s",
            REPLY_TIMEOUT.as_secs()
        )
    })??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_names_reject_separators() {
        assert!(validate_name("talen").is_ok());
        assert!(validate_name("node-a_1.2").is_ok());
        assert!(validate_name("").is_err());
        assert!(validate_name(r"..\other").is_err());
        assert!(validate_name("/tmp/x").is_err());
        assert!(validate_name("has space").is_err());
    }
}
