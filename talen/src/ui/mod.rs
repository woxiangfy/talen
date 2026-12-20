//! Embedded management UI for the `full` variant.
//!
//! The page is served over a loopback-only HTTP listener on a random port. A
//! per-process token is written to a permission-restricted file; the first
//! authenticated request also issues a session cookie. State reads use `GET`,
//! configuration writes use `POST /api/config`, and all state is read from the
//! in-process instance manager.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::Context as _;
use talen_native::instance::factory::NativeInstanceManager;
use tokio::net::{TcpListener, TcpStream};

mod auth;
mod config;
mod http;

use auth::{Auth, is_loopback_host, session_from_cookie_header};
use config::{ConfigPatch, apply_config, read_config_view};
use http::{read_request, respond, respond_json_error};

use crate::{
    activity::EventLog,
    projection::{collect_peers, collect_routes},
    topology::collect_topology,
};

const INDEX_HTML: &str = include_str!("../../assets/index.html");
const TEXT_PLAIN: &str = "text/plain; charset=utf-8";
const JSON_UTF8: &str = "application/json; charset=utf-8";
const HTML_UTF8: &str = "text/html; charset=utf-8";

/// Startup information for the loopback UI listener.
pub struct UiHandle {
    pub addr: SocketAddr,
    pub token: String,
}

/// Binds the loopback UI and serves requests until the process exits.
pub(crate) async fn serve(
    manager: Arc<NativeInstanceManager>,
    events: Arc<EventLog>,
    bind: SocketAddr,
    config_path: PathBuf,
) -> anyhow::Result<UiHandle> {
    let auth = Arc::new(Auth::new());
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("failed to bind management UI on {bind}"))?;
    let addr = listener.local_addr()?;

    tokio::spawn({
        let auth = auth.clone();
        async move {
            loop {
                match listener.accept().await {
                    Ok((socket, _)) => {
                        let manager = manager.clone();
                        let events = events.clone();
                        let auth = auth.clone();
                        let config_path = config_path.clone();
                        tokio::spawn(async move {
                            let _ =
                                handle_connection(socket, manager, events, auth, config_path).await;
                        });
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            }
        }
    });

    Ok(UiHandle {
        addr,
        token: auth.token().to_owned(),
    })
}

/// Persists the per-process token with restricted permissions where supported.
pub fn write_token_file(path: &Path, token: &str) -> anyhow::Result<()> {
    crate::fsutil::write_atomic(path, token.as_bytes(), true)?;
    restrict_token_file(path);
    Ok(())
}

/// Applies a platform-specific owner-only ACL where the atomic write alone
/// cannot express it. Failure is logged rather than fatal: the token stays
/// usable, but its permissions may be broader than intended.
fn restrict_token_file(path: &Path) {
    #[cfg(windows)]
    if let Err(error) = crate::win_acl::restrict_to_current_user_and_system(path) {
        log::warn!("token file permissions were not restricted: {error:#}");
    }
    #[cfg(not(windows))]
    let _ = path;
}

async fn handle_connection(
    mut socket: TcpStream,
    manager: Arc<NativeInstanceManager>,
    events: Arc<EventLog>,
    auth: Arc<Auth>,
    config_path: PathBuf,
) -> anyhow::Result<()> {
    let Some(request) = read_request(&mut socket).await? else {
        return Ok(());
    };

    // Reject requests whose Host does not resolve to loopback so a web page
    // that rebinds a DNS name to 127.0.0.1 cannot drive this listener.
    if !request.header("host").is_some_and(is_loopback_host) {
        return respond(&mut socket, 403, TEXT_PLAIN, b"forbidden", None).await;
    }

    let cookie_session = request
        .header("cookie")
        .and_then(session_from_cookie_header);
    let (path, query) = request
        .target()
        .split_once('?')
        .unwrap_or((request.target(), ""));
    let (token_ok, cookie_ok) = auth.valid(query, cookie_session.as_deref());
    if !token_ok && !cookie_ok {
        return respond(&mut socket, 401, TEXT_PLAIN, b"unauthorized", None).await;
    }

    // On a valid token request, hand the browser a session cookie so later
    // polls do not need to carry the token in the URL.
    let set_cookie = token_ok.then(|| auth.session_cookie());

    if request.method() == "POST" {
        if path != "/api/config" {
            return respond(&mut socket, 405, TEXT_PLAIN, b"method not allowed", None).await;
        }
        let patch: ConfigPatch = match serde_json::from_slice(request.body()) {
            Ok(patch) => patch,
            Err(error) => {
                return respond_json_error(
                    &mut socket,
                    400,
                    &format!("invalid JSON body: {error}"),
                )
                .await;
            }
        };
        return match apply_config(&manager, &config_path, patch).await {
            Ok(()) => {
                // A save restarts the instance under a new UUID; subscribe to
                // it right away instead of waiting for the one-second tick.
                events.sync(&manager);
                respond(
                    &mut socket,
                    200,
                    JSON_UTF8,
                    br#"{"ok":true}"#,
                    set_cookie.as_deref(),
                )
                .await
            }
            Err(error) => respond_json_error(&mut socket, 400, &format!("{error:#}")).await,
        };
    }

    if request.method() != "GET" {
        return respond(&mut socket, 405, TEXT_PLAIN, b"method not allowed", None).await;
    }

    match path {
        "/" | "/index.html" => {
            respond(
                &mut socket,
                200,
                HTML_UTF8,
                INDEX_HTML.as_bytes(),
                set_cookie.as_deref(),
            )
            .await
        }
        "/api/status" => {
            let body = serde_json::to_vec(&crate::collect_status(&manager).await)?;
            respond(&mut socket, 200, JSON_UTF8, &body, set_cookie.as_deref()).await
        }
        "/api/peers" => {
            let body = serde_json::to_vec(&collect_peers(&manager).await)?;
            respond(&mut socket, 200, JSON_UTF8, &body, set_cookie.as_deref()).await
        }
        "/api/routes" => {
            let body = serde_json::to_vec(&collect_routes(&manager).await)?;
            respond(&mut socket, 200, JSON_UTF8, &body, set_cookie.as_deref()).await
        }
        "/api/config" => {
            let body = serde_json::to_vec(&read_config_view(&config_path)?)?;
            respond(&mut socket, 200, JSON_UTF8, &body, set_cookie.as_deref()).await
        }
        "/api/events" => {
            let body = serde_json::to_vec(&events.views())?;
            respond(&mut socket, 200, JSON_UTF8, &body, set_cookie.as_deref()).await
        }
        "/api/topology" => {
            let body = serde_json::to_vec(&collect_topology(&manager).await)?;
            respond(&mut socket, 200, JSON_UTF8, &body, set_cookie.as_deref()).await
        }
        _ => respond(&mut socket, 404, TEXT_PLAIN, b"not found", None).await,
    }
}
