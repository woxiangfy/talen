//! Embedded management UI for the `full` variant.
//!
//! The shell (HTML/CSS), the generic renderer (`app.js`) and the view
//! descriptors (`views.js`) are embedded static assets served over a
//! loopback-only HTTP listener on a random port. A per-process token is
//! written to a permission-restricted file; the first authenticated request
//! also issues a session cookie. State reads use `GET`, configuration writes
//! use `POST`, and all state is read from the in-process instance manager.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::Context as _;
use serde::Deserialize;
use talen_native::instance::factory::NativeInstanceManager;
use tokio::net::{TcpListener, TcpStream};

mod auth;
mod config;
mod http;
mod router;
mod service;

use auth::{Auth, is_loopback_host, session_from_cookie_header};
use config::{ConfigPatch, apply_config, apply_raw_config, read_config_view, read_raw_config};
use http::{read_request, respond, respond_json_error};
use router::{GetRoute, Route, resolve};

use crate::{activity::EventLog, fsutil};

const SHELL_HTML: &str = include_str!("../../assets/shell.html");
const APP_JS: &str = include_str!("../../assets/app.js");
const VIEWS_JS: &str = include_str!("../../assets/views.js");
const TEXT_PLAIN: &str = "text/plain; charset=utf-8";
const JSON_UTF8: &str = "application/json; charset=utf-8";
const HTML_UTF8: &str = "text/html; charset=utf-8";
const JS_UTF8: &str = "text/javascript; charset=utf-8";
const MAX_PROBE_COUNT: u32 = 10;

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
    fsutil::write_atomic(path, token.as_bytes(), true)?;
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

#[derive(Deserialize)]
struct RawPatch {
    text: String,
}

async fn respond_use_case(
    socket: &mut TcpStream,
    result: anyhow::Result<Vec<u8>>,
    set_cookie: Option<&str>,
) -> anyhow::Result<()> {
    match result {
        Ok(body) => respond(socket, 200, JSON_UTF8, &body, set_cookie).await,
        Err(error) => respond_json_error(socket, 400, &format!("{error:#}")).await,
    }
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

    match resolve(request.method(), path) {
        Route::Get(route) => match route {
            GetRoute::Index => {
                respond(
                    &mut socket,
                    200,
                    HTML_UTF8,
                    SHELL_HTML.as_bytes(),
                    set_cookie.as_deref(),
                )
                .await
            }
            GetRoute::AppJs => {
                respond(
                    &mut socket,
                    200,
                    JS_UTF8,
                    APP_JS.as_bytes(),
                    set_cookie.as_deref(),
                )
                .await
            }
            GetRoute::ViewsJs => {
                respond(
                    &mut socket,
                    200,
                    JS_UTF8,
                    VIEWS_JS.as_bytes(),
                    set_cookie.as_deref(),
                )
                .await
            }
            GetRoute::Status => {
                respond_use_case(
                    &mut socket,
                    service::status(&manager).await,
                    set_cookie.as_deref(),
                )
                .await
            }
            GetRoute::Peers => {
                respond_use_case(
                    &mut socket,
                    service::peers(&manager).await,
                    set_cookie.as_deref(),
                )
                .await
            }
            GetRoute::Routes => {
                respond_use_case(
                    &mut socket,
                    service::routes(&manager).await,
                    set_cookie.as_deref(),
                )
                .await
            }
            GetRoute::Events => {
                respond_use_case(&mut socket, service::events(&events), set_cookie.as_deref()).await
            }
            GetRoute::Topology => {
                respond_use_case(
                    &mut socket,
                    service::topology(&manager).await,
                    set_cookie.as_deref(),
                )
                .await
            }
            GetRoute::Trace => {
                let target = router::query_param(query, "target")
                    .unwrap_or_default()
                    .to_owned();
                let probe_count = router::query_param(query, "probe")
                    .and_then(|value| value.parse::<u32>().ok())
                    .unwrap_or(0)
                    .min(MAX_PROBE_COUNT);
                let result = if target.is_empty() {
                    Err(anyhow::anyhow!("target query parameter is required"))
                } else {
                    service::trace_report(&manager, &target, probe_count).await
                };
                respond_use_case(&mut socket, result, set_cookie.as_deref()).await
            }
            GetRoute::Config => {
                let result = read_config_view(&config_path)
                    .and_then(|view| serde_json::to_vec(&view).map_err(Into::into));
                respond_use_case(&mut socket, result, set_cookie.as_deref()).await
            }
            GetRoute::Raw => {
                let reveal = router::query_param(query, "reveal") == Some("1");
                let result = read_raw_config(&config_path, reveal)
                    .and_then(|view| serde_json::to_vec(&view).map_err(Into::into));
                respond_use_case(&mut socket, result, set_cookie.as_deref()).await
            }
        },
        Route::PostConfig => {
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
            match apply_config(&manager, &config_path, patch).await {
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
            }
        }
        Route::PostRaw => {
            let patch: RawPatch = match serde_json::from_slice(request.body()) {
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
            match apply_raw_config(&manager, &config_path, &patch.text).await {
                Ok(()) => {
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
            }
        }
        Route::MethodNotAllowed => {
            respond(
                &mut socket,
                405,
                TEXT_PLAIN,
                b"method not allowed",
                set_cookie.as_deref(),
            )
            .await
        }
        Route::NotFound => {
            respond(
                &mut socket,
                404,
                TEXT_PLAIN,
                b"not found",
                set_cookie.as_deref(),
            )
            .await
        }
    }
}
