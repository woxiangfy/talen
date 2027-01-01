//! HTTP routing for the loopback management UI.
//!
//! One table maps `(method, path)` to a use case; the handler in `mod.rs`
//! performs authentication and serialization, and `service.rs` owns the
//! use-case logic.

/// Read-only endpoints.
pub(crate) enum GetRoute {
    Index,
    AppJs,
    ViewsJs,
    Status,
    Peers,
    Routes,
    Events,
    Topology,
    Trace,
    Config,
    Raw,
}

pub(crate) enum Route {
    Get(GetRoute),
    PostConfig,
    PostRaw,
    MethodNotAllowed,
    NotFound,
}

pub(crate) fn resolve(method: &str, path: &str) -> Route {
    match method {
        "GET" => match path {
            "/" | "/index.html" => Route::Get(GetRoute::Index),
            "/app.js" => Route::Get(GetRoute::AppJs),
            "/views.js" => Route::Get(GetRoute::ViewsJs),
            "/api/status" => Route::Get(GetRoute::Status),
            "/api/peers" => Route::Get(GetRoute::Peers),
            "/api/routes" => Route::Get(GetRoute::Routes),
            "/api/events" => Route::Get(GetRoute::Events),
            "/api/topology" => Route::Get(GetRoute::Topology),
            "/api/trace" => Route::Get(GetRoute::Trace),
            "/api/config" => Route::Get(GetRoute::Config),
            "/api/raw" => Route::Get(GetRoute::Raw),
            _ => Route::NotFound,
        },
        "POST" => match path {
            "/api/config" => Route::PostConfig,
            "/api/raw" => Route::PostRaw,
            _ => Route::MethodNotAllowed,
        },
        _ => Route::MethodNotAllowed,
    }
}

/// Returns the raw value of the first query parameter named `key`.
pub(crate) fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name == key).then_some(value)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_paths_resolve_by_method() {
        assert!(matches!(resolve("GET", "/"), Route::Get(GetRoute::Index)));
        assert!(matches!(
            resolve("GET", "/index.html"),
            Route::Get(GetRoute::Index)
        ));
        assert!(matches!(
            resolve("GET", "/views.js"),
            Route::Get(GetRoute::ViewsJs)
        ));
        assert!(matches!(
            resolve("GET", "/api/trace"),
            Route::Get(GetRoute::Trace)
        ));
        assert!(matches!(resolve("POST", "/api/config"), Route::PostConfig));
        assert!(matches!(resolve("POST", "/api/raw"), Route::PostRaw));
        assert!(matches!(resolve("GET", "/api/unknown"), Route::NotFound));
        assert!(matches!(
            resolve("DELETE", "/api/status"),
            Route::MethodNotAllowed
        ));
    }

    #[test]
    fn query_param_extracts_the_first_match() {
        let query = "token=ab&target=lab-b&probe=3&target=ignored";
        assert_eq!(query_param(query, "target"), Some("lab-b"));
        assert_eq!(query_param(query, "probe"), Some("3"));
        assert_eq!(query_param(query, "missing"), None);
        assert_eq!(query_param("", "target"), None);
    }
}
