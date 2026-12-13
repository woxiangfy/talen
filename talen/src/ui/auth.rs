//! Loopback request authentication for the management UI.
//!
//! A per-process token in the query string proves the caller could read the
//! restricted token file; the first successful token request also issues a
//! session cookie so later polls do not repeat the token in the URL.

use rand::RngCore as _;

pub(crate) const SESSION_COOKIE: &str = "talen_session";

pub(crate) struct Auth {
    token: String,
    session: String,
}

impl Auth {
    pub(crate) fn new() -> Self {
        Self {
            token: random_token(),
            session: random_token(),
        }
    }

    pub(crate) fn token(&self) -> &str {
        &self.token
    }

    /// Reports whether the query carries the token and whether the cookie
    /// matches this process's session.
    pub(crate) fn valid(&self, query: &str, cookie: Option<&str>) -> (bool, bool) {
        let token_ok = query
            .split('&')
            .any(|pair| pair.strip_prefix("token=") == Some(self.token.as_str()));
        let cookie_ok = cookie.is_some_and(|value| value == self.session);
        (token_ok, cookie_ok)
    }

    pub(crate) fn session_cookie(&self) -> String {
        format!(
            "{SESSION_COOKIE}={}; Path=/; HttpOnly; SameSite=Strict",
            self.session
        )
    }
}

fn random_token() -> String {
    let mut bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Extracts the session value from a `Cookie` request header.
pub(crate) fn session_from_cookie_header(value: &str) -> Option<String> {
    value.split(';').find_map(|pair| {
        let pair = pair.trim();
        let rest = pair.strip_prefix(SESSION_COOKIE)?;
        rest.strip_prefix('=').map(str::to_owned)
    })
}

/// True for host headers that resolve back to this machine's loopback
/// interface. Anything else is rejected to block DNS rebinding.
pub(crate) fn is_loopback_host(host: &str) -> bool {
    let name = if let Some(rest) = host.strip_prefix('[') {
        // Bracketed IPv6, optionally followed by `:port`.
        rest.split(']').next().unwrap_or_default()
    } else if host.parse::<std::net::Ipv6Addr>().is_ok() {
        // Bare IPv6 loopback such as `::1`.
        host
    } else {
        // `host:port` or a bare name.
        host.split(':').next().unwrap_or(host)
    };
    name.eq_ignore_ascii_case("localhost")
        || name
            .parse::<std::net::IpAddr>()
            .is_ok_and(|addr| addr.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_the_query_token_once() {
        let auth = Auth::new();
        let query = format!("token={}", auth.token());
        assert_eq!(auth.valid(&query, None), (true, false));
        assert_eq!(
            auth.valid(&format!("x=1&token={}", auth.token()), None),
            (true, false)
        );
        assert_eq!(auth.valid("token=wrong", None), (false, false));
        assert_eq!(auth.valid("", None), (false, false));
    }

    #[test]
    fn accepts_the_session_cookie() {
        let auth = Auth::new();
        // `session_cookie` is a Set-Cookie value; its first pair is the cookie
        // a browser sends back on later requests.
        let issued = auth.session_cookie();
        let pair = issued.split(';').next().unwrap();
        let header = format!("other=1; {pair}; extra=2");
        assert_eq!(
            auth.valid("", session_from_cookie_header(&header).as_deref()),
            (false, true)
        );
        assert_eq!(
            auth.valid("", session_from_cookie_header("other=1").as_deref()),
            (false, false)
        );
        assert_eq!(
            auth.valid(
                "",
                session_from_cookie_header("talen_session_extra=1").as_deref()
            ),
            (false, false)
        );
    }

    #[test]
    fn loopback_hosts_are_recognized() {
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("LOCALHOST:8080"));
        assert!(is_loopback_host("127.0.0.1:11010"));
        assert!(is_loopback_host("[::1]:11010"));
        assert!(is_loopback_host("::1"));
        assert!(!is_loopback_host("example.com"));
        assert!(!is_loopback_host("127.0.0.1.example.com:80"));
        assert!(!is_loopback_host("192.168.1.10:11010"));
        assert!(!is_loopback_host("[::ffff:127.0.0.1]:80"));
    }
}
