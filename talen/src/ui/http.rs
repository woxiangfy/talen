//! Minimal HTTP/1.1 reading and writing for the loopback management UI.
//!
//! The server is deliberately small: one request per connection, no chunked
//! encoding, no keep-alive. Parsing is split into pure helpers so the request
//! shape can be unit tested without a socket.

use std::time::Duration;

use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
};

const READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_REQUEST_BYTES: usize = 64 * 1024;
const HEADER_TERMINATOR: &[u8] = b"\r\n\r\n";

pub(crate) struct HttpRequest {
    head: String,
    body: Vec<u8>,
}

impl HttpRequest {
    fn request_line(&self) -> &str {
        self.head.split("\r\n").next().unwrap_or_default()
    }

    pub(crate) fn method(&self) -> &str {
        self.request_line()
            .split_whitespace()
            .next()
            .unwrap_or_default()
    }

    pub(crate) fn target(&self) -> &str {
        self.request_line()
            .split_whitespace()
            .nth(1)
            .unwrap_or_default()
    }

    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        header_value(&self.head, name)
    }

    pub(crate) fn body(&self) -> &[u8] {
        &self.body
    }
}

/// Returns the value of the first header named `name`, case-insensitively.
fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n")
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_once(':'))
        .find(|(header, _)| header.trim().eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
}

/// Splits raw bytes into request head and body using `Content-Length`.
fn build_request(data: &[u8]) -> HttpRequest {
    let Some(position) = find_subsequence(data, HEADER_TERMINATOR) else {
        return HttpRequest {
            head: String::from_utf8_lossy(data).into_owned(),
            body: Vec::new(),
        };
    };
    let head = String::from_utf8_lossy(&data[..position]).into_owned();
    let content_length = parse_content_length(&data[..position]);
    let body_start = position + HEADER_TERMINATOR.len();
    let body_end = (body_start + content_length).min(data.len());
    HttpRequest {
        head,
        body: data[body_start..body_end].to_vec(),
    }
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn parse_content_length(head: &[u8]) -> usize {
    let text = String::from_utf8_lossy(head);
    text.split("\r\n")
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse().ok())
        .unwrap_or(0)
}

/// Reads one complete request; `None` when the peer closed without sending.
pub(crate) async fn read_request(socket: &mut TcpStream) -> anyhow::Result<Option<HttpRequest>> {
    let mut data = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        let read = tokio::time::timeout(READ_TIMEOUT, socket.read(&mut chunk)).await??;
        if read == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..read]);
        if let Some(position) = find_subsequence(&data, HEADER_TERMINATOR) {
            let content_length = parse_content_length(&data[..position]);
            if data.len() >= position + HEADER_TERMINATOR.len() + content_length {
                break;
            }
        }
        if data.len() > MAX_REQUEST_BYTES {
            break;
        }
    }
    Ok((!data.is_empty()).then(|| build_request(&data)))
}

pub(crate) async fn respond(
    socket: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    set_cookie: Option<&str>,
) -> anyhow::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Error",
    };
    let cookie_header = set_cookie
        .map(|value| format!("Set-Cookie: {value}\r\n"))
        .unwrap_or_default();
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{cookie_header}Connection: close\r\n\r\n",
        body.len()
    );
    socket.write_all(head.as_bytes()).await?;
    socket.write_all(body).await?;
    socket.shutdown().await.ok();
    Ok(())
}

pub(crate) async fn respond_json_error(
    socket: &mut TcpStream,
    status: u16,
    message: &str,
) -> anyhow::Result<()> {
    let body = serde_json::json!({ "ok": false, "error": message }).to_string();
    respond(
        socket,
        status,
        "application/json; charset=utf-8",
        body.as_bytes(),
        None,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_length_is_case_insensitive() {
        let head = b"POST /api/config HTTP/1.1\r\nContent-Length: 12\r\n\r\n";
        assert_eq!(parse_content_length(head), 12);
        let head = b"POST /api/config HTTP/1.1\r\ncontent-length:12\r\n\r\n";
        assert_eq!(parse_content_length(head), 12);
        assert_eq!(parse_content_length(b"GET / HTTP/1.1\r\n"), 0);
        assert_eq!(
            parse_content_length(b"GET / HTTP/1.1\r\nContent-Length: bogus\r\n"),
            0
        );
    }

    #[test]
    fn request_splits_head_and_body() {
        let raw = b"POST /api/config?token=ab HTTP/1.1\r\n\
Host: 127.0.0.1:1234\r\nContent-Length: 7\r\n\r\n{\"a\":1}";
        let request = build_request(raw);
        assert_eq!(request.method(), "POST");
        assert_eq!(request.target(), "/api/config?token=ab");
        assert_eq!(request.header("host"), Some("127.0.0.1:1234"));
        assert_eq!(request.header("HOST"), Some("127.0.0.1:1234"));
        assert_eq!(request.header("cookie"), None);
        assert_eq!(request.body(), b"{\"a\":1}");
    }

    #[test]
    fn body_is_clipped_to_available_bytes() {
        let raw = b"POST /api/config HTTP/1.1\r\nContent-Length: 100\r\n\r\nabc";
        assert_eq!(build_request(raw).body(), b"abc");
    }

    #[test]
    fn incomplete_head_yields_no_body() {
        let request = build_request(b"GET / HTTP/1.1\r\nHost: 127.0.0.1");
        assert_eq!(request.method(), "GET");
        assert_eq!(request.target(), "/");
        // Headers present in the truncated head are still parsed; only the body
        // is absent because no terminator was seen.
        assert_eq!(request.header("host"), Some("127.0.0.1"));
        assert!(request.body().is_empty());
    }

    #[test]
    fn finds_header_terminator() {
        assert_eq!(
            find_subsequence(b"abc\r\n\r\nxyz", HEADER_TERMINATOR),
            Some(3)
        );
        assert_eq!(find_subsequence(b"abc", HEADER_TERMINATOR), None);
    }
}
