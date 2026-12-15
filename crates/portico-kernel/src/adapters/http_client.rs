//! Minimal zero-dependency HTTP/1.1 client over `std::net::TcpStream` used by
//! `QdrantSearchBackend` and `RedpandaKafkaBroker`.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Parsed `http://host:port` endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HttpEndpoint {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) base_path: String,
}

impl HttpEndpoint {
    pub(crate) fn parse(raw: &str, default_port: u16) -> Result<Self, String> {
        let trimmed = raw.trim().trim_end_matches('/');
        let rest = trimmed
            .strip_prefix("http://")
            .ok_or_else(|| format!("only http:// endpoints are supported (got '{raw}')"))?;
        if rest.is_empty() {
            return Err(format!("missing host in endpoint '{raw}'"));
        }
        let (authority, base_path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/').to_owned()),
            None => (rest, String::new()),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => {
                let parsed_port = p
                    .parse::<u16>()
                    .map_err(|_| format!("invalid port '{p}' in endpoint '{raw}'"))?;
                (h.to_owned(), parsed_port)
            }
            None => (authority.to_owned(), default_port),
        };
        if host.is_empty() {
            return Err(format!("empty host in endpoint '{raw}'"));
        }
        Ok(Self {
            host,
            port,
            base_path,
        })
    }

    pub(crate) fn host_port(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    pub(crate) fn redacted_url(&self) -> String {
        format!("http://{}:{}{}", self.host, self.port, self.base_path)
    }
}

/// Parsed HTTP/1.1 response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SimpleHttpResponse {
    pub(crate) status: u16,
    pub(crate) body: String,
}

/// Executes a single HTTP/1.1 request with `Connection: close` and strict socket timeouts.
pub(crate) fn send_http1(
    endpoint: &HttpEndpoint,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
    timeout: Duration,
) -> Result<SimpleHttpResponse, String> {
    let addr_str = endpoint.host_port();
    let sock_addr = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("failed resolving '{addr_str}': {e}"))?
        .next()
        .ok_or_else(|| format!("no socket address resolved for '{addr_str}'"))?;

    let mut stream = TcpStream::connect_timeout(&sock_addr, timeout)
        .map_err(|e| format!("failed connecting to '{addr_str}': {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let req_path = if path.starts_with('/') {
        format!("{}{}", endpoint.base_path, path)
    } else {
        format!("{}/{}", endpoint.base_path, path)
    };
    let body_bytes = body.map_or(&[][..], str::as_bytes);

    let mut buf = format!(
        "{method} {req_path} HTTP/1.1\r\nHost: {addr_str}\r\nConnection: close\r\n"
    );
    for (k, v) in headers {
        let _ = write!(buf, "{k}: {v}\r\n");
    }
    if body.is_some() || matches!(method, "POST" | "PUT" | "PATCH") {
        let _ = write!(buf, "Content-Length: {}\r\n", body_bytes.len());
    }
    buf.push_str("\r\n");

    let mut wire = buf.into_bytes();
    wire.extend_from_slice(body_bytes);
    stream
        .write_all(&wire)
        .map_err(|e| format!("failed writing HTTP request to '{addr_str}': {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("failed flushing HTTP request to '{addr_str}': {e}"))?;

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("failed reading HTTP response from '{addr_str}': {e}"))?;

    parse_http1(&raw)
}

fn parse_http1(raw: &[u8]) -> Result<SimpleHttpResponse, String> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP/1.1 response: missing header terminator".to_owned())?;
    let header_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|e| format!("invalid UTF-8 in HTTP response headers: {e}"))?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "empty HTTP status line".to_owned())?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("missing status code in '{status_line}'"))?
        .parse()
        .map_err(|_| format!("invalid status code in '{status_line}'"))?;

    let is_chunked = lines.any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });

    let body_raw = &raw[header_end + 4..];
    let body_bytes = if is_chunked {
        decode_chunked(body_raw)?
    } else {
        body_raw.to_vec()
    };
    let body = String::from_utf8_lossy(&body_bytes).into_owned();
    Ok(SimpleHttpResponse { status, body })
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while let Some(crlf) = data.windows(2).position(|w| w == b"\r\n") {
        let size_str = std::str::from_utf8(&data[..crlf])
            .map_err(|_| "invalid chunk size header".to_owned())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_str, 16)
            .map_err(|_| format!("invalid hex chunk size '{size_str}'"))?;
        data = &data[crlf + 2..];
        if chunk_len == 0 {
            break;
        }
        if data.len() < chunk_len {
            return Err("truncated HTTP chunked body".to_owned());
        }
        out.extend_from_slice(&data[..chunk_len]);
        data = &data[chunk_len..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    Ok(out)
}
