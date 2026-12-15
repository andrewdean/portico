//! Real Valkey / Redis RESP2 wire-protocol adapter implementing `ValkeyBackend`.
//!
//! Supports Valkey 8 ACL authentication (`AUTH <user> <password>`), database selection
//! (`SELECT <db>`), `PING`, `GET`, `SET` (with optional `EX`), `DEL`, and atomic
//! `SET <key> <val> EX <ttl> NX` for AI Agent idempotency locks.

use std::fmt;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::Duration;

use crate::storage::ValkeyBackend;

const DEFAULT_VALKEY_PORT: u16 = 6379;
const DEFAULT_VALKEY_TIMEOUT: Duration = Duration::from_secs(3);

/// Validated Valkey / Redis connection configuration (passwords redacted in `Debug`/`Display`).
#[derive(Clone, PartialEq, Eq)]
pub struct ValkeyConfig {
    host: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    db: u32,
    timeout: Duration,
}

impl fmt::Debug for ValkeyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValkeyConfig")
            .field("endpoint", &self.redacted_url())
            .field("db", &self.db)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl ValkeyConfig {
    /// Parses `redis://[user:pass@]host[:port][/db]` or `valkey://...`.
    pub fn parse_url(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let rest = trimmed
            .strip_prefix("redis://")
            .or_else(|| trimmed.strip_prefix("valkey://"))
            .ok_or_else(|| {
                format!("invalid Valkey URL '{raw}': expected redis:// or valkey:// scheme")
            })?;

        let (auth_and_host, db_part) = match rest.find('/') {
            Some(idx) => (&rest[..idx], Some(&rest[idx + 1..])),
            None => (rest, None),
        };

        let (username, password, host_port) = match auth_and_host.rsplit_once('@') {
            Some((creds, hp)) => match creds.split_once(':') {
                Some((u, p)) => (
                    (!u.is_empty()).then(|| u.to_owned()),
                    (!p.is_empty()).then(|| p.to_owned()),
                    hp,
                ),
                None => (None, (!creds.is_empty()).then(|| creds.to_owned()), hp),
            },
            None => (None, None, auth_and_host),
        };

        let (host, port) = match host_port.rsplit_once(':') {
            Some((h, p)) => {
                let port = p
                    .parse::<u16>()
                    .map_err(|_| format!("invalid Valkey port '{p}'"))?;
                (h.to_owned(), port)
            }
            None => (host_port.to_owned(), DEFAULT_VALKEY_PORT),
        };
        if host.is_empty() {
            return Err("Valkey URL host cannot be empty".to_owned());
        }

        let db = match db_part.filter(|s| !s.is_empty()) {
            Some(s) => s
                .parse::<u32>()
                .map_err(|_| format!("invalid Valkey db index '{s}'"))?,
            None => 0,
        };

        Ok(Self {
            host,
            port,
            username,
            password,
            db,
            timeout: DEFAULT_VALKEY_TIMEOUT,
        })
    }

    /// Returns a credential-redacted URL safe for logs and `/api/kernel` telemetry.
    pub fn redacted_url(&self) -> String {
        let user_prefix = self
            .username
            .as_deref()
            .map_or_else(String::new, |u| format!("{u}:***@"));
        format!("valkey://{user_prefix}{}:{}/{}", self.host, self.port, self.db)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RespValue {
    Simple(String),
    Error(String),
    Integer(i64),
    Bulk(Option<String>),
}

/// Real Valkey / Redis RESP2 wire-protocol backend with persistent connection and auto-reconnect.
#[derive(Debug)]
pub struct RespValkeyBackend {
    config: ValkeyConfig,
    conn: Mutex<Option<TcpStream>>,
}

impl RespValkeyBackend {
    /// Creates a new `RespValkeyBackend` (connects lazily on first command or `ping()`).
    pub fn new(config: ValkeyConfig) -> Self {
        Self {
            config,
            conn: Mutex::new(None),
        }
    }

    /// Returns the redacted connection endpoint.
    pub fn redacted_url(&self) -> String {
        self.config.redacted_url()
    }

    /// Sends `PING` and verifies `PONG`.
    pub fn ping(&self) -> Result<(), String> {
        match self.execute(&["PING"])? {
            RespValue::Simple(s) if s.eq_ignore_ascii_case("PONG") => Ok(()),
            RespValue::Bulk(Some(s)) if s.eq_ignore_ascii_case("PONG") => Ok(()),
            other => Err(format!("unexpected Valkey PING reply: {other:?}")),
        }
    }

    fn connect(&self) -> Result<TcpStream, String> {
        let addr_str = format!("{}:{}", self.config.host, self.config.port);
        let sock_addr = addr_str
            .to_socket_addrs()
            .map_err(|e| format!("failed resolving Valkey '{addr_str}': {e}"))?
            .next()
            .ok_or_else(|| format!("no address resolved for Valkey '{addr_str}'"))?;

        let mut stream = TcpStream::connect_timeout(&sock_addr, self.config.timeout)
            .map_err(|e| format!("failed connecting to Valkey '{addr_str}': {e}"))?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(self.config.timeout));
        let _ = stream.set_write_timeout(Some(self.config.timeout));

        if let Some(pass) = &self.config.password {
            let reply = if let Some(user) = &self.config.username {
                send_resp_command(&mut stream, &["AUTH", user.as_str(), pass.as_str()])?
            } else {
                send_resp_command(&mut stream, &["AUTH", pass.as_str()])?
            };
            if let RespValue::Error(err) = reply {
                return Err(format!("Valkey AUTH failed: {err}"));
            }
        }

        if self.config.db != 0 {
            let db_str = self.config.db.to_string();
            let reply = send_resp_command(&mut stream, &["SELECT", db_str.as_str()])?;
            if let RespValue::Error(err) = reply {
                return Err(format!("Valkey SELECT {} failed: {err}", self.config.db));
            }
        }

        Ok(stream)
    }

    fn execute(&self, args: &[&str]) -> Result<RespValue, String> {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| "RespValkeyBackend mutex poisoned".to_owned())?;

        // Attempt on cached connection first, reconnecting once if the socket dropped.
        for attempt in 0..2 {
            if guard.is_none() {
                *guard = Some(self.connect()?);
            }
            let stream = guard.as_mut().expect("connection initialized above");
            match send_resp_command(stream, args) {
                Ok(val) => return Ok(val),
                Err(_) if attempt == 0 => {
                    *guard = None;
                }
                Err(err) => {
                    *guard = None;
                    return Err(err);
                }
            }
        }
        Err("Valkey command failed after reconnect".to_owned())
    }
}

impl ValkeyBackend for RespValkeyBackend {
    fn get(&self, full_key: &str) -> Result<Option<String>, String> {
        match self.execute(&["GET", full_key])? {
            RespValue::Bulk(val) => Ok(val),
            RespValue::Error(err) => Err(format!("Valkey GET error: {err}")),
            other => Err(format!("unexpected Valkey GET reply: {other:?}")),
        }
    }

    fn set(&self, full_key: &str, value: &str, ttl_secs: Option<u64>) -> Result<(), String> {
        let reply = if let Some(ttl) = ttl_secs {
            let ttl_str = ttl.to_string();
            self.execute(&["SET", full_key, value, "EX", ttl_str.as_str()])?
        } else {
            self.execute(&["SET", full_key, value])?
        };
        match reply {
            RespValue::Simple(s) if s == "OK" => Ok(()),
            RespValue::Error(err) => Err(format!("Valkey SET error: {err}")),
            other => Err(format!("unexpected Valkey SET reply: {other:?}")),
        }
    }

    fn del(&self, full_key: &str) -> Result<bool, String> {
        match self.execute(&["DEL", full_key])? {
            RespValue::Integer(n) => Ok(n > 0),
            RespValue::Error(err) => Err(format!("Valkey DEL error: {err}")),
            other => Err(format!("unexpected Valkey DEL reply: {other:?}")),
        }
    }

    fn set_nx_with_ttl(
        &self,
        full_key: &str,
        value: &str,
        ttl_secs: u64,
    ) -> Result<bool, String> {
        let ttl_str = ttl_secs.to_string();
        match self.execute(&["SET", full_key, value, "EX", ttl_str.as_str(), "NX"])? {
            RespValue::Simple(s) if s == "OK" => Ok(true),
            RespValue::Bulk(None) => Ok(false),
            RespValue::Error(err) => Err(format!("Valkey SET NX error: {err}")),
            other => Err(format!("unexpected Valkey SET NX reply: {other:?}")),
        }
    }
}

fn encode_resp_array(args: &[&str]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
    for arg in args {
        buf.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        buf.extend_from_slice(arg.as_bytes());
        buf.extend_from_slice(b"\r\n");
    }
    buf
}

fn send_resp_command(stream: &mut TcpStream, args: &[&str]) -> Result<RespValue, String> {
    let frame = encode_resp_array(args);
    stream
        .write_all(&frame)
        .map_err(|e| format!("failed writing RESP frame: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("failed flushing RESP frame: {e}"))?;

    let mut reader = BufReader::new(stream);
    read_resp_value(&mut reader)
}

fn read_resp_line<R: BufRead>(reader: &mut R) -> Result<String, String> {
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| format!("failed reading RESP line: {e}"))?;
    if n == 0 {
        return Err("unexpected EOF from Valkey server".to_owned());
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

fn read_resp_value<R: BufRead>(reader: &mut R) -> Result<RespValue, String> {
    let line = read_resp_line(reader)?;
    let mut chars = line.chars();
    let prefix = chars
        .next()
        .ok_or_else(|| "empty RESP frame".to_owned())?;
    let rest = chars.as_str();

    match prefix {
        '+' => Ok(RespValue::Simple(rest.to_owned())),
        '-' => Ok(RespValue::Error(rest.to_owned())),
        ':' => {
            let num = rest
                .parse::<i64>()
                .map_err(|_| format!("invalid RESP integer '{rest}'"))?;
            Ok(RespValue::Integer(num))
        }
        '$' => {
            let len = rest
                .parse::<isize>()
                .map_err(|_| format!("invalid RESP bulk length '{rest}'"))?;
            if len < 0 {
                return Ok(RespValue::Bulk(None));
            }
            let byte_len = usize::try_from(len).map_err(|_| "negative bulk len".to_owned())?;
            let mut buf = vec![0u8; byte_len + 2];
            reader
                .read_exact(&mut buf)
                .map_err(|e| format!("failed reading RESP bulk body: {e}"))?;
            buf.truncate(byte_len);
            let s = String::from_utf8(buf)
                .map_err(|e| format!("invalid UTF-8 in RESP bulk string: {e}"))?;
            Ok(RespValue::Bulk(Some(s)))
        }
        other => Err(format!("unsupported RESP prefix '{other}' in '{line}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::net::TcpListener;
    use std::thread;

    fn read_command_array<R: BufRead>(reader: &mut R) -> Option<Vec<String>> {
        let header = read_resp_line(reader).ok()?;
        let count: usize = header.strip_prefix('*')?.parse().ok()?;
        let mut args = Vec::with_capacity(count);
        for _ in 0..count {
            let len_line = read_resp_line(reader).ok()?;
            let len: usize = len_line.strip_prefix('$')?.parse().ok()?;
            let mut buf = vec![0u8; len + 2];
            reader.read_exact(&mut buf).ok()?;
            buf.truncate(len);
            args.push(String::from_utf8(buf).ok()?);
        }
        Some(args)
    }

    #[test]
    fn resp_valkey_backend_round_trips_auth_get_set_nx_and_del_over_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock valkey");
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept client");
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut kv: BTreeMap<String, String> = BTreeMap::new();
            let mut authed = false;

            while let Some(cmd) = read_command_array(&mut reader) {
                let op = cmd[0].to_ascii_uppercase();
                let resp = match op.as_str() {
                    "AUTH" => {
                        if cmd.len() == 3 && cmd[1] == "portico_kernel" && cmd[2] == "secret" {
                            authed = true;
                            "+OK\r\n".to_owned()
                        } else {
                            "-WRONGPASS invalid credentials\r\n".to_owned()
                        }
                    }
                    "PING" if authed => "+PONG\r\n".to_owned(),
                    "GET" if authed => match kv.get(&cmd[1]) {
                        Some(v) => format!("${}\r\n{v}\r\n", v.len()),
                        None => "$-1\r\n".to_owned(),
                    },
                    "SET" if authed => {
                        let nx = cmd.iter().any(|a| a.eq_ignore_ascii_case("NX"));
                        if nx && kv.contains_key(&cmd[1]) {
                            "$-1\r\n".to_owned()
                        } else {
                            kv.insert(cmd[1].clone(), cmd[2].clone());
                            "+OK\r\n".to_owned()
                        }
                    }
                    "DEL" if authed => {
                        let removed = i32::from(kv.remove(&cmd[1]).is_some());
                        format!(":{removed}\r\n")
                    }
                    _ => "-NOAUTH Authentication required\r\n".to_owned(),
                };
                if writer.write_all(resp.as_bytes()).is_err() {
                    break;
                }
            }
        });

        let cfg = ValkeyConfig::parse_url(&format!("valkey://portico_kernel:secret@127.0.0.1:{port}"))
            .expect("valid valkey url");
        assert!(!cfg.redacted_url().contains("secret"));

        let backend = RespValkeyBackend::new(cfg);
        backend.ping().expect("PING/PONG succeeds after ACL AUTH");
        assert_eq!(backend.get("portico:s:markets:k1").unwrap(), None);
        backend.set("portico:s:markets:k1", "v1", Some(60)).unwrap();
        assert_eq!(
            backend.get("portico:s:markets:k1").unwrap().as_deref(),
            Some("v1")
        );
        assert!(backend.set_nx_with_ttl("portico:s:markets:lock", "1", 30).unwrap());
        assert!(!backend.set_nx_with_ttl("portico:s:markets:lock", "2", 30).unwrap());
        assert!(backend.del("portico:s:markets:k1").unwrap());
        assert!(!backend.del("portico:s:markets:k1").unwrap());
        drop(backend);
        let _ = server.join();
    }
}
