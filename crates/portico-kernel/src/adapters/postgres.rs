//! Real `PostgreSQL` 16 wire-protocol v3.0 adapter implementing `PgBackend`.
//!
//! Speaks native `PostgreSQL` Frontend/Backend Protocol v3.0 over `std::net::TcpStream`
//! with zero external dependencies:
//! - `StartupMessage` (`3.0`) with `AuthenticationOk`, `AuthenticationCleartextPassword`,
//!   and RFC 7677 `SCRAM-SHA-256` SASL mutual authentication (default in `postgres:16-alpine`)
//! - Atomic `BEGIN` → `SET LOCAL search_path = <slice_schema>` → Extended Query
//!   (`Parse` + `Bind` + `Execute` + `Sync` with typed `$1..$N` parameters) →
//!   atomic `INSERT INTO portico_kernel.portico_outbox (...) RETURNING id` → `COMMIT` / `ROLLBACK`
//! - `pending_outbox()` and `mark_outbox_delivered(id)` against `portico_kernel.portico_outbox`

use std::fmt;
use std::io::{BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use portico_core::{AuditDecision, AuditRecord, SliceId, TopicName};

use crate::adapters::crypto::{base64_decode, base64_encode, hmac_sha256, pbkdf2_hmac_sha256, sha256};
use crate::storage::{OutboxRecord, OutboxTarget, PendingOutboxEntry, PgBackend, SqlParam};

const DEFAULT_POSTGRES_PORT: u16 = 5432;
const DEFAULT_POSTGRES_TIMEOUT: Duration = Duration::from_secs(5);

/// Validated `PostgreSQL` connection configuration (password redacted in `Debug`).
#[derive(Clone, PartialEq, Eq)]
pub struct PgConfig {
    host: String,
    port: u16,
    user: String,
    password: String,
    database: String,
    timeout: Duration,
}

impl fmt::Debug for PgConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgConfig")
            .field("endpoint", &self.redacted_url())
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl PgConfig {
    /// Parses `postgres://user:pass@host[:port]/database` or `postgresql://...`.
    pub fn parse_url(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let rest = trimmed
            .strip_prefix("postgres://")
            .or_else(|| trimmed.strip_prefix("postgresql://"))
            .ok_or_else(|| {
                format!("invalid PostgreSQL URL '{raw}': expected postgres:// or postgresql://")
            })?;

        let without_query = rest.split('?').next().unwrap_or(rest);
        let (auth_and_host, database) = without_query
            .split_once('/')
            .ok_or_else(|| format!("missing database name in PostgreSQL URL '{raw}'"))?;
        if database.is_empty() {
            return Err("PostgreSQL database name cannot be empty".to_owned());
        }

        let (user, password, host_port) = match auth_and_host.rsplit_once('@') {
            Some((creds, hp)) => match creds.split_once(':') {
                Some((u, p)) => (u.to_owned(), p.to_owned(), hp),
                None => (creds.to_owned(), String::new(), hp),
            },
            None => ("postgres".to_owned(), String::new(), auth_and_host),
        };
        if user.is_empty() {
            return Err("PostgreSQL username cannot be empty".to_owned());
        }

        let (host, port) = match host_port.rsplit_once(':') {
            Some((h, p)) => {
                let port = p
                    .parse::<u16>()
                    .map_err(|_| format!("invalid PostgreSQL port '{p}'"))?;
                (h.to_owned(), port)
            }
            None => (host_port.to_owned(), DEFAULT_POSTGRES_PORT),
        };
        if host.is_empty() {
            return Err("PostgreSQL host cannot be empty".to_owned());
        }

        Ok(Self {
            host,
            port,
            user,
            password,
            database: database.to_owned(),
            timeout: DEFAULT_POSTGRES_TIMEOUT,
        })
    }

    /// Returns a credential-redacted URL safe for logs and `/api/kernel` telemetry.
    pub fn redacted_url(&self) -> String {
        format!(
            "postgres://{}:***@{}:{}/{}",
            self.user, self.host, self.port, self.database
        )
    }
}

/// Internal transaction handle for zero-dep `PGv3` callers within `portico-kernel`.
pub(crate) struct PgTx<'a> {
    stream: &'a mut TcpStream,
}

impl PgTx<'_> {
    pub(crate) fn query(
        &mut self,
        sql: &str,
        params: &[SqlParam],
    ) -> Result<Vec<Vec<Option<String>>>, String> {
        extended_query(self.stream, sql, params)
    }
}

/// Real `PostgreSQL` 16 wire-protocol v3.0 `PgBackend` with SCRAM-SHA-256 authentication.
#[derive(Debug)]
pub struct PostgresPgBackend {
    config: PgConfig,
    conn: Mutex<Option<TcpStream>>,
    tx_counter: AtomicU64,
}

impl PostgresPgBackend {
    /// Creates a new `PostgresPgBackend` (connects lazily on first transaction or `ping()`).
    pub fn new(config: PgConfig) -> Self {
        Self {
            config,
            conn: Mutex::new(None),
            tx_counter: AtomicU64::new(0),
        }
    }

    /// Returns the redacted connection URL.
    pub fn redacted_url(&self) -> String {
        self.config.redacted_url()
    }

    /// Verifies live database connectivity and authentication via `SELECT 1`.
    pub fn ping(&self) -> Result<(), String> {
        self.with_conn(|stream| {
            let rows = simple_query(stream, "SELECT 1")?;
            if rows.is_empty() {
                Err("PostgreSQL SELECT 1 returned no rows".to_owned())
            } else {
                Ok(())
            }
        })
    }

    /// Appends an immutable [`AuditRecord`] into `portico_kernel.audit_ledger`, returning the
    /// PostgreSQL-assigned `sequence` number.
    pub fn append_audit_record(&self, slice_id: &str, rec: &AuditRecord) -> Result<u64, String> {
        let decision = match rec.decision {
            AuditDecision::Allow => "Permit",
            AuditDecision::Deny | AuditDecision::Revoked => "Deny",
        };
        let params = vec![
            SqlParam::Str(slice_id.to_owned()),
            SqlParam::Str(rec.actor_id.clone()),
            rec.subject_id
                .clone()
                .map_or(SqlParam::Null, SqlParam::Str),
            rec.delegation_id
                .clone()
                .map_or(SqlParam::Null, SqlParam::Str),
            SqlParam::Str(rec.action.as_str().to_owned()),
            SqlParam::Str(rec.resource.clone()),
            SqlParam::Str(decision.to_owned()),
            SqlParam::Str(rec.reason.clone()),
            SqlParam::Str(rec.trace_id.clone().unwrap_or_default()),
        ];
        self.with_conn(|stream| {
            let rows = extended_query(
                stream,
                "INSERT INTO portico_kernel.audit_ledger \
                 (slice_id, actor_id, subject_id, delegation_id, action, resource, decision, reason, traceparent) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING sequence",
                &params,
            )?;
            rows.first()
                .and_then(|r| r.first())
                .and_then(Option::as_deref)
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or_else(|| "PostgreSQL audit_ledger INSERT did not return sequence".to_owned())
        })
    }

    /// Executes an atomic `BEGIN ... COMMIT` (or `ROLLBACK` on error) closure over the
    /// native `PGv3` SCRAM-SHA-256 connection.
    pub(crate) fn run_tx<T, E>(
        &self,
        f: impl FnOnce(&mut PgTx<'_>) -> Result<T, E>,
        map_pg_err: impl Fn(String) -> E,
    ) -> Result<T, E> {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| map_pg_err("PostgresPgBackend mutex poisoned".to_owned()))?;
        if guard.is_none() {
            *guard = Some(self.connect().map_err(&map_pg_err)?);
        }
        let stream = guard.as_mut().expect("connection initialized above");
        if let Err(err) = simple_query(stream, "BEGIN") {
            *guard = None;
            return Err(map_pg_err(err));
        }
        let mut tx = PgTx { stream };
        match f(&mut tx) {
            Ok(val) => {
                if let Err(err) = simple_query(stream, "COMMIT") {
                    *guard = None;
                    return Err(map_pg_err(err));
                }
                Ok(val)
            }
            Err(err) => {
                if simple_query(stream, "ROLLBACK").is_err() {
                    *guard = None;
                }
                Err(err)
            }
        }
    }

    /// Executes a simple query (including multi-statement DDL) over the `PGv3` connection.
    pub(crate) fn exec_simple(&self, sql: &str) -> Result<Vec<Vec<Option<String>>>, String> {
        self.with_conn(|stream| simple_query(stream, sql))
    }

    /// Executes a parameterized Extended Query over the `PGv3` connection.
    pub(crate) fn exec_query(
        &self,
        sql: &str,
        params: &[SqlParam],
    ) -> Result<Vec<Vec<Option<String>>>, String> {
        self.with_conn(|stream| extended_query(stream, sql, params))
    }

    fn connect(&self) -> Result<TcpStream, String> {
        let addr_str = format!("{}:{}", self.config.host, self.config.port);
        let sock_addr = addr_str
            .to_socket_addrs()
            .map_err(|e| format!("failed resolving PostgreSQL '{addr_str}': {e}"))?
            .next()
            .ok_or_else(|| format!("no address resolved for PostgreSQL '{addr_str}'"))?;

        let mut stream = TcpStream::connect_timeout(&sock_addr, self.config.timeout)
            .map_err(|e| format!("failed connecting to PostgreSQL '{addr_str}': {e}"))?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(self.config.timeout));
        let _ = stream.set_write_timeout(Some(self.config.timeout));

        pg_startup_and_auth(&mut stream, &self.config)?;
        Ok(stream)
    }

    fn with_conn<T>(&self, f: impl FnOnce(&mut TcpStream) -> Result<T, String>) -> Result<T, String> {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| "PostgresPgBackend mutex poisoned".to_owned())?;
        if guard.is_none() {
            *guard = Some(self.connect()?);
        }
        let stream = guard.as_mut().expect("connection initialized above");
        let res = f(stream);
        if res.is_err() {
            // Drop potentially wedged transaction connection so next call reconnects cleanly.
            *guard = None;
        }
        res
    }
}

impl PgBackend for PostgresPgBackend {
    fn execute_tx(
        &self,
        schema: &str,
        statements: Vec<(String, Vec<SqlParam>)>,
        outbox_entries: Vec<PendingOutboxEntry>,
    ) -> Result<(u64, Vec<OutboxRecord>), String> {
        validate_pg_ident(schema)?;

        self.with_conn(|stream| {
            let begin_sql = format!("BEGIN; SET LOCAL search_path = {schema}");
            let _ = simple_query(stream, &begin_sql)?;
            let tx_res: Result<Vec<OutboxRecord>, String> = (|| {
                for (sql, params) in &statements {
                    if params.is_empty() {
                        let _ = simple_query(stream, sql)?;
                    } else {
                        let _ = extended_query(stream, sql, params)?;
                    }
                }

                let mut records = Vec::with_capacity(outbox_entries.len());
                for entry in outbox_entries {
                    let (target_kind, target_dest, part_key, payload_json) =
                        encode_outbox_target(&entry.target);
                    let params = vec![
                        SqlParam::Str(entry.slice_id.as_str().to_owned()),
                        SqlParam::Str(entry.actor_id.clone()),
                        entry
                            .subject_id
                            .clone()
                            .map_or(SqlParam::Null, SqlParam::Str),
                        entry
                            .delegation_id
                            .clone()
                            .map_or(SqlParam::Null, SqlParam::Str),
                        SqlParam::Str(target_kind.to_owned()),
                        SqlParam::Str(target_dest),
                        SqlParam::Str(part_key),
                        SqlParam::Str(payload_json),
                    ];
                    let rows = extended_query(
                        stream,
                        "INSERT INTO portico_kernel.portico_outbox \
                         (slice_id, actor_id, subject_id, delegation_id, target_kind, target_destination, partition_key, payload_json) \
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb) RETURNING id",
                        &params,
                    )?;
                    let id = rows
                        .first()
                        .and_then(|r| r.first())
                        .and_then(Option::as_deref)
                        .and_then(|s| s.parse::<u64>().ok())
                        .ok_or_else(|| "PostgreSQL outbox INSERT did not return an id".to_owned())?;
                    records.push(OutboxRecord {
                        id,
                        slice_id: entry.slice_id,
                        actor_id: entry.actor_id,
                        subject_id: entry.subject_id,
                        delegation_id: entry.delegation_id,
                        target: entry.target,
                        delivered: false,
                    });
                }
                Ok(records)
            })();

            match tx_res {
                Ok(records) => {
                    let _ = simple_query(stream, "COMMIT")?;
                    let tx_id = self.tx_counter.fetch_add(1, Ordering::Relaxed) + 1;
                    Ok((tx_id, records))
                }
                Err(err) => {
                    let _ = simple_query(stream, "ROLLBACK");
                    Err(err)
                }
            }
        })
    }

    fn pending_outbox(&self) -> Vec<OutboxRecord> {
        self.with_conn(|stream| {
            let rows = simple_query(
                stream,
                "SELECT id, slice_id, actor_id, subject_id, delegation_id, target_kind, target_destination, partition_key, payload_json::text, delivered \
                 FROM portico_kernel.portico_outbox WHERE NOT delivered ORDER BY id ASC",
            )?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                if let Some(rec) = decode_outbox_row(&row) {
                    out.push(rec);
                }
            }
            Ok(out)
        })
        .unwrap_or_default()
    }

    fn mark_outbox_delivered(&self, id: u64) -> Result<(), String> {
        let id_i64 = i64::try_from(id).map_err(|_| format!("outbox id {id} overflows i64"))?;
        self.with_conn(|stream| {
            let _ = extended_query(
                stream,
                "UPDATE portico_kernel.portico_outbox SET delivered = TRUE, delivered_at = now() WHERE id = $1",
                &[SqlParam::Int(id_i64)],
            )?;
            Ok(())
        })
    }

    fn append_audit_record(&self, slice_id: &str, record: &portico_core::AuditRecord) -> Result<u64, String> {
        Self::append_audit_record(self, slice_id, record)
    }

    fn query_rows(
        &self,
        schema: &str,
        sql: &str,
        params: &[SqlParam],
    ) -> Result<Vec<Vec<Option<String>>>, String> {
        validate_pg_ident(schema)?;
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| "PostgresPgBackend mutex poisoned".to_owned())?;
        if guard.is_none() {
            *guard = Some(self.connect()?);
        }
        let stream = guard.as_mut().expect("connection initialized above");
        let begin_sql = format!("BEGIN READ ONLY; SET LOCAL search_path = {schema}");
        if let Err(err) = simple_query(stream, &begin_sql) {
            *guard = None;
            return Err(err);
        }
        let q_res = if params.is_empty() {
            simple_query(stream, sql)
        } else {
            extended_query(stream, sql, params)
        };
        match q_res {
            Ok(rows) => {
                if let Err(err) = simple_query(stream, "COMMIT") {
                    *guard = None;
                    return Err(err);
                }
                Ok(rows)
            }
            Err(err) => {
                // Only drop the TCP connection if ROLLBACK itself fails; keep healthy
                // connections alive to avoid SCRAM-SHA-256 PBKDF2 reconnect overhead.
                if simple_query(stream, "ROLLBACK").is_err() {
                    *guard = None;
                }
                Err(err)
            }
        }
    }
}

fn validate_pg_ident(ident: &str) -> Result<(), String> {
    if !ident.is_empty()
        && ident
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        Ok(())
    } else {
        Err(format!("invalid PostgreSQL schema identifier '{ident}'"))
    }
}

fn encode_outbox_target(target: &OutboxTarget) -> (&'static str, String, String, String) {
    match target {
        OutboxTarget::Kafka {
            topic,
            key,
            payload_json,
        } => (
            "kafka",
            topic.as_str().to_owned(),
            key.clone(),
            payload_json.clone(),
        ),
        OutboxTarget::SearchUpsert {
            entity_type,
            entity_id,
            payload_json,
        } => (
            "search_upsert",
            entity_type.clone(),
            entity_id.clone(),
            payload_json.clone(),
        ),
        OutboxTarget::SearchDelete {
            entity_type,
            entity_id,
        } => (
            "search_delete",
            entity_type.clone(),
            entity_id.clone(),
            "{}".to_owned(),
        ),
        OutboxTarget::ValkeyPubSub {
            channel,
            payload_json,
        } => (
            "valkey_pubsub",
            channel.clone(),
            String::new(),
            payload_json.clone(),
        ),
    }
}

fn decode_outbox_row(row: &[Option<String>]) -> Option<OutboxRecord> {
    if row.len() < 10 {
        return None;
    }
    let id = row[0].as_deref()?.parse::<u64>().ok()?;
    let slice_id = SliceId::parse(row[1].as_deref()?).ok()?;
    let actor_id = row[2].clone()?;
    let subject_id = row[3].clone();
    let delegation_id = row[4].clone();
    let kind = row[5].as_deref()?;
    let dest = row[6].clone().unwrap_or_default();
    let key = row[7].clone().unwrap_or_default();
    let payload = row[8].clone().unwrap_or_else(|| "{}".to_owned());
    let delivered = matches!(row[9].as_deref(), Some("t" | "true" | "1"));

    let target = match kind {
        "kafka" => OutboxTarget::Kafka {
            topic: TopicName::parse(&dest).ok()?,
            key,
            payload_json: payload,
        },
        "search_upsert" => OutboxTarget::SearchUpsert {
            entity_type: dest,
            entity_id: key,
            payload_json: payload,
        },
        "search_delete" => OutboxTarget::SearchDelete {
            entity_type: dest,
            entity_id: key,
        },
        "valkey_pubsub" => OutboxTarget::ValkeyPubSub {
            channel: dest,
            payload_json: payload,
        },
        _ => return None,
    };

    Some(OutboxRecord {
        id,
        slice_id,
        actor_id,
        subject_id,
        delegation_id,
        target,
        delivered,
    })
}

// ---------------------------------------------------------------------------
// PostgreSQL v3.0 Wire Protocol Framing & SCRAM-SHA-256 Handshake
// ---------------------------------------------------------------------------

fn push_pg_msg(out: &mut Vec<u8>, tag: Option<u8>, payload: &[u8]) -> Result<(), String> {
    let len = i32::try_from(payload.len() + 4)
        .map_err(|_| "PostgreSQL message exceeds i32 length".to_owned())?;
    if let Some(t) = tag {
        out.push(t);
    }
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

fn pg_write_msg(stream: &mut TcpStream, tag: Option<u8>, payload: &[u8]) -> Result<(), String> {
    let mut frame = Vec::with_capacity(payload.len() + 5);
    push_pg_msg(&mut frame, tag, payload)?;
    stream
        .write_all(&frame)
        .map_err(|e| format!("PostgreSQL write error: {e}"))
}

pub(crate) fn pg_read_msg<R: Read>(reader: &mut R) -> Result<(u8, Vec<u8>), String> {
    let mut hdr = [0u8; 5];
    reader
        .read_exact(&mut hdr)
        .map_err(|e| format!("PostgreSQL read header error: {e}"))?;
    let tag = hdr[0];
    let len = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
    if len < 4 {
        return Err(format!("invalid PostgreSQL frame length {len}"));
    }
    let body_len = usize::try_from(len - 4).map_err(|_| "invalid PG length".to_owned())?;
    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        reader
            .read_exact(&mut body)
            .map_err(|e| format!("PostgreSQL read body error: {e}"))?;
    }
    Ok((tag, body))
}

fn parse_pg_error(body: &[u8]) -> String {
    let mut parts = Vec::new();
    let mut i = 0;
    while i < body.len() && body[i] != 0 {
        let code = body[i];
        i += 1;
        let start = i;
        while i < body.len() && body[i] != 0 {
            i += 1;
        }
        let val = String::from_utf8_lossy(&body[start..i]);
        if matches!(code, b'S' | b'C' | b'M' | b'D') {
            parts.push(format!("{}:{val}", char::from(code)));
        }
        if i < body.len() {
            i += 1;
        }
    }
    if parts.is_empty() {
        "PostgreSQL error response".to_owned()
    } else {
        parts.join(" ")
    }
}

fn pg_startup_and_auth(stream: &mut TcpStream, cfg: &PgConfig) -> Result<(), String> {
    let mut startup = Vec::new();
    startup.extend_from_slice(&196_608u32.to_be_bytes()); // Protocol 3.0
    for (k, v) in [
        ("user", cfg.user.as_str()),
        ("database", cfg.database.as_str()),
        ("application_name", "portico-kernel"),
    ] {
        startup.extend_from_slice(k.as_bytes());
        startup.push(0);
        startup.extend_from_slice(v.as_bytes());
        startup.push(0);
    }
    startup.push(0);
    pg_write_msg(stream, None, &startup)?;
    stream
        .flush()
        .map_err(|e| format!("PostgreSQL startup flush error: {e}"))?;

    let mut scram_client_first_bare = String::new();
    let mut scram_expected_server_sig: Option<[u8; 32]> = None;

    loop {
        let (tag, body) = pg_read_msg(stream)?;
        match tag {
            b'R' => {
                if body.len() < 4 {
                    return Err("truncated Authentication frame".to_owned());
                }
                let auth_kind = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                match auth_kind {
                    0 => {} // AuthenticationOk — wait for ReadyForQuery ('Z')
                    3 => {
                        // AuthenticationCleartextPassword
                        let mut pw = cfg.password.as_bytes().to_vec();
                        pw.push(0);
                        pg_write_msg(stream, Some(b'p'), &pw)?;
                        let _ = stream.flush();
                    }
                    10 => {
                        // AuthenticationSASL: start SCRAM-SHA-256
                        let mechs = String::from_utf8_lossy(&body[4..]);
                        if !mechs.contains("SCRAM-SHA-256") {
                            return Err(format!("server did not offer SCRAM-SHA-256 (got {mechs})"));
                        }
                        let nonce = generate_scram_nonce(&cfg.user);
                        scram_client_first_bare = format!("n=,r={nonce}");
                        let client_first = format!("n,,{scram_client_first_bare}");
                        let mech = b"SCRAM-SHA-256\0";
                        let mut resp = Vec::with_capacity(mech.len() + 4 + client_first.len());
                        resp.extend_from_slice(mech);
                        let cf_len = i32::try_from(client_first.len()).unwrap_or(0);
                        resp.extend_from_slice(&cf_len.to_be_bytes());
                        resp.extend_from_slice(client_first.as_bytes());
                        pg_write_msg(stream, Some(b'p'), &resp)?;
                        let _ = stream.flush();
                    }
                    11 => {
                        // AuthenticationSASLContinue: server-first-message
                        let server_first = std::str::from_utf8(&body[4..])
                            .map_err(|_| "invalid UTF-8 in SCRAM server-first-message".to_owned())?;
                        let (client_final, server_sig) = build_scram_client_final(
                            &cfg.password,
                            &scram_client_first_bare,
                            server_first,
                        )?;
                        scram_expected_server_sig = Some(server_sig);
                        pg_write_msg(stream, Some(b'p'), client_final.as_bytes())?;
                        let _ = stream.flush();
                    }
                    12 => {
                        // AuthenticationSASLFinal: verify server signature
                        let server_final = std::str::from_utf8(&body[4..])
                            .map_err(|_| "invalid UTF-8 in SCRAM server-final-message".to_owned())?;
                        if let Some(expected) = scram_expected_server_sig {
                            let expected_b64 = base64_encode(&expected);
                            let expected_token = format!("v={expected_b64}");
                            if !server_final.split(',').any(|p| p == expected_token) {
                                return Err("SCRAM-SHA-256 server signature mismatch".to_owned());
                            }
                        }
                    }
                    other => {
                        return Err(format!("unsupported PostgreSQL auth mechanism {other}"));
                    }
                }
            }
            b'Z' => return Ok(()), // ReadyForQuery
            b'E' => return Err(parse_pg_error(&body)),
            // ParameterStatus ('S'), BackendKeyData ('K'), NoticeResponse ('N'), etc.
            _ => {}
        }
    }
}

fn generate_scram_nonce(seed: &str) -> String {
    let now = crate::json_util::now_unix_secs();
    let mut input = Vec::with_capacity(seed.len() + 16);
    input.extend_from_slice(seed.as_bytes());
    input.extend_from_slice(&now.to_be_bytes());
    input.extend_from_slice(&std::process::id().to_be_bytes());
    let digest = sha256(&input);
    base64_encode(&digest[..18])
}

pub(crate) fn build_scram_client_final(
    password: &str,
    client_first_bare: &str,
    server_first: &str,
) -> Result<(String, [u8; 32]), String> {
    let mut server_nonce = None;
    let mut salt_b64 = None;
    let mut iterations = None;

    for part in server_first.split(',') {
        if let Some(v) = part.strip_prefix("r=") {
            server_nonce = Some(v);
        } else if let Some(v) = part.strip_prefix("s=") {
            salt_b64 = Some(v);
        } else if let Some(v) = part.strip_prefix("i=") {
            iterations = v.parse::<u32>().ok();
        }
    }

    let r = server_nonce.ok_or_else(|| "SCRAM server-first missing nonce (r=)".to_owned())?;
    let s_b64 = salt_b64.ok_or_else(|| "SCRAM server-first missing salt (s=)".to_owned())?;
    let iter = iterations.ok_or_else(|| "SCRAM server-first missing iterations (i=)".to_owned())?;
    if iter == 0 {
        return Err("SCRAM iteration count cannot be zero".to_owned());
    }
    let salt = base64_decode(s_b64)?;

    let salted_pw = pbkdf2_hmac_sha256(password.as_bytes(), &salt, iter);
    let client_key = hmac_sha256(&salted_pw, b"Client Key");
    let stored_key = sha256(&client_key);
    let server_key = hmac_sha256(&salted_pw, b"Server Key");

    let client_final_without_proof = format!("c=biws,r={r}");
    let auth_msg = format!("{client_first_bare},{server_first},{client_final_without_proof}");
    let client_sig = hmac_sha256(&stored_key, auth_msg.as_bytes());
    let server_sig = hmac_sha256(&server_key, auth_msg.as_bytes());

    let mut proof = [0u8; 32];
    for i in 0..32 {
        proof[i] = client_key[i] ^ client_sig[i];
    }

    let client_final = format!("{client_final_without_proof},p={}", base64_encode(&proof));
    Ok((client_final, server_sig))
}

fn simple_query(stream: &mut TcpStream, sql: &str) -> Result<Vec<Vec<Option<String>>>, String> {
    let mut payload = sql.as_bytes().to_vec();
    payload.push(0);
    pg_write_msg(stream, Some(b'Q'), &payload)?;
    stream
        .flush()
        .map_err(|e| format!("PostgreSQL query flush error: {e}"))?;
    collect_query_rows(stream)
}

fn extended_query(
    stream: &mut TcpStream,
    sql: &str,
    params: &[SqlParam],
) -> Result<Vec<Vec<Option<String>>>, String> {
    // Coalesce Parse ('P') + Bind ('B') + Execute ('E') + Sync ('S') into a SINGLE TCP write
    // so Linux/Kubernetes TCP stacks never stall on Nagle + Delayed-ACK between frames.
    let mut wire = Vec::with_capacity(sql.len() + 64 + params.len() * 16);

    // 1. Parse ('P'): unnamed statement, SQL, 0 explicit OIDs (server infers parameter types)
    let mut parse = Vec::with_capacity(sql.len() + 4);
    parse.push(0); // unnamed statement
    parse.extend_from_slice(sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&0i16.to_be_bytes());
    push_pg_msg(&mut wire, Some(b'P'), &parse)?;

    // 2. Bind ('B'): unnamed portal -> unnamed statement, text format params & results
    let mut bind = Vec::new();
    bind.push(0); // portal
    bind.push(0); // statement
    bind.extend_from_slice(&0i16.to_be_bytes()); // param format codes (0 = all text)
    let param_count = i16::try_from(params.len())
        .map_err(|_| "too many SQL bind parameters".to_owned())?;
    bind.extend_from_slice(&param_count.to_be_bytes());
    for param in params {
        match param {
            SqlParam::Null => bind.extend_from_slice(&(-1i32).to_be_bytes()),
            SqlParam::Str(s) => write_pg_text_param(&mut bind, s)?,
            SqlParam::Int(n) => write_pg_text_param(&mut bind, &n.to_string())?,
            SqlParam::Float(f) => write_pg_text_param(&mut bind, &f.to_string())?,
            SqlParam::Bool(b) => write_pg_text_param(&mut bind, if *b { "true" } else { "false" })?,
        }
    }
    bind.extend_from_slice(&0i16.to_be_bytes()); // result format codes (0 = all text)
    push_pg_msg(&mut wire, Some(b'B'), &bind)?;

    // 3. Execute ('E'): unnamed portal, 0 = unlimited rows
    let mut exec = Vec::with_capacity(5);
    exec.push(0);
    exec.extend_from_slice(&0i32.to_be_bytes());
    push_pg_msg(&mut wire, Some(b'E'), &exec)?;

    // 4. Sync ('S')
    push_pg_msg(&mut wire, Some(b'S'), &[])?;

    stream
        .write_all(&wire)
        .map_err(|e| format!("PostgreSQL extended query write error: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("PostgreSQL extended query flush error: {e}"))?;

    collect_query_rows(stream)
}

fn write_pg_text_param(buf: &mut Vec<u8>, val: &str) -> Result<(), String> {
    let len = i32::try_from(val.len()).map_err(|_| "SQL param too large".to_owned())?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(val.as_bytes());
    Ok(())
}

fn collect_query_rows(stream: &mut TcpStream) -> Result<Vec<Vec<Option<String>>>, String> {
    let mut reader = BufReader::with_capacity(16 * 1024, stream);
    let mut rows = Vec::new();
    let mut err_msg: Option<String> = None;

    loop {
        let (tag, body) = pg_read_msg(&mut reader)?;
        match tag {
            b'D' => {
                if let Some(row) = decode_data_row(&body) {
                    rows.push(row);
                }
            }
            b'E' => {
                err_msg = Some(parse_pg_error(&body));
            }
            b'Z' => {
                return match err_msg {
                    Some(e) => Err(e),
                    None => Ok(rows),
                };
            }
            _ => {}
        }
    }
}

fn decode_data_row(body: &[u8]) -> Option<Vec<Option<String>>> {
    if body.len() < 2 {
        return None;
    }
    let cols = usize::from(u16::from_be_bytes([body[0], body[1]]));
    let mut pos = 2usize;
    let mut out = Vec::with_capacity(cols);
    for _ in 0..cols {
        if pos + 4 > body.len() {
            return None;
        }
        let len = i32::from_be_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]);
        pos += 4;
        if len < 0 {
            out.push(None);
        } else {
            let n = usize::try_from(len).ok()?;
            if pos + n > body.len() {
                return None;
            }
            out.push(Some(
                String::from_utf8_lossy(&body[pos..pos + n]).into_owned(),
            ));
            pos += n;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn send_server_msg(stream: &mut TcpStream, tag: u8, payload: &[u8]) {
        let len = i32::try_from(payload.len() + 4).unwrap();
        let mut frame = Vec::with_capacity(payload.len() + 5);
        frame.push(tag);
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(payload);
        stream.write_all(&frame).unwrap();
    }

    fn encode_data_row(cols: &[Option<&str>]) -> Vec<u8> {
        let mut body = Vec::new();
        let count = u16::try_from(cols.len()).unwrap();
        body.extend_from_slice(&count.to_be_bytes());
        for c in cols {
            match c {
                None => body.extend_from_slice(&(-1i32).to_be_bytes()),
                Some(s) => {
                    let len = i32::try_from(s.len()).unwrap();
                    body.extend_from_slice(&len.to_be_bytes());
                    body.extend_from_slice(s.as_bytes());
                }
            }
        }
        body
    }

    #[test]
    fn postgres_backend_completes_scram_sha256_auth_and_atomic_outbox_tx_over_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock pg");
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept pg client");
            // 1. Read StartupMessage (no tag byte: 4-byte length + body)
            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf).unwrap();
            let startup_len = usize::try_from(i32::from_be_bytes(len_buf) - 4).unwrap();
            let mut startup_body = vec![0u8; startup_len];
            stream.read_exact(&mut startup_body).unwrap();

            // 2. Challenge with SCRAM-SHA-256 (AuthenticationSASL = 10)
            let mut sasl = 10u32.to_be_bytes().to_vec();
            sasl.extend_from_slice(b"SCRAM-SHA-256\0\0");
            send_server_msg(&mut stream, b'R', &sasl);

            // 3. Receive SASLInitialResponse ('p')
            let (tag, body) = pg_read_msg(&mut stream).unwrap();
            assert_eq!(tag, b'p');
            let mech_end = body.iter().position(|&b| b == 0).unwrap();
            assert_eq!(&body[..mech_end], b"SCRAM-SHA-256");
            let cf_str = std::str::from_utf8(&body[mech_end + 5..]).unwrap();
            let cf_bare = cf_str.strip_prefix("n,,").unwrap();
            let client_nonce = cf_bare.strip_prefix("n=,r=").unwrap();

            // 4. Send AuthenticationSASLContinue (11)
            let salt = b"portico-mock-salt-16";
            let salt_b64 = base64_encode(salt);
            let server_nonce = format!("{client_nonce}srvnonce");
            let server_first = format!("r={server_nonce},s={salt_b64},i=4096");
            let mut cont = 11u32.to_be_bytes().to_vec();
            cont.extend_from_slice(server_first.as_bytes());
            send_server_msg(&mut stream, b'R', &cont);

            // 5. Verify client proof and reply AuthenticationSASLFinal (12) + AuthOk (0) + Ready ('Z')
            let (tag2, body2) = pg_read_msg(&mut stream).unwrap();
            assert_eq!(tag2, b'p');
            let client_final = std::str::from_utf8(&body2).unwrap();
            let (expected_cf, expected_srv_sig) =
                build_scram_client_final("pgpass", cf_bare, &server_first).unwrap();
            assert_eq!(client_final, expected_cf);

            let mut final_msg = 12u32.to_be_bytes().to_vec();
            final_msg.extend_from_slice(format!("v={}", base64_encode(&expected_srv_sig)).as_bytes());
            send_server_msg(&mut stream, b'R', &final_msg);
            send_server_msg(&mut stream, b'R', &0u32.to_be_bytes());
            send_server_msg(&mut stream, b'Z', b"I");

            // 6. Serve Simple & Extended queries (BEGIN, SET LOCAL search_path, slice INSERT, outbox INSERT, COMMIT, pending SELECT)
            let mut saw_set_path = false;
            let mut saw_outbox_insert = false;
            while let Ok((qtag, qbody)) = pg_read_msg(&mut stream) {
                match qtag {
                    b'Q' => {
                        let sql = String::from_utf8_lossy(&qbody);
                        if sql.contains("SET LOCAL search_path = slice_markets") {
                            saw_set_path = true;
                        }
                        if sql.contains("SELECT 1") {
                            send_server_msg(&mut stream, b'D', &encode_data_row(&[Some("1")]));
                        } else if sql.contains("FROM portico_kernel.portico_outbox") {
                            send_server_msg(
                                &mut stream,
                                b'D',
                                &encode_data_row(&[
                                    Some("77"),
                                    Some("markets"),
                                    Some("alice"),
                                    None,
                                    None,
                                    Some("kafka"),
                                    Some("portico.markets.trades.v1"),
                                    Some("T-1"),
                                    Some("{\"ok\":true}"),
                                    Some("f"),
                                ]),
                            );
                        }
                        send_server_msg(&mut stream, b'C', b"OK\0");
                        send_server_msg(&mut stream, b'Z', b"I");
                    }
                    b'P' => {
                        let sql = String::from_utf8_lossy(&qbody);
                        if sql.contains("INSERT INTO portico_kernel.portico_outbox") {
                            saw_outbox_insert = true;
                        }
                    }
                    b'B' | b'E' => {}
                    b'S' => {
                        if saw_outbox_insert {
                            send_server_msg(&mut stream, b'D', &encode_data_row(&[Some("77")]));
                            saw_outbox_insert = false;
                        }
                        send_server_msg(&mut stream, b'C', b"OK\0");
                        send_server_msg(&mut stream, b'Z', b"T");
                    }
                    _ => break,
                }
            }
            assert!(saw_set_path, "mock PG must observe SET LOCAL search_path");
        });

        let cfg = PgConfig::parse_url(&format!(
            "postgres://portico_kernel:pgpass@127.0.0.1:{port}/portico_portal"
        ))
        .unwrap();
        assert!(!cfg.redacted_url().contains("pgpass"));

        let backend = PostgresPgBackend::new(cfg);
        backend.ping().expect("SCRAM-SHA-256 + SELECT 1 succeeds");

        let (tx_id, outbox) = backend
            .execute_tx(
                "slice_markets",
                vec![(
                    "INSERT INTO trades (id) VALUES ($1)".to_owned(),
                    vec![SqlParam::Str("T-1".to_owned())],
                )],
                vec![PendingOutboxEntry {
                    slice_id: SliceId::parse("markets").unwrap(),
                    actor_id: "alice".to_owned(),
                    subject_id: None,
                    delegation_id: None,
                    target: OutboxTarget::Kafka {
                        topic: TopicName::parse("portico.markets.trades.v1").unwrap(),
                        key: "T-1".to_owned(),
                        payload_json: "{\"ok\":true}".to_owned(),
                    },
                }],
            )
            .expect("atomic tx + outbox commit succeeds");
        assert_eq!(tx_id, 1);
        assert_eq!(outbox.len(), 1);
        assert_eq!(outbox[0].id, 77);

        let pending = backend.pending_outbox();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, 77);
        backend.mark_outbox_delivered(77).unwrap();

        drop(backend);
        let _ = server.join();
    }
}
