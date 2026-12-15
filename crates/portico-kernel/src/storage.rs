//! Slice-scoped storage capabilities: `ScopedPg` (schema-isolated `PostgreSQL` +
//! atomic Transactional Outbox) and `ScopedValkey` (prefix-isolated Valkey/Redis +
//! AI Agent idempotency + `PureContentAddressed` memo cache).
//!
//! Both `ScopedPg` and `ScopedValkey` expose only crate-private constructors
//! (`for_slice`), following Scott Wlaschin's capability-handle pattern so vertical
//! slices can only ever operate inside their own namespace.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, RwLock};

use portico_core::{
    AuditDecision, AuditLedger, AuditRecord, AuditSink, AuthorizedGrant, CapError, RevocationStore,
    SliceId, TopicName,
};

use crate::json_util::now_unix_secs;

// ---------------------------------------------------------------------------
// Domain ADTs & Errors
// ---------------------------------------------------------------------------

/// Typed `PostgreSQL` bind parameter ADT.
#[derive(Debug, Clone, PartialEq)]
pub enum SqlParam {
    /// UTF-8 text parameter.
    Str(String),
    /// 64-bit signed integer parameter.
    Int(i64),
    /// 64-bit floating-point parameter.
    Float(f64),
    /// Boolean parameter.
    Bool(bool),
    /// SQL `NULL` parameter.
    Null,
}

/// Destination for an atomic Transactional Outbox entry written alongside slice SQL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboxTarget {
    /// Publish a durable event to Kafka via the kernel outbox relay.
    Kafka {
        /// Slice-owned Kafka topic (`portico.<slice>.*` or `portico.search.<slice>.*`).
        topic: TopicName,
        /// Partition key.
        key: String,
        /// JSON event payload.
        payload_json: String,
    },
    /// Upsert a document into the portal-wide Qdrant hybrid search index.
    SearchUpsert {
        /// Indexed entity type (e.g. `access_request`).
        entity_type: String,
        /// Unique entity identifier.
        entity_id: String,
        /// Serialized searchable document JSON.
        payload_json: String,
    },
    /// Remove a document from the portal-wide Qdrant hybrid search index.
    SearchDelete {
        /// Indexed entity type.
        entity_type: String,
        /// Entity identifier to remove.
        entity_id: String,
    },
    /// Publish a live UI notification over Valkey Pub/Sub (`/sse/portal`).
    ValkeyPubSub {
        /// Logical Pub/Sub channel name.
        channel: String,
        /// JSON notification payload.
        payload_json: String,
    },
}

/// Persisted outbox record queued inside `portico_kernel.portico_outbox`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxRecord {
    /// Monotonically assigned outbox sequence ID.
    pub id: u64,
    /// Owning vertical slice identifier.
    pub slice_id: SliceId,
    /// Immediate actor ID from the executing `AuthorizedGrant`.
    pub actor_id: String,
    /// Delegating human subject ID, if present.
    pub subject_id: Option<String>,
    /// OBO delegation ID, if present.
    pub delegation_id: Option<String>,
    /// Target infrastructure destination.
    pub target: OutboxTarget,
    /// Whether the kernel relay has marked this outbox record as delivered.
    pub delivered: bool,
}

/// Uncommitted outbox payload passed from `ScopedPg` to a `PgBackend`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingOutboxEntry {
    /// Owning vertical slice identifier.
    pub slice_id: SliceId,
    /// Immediate actor ID.
    pub actor_id: String,
    /// Optional human subject ID.
    pub subject_id: Option<String>,
    /// Optional OBO delegation ID.
    pub delegation_id: Option<String>,
    /// Target destination.
    pub target: OutboxTarget,
}

/// Receipt returned when `ScopedPg::tx_with_outbox` commits atomically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxReceipt {
    /// Backend transaction identifier.
    pub tx_id: u64,
    /// Slice that executed the transaction.
    pub slice_id: SliceId,
    /// Number of SQL statements executed in the transaction.
    pub statements_executed: usize,
    /// Assigned IDs of all atomically appended `OutboxRecord`s.
    pub outbox_record_ids: Vec<u64>,
    /// Sequence number of the recorded immutable `AuditRecord`.
    pub audit_sequence: u64,
}

/// Outcome of an atomic AI Agent idempotency check-and-set operation in Valkey.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdempotencyStatus {
    /// Key was absent (or expired) and has now been atomically acquired for the TTL window.
    Acquired,
    /// Key was already active inside the TTL window; caller should suppress duplicate execution.
    Duplicate,
}

impl IdempotencyStatus {
    /// Returns `true` when this caller acquired the idempotency slot.
    pub fn is_acquired(self) -> bool {
        matches!(self, Self::Acquired)
    }

    /// Returns `true` when this call was detected as a duplicate replay.
    pub fn is_duplicate(self) -> bool {
        matches!(self, Self::Duplicate)
    }
}

/// Errors produced by slice-scoped `PostgreSQL` or Valkey operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageError {
    /// A SQL statement attempted to reference another slice's schema (`slice_<other>.`)
    /// or the platform kernel schema (`portico_kernel.`).
    CrossSliceSqlForbidden {
        /// Slice attempting the query.
        slice_id: SliceId,
        /// Forbidden schema reference detected in SQL.
        offending_schema: String,
        /// Offending SQL statement text.
        sql: String,
    },
    /// An outbox Kafka target attempted to publish outside this slice's owned topic prefix.
    CrossSliceTopicForbidden {
        /// Slice attempting the outbox publish.
        slice_id: SliceId,
        /// Disallowed target topic.
        topic: TopicName,
    },
    /// The executing `AuthorizedGrant` was revoked by `RevocationStore` prior to commit.
    Revoked(CapError),
    /// Invalid empty or malformed key passed to Valkey.
    InvalidKey {
        /// Human-readable reason.
        reason: &'static str,
    },
    /// Underlying storage backend error (transaction rolled back).
    BackendError(String),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CrossSliceSqlForbidden {
                slice_id,
                offending_schema,
                ..
            } => write!(
                f,
                "cross-slice SQL forbidden: slice '{}' cannot reference schema '{offending_schema}'",
                slice_id.as_str()
            ),
            Self::CrossSliceTopicForbidden { slice_id, topic } => write!(
                f,
                "cross-slice outbox topic forbidden: slice '{}' cannot publish to '{topic}'",
                slice_id.as_str()
            ),
            Self::Revoked(err) => write!(f, "storage transaction aborted due to revocation: {err}"),
            Self::InvalidKey { reason } => write!(f, "invalid Valkey key: {reason}"),
            Self::BackendError(msg) => write!(f, "storage backend error: {msg}"),
        }
    }
}

impl std::error::Error for StorageError {}

// ---------------------------------------------------------------------------
// Pluggable PostgreSQL Backend + In-Memory Implementation
// ---------------------------------------------------------------------------

/// Recorded SQL statement executed inside a committed transaction.
#[derive(Debug, Clone, PartialEq)]
pub struct ExecutedStatement {
    /// Transaction ID under which the statement committed.
    pub tx_id: u64,
    /// Dedicated slice schema (`slice_<id>`).
    pub schema: String,
    /// SQL statement text.
    pub sql: String,
    /// Bound SQL parameters.
    pub params: Vec<SqlParam>,
}

/// Pluggable transactional `PostgreSQL` backend supporting atomic SQL + outbox commits.
pub trait PgBackend: Send + Sync {
    /// Executes all SQL statements and appends all outbox records atomically.
    ///
    /// On failure, neither SQL statements nor outbox entries may be persisted.
    fn execute_tx(
        &self,
        schema: &str,
        statements: Vec<(String, Vec<SqlParam>)>,
        outbox_entries: Vec<PendingOutboxEntry>,
    ) -> Result<(u64, Vec<OutboxRecord>), String>;

    /// Returns all outbox records that have not yet been delivered.
    fn pending_outbox(&self) -> Vec<OutboxRecord>;

    /// Marks an outbox record as delivered by its monotonic ID.
    fn mark_outbox_delivered(&self, id: u64) -> Result<(), String>;

    /// Appends an immutable `AuditRecord` into `portico_kernel.audit_ledger`.
    fn append_audit_record(&self, _slice_id: &str, record: &AuditRecord) -> Result<u64, String> {
        Ok(record.sequence)
    }

    /// Executes a read-only parameterized `SELECT` scoped to `schema`, returning text-encoded rows.
    ///
    /// Backends that do not materialize SQL tables (such as `InMemoryPgBackend`) return an empty set.
    fn query_rows(
        &self,
        _schema: &str,
        _sql: &str,
        _params: &[SqlParam],
    ) -> Result<Vec<Vec<Option<String>>>, String> {
        Ok(Vec::new())
    }
}

/// Bridges `portico_core::AuditLedger` to any `PgBackend` (`PostgresPgBackend` or `InMemoryPgBackend`)
/// so every Cedar decision, MCP tool invocation, and BFF mutation persists into
/// `portico_kernel.audit_ledger`.
#[derive(Clone)]
pub struct PgAuditSink {
    pg: Arc<dyn PgBackend>,
}

impl PgAuditSink {
    /// Creates a new `PgAuditSink` targeting the supplied `PgBackend`.
    pub fn new(pg: Arc<dyn PgBackend>) -> Self {
        Self { pg }
    }
}

impl fmt::Debug for PgAuditSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgAuditSink").finish_non_exhaustive()
    }
}

impl AuditSink for PgAuditSink {
    fn write_record(&self, record: &AuditRecord) {
        let slice_id = record
            .resource
            .split('.')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("kernel");
        let _ = self.pg.append_audit_record(slice_id, record);
    }
}

#[derive(Debug, Default)]
struct InMemoryPgState {
    next_tx_id: u64,
    next_outbox_id: u64,
    statements: Vec<ExecutedStatement>,
    outbox: Vec<OutboxRecord>,
    audit_records: Vec<(String, AuditRecord)>,
    injected_failure: Option<String>,
}

/// Thread-safe in-memory `PgBackend` for deterministic testing and local execution.
#[derive(Debug, Clone, Default)]
pub struct InMemoryPgBackend {
    state: Arc<RwLock<InMemoryPgState>>,
}

impl InMemoryPgBackend {
    /// Creates a new empty `InMemoryPgBackend`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Injects a one-shot transaction failure to verify rollback atomicity.
    pub fn fail_next_tx(&self, reason: impl Into<String>) {
        let mut guard = self.state.write().expect("InMemoryPgBackend lock poisoned");
        guard.injected_failure = Some(reason.into());
    }

    /// Returns a snapshot of all committed SQL statements across transactions.
    pub fn executed_statements(&self) -> Vec<ExecutedStatement> {
        self.state
            .read()
            .expect("InMemoryPgBackend lock poisoned")
            .statements
            .clone()
    }

    /// Returns a snapshot of all outbox records (both pending and delivered).
    pub fn all_outbox_records(&self) -> Vec<OutboxRecord> {
        self.state
            .read()
            .expect("InMemoryPgBackend lock poisoned")
            .outbox
            .clone()
    }

    /// Returns a snapshot of all `(slice_id, AuditRecord)` entries dual-written to this backend.
    pub fn persisted_audit_records(&self) -> Vec<(String, AuditRecord)> {
        self.state
            .read()
            .expect("InMemoryPgBackend lock poisoned")
            .audit_records
            .clone()
    }
}

impl PgBackend for InMemoryPgBackend {
    fn execute_tx(
        &self,
        schema: &str,
        statements: Vec<(String, Vec<SqlParam>)>,
        outbox_entries: Vec<PendingOutboxEntry>,
    ) -> Result<(u64, Vec<OutboxRecord>), String> {
        let mut guard = self.state.write().expect("InMemoryPgBackend lock poisoned");
        if let Some(reason) = guard.injected_failure.take() {
            return Err(reason);
        }

        guard.next_tx_id += 1;
        let tx_id = guard.next_tx_id;

        let committed_stmts: Vec<ExecutedStatement> = statements
            .into_iter()
            .map(|(sql, params)| ExecutedStatement {
                tx_id,
                schema: schema.to_owned(),
                sql,
                params,
            })
            .collect();

        let mut created_outbox = Vec::with_capacity(outbox_entries.len());
        for entry in outbox_entries {
            guard.next_outbox_id += 1;
            created_outbox.push(OutboxRecord {
                id: guard.next_outbox_id,
                slice_id: entry.slice_id,
                actor_id: entry.actor_id,
                subject_id: entry.subject_id,
                delegation_id: entry.delegation_id,
                target: entry.target,
                delivered: false,
            });
        }

        guard.statements.extend(committed_stmts);
        guard.outbox.extend(created_outbox.clone());
        Ok((tx_id, created_outbox))
    }

    fn pending_outbox(&self) -> Vec<OutboxRecord> {
        self.state
            .read()
            .expect("InMemoryPgBackend lock poisoned")
            .outbox
            .iter()
            .filter(|rec| !rec.delivered)
            .cloned()
            .collect()
    }

    fn mark_outbox_delivered(&self, id: u64) -> Result<(), String> {
        let mut guard = self.state.write().expect("InMemoryPgBackend lock poisoned");
        let Some(rec) = guard.outbox.iter_mut().find(|r| r.id == id) else {
            return Err(format!("outbox record {id} not found"));
        };
        rec.delivered = true;
        Ok(())
    }

    fn append_audit_record(&self, slice_id: &str, record: &AuditRecord) -> Result<u64, String> {
        let mut guard = self.state.write().expect("InMemoryPgBackend lock poisoned");
        guard
            .audit_records
            .push((slice_id.to_owned(), record.clone()));
        Ok(u64::try_from(guard.audit_records.len()).unwrap_or(u64::MAX))
    }
}

// ---------------------------------------------------------------------------
// ScopedPg Capability Handle
// ---------------------------------------------------------------------------

/// Schema-isolated `PostgreSQL` capability handle minted exclusively by the
/// Platform Kernel for a single vertical slice.
#[derive(Clone)]
pub struct ScopedPg {
    slice_id: SliceId,
    backend: Arc<dyn PgBackend>,
}

impl fmt::Debug for ScopedPg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopedPg")
            .field("slice_id", &self.slice_id)
            .field("schema", &self.slice_id.postgres_schema())
            .finish_non_exhaustive()
    }
}

impl ScopedPg {
    /// Crate-private capability constructor preventing vertical slices from
    /// forging handles targeting another slice's schema.
    pub(crate) fn for_slice(slice_id: SliceId, backend: Arc<dyn PgBackend>) -> Self {
        Self { slice_id, backend }
    }

    /// Returns the owning vertical slice ID.
    pub fn slice_id(&self) -> &SliceId {
        &self.slice_id
    }

    /// Returns the dedicated `PostgreSQL` schema name (`slice_<id>`).
    pub fn schema(&self) -> String {
        self.slice_id.postgres_schema()
    }

    /// Executes slice SQL statements and appends Transactional Outbox entries atomically:
    /// 1. Checks `revocations` FIRST (aborting and auditing `Revoked` before any DB write).
    /// 2. Enforces that no SQL statement references another slice's schema (`slice_<other>.`)
    ///    or `portico_kernel.`.
    /// 3. Enforces that every `OutboxTarget::Kafka` targets a topic owned by this slice.
    /// 4. Commits statements + outbox atomically via `PgBackend` and records an immutable `AuditRecord`.
    pub fn tx_with_outbox(
        &self,
        grant: &AuthorizedGrant,
        revocations: &RevocationStore,
        audit: &AuditLedger,
        statements: Vec<(String, Vec<SqlParam>)>,
        outbox: Vec<OutboxTarget>,
    ) -> Result<TxReceipt, StorageError> {
        let schema = self.slice_id.postgres_schema();

        // 1. Live revocation check MUST run before touching Postgres.
        if let Err(cap_err) = revocations.check(grant.issued_epoch, grant.principal.delegation_id())
        {
            audit.record_for_principal(
                &grant.principal,
                grant.authz.action.clone(),
                &schema,
                AuditDecision::Revoked,
                grant.authz.matched_policy_ids.clone(),
                cap_err.to_string(),
            );
            return Err(StorageError::Revoked(cap_err));
        }

        // 2. Runtime cross-slice SQL isolation enforcement.
        for (sql, _) in &statements {
            if let Some(offending_schema) = detect_forbidden_schema_ref(sql, &schema) {
                let err = StorageError::CrossSliceSqlForbidden {
                    slice_id: self.slice_id.clone(),
                    offending_schema,
                    sql: sql.clone(),
                };
                audit.record_for_principal(
                    &grant.principal,
                    grant.authz.action.clone(),
                    &schema,
                    AuditDecision::Deny,
                    grant.authz.matched_policy_ids.clone(),
                    err.to_string(),
                );
                return Err(err);
            }
        }

        // 3. Outbox Kafka topic ownership enforcement.
        let own_prefix = format!("portico.{}.", self.slice_id.as_str());
        let own_search_prefix = format!("portico.search.{}.", self.slice_id.as_str());
        for target in &outbox {
            if let OutboxTarget::Kafka { topic, .. } = target
                && !topic.as_str().starts_with(&own_prefix)
                && !topic.as_str().starts_with(&own_search_prefix)
            {
                let err = StorageError::CrossSliceTopicForbidden {
                    slice_id: self.slice_id.clone(),
                    topic: topic.clone(),
                };
                audit.record_for_principal(
                    &grant.principal,
                    grant.authz.action.clone(),
                    &schema,
                    AuditDecision::Deny,
                    grant.authz.matched_policy_ids.clone(),
                    err.to_string(),
                );
                return Err(err);
            }
        }

        let stmt_count = statements.len();
        let pending_entries: Vec<PendingOutboxEntry> = outbox
            .into_iter()
            .map(|target| PendingOutboxEntry {
                slice_id: self.slice_id.clone(),
                actor_id: grant.principal.actor_id().to_owned(),
                subject_id: grant.principal.subject_id().map(|u| u.as_str().to_owned()),
                delegation_id: grant
                    .principal
                    .delegation_id()
                    .map(|d| d.as_str().to_owned()),
                target,
            })
            .collect();

        // 4. Atomic SQL + Outbox commit.
        let (tx_id, created_outbox) = self
            .backend
            .execute_tx(&schema, statements, pending_entries)
            .map_err(|msg| {
                audit.record_for_principal(
                    &grant.principal,
                    grant.authz.action.clone(),
                    &schema,
                    AuditDecision::Deny,
                    grant.authz.matched_policy_ids.clone(),
                    format!("tx failed: {msg}"),
                );
                StorageError::BackendError(msg)
            })?;

        let outbox_record_ids: Vec<u64> = created_outbox.iter().map(|rec| rec.id).collect();
        let audit_rec = audit.record_for_principal(
            &grant.principal,
            grant.authz.action.clone(),
            format!("{schema}#tx:{tx_id}"),
            AuditDecision::Allow,
            grant.authz.matched_policy_ids.clone(),
            format!(
                "committed {stmt_count} statement(s) and {} outbox record(s)",
                outbox_record_ids.len()
            ),
        );

        Ok(TxReceipt {
            tx_id,
            slice_id: self.slice_id.clone(),
            statements_executed: stmt_count,
            outbox_record_ids,
            audit_sequence: audit_rec.sequence,
        })
    }

    /// Executes a read-only parameterized `SELECT` strictly within this slice's schema
    /// (`slice_<id>`), enforcing the same cross-slice SQL isolation guard as `tx_with_outbox`.
    pub fn query_rows(
        &self,
        sql: &str,
        params: &[SqlParam],
    ) -> Result<Vec<Vec<Option<String>>>, StorageError> {
        let schema = self.schema();
        if let Some(offending) = detect_forbidden_schema_ref(sql, &schema) {
            return Err(StorageError::CrossSliceSqlForbidden {
                slice_id: self.slice_id.clone(),
                offending_schema: offending,
                sql: sql.to_owned(),
            });
        }
        self.backend
            .query_rows(&schema, sql, params)
            .map_err(StorageError::BackendError)
    }
}

/// Scans a SQL statement for references to any schema other than `own_schema`:
/// - `slice_<other>.` (quoted or unquoted, case-insensitive)
/// - `portico_kernel.` (quoted or unquoted, case-insensitive)
/// - `SET search_path ... slice_<other>` or `portico_kernel`
///
/// Single-quoted SQL string literals (`'...'`) are skipped to avoid false positives.
fn detect_forbidden_schema_ref(sql: &str, own_schema: &str) -> Option<String> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut saw_search_path = false;

    while i < len {
        match bytes[i] {
            // Skip single-quoted SQL string literals (handling '' escape).
            b'\'' => {
                i += 1;
                while i < len {
                    if bytes[i] == b'\'' {
                        i += 1;
                        if i < len && bytes[i] == b'\'' {
                            i += 1;
                        } else {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            // Skip `--` line comments.
            b'-' if i + 1 < len && bytes[i + 1] == b'-' => {
                i += 2;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            // Skip `/* ... */` block comments.
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(len);
            }
            // Double-quoted SQL identifier (`"slice_other".tbl`).
            b'"' => {
                let start = i + 1;
                i += 1;
                while i < len && bytes[i] != b'"' {
                    i += 1;
                }
                let ident = &sql[start..i];
                if i < len {
                    i += 1; // closing '"'
                }
                let followed_by_dot = next_non_ws_byte(bytes, i) == Some(b'.');
                if let Some(offending) = check_schema_ident(ident, own_schema, followed_by_dot || saw_search_path) {
                    return Some(offending);
                }
            }
            // Unquoted SQL identifier.
            b if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &sql[start..i];
                if ident.eq_ignore_ascii_case("search_path") {
                    saw_search_path = true;
                    continue;
                }
                let followed_by_dot = next_non_ws_byte(bytes, i) == Some(b'.');
                if let Some(offending) = check_schema_ident(ident, own_schema, followed_by_dot || saw_search_path) {
                    return Some(offending);
                }
            }
            b';' => {
                saw_search_path = false;
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    None
}

fn next_non_ws_byte(bytes: &[u8], mut idx: usize) -> Option<u8> {
    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }
    bytes.get(idx).copied()
}

fn check_schema_ident(ident: &str, own_schema: &str, is_schema_position: bool) -> Option<String> {
    if !is_schema_position {
        return None;
    }
    let lower = ident.to_ascii_lowercase();
    if lower == "portico_kernel" {
        return Some(lower);
    }
    if lower.starts_with("slice_") && lower.len() > "slice_".len() && lower != own_schema {
        return Some(lower);
    }
    None
}

// ---------------------------------------------------------------------------
// Pluggable Valkey Backend + In-Memory Implementation
// ---------------------------------------------------------------------------

/// Pluggable Valkey/Redis key-value backend supporting TTL expiration and atomic set-if-absent.
pub trait ValkeyBackend: Send + Sync {
    /// Reads a key if present and unexpired.
    fn get(&self, full_key: &str) -> Result<Option<String>, String>;

    /// Sets a key with an optional TTL in seconds (`None` = persistent).
    fn set(&self, full_key: &str, value: &str, ttl_secs: Option<u64>) -> Result<(), String>;

    /// Deletes a key, returning `true` if an unexpired entry was removed.
    fn del(&self, full_key: &str) -> Result<bool, String>;

    /// Atomically sets `full_key` if it does not currently exist (or has expired),
    /// returning `true` if acquired and `false` if already present.
    fn set_nx_with_ttl(
        &self,
        full_key: &str,
        value: &str,
        ttl_secs: u64,
    ) -> Result<bool, String>;

    /// Clears all stored keys in ephemeral/in-memory demo environments.
    ///
    /// Persistent production backends default to a no-op so shared caches are never accidentally
    /// flushed outside explicit operational tooling.
    fn flush_all(&self) -> Result<usize, String> {
        Ok(0)
    }
}

#[derive(Debug, Clone)]
struct ValkeyEntry {
    value: String,
    expires_at_unix: Option<u64>,
}

#[derive(Debug, Default)]
struct InMemoryValkeyState {
    entries: BTreeMap<String, ValkeyEntry>,
    virtual_now_unix: Option<u64>,
}

impl InMemoryValkeyState {
    fn now(&self) -> u64 {
        self.virtual_now_unix.unwrap_or_else(now_unix_secs)
    }

    fn is_expired(&self, entry: &ValkeyEntry) -> bool {
        entry
            .expires_at_unix
            .is_some_and(|exp| self.now() >= exp)
    }
}

/// Thread-safe in-memory `ValkeyBackend` with optional deterministic virtual clock
/// for zero-sleep TTL testing.
#[derive(Debug, Clone, Default)]
pub struct InMemoryValkeyBackend {
    state: Arc<RwLock<InMemoryValkeyState>>,
}

impl InMemoryValkeyBackend {
    /// Creates an in-memory Valkey backend using real system wall-clock time.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an in-memory Valkey backend initialized at a deterministic Unix timestamp.
    pub fn with_clock(start_unix_secs: u64) -> Self {
        Self {
            state: Arc::new(RwLock::new(InMemoryValkeyState {
                entries: BTreeMap::new(),
                virtual_now_unix: Some(start_unix_secs),
            })),
        }
    }

    /// Advances the virtual clock by `delta_secs` (initializing from current time if unset).
    pub fn advance_secs(&self, delta_secs: u64) {
        let mut guard = self
            .state
            .write()
            .expect("InMemoryValkeyBackend lock poisoned");
        let base = guard.now();
        guard.virtual_now_unix = Some(base.saturating_add(delta_secs));
    }

    /// Returns all currently stored raw physical keys (for verifying prefix isolation).
    pub fn raw_keys(&self) -> Vec<String> {
        let guard = self
            .state
            .read()
            .expect("InMemoryValkeyBackend lock poisoned");
        guard
            .entries
            .iter()
            .filter(|(_, entry)| !guard.is_expired(entry))
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// Reads a raw physical key directly (kernel/test inspection helper).
    pub fn get_raw(&self, full_key: &str) -> Option<String> {
        let guard = self
            .state
            .read()
            .expect("InMemoryValkeyBackend lock poisoned");
        guard
            .entries
            .get(full_key)
            .filter(|entry| !guard.is_expired(entry))
            .map(|entry| entry.value.clone())
    }

    /// Writes a raw kernel key directly (e.g. `portico:kernel:*` for isolation tests).
    pub fn set_raw(&self, full_key: &str, value: &str) {
        let mut guard = self
            .state
            .write()
            .expect("InMemoryValkeyBackend lock poisoned");
        guard.entries.insert(
            full_key.to_owned(),
            ValkeyEntry {
                value: value.to_owned(),
                expires_at_unix: None,
            },
        );
    }
}

impl ValkeyBackend for InMemoryValkeyBackend {
    fn get(&self, full_key: &str) -> Result<Option<String>, String> {
        let mut guard = self
            .state
            .write()
            .expect("InMemoryValkeyBackend lock poisoned");
        let expired = guard
            .entries
            .get(full_key)
            .is_some_and(|entry| guard.is_expired(entry));
        if expired {
            guard.entries.remove(full_key);
            return Ok(None);
        }
        Ok(guard.entries.get(full_key).map(|e| e.value.clone()))
    }

    fn set(&self, full_key: &str, value: &str, ttl_secs: Option<u64>) -> Result<(), String> {
        let mut guard = self
            .state
            .write()
            .expect("InMemoryValkeyBackend lock poisoned");
        let expires_at_unix = ttl_secs.map(|ttl| guard.now().saturating_add(ttl));
        guard.entries.insert(
            full_key.to_owned(),
            ValkeyEntry {
                value: value.to_owned(),
                expires_at_unix,
            },
        );
        Ok(())
    }

    fn del(&self, full_key: &str) -> Result<bool, String> {
        let mut guard = self
            .state
            .write()
            .expect("InMemoryValkeyBackend lock poisoned");
        let removed = guard.entries.remove(full_key);
        Ok(removed.is_some_and(|entry| !guard.is_expired(&entry)))
    }

    fn set_nx_with_ttl(
        &self,
        full_key: &str,
        value: &str,
        ttl_secs: u64,
    ) -> Result<bool, String> {
        let mut guard = self
            .state
            .write()
            .expect("InMemoryValkeyBackend lock poisoned");
        if let Some(existing) = guard.entries.get(full_key)
            && !guard.is_expired(existing)
        {
            return Ok(false);
        }
        let expires_at_unix = Some(guard.now().saturating_add(ttl_secs));
        guard.entries.insert(
            full_key.to_owned(),
            ValkeyEntry {
                value: value.to_owned(),
                expires_at_unix,
            },
        );
        Ok(true)
    }

    fn flush_all(&self) -> Result<usize, String> {
        let mut guard = self
            .state
            .write()
            .expect("InMemoryValkeyBackend lock poisoned");
        let count = guard.entries.len();
        guard.entries.clear();
        Ok(count)
    }
}

// ---------------------------------------------------------------------------
// ScopedValkey Capability Handle
// ---------------------------------------------------------------------------

/// Prefix-isolated Valkey/Redis capability handle minted exclusively by the
/// Platform Kernel for a single vertical slice (`portico:s:<id>:*`).
///
/// Every key is unconditionally prefixed with `slice_id.valkey_prefix()`, making it
/// structurally impossible for a slice to read or mutate `portico:kernel:*` or another
/// slice's `portico:s:<other>:*` namespace.
#[derive(Clone)]
pub struct ScopedValkey {
    slice_id: SliceId,
    backend: Arc<dyn ValkeyBackend>,
}

impl fmt::Debug for ScopedValkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopedValkey")
            .field("slice_id", &self.slice_id)
            .field("prefix", &self.slice_id.valkey_prefix())
            .finish_non_exhaustive()
    }
}

impl ScopedValkey {
    /// Crate-private capability constructor preventing vertical slices from forging
    /// Valkey handles for other slices or `portico:kernel:*`.
    pub(crate) fn for_slice(slice_id: SliceId, backend: Arc<dyn ValkeyBackend>) -> Self {
        Self { slice_id, backend }
    }

    /// Returns the owning vertical slice ID.
    pub fn slice_id(&self) -> &SliceId {
        &self.slice_id
    }

    /// Returns the mandatory key prefix (`portico:s:<id>:`).
    pub fn prefix(&self) -> String {
        self.slice_id.valkey_prefix()
    }

    /// Computes the physical Valkey key guaranteed to live under `portico:s:<id>:`.
    pub fn scoped_key(&self, key: &str) -> Result<String, StorageError> {
        if key.is_empty() {
            return Err(StorageError::InvalidKey {
                reason: "key cannot be empty",
            });
        }
        Ok(format!("{}{key}", self.slice_id.valkey_prefix()))
    }

    /// Reads a slice-scoped key from Valkey.
    pub fn get(&self, key: &str) -> Result<Option<String>, StorageError> {
        let physical = self.scoped_key(key)?;
        self.backend
            .get(&physical)
            .map_err(StorageError::BackendError)
    }

    /// Writes a slice-scoped key to Valkey with a TTL in seconds.
    pub fn set_with_ttl(
        &self,
        key: &str,
        value: &str,
        ttl_secs: u64,
    ) -> Result<(), StorageError> {
        let physical = self.scoped_key(key)?;
        self.backend
            .set(&physical, value, Some(ttl_secs))
            .map_err(StorageError::BackendError)
    }

    /// Deletes a slice-scoped key from Valkey.
    pub fn del(&self, key: &str) -> Result<bool, StorageError> {
        let physical = self.scoped_key(key)?;
        self.backend
            .del(&physical)
            .map_err(StorageError::BackendError)
    }

    /// Atomically checks and sets an AI Agent idempotency key under
    /// `portico:s:<id>:idem:<key>` for `ttl_secs`.
    pub fn check_and_set_idempotency(
        &self,
        key: &str,
        ttl_secs: u64,
    ) -> Result<IdempotencyStatus, StorageError> {
        if key.is_empty() {
            return Err(StorageError::InvalidKey {
                reason: "idempotency key cannot be empty",
            });
        }
        let physical = format!("{}idem:{key}", self.slice_id.valkey_prefix());
        let acquired = self
            .backend
            .set_nx_with_ttl(&physical, "1", ttl_secs)
            .map_err(StorageError::BackendError)?;
        Ok(if acquired {
            IdempotencyStatus::Acquired
        } else {
            IdempotencyStatus::Duplicate
        })
    }

    /// Memoizes deterministic `PureContentAddressed` computations under
    /// `portico:s:<id>:pure:<cache_key>` with no expiration.
    pub fn get_or_compute_pure(
        &self,
        cache_key: &str,
        compute: impl FnOnce() -> String,
    ) -> Result<String, StorageError> {
        if cache_key.is_empty() {
            return Err(StorageError::InvalidKey {
                reason: "pure cache key cannot be empty",
            });
        }
        let physical = format!("{}pure:{cache_key}", self.slice_id.valkey_prefix());
        if let Some(hit) = self
            .backend
            .get(&physical)
            .map_err(StorageError::BackendError)?
        {
            return Ok(hit);
        }
        let computed = compute();
        self.backend
            .set(&physical, &computed, None)
            .map_err(StorageError::BackendError)?;
        Ok(computed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use portico_core::{
        ActionName, AgentId, AuthPipeline, CedarEvaluator, DatasetId, DelegationId, PolicySet,
        Principal, RoleName, RoleRegistry, UserId,
    };

    fn mint_obo_grant(revocations: &RevocationStore) -> AuthorizedGrant {
        let policies = PolicySet::parse(
            r#"
            @id("allow-approve")
            permit (
                principal in Role::"data_governor",
                action == Action::"ApproveAccess",
                resource
            );
            "#,
        )
        .expect("valid cedar");
        let evaluator = CedarEvaluator::new(policies, RoleRegistry::default_portico());
        let principal = Principal::AgentOnBehalfOf {
            agent_id: AgentId::parse("copilot-1").unwrap(),
            subject: UserId::parse("alice").unwrap(),
            delegation_id: DelegationId::parse("del-77").unwrap(),
            scopes: vec![ActionName::parse("Action::ApproveAccess").unwrap()],
        };
        let roles = vec![RoleName::parse("data_governor").unwrap()];
        let mut grant = AuthPipeline::new()
            .authenticate(principal, roles.clone(), roles)
            .evaluate(
                &evaluator,
                &ActionName::parse("Action::ApproveAccess").unwrap(),
                &DatasetId::parse("access_requests").unwrap(),
                &[],
                true,
            )
            .expect("authorized")
            .into_grant();
        grant.issued_epoch = revocations.current_epoch();
        grant
    }

    #[test]
    fn scoped_pg_rejects_cross_slice_and_kernel_sql() {
        let backend = Arc::new(InMemoryPgBackend::new());
        let revocations = RevocationStore::new();
        let audit = AuditLedger::new();
        let grant = mint_obo_grant(&revocations);

        let pg = ScopedPg::for_slice(
            SliceId::parse("access_requests").unwrap(),
            Arc::clone(&backend) as Arc<dyn PgBackend>,
        );

        // Cross-slice schema reference must be rejected before touching DB.
        let err = pg
            .tx_with_outbox(
                &grant,
                &revocations,
                &audit,
                vec![(
                    "SELECT * FROM slice_trading.orders JOIN slice_access_requests.reqs ON true"
                        .to_owned(),
                    vec![],
                )],
                vec![],
            )
            .expect_err("cross-slice SQL must fail");

        assert!(matches!(
            err,
            StorageError::CrossSliceSqlForbidden {
                ref offending_schema,
                ..
            } if offending_schema == "slice_trading"
        ));
        assert!(backend.executed_statements().is_empty());
        assert_eq!(audit.snapshot()[0].decision, AuditDecision::Deny);

        // Quoted cross-slice and portico_kernel references must also fail.
        let err_kernel = pg
            .tx_with_outbox(
                &grant,
                &revocations,
                &audit,
                vec![("DELETE FROM \"portico_kernel\".audit_ledger".to_owned(), vec![])],
                vec![],
            )
            .expect_err("kernel schema SQL must fail");
        assert!(matches!(
            err_kernel,
            StorageError::CrossSliceSqlForbidden {
                ref offending_schema,
                ..
            } if offending_schema == "portico_kernel"
        ));

        // String literal mentioning another slice must NOT trigger a false positive.
        let receipt = pg
            .tx_with_outbox(
                &grant,
                &revocations,
                &audit,
                vec![(
                    "INSERT INTO slice_access_requests.notes (body) VALUES ('mentions slice_trading.orders')"
                        .to_owned(),
                    vec![SqlParam::Str("ok".to_owned()), SqlParam::Int(1), SqlParam::Null],
                )],
                vec![],
            )
            .expect("own schema + literal text should commit");
        assert_eq!(receipt.statements_executed, 1);
    }

    #[test]
    fn scoped_pg_commits_statements_and_outbox_atomically_and_audits() {
        let backend = Arc::new(InMemoryPgBackend::new());
        let revocations = RevocationStore::new();
        let audit = AuditLedger::new();
        let grant = mint_obo_grant(&revocations);

        let pg = ScopedPg::for_slice(
            SliceId::parse("access_requests").unwrap(),
            Arc::clone(&backend) as Arc<dyn PgBackend>,
        );

        let receipt = pg
            .tx_with_outbox(
                &grant,
                &revocations,
                &audit,
                vec![(
                    "UPDATE slice_access_requests.requests SET status = $1 WHERE id = $2"
                        .to_owned(),
                    vec![
                        SqlParam::Str("approved".to_owned()),
                        SqlParam::Int(42),
                    ],
                )],
                vec![
                    OutboxTarget::Kafka {
                        topic: TopicName::parse("portico.access_requests.approved.v1").unwrap(),
                        key: "req-42".to_owned(),
                        payload_json: r#"{"id":42,"status":"approved"}"#.to_owned(),
                    },
                    OutboxTarget::SearchUpsert {
                        entity_type: "access_request".to_owned(),
                        entity_id: "req-42".to_owned(),
                        payload_json: r#"{"status":"approved"}"#.to_owned(),
                    },
                    OutboxTarget::ValkeyPubSub {
                        channel: "portico.event.v1.access_approved".to_owned(),
                        payload_json: r#"{"id":42}"#.to_owned(),
                    },
                ],
            )
            .expect("atomic tx_with_outbox succeeds");

        assert_eq!(receipt.tx_id, 1);
        assert_eq!(receipt.statements_executed, 1);
        assert_eq!(receipt.outbox_record_ids, vec![1, 2, 3]);
        assert_eq!(backend.executed_statements().len(), 1);
        assert_eq!(backend.pending_outbox().len(), 3);

        let first_outbox = &backend.pending_outbox()[0];
        assert_eq!(first_outbox.actor_id, "copilot-1");
        assert_eq!(first_outbox.subject_id.as_deref(), Some("alice"));
        assert_eq!(first_outbox.delegation_id.as_deref(), Some("del-77"));
        assert!(!first_outbox.delivered);

        backend.mark_outbox_delivered(1).expect("mark delivered");
        assert_eq!(backend.pending_outbox().len(), 2);

        let records = audit.snapshot();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].decision, AuditDecision::Allow);
        assert_eq!(records[0].sequence, receipt.audit_sequence);
    }

    #[test]
    fn scoped_pg_aborts_before_commit_when_delegation_or_epoch_revoked() {
        let backend = Arc::new(InMemoryPgBackend::new());
        let revocations = RevocationStore::new();
        let audit = AuditLedger::new();
        let grant = mint_obo_grant(&revocations);

        // Revoke the delegation mid-flight.
        revocations.revoke_delegation(DelegationId::parse("del-77").unwrap());

        let pg = ScopedPg::for_slice(
            SliceId::parse("access_requests").unwrap(),
            Arc::clone(&backend) as Arc<dyn PgBackend>,
        );

        let err = pg
            .tx_with_outbox(
                &grant,
                &revocations,
                &audit,
                vec![(
                    "UPDATE slice_access_requests.requests SET status = 'approved'".to_owned(),
                    vec![],
                )],
                vec![OutboxTarget::SearchDelete {
                    entity_type: "access_request".to_owned(),
                    entity_id: "req-1".to_owned(),
                }],
            )
            .expect_err("revoked delegation must abort tx before commit");

        assert!(matches!(
            err,
            StorageError::Revoked(CapError::DelegationRevoked { .. })
        ));
        assert!(backend.executed_statements().is_empty());
        assert!(backend.pending_outbox().is_empty());
        assert_eq!(audit.snapshot().len(), 1);
        assert_eq!(audit.snapshot()[0].decision, AuditDecision::Revoked);
    }

    #[test]
    fn scoped_pg_handles_epoch_revocation_search_path_outbox_topic_and_rollback() {
        let backend = Arc::new(InMemoryPgBackend::new());
        let revocations = RevocationStore::new();
        let audit = AuditLedger::new();
        let grant = mint_obo_grant(&revocations);

        let pg = ScopedPg::for_slice(
            SliceId::parse("access_requests").unwrap(),
            Arc::clone(&backend) as Arc<dyn PgBackend>,
        );

        // 1. SET search_path targeting another slice must be blocked.
        let sp_err = pg
            .tx_with_outbox(
                &grant,
                &revocations,
                &audit,
                vec![("SET search_path TO slice_trading".to_owned(), vec![])],
                vec![],
            )
            .expect_err("SET search_path to another slice must fail");
        assert!(matches!(sp_err, StorageError::CrossSliceSqlForbidden { .. }));

        // 2. Cross-slice Kafka outbox topic must be rejected.
        let topic_err = pg
            .tx_with_outbox(
                &grant,
                &revocations,
                &audit,
                vec![("SELECT 1".to_owned(), vec![])],
                vec![OutboxTarget::Kafka {
                    topic: TopicName::parse("portico.trading.order.v1").unwrap(),
                    key: "k1".to_owned(),
                    payload_json: "{}".to_owned(),
                }],
            )
            .expect_err("cross-slice Kafka outbox topic must fail");
        assert!(matches!(
            topic_err,
            StorageError::CrossSliceTopicForbidden { .. }
        ));

        // 3. Backend failure rolls back atomically (0 statements + 0 outbox).
        backend.fail_next_tx("simulated serialization failure");
        let fail_err = pg
            .tx_with_outbox(
                &grant,
                &revocations,
                &audit,
                vec![("INSERT INTO slice_access_requests.items VALUES (1)".to_owned(), vec![])],
                vec![OutboxTarget::SearchDelete {
                    entity_type: "access_request".to_owned(),
                    entity_id: "1".to_owned(),
                }],
            )
            .expect_err("injected backend failure must abort");
        assert!(matches!(fail_err, StorageError::BackendError(_)));
        assert!(backend.executed_statements().is_empty());
        assert!(backend.pending_outbox().is_empty());

        // 4. Global policy epoch bump aborts previously minted grant.
        revocations.bump_epoch();
        let epoch_err = pg
            .tx_with_outbox(
                &grant,
                &revocations,
                &audit,
                vec![("SELECT 1".to_owned(), vec![])],
                vec![],
            )
            .expect_err("stale epoch must abort");
        assert!(matches!(
            epoch_err,
            StorageError::Revoked(CapError::EpochRevoked { .. })
        ));
    }

    #[test]
    fn scoped_valkey_isolates_prefix_idempotency_and_pure_cache() {
        let backend = Arc::new(InMemoryValkeyBackend::with_clock(1_000));
        backend.set_raw("portico:kernel:revocation_epoch", "99");

        let slice_a = ScopedValkey::for_slice(
            SliceId::parse("access_requests").unwrap(),
            Arc::clone(&backend) as Arc<dyn ValkeyBackend>,
        );
        let slice_b = ScopedValkey::for_slice(
            SliceId::parse("trading").unwrap(),
            Arc::clone(&backend) as Arc<dyn ValkeyBackend>,
        );

        // Even if slice_a tries to address a kernel key, prefix isolation scopes it under portico:s:access_requests:
        slice_a
            .set_with_ttl("portico:kernel:revocation_epoch", "0", 60)
            .expect("set succeeds in slice namespace");
        assert_eq!(
            backend.get_raw("portico:kernel:revocation_epoch").as_deref(),
            Some("99")
        );
        assert_eq!(
            backend
                .get_raw("portico:s:access_requests:portico:kernel:revocation_epoch")
                .as_deref(),
            Some("0")
        );

        // Cross-slice isolation: slice_b cannot read slice_a's keys.
        slice_a.set_with_ttl("session:1", "alice", 30).unwrap();
        assert_eq!(slice_a.get("session:1").unwrap().as_deref(), Some("alice"));
        assert_eq!(slice_b.get("session:1").unwrap(), None);

        // TTL expiry works deterministically.
        backend.advance_secs(31);
        assert_eq!(slice_a.get("session:1").unwrap(), None);

        // AI Agent idempotency deduplication within TTL window, then re-acquirable after expiry.
        assert_eq!(
            slice_a.check_and_set_idempotency("cmd-approve-42", 60).unwrap(),
            IdempotencyStatus::Acquired
        );
        assert_eq!(
            slice_a.check_and_set_idempotency("cmd-approve-42", 60).unwrap(),
            IdempotencyStatus::Duplicate
        );
        backend.advance_secs(61);
        assert_eq!(
            slice_a.check_and_set_idempotency("cmd-approve-42", 60).unwrap(),
            IdempotencyStatus::Acquired
        );

        // PureContentAddressed memoization computes once and survives time advances.
        let calls = AtomicUsize::new(0);
        let v1 = slice_a
            .get_or_compute_pure("spread_bps:100.0:100.5", || {
                calls.fetch_add(1, Ordering::SeqCst);
                "49.875".to_owned()
            })
            .unwrap();
        backend.advance_secs(100_000);
        let v2 = slice_a
            .get_or_compute_pure("spread_bps:100.0:100.5", || {
                calls.fetch_add(1, Ordering::SeqCst);
                "should-not-run".to_owned()
            })
            .unwrap();
        assert_eq!(v1, "49.875");
        assert_eq!(v2, "49.875");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Delete works within slice namespace.
        slice_a.set_with_ttl("tmp", "val", 60).unwrap();
        assert!(slice_a.del("tmp").unwrap());
        assert!(!slice_a.del("tmp").unwrap());
    }
}
