//! Durable persistence for Envoy chat sessions, 24×7 autonomous mandates,
//! execution runs, and ordered waterfall trace spans (`portico_kernel.agent_*`
//! with seamless zero-config in-memory parity).

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use portico_core::{
    AGENT_KERNEL_DDL, AgentError, AgentMode, AutonomyTier, BudgetPolicy, MandateStatus, ModelTier,
    RunStatus, SpanKind, TokenUsage,
};
use portico_kernel::{PgBackend, SqlParam};
use serde::{Deserialize, Serialize};

use crate::provider::LlmMessage;

/// Returns current UNIX epoch timestamp in seconds.
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

static ID_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Generates a unique monotonic ID with the given prefix (e.g. `run-1765560000-0001`).
pub fn next_agent_id(prefix: &str) -> String {
    let seq = ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{}-{seq:04}", now_unix_secs())
}

/// Generates a valid 32-char lowercase hex W3C `trace_id` (guaranteed non-zero).
pub fn generate_w3c_trace_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1u128, |d| d.as_nanos());
    let seq = u128::from(ID_COUNTER.fetch_add(1, Ordering::Relaxed));
    let mixed = nanos
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add(seq.wrapping_mul(0xbf58_476d_1ce4_e5b9))
        | 1;
    format!("{mixed:032x}")
}

// ---------------------------------------------------------------------------
// Serializable Record DTOs
// ---------------------------------------------------------------------------

/// Serializable trigger specification persisted inside an [`AgentMandateRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MandateTriggerDto {
    EventSubscription {
        event_types: Vec<String>,
        #[serde(default = "default_cooldown_secs")]
        cooldown_secs: u64,
    },
    CronSchedule {
        interval_secs: u64,
        schedule_label: String,
    },
    ManualOnly,
}

const fn default_cooldown_secs() -> u64 {
    300
}

/// Serializable guardrail budget configuration for a mandate or run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetPolicyDto {
    pub max_steps_per_run: usize,
    pub max_output_tokens_per_turn: u32,
    pub daily_token_budget: u64,
    pub daily_cost_cap_micros_usd: u64,
    pub max_mutations_per_hour: u32,
    pub max_consecutive_tool_errors: usize,
}

impl From<BudgetPolicy> for BudgetPolicyDto {
    fn from(b: BudgetPolicy) -> Self {
        Self {
            max_steps_per_run: b.max_steps_per_run,
            max_output_tokens_per_turn: b.max_output_tokens_per_turn,
            daily_token_budget: b.daily_token_budget,
            daily_cost_cap_micros_usd: b.daily_cost_cap_micros_usd,
            max_mutations_per_hour: b.max_mutations_per_hour,
            max_consecutive_tool_errors: b.max_consecutive_tool_errors,
        }
    }
}

impl From<BudgetPolicyDto> for BudgetPolicy {
    fn from(b: BudgetPolicyDto) -> Self {
        Self {
            max_steps_per_run: b.max_steps_per_run,
            max_output_tokens_per_turn: b.max_output_tokens_per_turn,
            daily_token_budget: b.daily_token_budget,
            daily_cost_cap_micros_usd: b.daily_cost_cap_micros_usd,
            max_mutations_per_hour: b.max_mutations_per_hour,
            max_consecutive_tool_errors: b.max_consecutive_tool_errors,
        }
    }
}

/// Standing 24×7 delegated autonomous mandate owned by a human principal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentMandateRecord {
    pub mandate_id: String,
    pub tenant_id: String,
    pub name: String,
    pub description: String,
    pub owner_subject: String,
    pub owner_display_name: String,
    pub delegation_id: String,
    pub domain_scope: String,
    pub trigger: MandateTriggerDto,
    pub autonomy_tier: String,
    pub model_tier: String,
    pub allowed_tools: Vec<String>,
    pub budget: BudgetPolicyDto,
    pub instructions: String,
    pub status: String,
    pub next_run_at: u64,
    pub last_run_at: u64,
    pub total_runs: u64,
    pub created_at: u64,
    pub updated_at: u64,
}

impl AgentMandateRecord {
    pub fn parsed_autonomy_tier(&self) -> AutonomyTier {
        self.autonomy_tier.parse().unwrap_or_default()
    }

    pub fn parsed_model_tier(&self) -> ModelTier {
        self.model_tier.parse().unwrap_or(ModelTier::Fast)
    }

    pub fn parsed_status(&self) -> MandateStatus {
        self.status.parse().unwrap_or_default()
    }
}

/// Clickable relative navigation link produced during an agent run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDeepLink {
    pub label: String,
    pub href: String,
}

/// Observable side effect created during an agent run (suggestion, workflow, ticket, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSideEffect {
    pub kind: String,
    pub ref_id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub href: Option<String>,
}

/// Pending Human-in-the-Loop approval gate pausing a run durably.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentHitlPending {
    pub tool_use_id: String,
    pub tool_name: String,
    pub arguments: serde_json::Value,
    pub reason: String,
    pub paused_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<u64>,
}

/// Serializable token usage record persisted with each run/span.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsageDto {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
}

impl From<TokenUsage> for TokenUsageDto {
    fn from(u: TokenUsage) -> Self {
        Self {
            input_tokens: u.input_tokens,
            output_tokens: u.output_tokens,
            cache_read_tokens: u.cache_read_tokens,
            cache_write_tokens: u.cache_write_tokens,
        }
    }
}

impl From<TokenUsageDto> for TokenUsage {
    fn from(u: TokenUsageDto) -> Self {
        Self {
            input_tokens: u.input_tokens,
            output_tokens: u.output_tokens,
            cache_read_tokens: u.cache_read_tokens,
            cache_write_tokens: u.cache_write_tokens,
        }
    }
}

/// Complete trace record for one Envoy execution run (interactive, inline, or 24×7 autonomous).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRunRecord {
    pub run_id: String,
    pub trace_id: String,
    pub tenant_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mandate_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mandate_name: Option<String>,
    pub mode: String,
    pub trigger_source: String,
    pub trigger_summary: String,
    pub actor_id: String,
    pub subject_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_id: Option<String>,
    pub policy_epoch: u64,
    pub status: String,
    pub provider_mode: String,
    pub model_id: String,
    pub model_tier: String,
    pub total_steps: usize,
    pub usage: TokenUsageDto,
    pub estimated_cost_micros_usd: u64,
    pub answer: String,
    pub summary: String,
    #[serde(default)]
    pub deep_links: Vec<AgentDeepLink>,
    #[serde(default)]
    pub side_effects: Vec<AgentSideEffect>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hitl_pending: Option<AgentHitlPending>,
    /// Durable LLM message checkpoint allowing async resume after `AwaitingHitl`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checkpoint_messages: Vec<LlmMessage>,
    pub started_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<u64>,
}

impl AgentRunRecord {
    pub fn parsed_status(&self) -> RunStatus {
        self.status.parse().unwrap_or(RunStatus::Failed)
    }

    pub fn parsed_mode(&self) -> AgentMode {
        self.mode.parse().unwrap_or(AgentMode::InteractiveChat)
    }
}

/// One ordered execution waterfall span inside an [`AgentRunRecord`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSpanRecord {
    pub span_id: String,
    pub run_id: String,
    pub span_seq: u32,
    pub span_kind: String,
    pub name: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_sequence: Option<u64>,
    pub input: serde_json::Value,
    pub output: serde_json::Value,
    pub latency_ms: u64,
    #[serde(default)]
    pub usage: TokenUsageDto,
    pub started_at: u64,
}

impl AgentSpanRecord {
    /// Creates a new span with normalized `SpanKind` label.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        run_id: &str,
        span_seq: u32,
        kind: SpanKind,
        name: impl Into<String>,
        status: impl Into<String>,
        tool_name: Option<String>,
        decision: Option<String>,
        audit_sequence: Option<u64>,
        input: serde_json::Value,
        output: serde_json::Value,
        latency_ms: u64,
        usage: TokenUsage,
    ) -> Self {
        Self {
            span_id: next_agent_id("span"),
            run_id: run_id.to_owned(),
            span_seq,
            span_kind: kind.as_str().to_owned(),
            name: name.into(),
            status: status.into(),
            tool_name,
            decision,
            audit_sequence,
            input,
            output,
            latency_ms,
            usage: usage.into(),
            started_at: now_unix_secs(),
        }
    }
}

/// Durable interactive chat session persisted per `(tenant_id, principal_slug)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSessionRecord {
    pub session_id: String,
    pub tenant_id: String,
    pub principal_slug: String,
    pub title: String,
    pub active_route: String,
    pub messages: Vec<LlmMessage>,
    pub created_at: u64,
    pub updated_at: u64,
}

/// Full hydrated trace view (run header + ordered spans).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentTraceDetail {
    pub run: AgentRunRecord,
    pub spans: Vec<AgentSpanRecord>,
}

/// Filter parameters for listing agent runs.
#[derive(Debug, Clone, Default)]
pub struct RunListFilter {
    pub tenant_id: Option<String>,
    pub subject_id: Option<String>,
    pub mandate_id: Option<String>,
    pub status: Option<String>,
    pub mode: Option<String>,
    pub limit: usize,
}

// ---------------------------------------------------------------------------
// Thread-Safe Unified AgentStore (In-Memory + PostgreSQL Dual-Write Parity)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MemoryState {
    sessions: BTreeMap<String, AgentSessionRecord>,
    mandates: BTreeMap<String, AgentMandateRecord>,
    runs: BTreeMap<String, AgentRunRecord>,
    trace_index: HashMap<String, String>,
    spans_by_run: HashMap<String, Vec<AgentSpanRecord>>,
    /// Dedup map `(mandate_id, entity_key) -> last_fired_unix_secs`.
    event_cooldowns: HashMap<(String, String), u64>,
}

/// Unified durable store for Envoy sessions, 24×7 mandates, runs, and trace spans.
///
/// Works out of the box with zero configuration (`InMemoryPgBackend`) and automatically
/// initializes `portico_kernel.agent_*` tables and dual-writes/rehydrates when a real
/// `PostgreSQL` backend is attached.
pub struct AgentStore {
    state: RwLock<MemoryState>,
    pg: Option<Arc<dyn PgBackend>>,
}

impl AgentStore {
    /// Creates an in-memory `AgentStore` (for unit tests or ephemeral environments).
    pub fn in_memory() -> Self {
        Self {
            state: RwLock::new(MemoryState::default()),
            pg: None,
        }
    }

    /// Clears mutable in-memory Envoy sessions, runs, traces, spans, and cooldowns while
    /// preserving registered 24×7 mandate definitions (for ephemeral `PORTICO_DEMO_MODE=1` resets).
    pub fn reset_in_memory(&self) -> usize {
        let mut guard = self.state.write().expect("AgentStore lock poisoned");
        let cleared = guard.sessions.len() + guard.runs.len();
        guard.sessions.clear();
        guard.runs.clear();
        guard.trace_index.clear();
        guard.spans_by_run.clear();
        guard.event_cooldowns.clear();
        cleared
    }

    /// Creates an `AgentStore` backed by `pg`, executing idempotent `AGENT_KERNEL_DDL`
    /// and rehydrating any persisted mandates, sessions, runs, and spans.
    pub fn with_pg(pg: Arc<dyn PgBackend>) -> Self {
        // Best-effort idempotent DDL setup (no-op on InMemoryPgBackend).
        let _ = pg.execute_tx(
            "portico_kernel",
            vec![(AGENT_KERNEL_DDL.to_owned(), Vec::new())],
            Vec::new(),
        );

        let mut mem = MemoryState::default();

        if let Ok(rows) = pg.query_rows(
            "portico_kernel",
            "SELECT definition_json FROM portico_kernel.agent_mandates ORDER BY created_at ASC",
            &[],
        ) {
            for row in rows {
                if let Some(Some(raw)) = row.first()
                    && let Ok(m) = serde_json::from_str::<AgentMandateRecord>(raw)
                {
                    mem.mandates.insert(m.mandate_id.clone(), m);
                }
            }
        }

        if let Ok(rows) = pg.query_rows(
            "portico_kernel",
            "SELECT run_json FROM portico_kernel.agent_runs ORDER BY started_at DESC LIMIT 250",
            &[],
        ) {
            for row in rows {
                if let Some(Some(raw)) = row.first()
                    && let Ok(r) = serde_json::from_str::<AgentRunRecord>(raw)
                {
                    mem.trace_index.insert(r.trace_id.clone(), r.run_id.clone());
                    mem.runs.insert(r.run_id.clone(), r);
                }
            }
        }

        if let Ok(rows) = pg.query_rows(
            "portico_kernel",
            "SELECT span_json FROM portico_kernel.agent_spans ORDER BY run_id ASC, span_seq ASC LIMIT 2000",
            &[],
        ) {
            for row in rows {
                if let Some(Some(raw)) = row.first()
                    && let Ok(s) = serde_json::from_str::<AgentSpanRecord>(raw)
                {
                    mem.spans_by_run
                        .entry(s.run_id.clone())
                        .or_default()
                        .push(s);
                }
            }
        }

        Self {
            state: RwLock::new(mem),
            pg: Some(pg),
        }
    }

    fn pg_exec(&self, sql: &str, params: Vec<SqlParam>) {
        if let Some(pg) = &self.pg {
            let _ = pg.execute_tx("portico_kernel", vec![(sql.to_owned(), params)], Vec::new());
        }
    }

    // ---- Sessions ----

    pub fn upsert_session(&self, session: AgentSessionRecord) {
        if let Ok(msgs_json) = serde_json::to_string(&session.messages) {
            self.pg_exec(
                "INSERT INTO portico_kernel.agent_sessions \
                 (session_id, tenant_id, principal_slug, title, active_route, messages_json, created_at, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8) \
                 ON CONFLICT (session_id) DO UPDATE SET \
                 title = EXCLUDED.title, active_route = EXCLUDED.active_route, \
                 messages_json = EXCLUDED.messages_json, updated_at = EXCLUDED.updated_at",
                vec![
                    SqlParam::Str(session.session_id.clone()),
                    SqlParam::Str(session.tenant_id.clone()),
                    SqlParam::Str(session.principal_slug.clone()),
                    SqlParam::Str(session.title.clone()),
                    SqlParam::Str(session.active_route.clone()),
                    SqlParam::Str(msgs_json),
                    SqlParam::Int(i64::try_from(session.created_at).unwrap_or(0)),
                    SqlParam::Int(i64::try_from(session.updated_at).unwrap_or(0)),
                ],
            );
        }
        if let Ok(mut g) = self.state.write() {
            g.sessions.insert(session.session_id.clone(), session);
        }
    }

    pub fn get_session(&self, session_id: &str) -> Option<AgentSessionRecord> {
        self.state
            .read()
            .ok()
            .and_then(|g| g.sessions.get(session_id).cloned())
    }

    pub fn list_sessions(&self, tenant_id: &str, principal_slug: &str) -> Vec<AgentSessionRecord> {
        let mut items: Vec<AgentSessionRecord> = self
            .state
            .read()
            .map(|g| {
                g.sessions
                    .values()
                    .filter(|s| s.tenant_id == tenant_id && s.principal_slug == principal_slug)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        items.sort_by_key(|b| std::cmp::Reverse(b.updated_at));
        items
    }

    pub fn delete_session(&self, session_id: &str) -> bool {
        self.pg_exec(
            "DELETE FROM portico_kernel.agent_sessions WHERE session_id = $1",
            vec![SqlParam::Str(session_id.to_owned())],
        );
        self.state
            .write()
            .ok()
            .and_then(|mut g| g.sessions.remove(session_id))
            .is_some()
    }

    // ---- Mandates (24×7 Autonomous) ----

    pub fn upsert_mandate(&self, mandate: AgentMandateRecord) {
        if let Ok(def_json) = serde_json::to_string(&mandate) {
            self.pg_exec(
                "INSERT INTO portico_kernel.agent_mandates \
                 (mandate_id, tenant_id, owner_subject, delegation_id, name, domain_scope, autonomy_tier, model_tier, status, definition_json, next_run_at, last_run_at, created_at, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11, $12, $13, $14) \
                 ON CONFLICT (mandate_id) DO UPDATE SET \
                 name = EXCLUDED.name, domain_scope = EXCLUDED.domain_scope, autonomy_tier = EXCLUDED.autonomy_tier, \
                 model_tier = EXCLUDED.model_tier, status = EXCLUDED.status, definition_json = EXCLUDED.definition_json, \
                 next_run_at = EXCLUDED.next_run_at, last_run_at = EXCLUDED.last_run_at, updated_at = EXCLUDED.updated_at",
                vec![
                    SqlParam::Str(mandate.mandate_id.clone()),
                    SqlParam::Str(mandate.tenant_id.clone()),
                    SqlParam::Str(mandate.owner_subject.clone()),
                    SqlParam::Str(mandate.delegation_id.clone()),
                    SqlParam::Str(mandate.name.clone()),
                    SqlParam::Str(mandate.domain_scope.clone()),
                    SqlParam::Str(mandate.autonomy_tier.clone()),
                    SqlParam::Str(mandate.model_tier.clone()),
                    SqlParam::Str(mandate.status.clone()),
                    SqlParam::Str(def_json),
                    SqlParam::Int(i64::try_from(mandate.next_run_at).unwrap_or(0)),
                    SqlParam::Int(i64::try_from(mandate.last_run_at).unwrap_or(0)),
                    SqlParam::Int(i64::try_from(mandate.created_at).unwrap_or(0)),
                    SqlParam::Int(i64::try_from(mandate.updated_at).unwrap_or(0)),
                ],
            );
        }
        if let Ok(mut g) = self.state.write() {
            g.mandates.insert(mandate.mandate_id.clone(), mandate);
        }
    }

    /// Seeds a mandate only if `mandate_id` does not already exist.
    pub fn seed_mandate_if_missing(&self, mandate: AgentMandateRecord) {
        let exists = self
            .state
            .read()
            .is_ok_and(|g| g.mandates.contains_key(&mandate.mandate_id));
        if !exists {
            self.upsert_mandate(mandate);
        }
    }

    pub fn get_mandate(&self, mandate_id: &str) -> Option<AgentMandateRecord> {
        self.state
            .read()
            .ok()
            .and_then(|g| g.mandates.get(mandate_id).cloned())
    }

    pub fn list_mandates(
        &self,
        tenant_id: &str,
        owner_filter: Option<&str>,
    ) -> Vec<AgentMandateRecord> {
        let mut items: Vec<AgentMandateRecord> = self
            .state
            .read()
            .map(|g| {
                g.mandates
                    .values()
                    .filter(|m| m.tenant_id == tenant_id)
                    .filter(|m| owner_filter.is_none_or(|o| m.owner_subject == o))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        items.sort_by(|a, b| a.mandate_id.cmp(&b.mandate_id));
        items
    }

    pub fn set_mandate_status(
        &self,
        mandate_id: &str,
        status: MandateStatus,
    ) -> Result<AgentMandateRecord, AgentError> {
        let mut record = self
            .get_mandate(mandate_id)
            .ok_or_else(|| AgentError::NotFound(format!("mandate '{mandate_id}'")))?;
        status.as_str().clone_into(&mut record.status);
        record.updated_at = now_unix_secs();
        self.upsert_mandate(record.clone());
        Ok(record)
    }

    /// Marks every mandate bound to `delegation_id` as `Revoked` (or restores to `Paused`).
    pub fn sync_delegation_revocation(&self, delegation_id: &str, revoked: bool) {
        let affected: Vec<AgentMandateRecord> = self
            .state
            .read()
            .map(|g| {
                g.mandates
                    .values()
                    .filter(|m| m.delegation_id == delegation_id)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        for mut m in affected {
            let next = if revoked {
                MandateStatus::Revoked
            } else if m.parsed_status() == MandateStatus::Revoked {
                MandateStatus::Active
            } else {
                continue;
            };
            next.as_str().clone_into(&mut m.status);
            m.updated_at = now_unix_secs();
            self.upsert_mandate(m);
        }
    }

    /// Checks and records `(mandate_id, entity_key)` event dedup cooldown.
    /// Returns `true` if allowed to fire, `false` if still inside cooldown window.
    pub fn check_and_record_cooldown(
        &self,
        mandate_id: &str,
        entity_key: &str,
        cooldown_secs: u64,
        now_secs: u64,
    ) -> bool {
        if let Ok(mut g) = self.state.write() {
            let key = (mandate_id.to_owned(), entity_key.to_owned());
            if let Some(&last) = g.event_cooldowns.get(&key)
                && now_secs.saturating_sub(last) < cooldown_secs
            {
                return false;
            }
            g.event_cooldowns.insert(key, now_secs);
            true
        } else {
            false
        }
    }

    /// Computes cumulative token & micro-USD cost spent by `mandate_id` over the last 24 hours.
    pub fn daily_usage_for_mandate(&self, mandate_id: &str, now_secs: u64) -> (u64, u64) {
        let cutoff = now_secs.saturating_sub(86_400);
        self.state.read().map_or((0, 0), |g| {
            g.runs
                .values()
                .filter(|r| {
                    r.mandate_id.as_deref() == Some(mandate_id) && r.started_at >= cutoff
                })
                .fold((0u64, 0u64), |(tok, cost), r| {
                    let u: TokenUsage = r.usage.into();
                    (
                        tok.saturating_add(u.total_tokens()),
                        cost.saturating_add(r.estimated_cost_micros_usd),
                    )
                })
        })
    }

    // ---- Runs & Spans (Traces) ----

    pub fn upsert_run(&self, run: AgentRunRecord) {
        if let Ok(run_json) = serde_json::to_string(&run) {
            self.pg_exec(
                "INSERT INTO portico_kernel.agent_runs \
                 (run_id, trace_id, tenant_id, session_id, mandate_id, mode, actor_id, subject_id, delegation_id, status, model_id, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, estimated_cost_micros_usd, run_json, started_at, finished_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17::jsonb, $18, $19) \
                 ON CONFLICT (run_id) DO UPDATE SET \
                 status = EXCLUDED.status, input_tokens = EXCLUDED.input_tokens, output_tokens = EXCLUDED.output_tokens, \
                 cache_read_tokens = EXCLUDED.cache_read_tokens, cache_write_tokens = EXCLUDED.cache_write_tokens, \
                 estimated_cost_micros_usd = EXCLUDED.estimated_cost_micros_usd, run_json = EXCLUDED.run_json, \
                 finished_at = EXCLUDED.finished_at",
                vec![
                    SqlParam::Str(run.run_id.clone()),
                    SqlParam::Str(run.trace_id.clone()),
                    SqlParam::Str(run.tenant_id.clone()),
                    run.session_id
                        .clone()
                        .map_or(SqlParam::Null, SqlParam::Str),
                    run.mandate_id
                        .clone()
                        .map_or(SqlParam::Null, SqlParam::Str),
                    SqlParam::Str(run.mode.clone()),
                    SqlParam::Str(run.actor_id.clone()),
                    SqlParam::Str(run.subject_id.clone()),
                    run.delegation_id
                        .clone()
                        .map_or(SqlParam::Null, SqlParam::Str),
                    SqlParam::Str(run.status.clone()),
                    SqlParam::Str(run.model_id.clone()),
                    SqlParam::Int(i64::try_from(run.usage.input_tokens).unwrap_or(0)),
                    SqlParam::Int(i64::try_from(run.usage.output_tokens).unwrap_or(0)),
                    SqlParam::Int(i64::try_from(run.usage.cache_read_tokens).unwrap_or(0)),
                    SqlParam::Int(i64::try_from(run.usage.cache_write_tokens).unwrap_or(0)),
                    SqlParam::Int(i64::try_from(run.estimated_cost_micros_usd).unwrap_or(0)),
                    SqlParam::Str(run_json),
                    SqlParam::Int(i64::try_from(run.started_at).unwrap_or(0)),
                    run.finished_at
                        .map_or(SqlParam::Null, |t| SqlParam::Int(i64::try_from(t).unwrap_or(0))),
                ],
            );
        }
        if let Ok(mut g) = self.state.write() {
            g.trace_index.insert(run.trace_id.clone(), run.run_id.clone());
            g.runs.insert(run.run_id.clone(), run);
        }
    }

    pub fn append_span(&self, span: AgentSpanRecord) {
        if let Ok(span_json) = serde_json::to_string(&span) {
            self.pg_exec(
                "INSERT INTO portico_kernel.agent_spans \
                 (span_id, run_id, span_seq, span_kind, name, status, audit_sequence, span_json, latency_ms, started_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10) \
                 ON CONFLICT (span_id) DO NOTHING",
                vec![
                    SqlParam::Str(span.span_id.clone()),
                    SqlParam::Str(span.run_id.clone()),
                    SqlParam::Int(i64::from(span.span_seq)),
                    SqlParam::Str(span.span_kind.clone()),
                    SqlParam::Str(span.name.clone()),
                    SqlParam::Str(span.status.clone()),
                    span.audit_sequence
                        .map_or(SqlParam::Null, |a| SqlParam::Int(i64::try_from(a).unwrap_or(0))),
                    SqlParam::Str(span_json),
                    SqlParam::Int(i64::try_from(span.latency_ms).unwrap_or(0)),
                    SqlParam::Int(i64::try_from(span.started_at).unwrap_or(0)),
                ],
            );
        }
        if let Ok(mut g) = self.state.write() {
            let list = g.spans_by_run.entry(span.run_id.clone()).or_default();
            list.push(span);
            list.sort_by_key(|s| s.span_seq);
        }
    }

    pub fn get_run(&self, run_id: &str) -> Option<AgentRunRecord> {
        self.state.read().ok().and_then(|g| g.runs.get(run_id).cloned())
    }

    pub fn get_trace_by_run_or_trace_id(&self, id: &str) -> Option<AgentTraceDetail> {
        let g = self.state.read().ok()?;
        let run = g
            .runs
            .get(id)
            .or_else(|| g.trace_index.get(id).and_then(|rid| g.runs.get(rid)))?
            .clone();
        let spans = g.spans_by_run.get(&run.run_id).cloned().unwrap_or_default();
        Some(AgentTraceDetail { run, spans })
    }

    pub fn list_runs(&self, filter: &RunListFilter) -> Vec<AgentRunRecord> {
        let limit = if filter.limit == 0 { 50 } else { filter.limit };
        let mut items: Vec<AgentRunRecord> = self
            .state
            .read()
            .map(|g| {
                g.runs
                    .values()
                    .filter(|r| {
                        filter
                            .tenant_id
                            .as_deref()
                            .is_none_or(|t| r.tenant_id == t)
                    })
                    .filter(|r| {
                        filter
                            .subject_id
                            .as_deref()
                            .is_none_or(|s| r.subject_id == s)
                    })
                    .filter(|r| {
                        filter
                            .mandate_id
                            .as_deref()
                            .is_none_or(|m| r.mandate_id.as_deref() == Some(m))
                    })
                    .filter(|r| filter.status.as_deref().is_none_or(|s| r.status == s))
                    .filter(|r| filter.mode.as_deref().is_none_or(|m| r.mode == m))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        items.sort_by(|a, b| {
            b.started_at
                .cmp(&a.started_at)
                .then_with(|| b.run_id.cmp(&a.run_id))
        });
        items.truncate(limit);
        items
    }

    pub fn next_span_seq(&self, run_id: &str) -> u32 {
        self.state
            .read()
            .ok()
            .and_then(|g| g.spans_by_run.get(run_id).map(|v| u32::try_from(v.len()).unwrap_or(0) + 1))
            .unwrap_or(1)
    }

    /// Aggregates high-level KPI metrics for `/agents` and `/home` Envoy Activity portlets.
    pub fn summary_stats(&self, tenant_id: &str, subject_filter: Option<&str>) -> AgentStoreStats {
        let now = now_unix_secs();
        let day_ago = now.saturating_sub(86_400);
        let Ok(g) = self.state.read() else {
            return AgentStoreStats::default();
        };

        let active_mandates = g
            .mandates
            .values()
            .filter(|m| {
                m.tenant_id == tenant_id
                    && subject_filter.is_none_or(|s| m.owner_subject == s)
                    && m.parsed_status() == MandateStatus::Active
            })
            .count();

        let total_mandates = g
            .mandates
            .values()
            .filter(|m| {
                m.tenant_id == tenant_id && subject_filter.is_none_or(|s| m.owner_subject == s)
            })
            .count();

        let mut runs_24h = 0usize;
        let mut pending_hitl = 0usize;
        let mut total_tokens_24h = 0u64;
        let mut total_cost_micros_24h = 0u64;
        let mut autonomous_runs_24h = 0usize;

        for r in g.runs.values().filter(|r| {
            r.tenant_id == tenant_id && subject_filter.is_none_or(|s| r.subject_id == s)
        }) {
            if r.parsed_status() == RunStatus::AwaitingHitl {
                pending_hitl += 1;
            }
            if r.started_at >= day_ago {
                runs_24h += 1;
                if r.parsed_mode().is_autonomous() {
                    autonomous_runs_24h += 1;
                }
                let u: TokenUsage = r.usage.into();
                total_tokens_24h = total_tokens_24h.saturating_add(u.total_tokens());
                total_cost_micros_24h =
                    total_cost_micros_24h.saturating_add(r.estimated_cost_micros_usd);
            }
        }

        AgentStoreStats {
            active_mandates,
            total_mandates,
            runs_24h,
            autonomous_runs_24h,
            pending_hitl,
            total_tokens_24h,
            total_cost_micros_24h,
        }
    }
}

/// Aggregated metrics across mandates and runs for dashboards and `/agents` KPIs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentStoreStats {
    pub active_mandates: usize,
    pub total_mandates: usize,
    pub runs_24h: usize,
    pub autonomous_runs_24h: usize,
    pub pending_hitl: usize,
    pub total_tokens_24h: u64,
    pub total_cost_micros_24h: u64,
}
