//! Zero-dependency core domain ADTs, validated newtypes, guardrail policies,
//! W3C trace correlation, and `PostgreSQL` DDL for the `Portico` Governed AI Agent
//! Runtime (**Envoy**).
//!
//! Designed with idiomatic functional Rust:
//! - Parse-don't-validate newtypes (`AgentRunId`, `AgentSessionId`, `AgentSpanId`,
//!   `MandateId`, `AgentTraceId`)
//! - Algebraic data types for execution modes, autonomy tiers, model tiers,
//!   trigger specs, run statuses, span kinds, and HITL decisions
//! - Pure cost & budget evaluation helpers (no I/O, no external crate dependencies)

use std::fmt;
use std::str::FromStr;

use crate::types::TypeError;

/// Default Anthropic standard model ID (interactive chat, reasoning, SQL, triage).
pub const DEFAULT_MODEL_STANDARD: &str = "claude-sonnet-4-6";

/// Default Anthropic fast model ID (24×7 event monitoring, metadata linting).
pub const DEFAULT_MODEL_FAST: &str = "claude-haiku-4-5";

/// Default Anthropic deep model ID (complex cross-domain arbitration).
pub const DEFAULT_MODEL_DEEP: &str = "claude-opus-4-6";

/// Default display name for the platform's governed AI agent (brand-neutral).
pub const DEFAULT_AGENT_DISPLAY_NAME: &str = "Envoy";

/// Default agent identifier used in `Principal::AgentOnBehalfOf` principals.
pub const DEFAULT_AGENT_ID: &str = "envoy";

/// Maximum length for agent entity identifiers (`AgentRunId`, `MandateId`, etc.).
const MAX_AGENT_ID_LEN: usize = 96;

/// Exact ASCII hex length of a W3C Trace Context `trace-id` (128-bit = 32 hex chars).
pub const W3C_TRACE_ID_LEN: usize = 32;

/// `PostgreSQL` DDL for durable agent sessions, 24×7 autonomous mandates, runs, and traces.
///
/// Mirrors the `portico_kernel` schema convention used by `portico_outbox`, `audit_ledger`, and
/// `workflow_*` tables. Safe to execute idempotently at startup (`CREATE TABLE IF NOT EXISTS`).
pub const AGENT_KERNEL_DDL: &str = "\
CREATE SCHEMA IF NOT EXISTS portico_kernel; \
CREATE TABLE IF NOT EXISTS portico_kernel.agent_sessions ( \
    session_id TEXT PRIMARY KEY, \
    tenant_id TEXT NOT NULL, \
    principal_slug TEXT NOT NULL, \
    title TEXT NOT NULL, \
    active_route TEXT NOT NULL DEFAULT '/', \
    messages_json JSONB NOT NULL DEFAULT '[]'::jsonb, \
    created_at BIGINT NOT NULL, \
    updated_at BIGINT NOT NULL \
); \
CREATE INDEX IF NOT EXISTS idx_agent_sessions_tenant_principal \
    ON portico_kernel.agent_sessions (tenant_id, principal_slug, updated_at DESC); \
CREATE TABLE IF NOT EXISTS portico_kernel.agent_mandates ( \
    mandate_id TEXT PRIMARY KEY, \
    tenant_id TEXT NOT NULL, \
    owner_subject TEXT NOT NULL, \
    delegation_id TEXT NOT NULL, \
    name TEXT NOT NULL, \
    domain_scope TEXT NOT NULL, \
    autonomy_tier TEXT NOT NULL, \
    model_tier TEXT NOT NULL, \
    status TEXT NOT NULL, \
    definition_json JSONB NOT NULL, \
    next_run_at BIGINT NOT NULL DEFAULT 0, \
    last_run_at BIGINT NOT NULL DEFAULT 0, \
    created_at BIGINT NOT NULL, \
    updated_at BIGINT NOT NULL \
); \
CREATE INDEX IF NOT EXISTS idx_agent_mandates_due \
    ON portico_kernel.agent_mandates (tenant_id, status, next_run_at ASC); \
CREATE TABLE IF NOT EXISTS portico_kernel.agent_runs ( \
    run_id TEXT PRIMARY KEY, \
    trace_id TEXT NOT NULL UNIQUE, \
    tenant_id TEXT NOT NULL, \
    session_id TEXT, \
    mandate_id TEXT, \
    mode TEXT NOT NULL, \
    actor_id TEXT NOT NULL, \
    subject_id TEXT NOT NULL, \
    delegation_id TEXT, \
    status TEXT NOT NULL, \
    model_id TEXT NOT NULL, \
    input_tokens BIGINT NOT NULL DEFAULT 0, \
    output_tokens BIGINT NOT NULL DEFAULT 0, \
    cache_read_tokens BIGINT NOT NULL DEFAULT 0, \
    cache_write_tokens BIGINT NOT NULL DEFAULT 0, \
    estimated_cost_micros_usd BIGINT NOT NULL DEFAULT 0, \
    run_json JSONB NOT NULL, \
    started_at BIGINT NOT NULL, \
    finished_at BIGINT \
); \
CREATE INDEX IF NOT EXISTS idx_agent_runs_tenant_started \
    ON portico_kernel.agent_runs (tenant_id, started_at DESC); \
CREATE INDEX IF NOT EXISTS idx_agent_runs_subject_status \
    ON portico_kernel.agent_runs (tenant_id, subject_id, status, started_at DESC); \
CREATE TABLE IF NOT EXISTS portico_kernel.agent_spans ( \
    span_id TEXT PRIMARY KEY, \
    run_id TEXT NOT NULL REFERENCES portico_kernel.agent_runs(run_id) ON DELETE CASCADE, \
    span_seq INTEGER NOT NULL, \
    span_kind TEXT NOT NULL, \
    name TEXT NOT NULL, \
    status TEXT NOT NULL, \
    audit_sequence BIGINT, \
    span_json JSONB NOT NULL, \
    latency_ms BIGINT NOT NULL DEFAULT 0, \
    started_at BIGINT NOT NULL \
); \
CREATE INDEX IF NOT EXISTS idx_agent_spans_run_seq \
    ON portico_kernel.agent_spans (run_id, span_seq ASC);";

// ---------------------------------------------------------------------------
// Validated Newtypes
// ---------------------------------------------------------------------------

fn validate_agent_slug(s: &str) -> Result<(), &'static str> {
    if s.len() > MAX_AGENT_ID_LEN {
        return Err("exceeds maximum length of 96 characters");
    }
    let valid_chars = s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'));
    if !valid_chars {
        return Err("must contain only ASCII letters, digits, '-', '_', '.', or ':'");
    }
    Ok(())
}

fn validate_trace_id(s: &str) -> Result<(), &'static str> {
    if s.len() != W3C_TRACE_ID_LEN {
        return Err("must be exactly 32 lowercase hexadecimal characters");
    }
    if !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("must contain only lowercase hex characters ('0'-'9', 'a'-'f')");
    }
    if s.bytes().all(|b| b == b'0') {
        return Err("cannot be all zeros");
    }
    Ok(())
}

macro_rules! define_agent_id {
    ($(#[$meta:meta])* $name:ident, kind = $kind:literal, validate = $validator:path) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Parses and validates a raw string into this domain identifier.
            pub fn parse(raw: impl AsRef<str>) -> Result<Self, TypeError> {
                let s = raw.as_ref().trim();
                if s.is_empty() {
                    return Err(TypeError::Empty { kind: $kind });
                }
                match $validator(s) {
                    Ok(()) => Ok(Self(s.to_owned())),
                    Err(reason) => Err(TypeError::InvalidFormat {
                        kind: $kind,
                        value: s.to_owned(),
                        reason,
                    }),
                }
            }

            /// Returns the validated inner string slice.
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Consumes the newtype and returns the validated `String`.
            pub fn into_inner(self) -> String {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = TypeError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse(s)
            }
        }

        impl TryFrom<String> for $name {
            type Error = TypeError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::parse(value)
            }
        }
    };
}

define_agent_id!(
    /// Unique identifier for one agent execution run (interactive, inline, or autonomous).
    AgentRunId,
    kind = "AgentRunId",
    validate = validate_agent_slug
);

define_agent_id!(
    /// Unique identifier for a persistent multi-turn Envoy chat session.
    AgentSessionId,
    kind = "AgentSessionId",
    validate = validate_agent_slug
);

define_agent_id!(
    /// Unique identifier for one span inside an `AgentRunTrace`.
    AgentSpanId,
    kind = "AgentSpanId",
    validate = validate_agent_slug
);

define_agent_id!(
    /// Unique identifier for a standing 24×7 delegated autonomous mandate.
    MandateId,
    kind = "MandateId",
    validate = validate_agent_slug
);

define_agent_id!(
    /// W3C Trace Context 128-bit lowercase hexadecimal `trace-id` correlating
    /// agent runs, spans, MCP tool executions, workflows, and `AuditLedger` records.
    AgentTraceId,
    kind = "AgentTraceId",
    validate = validate_trace_id
);

// ---------------------------------------------------------------------------
// Algebraic Data Types
// ---------------------------------------------------------------------------

/// How an agent run was initiated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AgentMode {
    /// Multi-turn interactive conversation in the Envoy sidecar drawer.
    InteractiveChat,
    /// Structured single-purpose AI assist embedded in a portal screen
    /// (e.g., metadata drafting, glossary collision proposal, DQ triage, SQL help).
    InlineAssist,
    /// Autonomous 24×7 run triggered by a domain `CloudEvent` from Outbox/Kafka.
    EventTriggered,
    /// Autonomous 24×7 run triggered by a cron/interval mandate schedule.
    ScheduledAutonomous,
}

impl AgentMode {
    /// Canonical `snake_case` wire label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InteractiveChat => "interactive_chat",
            Self::InlineAssist => "inline_assist",
            Self::EventTriggered => "event_triggered",
            Self::ScheduledAutonomous => "scheduled_autonomous",
        }
    }

    /// Returns `true` for background 24×7 autonomous runs (no live human typing).
    pub const fn is_autonomous(self) -> bool {
        matches!(self, Self::EventTriggered | Self::ScheduledAutonomous)
    }
}

impl fmt::Display for AgentMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AgentMode {
    type Err = TypeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "interactive_chat" => Ok(Self::InteractiveChat),
            "inline_assist" => Ok(Self::InlineAssist),
            "event_triggered" => Ok(Self::EventTriggered),
            "scheduled_autonomous" => Ok(Self::ScheduledAutonomous),
            "" => Err(TypeError::Empty { kind: "AgentMode" }),
            other => Err(TypeError::InvalidFormat {
                kind: "AgentMode",
                value: other.to_owned(),
                reason: "expected interactive_chat, inline_assist, event_triggered, or scheduled_autonomous",
            }),
        }
    }
}

/// Autonomy posture governing what a standing 24×7 mandate is allowed to do
/// without synchronous human interaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AutonomyTier {
    /// Read-only inspection and digest notifications to the delegating user.
    ObserveOnly,
    /// Default safe stewardship tier: investigate, draft metadata/answers/tickets,
    /// send notifications, and initiate workflows; pause in `AwaitingHitl` for any
    /// state-mutating publish/approve action.
    #[default]
    DraftAndPropose,
    /// Opt-in guarded auto-execution of pre-approved low-risk tools within strict
    /// Cedar bounds; still pauses in `AwaitingHitl` for `human_approval_actions`.
    GuardedAutoExecute,
}

impl AutonomyTier {
    /// Canonical `snake_case` wire label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ObserveOnly => "observe_only",
            Self::DraftAndPropose => "draft_and_propose",
            Self::GuardedAutoExecute => "guarded_auto_execute",
        }
    }

    /// Human-readable display label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::ObserveOnly => "Observe & Digest",
            Self::DraftAndPropose => "Draft & Propose",
            Self::GuardedAutoExecute => "Guarded Auto-Execute",
        }
    }

    /// Returns whether this tier permits executing a mutating command tool without
    /// pausing first (subject to Cedar `human_approval_actions` which always pause).
    pub const fn allows_low_risk_commands(self) -> bool {
        matches!(self, Self::GuardedAutoExecute)
    }

    /// Returns whether this tier permits proposing drafts, workflows, and notifications.
    pub const fn allows_proposals(self) -> bool {
        matches!(self, Self::DraftAndPropose | Self::GuardedAutoExecute)
    }
}

impl fmt::Display for AutonomyTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AutonomyTier {
    type Err = TypeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "observe_only" => Ok(Self::ObserveOnly),
            "draft_and_propose" => Ok(Self::DraftAndPropose),
            "guarded_auto_execute" => Ok(Self::GuardedAutoExecute),
            "" => Err(TypeError::Empty {
                kind: "AutonomyTier",
            }),
            other => Err(TypeError::InvalidFormat {
                kind: "AutonomyTier",
                value: other.to_owned(),
                reason: "expected observe_only, draft_and_propose, or guarded_auto_execute",
            }),
        }
    }
}

/// Logical Anthropic Claude model tier routed by task complexity and cost sensitivity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ModelTier {
    /// Fast, cost-efficient model for 24×7 background watchers & metadata linting.
    Fast,
    /// Balanced default for interactive Envoy chat, SQL generation, triage & drafting.
    #[default]
    Standard,
    /// Deep reasoning model for complex cross-domain arbitration & compliance reviews.
    Deep,
}

impl ModelTier {
    /// Canonical wire label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fast => "fast",
            Self::Standard => "standard",
            Self::Deep => "deep",
        }
    }

    /// Default Anthropic model identifier for this tier.
    pub const fn default_model_id(self) -> &'static str {
        match self {
            Self::Fast => DEFAULT_MODEL_FAST,
            Self::Standard => DEFAULT_MODEL_STANDARD,
            Self::Deep => DEFAULT_MODEL_DEEP,
        }
    }

    /// Approximate pricing in micro-USD per 1M tokens `(input, output, cache_read, cache_write)`
    /// for budget accounting and observability.
    pub const fn pricing_micros_per_million(self) -> (u64, u64, u64, u64) {
        match self {
            // Haiku 4.5: $1 / $5 / $0.10 / $1.25 per MTok
            Self::Fast => (1_000_000, 5_000_000, 100_000, 1_250_000),
            // Sonnet 4.6: $3 / $15 / $0.30 / $3.75 per MTok
            Self::Standard => (3_000_000, 15_000_000, 300_000, 3_750_000),
            // Opus 4.6: $15 / $75 / $1.50 / $18.75 per MTok
            Self::Deep => (15_000_000, 75_000_000, 1_500_000, 18_750_000),
        }
    }
}

impl fmt::Display for ModelTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ModelTier {
    type Err = TypeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "fast" => Ok(Self::Fast),
            "standard" => Ok(Self::Standard),
            "deep" => Ok(Self::Deep),
            "" => Err(TypeError::Empty { kind: "ModelTier" }),
            other => Err(TypeError::InvalidFormat {
                kind: "ModelTier",
                value: other.to_owned(),
                reason: "expected fast, standard, or deep",
            }),
        }
    }
}

/// Lifecycle state of a standing 24×7 autonomous mandate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum MandateStatus {
    /// Actively evaluating triggers and executing runs on schedule/events.
    #[default]
    Active,
    /// Temporarily paused by its owner or a governor.
    Paused,
    /// Automatically halted after reaching its daily token or cost cap.
    BudgetExhausted,
    /// Permanently halted because its OBO delegation was revoked.
    Revoked,
}

impl MandateStatus {
    /// Canonical wire label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Paused => "paused",
            Self::BudgetExhausted => "budget_exhausted",
            Self::Revoked => "revoked",
        }
    }
}

impl fmt::Display for MandateStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MandateStatus {
    type Err = TypeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "active" => Ok(Self::Active),
            "paused" => Ok(Self::Paused),
            "budget_exhausted" => Ok(Self::BudgetExhausted),
            "revoked" => Ok(Self::Revoked),
            "" => Err(TypeError::Empty {
                kind: "MandateStatus",
            }),
            other => Err(TypeError::InvalidFormat {
                kind: "MandateStatus",
                value: other.to_owned(),
                reason: "expected active, paused, budget_exhausted, or revoked",
            }),
        }
    }
}

/// Lifecycle status of an individual agent execution run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RunStatus {
    /// Currently executing LLM reasoning or tool invocations.
    Running,
    /// Durably paused awaiting explicit human-in-the-loop approval before a gated tool.
    AwaitingHitl,
    /// Finished cleanly with a grounded answer or autonomous action summary.
    Completed,
    /// Halted because all planned actions were denied by Cedar policy.
    Denied,
    /// Halted because the run or mandate reached a step, token, or cost guardrail.
    BudgetExceeded,
    /// Aborted mid-flight because the OBO delegation or policy epoch was revoked.
    Revoked,
    /// Terminated with an unrecoverable runtime or provider error.
    Failed,
}

impl RunStatus {
    /// Canonical wire label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::AwaitingHitl => "awaiting_hitl",
            Self::Completed => "completed",
            Self::Denied => "denied",
            Self::BudgetExceeded => "budget_exceeded",
            Self::Revoked => "revoked",
            Self::Failed => "failed",
        }
    }

    /// Returns `true` if no further execution transitions can happen.
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Denied | Self::BudgetExceeded | Self::Revoked | Self::Failed
        )
    }
}

impl fmt::Display for RunStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RunStatus {
    type Err = TypeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "running" => Ok(Self::Running),
            "awaiting_hitl" => Ok(Self::AwaitingHitl),
            "completed" => Ok(Self::Completed),
            "denied" => Ok(Self::Denied),
            "budget_exceeded" => Ok(Self::BudgetExceeded),
            "revoked" => Ok(Self::Revoked),
            "failed" => Ok(Self::Failed),
            "" => Err(TypeError::Empty { kind: "RunStatus" }),
            other => Err(TypeError::InvalidFormat {
                kind: "RunStatus",
                value: other.to_owned(),
                reason: "expected running, awaiting_hitl, completed, denied, budget_exceeded, revoked, or failed",
            }),
        }
    }
}

/// Discriminator for ordered waterfall spans recorded inside an agent run trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpanKind {
    /// Initial trigger context (chat prompt, UI assist button, event ID, or cron tick).
    Trigger,
    /// Security snapshot (`actor_id`, `subject_id`, `delegation_id`, `policy_epoch`).
    AuthSnapshot,
    /// One Anthropic LLM request/response turn with token and prompt-cache accounting.
    LlmTurn,
    /// One governed MCP or built-in tool invocation correlated with `AuditLedger`.
    ToolCall,
    /// Human-in-the-loop pause, approval, or rejection checkpoint.
    HitlGate,
    /// Observable artifact created (suggestion, glossary draft, ticket, etc.).
    SideEffect,
    /// Durable workflow instance initiated by the agent.
    WorkflowInitiated,
    /// Notification or `@domain` routed message pushed to humans.
    NotificationSent,
    /// Guardrail warning or budget cap stop.
    BudgetAlert,
    /// Mid-flight abort triggered by OBO revocation.
    Revoked,
    /// Error span recording a tool or provider failure.
    Error,
}

impl SpanKind {
    /// Canonical wire label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trigger => "trigger",
            Self::AuthSnapshot => "auth_snapshot",
            Self::LlmTurn => "llm_turn",
            Self::ToolCall => "tool_call",
            Self::HitlGate => "hitl_gate",
            Self::SideEffect => "side_effect",
            Self::WorkflowInitiated => "workflow_initiated",
            Self::NotificationSent => "notification_sent",
            Self::BudgetAlert => "budget_alert",
            Self::Revoked => "revoked",
            Self::Error => "error",
        }
    }
}

impl fmt::Display for SpanKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explicit human decision on a paused `AwaitingHitl` run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HitlDecision {
    /// Approve the gated tool call and resume execution.
    Approved,
    /// Reject the gated tool call and terminate the run cleanly.
    Rejected,
}

impl HitlDecision {
    /// Canonical wire label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Rejected => "rejected",
        }
    }
}

impl FromStr for HitlDecision {
    type Err = TypeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "approved" | "approve" => Ok(Self::Approved),
            "rejected" | "reject" => Ok(Self::Rejected),
            "" => Err(TypeError::Empty {
                kind: "HitlDecision",
            }),
            other => Err(TypeError::InvalidFormat {
                kind: "HitlDecision",
                value: other.to_owned(),
                reason: "expected approved or rejected",
            }),
        }
    }
}

/// How a standing 24×7 mandate is triggered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TriggerSpec {
    /// Fires when matching domain events arrive on Outbox/Kafka (with dedup cooldown).
    EventSubscription {
        /// Event topic/type patterns (e.g. `dq.incident.opened`, `metadata.flagged_unclear`).
        event_types: Vec<String>,
        /// Minimum seconds before re-triggering for the same `(mandate_id, entity_id)`.
        cooldown_secs: u64,
    },
    /// Fires periodically on an interval (or cron expression descriptor).
    CronSchedule {
        /// Execution cadence in seconds (minimum 60s in production, smaller allowed in tests).
        interval_secs: u64,
        /// Human-readable schedule expression (e.g., `"0 2 * * *"` or `"Every 60m"`).
        schedule_label: String,
    },
    /// Invoked explicitly on demand via `"Run Now"` or API.
    ManualOnly,
}

// ---------------------------------------------------------------------------
// Token Usage & Guardrail Budgets
// ---------------------------------------------------------------------------

/// Cumulative Anthropic token accounting across one turn or full agent run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TokenUsage {
    /// Uncached prompt input tokens.
    pub input_tokens: u64,
    /// Generated output tokens (including thinking tokens).
    pub output_tokens: u64,
    /// Prompt tokens served from Anthropic ephemeral prompt cache.
    pub cache_read_tokens: u64,
    /// Prompt tokens written into Anthropic ephemeral prompt cache.
    pub cache_write_tokens: u64,
}

impl TokenUsage {
    /// Accumulates another turn's token counts into `self`.
    pub fn add_assign(&mut self, other: Self) {
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        self.cache_read_tokens = self
            .cache_read_tokens
            .saturating_add(other.cache_read_tokens);
        self.cache_write_tokens = self
            .cache_write_tokens
            .saturating_add(other.cache_write_tokens);
    }

    /// Total billed tokens across input, output, and cache activity.
    pub const fn total_tokens(self) -> u64 {
        self.input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.cache_read_tokens)
            .saturating_add(self.cache_write_tokens)
    }

    /// Estimates cost in micro-USD (`1_000_000` = \$1.00) using `model_tier` rates.
    pub const fn estimated_cost_micros_usd(self, model_tier: ModelTier) -> u64 {
        let (in_rate, out_rate, read_rate, write_rate) = model_tier.pricing_micros_per_million();
        let in_cost = self.input_tokens.saturating_mul(in_rate) / 1_000_000;
        let out_cost = self.output_tokens.saturating_mul(out_rate) / 1_000_000;
        let read_cost = self.cache_read_tokens.saturating_mul(read_rate) / 1_000_000;
        let write_cost = self.cache_write_tokens.saturating_mul(write_rate) / 1_000_000;
        in_cost
            .saturating_add(out_cost)
            .saturating_add(read_cost)
            .saturating_add(write_cost)
    }
}

/// Hard safety and spend guardrails enforced by `AgentEngine` on every turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetPolicy {
    /// Maximum `ReAct` tool-use iterations in a single run.
    pub max_steps_per_run: usize,
    /// Maximum output tokens requested per Anthropic turn.
    pub max_output_tokens_per_turn: u32,
    /// Maximum cumulative tokens allowed per 24h window for a mandate.
    pub daily_token_budget: u64,
    /// Maximum estimated daily spend in micro-USD (`5_000_000` = \$5.00).
    pub daily_cost_cap_micros_usd: u64,
    /// Maximum state-mutating tool executions allowed per hour.
    pub max_mutations_per_hour: u32,
    /// Consecutive tool errors before tripping the circuit breaker.
    pub max_consecutive_tool_errors: usize,
}

impl BudgetPolicy {
    /// Default guardrail bounds for synchronous interactive chat sessions.
    pub const fn interactive_default() -> Self {
        Self {
            max_steps_per_run: 10,
            max_output_tokens_per_turn: 2_048,
            daily_token_budget: 500_000,
            daily_cost_cap_micros_usd: 5_000_000,
            max_mutations_per_hour: 20,
            max_consecutive_tool_errors: 5,
        }
    }

    /// Default guardrail bounds for 24×7 autonomous mandates.
    pub const fn autonomous_default() -> Self {
        Self {
            max_steps_per_run: 10,
            max_output_tokens_per_turn: 1_536,
            daily_token_budget: 250_000,
            daily_cost_cap_micros_usd: 2_000_000,
            max_mutations_per_hour: 10,
            max_consecutive_tool_errors: 3,
        }
    }

    /// Checks whether adding `usage` would exceed the daily token or spend budget.
    pub const fn check_daily_budget(
        self,
        daily_tokens_used: u64,
        daily_cost_micros_used: u64,
        additional: TokenUsage,
        tier: ModelTier,
    ) -> Result<(), BudgetViolation> {
        let next_tokens = daily_tokens_used.saturating_add(additional.total_tokens());
        if next_tokens > self.daily_token_budget {
            return Err(BudgetViolation::DailyTokensExceeded {
                used: next_tokens,
                limit: self.daily_token_budget,
            });
        }
        let next_cost =
            daily_cost_micros_used.saturating_add(additional.estimated_cost_micros_usd(tier));
        if next_cost > self.daily_cost_cap_micros_usd {
            return Err(BudgetViolation::DailyCostExceeded {
                used_micros: next_cost,
                limit_micros: self.daily_cost_cap_micros_usd,
            });
        }
        Ok(())
    }
}

impl Default for BudgetPolicy {
    fn default() -> Self {
        Self::interactive_default()
    }
}

/// Specific guardrail violation halting an agent run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetViolation {
    /// Run exceeded `max_steps_per_run`.
    MaxStepsExceeded { steps: usize, limit: usize },
    /// Daily token budget exceeded.
    DailyTokensExceeded { used: u64, limit: u64 },
    /// Daily spend cap exceeded.
    DailyCostExceeded { used_micros: u64, limit_micros: u64 },
    /// Hourly mutation limit exceeded.
    HourlyMutationsExceeded { count: u32, limit: u32 },
    /// Tool error circuit breaker tripped.
    ConsecutiveToolErrors { count: usize, limit: usize },
}

impl fmt::Display for BudgetViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::MaxStepsExceeded { steps, limit } => {
                write!(f, "run step budget exceeded ({steps}/{limit})")
            }
            Self::DailyTokensExceeded { used, limit } => {
                write!(f, "daily token budget exceeded ({used}/{limit} tokens)")
            }
            Self::DailyCostExceeded {
                used_micros,
                limit_micros,
            } => {
                write!(
                    f,
                    "daily cost cap exceeded (${}.{:04}/${}.{:04})",
                    used_micros / 1_000_000,
                    (used_micros % 1_000_000) / 100,
                    limit_micros / 1_000_000,
                    (limit_micros % 1_000_000) / 100
                )
            }
            Self::HourlyMutationsExceeded { count, limit } => {
                write!(f, "hourly mutation budget exceeded ({count}/{limit})")
            }
            Self::ConsecutiveToolErrors { count, limit } => {
                write!(
                    f,
                    "tool error circuit breaker tripped ({count}/{limit} consecutive failures)"
                )
            }
        }
    }
}

/// Domain error surfaced by the agent subsystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentError {
    /// Invalid domain identifier or configuration field.
    Validation(String),
    /// OBO delegation or global policy epoch was revoked.
    OboRevoked {
        delegation_id: String,
        reason: String,
    },
    /// Caller lacks Cedar authorization for the requested agent operation.
    Forbidden(String),
    /// A safety or spend guardrail halted execution.
    Budget(BudgetViolation),
    /// Requested session, mandate, or run was not found.
    NotFound(String),
    /// Invalid state transition (e.g., approving a run not in `AwaitingHitl`).
    InvalidState(String),
    /// Upstream Anthropic provider or HTTP transport error.
    Provider(String),
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(msg) => write!(f, "agent validation error: {msg}"),
            Self::OboRevoked {
                delegation_id,
                reason,
            } => write!(f, "OBO delegation '{delegation_id}' revoked: {reason}"),
            Self::Forbidden(msg) => write!(f, "agent action forbidden: {msg}"),
            Self::Budget(v) => write!(f, "agent guardrail triggered: {v}"),
            Self::NotFound(msg) => write!(f, "agent entity not found: {msg}"),
            Self::InvalidState(msg) => write!(f, "invalid agent state transition: {msg}"),
            Self::Provider(msg) => write!(f, "LLM provider error: {msg}"),
        }
    }
}

impl std::error::Error for AgentError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validated_newtypes_enforce_invariants() {
        assert!(AgentRunId::parse("run-2026-0001").is_ok());
        assert!(AgentRunId::parse("").is_err());
        assert!(AgentRunId::parse("run with spaces").is_err());

        assert!(MandateId::parse("mandate:ig:nightly-linter").is_ok());
        assert!(AgentSessionId::parse("sess-alice-01").is_ok());

        let trace = AgentTraceId::parse("0123456789abcdef0123456789abcdef");
        assert!(trace.is_ok());
        assert!(AgentTraceId::parse("00000000000000000000000000000000").is_err());
        assert!(AgentTraceId::parse("0123456789ABCDEF0123456789ABCDEF").is_err());
        assert!(AgentTraceId::parse("short").is_err());
    }

    #[test]
    fn token_usage_cost_and_budget_guardrails() {
        let usage = TokenUsage {
            input_tokens: 100_000,
            output_tokens: 10_000,
            cache_read_tokens: 500_000,
            cache_write_tokens: 0,
        };
        // Standard (Sonnet 4.6): 0.1M*$3 ($0.30) + 0.01M*$15 ($0.15) + 0.5M*$0.30 ($0.15) = $0.60 = 600_000 micros
        assert_eq!(usage.estimated_cost_micros_usd(ModelTier::Standard), 600_000);
        assert_eq!(usage.total_tokens(), 610_000);

        let policy = BudgetPolicy::autonomous_default();
        let err = policy
            .check_daily_budget(0, 0, usage, ModelTier::Standard)
            .unwrap_err();
        assert!(matches!(err, BudgetViolation::DailyTokensExceeded { .. }));
    }

    #[test]
    fn autonomy_tier_and_status_roundtrip() {
        for tier in [
            AutonomyTier::ObserveOnly,
            AutonomyTier::DraftAndPropose,
            AutonomyTier::GuardedAutoExecute,
        ] {
            let parsed: AutonomyTier = tier.as_str().parse().expect("valid tier");
            assert_eq!(parsed, tier);
        }
        assert!(!AutonomyTier::DraftAndPropose.allows_low_risk_commands());
        assert!(AutonomyTier::DraftAndPropose.allows_proposals());
        assert!(AutonomyTier::GuardedAutoExecute.allows_low_risk_commands());
        assert!(RunStatus::Completed.is_terminal());
        assert!(!RunStatus::AwaitingHitl.is_terminal());
    }
}
