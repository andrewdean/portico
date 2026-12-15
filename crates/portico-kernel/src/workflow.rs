//! Durable `PostgreSQL` & In-Memory Workflow Engine Store (`portico-kernel`).
//!
//! Bridges the pure, compile-time typestate state machine in [`portico_core::workflow`]
//! (`WorkflowInstance<Pending | Active | Terminated>`, [`ValidatedWorkflowDef`],
//! [`FormSchema`]) to durable transactional persistence:
//! - [`WorkflowStore`]: Backend-agnostic trait for registering definitions, starting instances,
//!   querying role/scope-filtered task inboxes, claiming/submitting tasks with typed form
//!   validation and optimistic concurrency, sweeping due SLA/delay timers, and cancelling
//!   workflows.
//! - [`InMemoryWorkflowStore`]: Zero-config `RwLock`-protected reference implementation with
//!   full parity for unit tests and local development.
//! - [`PostgresWorkflowStore`]: Native zero-dependency `PostgreSQL` 16 implementation reusing
//!   the `PGv3` SCRAM-SHA-256 wire client with atomic `BEGIN ... COMMIT` transitions,
//!   `WHERE instance_id = $1 AND version = $2` optimistic locking, `FOR UPDATE SKIP LOCKED`
//!   timer sweeps, immutable `portico_kernel.workflow_events`, and atomic `portico_kernel.portico_outbox`
//!   (`valkey_pubsub` `workflow_updated`) notifications.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};

use portico_core::{
    ActiveToken, AssigneeTarget, BranchId, ChildWorkflowLink, DomainScope, FieldValidationError,
    ForkJoinState, FormSchema, JsonValue, ParsedFormSubmission, Pending, PersistedWorkflow,
    RecipientSpec, RoleName, ScheduledTimer, StepId, SubWorkflowBranch, TaskId, TaskKind,
    TaskOutcome, TaskRecord, TaskStatus, TimerId, TimerKind, UserId, Validated,
    ValidatedWorkflowDef, WorkflowDefId, WorkflowEffect, WorkflowExecError, WorkflowInstance,
    WorkflowInstanceId, WorkflowInstanceSnapshot, WorkflowNode, WorkflowStatus,
    WorkflowTransitionResult, WorkflowVersion,
};

use crate::adapters::postgres::{PgConfig, PgTx, PostgresPgBackend};
use crate::storage::SqlParam;

// ---------------------------------------------------------------------------
// 1. Error ADT & View / Event DTOs
// ---------------------------------------------------------------------------

/// Domain error ADT returned by [`WorkflowStore`] implementations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkflowStoreError {
    /// Referenced workflow definition (or specific version) does not exist for the tenant.
    DefinitionNotFound(String),
    /// Referenced workflow instance does not exist for the tenant.
    InstanceNotFound(String),
    /// Referenced workflow task does not exist for the tenant.
    TaskNotFound(String),
    /// Untrusted start or task form JSON failed [`FormSchema::parse_submission_json`].
    ValidationFailed(Vec<FieldValidationError>),
    /// Optimistic concurrency version check failed.
    Conflict {
        /// Version expected by the caller.
        expected_version: u64,
        /// Actual persisted version in the store.
        actual_version: u64,
    },
    /// Caller is forbidden from performing the requested workflow action.
    Forbidden(String),
    /// Pure workflow execution invariant failed (`SoD`, quorum, unauthorized actor, etc.).
    Execution(WorkflowExecError),
    /// Malformed request parameters or invalid transition precondition.
    InvalidInput(String),
    /// Underlying persistence/wire-protocol failure.
    Storage(String),
}

impl fmt::Display for WorkflowStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DefinitionNotFound(msg) => write!(f, "workflow definition not found: {msg}"),
            Self::InstanceNotFound(msg) => write!(f, "workflow instance not found: {msg}"),
            Self::TaskNotFound(msg) => write!(f, "workflow task not found: {msg}"),
            Self::ValidationFailed(errs) => {
                let summary: Vec<String> = errs.iter().map(ToString::to_string).collect();
                write!(f, "form validation failed: {}", summary.join("; "))
            }
            Self::Conflict {
                expected_version,
                actual_version,
            } => write!(
                f,
                "workflow concurrency conflict: expected version {expected_version}, actual {actual_version}"
            ),
            Self::Forbidden(msg) => write!(f, "workflow action forbidden: {msg}"),
            Self::Execution(err) => write!(f, "{err}"),
            Self::InvalidInput(msg) => write!(f, "invalid workflow input: {msg}"),
            Self::Storage(msg) => write!(f, "workflow storage error: {msg}"),
        }
    }
}

impl std::error::Error for WorkflowStoreError {}

impl From<WorkflowExecError> for WorkflowStoreError {
    fn from(value: WorkflowExecError) -> Self {
        Self::Execution(value)
    }
}

/// Persisted append-only audit/history event from `portico_kernel.workflow_events`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowEventRecord {
    /// Monotonic event sequence number.
    pub seq: u64,
    /// Owning workflow instance identifier.
    pub instance_id: WorkflowInstanceId,
    /// Tenant identifier.
    pub tenant_id: String,
    /// Canonical event kind (e.g. `"workflow_started"`, `"task_completed"`, `"task_escalated"`).
    pub event_kind: String,
    /// Associated step identifier (or empty string for instance-level events).
    pub step_id: String,
    /// Optional associated task identifier.
    pub task_id: Option<String>,
    /// Actor identifier (`"system"` for automated/timer transitions).
    pub actor_id: String,
    /// Structured JSON event payload.
    pub payload_json: String,
    /// Recording timestamp in Unix epoch seconds.
    pub recorded_at_unix: u64,
}

/// Concise per-node summary for rendering workflow progress / DAG visualizers in the portal UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowNodeSummary {
    /// Step identifier in the workflow definition.
    pub step_id: StepId,
    /// Canonical node kind (`approval`, `acknowledgement`, `human_task`, `service_task`,
    /// `exclusive_branch`, `parallel_fork`, `delay`, `terminal`).
    pub kind: &'static str,
    /// Human-readable title or step label.
    pub title: String,
    /// Instance-scoped execution status (`pending`, `active`, `completed`, `skipped`, `expired`, `cancelled`).
    pub status: &'static str,
    /// Outgoing transition target step identifiers.
    pub next_steps: Vec<StepId>,
}

/// Enriched human/approval/acknowledgement task view hydrated with workflow context & form schema.
#[derive(Debug, Clone, PartialEq)]
pub struct WorkflowTaskView {
    /// Underlying persisted task record.
    pub task: TaskRecord,
    /// Owning workflow definition identifier.
    pub def_id: WorkflowDefId,
    /// Human-readable workflow definition title.
    pub def_title: String,
    /// Current lifecycle status of the owning workflow instance.
    pub instance_status: WorkflowStatus,
    /// Current optimistic concurrency version of the owning workflow instance.
    pub instance_version: u64,
    /// Organizational domain scope of the task/instance.
    pub domain_scope: DomainScope,
    /// JSON object of initial form field values hydrated from `state_json` via `binding.read_from`.
    pub hydrated_values_json: String,
    /// Associated declarative [`FormSchema`], if the step binds a form.
    pub form_schema: Option<FormSchema>,
    /// Valid [`TaskOutcome`]s accepted when submitting this task.
    pub allowed_outcomes: Vec<TaskOutcome>,
}

/// Enriched workflow instance view combining snapshot, tasks, timers, events, and DAG node summaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowInstanceView {
    /// Full persisted workflow instance snapshot.
    pub snapshot: WorkflowInstanceSnapshot,
    /// Human-readable title of the workflow definition.
    pub def_title: String,
    /// All materialized tasks (active and historical).
    pub tasks: Vec<TaskRecord>,
    /// All scheduled and historical timers.
    pub timers: Vec<ScheduledTimer>,
    /// Ordered append-only event log for this instance.
    pub events: Vec<WorkflowEventRecord>,
    /// Per-node execution summaries in definition declaration order.
    pub node_summaries: Vec<WorkflowNodeSummary>,
}

/// Report entry returned by [`WorkflowStore::sweep_due_timers`] for each fired timer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FiredTimerReport {
    /// Identifier of the fired timer.
    pub timer_id: TimerId,
    /// Owning workflow instance identifier.
    pub instance_id: WorkflowInstanceId,
    /// Optional associated task identifier (`None` for `Delay` timers).
    pub task_id: Option<TaskId>,
    /// Kind of timer that fired.
    pub kind: TimerKind,
    /// Escalation tier (`1..=N` for escalations, `0` otherwise).
    pub tier: u16,
    /// Concise summary of the state transition produced by this timer.
    pub outcome_summary: String,
}

// ---------------------------------------------------------------------------
// 2. Durable WorkflowStore Trait
// ---------------------------------------------------------------------------

/// Durable persistence and execution facade for the `Portico` Workflow Engine.
pub trait WorkflowStore: Send + Sync {
    /// Registers (or idempotently updates) a [`ValidatedWorkflowDef`] for `tenant_id`.
    fn register_definition(
        &self,
        tenant_id: &str,
        def: ValidatedWorkflowDef,
    ) -> Result<(), WorkflowStoreError>;

    /// Lists all registered workflow definitions for `tenant_id`.
    fn list_definitions(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<ValidatedWorkflowDef>, WorkflowStoreError>;

    /// Returns the highest-versioned [`ValidatedWorkflowDef`] for `(tenant_id, def_id)`.
    fn latest_definition(
        &self,
        tenant_id: &str,
        def_id: &WorkflowDefId,
    ) -> Result<Option<ValidatedWorkflowDef>, WorkflowStoreError>;

    /// Returns a specific `(def_id, version)` definition for `tenant_id`.
    fn get_definition(
        &self,
        tenant_id: &str,
        def_id: &WorkflowDefId,
        version: WorkflowVersion,
    ) -> Result<Option<ValidatedWorkflowDef>, WorkflowStoreError>;

    /// Starts a new workflow instance from the latest registered version of `def_id`.
    ///
    /// If the definition declares a `start_form_schema_id`, `initial_values_json` is parsed and
    /// validated through [`FormSchema::parse_submission_json`] before creating the instance.
    fn start_instance(
        &self,
        tenant_id: &str,
        def_id: &WorkflowDefId,
        initiator_id: &UserId,
        scope: DomainScope,
        initial_values_json: &str,
        now_unix: u64,
    ) -> Result<WorkflowInstanceView, WorkflowStoreError> {
        self.start_instance_with_effects(
            tenant_id,
            def_id,
            initiator_id,
            scope,
            initial_values_json,
            now_unix,
        )
        .map(|(view, _)| view)
    }

    /// Same as [`Self::start_instance`], also returning all emitted [`WorkflowEffect`]s
    /// (such as [`WorkflowEffect::SpawnSubWorkflows`]) for immediate coordination.
    fn start_instance_with_effects(
        &self,
        tenant_id: &str,
        def_id: &WorkflowDefId,
        initiator_id: &UserId,
        scope: DomainScope,
        initial_values_json: &str,
        now_unix: u64,
    ) -> Result<(WorkflowInstanceView, Vec<WorkflowEffect>), WorkflowStoreError>;

    /// Starts a linked child workflow instance from the latest registered version of `def_id`,
    /// associating it with `(parent_instance_id, parent_branch_id)` via
    /// [`WorkflowInstance::with_parent`] and returning its view plus emitted [`WorkflowEffect`]s.
    #[allow(clippy::too_many_arguments)]
    fn start_child_instance(
        &self,
        tenant_id: &str,
        def_id: &WorkflowDefId,
        initiator: UserId,
        initial_values_json: &str,
        parent_instance_id: WorkflowInstanceId,
        parent_branch_id: BranchId,
        now_unix: u64,
    ) -> Result<(WorkflowInstanceView, Vec<WorkflowEffect>), WorkflowStoreError>;

    /// Registers (or updates) a spawned [`ChildWorkflowLink`] on an active parent workflow instance.
    fn register_child_link(
        &self,
        tenant_id: &str,
        parent_instance_id: &WorkflowInstanceId,
        link: ChildWorkflowLink,
    ) -> Result<WorkflowInstanceView, WorkflowStoreError>;

    /// Notifies a parent workflow instance that one of its spawned children reached a terminal
    /// status (`Completed`, `Rejected`, `Cancelled`, or `Expired`), advancing the parent through
    /// `join_next` or `on_child_rejected` when satisfied.
    ///
    /// Returns `Ok(None)` when the parent instance is missing or already terminated.
    fn notify_parent_child_terminal(
        &self,
        tenant_id: &str,
        parent_instance_id: &WorkflowInstanceId,
        child_instance_id: &WorkflowInstanceId,
        child_status: WorkflowStatus,
        child_context_json: Option<&str>,
        now_unix: u64,
    ) -> Result<Option<(WorkflowInstanceView, Vec<WorkflowEffect>)>, WorkflowStoreError>;

    /// Retrieves a full [`WorkflowInstanceView`] by `(tenant_id, instance_id)`.
    fn get_instance(
        &self,
        tenant_id: &str,
        instance_id: &WorkflowInstanceId,
    ) -> Result<Option<WorkflowInstanceView>, WorkflowStoreError>;

    /// Lists all workflow instances for `tenant_id` (most recently started first).
    fn list_instances(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<WorkflowInstanceView>, WorkflowStoreError>;

    /// Lists tasks visible/actionable for the given principal `(user_id, effective_roles, scope)`.
    fn list_tasks_for_principal(
        &self,
        tenant_id: &str,
        user_id: &str,
        effective_roles: &[RoleName],
        scope: &DomainScope,
        include_closed: bool,
    ) -> Result<Vec<WorkflowTaskView>, WorkflowStoreError>;

    /// Lists all tasks for `tenant_id` (optionally including closed tasks).
    fn list_all_tasks(
        &self,
        tenant_id: &str,
        include_closed: bool,
    ) -> Result<Vec<WorkflowTaskView>, WorkflowStoreError>;

    /// Retrieves a hydrated [`WorkflowTaskView`] by `(tenant_id, task_id)`.
    fn get_task_view(
        &self,
        tenant_id: &str,
        task_id: &TaskId,
    ) -> Result<Option<WorkflowTaskView>, WorkflowStoreError>;

    /// Claims an open or escalated task for `actor_id`.
    fn claim_task(
        &self,
        tenant_id: &str,
        task_id: &TaskId,
        actor_id: &UserId,
        effective_roles: &[RoleName],
        now_unix: u64,
    ) -> Result<WorkflowTaskView, WorkflowStoreError>;

    /// Reassigns or delegates an active task to a new role or user target.
    #[allow(clippy::too_many_arguments)]
    fn reassign_task(
        &self,
        tenant_id: &str,
        task_id: &TaskId,
        actor_id: &UserId,
        new_assignee: AssigneeTarget,
        reason: &str,
        expected_version: Option<u64>,
        now_unix: u64,
    ) -> Result<WorkflowTaskView, WorkflowStoreError>;

    /// Validates form inputs, checks optimistic concurrency, applies a task decision via
    /// [`WorkflowInstance::apply_task_submission`], and commits all resulting effects atomically.
    #[allow(clippy::too_many_arguments)]
    fn submit_task(
        &self,
        tenant_id: &str,
        task_id: &TaskId,
        actor_id: &UserId,
        effective_roles: &[RoleName],
        outcome: TaskOutcome,
        raw_values_json: &str,
        expected_version: Option<u64>,
        now_unix: u64,
    ) -> Result<WorkflowInstanceView, WorkflowStoreError>;

    /// Sweeps and fires up to `limit` due timers (`fire_at <= now_unix`) across all active instances.
    fn sweep_due_timers(
        &self,
        now_unix: u64,
        limit: usize,
    ) -> Result<Vec<FiredTimerReport>, WorkflowStoreError>;

    /// Cancels an active workflow instance, closing all open tasks and pending timers.
    fn cancel_instance(
        &self,
        tenant_id: &str,
        instance_id: &WorkflowInstanceId,
        actor_id: &UserId,
        reason: &str,
        now_unix: u64,
    ) -> Result<WorkflowInstanceView, WorkflowStoreError>;

    /// Merges a JSON object patch recursively into a workflow instance's `state_json`
    /// (for example, enriching downstream task context after an automated `ServiceTask`
    /// or inbound external webhook such as `ServiceNow`).
    fn merge_instance_state_json(
        &self,
        tenant_id: &str,
        instance_id: &WorkflowInstanceId,
        patch_json: &str,
        now_unix: u64,
    ) -> Result<WorkflowInstanceView, WorkflowStoreError>;

    /// Clears all workflow instances and events while preserving registered definitions
    /// (used strictly by `PORTICO_DEMO_MODE=1` ephemeral demo resets).
    fn clear_instances(&self) -> Result<usize, WorkflowStoreError> {
        Ok(0)
    }

    /// Returns the short driver identifier (`"in-memory"` or `"postgres-v3"`).
    fn backend_name(&self) -> &'static str;
}

// ---------------------------------------------------------------------------
// 3. Shared Pure Domain Helpers
// ---------------------------------------------------------------------------

fn snapshot_from_transition(res: WorkflowTransitionResult) -> WorkflowInstanceSnapshot {
    match res {
        WorkflowTransitionResult::RemainsActive(inst) => inst.to_snapshot(),
        WorkflowTransitionResult::Finished(inst) => inst.to_snapshot(),
    }
}

fn merge_json_values(target: &mut JsonValue, patch: JsonValue) {
    match (target, patch) {
        (JsonValue::Object(t_map), JsonValue::Object(p_map)) => {
            for (k, v) in p_map {
                match t_map.get_mut(&k) {
                    Some(existing) => merge_json_values(existing, v),
                    None => {
                        t_map.insert(k, v);
                    }
                }
            }
        }
        (slot, replacement) => {
            *slot = replacement;
        }
    }
}

fn merge_state_json_str(existing_json: &str, patch_json: &str) -> Result<String, WorkflowStoreError> {
    let patch = JsonValue::parse(patch_json)
        .map_err(|e| WorkflowStoreError::InvalidInput(format!("invalid state patch JSON: {e}")))?;
    if !matches!(patch, JsonValue::Object(_)) {
        return Err(WorkflowStoreError::InvalidInput(
            "workflow state patch must be a JSON object".to_owned(),
        ));
    }
    let mut base = if existing_json.trim().is_empty() {
        JsonValue::Object(BTreeMap::new())
    } else {
        JsonValue::parse(existing_json).unwrap_or_else(|_| JsonValue::Object(BTreeMap::new()))
    };
    merge_json_values(&mut base, patch);
    Ok(base.to_compact_string())
}

fn prepare_initial_state_json(
    def: &ValidatedWorkflowDef,
    initial_values_json: &str,
    now_unix: u64,
) -> Result<String, WorkflowStoreError> {
    if let Some(start_fid) = def.start_form_schema_id() {
        let schema = def.form_schema(start_fid).ok_or_else(|| {
            WorkflowStoreError::Storage(format!(
                "validated definition '{}' missing start form schema '{start_fid}'",
                def.id()
            ))
        })?;
        let parsed = schema
            .parse_submission_json(initial_values_json, now_unix)
            .map_err(WorkflowStoreError::ValidationFailed)?;
        schema
            .apply_submission_to_state_json("{}", &parsed)
            .map_err(WorkflowStoreError::InvalidInput)
    } else if initial_values_json.trim().is_empty() {
        Ok("{}".to_owned())
    } else {
        let val = JsonValue::parse(initial_values_json)
            .map_err(|e| WorkflowStoreError::InvalidInput(format!("invalid initial JSON: {e}")))?;
        if val.as_object().is_none() {
            return Err(WorkflowStoreError::InvalidInput(
                "initial_values_json must be a JSON object".to_owned(),
            ));
        }
        Ok(val.to_pretty_string())
    }
}

fn parse_task_form_submission(
    def: &ValidatedWorkflowDef,
    task: &TaskRecord,
    raw_values_json: &str,
    now_unix: u64,
) -> Result<Option<ParsedFormSubmission<Validated>>, WorkflowStoreError> {
    let Some(ref form_id) = task.form_schema_id else {
        return Ok(None);
    };
    let schema = def.form_schema(form_id).ok_or_else(|| {
        WorkflowStoreError::Storage(format!(
            "definition '{}' missing form schema '{form_id}'",
            def.id()
        ))
    })?;
    let parsed = schema
        .parse_submission_json(raw_values_json, now_unix)
        .map_err(WorkflowStoreError::ValidationFailed)?;
    Ok(Some(parsed))
}

fn allowed_outcomes_for_node(node: &WorkflowNode) -> Vec<TaskOutcome> {
    match node {
        WorkflowNode::Approval {
            on_changes_requested,
            ..
        } => {
            let mut outcomes = vec![TaskOutcome::Approved, TaskOutcome::Rejected];
            if on_changes_requested.is_some() {
                outcomes.push(TaskOutcome::ChangesRequested);
            }
            outcomes
        }
        WorkflowNode::Acknowledgement { .. } => vec![TaskOutcome::Acknowledged],
        WorkflowNode::HumanTask { .. } => vec![TaskOutcome::Completed],
        _ => Vec::new(),
    }
}

fn node_requires_strict_scope(node: &WorkflowNode) -> bool {
    match node {
        WorkflowNode::Approval { assignee, .. } | WorkflowNode::HumanTask { assignee, .. } => {
            matches!(assignee, AssigneeTarget::RoleInScope(_))
        }
        WorkflowNode::Acknowledgement { recipients, .. } => {
            matches!(
                recipients,
                RecipientSpec::Single(AssigneeTarget::RoleInScope(_))
            )
        }
        _ => false,
    }
}

fn task_matches_principal(
    task: &TaskRecord,
    def: Option<&ValidatedWorkflowDef>,
    user_id: &str,
    effective_roles: &[RoleName],
    scope: &DomainScope,
    include_closed: bool,
) -> bool {
    if !include_closed && !task.status.is_active() {
        return false;
    }

    if task
        .claimed_by
        .as_ref()
        .is_some_and(|u| u.as_str() == user_id)
    {
        return true;
    }
    if include_closed
        && task
            .completed_by
            .as_ref()
            .is_some_and(|u| u.as_str() == user_id)
    {
        return true;
    }

    if let Some(ref target_user) = task.assignee_user {
        return target_user.as_str() == user_id;
    }

    if let Some(ref target_role) = task.assignee_role {
        if !effective_roles.iter().any(|r| r == target_role) {
            return false;
        }
        let strict_scope = def
            .and_then(|d| d.node(&task.step_id))
            .is_some_and(node_requires_strict_scope);
        if strict_scope {
            return scope.matches_scope(&task.domain_scope);
        }
        return true;
    }

    scope.matches_scope(&task.domain_scope)
}

fn build_task_view(
    def: &ValidatedWorkflowDef,
    snapshot: &WorkflowInstanceSnapshot,
    task: &TaskRecord,
) -> WorkflowTaskView {
    let form_schema = task
        .form_schema_id
        .as_ref()
        .and_then(|fid| def.form_schema(fid))
        .cloned();
    let hydrated_values_json = form_schema.as_ref().map_or_else(
        || "{}".to_owned(),
        |schema| schema.hydrate_from_state_json(&snapshot.state_json),
    );
    let allowed_outcomes = def
        .node(&task.step_id)
        .map_or_else(Vec::new, allowed_outcomes_for_node);

    WorkflowTaskView {
        task: task.clone(),
        def_id: def.id().clone(),
        def_title: def.title().to_owned(),
        instance_status: snapshot.status,
        instance_version: snapshot.version,
        domain_scope: task.domain_scope.clone(),
        hydrated_values_json,
        form_schema,
        allowed_outcomes,
    }
}

fn build_instance_view(
    def: &ValidatedWorkflowDef,
    snapshot: WorkflowInstanceSnapshot,
    events: Vec<WorkflowEventRecord>,
) -> WorkflowInstanceView {
    let node_summaries = build_node_summaries(def, &snapshot, &events);
    let tasks = snapshot.tasks.clone();
    let timers = snapshot.timers.clone();
    WorkflowInstanceView {
        snapshot,
        def_title: def.title().to_owned(),
        tasks,
        timers,
        events,
        node_summaries,
    }
}

fn build_node_summaries(
    def: &ValidatedWorkflowDef,
    snapshot: &WorkflowInstanceSnapshot,
    events: &[WorkflowEventRecord],
) -> Vec<WorkflowNodeSummary> {
    let active_steps: BTreeSet<&str> = snapshot
        .active_tokens
        .iter()
        .map(|t| t.step_id.as_str())
        .chain(
            snapshot
                .tasks
                .iter()
                .filter(|t| t.status.is_active())
                .map(|t| t.step_id.as_str()),
        )
        .collect();

    let completed_auto_steps: BTreeSet<&str> = events
        .iter()
        .filter(|ev| {
            matches!(
                ev.event_kind.as_str(),
                "service_task_executed"
                    | "exclusive_branch_evaluated"
                    | "parallel_fork_started"
                    | "parallel_join_completed"
                    | "sub_workflow_fork_skipped"
                    | "sub_workflow_join_completed"
                    | "child_workflow_rejected"
                    | "delay_completed"
            )
        })
        .map(|ev| ev.step_id.as_str())
        .collect();

    let is_terminal = snapshot.status.terminal_outcome().is_some();

    def.nodes()
        .map(|node| {
            let step_id = node.id().clone();
            let (kind, title, next_steps) = describe_node(node);
            let status = if active_steps.contains(step_id.as_str()) {
                "active"
            } else if let WorkflowNode::Terminal { outcome, .. } = node {
                if snapshot.status.terminal_outcome() == Some(*outcome) {
                    "completed"
                } else if is_terminal {
                    "skipped"
                } else {
                    "pending"
                }
            } else if snapshot
                .tasks
                .iter()
                .any(|t| t.step_id == step_id && t.status == TaskStatus::Completed)
            {
                "completed"
            } else if snapshot
                .tasks
                .iter()
                .any(|t| t.step_id == step_id && t.status == TaskStatus::Expired)
            {
                "expired"
            } else if snapshot
                .tasks
                .iter()
                .any(|t| t.step_id == step_id && t.status == TaskStatus::Cancelled)
            {
                "cancelled"
            } else if completed_auto_steps.contains(step_id.as_str()) {
                "completed"
            } else if is_terminal {
                "skipped"
            } else {
                "pending"
            };

            WorkflowNodeSummary {
                step_id,
                kind,
                title,
                status,
                next_steps,
            }
        })
        .collect()
}

fn describe_node(node: &WorkflowNode) -> (&'static str, String, Vec<StepId>) {
    let mut targets = Vec::new();
    let mut push_unique = |s: &StepId| {
        if !targets.contains(s) {
            targets.push(s.clone());
        }
    };

    match node {
        WorkflowNode::Approval {
            title,
            on_approve,
            on_reject,
            on_changes_requested,
            ..
        } => {
            push_unique(on_approve);
            push_unique(on_reject);
            if let Some(ocr) = on_changes_requested {
                push_unique(ocr);
            }
            ("approval", title.clone(), targets)
        }
        WorkflowNode::Acknowledgement { title, next, .. } => {
            push_unique(next);
            ("acknowledgement", title.clone(), targets)
        }
        WorkflowNode::HumanTask { title, next, .. } => {
            push_unique(next);
            ("human_task", title.clone(), targets)
        }
        WorkflowNode::ServiceTask {
            title,
            on_success,
            on_failure,
            ..
        } => {
            push_unique(on_success);
            push_unique(on_failure);
            ("service_task", title.clone(), targets)
        }
        WorkflowNode::ExclusiveBranch {
            id,
            branches,
            default_next,
        } => {
            for b in branches {
                push_unique(&b.target);
            }
            push_unique(default_next);
            ("exclusive_branch", format!("Branch: {id}"), targets)
        }
        WorkflowNode::ParallelFork {
            id,
            branches,
            join_next,
            ..
        } => {
            for b in branches {
                push_unique(&b.entry_step);
            }
            push_unique(join_next);
            ("parallel_fork", format!("Parallel Fork: {id}"), targets)
        }
        WorkflowNode::SubWorkflowFork {
            id,
            title,
            join_next,
            on_child_rejected,
            ..
        } => {
            push_unique(join_next);
            push_unique(on_child_rejected);
            let label = if title.trim().is_empty() {
                format!("Sub-Workflow Fork: {id}")
            } else {
                title.clone()
            };
            ("sub_workflow_fork", label, targets)
        }
        WorkflowNode::Delay {
            duration_secs,
            next,
            ..
        } => {
            push_unique(next);
            ("delay", format!("Delay ({}s)", duration_secs.get()), targets)
        }
        WorkflowNode::Terminal { outcome, .. } => {
            ("terminal", format!("Terminal ({})", outcome.as_str()), targets)
        }
    }
}

fn summarize_timer_firing(
    timer: &ScheduledTimer,
    snapshot: &WorkflowInstanceSnapshot,
    effects: &[WorkflowEffect],
) -> String {
    match timer.kind {
        TimerKind::Reminder => "reminder notification emitted".to_owned(),
        TimerKind::Escalation => format!(
            "task escalated to tier {} (instance status: {})",
            timer.tier,
            snapshot.status.as_str()
        ),
        TimerKind::Expiration => {
            let held = effects.iter().any(|e| {
                matches!(
                    e,
                    WorkflowEffect::EmitEvent { event_kind, .. }
                        if event_kind == "task_escalated_and_held"
                )
            });
            if held {
                "task expired and escalated/held for manual resolution".to_owned()
            } else {
                format!(
                    "task expired; instance status is now {}",
                    snapshot.status.as_str()
                )
            }
        }
        TimerKind::Delay => format!(
            "delay elapsed; instance status is now {}",
            snapshot.status.as_str()
        ),
    }
}

fn sort_task_views(views: &mut [WorkflowTaskView]) {
    views.sort_by(|a, b| {
        let a_due = a.task.due_at_unix.unwrap_or(u64::MAX);
        let b_due = b.task.due_at_unix.unwrap_or(u64::MAX);
        a_due
            .cmp(&b_due)
            .then_with(|| b.task.created_at_unix.cmp(&a.task.created_at_unix))
            .then_with(|| a.task.task_id.cmp(&b.task.task_id))
    });
}

fn workflow_updated_payload_json(snapshot: &WorkflowInstanceSnapshot, reason: &str) -> String {
    let mut obj = BTreeMap::new();
    obj.insert(
        "tenant_id".to_owned(),
        JsonValue::String(snapshot.tenant_id.clone()),
    );
    obj.insert(
        "instance_id".to_owned(),
        JsonValue::String(snapshot.instance_id.as_str().to_owned()),
    );
    obj.insert(
        "def_id".to_owned(),
        JsonValue::String(snapshot.def_id.as_str().to_owned()),
    );
    obj.insert(
        "def_version".to_owned(),
        JsonValue::Number(f64::from(snapshot.def_version.get())),
    );
    obj.insert(
        "status".to_owned(),
        JsonValue::String(snapshot.status.as_str().to_owned()),
    );
    #[allow(clippy::cast_precision_loss)]
    obj.insert(
        "version".to_owned(),
        JsonValue::Number(snapshot.version as f64),
    );
    obj.insert("reason".to_owned(), JsonValue::String(reason.to_owned()));
    JsonValue::Object(obj).to_compact_string()
}

fn task_reassigned_payload_json(
    previous_role: Option<&RoleName>,
    previous_user: Option<&UserId>,
    new_assignee: &AssigneeTarget,
    reason: &str,
) -> String {
    let mut obj = BTreeMap::new();
    obj.insert(
        "previous_role".to_owned(),
        previous_role.map_or(JsonValue::Null, |r| {
            JsonValue::String(r.as_str().to_owned())
        }),
    );
    obj.insert(
        "previous_user".to_owned(),
        previous_user.map_or(JsonValue::Null, |u| {
            JsonValue::String(u.as_str().to_owned())
        }),
    );
    obj.insert("new_assignee".to_owned(), new_assignee.to_json_value());
    obj.insert("reason".to_owned(), JsonValue::String(reason.to_owned()));
    JsonValue::Object(obj).to_compact_string()
}

fn spawn_sub_workflows_payload_json(branches: &[SubWorkflowBranch]) -> String {
    let items: Vec<JsonValue> = branches
        .iter()
        .map(|b| {
            let mut m = BTreeMap::new();
            m.insert(
                "branch_id".to_owned(),
                JsonValue::String(b.branch_id.as_str().to_owned()),
            );
            m.insert(
                "child_def_id".to_owned(),
                JsonValue::String(b.child_def_id.as_str().to_owned()),
            );
            JsonValue::Object(m)
        })
        .collect();
    let mut obj = BTreeMap::new();
    obj.insert("branches".to_owned(), JsonValue::Array(items));
    JsonValue::Object(obj).to_compact_string()
}

// ---------------------------------------------------------------------------
// 4. InMemoryWorkflowStore
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct InMemoryWorkflowState {
    definitions: BTreeMap<(String, WorkflowDefId, WorkflowVersion), ValidatedWorkflowDef>,
    instances: BTreeMap<WorkflowInstanceId, WorkflowInstanceSnapshot>,
    task_to_instance: BTreeMap<TaskId, WorkflowInstanceId>,
    events: BTreeMap<WorkflowInstanceId, Vec<WorkflowEventRecord>>,
    next_instance_seq: u64,
    next_event_seq: u64,
}

impl InMemoryWorkflowState {
    fn mint_instance_id(&mut self, def_id: &WorkflowDefId) -> WorkflowInstanceId {
        self.next_instance_seq = self.next_instance_seq.saturating_add(1);
        let candidate = format!("wf-{}-{:06}", def_id.as_str(), self.next_instance_seq);
        WorkflowInstanceId::parse(&candidate).unwrap_or_else(|_| {
            WorkflowInstanceId::parse(format!("wf-{:06}", self.next_instance_seq))
                .expect("fallback instance id is valid")
        })
    }

    fn record_effects_events(
        &mut self,
        tenant_id: &str,
        instance_id: &WorkflowInstanceId,
        effects: &[WorkflowEffect],
        now_unix: u64,
    ) {
        let log = self.events.entry(instance_id.clone()).or_default();
        for effect in effects {
            match effect {
                WorkflowEffect::EmitEvent {
                    event_kind,
                    step_id,
                    task_id,
                    actor_id,
                    payload_json,
                } => {
                    self.next_event_seq = self.next_event_seq.saturating_add(1);
                    log.push(WorkflowEventRecord {
                        seq: self.next_event_seq,
                        instance_id: instance_id.clone(),
                        tenant_id: tenant_id.to_owned(),
                        event_kind: event_kind.clone(),
                        step_id: step_id.clone(),
                        task_id: task_id.as_ref().map(|t| t.as_str().to_owned()),
                        actor_id: actor_id.clone(),
                        payload_json: payload_json.clone(),
                        recorded_at_unix: now_unix,
                    });
                }
                WorkflowEffect::TaskReassigned {
                    task_id,
                    step_id,
                    previous_role,
                    previous_user,
                    new_assignee,
                    reassigned_by,
                    reason,
                } => {
                    self.next_event_seq = self.next_event_seq.saturating_add(1);
                    let payload_json = task_reassigned_payload_json(
                        previous_role.as_ref(),
                        previous_user.as_ref(),
                        new_assignee,
                        reason,
                    );
                    log.push(WorkflowEventRecord {
                        seq: self.next_event_seq,
                        instance_id: instance_id.clone(),
                        tenant_id: tenant_id.to_owned(),
                        event_kind: "task_reassigned".to_owned(),
                        step_id: step_id.as_str().to_owned(),
                        task_id: Some(task_id.as_str().to_owned()),
                        actor_id: reassigned_by.as_str().to_owned(),
                        payload_json,
                        recorded_at_unix: now_unix,
                    });
                }
                WorkflowEffect::SpawnSubWorkflows {
                    step_id, branches, ..
                } => {
                    self.next_event_seq = self.next_event_seq.saturating_add(1);
                    log.push(WorkflowEventRecord {
                        seq: self.next_event_seq,
                        instance_id: instance_id.clone(),
                        tenant_id: tenant_id.to_owned(),
                        event_kind: "sub_workflows_spawn_requested".to_owned(),
                        step_id: step_id.as_str().to_owned(),
                        task_id: None,
                        actor_id: "system".to_owned(),
                        payload_json: spawn_sub_workflows_payload_json(branches),
                        recorded_at_unix: now_unix,
                    });
                }
                _ => {}
            }
        }
    }

    fn index_instance_tasks(&mut self, snapshot: &WorkflowInstanceSnapshot) {
        for task in &snapshot.tasks {
            self.task_to_instance
                .insert(task.task_id.clone(), snapshot.instance_id.clone());
        }
    }

    fn lookup_def(
        &self,
        tenant_id: &str,
        def_id: &WorkflowDefId,
        version: WorkflowVersion,
    ) -> Result<&ValidatedWorkflowDef, WorkflowStoreError> {
        self.definitions
            .get(&(tenant_id.to_owned(), def_id.clone(), version))
            .ok_or_else(|| {
                WorkflowStoreError::DefinitionNotFound(format!("{def_id} v{version}"))
            })
    }

    fn latest_def_ref(
        &self,
        tenant_id: &str,
        def_id: &WorkflowDefId,
    ) -> Option<&ValidatedWorkflowDef> {
        self.definitions
            .iter()
            .filter(|((t, id, _), _)| t == tenant_id && id == def_id)
            .max_by_key(|((_, _, v), _)| *v)
            .map(|(_, def)| def)
    }
}

/// Thread-safe, zero-config in-memory [`WorkflowStore`] implementation.
#[derive(Debug, Default)]
pub struct InMemoryWorkflowStore {
    state: RwLock<InMemoryWorkflowState>,
}

impl InMemoryWorkflowStore {
    /// Creates a new empty `InMemoryWorkflowStore`.
    pub fn new() -> Self {
        Self::default()
    }
}

impl WorkflowStore for InMemoryWorkflowStore {
    fn register_definition(
        &self,
        tenant_id: &str,
        def: ValidatedWorkflowDef,
    ) -> Result<(), WorkflowStoreError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| WorkflowStoreError::Storage("workflow store lock poisoned".to_owned()))?;
        guard
            .definitions
            .insert((tenant_id.to_owned(), def.id().clone(), def.version()), def);
        Ok(())
    }

    fn list_definitions(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<ValidatedWorkflowDef>, WorkflowStoreError> {
        let guard = self
            .state
            .read()
            .map_err(|_| WorkflowStoreError::Storage("workflow store lock poisoned".to_owned()))?;
        let mut defs: Vec<ValidatedWorkflowDef> = guard
            .definitions
            .iter()
            .filter(|((t, _, _), _)| t == tenant_id)
            .map(|(_, d)| d.clone())
            .collect();
        defs.sort_by(|a, b| a.id().cmp(b.id()).then_with(|| b.version().cmp(&a.version())));
        Ok(defs)
    }

    fn latest_definition(
        &self,
        tenant_id: &str,
        def_id: &WorkflowDefId,
    ) -> Result<Option<ValidatedWorkflowDef>, WorkflowStoreError> {
        let guard = self
            .state
            .read()
            .map_err(|_| WorkflowStoreError::Storage("workflow store lock poisoned".to_owned()))?;
        Ok(guard.latest_def_ref(tenant_id, def_id).cloned())
    }

    fn get_definition(
        &self,
        tenant_id: &str,
        def_id: &WorkflowDefId,
        version: WorkflowVersion,
    ) -> Result<Option<ValidatedWorkflowDef>, WorkflowStoreError> {
        let guard = self
            .state
            .read()
            .map_err(|_| WorkflowStoreError::Storage("workflow store lock poisoned".to_owned()))?;
        Ok(guard
            .definitions
            .get(&(tenant_id.to_owned(), def_id.clone(), version))
            .cloned())
    }

    fn start_instance_with_effects(
        &self,
        tenant_id: &str,
        def_id: &WorkflowDefId,
        initiator_id: &UserId,
        scope: DomainScope,
        initial_values_json: &str,
        now_unix: u64,
    ) -> Result<(WorkflowInstanceView, Vec<WorkflowEffect>), WorkflowStoreError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| WorkflowStoreError::Storage("workflow store lock poisoned".to_owned()))?;
        let def = guard
            .latest_def_ref(tenant_id, def_id)
            .cloned()
            .ok_or_else(|| WorkflowStoreError::DefinitionNotFound(def_id.as_str().to_owned()))?;

        let initial_state_json = prepare_initial_state_json(&def, initial_values_json, now_unix)?;
        let instance_id = guard.mint_instance_id(def.id());

        let pending = WorkflowInstance::<Pending>::new(
            instance_id.clone(),
            tenant_id,
            &def,
            initiator_id.clone(),
            scope,
            initial_state_json,
            now_unix,
        );
        let (transition, effects) = pending.start(&def, now_unix)?;
        let snapshot = snapshot_from_transition(transition);

        guard.index_instance_tasks(&snapshot);
        guard.record_effects_events(tenant_id, &instance_id, &effects, now_unix);
        guard.instances.insert(instance_id.clone(), snapshot.clone());

        let events = guard.events.get(&instance_id).cloned().unwrap_or_default();
        Ok((build_instance_view(&def, snapshot, events), effects))
    }

    fn start_child_instance(
        &self,
        tenant_id: &str,
        def_id: &WorkflowDefId,
        initiator: UserId,
        initial_values_json: &str,
        parent_instance_id: WorkflowInstanceId,
        parent_branch_id: BranchId,
        now_unix: u64,
    ) -> Result<(WorkflowInstanceView, Vec<WorkflowEffect>), WorkflowStoreError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| WorkflowStoreError::Storage("workflow store lock poisoned".to_owned()))?;
        let def = guard
            .latest_def_ref(tenant_id, def_id)
            .cloned()
            .ok_or_else(|| WorkflowStoreError::DefinitionNotFound(def_id.as_str().to_owned()))?;
        let scope = guard
            .instances
            .get(&parent_instance_id)
            .filter(|s| s.tenant_id == tenant_id)
            .map_or(DomainScope::Enterprise, |s| s.domain_scope.clone());

        let initial_state_json = prepare_initial_state_json(&def, initial_values_json, now_unix)?;
        let instance_id = guard.mint_instance_id(def.id());

        let pending = WorkflowInstance::<Pending>::new(
            instance_id.clone(),
            tenant_id,
            &def,
            initiator,
            scope,
            initial_state_json,
            now_unix,
        )
        .with_parent(parent_instance_id, parent_branch_id);
        let (transition, effects) = pending.start(&def, now_unix)?;
        let snapshot = snapshot_from_transition(transition);

        guard.index_instance_tasks(&snapshot);
        guard.record_effects_events(tenant_id, &instance_id, &effects, now_unix);
        guard.instances.insert(instance_id.clone(), snapshot.clone());

        let events = guard.events.get(&instance_id).cloned().unwrap_or_default();
        Ok((build_instance_view(&def, snapshot, events), effects))
    }

    fn register_child_link(
        &self,
        tenant_id: &str,
        parent_instance_id: &WorkflowInstanceId,
        link: ChildWorkflowLink,
    ) -> Result<WorkflowInstanceView, WorkflowStoreError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| WorkflowStoreError::Storage("workflow store lock poisoned".to_owned()))?;
        let snapshot = guard
            .instances
            .get(parent_instance_id)
            .filter(|s| s.tenant_id == tenant_id)
            .cloned()
            .ok_or_else(|| {
                WorkflowStoreError::InstanceNotFound(parent_instance_id.as_str().to_owned())
            })?;
        let def = guard
            .lookup_def(tenant_id, &snapshot.def_id, snapshot.def_version)?
            .clone();

        let mut active = match PersistedWorkflow::from_snapshot(snapshot)? {
            PersistedWorkflow::Active(active) => active,
            PersistedWorkflow::Terminated(_) => {
                return Err(WorkflowStoreError::InvalidInput(format!(
                    "parent workflow instance '{parent_instance_id}' is already terminated"
                )));
            }
        };
        active.register_child_workflow(link);
        let new_snapshot = active.to_snapshot();
        guard
            .instances
            .insert(parent_instance_id.clone(), new_snapshot.clone());

        let events = guard
            .events
            .get(parent_instance_id)
            .cloned()
            .unwrap_or_default();
        Ok(build_instance_view(&def, new_snapshot, events))
    }

    fn notify_parent_child_terminal(
        &self,
        tenant_id: &str,
        parent_instance_id: &WorkflowInstanceId,
        child_instance_id: &WorkflowInstanceId,
        child_status: WorkflowStatus,
        child_context_json: Option<&str>,
        now_unix: u64,
    ) -> Result<Option<(WorkflowInstanceView, Vec<WorkflowEffect>)>, WorkflowStoreError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| WorkflowStoreError::Storage("workflow store lock poisoned".to_owned()))?;
        let Some(snapshot) = guard
            .instances
            .get(parent_instance_id)
            .filter(|s| s.tenant_id == tenant_id)
            .cloned()
        else {
            return Ok(None);
        };
        let def = guard
            .lookup_def(tenant_id, &snapshot.def_id, snapshot.def_version)?
            .clone();

        let mut active = match PersistedWorkflow::from_snapshot(snapshot)? {
            PersistedWorkflow::Active(active) => active,
            PersistedWorkflow::Terminated(_) => return Ok(None),
        };

        let (transition, effects) = active.notify_child_terminal_with_effects(
            &def,
            child_instance_id,
            child_status,
            child_context_json,
            now_unix,
        )?;
        let new_snapshot = snapshot_from_transition(transition);

        guard.index_instance_tasks(&new_snapshot);
        guard.record_effects_events(tenant_id, parent_instance_id, &effects, now_unix);
        guard
            .instances
            .insert(parent_instance_id.clone(), new_snapshot.clone());

        let events = guard
            .events
            .get(parent_instance_id)
            .cloned()
            .unwrap_or_default();
        Ok(Some((build_instance_view(&def, new_snapshot, events), effects)))
    }

    fn get_instance(
        &self,
        tenant_id: &str,
        instance_id: &WorkflowInstanceId,
    ) -> Result<Option<WorkflowInstanceView>, WorkflowStoreError> {
        let guard = self
            .state
            .read()
            .map_err(|_| WorkflowStoreError::Storage("workflow store lock poisoned".to_owned()))?;
        let Some(snapshot) = guard.instances.get(instance_id) else {
            return Ok(None);
        };
        if snapshot.tenant_id != tenant_id {
            return Ok(None);
        }
        let def = guard.lookup_def(tenant_id, &snapshot.def_id, snapshot.def_version)?;
        let events = guard.events.get(instance_id).cloned().unwrap_or_default();
        Ok(Some(build_instance_view(def, snapshot.clone(), events)))
    }

    fn list_instances(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<WorkflowInstanceView>, WorkflowStoreError> {
        let guard = self
            .state
            .read()
            .map_err(|_| WorkflowStoreError::Storage("workflow store lock poisoned".to_owned()))?;
        let mut views = Vec::new();
        for snapshot in guard.instances.values().filter(|s| s.tenant_id == tenant_id) {
            let def = guard.lookup_def(tenant_id, &snapshot.def_id, snapshot.def_version)?;
            let events = guard
                .events
                .get(&snapshot.instance_id)
                .cloned()
                .unwrap_or_default();
            views.push(build_instance_view(def, snapshot.clone(), events));
        }
        views.sort_by(|a, b| {
            b.snapshot
                .started_at_unix
                .cmp(&a.snapshot.started_at_unix)
                .then_with(|| b.snapshot.instance_id.cmp(&a.snapshot.instance_id))
        });
        Ok(views)
    }

    fn list_tasks_for_principal(
        &self,
        tenant_id: &str,
        user_id: &str,
        effective_roles: &[RoleName],
        scope: &DomainScope,
        include_closed: bool,
    ) -> Result<Vec<WorkflowTaskView>, WorkflowStoreError> {
        let guard = self
            .state
            .read()
            .map_err(|_| WorkflowStoreError::Storage("workflow store lock poisoned".to_owned()))?;
        let mut out = Vec::new();
        for snapshot in guard.instances.values().filter(|s| s.tenant_id == tenant_id) {
            let def = guard.lookup_def(tenant_id, &snapshot.def_id, snapshot.def_version)?;
            for task in &snapshot.tasks {
                if task_matches_principal(
                    task,
                    Some(def),
                    user_id,
                    effective_roles,
                    scope,
                    include_closed,
                ) {
                    out.push(build_task_view(def, snapshot, task));
                }
            }
        }
        sort_task_views(&mut out);
        Ok(out)
    }

    fn list_all_tasks(
        &self,
        tenant_id: &str,
        include_closed: bool,
    ) -> Result<Vec<WorkflowTaskView>, WorkflowStoreError> {
        let guard = self
            .state
            .read()
            .map_err(|_| WorkflowStoreError::Storage("workflow store lock poisoned".to_owned()))?;
        let mut out = Vec::new();
        for snapshot in guard.instances.values().filter(|s| s.tenant_id == tenant_id) {
            let def = guard.lookup_def(tenant_id, &snapshot.def_id, snapshot.def_version)?;
            for task in &snapshot.tasks {
                if include_closed || task.status.is_active() {
                    out.push(build_task_view(def, snapshot, task));
                }
            }
        }
        sort_task_views(&mut out);
        Ok(out)
    }

    fn get_task_view(
        &self,
        tenant_id: &str,
        task_id: &TaskId,
    ) -> Result<Option<WorkflowTaskView>, WorkflowStoreError> {
        let guard = self
            .state
            .read()
            .map_err(|_| WorkflowStoreError::Storage("workflow store lock poisoned".to_owned()))?;
        let Some(instance_id) = guard.task_to_instance.get(task_id) else {
            return Ok(None);
        };
        let Some(snapshot) = guard.instances.get(instance_id) else {
            return Ok(None);
        };
        if snapshot.tenant_id != tenant_id {
            return Ok(None);
        }
        let Some(task) = snapshot.tasks.iter().find(|t| &t.task_id == task_id) else {
            return Ok(None);
        };
        let def = guard.lookup_def(tenant_id, &snapshot.def_id, snapshot.def_version)?;
        Ok(Some(build_task_view(def, snapshot, task)))
    }

    fn claim_task(
        &self,
        tenant_id: &str,
        task_id: &TaskId,
        actor_id: &UserId,
        effective_roles: &[RoleName],
        now_unix: u64,
    ) -> Result<WorkflowTaskView, WorkflowStoreError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| WorkflowStoreError::Storage("workflow store lock poisoned".to_owned()))?;
        let instance_id = guard
            .task_to_instance
            .get(task_id)
            .cloned()
            .ok_or_else(|| WorkflowStoreError::TaskNotFound(task_id.as_str().to_owned()))?;
        let snapshot = guard
            .instances
            .get(&instance_id)
            .filter(|s| s.tenant_id == tenant_id)
            .cloned()
            .ok_or_else(|| WorkflowStoreError::TaskNotFound(task_id.as_str().to_owned()))?;
        let def = guard
            .lookup_def(tenant_id, &snapshot.def_id, snapshot.def_version)?
            .clone();

        let task_status = snapshot
            .tasks
            .iter()
            .find(|t| &t.task_id == task_id)
            .map(|t| t.status)
            .ok_or_else(|| WorkflowStoreError::TaskNotFound(task_id.as_str().to_owned()))?;

        let active = match PersistedWorkflow::from_snapshot(snapshot)? {
            PersistedWorkflow::Active(active) => active,
            PersistedWorkflow::Terminated(_) => {
                return Err(WorkflowStoreError::Execution(
                    WorkflowExecError::TaskNotActive {
                        task_id: task_id.clone(),
                        status: task_status,
                    },
                ));
            }
        };

        let (updated, effects) = active.claim_task(task_id, actor_id, effective_roles, now_unix)?;
        let new_snapshot = updated.to_snapshot();
        guard.index_instance_tasks(&new_snapshot);
        guard.record_effects_events(tenant_id, &instance_id, &effects, now_unix);
        guard.instances.insert(instance_id, new_snapshot.clone());

        let updated_task = new_snapshot
            .tasks
            .iter()
            .find(|t| &t.task_id == task_id)
            .ok_or_else(|| WorkflowStoreError::TaskNotFound(task_id.as_str().to_owned()))?;
        Ok(build_task_view(&def, &new_snapshot, updated_task))
    }

    fn reassign_task(
        &self,
        tenant_id: &str,
        task_id: &TaskId,
        actor_id: &UserId,
        new_assignee: AssigneeTarget,
        reason: &str,
        expected_version: Option<u64>,
        now_unix: u64,
    ) -> Result<WorkflowTaskView, WorkflowStoreError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| WorkflowStoreError::Storage("workflow store lock poisoned".to_owned()))?;
        let instance_id = guard
            .task_to_instance
            .get(task_id)
            .cloned()
            .ok_or_else(|| WorkflowStoreError::TaskNotFound(task_id.as_str().to_owned()))?;
        let snapshot = guard
            .instances
            .get(&instance_id)
            .filter(|s| s.tenant_id == tenant_id)
            .cloned()
            .ok_or_else(|| WorkflowStoreError::TaskNotFound(task_id.as_str().to_owned()))?;

        if let Some(expected) = expected_version
            && snapshot.version != expected
        {
            return Err(WorkflowStoreError::Conflict {
                expected_version: expected,
                actual_version: snapshot.version,
            });
        }

        let def = guard
            .lookup_def(tenant_id, &snapshot.def_id, snapshot.def_version)?
            .clone();
        let task_status = snapshot
            .tasks
            .iter()
            .find(|t| &t.task_id == task_id)
            .map(|t| t.status)
            .ok_or_else(|| WorkflowStoreError::TaskNotFound(task_id.as_str().to_owned()))?;

        let active = match PersistedWorkflow::from_snapshot(snapshot)? {
            PersistedWorkflow::Active(active) => active,
            PersistedWorkflow::Terminated(_) => {
                return Err(WorkflowStoreError::Execution(
                    WorkflowExecError::TaskNotActive {
                        task_id: task_id.clone(),
                        status: task_status,
                    },
                ));
            }
        };

        let (updated, effects) =
            active.reassign_task(&def, task_id, actor_id, new_assignee, reason, now_unix)?;
        let new_snapshot = updated.to_snapshot();
        guard.index_instance_tasks(&new_snapshot);
        guard.record_effects_events(tenant_id, &instance_id, &effects, now_unix);
        guard.instances.insert(instance_id, new_snapshot.clone());

        let updated_task = new_snapshot
            .tasks
            .iter()
            .find(|t| &t.task_id == task_id)
            .ok_or_else(|| WorkflowStoreError::TaskNotFound(task_id.as_str().to_owned()))?;
        Ok(build_task_view(&def, &new_snapshot, updated_task))
    }

    fn submit_task(
        &self,
        tenant_id: &str,
        task_id: &TaskId,
        actor_id: &UserId,
        effective_roles: &[RoleName],
        outcome: TaskOutcome,
        raw_values_json: &str,
        expected_version: Option<u64>,
        now_unix: u64,
    ) -> Result<WorkflowInstanceView, WorkflowStoreError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| WorkflowStoreError::Storage("workflow store lock poisoned".to_owned()))?;
        let instance_id = guard
            .task_to_instance
            .get(task_id)
            .cloned()
            .ok_or_else(|| WorkflowStoreError::TaskNotFound(task_id.as_str().to_owned()))?;
        let snapshot = guard
            .instances
            .get(&instance_id)
            .filter(|s| s.tenant_id == tenant_id)
            .cloned()
            .ok_or_else(|| WorkflowStoreError::TaskNotFound(task_id.as_str().to_owned()))?;

        if let Some(expected) = expected_version
            && snapshot.version != expected
        {
            return Err(WorkflowStoreError::Conflict {
                expected_version: expected,
                actual_version: snapshot.version,
            });
        }

        let def = guard
            .lookup_def(tenant_id, &snapshot.def_id, snapshot.def_version)?
            .clone();
        let task_snap = snapshot
            .tasks
            .iter()
            .find(|t| &t.task_id == task_id)
            .cloned()
            .ok_or_else(|| WorkflowStoreError::TaskNotFound(task_id.as_str().to_owned()))?;

        let active = match PersistedWorkflow::from_snapshot(snapshot)? {
            PersistedWorkflow::Active(active) => active,
            PersistedWorkflow::Terminated(_) => {
                return Err(WorkflowStoreError::Execution(
                    WorkflowExecError::TaskNotActive {
                        task_id: task_id.clone(),
                        status: task_snap.status,
                    },
                ));
            }
        };

        let parsed_submission =
            parse_task_form_submission(&def, &task_snap, raw_values_json, now_unix)?;

        let (transition, effects) = active.apply_task_submission(
            &def,
            task_id,
            actor_id,
            effective_roles,
            outcome,
            parsed_submission.as_ref(),
            now_unix,
        )?;
        let new_snapshot = snapshot_from_transition(transition);

        guard.index_instance_tasks(&new_snapshot);
        guard.record_effects_events(tenant_id, &instance_id, &effects, now_unix);
        guard
            .instances
            .insert(instance_id.clone(), new_snapshot.clone());

        let events = guard.events.get(&instance_id).cloned().unwrap_or_default();
        Ok(build_instance_view(&def, new_snapshot, events))
    }

    fn sweep_due_timers(
        &self,
        now_unix: u64,
        limit: usize,
    ) -> Result<Vec<FiredTimerReport>, WorkflowStoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut guard = self
            .state
            .write()
            .map_err(|_| WorkflowStoreError::Storage("workflow store lock poisoned".to_owned()))?;

        let mut candidates: Vec<(u64, TimerId, WorkflowInstanceId)> = guard
            .instances
            .values()
            .filter(|inst| inst.status.terminal_outcome().is_none())
            .flat_map(|inst| {
                inst.timers
                    .iter()
                    .filter(|t| t.is_pending() && t.fire_at_unix <= now_unix)
                    .map(|t| (t.fire_at_unix, t.timer_id.clone(), inst.instance_id.clone()))
            })
            .collect();
        candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut reports = Vec::new();
        for (_, timer_id, instance_id) in candidates {
            if reports.len() >= limit {
                break;
            }
            let Some(snapshot) = guard.instances.get(&instance_id).cloned() else {
                continue;
            };
            let Some(timer_snap) = snapshot
                .timers
                .iter()
                .find(|t| t.timer_id == timer_id && t.is_pending())
                .cloned()
            else {
                continue;
            };
            let PersistedWorkflow::Active(active) = PersistedWorkflow::from_snapshot(snapshot)?
            else {
                continue;
            };
            let tenant_id = active.tenant_id().to_owned();
            let def = guard
                .lookup_def(&tenant_id, active.def_id(), active.def_version())?
                .clone();

            let (transition, effects) = active.fire_due_timer(&def, &timer_id, now_unix)?;
            let new_snapshot = snapshot_from_transition(transition);
            let outcome_summary = summarize_timer_firing(&timer_snap, &new_snapshot, &effects);

            guard.index_instance_tasks(&new_snapshot);
            guard.record_effects_events(&tenant_id, &instance_id, &effects, now_unix);
            guard.instances.insert(instance_id.clone(), new_snapshot);

            reports.push(FiredTimerReport {
                timer_id,
                instance_id,
                task_id: timer_snap.task_id,
                kind: timer_snap.kind,
                tier: timer_snap.tier,
                outcome_summary,
            });
        }

        Ok(reports)
    }

    fn cancel_instance(
        &self,
        tenant_id: &str,
        instance_id: &WorkflowInstanceId,
        actor_id: &UserId,
        reason: &str,
        now_unix: u64,
    ) -> Result<WorkflowInstanceView, WorkflowStoreError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| WorkflowStoreError::Storage("workflow store lock poisoned".to_owned()))?;
        let snapshot = guard
            .instances
            .get(instance_id)
            .filter(|s| s.tenant_id == tenant_id)
            .cloned()
            .ok_or_else(|| WorkflowStoreError::InstanceNotFound(instance_id.as_str().to_owned()))?;
        let def = guard
            .lookup_def(tenant_id, &snapshot.def_id, snapshot.def_version)?
            .clone();

        let active = match PersistedWorkflow::from_snapshot(snapshot)? {
            PersistedWorkflow::Active(active) => active,
            PersistedWorkflow::Terminated(_) => {
                return Err(WorkflowStoreError::InvalidInput(format!(
                    "workflow instance '{instance_id}' is already terminated"
                )));
            }
        };

        let (terminated, effects) = active.cancel(actor_id, reason, now_unix);
        let new_snapshot = terminated.to_snapshot();

        guard.index_instance_tasks(&new_snapshot);
        guard.record_effects_events(tenant_id, instance_id, &effects, now_unix);
        guard
            .instances
            .insert(instance_id.clone(), new_snapshot.clone());

        let events = guard.events.get(instance_id).cloned().unwrap_or_default();
        Ok(build_instance_view(&def, new_snapshot, events))
    }

    fn merge_instance_state_json(
        &self,
        tenant_id: &str,
        instance_id: &WorkflowInstanceId,
        patch_json: &str,
        now_unix: u64,
    ) -> Result<WorkflowInstanceView, WorkflowStoreError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| WorkflowStoreError::Storage("workflow store lock poisoned".to_owned()))?;
        let mut snapshot = guard
            .instances
            .get(instance_id)
            .filter(|s| s.tenant_id == tenant_id)
            .cloned()
            .ok_or_else(|| WorkflowStoreError::InstanceNotFound(instance_id.as_str().to_owned()))?;
        let def = guard
            .lookup_def(tenant_id, &snapshot.def_id, snapshot.def_version)?
            .clone();

        snapshot.state_json = merge_state_json_str(&snapshot.state_json, patch_json)?;
        snapshot.updated_at_unix = now_unix;
        guard
            .instances
            .insert(instance_id.clone(), snapshot.clone());
        let events = guard.events.get(instance_id).cloned().unwrap_or_default();
        Ok(build_instance_view(&def, snapshot, events))
    }

    fn clear_instances(&self) -> Result<usize, WorkflowStoreError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| WorkflowStoreError::Storage("workflow store lock poisoned".to_owned()))?;
        let cleared = guard.instances.len();
        guard.instances.clear();
        guard.task_to_instance.clear();
        guard.events.clear();
        guard.next_instance_seq = 0;
        guard.next_event_seq = 0;
        Ok(cleared)
    }

    fn backend_name(&self) -> &'static str {
        "in-memory"
    }
}

// ---------------------------------------------------------------------------
// 5. PostgresWorkflowStore (Zero-Dep PGv3 SCRAM-SHA-256)
// ---------------------------------------------------------------------------

/// Idempotent `PostgreSQL` 16 DDL for all 5 `portico_kernel.workflow_*` tables, partial indexes,
/// and append-only immutability trigger on `portico_kernel.workflow_events`.
const WORKFLOW_SCHEMA_DDL: &str = "\
CREATE TABLE IF NOT EXISTS portico_kernel.workflow_definitions (\
    tenant_id         TEXT        NOT NULL,\
    def_id            TEXT        NOT NULL,\
    version           INTEGER     NOT NULL CHECK (version >= 1),\
    owner_slice       TEXT        NOT NULL,\
    title             TEXT        NOT NULL,\
    description       TEXT        NOT NULL DEFAULT '',\
    definition_json   JSONB       NOT NULL,\
    form_schemas_json JSONB       NOT NULL DEFAULT '{}'::jsonb,\
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),\
    PRIMARY KEY (tenant_id, def_id, version)\
);\
CREATE TABLE IF NOT EXISTS portico_kernel.workflow_instances (\
    instance_id         TEXT        PRIMARY KEY,\
    tenant_id           TEXT        NOT NULL,\
    def_id              TEXT        NOT NULL,\
    def_version         INTEGER     NOT NULL CHECK (def_version >= 1),\
    status              TEXT        NOT NULL CHECK (status IN ('pending', 'running', 'waiting', 'completed', 'rejected', 'expired', 'cancelled')),\
    version             BIGINT      NOT NULL DEFAULT 1 CHECK (version >= 1),\
    initiator_id        TEXT        NOT NULL,\
    domain_scope_json   JSONB       NOT NULL,\
    state_json          JSONB       NOT NULL DEFAULT '{}'::jsonb,\
    active_tokens_json  JSONB       NOT NULL DEFAULT '[]'::jsonb,\
    fork_joins_json     JSONB       NOT NULL DEFAULT '{}'::jsonb,\
    step_actors_json    JSONB       NOT NULL DEFAULT '{}'::jsonb,\
    step_approvals_json JSONB       NOT NULL DEFAULT '[]'::jsonb,\
    parent_instance_id  TEXT,\
    parent_branch_id    TEXT,\
    child_workflows_json JSONB      NOT NULL DEFAULT '[]'::jsonb,\
    next_seq            BIGINT      NOT NULL DEFAULT 1 CHECK (next_seq >= 1),\
    started_at          TIMESTAMPTZ NOT NULL DEFAULT now(),\
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),\
    completed_at        TIMESTAMPTZ,\
    FOREIGN KEY (tenant_id, def_id, def_version) REFERENCES portico_kernel.workflow_definitions (tenant_id, def_id, version)\
);\
ALTER TABLE portico_kernel.workflow_instances ADD COLUMN IF NOT EXISTS parent_instance_id TEXT;\
ALTER TABLE portico_kernel.workflow_instances ADD COLUMN IF NOT EXISTS parent_branch_id TEXT;\
ALTER TABLE portico_kernel.workflow_instances ADD COLUMN IF NOT EXISTS child_workflows_json JSONB NOT NULL DEFAULT '[]'::jsonb;\
CREATE INDEX IF NOT EXISTS idx_wf_instances_tenant_status \
    ON portico_kernel.workflow_instances (tenant_id, status, updated_at DESC);\
CREATE INDEX IF NOT EXISTS idx_wf_instances_parent \
    ON portico_kernel.workflow_instances (tenant_id, parent_instance_id) \
    WHERE parent_instance_id IS NOT NULL;\
CREATE INDEX IF NOT EXISTS idx_wf_instances_state_gin \
    ON portico_kernel.workflow_instances \
    USING GIN (state_json jsonb_path_ops);\
DO $$ BEGIN \
    CREATE DOMAIN portico_kernel.calendar_year AS SMALLINT CHECK (VALUE >= 1000 AND VALUE <= 9999); \
EXCEPTION WHEN duplicate_object THEN NULL; END $$;\
DO $$ BEGIN \
    CREATE DOMAIN portico_kernel.calendar_quarter AS TEXT CHECK (VALUE IN ('Q1', 'Q2', 'Q3', 'Q4')); \
EXCEPTION WHEN duplicate_object THEN NULL; END $$;\
DO $$ BEGIN \
    CREATE DOMAIN portico_kernel.taxonomy_scope_level AS TEXT CHECK (VALUE IN ('domain', 'sub_domain')); \
EXCEPTION WHEN duplicate_object THEN NULL; END $$;\
DO $$ BEGIN \
    CREATE DOMAIN portico_kernel.classification_tier AS TEXT CHECK (VALUE IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED')); \
EXCEPTION WHEN duplicate_object THEN NULL; END $$;\
DO $$ BEGIN \
    CREATE DOMAIN portico_kernel.sla_property_kind AS TEXT CHECK (VALUE IN ('freshness', 'completeness', 'availability', 'latency_p99')); \
EXCEPTION WHEN duplicate_object THEN NULL; END $$;\
DO $$ BEGIN \
    CREATE DOMAIN portico_kernel.semver_string AS TEXT CHECK (VALUE ~ '^[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?$'); \
EXCEPTION WHEN duplicate_object THEN NULL; END $$;\
CREATE TABLE IF NOT EXISTS portico_kernel.workflow_tasks (\
    task_id           TEXT        PRIMARY KEY,\
    instance_id       TEXT        NOT NULL REFERENCES portico_kernel.workflow_instances (instance_id) ON DELETE CASCADE,\
    tenant_id         TEXT        NOT NULL,\
    step_id           TEXT        NOT NULL,\
    branch_id         TEXT        NOT NULL DEFAULT 'main',\
    kind              TEXT        NOT NULL CHECK (kind IN ('approval', 'acknowledgement', 'human_task')),\
    title             TEXT        NOT NULL,\
    assignee_role     TEXT,\
    assignee_user     TEXT,\
    domain_scope_json JSONB       NOT NULL,\
    status            TEXT        NOT NULL CHECK (status IN ('open', 'claimed', 'escalated', 'completed', 'expired', 'cancelled')),\
    escalation_tier   INTEGER     NOT NULL DEFAULT 0 CHECK (escalation_tier >= 0),\
    form_schema_id    TEXT,\
    due_at            TIMESTAMPTZ,\
    claimed_by        TEXT,\
    completed_by      TEXT,\
    outcome           TEXT        CHECK (outcome IS NULL OR outcome IN ('approved', 'rejected', 'changes_requested', 'acknowledged', 'completed')),\
    submission_json   JSONB,\
    version           BIGINT      NOT NULL DEFAULT 1 CHECK (version >= 1),\
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),\
    completed_at      TIMESTAMPTZ\
);\
CREATE INDEX IF NOT EXISTS idx_wf_tasks_open_inbox \
    ON portico_kernel.workflow_tasks (tenant_id, assignee_role, assignee_user, due_at ASC) \
    WHERE status IN ('open', 'claimed', 'escalated');\
CREATE TABLE IF NOT EXISTS portico_kernel.workflow_timers (\
    timer_id     TEXT        PRIMARY KEY,\
    instance_id  TEXT        NOT NULL REFERENCES portico_kernel.workflow_instances (instance_id) ON DELETE CASCADE,\
    tenant_id    TEXT        NOT NULL,\
    task_id      TEXT        REFERENCES portico_kernel.workflow_tasks (task_id) ON DELETE CASCADE,\
    kind         TEXT        NOT NULL CHECK (kind IN ('reminder', 'escalation', 'expiration', 'delay')),\
    tier         INTEGER     NOT NULL DEFAULT 0 CHECK (tier >= 0),\
    fire_at      TIMESTAMPTZ NOT NULL,\
    payload_json JSONB       NOT NULL DEFAULT '{}'::jsonb,\
    fired_at     TIMESTAMPTZ,\
    cancelled_at TIMESTAMPTZ\
);\
CREATE INDEX IF NOT EXISTS idx_wf_timers_due \
    ON portico_kernel.workflow_timers (fire_at ASC) \
    WHERE fired_at IS NULL AND cancelled_at IS NULL;\
CREATE TABLE IF NOT EXISTS portico_kernel.workflow_events (\
    seq          BIGSERIAL   PRIMARY KEY,\
    instance_id  TEXT        NOT NULL REFERENCES portico_kernel.workflow_instances (instance_id),\
    tenant_id    TEXT        NOT NULL,\
    event_kind   TEXT        NOT NULL,\
    step_id      TEXT        NOT NULL DEFAULT '',\
    task_id      TEXT,\
    actor_id     TEXT        NOT NULL,\
    payload_json JSONB       NOT NULL DEFAULT '{}'::jsonb,\
    recorded_at  TIMESTAMPTZ NOT NULL DEFAULT now()\
);\
CREATE INDEX IF NOT EXISTS idx_wf_events_instance \
    ON portico_kernel.workflow_events (instance_id, seq ASC);\
CREATE OR REPLACE FUNCTION portico_kernel.prevent_workflow_event_mutation() \
RETURNS TRIGGER LANGUAGE plpgsql AS $$ \
BEGIN \
    RAISE EXCEPTION 'portico_kernel.workflow_events is append-only; % is forbidden', TG_OP; \
END; \
$$;\
DO $$ \
BEGIN \
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_workflow_events_immutable') THEN \
        CREATE TRIGGER trg_workflow_events_immutable \
            BEFORE UPDATE OR DELETE ON portico_kernel.workflow_events \
            FOR EACH ROW \
            EXECUTE FUNCTION portico_kernel.prevent_workflow_event_mutation(); \
    END IF; \
END $$;";

/// Production `PostgreSQL` 16 [`WorkflowStore`] reusing the zero-dependency `PGv3` SCRAM-SHA-256 client.
#[derive(Debug)]
pub struct PostgresWorkflowStore {
    pg: PostgresPgBackend,
    instance_seq: AtomicU64,
    /// Immutable in-memory cache of validated definitions keyed by `(tenant_id, def_id, version)`
    /// to avoid re-querying and re-validating 100+ KiB JSON graphs on every read/write.
    def_cache: RwLock<BTreeMap<(String, String, u32), ValidatedWorkflowDef>>,
    /// Tracks tenants whose full definition catalog has been loaded into `def_cache`.
    tenant_defs_loaded: RwLock<BTreeSet<String>>,
}

impl PostgresWorkflowStore {
    /// Creates a new `PostgresWorkflowStore` targeting `config`.
    pub fn new(config: PgConfig) -> Self {
        Self {
            pg: PostgresPgBackend::new(config),
            instance_seq: AtomicU64::new(0),
            def_cache: RwLock::new(BTreeMap::new()),
            tenant_defs_loaded: RwLock::new(BTreeSet::new()),
        }
    }

    fn cache_definition(&self, tenant_id: &str, def: &ValidatedWorkflowDef) {
        if let Ok(mut guard) = self.def_cache.write() {
            guard.insert(
                (
                    tenant_id.to_owned(),
                    def.id().as_str().to_owned(),
                    def.version().get(),
                ),
                def.clone(),
            );
        }
    }

    fn cached_definition(
        &self,
        tenant_id: &str,
        def_id: &WorkflowDefId,
        version: WorkflowVersion,
    ) -> Option<ValidatedWorkflowDef> {
        self.def_cache
            .read()
            .ok()?
            .get(&(
                tenant_id.to_owned(),
                def_id.as_str().to_owned(),
                version.get(),
            ))
            .cloned()
    }

    fn load_definition_cached(
        &self,
        tx: &mut PgTx<'_>,
        tenant_id: &str,
        def_id: &WorkflowDefId,
        version: WorkflowVersion,
    ) -> Result<ValidatedWorkflowDef, WorkflowStoreError> {
        if let Some(def) = self.cached_definition(tenant_id, def_id, version) {
            return Ok(def);
        }
        let def = pg_load_definition(tx, tenant_id, def_id, version)?;
        self.cache_definition(tenant_id, &def);
        Ok(def)
    }

    /// Returns the credential-redacted `PostgreSQL` endpoint URL.
    pub fn redacted_url(&self) -> String {
        self.pg.redacted_url()
    }

    /// Verifies live `PostgreSQL` connectivity via `SELECT 1`.
    pub fn ping(&self) -> Result<(), WorkflowStoreError> {
        self.pg.ping().map_err(WorkflowStoreError::Storage)
    }

    /// Idempotently provisions all 5 `portico_kernel.workflow_*` tables, partial indexes, and
    /// append-only event immutability trigger so existing volumes upgrade automatically.
    pub fn ensure_schema(&self) -> Result<(), WorkflowStoreError> {
        self.pg
            .exec_simple(WORKFLOW_SCHEMA_DDL)
            .map(|_| ())
            .map_err(WorkflowStoreError::Storage)
    }

    fn mint_instance_id(&self, def_id: &WorkflowDefId, now_unix: u64) -> WorkflowInstanceId {
        let seq = self.instance_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let pid = std::process::id();
        let candidate = format!("wf-{}-{now_unix}-{pid}-{seq}", def_id.as_str());
        WorkflowInstanceId::parse(&candidate).unwrap_or_else(|_| {
            WorkflowInstanceId::parse(format!("wf-{now_unix}-{pid}-{seq}"))
                .expect("fallback PG instance id is valid")
        })
    }
}

impl WorkflowStore for PostgresWorkflowStore {
    fn register_definition(
        &self,
        tenant_id: &str,
        def: ValidatedWorkflowDef,
    ) -> Result<(), WorkflowStoreError> {
        let params = vec![
            SqlParam::Str(tenant_id.to_owned()),
            SqlParam::Str(def.id().as_str().to_owned()),
            SqlParam::Int(i64::from(def.version().get())),
            SqlParam::Str(def.owner_slice().as_str().to_owned()),
            SqlParam::Str(def.title().to_owned()),
            SqlParam::Str(def.description().to_owned()),
            SqlParam::Str(def.to_json_str()),
            SqlParam::Str(def.form_schemas_json_str()),
        ];
        self.pg
            .exec_query(
                "INSERT INTO portico_kernel.workflow_definitions \
                 (tenant_id, def_id, version, owner_slice, title, description, definition_json, form_schemas_json) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8::jsonb) \
                 ON CONFLICT (tenant_id, def_id, version) DO UPDATE SET \
                   owner_slice = EXCLUDED.owner_slice, \
                   title = EXCLUDED.title, \
                   description = EXCLUDED.description, \
                   definition_json = EXCLUDED.definition_json, \
                   form_schemas_json = EXCLUDED.form_schemas_json",
                &params,
            )
            .map_err(WorkflowStoreError::Storage)?;
        self.cache_definition(tenant_id, &def);
        Ok(())
    }

    fn list_definitions(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<ValidatedWorkflowDef>, WorkflowStoreError> {
        let already_loaded = self
            .tenant_defs_loaded
            .read()
            .is_ok_and(|s| s.contains(tenant_id));
        if already_loaded
            && let Ok(guard) = self.def_cache.read()
        {
            let mut defs: Vec<ValidatedWorkflowDef> = guard
                .iter()
                .filter(|((t, _, _), _)| t == tenant_id)
                .map(|(_, d)| d.clone())
                .collect();
            defs.sort_by(|a, b| {
                a.id()
                    .as_str()
                    .cmp(b.id().as_str())
                    .then_with(|| b.version().get().cmp(&a.version().get()))
            });
            return Ok(defs);
        }

        let rows = self
            .pg
            .exec_query(
                "SELECT definition_json::text, form_schemas_json::text \
                 FROM portico_kernel.workflow_definitions \
                 WHERE tenant_id = $1 \
                 ORDER BY def_id ASC, version DESC",
                &[SqlParam::Str(tenant_id.to_owned())],
            )
            .map_err(WorkflowStoreError::Storage)?;
        let defs: Vec<ValidatedWorkflowDef> =
            rows.iter().map(|r| decode_definition_row(r)).collect::<Result<_, _>>()?;
        if let Ok(mut guard) = self.def_cache.write() {
            for d in &defs {
                guard.insert(
                    (
                        tenant_id.to_owned(),
                        d.id().as_str().to_owned(),
                        d.version().get(),
                    ),
                    d.clone(),
                );
            }
        }
        if !defs.is_empty()
            && let Ok(mut loaded) = self.tenant_defs_loaded.write()
        {
            loaded.insert(tenant_id.to_owned());
        }
        Ok(defs)
    }

    fn latest_definition(
        &self,
        tenant_id: &str,
        def_id: &WorkflowDefId,
    ) -> Result<Option<ValidatedWorkflowDef>, WorkflowStoreError> {
        if let Ok(guard) = self.def_cache.read()
            && let Some(best) = guard
                .iter()
                .filter(|((t, id, _), _)| t == tenant_id && id == def_id.as_str())
                .max_by_key(|((_, _, v), _)| *v)
                .map(|(_, d)| d.clone())
        {
            return Ok(Some(best));
        }
        let rows = self
            .pg
            .exec_query(
                "SELECT definition_json::text, form_schemas_json::text \
                 FROM portico_kernel.workflow_definitions \
                 WHERE tenant_id = $1 AND def_id = $2 \
                 ORDER BY version DESC LIMIT 1",
                &[
                    SqlParam::Str(tenant_id.to_owned()),
                    SqlParam::Str(def_id.as_str().to_owned()),
                ],
            )
            .map_err(WorkflowStoreError::Storage)?;
        let parsed = rows.first().map(|r| decode_definition_row(r)).transpose()?;
        if let Some(ref def) = parsed {
            self.cache_definition(tenant_id, def);
        }
        Ok(parsed)
    }

    fn get_definition(
        &self,
        tenant_id: &str,
        def_id: &WorkflowDefId,
        version: WorkflowVersion,
    ) -> Result<Option<ValidatedWorkflowDef>, WorkflowStoreError> {
        if let Some(def) = self.cached_definition(tenant_id, def_id, version) {
            return Ok(Some(def));
        }
        let rows = self
            .pg
            .exec_query(
                "SELECT definition_json::text, form_schemas_json::text \
                 FROM portico_kernel.workflow_definitions \
                 WHERE tenant_id = $1 AND def_id = $2 AND version = $3",
                &[
                    SqlParam::Str(tenant_id.to_owned()),
                    SqlParam::Str(def_id.as_str().to_owned()),
                    SqlParam::Int(i64::from(version.get())),
                ],
            )
            .map_err(WorkflowStoreError::Storage)?;
        let parsed = rows.first().map(|r| decode_definition_row(r)).transpose()?;
        if let Some(ref def) = parsed {
            self.cache_definition(tenant_id, def);
        }
        Ok(parsed)
    }

    fn start_instance_with_effects(
        &self,
        tenant_id: &str,
        def_id: &WorkflowDefId,
        initiator_id: &UserId,
        scope: DomainScope,
        initial_values_json: &str,
        now_unix: u64,
    ) -> Result<(WorkflowInstanceView, Vec<WorkflowEffect>), WorkflowStoreError> {
        let def = self
            .latest_definition(tenant_id, def_id)?
            .ok_or_else(|| WorkflowStoreError::DefinitionNotFound(def_id.as_str().to_owned()))?;
        let initial_state_json = prepare_initial_state_json(&def, initial_values_json, now_unix)?;
        let instance_id = self.mint_instance_id(def.id(), now_unix);

        let pending = WorkflowInstance::<Pending>::new(
            instance_id.clone(),
            tenant_id,
            &def,
            initiator_id.clone(),
            scope,
            initial_state_json,
            now_unix,
        );
        let (transition, effects) = pending.start(&def, now_unix)?;
        let snapshot = snapshot_from_transition(transition);

        self.pg.run_tx(
            |tx| {
                pg_insert_instance(tx, &snapshot)?;
                pg_sync_tasks(tx, &snapshot.tasks)?;
                pg_sync_timers(
                    tx,
                    &snapshot.instance_id,
                    &snapshot.tenant_id,
                    &snapshot.timers,
                )?;
                pg_insert_events(tx, &snapshot.tenant_id, &snapshot.instance_id, &effects, now_unix)?;
                pg_insert_outbox_entries(
                    tx,
                    def.owner_slice().as_str(),
                    initiator_id.as_str(),
                    &snapshot,
                    &effects,
                    "workflow_started",
                )?;
                let events = pg_load_events(tx, &snapshot.instance_id)?;
                Ok((build_instance_view(&def, snapshot, events), effects.clone()))
            },
            WorkflowStoreError::Storage,
        )
    }

    fn start_child_instance(
        &self,
        tenant_id: &str,
        def_id: &WorkflowDefId,
        initiator: UserId,
        initial_values_json: &str,
        parent_instance_id: WorkflowInstanceId,
        parent_branch_id: BranchId,
        now_unix: u64,
    ) -> Result<(WorkflowInstanceView, Vec<WorkflowEffect>), WorkflowStoreError> {
        let def = self
            .latest_definition(tenant_id, def_id)?
            .ok_or_else(|| WorkflowStoreError::DefinitionNotFound(def_id.as_str().to_owned()))?;
        let initial_state_json = prepare_initial_state_json(&def, initial_values_json, now_unix)?;
        let instance_id = self.mint_instance_id(def.id(), now_unix);

        self.pg.run_tx(
            |tx| {
                let scope = pg_load_instance(tx, tenant_id, &parent_instance_id)?
                    .map_or(DomainScope::Enterprise, |s| s.domain_scope);
                let pending = WorkflowInstance::<Pending>::new(
                    instance_id.clone(),
                    tenant_id,
                    &def,
                    initiator.clone(),
                    scope,
                    initial_state_json.clone(),
                    now_unix,
                )
                .with_parent(parent_instance_id.clone(), parent_branch_id.clone());
                let (transition, effects) = pending.start(&def, now_unix)?;
                let snapshot = snapshot_from_transition(transition);

                pg_insert_instance(tx, &snapshot)?;
                pg_sync_tasks(tx, &snapshot.tasks)?;
                pg_sync_timers(
                    tx,
                    &snapshot.instance_id,
                    &snapshot.tenant_id,
                    &snapshot.timers,
                )?;
                pg_insert_events(tx, &snapshot.tenant_id, &snapshot.instance_id, &effects, now_unix)?;
                pg_insert_outbox_entries(
                    tx,
                    def.owner_slice().as_str(),
                    initiator.as_str(),
                    &snapshot,
                    &effects,
                    "child_workflow_started",
                )?;
                let events = pg_load_events(tx, &snapshot.instance_id)?;
                Ok((build_instance_view(&def, snapshot, events), effects))
            },
            WorkflowStoreError::Storage,
        )
    }

    fn register_child_link(
        &self,
        tenant_id: &str,
        parent_instance_id: &WorkflowInstanceId,
        link: ChildWorkflowLink,
    ) -> Result<WorkflowInstanceView, WorkflowStoreError> {
        self.pg.run_tx(
            |tx| {
                let snapshot = pg_load_instance(tx, tenant_id, parent_instance_id)?.ok_or_else(|| {
                    WorkflowStoreError::InstanceNotFound(parent_instance_id.as_str().to_owned())
                })?;
                let prev_version = snapshot.version;
                let def =
                    self.load_definition_cached(tx, tenant_id, &snapshot.def_id, snapshot.def_version)?;
                let mut active = match PersistedWorkflow::from_snapshot(snapshot)? {
                    PersistedWorkflow::Active(active) => active,
                    PersistedWorkflow::Terminated(_) => {
                        return Err(WorkflowStoreError::InvalidInput(format!(
                            "parent workflow instance '{parent_instance_id}' is already terminated"
                        )));
                    }
                };
                active.register_child_workflow(link.clone());
                let new_snapshot = active.to_snapshot();
                pg_update_instance_optimistic(tx, &new_snapshot, prev_version)?;
                let events = pg_load_events(tx, parent_instance_id)?;
                Ok(build_instance_view(&def, new_snapshot, events))
            },
            WorkflowStoreError::Storage,
        )
    }

    fn notify_parent_child_terminal(
        &self,
        tenant_id: &str,
        parent_instance_id: &WorkflowInstanceId,
        child_instance_id: &WorkflowInstanceId,
        child_status: WorkflowStatus,
        child_context_json: Option<&str>,
        now_unix: u64,
    ) -> Result<Option<(WorkflowInstanceView, Vec<WorkflowEffect>)>, WorkflowStoreError> {
        self.pg.run_tx(
            |tx| {
                let Some(snapshot) = pg_load_instance(tx, tenant_id, parent_instance_id)? else {
                    return Ok(None);
                };
                let prev_version = snapshot.version;
                let def =
                    self.load_definition_cached(tx, tenant_id, &snapshot.def_id, snapshot.def_version)?;
                let mut active = match PersistedWorkflow::from_snapshot(snapshot)? {
                    PersistedWorkflow::Active(active) => active,
                    PersistedWorkflow::Terminated(_) => return Ok(None),
                };

                let (transition, effects) = active.notify_child_terminal_with_effects(
                    &def,
                    child_instance_id,
                    child_status,
                    child_context_json,
                    now_unix,
                )?;
                let new_snapshot = snapshot_from_transition(transition);

                pg_update_instance_optimistic(tx, &new_snapshot, prev_version)?;
                pg_sync_tasks(tx, &new_snapshot.tasks)?;
                pg_sync_timers(tx, parent_instance_id, tenant_id, &new_snapshot.timers)?;
                pg_insert_events(tx, tenant_id, parent_instance_id, &effects, now_unix)?;
                pg_insert_outbox_entries(
                    tx,
                    def.owner_slice().as_str(),
                    "system",
                    &new_snapshot,
                    &effects,
                    "child_workflow_terminal",
                )?;
                let events = pg_load_events(tx, parent_instance_id)?;
                Ok(Some((build_instance_view(&def, new_snapshot, events), effects)))
            },
            WorkflowStoreError::Storage,
        )
    }

    fn get_instance(
        &self,
        tenant_id: &str,
        instance_id: &WorkflowInstanceId,
    ) -> Result<Option<WorkflowInstanceView>, WorkflowStoreError> {
        self.pg.run_tx(
            |tx| {
                let Some(snapshot) = pg_load_instance(tx, tenant_id, instance_id)? else {
                    return Ok(None);
                };
                let def = self.load_definition_cached(
                    tx,
                    tenant_id,
                    &snapshot.def_id,
                    snapshot.def_version,
                )?;
                let events = pg_load_events(tx, instance_id)?;
                Ok(Some(build_instance_view(&def, snapshot, events)))
            },
            WorkflowStoreError::Storage,
        )
    }

    fn list_instances(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<WorkflowInstanceView>, WorkflowStoreError> {
        self.pg.run_tx(
            |tx| {
                // Bulk tenant-scoped loading: 4 SQL queries total instead of 1 + 5*N!
                let snapshots = pg_load_all_tenant_instances(tx, tenant_id)?;
                if snapshots.is_empty() {
                    return Ok(Vec::new());
                }
                let mut events_by_inst = pg_load_all_tenant_events(tx, tenant_id)?;
                let mut views = Vec::with_capacity(snapshots.len());
                for snapshot in snapshots {
                    let def = self.load_definition_cached(
                        tx,
                        tenant_id,
                        &snapshot.def_id,
                        snapshot.def_version,
                    )?;
                    let events = events_by_inst
                        .remove(snapshot.instance_id.as_str())
                        .unwrap_or_default();
                    views.push(build_instance_view(&def, snapshot, events));
                }
                Ok(views)
            },
            WorkflowStoreError::Storage,
        )
    }

    fn list_tasks_for_principal(
        &self,
        tenant_id: &str,
        user_id: &str,
        effective_roles: &[RoleName],
        scope: &DomainScope,
        include_closed: bool,
    ) -> Result<Vec<WorkflowTaskView>, WorkflowStoreError> {
        self.pg.run_tx(
            |tx| {
                let snapshots = pg_load_tenant_instances_with_tasks(tx, tenant_id, include_closed)?;
                let mut views = Vec::new();
                for snapshot in snapshots {
                    let def = self.load_definition_cached(
                        tx,
                        tenant_id,
                        &snapshot.def_id,
                        snapshot.def_version,
                    )?;
                    for task in &snapshot.tasks {
                        if task_matches_principal(
                            task,
                            Some(&def),
                            user_id,
                            effective_roles,
                            scope,
                            include_closed,
                        ) {
                            views.push(build_task_view(&def, &snapshot, task));
                        }
                    }
                }
                sort_task_views(&mut views);
                Ok(views)
            },
            WorkflowStoreError::Storage,
        )
    }

    fn list_all_tasks(
        &self,
        tenant_id: &str,
        include_closed: bool,
    ) -> Result<Vec<WorkflowTaskView>, WorkflowStoreError> {
        self.pg.run_tx(
            |tx| {
                let snapshots = pg_load_tenant_instances_with_tasks(tx, tenant_id, include_closed)?;
                let mut views = Vec::new();
                for snapshot in snapshots {
                    let def = self.load_definition_cached(
                        tx,
                        tenant_id,
                        &snapshot.def_id,
                        snapshot.def_version,
                    )?;
                    for task in &snapshot.tasks {
                        if include_closed || task.status.is_active() {
                            views.push(build_task_view(&def, &snapshot, task));
                        }
                    }
                }
                sort_task_views(&mut views);
                Ok(views)
            },
            WorkflowStoreError::Storage,
        )
    }

    fn get_task_view(
        &self,
        tenant_id: &str,
        task_id: &TaskId,
    ) -> Result<Option<WorkflowTaskView>, WorkflowStoreError> {
        self.pg.run_tx(
            |tx| {
                let Some(instance_id) = pg_find_task_instance(tx, tenant_id, task_id)? else {
                    return Ok(None);
                };
                let Some(snapshot) = pg_load_instance(tx, tenant_id, &instance_id)? else {
                    return Ok(None);
                };
                let Some(task) = snapshot.tasks.iter().find(|t| &t.task_id == task_id) else {
                    return Ok(None);
                };
                let def = self.load_definition_cached(tx, tenant_id, &snapshot.def_id, snapshot.def_version)?;
                Ok(Some(build_task_view(&def, &snapshot, task)))
            },
            WorkflowStoreError::Storage,
        )
    }

    fn claim_task(
        &self,
        tenant_id: &str,
        task_id: &TaskId,
        actor_id: &UserId,
        effective_roles: &[RoleName],
        now_unix: u64,
    ) -> Result<WorkflowTaskView, WorkflowStoreError> {
        self.pg.run_tx(
            |tx| {
                let instance_id = pg_find_task_instance(tx, tenant_id, task_id)?
                    .ok_or_else(|| WorkflowStoreError::TaskNotFound(task_id.as_str().to_owned()))?;
                let snapshot = pg_load_instance(tx, tenant_id, &instance_id)?
                    .ok_or_else(|| WorkflowStoreError::TaskNotFound(task_id.as_str().to_owned()))?;
                let prev_version = snapshot.version;
                let def = self.load_definition_cached(tx, tenant_id, &snapshot.def_id, snapshot.def_version)?;
                let task_status = snapshot
                    .tasks
                    .iter()
                    .find(|t| &t.task_id == task_id)
                    .map(|t| t.status)
                    .ok_or_else(|| WorkflowStoreError::TaskNotFound(task_id.as_str().to_owned()))?;

                let active = match PersistedWorkflow::from_snapshot(snapshot)? {
                    PersistedWorkflow::Active(active) => active,
                    PersistedWorkflow::Terminated(_) => {
                        return Err(WorkflowStoreError::Execution(
                            WorkflowExecError::TaskNotActive {
                                task_id: task_id.clone(),
                                status: task_status,
                            },
                        ));
                    }
                };

                let (updated, effects) =
                    active.claim_task(task_id, actor_id, effective_roles, now_unix)?;
                let new_snapshot = updated.to_snapshot();

                pg_update_instance_optimistic(tx, &new_snapshot, prev_version)?;
                pg_sync_tasks(tx, &new_snapshot.tasks)?;
                pg_insert_events(tx, tenant_id, &instance_id, &effects, now_unix)?;
                pg_insert_outbox_entries(
                    tx,
                    def.owner_slice().as_str(),
                    actor_id.as_str(),
                    &new_snapshot,
                    &effects,
                    "task_claimed",
                )?;

                let updated_task = new_snapshot
                    .tasks
                    .iter()
                    .find(|t| &t.task_id == task_id)
                    .ok_or_else(|| WorkflowStoreError::TaskNotFound(task_id.as_str().to_owned()))?;
                Ok(build_task_view(&def, &new_snapshot, updated_task))
            },
            WorkflowStoreError::Storage,
        )
    }

    fn reassign_task(
        &self,
        tenant_id: &str,
        task_id: &TaskId,
        actor_id: &UserId,
        new_assignee: AssigneeTarget,
        reason: &str,
        expected_version: Option<u64>,
        now_unix: u64,
    ) -> Result<WorkflowTaskView, WorkflowStoreError> {
        self.pg.run_tx(
            |tx| {
                let instance_id = pg_find_task_instance(tx, tenant_id, task_id)?
                    .ok_or_else(|| WorkflowStoreError::TaskNotFound(task_id.as_str().to_owned()))?;
                let snapshot = pg_load_instance(tx, tenant_id, &instance_id)?
                    .ok_or_else(|| WorkflowStoreError::TaskNotFound(task_id.as_str().to_owned()))?;

                let prev_version = snapshot.version;
                if let Some(expected) = expected_version
                    && prev_version != expected
                {
                    return Err(WorkflowStoreError::Conflict {
                        expected_version: expected,
                        actual_version: prev_version,
                    });
                }

                let def = self.load_definition_cached(tx, tenant_id, &snapshot.def_id, snapshot.def_version)?;
                let task_status = snapshot
                    .tasks
                    .iter()
                    .find(|t| &t.task_id == task_id)
                    .map(|t| t.status)
                    .ok_or_else(|| WorkflowStoreError::TaskNotFound(task_id.as_str().to_owned()))?;

                let active = match PersistedWorkflow::from_snapshot(snapshot)? {
                    PersistedWorkflow::Active(active) => active,
                    PersistedWorkflow::Terminated(_) => {
                        return Err(WorkflowStoreError::Execution(
                            WorkflowExecError::TaskNotActive {
                                task_id: task_id.clone(),
                                status: task_status,
                            },
                        ));
                    }
                };

                let (updated, effects) =
                    active.reassign_task(&def, task_id, actor_id, new_assignee, reason, now_unix)?;
                let new_snapshot = updated.to_snapshot();
                let updated_task = new_snapshot
                    .tasks
                    .iter()
                    .find(|t| &t.task_id == task_id)
                    .ok_or_else(|| WorkflowStoreError::TaskNotFound(task_id.as_str().to_owned()))?;

                pg_update_instance_version_optimistic(tx, &new_snapshot, prev_version)?;
                pg_update_reassigned_task(tx, updated_task)?;
                pg_insert_events(tx, tenant_id, &instance_id, &effects, now_unix)?;
                pg_insert_outbox_entries(
                    tx,
                    def.owner_slice().as_str(),
                    actor_id.as_str(),
                    &new_snapshot,
                    &effects,
                    "task_reassigned",
                )?;

                Ok(build_task_view(&def, &new_snapshot, updated_task))
            },
            WorkflowStoreError::Storage,
        )
    }

    fn submit_task(
        &self,
        tenant_id: &str,
        task_id: &TaskId,
        actor_id: &UserId,
        effective_roles: &[RoleName],
        outcome: TaskOutcome,
        raw_values_json: &str,
        expected_version: Option<u64>,
        now_unix: u64,
    ) -> Result<WorkflowInstanceView, WorkflowStoreError> {
        self.pg.run_tx(
            |tx| {
                let instance_id = pg_find_task_instance(tx, tenant_id, task_id)?
                    .ok_or_else(|| WorkflowStoreError::TaskNotFound(task_id.as_str().to_owned()))?;
                let snapshot = pg_load_instance(tx, tenant_id, &instance_id)?
                    .ok_or_else(|| WorkflowStoreError::TaskNotFound(task_id.as_str().to_owned()))?;

                let prev_version = snapshot.version;
                if let Some(expected) = expected_version
                    && prev_version != expected
                {
                    return Err(WorkflowStoreError::Conflict {
                        expected_version: expected,
                        actual_version: prev_version,
                    });
                }

                let def = self.load_definition_cached(tx, tenant_id, &snapshot.def_id, snapshot.def_version)?;
                let task_snap = snapshot
                    .tasks
                    .iter()
                    .find(|t| &t.task_id == task_id)
                    .cloned()
                    .ok_or_else(|| WorkflowStoreError::TaskNotFound(task_id.as_str().to_owned()))?;

                let active = match PersistedWorkflow::from_snapshot(snapshot)? {
                    PersistedWorkflow::Active(active) => active,
                    PersistedWorkflow::Terminated(_) => {
                        return Err(WorkflowStoreError::Execution(
                            WorkflowExecError::TaskNotActive {
                                task_id: task_id.clone(),
                                status: task_snap.status,
                            },
                        ));
                    }
                };

                let parsed_submission =
                    parse_task_form_submission(&def, &task_snap, raw_values_json, now_unix)?;

                let (transition, effects) = active.apply_task_submission(
                    &def,
                    task_id,
                    actor_id,
                    effective_roles,
                    outcome,
                    parsed_submission.as_ref(),
                    now_unix,
                )?;
                let new_snapshot = snapshot_from_transition(transition);

                pg_update_instance_optimistic(tx, &new_snapshot, prev_version)?;
                pg_sync_tasks(tx, &new_snapshot.tasks)?;
                pg_sync_timers(
                    tx,
                    &new_snapshot.instance_id,
                    &new_snapshot.tenant_id,
                    &new_snapshot.timers,
                )?;
                pg_insert_events(tx, tenant_id, &instance_id, &effects, now_unix)?;
                pg_insert_outbox_entries(
                    tx,
                    def.owner_slice().as_str(),
                    actor_id.as_str(),
                    &new_snapshot,
                    &effects,
                    "task_submitted",
                )?;

                let events = pg_load_events(tx, &instance_id)?;
                Ok(build_instance_view(&def, new_snapshot, events))
            },
            WorkflowStoreError::Storage,
        )
    }

    fn sweep_due_timers(
        &self,
        now_unix: u64,
        limit: usize,
    ) -> Result<Vec<FiredTimerReport>, WorkflowStoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let now_i64 = u64_to_i64(now_unix, "now_unix")?;
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);

        self.pg.run_tx(
            |tx| {
                let due_rows = tx
                    .query(
                        "SELECT timer_id, instance_id, tenant_id \
                         FROM portico_kernel.workflow_timers \
                         WHERE fired_at IS NULL \
                           AND cancelled_at IS NULL \
                           AND fire_at <= to_timestamp($1::double precision) \
                         ORDER BY fire_at ASC \
                         LIMIT $2 \
                         FOR UPDATE SKIP LOCKED",
                        &[SqlParam::Int(now_i64), SqlParam::Int(limit_i64)],
                    )
                    .map_err(WorkflowStoreError::Storage)?;

                let mut reports = Vec::new();
                for row in due_rows {
                    let timer_id = TimerId::parse(req_col(&row, 0, "timer_id")?)
                        .map_err(|e| WorkflowStoreError::Storage(e.to_string()))?;
                    let instance_id = WorkflowInstanceId::parse(req_col(&row, 1, "instance_id")?)
                        .map_err(|e| WorkflowStoreError::Storage(e.to_string()))?;
                    let tenant_id = req_col(&row, 2, "tenant_id")?.to_owned();

                    let Some(snapshot) = pg_load_instance(tx, &tenant_id, &instance_id)? else {
                        continue;
                    };
                    let prev_version = snapshot.version;
                    let Some(timer_snap) = snapshot
                        .timers
                        .iter()
                        .find(|t| t.timer_id == timer_id && t.is_pending())
                        .cloned()
                    else {
                        continue;
                    };
                    let PersistedWorkflow::Active(active) =
                        PersistedWorkflow::from_snapshot(snapshot)?
                    else {
                        continue;
                    };
                    let def = self.load_definition_cached(
                        tx,
                        &tenant_id,
                        active.def_id(),
                        active.def_version(),
                    )?;

                    let (transition, effects) =
                        active.fire_due_timer(&def, &timer_id, now_unix)?;
                    let new_snapshot = snapshot_from_transition(transition);
                    let outcome_summary =
                        summarize_timer_firing(&timer_snap, &new_snapshot, &effects);

                    pg_update_instance_optimistic(tx, &new_snapshot, prev_version)?;
                    pg_sync_tasks(tx, &new_snapshot.tasks)?;
                    pg_sync_timers(tx, &instance_id, &tenant_id, &new_snapshot.timers)?;
                    pg_insert_events(tx, &tenant_id, &instance_id, &effects, now_unix)?;
                    pg_insert_outbox_entries(
                        tx,
                        def.owner_slice().as_str(),
                        "system",
                        &new_snapshot,
                        &effects,
                        "timer_fired",
                    )?;

                    reports.push(FiredTimerReport {
                        timer_id,
                        instance_id,
                        task_id: timer_snap.task_id,
                        kind: timer_snap.kind,
                        tier: timer_snap.tier,
                        outcome_summary,
                    });
                }
                Ok(reports)
            },
            WorkflowStoreError::Storage,
        )
    }

    fn cancel_instance(
        &self,
        tenant_id: &str,
        instance_id: &WorkflowInstanceId,
        actor_id: &UserId,
        reason: &str,
        now_unix: u64,
    ) -> Result<WorkflowInstanceView, WorkflowStoreError> {
        self.pg.run_tx(
            |tx| {
                let snapshot = pg_load_instance(tx, tenant_id, instance_id)?.ok_or_else(|| {
                    WorkflowStoreError::InstanceNotFound(instance_id.as_str().to_owned())
                })?;
                let prev_version = snapshot.version;
                let def = self.load_definition_cached(tx, tenant_id, &snapshot.def_id, snapshot.def_version)?;

                let active = match PersistedWorkflow::from_snapshot(snapshot)? {
                    PersistedWorkflow::Active(active) => active,
                    PersistedWorkflow::Terminated(_) => {
                        return Err(WorkflowStoreError::InvalidInput(format!(
                            "workflow instance '{instance_id}' is already terminated"
                        )));
                    }
                };

                let (terminated, effects) = active.cancel(actor_id, reason, now_unix);
                let new_snapshot = terminated.to_snapshot();

                pg_update_instance_optimistic(tx, &new_snapshot, prev_version)?;
                pg_sync_tasks(tx, &new_snapshot.tasks)?;
                pg_sync_timers(tx, instance_id, tenant_id, &new_snapshot.timers)?;
                pg_insert_events(tx, tenant_id, instance_id, &effects, now_unix)?;
                pg_insert_outbox_entries(
                    tx,
                    def.owner_slice().as_str(),
                    actor_id.as_str(),
                    &new_snapshot,
                    &effects,
                    "workflow_cancelled",
                )?;

                let events = pg_load_events(tx, instance_id)?;
                Ok(build_instance_view(&def, new_snapshot, events))
            },
            WorkflowStoreError::Storage,
        )
    }

    fn merge_instance_state_json(
        &self,
        tenant_id: &str,
        instance_id: &WorkflowInstanceId,
        patch_json: &str,
        now_unix: u64,
    ) -> Result<WorkflowInstanceView, WorkflowStoreError> {
        self.pg.run_tx(
            |tx| {
                let mut snapshot = pg_load_instance(tx, tenant_id, instance_id)?.ok_or_else(
                    || WorkflowStoreError::InstanceNotFound(instance_id.as_str().to_owned()),
                )?;
                let def = self.load_definition_cached(
                    tx,
                    tenant_id,
                    &snapshot.def_id,
                    snapshot.def_version,
                )?;
                snapshot.state_json = merge_state_json_str(&snapshot.state_json, patch_json)?;
                snapshot.updated_at_unix = now_unix;
                let updated_rows = tx
                    .query(
                        "UPDATE portico_kernel.workflow_instances \
                         SET state_json = $1::jsonb, updated_at = to_timestamp($2::double precision) \
                         WHERE tenant_id = $3 AND instance_id = $4 \
                         RETURNING instance_id",
                        &[
                            SqlParam::Str(snapshot.state_json.clone()),
                            SqlParam::Int(u64_to_i64(now_unix, "updated_at_unix")?),
                            SqlParam::Str(tenant_id.to_owned()),
                            SqlParam::Str(instance_id.as_str().to_owned()),
                        ],
                    )
                    .map_err(WorkflowStoreError::Storage)?;
                if updated_rows.is_empty() {
                    return Err(WorkflowStoreError::InstanceNotFound(
                        instance_id.as_str().to_owned(),
                    ));
                }
                let events = pg_load_events(tx, instance_id)?;
                Ok(build_instance_view(&def, snapshot, events))
            },
            WorkflowStoreError::Storage,
        )
    }

    fn backend_name(&self) -> &'static str {
        "postgres-v3"
    }
}

// ---------------------------------------------------------------------------
// 6. PostgreSQL Row Codecs & Transaction Helpers
// ---------------------------------------------------------------------------

fn pg_load_definition(
    tx: &mut PgTx<'_>,
    tenant_id: &str,
    def_id: &WorkflowDefId,
    version: WorkflowVersion,
) -> Result<ValidatedWorkflowDef, WorkflowStoreError> {
    let rows = tx
        .query(
            "SELECT definition_json::text, form_schemas_json::text \
             FROM portico_kernel.workflow_definitions \
             WHERE tenant_id = $1 AND def_id = $2 AND version = $3",
            &[
                SqlParam::Str(tenant_id.to_owned()),
                SqlParam::Str(def_id.as_str().to_owned()),
                SqlParam::Int(i64::from(version.get())),
            ],
        )
        .map_err(WorkflowStoreError::Storage)?;
    let row = rows.first().ok_or_else(|| {
        WorkflowStoreError::DefinitionNotFound(format!("{def_id} v{version}"))
    })?;
    decode_definition_row(row)
}

fn pg_find_task_instance(
    tx: &mut PgTx<'_>,
    tenant_id: &str,
    task_id: &TaskId,
) -> Result<Option<WorkflowInstanceId>, WorkflowStoreError> {
    let rows = tx
        .query(
            "SELECT instance_id FROM portico_kernel.workflow_tasks \
             WHERE tenant_id = $1 AND task_id = $2",
            &[
                SqlParam::Str(tenant_id.to_owned()),
                SqlParam::Str(task_id.as_str().to_owned()),
            ],
        )
        .map_err(WorkflowStoreError::Storage)?;
    rows.first()
        .map(|r| {
            let raw = req_col(r, 0, "instance_id")?;
            WorkflowInstanceId::parse(raw).map_err(|e| WorkflowStoreError::Storage(e.to_string()))
        })
        .transpose()
}

fn pg_load_instance(
    tx: &mut PgTx<'_>,
    tenant_id: &str,
    instance_id: &WorkflowInstanceId,
) -> Result<Option<WorkflowInstanceSnapshot>, WorkflowStoreError> {
    let rows = tx
        .query(
            "SELECT instance_id, tenant_id, def_id, def_version, status, version, initiator_id, \
                    domain_scope_json::text, state_json::text, active_tokens_json::text, \
                    fork_joins_json::text, step_actors_json::text, step_approvals_json::text, \
                    next_seq, EXTRACT(EPOCH FROM started_at)::bigint, \
                    EXTRACT(EPOCH FROM updated_at)::bigint, \
                    EXTRACT(EPOCH FROM completed_at)::bigint, \
                    parent_instance_id, parent_branch_id, child_workflows_json::text \
             FROM portico_kernel.workflow_instances \
             WHERE tenant_id = $1 AND instance_id = $2",
            &[
                SqlParam::Str(tenant_id.to_owned()),
                SqlParam::Str(instance_id.as_str().to_owned()),
            ],
        )
        .map_err(WorkflowStoreError::Storage)?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let tasks = pg_load_tasks(tx, instance_id)?;
    let timers = pg_load_timers(tx, instance_id)?;
    decode_instance_row(row, tasks, timers).map(Some)
}

fn pg_load_all_tenant_instances(
    tx: &mut PgTx<'_>,
    tenant_id: &str,
) -> Result<Vec<WorkflowInstanceSnapshot>, WorkflowStoreError> {
    let inst_rows = tx
        .query(
            "SELECT instance_id, tenant_id, def_id, def_version, status, version, initiator_id, \
                    domain_scope_json::text, state_json::text, active_tokens_json::text, \
                    fork_joins_json::text, step_actors_json::text, step_approvals_json::text, \
                    next_seq, EXTRACT(EPOCH FROM started_at)::bigint, \
                    EXTRACT(EPOCH FROM updated_at)::bigint, \
                    EXTRACT(EPOCH FROM completed_at)::bigint, \
                    parent_instance_id, parent_branch_id, child_workflows_json::text \
             FROM portico_kernel.workflow_instances \
             WHERE tenant_id = $1 \
             ORDER BY started_at DESC, instance_id DESC",
            &[SqlParam::Str(tenant_id.to_owned())],
        )
        .map_err(WorkflowStoreError::Storage)?;
    if inst_rows.is_empty() {
        return Ok(Vec::new());
    }
    let mut tasks_by_inst = pg_load_all_tenant_tasks(tx, tenant_id)?;
    let mut timers_by_inst = pg_load_all_tenant_timers(tx, tenant_id)?;
    let mut snapshots = Vec::with_capacity(inst_rows.len());
    for row in &inst_rows {
        let iid = req_col(row, 0, "instance_id")?;
        let tasks = tasks_by_inst.remove(iid).unwrap_or_default();
        let timers = timers_by_inst.remove(iid).unwrap_or_default();
        snapshots.push(decode_instance_row(row, tasks, timers)?);
    }
    Ok(snapshots)
}

fn pg_load_tenant_instances_with_tasks(
    tx: &mut PgTx<'_>,
    tenant_id: &str,
    include_closed: bool,
) -> Result<Vec<WorkflowInstanceSnapshot>, WorkflowStoreError> {
    let inst_sql = if include_closed {
        "SELECT instance_id, tenant_id, def_id, def_version, status, version, initiator_id, \
                domain_scope_json::text, state_json::text, active_tokens_json::text, \
                fork_joins_json::text, step_actors_json::text, step_approvals_json::text, \
                next_seq, EXTRACT(EPOCH FROM started_at)::bigint, \
                EXTRACT(EPOCH FROM updated_at)::bigint, \
                EXTRACT(EPOCH FROM completed_at)::bigint, \
                parent_instance_id, parent_branch_id, child_workflows_json::text \
         FROM portico_kernel.workflow_instances \
         WHERE tenant_id = $1 \
           AND instance_id IN (SELECT DISTINCT instance_id FROM portico_kernel.workflow_tasks WHERE tenant_id = $1) \
         ORDER BY started_at DESC, instance_id DESC"
    } else {
        "SELECT instance_id, tenant_id, def_id, def_version, status, version, initiator_id, \
                domain_scope_json::text, state_json::text, active_tokens_json::text, \
                fork_joins_json::text, step_actors_json::text, step_approvals_json::text, \
                next_seq, EXTRACT(EPOCH FROM started_at)::bigint, \
                EXTRACT(EPOCH FROM updated_at)::bigint, \
                EXTRACT(EPOCH FROM completed_at)::bigint, \
                parent_instance_id, parent_branch_id, child_workflows_json::text \
         FROM portico_kernel.workflow_instances \
         WHERE tenant_id = $1 \
           AND instance_id IN ( \
               SELECT DISTINCT instance_id FROM portico_kernel.workflow_tasks \
               WHERE tenant_id = $1 AND status IN ('open', 'claimed', 'escalated') \
           ) \
         ORDER BY started_at DESC, instance_id DESC"
    };
    let inst_rows = tx
        .query(inst_sql, &[SqlParam::Str(tenant_id.to_owned())])
        .map_err(WorkflowStoreError::Storage)?;
    if inst_rows.is_empty() {
        return Ok(Vec::new());
    }
    let mut tasks_by_inst = pg_load_all_tenant_tasks(tx, tenant_id)?;
    let mut timers_by_inst = pg_load_all_tenant_timers(tx, tenant_id)?;
    let mut snapshots = Vec::with_capacity(inst_rows.len());
    for row in &inst_rows {
        let iid = req_col(row, 0, "instance_id")?;
        let tasks = tasks_by_inst.remove(iid).unwrap_or_default();
        let timers = timers_by_inst.remove(iid).unwrap_or_default();
        snapshots.push(decode_instance_row(row, tasks, timers)?);
    }
    Ok(snapshots)
}

fn pg_load_all_tenant_tasks(
    tx: &mut PgTx<'_>,
    tenant_id: &str,
) -> Result<BTreeMap<String, Vec<TaskRecord>>, WorkflowStoreError> {
    let rows = tx
        .query(
            "SELECT task_id, instance_id, tenant_id, step_id, branch_id, kind, title, \
                    assignee_role, assignee_user, domain_scope_json::text, status, \
                    escalation_tier, form_schema_id, EXTRACT(EPOCH FROM due_at)::bigint, \
                    claimed_by, completed_by, outcome, submission_json::text, version, \
                    EXTRACT(EPOCH FROM created_at)::bigint, EXTRACT(EPOCH FROM completed_at)::bigint \
             FROM portico_kernel.workflow_tasks \
             WHERE tenant_id = $1 \
             ORDER BY created_at ASC, task_id ASC",
            &[SqlParam::Str(tenant_id.to_owned())],
        )
        .map_err(WorkflowStoreError::Storage)?;
    let mut map: BTreeMap<String, Vec<TaskRecord>> = BTreeMap::new();
    for r in &rows {
        let task = decode_task_row(r)?;
        map.entry(task.instance_id.as_str().to_owned())
            .or_default()
            .push(task);
    }
    Ok(map)
}

fn pg_load_all_tenant_timers(
    tx: &mut PgTx<'_>,
    tenant_id: &str,
) -> Result<BTreeMap<String, Vec<ScheduledTimer>>, WorkflowStoreError> {
    let rows = tx
        .query(
            "SELECT timer_id, task_id, kind, tier, EXTRACT(EPOCH FROM fire_at)::bigint, \
                    payload_json::text, EXTRACT(EPOCH FROM fired_at)::bigint, \
                    EXTRACT(EPOCH FROM cancelled_at)::bigint, instance_id \
             FROM portico_kernel.workflow_timers \
             WHERE tenant_id = $1 \
             ORDER BY fire_at ASC, timer_id ASC",
            &[SqlParam::Str(tenant_id.to_owned())],
        )
        .map_err(WorkflowStoreError::Storage)?;
    let mut map: BTreeMap<String, Vec<ScheduledTimer>> = BTreeMap::new();
    for r in &rows {
        let iid = req_col(r, 8, "instance_id")?.to_owned();
        let timer = decode_timer_row(r)?;
        map.entry(iid).or_default().push(timer);
    }
    Ok(map)
}

fn pg_load_all_tenant_events(
    tx: &mut PgTx<'_>,
    tenant_id: &str,
) -> Result<BTreeMap<String, Vec<WorkflowEventRecord>>, WorkflowStoreError> {
    let rows = tx
        .query(
            "SELECT seq, instance_id, tenant_id, event_kind, step_id, task_id, actor_id, \
                    payload_json::text, EXTRACT(EPOCH FROM recorded_at)::bigint \
             FROM portico_kernel.workflow_events \
             WHERE tenant_id = $1 \
             ORDER BY seq ASC",
            &[SqlParam::Str(tenant_id.to_owned())],
        )
        .map_err(WorkflowStoreError::Storage)?;
    let mut map: BTreeMap<String, Vec<WorkflowEventRecord>> = BTreeMap::new();
    for r in &rows {
        let ev = decode_event_row(r)?;
        map.entry(ev.instance_id.as_str().to_owned())
            .or_default()
            .push(ev);
    }
    Ok(map)
}

fn pg_load_tasks(
    tx: &mut PgTx<'_>,
    instance_id: &WorkflowInstanceId,
) -> Result<Vec<TaskRecord>, WorkflowStoreError> {
    let rows = tx
        .query(
            "SELECT task_id, instance_id, tenant_id, step_id, branch_id, kind, title, \
                    assignee_role, assignee_user, domain_scope_json::text, status, \
                    escalation_tier, form_schema_id, EXTRACT(EPOCH FROM due_at)::bigint, \
                    claimed_by, completed_by, outcome, submission_json::text, version, \
                    EXTRACT(EPOCH FROM created_at)::bigint, EXTRACT(EPOCH FROM completed_at)::bigint \
             FROM portico_kernel.workflow_tasks \
             WHERE instance_id = $1 \
             ORDER BY created_at ASC, task_id ASC",
            &[SqlParam::Str(instance_id.as_str().to_owned())],
        )
        .map_err(WorkflowStoreError::Storage)?;
    rows.iter().map(|r| decode_task_row(r)).collect()
}

fn pg_load_timers(
    tx: &mut PgTx<'_>,
    instance_id: &WorkflowInstanceId,
) -> Result<Vec<ScheduledTimer>, WorkflowStoreError> {
    let rows = tx
        .query(
            "SELECT timer_id, task_id, kind, tier, EXTRACT(EPOCH FROM fire_at)::bigint, \
                    payload_json::text, EXTRACT(EPOCH FROM fired_at)::bigint, \
                    EXTRACT(EPOCH FROM cancelled_at)::bigint \
             FROM portico_kernel.workflow_timers \
             WHERE instance_id = $1 \
             ORDER BY fire_at ASC, timer_id ASC",
            &[SqlParam::Str(instance_id.as_str().to_owned())],
        )
        .map_err(WorkflowStoreError::Storage)?;
    rows.iter().map(|r| decode_timer_row(r)).collect()
}

fn pg_load_events(
    tx: &mut PgTx<'_>,
    instance_id: &WorkflowInstanceId,
) -> Result<Vec<WorkflowEventRecord>, WorkflowStoreError> {
    let rows = tx
        .query(
            "SELECT seq, instance_id, tenant_id, event_kind, step_id, task_id, actor_id, \
                    payload_json::text, EXTRACT(EPOCH FROM recorded_at)::bigint \
             FROM portico_kernel.workflow_events \
             WHERE instance_id = $1 \
             ORDER BY seq ASC",
            &[SqlParam::Str(instance_id.as_str().to_owned())],
        )
        .map_err(WorkflowStoreError::Storage)?;
    rows.iter().map(|r| decode_event_row(r)).collect()
}

fn pg_insert_instance(
    tx: &mut PgTx<'_>,
    snapshot: &WorkflowInstanceSnapshot,
) -> Result<(), WorkflowStoreError> {
    let params = vec![
        SqlParam::Str(snapshot.instance_id.as_str().to_owned()),
        SqlParam::Str(snapshot.tenant_id.clone()),
        SqlParam::Str(snapshot.def_id.as_str().to_owned()),
        SqlParam::Int(i64::from(snapshot.def_version.get())),
        SqlParam::Str(snapshot.status.as_str().to_owned()),
        SqlParam::Int(u64_to_i64(snapshot.version, "version")?),
        SqlParam::Str(snapshot.initiator_id.as_str().to_owned()),
        SqlParam::Str(snapshot.domain_scope.to_json_str()),
        SqlParam::Str(snapshot.state_json.clone()),
        SqlParam::Str(serialize_active_tokens(&snapshot.active_tokens)),
        SqlParam::Str(serialize_fork_joins(&snapshot.fork_joins)),
        SqlParam::Str(serialize_step_actors(&snapshot.step_actors)),
        SqlParam::Str(serialize_step_approvals(&snapshot.step_approvals)),
        SqlParam::Int(u64_to_i64(snapshot.next_seq, "next_seq")?),
        SqlParam::Int(u64_to_i64(snapshot.started_at_unix, "started_at_unix")?),
        SqlParam::Int(u64_to_i64(snapshot.updated_at_unix, "updated_at_unix")?),
        opt_unix_param(snapshot.completed_at_unix, "completed_at_unix")?,
        snapshot
            .parent_instance_id
            .as_ref()
            .map_or(SqlParam::Null, |id| SqlParam::Str(id.as_str().to_owned())),
        snapshot
            .parent_branch_id
            .as_ref()
            .map_or(SqlParam::Null, |id| SqlParam::Str(id.as_str().to_owned())),
        SqlParam::Str(serialize_child_workflows(&snapshot.child_workflows)),
    ];
    tx.query(
        "INSERT INTO portico_kernel.workflow_instances \
         (instance_id, tenant_id, def_id, def_version, status, version, initiator_id, \
          domain_scope_json, state_json, active_tokens_json, fork_joins_json, \
          step_actors_json, step_approvals_json, next_seq, started_at, updated_at, completed_at, \
          parent_instance_id, parent_branch_id, child_workflows_json) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9::jsonb, $10::jsonb, $11::jsonb, \
                 $12::jsonb, $13::jsonb, $14, to_timestamp($15::double precision), \
                 to_timestamp($16::double precision), to_timestamp($17::double precision), \
                 $18, $19, $20::jsonb)",
        &params,
    )
    .map(|_| ())
    .map_err(WorkflowStoreError::Storage)
}

fn pg_update_instance_optimistic(
    tx: &mut PgTx<'_>,
    snapshot: &WorkflowInstanceSnapshot,
    expected_version: u64,
) -> Result<(), WorkflowStoreError> {
    let params = vec![
        SqlParam::Str(snapshot.instance_id.as_str().to_owned()),
        SqlParam::Int(u64_to_i64(expected_version, "expected_version")?),
        SqlParam::Str(snapshot.status.as_str().to_owned()),
        SqlParam::Int(u64_to_i64(snapshot.version, "version")?),
        SqlParam::Str(snapshot.state_json.clone()),
        SqlParam::Str(serialize_active_tokens(&snapshot.active_tokens)),
        SqlParam::Str(serialize_fork_joins(&snapshot.fork_joins)),
        SqlParam::Str(serialize_step_actors(&snapshot.step_actors)),
        SqlParam::Str(serialize_step_approvals(&snapshot.step_approvals)),
        SqlParam::Int(u64_to_i64(snapshot.next_seq, "next_seq")?),
        SqlParam::Int(u64_to_i64(snapshot.updated_at_unix, "updated_at_unix")?),
        opt_unix_param(snapshot.completed_at_unix, "completed_at_unix")?,
        SqlParam::Str(serialize_child_workflows(&snapshot.child_workflows)),
    ];
    let rows = tx
        .query(
            "UPDATE portico_kernel.workflow_instances \
             SET status = $3, \
                 version = $4, \
                 state_json = $5::jsonb, \
                 active_tokens_json = $6::jsonb, \
                 fork_joins_json = $7::jsonb, \
                 step_actors_json = $8::jsonb, \
                 step_approvals_json = $9::jsonb, \
                 next_seq = $10, \
                 updated_at = to_timestamp($11::double precision), \
                 completed_at = to_timestamp($12::double precision), \
                 child_workflows_json = $13::jsonb \
             WHERE instance_id = $1 AND version = $2 \
             RETURNING version",
            &params,
        )
        .map_err(WorkflowStoreError::Storage)?;

    if rows.is_empty() {
        let actual_rows = tx
            .query(
                "SELECT version FROM portico_kernel.workflow_instances WHERE instance_id = $1",
                &[SqlParam::Str(snapshot.instance_id.as_str().to_owned())],
            )
            .map_err(WorkflowStoreError::Storage)?;
        let actual_version = actual_rows
            .first()
            .and_then(|r| r.first())
            .and_then(Option::as_deref)
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        return Err(WorkflowStoreError::Conflict {
            expected_version,
            actual_version,
        });
    }
    Ok(())
}

fn pg_update_instance_version_optimistic(
    tx: &mut PgTx<'_>,
    snapshot: &WorkflowInstanceSnapshot,
    expected_version: u64,
) -> Result<(), WorkflowStoreError> {
    let params = vec![
        SqlParam::Str(snapshot.tenant_id.clone()),
        SqlParam::Str(snapshot.instance_id.as_str().to_owned()),
        SqlParam::Int(u64_to_i64(expected_version, "expected_version")?),
        SqlParam::Int(u64_to_i64(snapshot.version, "version")?),
        SqlParam::Int(u64_to_i64(snapshot.updated_at_unix, "updated_at_unix")?),
    ];
    let rows = tx
        .query(
            "UPDATE portico_kernel.workflow_instances \
             SET version = $4, \
                 updated_at = to_timestamp($5::double precision) \
             WHERE tenant_id = $1 AND instance_id = $2 AND version = $3 \
             RETURNING version",
            &params,
        )
        .map_err(WorkflowStoreError::Storage)?;

    if rows.is_empty() {
        let actual_rows = tx
            .query(
                "SELECT version FROM portico_kernel.workflow_instances \
                 WHERE tenant_id = $1 AND instance_id = $2",
                &[
                    SqlParam::Str(snapshot.tenant_id.clone()),
                    SqlParam::Str(snapshot.instance_id.as_str().to_owned()),
                ],
            )
            .map_err(WorkflowStoreError::Storage)?;
        let actual_version = actual_rows
            .first()
            .and_then(|r| r.first())
            .and_then(Option::as_deref)
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        return Err(WorkflowStoreError::Conflict {
            expected_version,
            actual_version,
        });
    }
    Ok(())
}

fn pg_update_reassigned_task(
    tx: &mut PgTx<'_>,
    task: &TaskRecord,
) -> Result<(), WorkflowStoreError> {
    let params = vec![
        SqlParam::Str(task.tenant_id.clone()),
        SqlParam::Str(task.task_id.as_str().to_owned()),
        task.assignee_role
            .as_ref()
            .map_or(SqlParam::Null, |r| SqlParam::Str(r.as_str().to_owned())),
        task.assignee_user
            .as_ref()
            .map_or(SqlParam::Null, |u| SqlParam::Str(u.as_str().to_owned())),
        task.claimed_by
            .as_ref()
            .map_or(SqlParam::Null, |u| SqlParam::Str(u.as_str().to_owned())),
        SqlParam::Str(task.status.as_str().to_owned()),
        SqlParam::Int(u64_to_i64(task.version, "task.version")?),
    ];
    tx.query(
        "UPDATE portico_kernel.workflow_tasks \
         SET assignee_role = $3, \
             assignee_user = $4, \
             claimed_by = $5, \
             status = $6, \
             version = $7 \
         WHERE tenant_id = $1 AND task_id = $2",
        &params,
    )
    .map(|_| ())
    .map_err(WorkflowStoreError::Storage)
}

fn pg_sync_tasks(tx: &mut PgTx<'_>, tasks: &[TaskRecord]) -> Result<(), WorkflowStoreError> {
    for task in tasks {
        let params = vec![
            SqlParam::Str(task.task_id.as_str().to_owned()),
            SqlParam::Str(task.instance_id.as_str().to_owned()),
            SqlParam::Str(task.tenant_id.clone()),
            SqlParam::Str(task.step_id.as_str().to_owned()),
            SqlParam::Str(task.branch_id.as_str().to_owned()),
            SqlParam::Str(task.kind.as_str().to_owned()),
            SqlParam::Str(task.title.clone()),
            task.assignee_role
                .as_ref()
                .map_or(SqlParam::Null, |r| SqlParam::Str(r.as_str().to_owned())),
            task.assignee_user
                .as_ref()
                .map_or(SqlParam::Null, |u| SqlParam::Str(u.as_str().to_owned())),
            SqlParam::Str(task.domain_scope.to_json_str()),
            SqlParam::Str(task.status.as_str().to_owned()),
            SqlParam::Int(i64::from(task.escalation_tier)),
            task.form_schema_id
                .as_ref()
                .map_or(SqlParam::Null, |f| SqlParam::Str(f.as_str().to_owned())),
            opt_unix_param(task.due_at_unix, "due_at_unix")?,
            task.claimed_by
                .as_ref()
                .map_or(SqlParam::Null, |u| SqlParam::Str(u.as_str().to_owned())),
            task.completed_by
                .as_ref()
                .map_or(SqlParam::Null, |u| SqlParam::Str(u.as_str().to_owned())),
            task.outcome
                .map_or(SqlParam::Null, |o| SqlParam::Str(o.as_str().to_owned())),
            task.submission_json
                .clone()
                .map_or(SqlParam::Null, SqlParam::Str),
            SqlParam::Int(u64_to_i64(task.version, "task.version")?),
            SqlParam::Int(u64_to_i64(task.created_at_unix, "task.created_at_unix")?),
            opt_unix_param(task.completed_at_unix, "task.completed_at_unix")?,
        ];
        tx.query(
            "INSERT INTO portico_kernel.workflow_tasks \
             (task_id, instance_id, tenant_id, step_id, branch_id, kind, title, \
              assignee_role, assignee_user, domain_scope_json, status, escalation_tier, \
              form_schema_id, due_at, claimed_by, completed_by, outcome, submission_json, \
              version, created_at, completed_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11, $12, $13, \
                     to_timestamp($14::double precision), $15, $16, $17, $18::jsonb, \
                     $19, to_timestamp($20::double precision), to_timestamp($21::double precision)) \
             ON CONFLICT (task_id) DO UPDATE SET \
               assignee_role = EXCLUDED.assignee_role, \
               assignee_user = EXCLUDED.assignee_user, \
               status = EXCLUDED.status, \
               escalation_tier = EXCLUDED.escalation_tier, \
               due_at = EXCLUDED.due_at, \
               claimed_by = EXCLUDED.claimed_by, \
               completed_by = EXCLUDED.completed_by, \
               outcome = EXCLUDED.outcome, \
               submission_json = EXCLUDED.submission_json, \
               version = EXCLUDED.version, \
               completed_at = EXCLUDED.completed_at",
            &params,
        )
        .map_err(WorkflowStoreError::Storage)?;
    }
    Ok(())
}

fn pg_sync_timers(
    tx: &mut PgTx<'_>,
    instance_id: &WorkflowInstanceId,
    tenant_id: &str,
    timers: &[ScheduledTimer],
) -> Result<(), WorkflowStoreError> {
    for timer in timers {
        let params = vec![
            SqlParam::Str(timer.timer_id.as_str().to_owned()),
            SqlParam::Str(instance_id.as_str().to_owned()),
            SqlParam::Str(tenant_id.to_owned()),
            timer
                .task_id
                .as_ref()
                .map_or(SqlParam::Null, |t| SqlParam::Str(t.as_str().to_owned())),
            SqlParam::Str(timer.kind.as_str().to_owned()),
            SqlParam::Int(i64::from(timer.tier)),
            SqlParam::Int(u64_to_i64(timer.fire_at_unix, "timer.fire_at_unix")?),
            SqlParam::Str(timer.payload_json.clone()),
            opt_unix_param(timer.fired_at_unix, "timer.fired_at_unix")?,
            opt_unix_param(timer.cancelled_at_unix, "timer.cancelled_at_unix")?,
        ];
        tx.query(
            "INSERT INTO portico_kernel.workflow_timers \
             (timer_id, instance_id, tenant_id, task_id, kind, tier, fire_at, payload_json, fired_at, cancelled_at) \
             VALUES ($1, $2, $3, $4, $5, $6, to_timestamp($7::double precision), $8::jsonb, \
                     to_timestamp($9::double precision), to_timestamp($10::double precision)) \
             ON CONFLICT (timer_id) DO UPDATE SET \
               fired_at = EXCLUDED.fired_at, \
               cancelled_at = EXCLUDED.cancelled_at",
            &params,
        )
        .map_err(WorkflowStoreError::Storage)?;
    }
    Ok(())
}

fn pg_insert_events(
    tx: &mut PgTx<'_>,
    tenant_id: &str,
    instance_id: &WorkflowInstanceId,
    effects: &[WorkflowEffect],
    now_unix: u64,
) -> Result<(), WorkflowStoreError> {
    let now_i64 = u64_to_i64(now_unix, "now_unix")?;
    for effect in effects {
        let event_row = match effect {
            WorkflowEffect::EmitEvent {
                event_kind,
                step_id,
                task_id,
                actor_id,
                payload_json,
            } => Some((
                event_kind.as_str(),
                step_id.as_str(),
                task_id.as_ref().map(TaskId::as_str),
                actor_id.as_str(),
                payload_json.clone(),
            )),
            WorkflowEffect::TaskReassigned {
                task_id,
                step_id,
                previous_role,
                previous_user,
                new_assignee,
                reassigned_by,
                reason,
            } => Some((
                "task_reassigned",
                step_id.as_str(),
                Some(task_id.as_str()),
                reassigned_by.as_str(),
                task_reassigned_payload_json(
                    previous_role.as_ref(),
                    previous_user.as_ref(),
                    new_assignee,
                    reason,
                ),
            )),
            WorkflowEffect::SpawnSubWorkflows {
                step_id, branches, ..
            } => Some((
                "sub_workflows_spawn_requested",
                step_id.as_str(),
                None,
                "system",
                spawn_sub_workflows_payload_json(branches),
            )),
            _ => None,
        };

        if let Some((event_kind, step_id, task_id, actor_id, payload_json)) = event_row {
            let params = vec![
                SqlParam::Str(instance_id.as_str().to_owned()),
                SqlParam::Str(tenant_id.to_owned()),
                SqlParam::Str(event_kind.to_owned()),
                SqlParam::Str(step_id.to_owned()),
                task_id.map_or(SqlParam::Null, |t| SqlParam::Str(t.to_owned())),
                SqlParam::Str(actor_id.to_owned()),
                SqlParam::Str(payload_json),
                SqlParam::Int(now_i64),
            ];
            tx.query(
                "INSERT INTO portico_kernel.workflow_events \
                 (instance_id, tenant_id, event_kind, step_id, task_id, actor_id, payload_json, recorded_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, to_timestamp($8::double precision))",
                &params,
            )
            .map_err(WorkflowStoreError::Storage)?;
        }
    }
    Ok(())
}

fn pg_insert_outbox_entries(
    tx: &mut PgTx<'_>,
    slice_id: &str,
    actor_id: &str,
    snapshot: &WorkflowInstanceSnapshot,
    effects: &[WorkflowEffect],
    reason: &str,
) -> Result<(), WorkflowStoreError> {
    for effect in effects {
        if let WorkflowEffect::WriteOutbox {
            topic,
            payload_json,
        } = effect
        {
            let params = vec![
                SqlParam::Str(slice_id.to_owned()),
                SqlParam::Str(actor_id.to_owned()),
                SqlParam::Str("kafka".to_owned()),
                SqlParam::Str(topic.clone()),
                SqlParam::Str(snapshot.instance_id.as_str().to_owned()),
                SqlParam::Str(payload_json.clone()),
            ];
            tx.query(
                "INSERT INTO portico_kernel.portico_outbox \
                 (slice_id, actor_id, target_kind, target_destination, partition_key, payload_json) \
                 VALUES ($1, $2, $3, $4, $5, $6::jsonb)",
                &params,
            )
            .map_err(WorkflowStoreError::Storage)?;
        }
    }

    // Always emit an atomic Valkey Pub/Sub notification for live portal UI updates.
    let updated_payload = workflow_updated_payload_json(snapshot, reason);
    let pubsub_params = vec![
        SqlParam::Str(slice_id.to_owned()),
        SqlParam::Str(actor_id.to_owned()),
        SqlParam::Str("valkey_pubsub".to_owned()),
        SqlParam::Str("workflow_updated".to_owned()),
        SqlParam::Str(snapshot.instance_id.as_str().to_owned()),
        SqlParam::Str(updated_payload),
    ];
    tx.query(
        "INSERT INTO portico_kernel.portico_outbox \
         (slice_id, actor_id, target_kind, target_destination, partition_key, payload_json) \
         VALUES ($1, $2, $3, $4, $5, $6::jsonb)",
        &pubsub_params,
    )
    .map(|_| ())
    .map_err(WorkflowStoreError::Storage)
}

// ---------------------------------------------------------------------------
// 7. JSONB & Enum Serialization Codecs
// ---------------------------------------------------------------------------

fn decode_definition_row(row: &[Option<String>]) -> Result<ValidatedWorkflowDef, WorkflowStoreError> {
    let def_json = req_col(row, 0, "definition_json")?;
    let forms_json = row
        .get(1)
        .and_then(Option::as_deref)
        .unwrap_or("{}");
    ValidatedWorkflowDef::from_json_str(def_json, forms_json)
        .map_err(|e| WorkflowStoreError::Storage(format!("corrupt stored workflow definition: {e}")))
}

fn decode_instance_row(
    row: &[Option<String>],
    tasks: Vec<TaskRecord>,
    timers: Vec<ScheduledTimer>,
) -> Result<WorkflowInstanceSnapshot, WorkflowStoreError> {
    let instance_id = WorkflowInstanceId::parse(req_col(row, 0, "instance_id")?)
        .map_err(|e| WorkflowStoreError::Storage(e.to_string()))?;
    let tenant_id = req_col(row, 1, "tenant_id")?.to_owned();
    let def_id = WorkflowDefId::parse(req_col(row, 2, "def_id")?)
        .map_err(|e| WorkflowStoreError::Storage(e.to_string()))?;
    let def_version = WorkflowVersion::parse(req_col(row, 3, "def_version")?)
        .map_err(|e| WorkflowStoreError::Storage(e.to_string()))?;
    let status = parse_workflow_status(req_col(row, 4, "status")?)?;
    let version = req_u64_col(row, 5, "version")?;
    let initiator_id = UserId::parse(req_col(row, 6, "initiator_id")?)
        .map_err(|e| WorkflowStoreError::Storage(e.to_string()))?;
    let domain_scope = DomainScope::from_json_str(req_col(row, 7, "domain_scope_json")?)
        .map_err(|e| WorkflowStoreError::Storage(e.to_string()))?;
    let state_json = req_col(row, 8, "state_json")?.to_owned();
    let active_tokens = parse_active_tokens(req_col(row, 9, "active_tokens_json")?)?;
    let fork_joins = parse_fork_joins(req_col(row, 10, "fork_joins_json")?)?;
    let step_actors = parse_step_actors(req_col(row, 11, "step_actors_json")?)?;
    let step_approvals = parse_step_approvals(req_col(row, 12, "step_approvals_json")?)?;
    let next_seq = req_u64_col(row, 13, "next_seq")?;
    let started_at_unix = req_u64_col(row, 14, "started_at")?;
    let updated_at_unix = req_u64_col(row, 15, "updated_at")?;
    let completed_at_unix = opt_u64_col(row, 16, "completed_at")?;
    let parent_instance_id = opt_col(row, 17)
        .filter(|s| !s.is_empty())
        .map(|s| WorkflowInstanceId::parse(s).map_err(|e| WorkflowStoreError::Storage(e.to_string())))
        .transpose()?;
    let parent_branch_id = opt_col(row, 18)
        .filter(|s| !s.is_empty())
        .map(|s| BranchId::parse(s).map_err(|e| WorkflowStoreError::Storage(e.to_string())))
        .transpose()?;
    let child_workflows = match opt_col(row, 19).filter(|s| !s.trim().is_empty()) {
        Some(raw) => parse_child_workflows(raw)?,
        None => Vec::new(),
    };

    Ok(WorkflowInstanceSnapshot {
        instance_id,
        tenant_id,
        def_id,
        def_version,
        status,
        version,
        initiator_id,
        domain_scope,
        state_json,
        active_tokens,
        tasks,
        timers,
        fork_joins,
        step_actors,
        step_approvals,
        next_seq,
        started_at_unix,
        updated_at_unix,
        completed_at_unix,
        parent_instance_id,
        parent_branch_id,
        child_workflows,
    })
}

fn decode_task_row(row: &[Option<String>]) -> Result<TaskRecord, WorkflowStoreError> {
    let task_id = TaskId::parse(req_col(row, 0, "task_id")?)
        .map_err(|e| WorkflowStoreError::Storage(e.to_string()))?;
    let instance_id = WorkflowInstanceId::parse(req_col(row, 1, "instance_id")?)
        .map_err(|e| WorkflowStoreError::Storage(e.to_string()))?;
    let tenant_id = req_col(row, 2, "tenant_id")?.to_owned();
    let step_id = StepId::parse(req_col(row, 3, "step_id")?)
        .map_err(|e| WorkflowStoreError::Storage(e.to_string()))?;
    let branch_id = BranchId::parse(req_col(row, 4, "branch_id")?)
        .map_err(|e| WorkflowStoreError::Storage(e.to_string()))?;
    let kind = parse_task_kind(req_col(row, 5, "kind")?)?;
    let title = req_col(row, 6, "title")?.to_owned();
    let assignee_role = opt_col(row, 7)
        .map(|s| RoleName::parse(s).map_err(|e| WorkflowStoreError::Storage(e.to_string())))
        .transpose()?;
    let assignee_user = opt_col(row, 8)
        .map(|s| UserId::parse(s).map_err(|e| WorkflowStoreError::Storage(e.to_string())))
        .transpose()?;
    let domain_scope = DomainScope::from_json_str(req_col(row, 9, "domain_scope_json")?)
        .map_err(|e| WorkflowStoreError::Storage(e.to_string()))?;
    let status = parse_task_status(req_col(row, 10, "status")?)?;
    let tier_u64 = req_u64_col(row, 11, "escalation_tier")?;
    let escalation_tier = u16::try_from(tier_u64)
        .map_err(|_| WorkflowStoreError::Storage(format!("escalation_tier overflow: {tier_u64}")))?;
    let form_schema_id = opt_col(row, 12)
        .map(|s| {
            portico_core::FormSchemaId::parse(s).map_err(|e| WorkflowStoreError::Storage(e.to_string()))
        })
        .transpose()?;
    let due_at_unix = opt_u64_col(row, 13, "due_at")?;
    let claimed_by = opt_col(row, 14)
        .map(|s| UserId::parse(s).map_err(|e| WorkflowStoreError::Storage(e.to_string())))
        .transpose()?;
    let completed_by = opt_col(row, 15)
        .map(|s| UserId::parse(s).map_err(|e| WorkflowStoreError::Storage(e.to_string())))
        .transpose()?;
    let outcome = opt_col(row, 16).map(parse_task_outcome).transpose()?;
    let submission_json = opt_col(row, 17).map(str::to_owned);
    let version = req_u64_col(row, 18, "version")?;
    let created_at_unix = req_u64_col(row, 19, "created_at")?;
    let completed_at_unix = opt_u64_col(row, 20, "completed_at")?;

    Ok(TaskRecord {
        task_id,
        instance_id,
        tenant_id,
        step_id,
        branch_id,
        kind,
        title,
        assignee_role,
        assignee_user,
        domain_scope,
        status,
        escalation_tier,
        form_schema_id,
        due_at_unix,
        claimed_by,
        completed_by,
        outcome,
        submission_json,
        version,
        created_at_unix,
        completed_at_unix,
    })
}

fn decode_timer_row(row: &[Option<String>]) -> Result<ScheduledTimer, WorkflowStoreError> {
    let timer_id = TimerId::parse(req_col(row, 0, "timer_id")?)
        .map_err(|e| WorkflowStoreError::Storage(e.to_string()))?;
    let task_id = opt_col(row, 1)
        .map(|s| TaskId::parse(s).map_err(|e| WorkflowStoreError::Storage(e.to_string())))
        .transpose()?;
    let kind = parse_timer_kind(req_col(row, 2, "kind")?)?;
    let tier_u64 = req_u64_col(row, 3, "tier")?;
    let tier = u16::try_from(tier_u64)
        .map_err(|_| WorkflowStoreError::Storage(format!("timer tier overflow: {tier_u64}")))?;
    let scheduled_fire_at = req_u64_col(row, 4, "fire_at")?;
    let payload_json = req_col(row, 5, "payload_json")?.to_owned();
    let fired_at_unix = opt_u64_col(row, 6, "fired_at")?;
    let cancelled_at_unix = opt_u64_col(row, 7, "cancelled_at")?;

    Ok(ScheduledTimer {
        timer_id,
        task_id,
        kind,
        tier,
        fire_at_unix: scheduled_fire_at,
        payload_json,
        fired_at_unix,
        cancelled_at_unix,
    })
}

fn decode_event_row(row: &[Option<String>]) -> Result<WorkflowEventRecord, WorkflowStoreError> {
    let seq = req_u64_col(row, 0, "seq")?;
    let instance_id = WorkflowInstanceId::parse(req_col(row, 1, "instance_id")?)
        .map_err(|e| WorkflowStoreError::Storage(e.to_string()))?;
    let tenant_id = req_col(row, 2, "tenant_id")?.to_owned();
    let event_kind = req_col(row, 3, "event_kind")?.to_owned();
    let step_id = req_col(row, 4, "step_id")?.to_owned();
    let task_id = opt_col(row, 5).map(str::to_owned);
    let actor_id = req_col(row, 6, "actor_id")?.to_owned();
    let payload_json = req_col(row, 7, "payload_json")?.to_owned();
    let recorded_at_unix = req_u64_col(row, 8, "recorded_at")?;

    Ok(WorkflowEventRecord {
        seq,
        instance_id,
        tenant_id,
        event_kind,
        step_id,
        task_id,
        actor_id,
        payload_json,
        recorded_at_unix,
    })
}

fn req_col<'a>(row: &'a [Option<String>], idx: usize, name: &str) -> Result<&'a str, WorkflowStoreError> {
    row.get(idx)
        .and_then(Option::as_deref)
        .ok_or_else(|| WorkflowStoreError::Storage(format!("missing required column '{name}'")))
}

fn opt_col(row: &[Option<String>], idx: usize) -> Option<&str> {
    row.get(idx).and_then(Option::as_deref)
}

fn req_u64_col(row: &[Option<String>], idx: usize, name: &str) -> Result<u64, WorkflowStoreError> {
    let raw = req_col(row, idx, name)?;
    raw.parse::<u64>()
        .map_err(|_| WorkflowStoreError::Storage(format!("invalid u64 in column '{name}': '{raw}'")))
}

fn opt_u64_col(
    row: &[Option<String>],
    idx: usize,
    name: &str,
) -> Result<Option<u64>, WorkflowStoreError> {
    opt_col(row, idx)
        .map(|raw| {
            raw.parse::<u64>().map_err(|_| {
                WorkflowStoreError::Storage(format!("invalid u64 in column '{name}': '{raw}'"))
            })
        })
        .transpose()
}

fn u64_to_i64(val: u64, field: &str) -> Result<i64, WorkflowStoreError> {
    i64::try_from(val)
        .map_err(|_| WorkflowStoreError::Storage(format!("field '{field}' ({val}) overflows i64")))
}

fn opt_unix_param(val: Option<u64>, field: &str) -> Result<SqlParam, WorkflowStoreError> {
    match val {
        Some(ts) => Ok(SqlParam::Int(u64_to_i64(ts, field)?)),
        None => Ok(SqlParam::Null),
    }
}

fn parse_workflow_status(raw: &str) -> Result<WorkflowStatus, WorkflowStoreError> {
    match raw {
        "pending" => Ok(WorkflowStatus::Pending),
        "running" => Ok(WorkflowStatus::Running),
        "waiting" => Ok(WorkflowStatus::Waiting),
        "completed" => Ok(WorkflowStatus::Completed),
        "rejected" => Ok(WorkflowStatus::Rejected),
        "expired" => Ok(WorkflowStatus::Expired),
        "cancelled" => Ok(WorkflowStatus::Cancelled),
        other => Err(WorkflowStoreError::Storage(format!(
            "unknown workflow status '{other}'"
        ))),
    }
}

fn parse_task_kind(raw: &str) -> Result<TaskKind, WorkflowStoreError> {
    match raw {
        "approval" => Ok(TaskKind::Approval),
        "acknowledgement" => Ok(TaskKind::Acknowledgement),
        "human_task" => Ok(TaskKind::HumanTask),
        other => Err(WorkflowStoreError::Storage(format!(
            "unknown task kind '{other}'"
        ))),
    }
}

fn parse_task_status(raw: &str) -> Result<TaskStatus, WorkflowStoreError> {
    match raw {
        "open" => Ok(TaskStatus::Open),
        "claimed" => Ok(TaskStatus::Claimed),
        "escalated" => Ok(TaskStatus::Escalated),
        "completed" => Ok(TaskStatus::Completed),
        "expired" => Ok(TaskStatus::Expired),
        "cancelled" => Ok(TaskStatus::Cancelled),
        other => Err(WorkflowStoreError::Storage(format!(
            "unknown task status '{other}'"
        ))),
    }
}

fn parse_task_outcome(raw: &str) -> Result<TaskOutcome, WorkflowStoreError> {
    match raw {
        "approved" => Ok(TaskOutcome::Approved),
        "rejected" => Ok(TaskOutcome::Rejected),
        "changes_requested" => Ok(TaskOutcome::ChangesRequested),
        "acknowledged" => Ok(TaskOutcome::Acknowledged),
        "completed" => Ok(TaskOutcome::Completed),
        other => Err(WorkflowStoreError::Storage(format!(
            "unknown task outcome '{other}'"
        ))),
    }
}

fn parse_timer_kind(raw: &str) -> Result<TimerKind, WorkflowStoreError> {
    match raw {
        "reminder" => Ok(TimerKind::Reminder),
        "escalation" => Ok(TimerKind::Escalation),
        "expiration" => Ok(TimerKind::Expiration),
        "delay" => Ok(TimerKind::Delay),
        other => Err(WorkflowStoreError::Storage(format!(
            "unknown timer kind '{other}'"
        ))),
    }
}

fn serialize_child_workflows(links: &[ChildWorkflowLink]) -> String {
    let arr: Vec<JsonValue> = links.iter().map(ChildWorkflowLink::to_json_value).collect();
    JsonValue::Array(arr).to_compact_string()
}

fn parse_child_workflows(raw: &str) -> Result<Vec<ChildWorkflowLink>, WorkflowStoreError> {
    let val = JsonValue::parse(raw)
        .map_err(|e| WorkflowStoreError::Storage(format!("invalid child_workflows_json: {e}")))?;
    let items = val.as_array().ok_or_else(|| {
        WorkflowStoreError::Storage("child_workflows_json must be array".to_owned())
    })?;
    items
        .iter()
        .map(|item| {
            ChildWorkflowLink::from_json_value(item)
                .map_err(|e| WorkflowStoreError::Storage(e.to_string()))
        })
        .collect()
}

fn serialize_active_tokens(tokens: &[ActiveToken]) -> String {
    let arr = tokens
        .iter()
        .map(|tok| {
            let mut m = BTreeMap::new();
            m.insert(
                "branch_id".to_owned(),
                JsonValue::String(tok.branch_id.as_str().to_owned()),
            );
            m.insert(
                "step_id".to_owned(),
                JsonValue::String(tok.step_id.as_str().to_owned()),
            );
            if let Some(ref fid) = tok.fork_id {
                m.insert(
                    "fork_id".to_owned(),
                    JsonValue::String(fid.as_str().to_owned()),
                );
            }
            JsonValue::Object(m)
        })
        .collect();
    JsonValue::Array(arr).to_compact_string()
}

fn parse_active_tokens(raw: &str) -> Result<Vec<ActiveToken>, WorkflowStoreError> {
    let val = JsonValue::parse(raw)
        .map_err(|e| WorkflowStoreError::Storage(format!("invalid active_tokens_json: {e}")))?;
    let items = val
        .as_array()
        .ok_or_else(|| WorkflowStoreError::Storage("active_tokens_json must be array".to_owned()))?;
    items
        .iter()
        .map(|item| {
            let map = item.as_object().ok_or_else(|| {
                WorkflowStoreError::Storage("active token entry must be object".to_owned())
            })?;
            let branch_id = map
                .get("branch_id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| WorkflowStoreError::Storage("active token missing branch_id".to_owned()))
                .and_then(|s| {
                    BranchId::parse(s).map_err(|e| WorkflowStoreError::Storage(e.to_string()))
                })?;
            let step_id = map
                .get("step_id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| WorkflowStoreError::Storage("active token missing step_id".to_owned()))
                .and_then(|s| {
                    StepId::parse(s).map_err(|e| WorkflowStoreError::Storage(e.to_string()))
                })?;
            let fork_id = map
                .get("fork_id")
                .and_then(JsonValue::as_str)
                .map(|s| StepId::parse(s).map_err(|e| WorkflowStoreError::Storage(e.to_string())))
                .transpose()?;
            Ok(ActiveToken {
                branch_id,
                step_id,
                fork_id,
            })
        })
        .collect()
}

#[allow(clippy::cast_precision_loss)]
fn serialize_fork_joins(fork_joins: &BTreeMap<StepId, ForkJoinState>) -> String {
    let map = fork_joins
        .iter()
        .map(|(step_id, state)| {
            let mut m = BTreeMap::new();
            m.insert(
                "completed_branches".to_owned(),
                JsonValue::Array(
                    state
                        .completed_branches
                        .iter()
                        .map(|b| JsonValue::String(b.as_str().to_owned()))
                        .collect(),
                ),
            );
            m.insert(
                "total_branches".to_owned(),
                JsonValue::Number(state.total_branches as f64),
            );
            m.insert("joined".to_owned(), JsonValue::Bool(state.joined));
            (step_id.as_str().to_owned(), JsonValue::Object(m))
        })
        .collect();
    JsonValue::Object(map).to_compact_string()
}

fn parse_fork_joins(raw: &str) -> Result<BTreeMap<StepId, ForkJoinState>, WorkflowStoreError> {
    let val = JsonValue::parse(raw)
        .map_err(|e| WorkflowStoreError::Storage(format!("invalid fork_joins_json: {e}")))?;
    let obj = val
        .as_object()
        .ok_or_else(|| WorkflowStoreError::Storage("fork_joins_json must be object".to_owned()))?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let step_id =
            StepId::parse(k).map_err(|e| WorkflowStoreError::Storage(e.to_string()))?;
        let m = v.as_object().ok_or_else(|| {
            WorkflowStoreError::Storage("fork_join entry must be object".to_owned())
        })?;
        let completed_branches = m
            .get("completed_branches")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| {
                WorkflowStoreError::Storage("fork_join missing completed_branches".to_owned())
            })?
            .iter()
            .map(|b| {
                b.as_str()
                    .ok_or_else(|| {
                        WorkflowStoreError::Storage("branch id must be string".to_owned())
                    })
                    .and_then(|s| {
                        BranchId::parse(s).map_err(|e| WorkflowStoreError::Storage(e.to_string()))
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let total_u64 = m
            .get("total_branches")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| {
                WorkflowStoreError::Storage("fork_join missing total_branches".to_owned())
            })?;
        let total_branches = usize::try_from(total_u64).map_err(|_| {
            WorkflowStoreError::Storage(format!("total_branches overflow: {total_u64}"))
        })?;
        let joined = m
            .get("joined")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        out.insert(
            step_id,
            ForkJoinState {
                completed_branches,
                total_branches,
                joined,
            },
        );
    }
    Ok(out)
}

fn serialize_step_actors(step_actors: &BTreeMap<StepId, Vec<UserId>>) -> String {
    let map = step_actors
        .iter()
        .map(|(step_id, actors)| {
            (
                step_id.as_str().to_owned(),
                JsonValue::Array(
                    actors
                        .iter()
                        .map(|u| JsonValue::String(u.as_str().to_owned()))
                        .collect(),
                ),
            )
        })
        .collect();
    JsonValue::Object(map).to_compact_string()
}

fn parse_step_actors(raw: &str) -> Result<BTreeMap<StepId, Vec<UserId>>, WorkflowStoreError> {
    let val = JsonValue::parse(raw)
        .map_err(|e| WorkflowStoreError::Storage(format!("invalid step_actors_json: {e}")))?;
    let obj = val
        .as_object()
        .ok_or_else(|| WorkflowStoreError::Storage("step_actors_json must be object".to_owned()))?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let step_id =
            StepId::parse(k).map_err(|e| WorkflowStoreError::Storage(e.to_string()))?;
        let actors = v
            .as_array()
            .ok_or_else(|| {
                WorkflowStoreError::Storage("step_actors entry must be array".to_owned())
            })?
            .iter()
            .map(|u| {
                u.as_str()
                    .ok_or_else(|| WorkflowStoreError::Storage("actor id must be string".to_owned()))
                    .and_then(|s| {
                        UserId::parse(s).map_err(|e| WorkflowStoreError::Storage(e.to_string()))
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        out.insert(step_id, actors);
    }
    Ok(out)
}

fn serialize_step_approvals(approvals: &BTreeMap<(BranchId, StepId), Vec<UserId>>) -> String {
    let arr = approvals
        .iter()
        .map(|((branch_id, step_id), actors)| {
            let mut m = BTreeMap::new();
            m.insert(
                "branch_id".to_owned(),
                JsonValue::String(branch_id.as_str().to_owned()),
            );
            m.insert(
                "step_id".to_owned(),
                JsonValue::String(step_id.as_str().to_owned()),
            );
            m.insert(
                "actors".to_owned(),
                JsonValue::Array(
                    actors
                        .iter()
                        .map(|u| JsonValue::String(u.as_str().to_owned()))
                        .collect(),
                ),
            );
            JsonValue::Object(m)
        })
        .collect();
    JsonValue::Array(arr).to_compact_string()
}

fn parse_step_approvals(
    raw: &str,
) -> Result<BTreeMap<(BranchId, StepId), Vec<UserId>>, WorkflowStoreError> {
    let val = JsonValue::parse(raw)
        .map_err(|e| WorkflowStoreError::Storage(format!("invalid step_approvals_json: {e}")))?;
    let mut out = BTreeMap::new();
    if let Some(items) = val.as_array() {
        for item in items {
            let m = item.as_object().ok_or_else(|| {
                WorkflowStoreError::Storage("step_approvals entry must be object".to_owned())
            })?;
            let branch_id = m
                .get("branch_id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    WorkflowStoreError::Storage("step_approvals entry missing branch_id".to_owned())
                })
                .and_then(|s| {
                    BranchId::parse(s).map_err(|e| WorkflowStoreError::Storage(e.to_string()))
                })?;
            let step_id = m
                .get("step_id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    WorkflowStoreError::Storage("step_approvals entry missing step_id".to_owned())
                })
                .and_then(|s| {
                    StepId::parse(s).map_err(|e| WorkflowStoreError::Storage(e.to_string()))
                })?;
            let actors = m
                .get("actors")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| {
                    WorkflowStoreError::Storage("step_approvals entry missing actors".to_owned())
                })?
                .iter()
                .map(|u| {
                    u.as_str()
                        .ok_or_else(|| {
                            WorkflowStoreError::Storage("actor id must be string".to_owned())
                        })
                        .and_then(|s| {
                            UserId::parse(s).map_err(|e| WorkflowStoreError::Storage(e.to_string()))
                        })
                })
                .collect::<Result<Vec<_>, _>>()?;
            out.insert((branch_id, step_id), actors);
        }
        return Ok(out);
    }
    if val.as_object().is_some_and(BTreeMap::is_empty) {
        return Ok(out);
    }
    Err(WorkflowStoreError::Storage(
        "step_approvals_json must be array".to_owned(),
    ))
}

// ---------------------------------------------------------------------------
// 8. Comprehensive Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use portico_core::{
        EscalationTier, ExpirationAction, FieldKey, FieldKind, FormFieldSpec, FormSchemaId,
        JoinPolicy, ParallelBranch, QuorumRule, RawWorkflowDef, SlaPolicy, SliceId, SodPolicy,
        StateBinding, StatePath, TerminalOutcome,
    };

    use super::*;

    fn role(s: &str) -> RoleName {
        RoleName::parse(s).expect("valid role")
    }

    fn user(s: &str) -> UserId {
        UserId::parse(s).expect("valid user")
    }

    fn step(s: &str) -> StepId {
        StepId::parse(s).expect("valid step")
    }

    fn form_id(s: &str) -> FormSchemaId {
        FormSchemaId::parse(s).expect("valid form schema id")
    }

    fn path(s: &str) -> StatePath {
        StatePath::parse(s).expect("valid state path")
    }

    fn review_form(id: &str) -> FormSchema {
        FormSchema {
            id: form_id(id),
            title: "Governance Review".to_owned(),
            description: "Provide justification and attestation.".to_owned(),
            fields: vec![
                FormFieldSpec {
                    key: FieldKey::parse("dataset_preview").unwrap(),
                    label: "Dataset".to_owned(),
                    help_text: String::new(),
                    kind: FieldKind::ReadOnlyContext {
                        format: "badge".to_owned(),
                    },
                    required: false,
                    binding: StateBinding {
                        read_from: Some(path("request.dataset")),
                        write_to: None,
                    },
                },
                FormFieldSpec {
                    key: FieldKey::parse("comment").unwrap(),
                    label: "Review Comment".to_owned(),
                    help_text: "Minimum 5 characters".to_owned(),
                    kind: FieldKind::Text {
                        min_len: 5,
                        max_len: 500,
                        multiline: true,
                    },
                    required: true,
                    binding: StateBinding {
                        read_from: None,
                        write_to: Some(path("review.comment")),
                    },
                },
                FormFieldSpec {
                    key: FieldKey::parse("attested").unwrap(),
                    label: "Policy Attestation".to_owned(),
                    help_text: String::new(),
                    kind: FieldKind::Attestation {
                        statement: "I verified data classification controls.".to_owned(),
                    },
                    required: true,
                    binding: StateBinding {
                        read_from: None,
                        write_to: Some(path("review.attested")),
                    },
                },
            ],
        }
    }

    fn start_form(id: &str) -> FormSchema {
        FormSchema {
            id: form_id(id),
            title: "Dataset Access Request".to_owned(),
            description: "Submit dataset access details.".to_owned(),
            fields: vec![FormFieldSpec {
                key: FieldKey::parse("dataset").unwrap(),
                label: "Dataset".to_owned(),
                help_text: String::new(),
                kind: FieldKind::Text {
                    min_len: 3,
                    max_len: 120,
                    multiline: false,
                },
                required: true,
                binding: StateBinding {
                    read_from: None,
                    write_to: Some(path("request.dataset")),
                },
            }],
        }
    }

    fn two_step_approval_def(version: u32, sla: Option<SlaPolicy>) -> ValidatedWorkflowDef {
        let mut schemas = BTreeMap::new();
        schemas.insert(form_id("start_req"), start_form("start_req"));
        schemas.insert(form_id("review_form"), review_form("review_form"));

        let raw = RawWorkflowDef {
            id: WorkflowDefId::parse("dataset_access_approval").unwrap(),
            version: WorkflowVersion::try_new(version).unwrap(),
            owner_slice: SliceId::parse("access_requests").unwrap(),
            title: format!("Dataset Access Approval v{version}"),
            description: "Two-stage SoD governance approval".to_owned(),
            entry_step: step("steward_review"),
            start_form_schema_id: Some(form_id("start_req")),
            nodes: vec![
                WorkflowNode::Approval {
                    id: step("steward_review"),
                    title: "Data Steward Review".to_owned(),
                    assignee: AssigneeTarget::RoleInScope(role("data_steward")),
                    quorum: QuorumRule::AnyOne,
                    sod: SodPolicy::NotInitiator,
                    form_schema_id: form_id("review_form"),
                    sla,
                    on_approve: step("owner_signoff"),
                    on_reject: step("rejected"),
                    on_changes_requested: None,
                },
                WorkflowNode::Approval {
                    id: step("owner_signoff"),
                    title: "Data Owner Final Signoff".to_owned(),
                    assignee: AssigneeTarget::RoleInScope(role("data_owner")),
                    quorum: QuorumRule::AnyOne,
                    sod: SodPolicy::NotActorOf(step("steward_review")),
                    form_schema_id: form_id("review_form"),
                    sla: None,
                    on_approve: step("completed"),
                    on_reject: step("rejected"),
                    on_changes_requested: None,
                },
                WorkflowNode::Terminal {
                    id: step("completed"),
                    outcome: TerminalOutcome::Completed,
                },
                WorkflowNode::Terminal {
                    id: step("rejected"),
                    outcome: TerminalOutcome::Rejected,
                },
            ],
        };
        ValidatedWorkflowDef::parse(raw, &schemas).expect("valid definition")
    }

    fn parallel_wait_all_def() -> ValidatedWorkflowDef {
        let mut schemas = BTreeMap::new();
        schemas.insert(form_id("review_form"), review_form("review_form"));

        let raw = RawWorkflowDef {
            id: WorkflowDefId::parse("product_release_gate").unwrap(),
            version: WorkflowVersion::try_new(1).unwrap(),
            owner_slice: SliceId::parse("access_requests").unwrap(),
            title: "Parallel Product Release Gate".to_owned(),
            description: "Forks into parallel steward + governor reviews".to_owned(),
            entry_step: step("fork_reviews"),
            start_form_schema_id: None,
            nodes: vec![
                WorkflowNode::ParallelFork {
                    id: step("fork_reviews"),
                    branches: vec![
                        ParallelBranch {
                            branch_id: BranchId::parse("steward_branch").unwrap(),
                            entry_step: step("steward_check"),
                        },
                        ParallelBranch {
                            branch_id: BranchId::parse("governor_branch").unwrap(),
                            entry_step: step("governor_check"),
                        },
                    ],
                    join_policy: JoinPolicy::WaitAll,
                    join_next: step("done"),
                },
                WorkflowNode::Approval {
                    id: step("steward_check"),
                    title: "Steward Quality Check".to_owned(),
                    assignee: AssigneeTarget::Role(role("data_steward")),
                    quorum: QuorumRule::AnyOne,
                    sod: SodPolicy::None,
                    form_schema_id: form_id("review_form"),
                    sla: None,
                    on_approve: step("done"),
                    on_reject: step("denied"),
                    on_changes_requested: None,
                },
                WorkflowNode::Approval {
                    id: step("governor_check"),
                    title: "Governor Compliance Check".to_owned(),
                    assignee: AssigneeTarget::Role(role("data_governor")),
                    quorum: QuorumRule::AnyOne,
                    sod: SodPolicy::None,
                    form_schema_id: form_id("review_form"),
                    sla: None,
                    on_approve: step("done"),
                    on_reject: step("denied"),
                    on_changes_requested: None,
                },
                WorkflowNode::Terminal {
                    id: step("done"),
                    outcome: TerminalOutcome::Completed,
                },
                WorkflowNode::Terminal {
                    id: step("denied"),
                    outcome: TerminalOutcome::Rejected,
                },
            ],
        };
        ValidatedWorkflowDef::parse(raw, &schemas).expect("valid parallel definition")
    }

    #[test]
    fn register_definitions_versioning_and_tenant_isolation() {
        let store = InMemoryWorkflowStore::new();
        let def_id = WorkflowDefId::parse("dataset_access_approval").unwrap();

        store
            .register_definition("tenant-a", two_step_approval_def(1, None))
            .unwrap();
        store
            .register_definition("tenant-a", two_step_approval_def(2, None))
            .unwrap();

        assert_eq!(store.list_definitions("tenant-a").unwrap().len(), 2);
        assert!(store.list_definitions("tenant-b").unwrap().is_empty());

        let latest = store
            .latest_definition("tenant-a", &def_id)
            .unwrap()
            .expect("latest exists");
        assert_eq!(latest.version().get(), 2);

        let v1 = store
            .get_definition("tenant-a", &def_id, WorkflowVersion::try_new(1).unwrap())
            .unwrap()
            .expect("v1 exists");
        assert_eq!(v1.version().get(), 1);
        assert_eq!(store.backend_name(), "in-memory");
    }

    #[test]
    fn full_lifecycle_scope_filtering_validation_conflict_and_sod() {
        let store = InMemoryWorkflowStore::new();
        let def = two_step_approval_def(1, None);
        let def_id = def.id().clone();
        store.register_definition("acme", def).unwrap();

        let cap_markets = DomainScope::Domain {
            domain: "Capital Markets".to_owned(),
        };
        let risk_domain = DomainScope::Domain {
            domain: "Risk".to_owned(),
        };

        // 1. Invalid start form fails with ValidationFailed and creates no instance.
        let bad_start = store.start_instance(
            "acme",
            &def_id,
            &user("alice"),
            cap_markets.clone(),
            r#"{"dataset":"x"}"#,
            1_000,
        );
        assert!(matches!(bad_start, Err(WorkflowStoreError::ValidationFailed(_))));
        assert!(store.list_instances("acme").unwrap().is_empty());

        // 2. Valid start creates instance + steward_review task.
        let started = store
            .start_instance(
                "acme",
                &def_id,
                &user("alice"),
                cap_markets.clone(),
                r#"{"dataset":"caspian.trades"}"#,
                1_000,
            )
            .expect("start succeeds");
        assert_eq!(started.snapshot.status, WorkflowStatus::Waiting);
        assert_eq!(started.snapshot.version, 1);
        assert_eq!(started.tasks.len(), 1);
        assert_eq!(started.node_summaries[0].status, "active");
        assert_eq!(started.events.len(), 2); // workflow_started + task_created

        let task1_id = started.tasks[0].task_id.clone();

        // 3. Role + DomainScope inbox filtering.
        let matching_steward = store
            .list_tasks_for_principal(
                "acme",
                "bob",
                &[role("data_steward")],
                &cap_markets,
                false,
            )
            .unwrap();
        assert_eq!(matching_steward.len(), 1);
        assert!(matching_steward[0]
            .hydrated_values_json
            .contains("caspian.trades"));
        assert_eq!(
            matching_steward[0].allowed_outcomes,
            vec![TaskOutcome::Approved, TaskOutcome::Rejected]
        );
        assert!(matching_steward[0].form_schema.is_some());

        // Enterprise scope also sees Capital Markets tasks.
        let enterprise_steward = store
            .list_tasks_for_principal(
                "acme",
                "exec",
                &[role("data_steward")],
                &DomainScope::Enterprise,
                false,
            )
            .unwrap();
        assert_eq!(enterprise_steward.len(), 1);

        // Wrong domain sees nothing; wrong role sees nothing.
        assert!(
            store
                .list_tasks_for_principal(
                    "acme",
                    "risk_bob",
                    &[role("data_steward")],
                    &risk_domain,
                    false
                )
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .list_tasks_for_principal(
                    "acme",
                    "owner_carol",
                    &[role("data_owner")],
                    &cap_markets,
                    false
                )
                .unwrap()
                .is_empty()
        );

        // 4. Invalid task form returns ValidationFailed WITHOUT mutating state.
        let bad_form = store.submit_task(
            "acme",
            &task1_id,
            &user("bob"),
            &[role("data_steward")],
            TaskOutcome::Approved,
            r#"{"comment":"no","attested":false}"#,
            Some(1),
            1_010,
        );
        assert!(matches!(bad_form, Err(WorkflowStoreError::ValidationFailed(errs)) if errs.len() == 2));
        let unchanged = store
            .get_instance("acme", &started.snapshot.instance_id)
            .unwrap()
            .unwrap();
        assert_eq!(unchanged.snapshot.version, 1);
        assert_eq!(unchanged.tasks[0].status, TaskStatus::Open);

        // 5. SoD rejection: initiator (`alice`) cannot approve her own request even with role.
        let sod_err = store.submit_task(
            "acme",
            &task1_id,
            &user("alice"),
            &[role("data_steward")],
            TaskOutcome::Approved,
            r#"{"comment":"Self-approving my own access","attested":true}"#,
            Some(1),
            1_020,
        );
        assert!(matches!(
            sod_err,
            Err(WorkflowStoreError::Execution(
                WorkflowExecError::SodViolation {
                    policy: SodPolicy::NotInitiator,
                    ..
                }
            ))
        ));

        // 6. Claim bumps version 1 -> 2; stale expected_version=1 triggers Conflict.
        let claimed = store
            .claim_task("acme", &task1_id, &user("bob"), &[role("data_steward")], 1_030)
            .unwrap();
        assert_eq!(claimed.task.status, TaskStatus::Claimed);
        assert_eq!(claimed.instance_version, 2);

        let conflict = store.submit_task(
            "acme",
            &task1_id,
            &user("bob"),
            &[role("data_steward")],
            TaskOutcome::Approved,
            r#"{"comment":"Looks compliant and minimal","attested":true}"#,
            Some(1),
            1_040,
        );
        assert_eq!(
            conflict,
            Err(WorkflowStoreError::Conflict {
                expected_version: 1,
                actual_version: 2,
            })
        );

        // 7. Submit task 1 with fresh version=2 advances to owner_signoff.
        let after_step1 = store
            .submit_task(
                "acme",
                &task1_id,
                &user("bob"),
                &[role("data_steward")],
                TaskOutcome::Approved,
                r#"{"comment":"Verified RLS and CLS bounds","attested":true}"#,
                Some(2),
                1_050,
            )
            .unwrap();
        assert_eq!(after_step1.snapshot.status, WorkflowStatus::Waiting);
        assert_eq!(after_step1.tasks.len(), 2);
        let task2_id = after_step1.tasks[1].task_id.clone();

        // 8. SoD NotActorOf(steward_review): `bob` cannot approve step 2 even if holding data_owner.
        let sod2 = store.submit_task(
            "acme",
            &task2_id,
            &user("bob"),
            &[role("data_owner")],
            TaskOutcome::Approved,
            r#"{"comment":"Trying second approval as same user","attested":true}"#,
            Some(after_step1.snapshot.version),
            1_060,
        );
        assert!(matches!(
            sod2,
            Err(WorkflowStoreError::Execution(
                WorkflowExecError::SodViolation {
                    policy: SodPolicy::NotActorOf(_),
                    ..
                }
            ))
        ));

        // 9. Distinct owner (`carol`) completes workflow.
        let finished = store
            .submit_task(
                "acme",
                &task2_id,
                &user("carol"),
                &[role("data_owner")],
                TaskOutcome::Approved,
                r#"{"comment":"Final domain owner signoff granted","attested":true}"#,
                Some(after_step1.snapshot.version),
                1_070,
            )
            .unwrap();
        assert_eq!(finished.snapshot.status, WorkflowStatus::Completed);
        assert_eq!(finished.snapshot.completed_at_unix, Some(1_070));
        assert!(store.list_all_tasks("acme", false).unwrap().is_empty());
        assert_eq!(store.list_all_tasks("acme", true).unwrap().len(), 2);
        assert!(finished
            .events
            .iter()
            .any(|e| e.event_kind == "workflow_terminated"));
    }

    #[test]
    fn parallel_fork_and_wait_all_join_lifecycle() {
        let store = InMemoryWorkflowStore::new();
        let def = parallel_wait_all_def();
        let def_id = def.id().clone();
        store.register_definition("acme", def).unwrap();

        let started = store
            .start_instance(
                "acme",
                &def_id,
                &user("alice"),
                DomainScope::Enterprise,
                "{}",
                2_000,
            )
            .unwrap();
        assert_eq!(started.snapshot.status, WorkflowStatus::Waiting);
        assert_eq!(started.tasks.len(), 2);

        let steward_task = started
            .tasks
            .iter()
            .find(|t| t.step_id.as_str() == "steward_check")
            .unwrap()
            .task_id
            .clone();
        let gov_task = started
            .tasks
            .iter()
            .find(|t| t.step_id.as_str() == "governor_check")
            .unwrap()
            .task_id
            .clone();

        // Completing first branch keeps instance Waiting at WaitAll join barrier.
        let after_one = store
            .submit_task(
                "acme",
                &steward_task,
                &user("bob"),
                &[role("data_steward")],
                TaskOutcome::Approved,
                r#"{"comment":"Quality checks green","attested":true}"#,
                Some(started.snapshot.version),
                2_010,
            )
            .unwrap();
        assert_eq!(after_one.snapshot.status, WorkflowStatus::Waiting);

        // Completing second branch satisfies WaitAll join and reaches Terminal::Completed.
        let after_two = store
            .submit_task(
                "acme",
                &gov_task,
                &user("grace"),
                &[role("data_governor")],
                TaskOutcome::Approved,
                r#"{"comment":"Compliance review green","attested":true}"#,
                Some(after_one.snapshot.version),
                2_020,
            )
            .unwrap();
        assert_eq!(after_two.snapshot.status, WorkflowStatus::Completed);
        assert!(after_two
            .events
            .iter()
            .any(|e| e.event_kind == "parallel_join_completed"));
    }

    #[test]
    fn timed_sla_reminder_escalation_and_expiration_via_sweep() {
        let sla = SlaPolicy {
            reminder_after_secs: Some(NonZeroU64::new(60).unwrap()),
            escalations: vec![EscalationTier {
                after_secs: NonZeroU64::new(120).unwrap(),
                escalate_to: AssigneeTarget::RoleInScope(role("data_owner")),
                notify_message: "Escalating overdue steward review to Data Owner".to_owned(),
            }],
            expire_after_secs: Some(NonZeroU64::new(300).unwrap()),
            on_expire: ExpirationAction::AutoReject,
        };
        let store = InMemoryWorkflowStore::new();
        let def = two_step_approval_def(1, Some(sla));
        let def_id = def.id().clone();
        store.register_definition("acme", def).unwrap();

        let started = store
            .start_instance(
                "acme",
                &def_id,
                &user("alice"),
                DomainScope::Enterprise,
                r#"{"dataset":"caspian.orders"}"#,
                10_000,
            )
            .unwrap();
        assert_eq!(started.timers.len(), 3);

        // Before reminder: 0 fired.
        assert!(store.sweep_due_timers(10_030, 10).unwrap().is_empty());

        // At t+60: Reminder fires.
        let r1 = store.sweep_due_timers(10_060, 10).unwrap();
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].kind, TimerKind::Reminder);

        // At t+120: Escalation tier 1 fires & reassigns task to data_owner.
        let r2 = store.sweep_due_timers(10_120, 10).unwrap();
        assert_eq!(r2.len(), 1);
        assert_eq!(r2[0].kind, TimerKind::Escalation);
        assert_eq!(r2[0].tier, 1);

        let mid = store
            .get_instance("acme", &started.snapshot.instance_id)
            .unwrap()
            .unwrap();
        assert_eq!(mid.tasks[0].status, TaskStatus::Escalated);
        assert_eq!(mid.tasks[0].escalation_tier, 1);
        assert_eq!(mid.tasks[0].assignee_role, Some(role("data_owner")));

        // At t+300: Expiration fires -> AutoReject -> workflow Rejected.
        let r3 = store.sweep_due_timers(10_300, 10).unwrap();
        assert_eq!(r3.len(), 1);
        assert_eq!(r3[0].kind, TimerKind::Expiration);

        let final_view = store
            .get_instance("acme", &started.snapshot.instance_id)
            .unwrap()
            .unwrap();
        assert_eq!(final_view.snapshot.status, WorkflowStatus::Rejected);
        assert_eq!(final_view.tasks[0].status, TaskStatus::Expired);
        assert!(final_view
            .events
            .iter()
            .any(|e| e.event_kind == "task_reminder"));
        assert!(final_view
            .events
            .iter()
            .any(|e| e.event_kind == "task_escalated"));
        assert!(final_view
            .events
            .iter()
            .any(|e| e.event_kind == "task_expired"));

        // Subsequent sweep is idempotent.
        assert!(store.sweep_due_timers(10_999, 10).unwrap().is_empty());
    }

    #[test]
    fn cancel_instance_closes_tasks_timers_and_logs_event() {
        let sla = SlaPolicy {
            reminder_after_secs: Some(NonZeroU64::new(60).unwrap()),
            escalations: Vec::new(),
            expire_after_secs: Some(NonZeroU64::new(300).unwrap()),
            on_expire: ExpirationAction::AutoReject,
        };
        let store = InMemoryWorkflowStore::new();
        let def = two_step_approval_def(1, Some(sla));
        let def_id = def.id().clone();
        store.register_definition("acme", def).unwrap();

        let started = store
            .start_instance(
                "acme",
                &def_id,
                &user("alice"),
                DomainScope::Enterprise,
                r#"{"dataset":"caspian.positions"}"#,
                5_000,
            )
            .unwrap();

        let cancelled = store
            .cancel_instance(
                "acme",
                &started.snapshot.instance_id,
                &user("admin"),
                "superseded by new request",
                5_025,
            )
            .unwrap();

        assert_eq!(cancelled.snapshot.status, WorkflowStatus::Cancelled);
        assert_eq!(cancelled.snapshot.completed_at_unix, Some(5_025));
        assert!(cancelled
            .tasks
            .iter()
            .all(|t| t.status == TaskStatus::Cancelled));
        assert!(cancelled.timers.iter().all(|t| !t.is_pending()));
        assert!(cancelled
            .events
            .iter()
            .any(|e| e.event_kind == "workflow_cancelled" && e.actor_id == "admin"));

        // Timers must not fire after cancellation.
        assert!(store.sweep_due_timers(9_999, 10).unwrap().is_empty());

        // Cancelling an already-terminated instance returns InvalidInput.
        let again = store.cancel_instance(
            "acme",
            &started.snapshot.instance_id,
            &user("admin"),
            "double cancel",
            5_030,
        );
        assert!(matches!(again, Err(WorkflowStoreError::InvalidInput(_))));
    }

    #[test]
    fn postgres_jsonb_and_enum_codecs_round_trip() {
        let tokens = vec![
            ActiveToken {
                branch_id: BranchId::parse("steward_branch").unwrap(),
                step_id: step("steward_check"),
                fork_id: Some(step("fork_reviews")),
            },
            ActiveToken {
                branch_id: BranchId::main(),
                step_id: step("done"),
                fork_id: None,
            },
        ];
        assert_eq!(
            parse_active_tokens(&serialize_active_tokens(&tokens)).unwrap(),
            tokens
        );

        let mut joins = BTreeMap::new();
        joins.insert(
            step("fork_reviews"),
            ForkJoinState {
                completed_branches: vec![BranchId::parse("steward_branch").unwrap()],
                total_branches: 2,
                joined: false,
            },
        );
        assert_eq!(parse_fork_joins(&serialize_fork_joins(&joins)).unwrap(), joins);

        let mut actors = BTreeMap::new();
        actors.insert(step("steward_review"), vec![user("bob"), user("dave")]);
        assert_eq!(
            parse_step_actors(&serialize_step_actors(&actors)).unwrap(),
            actors
        );

        let mut approvals = BTreeMap::new();
        approvals.insert(
            (BranchId::main(), step("owner_signoff")),
            vec![user("carol")],
        );
        assert_eq!(
            parse_step_approvals(&serialize_step_approvals(&approvals)).unwrap(),
            approvals
        );

        for status in [
            WorkflowStatus::Pending,
            WorkflowStatus::Running,
            WorkflowStatus::Waiting,
            WorkflowStatus::Completed,
            WorkflowStatus::Rejected,
            WorkflowStatus::Expired,
            WorkflowStatus::Cancelled,
        ] {
            assert_eq!(parse_workflow_status(status.as_str()).unwrap(), status);
        }
        for kind in [TaskKind::Approval, TaskKind::Acknowledgement, TaskKind::HumanTask] {
            assert_eq!(parse_task_kind(kind.as_str()).unwrap(), kind);
        }
        for ts in [
            TaskStatus::Open,
            TaskStatus::Claimed,
            TaskStatus::Escalated,
            TaskStatus::Completed,
            TaskStatus::Expired,
            TaskStatus::Cancelled,
        ] {
            assert_eq!(parse_task_status(ts.as_str()).unwrap(), ts);
        }
        for outcome in [
            TaskOutcome::Approved,
            TaskOutcome::Rejected,
            TaskOutcome::ChangesRequested,
            TaskOutcome::Acknowledged,
            TaskOutcome::Completed,
        ] {
            assert_eq!(parse_task_outcome(outcome.as_str()).unwrap(), outcome);
        }
        for tk in [
            TimerKind::Reminder,
            TimerKind::Escalation,
            TimerKind::Expiration,
            TimerKind::Delay,
        ] {
            assert_eq!(parse_timer_kind(tk.as_str()).unwrap(), tk);
        }
    }

    #[test]
    fn postgres_workflow_store_speaks_pgv3_scram_ddl_register_and_skip_locked_over_tcp() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::thread;

        use crate::adapters::crypto::base64_encode;
        use crate::adapters::postgres::{build_scram_client_final, pg_read_msg};

        fn send_server_msg(stream: &mut TcpStream, tag: u8, payload: &[u8]) {
            let len = i32::try_from(payload.len() + 4).expect("frame fits in i32");
            let mut frame = Vec::with_capacity(payload.len() + 5);
            frame.push(tag);
            frame.extend_from_slice(&len.to_be_bytes());
            frame.extend_from_slice(payload);
            stream.write_all(&frame).expect("write mock PG frame");
        }

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock pg");
        let port = listener.local_addr().expect("mock pg local addr").port();

        let server = thread::spawn(move || -> Vec<(u8, String)> {
            let (mut stream, _) = listener.accept().expect("accept workflow pg client");

            // 1. Read StartupMessage (no tag byte: 4-byte length + protocol 3.0 body)
            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf).expect("read startup len");
            let startup_len =
                usize::try_from(i32::from_be_bytes(len_buf) - 4).expect("valid startup length");
            let mut startup_body = vec![0u8; startup_len];
            stream
                .read_exact(&mut startup_body)
                .expect("read startup body");

            // 2. Challenge with SCRAM-SHA-256 (AuthenticationSASL = 10)
            let mut sasl = 10u32.to_be_bytes().to_vec();
            sasl.extend_from_slice(b"SCRAM-SHA-256\0\0");
            send_server_msg(&mut stream, b'R', &sasl);

            // 3. Receive SASLInitialResponse ('p')
            let (tag, body) = pg_read_msg(&mut stream).expect("read SASLInitialResponse");
            assert_eq!(tag, b'p');
            let mech_end = body.iter().position(|&b| b == 0).expect("mechanism NUL");
            assert_eq!(&body[..mech_end], b"SCRAM-SHA-256");
            let cf_str = std::str::from_utf8(&body[mech_end + 5..]).expect("utf8 client-first");
            let cf_bare = cf_str.strip_prefix("n,,").expect("gs2 header");
            let client_nonce = cf_bare.strip_prefix("n=,r=").expect("client nonce");

            // 4. Send AuthenticationSASLContinue (11)
            let salt = b"portico-wf-salt-16by";
            let server_nonce = format!("{client_nonce}wfsrvnonce");
            let server_first = format!("r={server_nonce},s={},i=4096", base64_encode(salt));
            let mut cont = 11u32.to_be_bytes().to_vec();
            cont.extend_from_slice(server_first.as_bytes());
            send_server_msg(&mut stream, b'R', &cont);

            // 5. Verify client proof and complete SCRAM mutual auth
            let (tag2, body2) = pg_read_msg(&mut stream).expect("read SASLResponse");
            assert_eq!(tag2, b'p');
            let client_final = std::str::from_utf8(&body2).expect("utf8 client-final");
            let (expected_cf, expected_srv_sig) =
                build_scram_client_final("wfpass", cf_bare, &server_first)
                    .expect("compute SCRAM proof");
            assert_eq!(client_final, expected_cf);

            let mut final_msg = 12u32.to_be_bytes().to_vec();
            final_msg.extend_from_slice(format!("v={}", base64_encode(&expected_srv_sig)).as_bytes());
            send_server_msg(&mut stream, b'R', &final_msg);
            send_server_msg(&mut stream, b'R', &0u32.to_be_bytes());
            send_server_msg(&mut stream, b'Z', b"I");

            // 6. Record all Simple Query ('Q') and Extended Query Parse ('P') wire commands
            let mut observed = Vec::new();
            let mut in_tx = false;
            while let Ok((qtag, qbody)) = pg_read_msg(&mut stream) {
                match qtag {
                    b'Q' => {
                        let sql = String::from_utf8_lossy(&qbody)
                            .trim_end_matches('\0')
                            .to_owned();
                        if sql == "BEGIN" {
                            in_tx = true;
                        } else if sql == "COMMIT" || sql == "ROLLBACK" {
                            in_tx = false;
                        }
                        observed.push((b'Q', sql));
                        send_server_msg(&mut stream, b'C', b"OK\0");
                        send_server_msg(&mut stream, b'Z', if in_tx { b"T" } else { b"I" });
                    }
                    b'P' => {
                        // Parse frame: stmt_name\0 query_sql\0 i16_param_count
                        let stmt_end = qbody.iter().position(|&b| b == 0).unwrap_or(0);
                        let sql_slice = qbody.get(stmt_end + 1..).unwrap_or(&[]);
                        let sql_end = sql_slice
                            .iter()
                            .position(|&b| b == 0)
                            .unwrap_or(sql_slice.len());
                        let sql = String::from_utf8_lossy(&sql_slice[..sql_end]).into_owned();
                        observed.push((b'P', sql));
                    }
                    b'B' | b'E' => {}
                    b'S' => {
                        send_server_msg(&mut stream, b'C', b"OK\0");
                        send_server_msg(&mut stream, b'Z', if in_tx { b"T" } else { b"I" });
                    }
                    _ => break,
                }
            }
            observed
        });

        let cfg = PgConfig::parse_url(&format!(
            "postgres://portico_kernel:wfpass@127.0.0.1:{port}/portico_portal"
        ))
        .expect("parse mock PG URL");
        let store = PostgresWorkflowStore::new(cfg);
        assert_eq!(store.backend_name(), "postgres-v3");
        assert!(!store.redacted_url().contains("wfpass"));

        store
            .ensure_schema()
            .expect("ensure_schema sends workflow DDL over PGv3");
        store
            .register_definition("acme", two_step_approval_def(1, None))
            .expect("register_definition sends Extended Query INSERT over PGv3");
        let fired = store
            .sweep_due_timers(10_000, 25)
            .expect("sweep_due_timers runs BEGIN -> FOR UPDATE SKIP LOCKED -> COMMIT over PGv3");
        assert!(fired.is_empty());

        drop(store);
        let observed = server.join().expect("mock PG thread completed cleanly");

        // Verify ensure_schema() sent all 5 CREATE TABLE IF NOT EXISTS portico_kernel.workflow_* DDL statements + immutability trigger
        let ddl_frame = observed
            .iter()
            .find(|(tag, sql)| *tag == b'Q' && sql.contains("CREATE TABLE IF NOT EXISTS portico_kernel.workflow_definitions"))
            .map(|(_, sql)| sql.as_str())
            .expect("expected Simple Query DDL frame from ensure_schema()");
        for required_ddl in [
            "CREATE TABLE IF NOT EXISTS portico_kernel.workflow_definitions",
            "CREATE TABLE IF NOT EXISTS portico_kernel.workflow_instances",
            "CREATE TABLE IF NOT EXISTS portico_kernel.workflow_tasks",
            "CREATE TABLE IF NOT EXISTS portico_kernel.workflow_timers",
            "CREATE TABLE IF NOT EXISTS portico_kernel.workflow_events",
            "trg_workflow_events_immutable",
        ] {
            assert!(
                ddl_frame.contains(required_ddl),
                "missing expected DDL clause '{required_ddl}' in wire payload"
            );
        }

        // Verify register_definition() sent Extended Query ('P') UPSERT into portico_kernel.workflow_definitions
        assert!(
            observed.iter().any(|(tag, sql)| {
                *tag == b'P'
                    && sql.contains("INSERT INTO portico_kernel.workflow_definitions")
                    && sql.contains("ON CONFLICT (tenant_id, def_id, version)")
            }),
            "expected Extended Query INSERT INTO portico_kernel.workflow_definitions"
        );

        // Verify sweep_due_timers() framed BEGIN -> SELECT ... FOR UPDATE SKIP LOCKED -> COMMIT in order
        let begin_idx = observed
            .iter()
            .position(|(tag, sql)| *tag == b'Q' && sql == "BEGIN")
            .expect("expected BEGIN simple query frame");
        let skip_locked_idx = observed
            .iter()
            .position(|(tag, sql)| {
                *tag == b'P'
                    && sql.contains("FROM portico_kernel.workflow_timers")
                    && sql.contains("FOR UPDATE SKIP LOCKED")
            })
            .expect("expected Extended Query SELECT ... FOR UPDATE SKIP LOCKED frame");
        let commit_idx = observed
            .iter()
            .position(|(tag, sql)| *tag == b'Q' && sql == "COMMIT")
            .expect("expected COMMIT simple query frame");
        assert!(
            begin_idx < skip_locked_idx && skip_locked_idx < commit_idx,
            "expected wire order BEGIN ({begin_idx}) < FOR UPDATE SKIP LOCKED ({skip_locked_idx}) < COMMIT ({commit_idx})"
        );
    }

    #[test]
    fn reassign_task_happy_path_conflict_sod_and_inbox_visibility() {
        let store = InMemoryWorkflowStore::new();
        let def = two_step_approval_def(1, None);
        let def_id = def.id().clone();
        store.register_definition("acme", def).unwrap();

        let analytics_domain = DomainScope::Domain {
            domain: "Analytics".to_owned(),
        };

        let started = store
            .start_instance(
                "acme",
                &def_id,
                &user("alice"),
                analytics_domain.clone(),
                r#"{"dataset":"analytics.customers"}"#,
                3_000,
            )
            .expect("start succeeds");
        let task_id = started.tasks[0].task_id.clone();

        // Initially visible to bob (data_steward in Analytics), NOT visible to dave or carol.
        assert_eq!(
            store
                .list_tasks_for_principal(
                    "acme",
                    "bob",
                    &[role("data_steward")],
                    &analytics_domain,
                    false
                )
                .unwrap()
                .len(),
            1
        );
        assert!(
            store
                .list_tasks_for_principal("acme", "dave", &[], &analytics_domain, false)
                .unwrap()
                .is_empty()
        );

        // Bob claims the task -> instance version bumps 1 -> 2.
        let claimed = store
            .claim_task("acme", &task_id, &user("bob"), &[role("data_steward")], 3_010)
            .unwrap();
        assert_eq!(claimed.instance_version, 2);
        assert_eq!(claimed.task.claimed_by, Some(user("bob")));

        // 1. Optimistic 409 conflict on stale expected_version=1.
        let conflict = store.reassign_task(
            "acme",
            &task_id,
            &user("manager"),
            AssigneeTarget::User(user("dave")),
            "Reassigning while Bob is out of office",
            Some(1),
            3_020,
        );
        assert_eq!(
            conflict,
            Err(WorkflowStoreError::Conflict {
                expected_version: 1,
                actual_version: 2,
            })
        );

        // 2. SoD rejection: cannot reassign NotInitiator approval to initiator `alice`.
        let sod_err = store.reassign_task(
            "acme",
            &task_id,
            &user("manager"),
            AssigneeTarget::User(user("alice")),
            "Attempt to delegate to initiator",
            Some(2),
            3_025,
        );
        assert!(matches!(
            sod_err,
            Err(WorkflowStoreError::Execution(
                WorkflowExecError::SodViolation {
                    policy: SodPolicy::NotInitiator,
                    ..
                }
            ))
        ));

        // 3. Reassign to user `dave` with fresh version=2 -> succeeds and switches inbox visibility!
        let to_dave = store
            .reassign_task(
                "acme",
                &task_id,
                &user("manager"),
                AssigneeTarget::User(user("dave")),
                "Delegating to backup steward Dave",
                Some(2),
                3_030,
            )
            .expect("user reassignment succeeds");
        assert_eq!(to_dave.instance_version, 3);
        assert_eq!(to_dave.task.assignee_user, Some(user("dave")));
        assert_eq!(to_dave.task.assignee_role, None);
        assert_eq!(to_dave.task.claimed_by, None);
        assert_eq!(to_dave.task.status, TaskStatus::Open);

        // Inbox visibility switched from bob to dave!
        assert!(
            store
                .list_tasks_for_principal(
                    "acme",
                    "bob",
                    &[role("data_steward")],
                    &analytics_domain,
                    false
                )
                .unwrap()
                .is_empty()
        );
        let dave_inbox = store
            .list_tasks_for_principal("acme", "dave", &[], &analytics_domain, false)
            .unwrap();
        assert_eq!(dave_inbox.len(), 1);
        assert_eq!(dave_inbox[0].task.task_id, task_id);

        // Verify structured `"task_reassigned"` event payload.
        let inst_view = store
            .get_instance("acme", &started.snapshot.instance_id)
            .unwrap()
            .unwrap();
        let ev = inst_view
            .events
            .iter()
            .find(|e| e.event_kind == "task_reassigned")
            .expect("task_reassigned event logged");
        assert_eq!(ev.actor_id, "manager");
        assert_eq!(ev.task_id.as_deref(), Some(task_id.as_str()));
        let payload = JsonValue::parse(&ev.payload_json).expect("valid JSON payload");
        let obj = payload.as_object().expect("payload is object");
        assert_eq!(
            obj.get("previous_role").and_then(JsonValue::as_str),
            Some("data_steward")
        );
        assert!(matches!(obj.get("previous_user"), Some(JsonValue::Null)));
        assert_eq!(
            obj.get("reason").and_then(JsonValue::as_str),
            Some("Delegating to backup steward Dave")
        );
        let new_assignee_obj = obj
            .get("new_assignee")
            .and_then(JsonValue::as_object)
            .expect("new_assignee object");
        assert_eq!(
            new_assignee_obj.get("type").and_then(JsonValue::as_str),
            Some("user")
        );
        assert_eq!(
            new_assignee_obj.get("user").and_then(JsonValue::as_str),
            Some("dave")
        );

        // 4. Reassign from `dave` to role `data_owner` -> inbox switches from dave to carol!
        let to_role = store
            .reassign_task(
                "acme",
                &task_id,
                &user("dave"),
                AssigneeTarget::RoleInScope(role("data_owner")),
                "Routing back to domain owner pool",
                Some(3),
                3_040,
            )
            .expect("role reassignment succeeds");
        assert_eq!(to_role.instance_version, 4);
        assert_eq!(to_role.task.assignee_role, Some(role("data_owner")));
        assert_eq!(to_role.task.assignee_user, None);

        assert!(
            store
                .list_tasks_for_principal("acme", "dave", &[], &analytics_domain, false)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store
                .list_tasks_for_principal(
                    "acme",
                    "carol",
                    &[role("data_owner")],
                    &analytics_domain,
                    false
                )
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn postgres_workflow_store_reassign_task_wire_protocol_and_conflict() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::thread;

        use crate::adapters::crypto::base64_encode;
        use crate::adapters::postgres::{build_scram_client_final, pg_read_msg};

        fn send_server_msg(stream: &mut TcpStream, tag: u8, payload: &[u8]) {
            let len = i32::try_from(payload.len() + 4).expect("frame fits in i32");
            let mut frame = Vec::with_capacity(payload.len() + 5);
            frame.push(tag);
            frame.extend_from_slice(&len.to_be_bytes());
            frame.extend_from_slice(payload);
            stream.write_all(&frame).expect("write mock PG frame");
        }

        fn send_data_row(stream: &mut TcpStream, cols: &[Option<&str>]) {
            let mut body = Vec::new();
            let count = u16::try_from(cols.len()).expect("col count fits in u16");
            body.extend_from_slice(&count.to_be_bytes());
            for col in cols {
                match col {
                    None => body.extend_from_slice(&(-1i32).to_be_bytes()),
                    Some(val) => {
                        let len = i32::try_from(val.len()).expect("col len fits in i32");
                        body.extend_from_slice(&len.to_be_bytes());
                        body.extend_from_slice(val.as_bytes());
                    }
                }
            }
            send_server_msg(stream, b'D', &body);
        }

        fn decode_bind_params(body: &[u8]) -> Vec<Option<String>> {
            // portal\0 stmt\0 fmt_count(i16) param_count(i16) params...
            let p_end = body.iter().position(|&b| b == 0).unwrap_or(0);
            let s_start = p_end + 1;
            let s_end = body[s_start..]
                .iter()
                .position(|&b| b == 0)
                .map_or(body.len(), |i| s_start + i);
            let mut pos = s_end + 1;
            if pos + 4 > body.len() {
                return Vec::new();
            }
            let fmt_count = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
            pos += 2 + fmt_count * 2;
            if pos + 2 > body.len() {
                return Vec::new();
            }
            let param_count = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
            pos += 2;
            let mut out = Vec::with_capacity(param_count);
            for _ in 0..param_count {
                if pos + 4 > body.len() {
                    break;
                }
                let len = i32::from_be_bytes([
                    body[pos],
                    body[pos + 1],
                    body[pos + 2],
                    body[pos + 3],
                ]);
                pos += 4;
                if len < 0 {
                    out.push(None);
                } else {
                    let n = usize::try_from(len).unwrap_or(0);
                    let end = (pos + n).min(body.len());
                    out.push(Some(String::from_utf8_lossy(&body[pos..end]).into_owned()));
                    pos = end;
                }
            }
            out
        }

        let def = two_step_approval_def(1, None);
        let def_json = def.to_json_str();
        let forms_json = def.form_schemas_json_str();
        let scope_json = DomainScope::Domain {
            domain: "Analytics".to_owned(),
        }
        .to_json_str();

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock pg");
        let port = listener.local_addr().expect("mock pg local addr").port();

        let server = thread::spawn(move || -> Vec<(u8, String, Vec<Option<String>>)> {
            let (mut stream, _) = listener.accept().expect("accept workflow pg client");

            // 1. StartupMessage
            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf).expect("read startup len");
            let startup_len =
                usize::try_from(i32::from_be_bytes(len_buf) - 4).expect("valid startup length");
            let mut startup_body = vec![0u8; startup_len];
            stream
                .read_exact(&mut startup_body)
                .expect("read startup body");

            // 2. SCRAM-SHA-256 auth handshake
            let mut sasl = 10u32.to_be_bytes().to_vec();
            sasl.extend_from_slice(b"SCRAM-SHA-256\0\0");
            send_server_msg(&mut stream, b'R', &sasl);

            let (_, body) = pg_read_msg(&mut stream).expect("read SASLInitialResponse");
            let mech_end = body.iter().position(|&b| b == 0).expect("mechanism NUL");
            let cf_str = std::str::from_utf8(&body[mech_end + 5..]).expect("utf8 client-first");
            let cf_bare = cf_str.strip_prefix("n,,").expect("gs2 header");
            let client_nonce = cf_bare.strip_prefix("n=,r=").expect("client nonce");

            let salt = b"portico-rs-salt-16by";
            let server_nonce = format!("{client_nonce}rssrvnonce");
            let server_first = format!("r={server_nonce},s={},i=4096", base64_encode(salt));
            let mut cont = 11u32.to_be_bytes().to_vec();
            cont.extend_from_slice(server_first.as_bytes());
            send_server_msg(&mut stream, b'R', &cont);

            let (_, body2) = pg_read_msg(&mut stream).expect("read SASLResponse");
            let client_final = std::str::from_utf8(&body2).expect("utf8 client-final");
            let (expected_cf, expected_srv_sig) =
                build_scram_client_final("wfpass", cf_bare, &server_first)
                    .expect("compute SCRAM proof");
            assert_eq!(client_final, expected_cf);

            let mut final_msg = 12u32.to_be_bytes().to_vec();
            final_msg
                .extend_from_slice(format!("v={}", base64_encode(&expected_srv_sig)).as_bytes());
            send_server_msg(&mut stream, b'R', &final_msg);
            send_server_msg(&mut stream, b'R', &0u32.to_be_bytes());
            send_server_msg(&mut stream, b'Z', b"I");

            let mut observed: Vec<(u8, String, Vec<Option<String>>)> = Vec::new();
            let mut in_tx = false;
            let mut last_sql = String::new();
            let mut last_params: Vec<Option<String>> = Vec::new();
            let mut update_calls = 0usize;

            while let Ok((qtag, qbody)) = pg_read_msg(&mut stream) {
                match qtag {
                    b'Q' => {
                        let sql = String::from_utf8_lossy(&qbody)
                            .trim_end_matches('\0')
                            .to_owned();
                        if sql == "BEGIN" {
                            in_tx = true;
                        } else if sql == "COMMIT" || sql == "ROLLBACK" {
                            in_tx = false;
                        }
                        observed.push((b'Q', sql, Vec::new()));
                        send_server_msg(&mut stream, b'C', b"OK\0");
                        send_server_msg(&mut stream, b'Z', if in_tx { b"T" } else { b"I" });
                    }
                    b'P' => {
                        let stmt_end = qbody.iter().position(|&b| b == 0).unwrap_or(0);
                        let sql_slice = qbody.get(stmt_end + 1..).unwrap_or(&[]);
                        let sql_end = sql_slice
                            .iter()
                            .position(|&b| b == 0)
                            .unwrap_or(sql_slice.len());
                        last_sql = String::from_utf8_lossy(&sql_slice[..sql_end]).into_owned();
                        last_params.clear();
                    }
                    b'B' => {
                        last_params = decode_bind_params(&qbody);
                    }
                    b'E' => {}
                    b'S' => {
                        observed.push((b'P', last_sql.clone(), last_params.clone()));
                        if last_sql.starts_with("SELECT instance_id FROM portico_kernel.workflow_tasks") {
                            send_data_row(&mut stream, &[Some("wf-pg-reassign-1")]);
                        } else if last_sql.contains("FROM portico_kernel.workflow_instances")
                            && last_sql.contains("domain_scope_json")
                        {
                            send_data_row(
                                &mut stream,
                                &[
                                    Some("wf-pg-reassign-1"),
                                    Some("acme"),
                                    Some("dataset_access_approval"),
                                    Some("1"),
                                    Some("waiting"),
                                    Some("2"),
                                    Some("alice"),
                                    Some(scope_json.as_str()),
                                    Some(r#"{"request":{"dataset":"analytics.events"}}"#),
                                    Some(r#"[{"branch_id":"main","step_id":"steward_review"}]"#),
                                    Some("{}"),
                                    Some("{}"),
                                    Some("[]"),
                                    Some("2"),
                                    Some("1000"),
                                    Some("1010"),
                                    None,
                                ],
                            );
                        } else if last_sql.contains("FROM portico_kernel.workflow_tasks")
                            && last_sql.contains("assignee_role")
                        {
                            send_data_row(
                                &mut stream,
                                &[
                                    Some("wf-pg-reassign-1-task-1"),
                                    Some("wf-pg-reassign-1"),
                                    Some("acme"),
                                    Some("steward_review"),
                                    Some("main"),
                                    Some("approval"),
                                    Some("Data Steward Review"),
                                    Some("data_steward"),
                                    None,
                                    Some(scope_json.as_str()),
                                    Some("claimed"),
                                    Some("0"),
                                    Some("review_form"),
                                    None,
                                    Some("bob"),
                                    None,
                                    None,
                                    None,
                                    Some("2"),
                                    Some("1000"),
                                    None,
                                ],
                            );
                        } else if last_sql.contains("FROM portico_kernel.workflow_definitions") {
                            send_data_row(
                                &mut stream,
                                &[Some(def_json.as_str()), Some(forms_json.as_str())],
                            );
                        } else if last_sql.starts_with("UPDATE portico_kernel.workflow_instances") {
                            update_calls += 1;
                            if update_calls == 1 {
                                send_data_row(&mut stream, &[Some("3")]);
                            }
                            // 2nd call returns 0 rows to trigger optimistic Conflict!
                        } else if last_sql.starts_with("SELECT version FROM portico_kernel.workflow_instances") {
                            send_data_row(&mut stream, &[Some("9")]);
                        }
                        send_server_msg(&mut stream, b'C', b"OK\0");
                        send_server_msg(&mut stream, b'Z', if in_tx { b"T" } else { b"I" });
                    }
                    _ => break,
                }
            }
            observed
        });

        let cfg = PgConfig::parse_url(&format!(
            "postgres://portico_kernel:wfpass@127.0.0.1:{port}/portico_portal"
        ))
        .expect("parse mock PG URL");
        let store = PostgresWorkflowStore::new(cfg);
        let task_id = TaskId::parse("wf-pg-reassign-1-task-1").unwrap();

        // 1. Happy path commits atomically over PGv3
        let view = store
            .reassign_task(
                "acme",
                &task_id,
                &user("manager"),
                AssigneeTarget::User(user("dave")),
                "Delegating during steward rotation",
                Some(2),
                1_050,
            )
            .expect("PGv3 reassign_task succeeds");
        assert_eq!(view.instance_version, 3);
        assert_eq!(view.task.assignee_user, Some(user("dave")));
        assert_eq!(view.task.assignee_role, None);
        assert_eq!(view.task.claimed_by, None);
        assert_eq!(view.task.status, TaskStatus::Open);

        // 2. Concurrent version mismatch during UPDATE returns Conflict and rolls back tx
        let conflict = store.reassign_task(
            "acme",
            &task_id,
            &user("manager"),
            AssigneeTarget::Role(role("data_owner")),
            "Concurrent reassignment collision",
            Some(2),
            1_060,
        );
        assert_eq!(
            conflict,
            Err(WorkflowStoreError::Conflict {
                expected_version: 2,
                actual_version: 9,
            })
        );

        drop(store);
        let observed = server.join().expect("mock PG thread completed cleanly");

        // Verify happy-path wire framing: BEGIN -> UPDATE workflow_instances -> UPDATE workflow_tasks -> INSERT workflow_events -> INSERT portico_outbox -> COMMIT
        let begin_idx = observed
            .iter()
            .position(|(tag, sql, _)| *tag == b'Q' && sql == "BEGIN")
            .expect("BEGIN frame");
        let update_inst_idx = observed
            .iter()
            .position(|(tag, sql, _)| {
                *tag == b'P'
                    && sql.contains("UPDATE portico_kernel.workflow_instances")
                    && sql.contains("WHERE tenant_id = $1 AND instance_id = $2 AND version = $3")
            })
            .expect("optimistic UPDATE workflow_instances frame");
        let update_task_idx = observed
            .iter()
            .position(|(tag, sql, _)| {
                *tag == b'P'
                    && sql.contains("UPDATE portico_kernel.workflow_tasks")
                    && sql.contains("assignee_role")
                    && sql.contains("assignee_user")
                    && sql.contains("claimed_by")
            })
            .expect("UPDATE workflow_tasks frame");
        let insert_event_idx = observed
            .iter()
            .position(|(tag, sql, params)| {
                *tag == b'P'
                    && sql.contains("INSERT INTO portico_kernel.workflow_events")
                    && params.get(2).and_then(Option::as_deref) == Some("task_reassigned")
            })
            .expect("INSERT workflow_events task_reassigned frame");
        let insert_outbox_idx = observed
            .iter()
            .position(|(tag, sql, params)| {
                *tag == b'P'
                    && sql.contains("INSERT INTO portico_kernel.portico_outbox")
                    && params.get(2).and_then(Option::as_deref) == Some("valkey_pubsub")
                    && params.get(3).and_then(Option::as_deref) == Some("workflow_updated")
            })
            .expect("INSERT portico_outbox valkey_pubsub/workflow_updated frame");
        let commit_idx = observed
            .iter()
            .position(|(tag, sql, _)| *tag == b'Q' && sql == "COMMIT")
            .expect("COMMIT frame");
        assert!(
            begin_idx < update_inst_idx
                && update_inst_idx < update_task_idx
                && update_task_idx < insert_event_idx
                && insert_event_idx < insert_outbox_idx
                && insert_outbox_idx < commit_idx,
            "expected strict ACID wire order for reassign_task"
        );

        // Verify 2nd tx rolled back on optimistic conflict
        assert!(
            observed
                .iter()
                .any(|(tag, sql, _)| *tag == b'Q' && sql == "ROLLBACK"),
            "expected ROLLBACK on optimistic lock conflict"
        );
    }

    #[test]
    fn in_memory_workflow_of_workflows_start_child_register_and_notify_wait_all_and_reject() {
        use portico_core::{
            FormSchemaId, JoinPolicy, QuorumRule, RawWorkflowDef, ServiceActionSpec, SliceId,
            TerminalOutcome,
        };

        let review_form_id = FormSchemaId::parse("simple_review").unwrap();
        let review_form = FormSchema {
            id: review_form_id.clone(),
            title: "Simple Review".to_owned(),
            description: "Review decision form".to_owned(),
            fields: Vec::new(),
        };
        let mut child_forms = BTreeMap::new();
        child_forms.insert(review_form_id.clone(), review_form);

        let alpha_child_def = ValidatedWorkflowDef::parse(
            RawWorkflowDef {
                id: WorkflowDefId::parse("child_branch_alpha").unwrap(),
                version: WorkflowVersion::parse("1").unwrap(),
                owner_slice: SliceId::parse("governance").unwrap(),
                title: "Child Alpha Review".to_owned(),
                description: "Child branch alpha".to_owned(),
                entry_step: StepId::parse("review_alpha").unwrap(),
                start_form_schema_id: None,
                nodes: vec![
                    WorkflowNode::Approval {
                        id: StepId::parse("review_alpha").unwrap(),
                        title: "Approve Alpha".to_owned(),
                        assignee: AssigneeTarget::Role(role("data_steward")),
                        quorum: QuorumRule::AnyOne,
                        sod: portico_core::SodPolicy::None,
                        form_schema_id: review_form_id.clone(),
                        sla: None,
                        on_approve: StepId::parse("done").unwrap(),
                        on_reject: StepId::parse("rejected").unwrap(),
                        on_changes_requested: None,
                    },
                    WorkflowNode::Terminal {
                        id: StepId::parse("done").unwrap(),
                        outcome: TerminalOutcome::Completed,
                    },
                    WorkflowNode::Terminal {
                        id: StepId::parse("rejected").unwrap(),
                        outcome: TerminalOutcome::Rejected,
                    },
                ],
            },
            &child_forms,
        )
        .expect("valid child alpha def");

        let beta_child_def = ValidatedWorkflowDef::parse(
            RawWorkflowDef {
                id: WorkflowDefId::parse("child_branch_beta").unwrap(),
                version: WorkflowVersion::parse("1").unwrap(),
                owner_slice: SliceId::parse("governance").unwrap(),
                title: "Child Beta Review".to_owned(),
                description: "Child branch beta".to_owned(),
                entry_step: StepId::parse("review_beta").unwrap(),
                start_form_schema_id: None,
                nodes: vec![
                    WorkflowNode::Approval {
                        id: StepId::parse("review_beta").unwrap(),
                        title: "Approve Beta".to_owned(),
                        assignee: AssigneeTarget::Role(role("data_owner")),
                        quorum: QuorumRule::AnyOne,
                        sod: portico_core::SodPolicy::None,
                        form_schema_id: review_form_id,
                        sla: None,
                        on_approve: StepId::parse("done").unwrap(),
                        on_reject: StepId::parse("rejected").unwrap(),
                        on_changes_requested: None,
                    },
                    WorkflowNode::Terminal {
                        id: StepId::parse("done").unwrap(),
                        outcome: TerminalOutcome::Completed,
                    },
                    WorkflowNode::Terminal {
                        id: StepId::parse("rejected").unwrap(),
                        outcome: TerminalOutcome::Rejected,
                    },
                ],
            },
            &child_forms,
        )
        .expect("valid child beta def");

        let parent_def = ValidatedWorkflowDef::parse(
            RawWorkflowDef {
                id: WorkflowDefId::parse("macro_change_bundle").unwrap(),
                version: WorkflowVersion::parse("1").unwrap(),
                owner_slice: SliceId::parse("governance").unwrap(),
                title: "Macro Change Bundle".to_owned(),
                description: "Coordinates two independent sub-workflows".to_owned(),
                entry_step: StepId::parse("fork_children").unwrap(),
                start_form_schema_id: None,
                nodes: vec![
                    WorkflowNode::SubWorkflowFork {
                        id: StepId::parse("fork_children").unwrap(),
                        title: "Coordinate Sub-Workflows".to_owned(),
                        branches: vec![
                            SubWorkflowBranch {
                                branch_id: BranchId::parse("alpha").unwrap(),
                                child_def_id: WorkflowDefId::parse("child_branch_alpha").unwrap(),
                                condition: None,
                            },
                            SubWorkflowBranch {
                                branch_id: BranchId::parse("beta").unwrap(),
                                child_def_id: WorkflowDefId::parse("child_branch_beta").unwrap(),
                                condition: None,
                            },
                        ],
                        join_policy: JoinPolicy::WaitAll,
                        join_next: StepId::parse("commit_bundle").unwrap(),
                        on_child_rejected: StepId::parse("bundle_rejected").unwrap(),
                    },
                    WorkflowNode::ServiceTask {
                        id: StepId::parse("commit_bundle").unwrap(),
                        title: "Commit Bundle".to_owned(),
                        action: ServiceActionSpec::EmitOutboxEvent {
                            topic: "bundle.committed".to_owned(),
                        },
                        on_success: StepId::parse("bundle_done").unwrap(),
                        on_failure: StepId::parse("bundle_rejected").unwrap(),
                    },
                    WorkflowNode::Terminal {
                        id: StepId::parse("bundle_done").unwrap(),
                        outcome: TerminalOutcome::Completed,
                    },
                    WorkflowNode::Terminal {
                        id: StepId::parse("bundle_rejected").unwrap(),
                        outcome: TerminalOutcome::Rejected,
                    },
                ],
            },
            &BTreeMap::new(),
        )
        .expect("valid parent macro def");

        let store = InMemoryWorkflowStore::new();
        store.register_definition("acme", alpha_child_def).unwrap();
        store.register_definition("acme", beta_child_def).unwrap();
        store.register_definition("acme", parent_def).unwrap();

        let (parent, effects) = store
            .start_instance_with_effects(
                "acme",
                &WorkflowDefId::parse("macro_change_bundle").unwrap(),
                &user("initiator"),
                DomainScope::Domain {
                    domain: "Analytics".to_owned(),
                },
                "{}",
                1_000,
            )
            .expect("start macro bundle");

        let spawned_branches = effects
            .iter()
            .find_map(|e| match e {
                WorkflowEffect::SpawnSubWorkflows { branches, .. } => Some(branches.clone()),
                _ => None,
            })
            .expect("must emit SpawnSubWorkflows effect");
        assert_eq!(spawned_branches.len(), 2);

        let mut child_ids = Vec::new();
        for branch in spawned_branches {
            let (child_view, _) = store
                .start_child_instance(
                    "acme",
                    &branch.child_def_id,
                    user("initiator"),
                    "{}",
                    parent.snapshot.instance_id.clone(),
                    branch.branch_id.clone(),
                    1_001,
                )
                .expect("start child");
            assert_eq!(
                child_view.snapshot.parent_instance_id.as_ref(),
                Some(&parent.snapshot.instance_id)
            );
            assert_eq!(
                child_view.snapshot.parent_branch_id.as_ref(),
                Some(&branch.branch_id)
            );
            assert_eq!(
                child_view.snapshot.domain_scope,
                DomainScope::Domain {
                    domain: "Analytics".to_owned()
                }
            );
            store
                .register_child_link(
                    "acme",
                    &parent.snapshot.instance_id,
                    ChildWorkflowLink {
                        branch_id: branch.branch_id,
                        child_instance_id: child_view.snapshot.instance_id.clone(),
                        child_def_id: child_view.snapshot.def_id.clone(),
                        status: child_view.snapshot.status,
                    },
                )
                .expect("register child link");
            child_ids.push(child_view.snapshot.instance_id);
        }

        // Child #1 completes -> parent remains waiting
        let (after_first, _) = store
            .notify_parent_child_terminal(
                "acme",
                &parent.snapshot.instance_id,
                &child_ids[0],
                WorkflowStatus::Completed,
                Some(r#"{"approved":true}"#),
                1_010,
            )
            .expect("notify child 1")
            .expect("parent active");
        assert_eq!(after_first.snapshot.status, WorkflowStatus::Waiting);
        assert_eq!(after_first.snapshot.child_workflows[0].status, WorkflowStatus::Completed);
        assert_eq!(after_first.snapshot.child_workflows[1].status, WorkflowStatus::Waiting);

        // Child #2 completes -> parent crosses WaitAll, runs ServiceTask, and completes!
        let (after_second, effects2) = store
            .notify_parent_child_terminal(
                "acme",
                &parent.snapshot.instance_id,
                &child_ids[1],
                WorkflowStatus::Completed,
                Some(r#"{"approved":true}"#),
                1_020,
            )
            .expect("notify child 2")
            .expect("parent transitioned");
        assert_eq!(after_second.snapshot.status, WorkflowStatus::Completed);
        assert!(effects2
            .iter()
            .any(|e| matches!(e, WorkflowEffect::ExecuteServiceAction { .. })));

        // Re-notifying an already terminated parent returns Ok(None) cleanly
        let noop = store
            .notify_parent_child_terminal(
                "acme",
                &parent.snapshot.instance_id,
                &child_ids[1],
                WorkflowStatus::Completed,
                None,
                1_030,
            )
            .expect("noop notify");
        assert!(noop.is_none());

        // Verify PostgreSQL row codec preserves parent_instance_id, parent_branch_id & child_workflows
        let child_links_json = serialize_child_workflows(&after_second.snapshot.child_workflows);
        let scope_json = after_second.snapshot.domain_scope.to_json_str();
        let row: Vec<Option<String>> = vec![
            Some("wf-child-pg-1".to_owned()),
            Some("acme".to_owned()),
            Some("child_branch_alpha".to_owned()),
            Some("1".to_owned()),
            Some("waiting".to_owned()),
            Some("1".to_owned()),
            Some("initiator".to_owned()),
            Some(scope_json),
            Some("{}".to_owned()),
            Some("[]".to_owned()),
            Some("{}".to_owned()),
            Some("{}".to_owned()),
            Some("[]".to_owned()),
            Some("1".to_owned()),
            Some("1000".to_owned()),
            Some("1010".to_owned()),
            None,
            Some(parent.snapshot.instance_id.as_str().to_owned()),
            Some("alpha".to_owned()),
            Some(child_links_json),
        ];
        let decoded = decode_instance_row(&row, Vec::new(), Vec::new()).expect("decode PG row");
        assert_eq!(
            decoded.parent_instance_id.as_ref(),
            Some(&parent.snapshot.instance_id)
        );
        assert_eq!(
            decoded.parent_branch_id.as_ref().map(BranchId::as_str),
            Some("alpha")
        );
        assert_eq!(decoded.child_workflows.len(), 2);
        assert!(WORKFLOW_SCHEMA_DDL.contains("parent_instance_id"));
        assert!(WORKFLOW_SCHEMA_DDL.contains("parent_branch_id"));
        assert!(WORKFLOW_SCHEMA_DDL.contains("child_workflows_json"));
    }
}
