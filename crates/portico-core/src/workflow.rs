//! Type-driven workflow engine core ADTs, parse-time DAG invariants, and compile-time typestate.
//!
//! Designed with idiomatic functional Rust (`fp-in-rust`):
//! - Raw workflow definitions ([`RawWorkflowDef`]) MUST be parsed into [`ValidatedWorkflowDef`]
//!   before execution, proving reachable edges, valid fork/join barriers, existing form schemas,
//!   and strictly monotonic SLA escalation tiers.
//! - Compile-time typestate (`WorkflowInstance<Pending | Active | Terminated>`) makes invalid
//!   lifecycle transitions unrepresentable — calling `apply_task_submission` or `fire_due_timer`
//!   on a `Terminated` workflow fails to compile.
//! - External database rows deserialize through [`PersistedWorkflow`] at the storage boundary.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::marker::PhantomData;
use std::num::{NonZeroU16, NonZeroU64};

use crate::forms::{FormSchema, ParsedFormSubmission, Validated};
use crate::json::JsonValue;
use crate::types::{
    BranchId, DomainScope, FormSchemaId, RoleName, SliceId, StatePath, StepId, TaskId, TimerId,
    UserId, WorkflowDefId, WorkflowInstanceId, WorkflowVersion,
};

const MAX_AUTO_TRANSITIONS: usize = 128;

// ---------------------------------------------------------------------------
// 1. Workflow Control-Flow & Policy ADTs
// ---------------------------------------------------------------------------

/// Assignment target for approvals, human tasks, acknowledgements, and escalations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssigneeTarget {
    /// Any principal holding the specified Cedar role.
    Role(RoleName),
    /// Any principal holding the specified Cedar role whose [`DomainScope`] matches the workflow scope.
    RoleInScope(RoleName),
    /// A specific human user identifier.
    User(UserId),
}

impl AssigneeTarget {
    fn to_assignee_fields(&self) -> (Option<RoleName>, Option<UserId>) {
        match self {
            Self::Role(r) | Self::RoleInScope(r) => (Some(r.clone()), None),
            Self::User(u) => (None, Some(u.clone())),
        }
    }

    /// Serializes this [`AssigneeTarget`] into its canonical JSON object representation.
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        match self {
            Self::Role(r) => {
                m.insert("type".to_owned(), JsonValue::String("role".to_owned()));
                m.insert("role".to_owned(), JsonValue::String(r.as_str().to_owned()));
            }
            Self::RoleInScope(r) => {
                m.insert(
                    "type".to_owned(),
                    JsonValue::String("role_in_scope".to_owned()),
                );
                m.insert("role".to_owned(), JsonValue::String(r.as_str().to_owned()));
            }
            Self::User(u) => {
                m.insert("type".to_owned(), JsonValue::String("user".to_owned()));
                m.insert("user".to_owned(), JsonValue::String(u.as_str().to_owned()));
            }
        }
        JsonValue::Object(m)
    }
}

/// Quorum rule for multi-approver [`WorkflowNode::Approval`] steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuorumRule {
    /// A single authorized approver satisfies the step.
    AnyOne,
    /// At least `N` distinct authorized approvers must approve.
    AtLeast(NonZeroU16),
    /// All `N` distinct authorized approvers must approve (any rejection fails immediately).
    Unanimous(NonZeroU16),
}

impl QuorumRule {
    /// Returns the number of distinct approvals required to satisfy this quorum.
    pub const fn required_count(self) -> u16 {
        match self {
            Self::AnyOne => 1,
            Self::AtLeast(n) | Self::Unanimous(n) => n.get(),
        }
    }
}

/// Separation of Duties (`SoD`) policy enforced on approval tasks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SodPolicy {
    /// No `SoD` restriction.
    None,
    /// Approver MUST NOT be the workflow initiator.
    NotInitiator,
    /// Approver MUST NOT have acted on the referenced prior step.
    NotActorOf(StepId),
}

/// Recipient targeting for [`WorkflowNode::Acknowledgement`] steps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecipientSpec {
    /// Single targeted role, scoped role, or user.
    Single(AssigneeTarget),
    /// Broadcast to all holders of a Cedar role.
    AllInRole(RoleName),
}

impl RecipientSpec {
    fn to_assignee_fields(&self) -> (Option<RoleName>, Option<UserId>) {
        match self {
            Self::Single(target) => target.to_assignee_fields(),
            Self::AllInRole(role) => (Some(role.clone()), None),
        }
    }
}

/// Idempotent automated system action executed by [`WorkflowNode::ServiceTask`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceActionSpec {
    /// Emit an event into the transactional outbox (`portico_outbox`).
    EmitOutboxEvent {
        /// Outbox/Kafka/Valkey topic name.
        topic: String,
    },
    /// Invoke an internal vertical-slice HTTP webhook.
    InvokeSliceWebhook {
        /// Owning vertical slice identifier.
        slice_id: SliceId,
        /// Relative internal webhook path.
        path: String,
    },
    /// Promote and hot-reload a staged Cedar policy bundle.
    PromoteCedarPolicy,
    /// Shift a widget canary deployment to a target ring.
    PromoteCanary {
        /// Target widget identifier.
        widget_id: String,
        /// Target canary ring (e.g. `"100%"`, `"prod"`).
        target_ring: String,
    },
    /// Commit a dataset access entitlement grant.
    GrantDatasetAccess,
    /// Promote a governed Roc script from `Draft` to `Active` after HITL approval.
    PromoteScript {
        /// Target script identifier.
        script_id: String,
    },
}

/// Operator tag for [`PredicateExpr`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PredicateOp {
    /// String/scalar equality.
    Eq,
    /// String/scalar inequality.
    Neq,
    /// Boolean true check.
    BoolTrue,
    /// Boolean false check.
    BoolFalse,
    /// Strict numeric greater-than check.
    Gt,
    /// Membership in a set of string values.
    In,
    /// Logical conjunction.
    And,
    /// Logical disjunction.
    Or,
    /// Pure sandboxed Roc 0.1.0 boolean expression evaluated over workflow `state`.
    RocScript,
}

/// Deterministic boolean predicate evaluated over workflow `state_json`.
#[derive(Debug, Clone, PartialEq)]
pub enum PredicateExpr {
    /// `state[path] == expected`.
    Eq {
        /// Dotted state path.
        path: StatePath,
        /// Expected scalar string value.
        expected: String,
    },
    /// `state[path] != expected`.
    Neq {
        /// Dotted state path.
        path: StatePath,
        /// Disallowed scalar string value.
        expected: String,
    },
    /// `state[path] === true`.
    BoolTrue {
        /// Dotted state path.
        path: StatePath,
    },
    /// `state[path] === false`.
    BoolFalse {
        /// Dotted state path.
        path: StatePath,
    },
    /// `state[path] > threshold`.
    Gt {
        /// Dotted state path.
        path: StatePath,
        /// Strict lower threshold.
        threshold: f64,
    },
    /// `state[path] in values`.
    In {
        /// Dotted state path.
        path: StatePath,
        /// Permitted scalar string values.
        values: Vec<String>,
    },
    /// Logical AND over child predicates.
    And(Vec<PredicateExpr>),
    /// Logical OR over child predicates.
    Or(Vec<PredicateExpr>),
    /// Sandboxed pure Roc 0.1.0 boolean expression evaluated with `state` bound to the workflow JSON.
    RocScript {
        /// Pure Roc expression returning `Bool` (e.g. `state.notional > 1000000 and state.tier == "Gold"`).
        source: String,
        /// Fuel step cap for deterministic termination.
        max_steps: u64,
    },
}

/// Callback type installed by `portico-script` to evaluate [`PredicateExpr::RocScript`] expressions
/// while keeping `portico-core` 100% zero-dependency.
pub type RocPredicateEvaluatorFn = dyn Fn(&str, &str, u64) -> bool + Send + Sync;

static ROC_PREDICATE_EVALUATOR: std::sync::OnceLock<std::sync::Arc<RocPredicateEvaluatorFn>> =
    std::sync::OnceLock::new();

/// Registers the process-wide Roc expression evaluator used by [`PredicateExpr::RocScript`].
/// Idempotent: subsequent calls are ignored once installed.
pub fn register_roc_predicate_evaluator<F>(evaluator: F)
where
    F: Fn(&str, &str, u64) -> bool + Send + Sync + 'static,
{
    let _ = ROC_PREDICATE_EVALUATOR.set(std::sync::Arc::new(evaluator));
}

impl PredicateExpr {
    /// Returns the operator tag of this predicate node.
    pub const fn op(&self) -> PredicateOp {
        match self {
            Self::Eq { .. } => PredicateOp::Eq,
            Self::Neq { .. } => PredicateOp::Neq,
            Self::BoolTrue { .. } => PredicateOp::BoolTrue,
            Self::BoolFalse { .. } => PredicateOp::BoolFalse,
            Self::Gt { .. } => PredicateOp::Gt,
            Self::In { .. } => PredicateOp::In,
            Self::And(_) => PredicateOp::And,
            Self::Or(_) => PredicateOp::Or,
            Self::RocScript { .. } => PredicateOp::RocScript,
        }
    }

    /// Evaluates this predicate deterministically against a workflow `state_json` string.
    pub fn evaluate(&self, state_json: &str) -> bool {
        let Ok(value) = JsonValue::parse(state_json) else {
            return false;
        };
        self.evaluate_value(&value, state_json)
    }

    fn evaluate_value(&self, state: &JsonValue, raw_json: &str) -> bool {
        match self {
            Self::Eq { path, expected } => state
                .get_path(path)
                .is_some_and(|v| matches_value_str(v, expected)),
            Self::Neq { path, expected } => !state
                .get_path(path)
                .is_some_and(|v| matches_value_str(v, expected)),
            Self::BoolTrue { path } => matches!(state.get_path(path), Some(JsonValue::Bool(true))),
            Self::BoolFalse { path } => {
                matches!(state.get_path(path), Some(JsonValue::Bool(false)))
            }
            Self::Gt { path, threshold } => state
                .get_path(path)
                .and_then(JsonValue::as_f64)
                .is_some_and(|n| n > *threshold),
            Self::In { path, values } => state
                .get_path(path)
                .is_some_and(|v| values.iter().any(|exp| matches_value_str(v, exp))),
            Self::And(exprs) => exprs.iter().all(|e| e.evaluate_value(state, raw_json)),
            Self::Or(exprs) => exprs.iter().any(|e| e.evaluate_value(state, raw_json)),
            Self::RocScript { source, max_steps } => ROC_PREDICATE_EVALUATOR
                .get()
                .is_some_and(|eval| eval(source, raw_json, *max_steps)),
        }
    }
}

fn matches_value_str(val: &JsonValue, expected: &str) -> bool {
    match val {
        JsonValue::String(s) => s == expected,
        JsonValue::Bool(b) => (if *b { "true" } else { "false" }) == expected,
        JsonValue::Number(n) => expected
            .parse::<f64>()
            .ok()
            .is_some_and(|e| (n - e).abs() < 1e-9),
        _ => false,
    }
}

/// Conditional edge inside an [`WorkflowNode::ExclusiveBranch`].
#[derive(Debug, Clone, PartialEq)]
pub struct GuardedBranch {
    /// Predicate evaluated against workflow state.
    pub condition: PredicateExpr,
    /// Target step taken when `condition` evaluates to `true`.
    pub target: StepId,
}

/// Branch entry inside a [`WorkflowNode::ParallelFork`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParallelBranch {
    /// Unique identifier for this parallel branch within the fork.
    pub branch_id: BranchId,
    /// Initial step executed on this branch.
    pub entry_step: StepId,
}

/// Branch entry inside a [`WorkflowNode::SubWorkflowFork`] defining a conditionally
/// spawned child workflow instance.
#[derive(Debug, Clone, PartialEq)]
pub struct SubWorkflowBranch {
    /// Unique identifier for this child workflow branch within the fork.
    pub branch_id: BranchId,
    /// Target child workflow definition identifier to instantiate.
    pub child_def_id: WorkflowDefId,
    /// Optional predicate evaluated against parent `state_json`; `None` means always spawn.
    pub condition: Option<PredicateExpr>,
}

/// Linkage between a parent workflow instance and a spawned child workflow instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildWorkflowLink {
    /// Parent fork branch identifier owning this child workflow.
    pub branch_id: BranchId,
    /// Spawned child workflow instance identifier.
    pub child_instance_id: WorkflowInstanceId,
    /// Spawned child workflow definition identifier.
    pub child_def_id: WorkflowDefId,
    /// Latest observed lifecycle status of the child workflow.
    pub status: WorkflowStatus,
}

impl ChildWorkflowLink {
    /// Serializes this child workflow linkage into a deterministic [`JsonValue`].
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "branch_id".to_owned(),
            JsonValue::String(self.branch_id.as_str().to_owned()),
        );
        m.insert(
            "child_instance_id".to_owned(),
            JsonValue::String(self.child_instance_id.as_str().to_owned()),
        );
        m.insert(
            "child_def_id".to_owned(),
            JsonValue::String(self.child_def_id.as_str().to_owned()),
        );
        m.insert(
            "status".to_owned(),
            JsonValue::String(self.status.as_str().to_owned()),
        );
        JsonValue::Object(m)
    }

    /// Parses a [`ChildWorkflowLink`] from a [`JsonValue`].
    pub fn from_json_value(val: &JsonValue) -> Result<Self, WorkflowExecError> {
        let m = val.as_object().ok_or_else(|| {
            WorkflowExecError::CorruptSnapshot("ChildWorkflowLink must be a JSON object".to_owned())
        })?;
        let branch_id = m
            .get("branch_id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                WorkflowExecError::CorruptSnapshot(
                    "ChildWorkflowLink missing string 'branch_id'".to_owned(),
                )
            })
            .and_then(|s| {
                BranchId::parse(s).map_err(|e| WorkflowExecError::CorruptSnapshot(e.to_string()))
            })?;
        let child_instance_id = m
            .get("child_instance_id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                WorkflowExecError::CorruptSnapshot(
                    "ChildWorkflowLink missing string 'child_instance_id'".to_owned(),
                )
            })
            .and_then(|s| {
                WorkflowInstanceId::parse(s)
                    .map_err(|e| WorkflowExecError::CorruptSnapshot(e.to_string()))
            })?;
        let child_def_id = m
            .get("child_def_id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                WorkflowExecError::CorruptSnapshot(
                    "ChildWorkflowLink missing string 'child_def_id'".to_owned(),
                )
            })
            .and_then(|s| {
                WorkflowDefId::parse(s)
                    .map_err(|e| WorkflowExecError::CorruptSnapshot(e.to_string()))
            })?;
        let status = m
            .get("status")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                WorkflowExecError::CorruptSnapshot(
                    "ChildWorkflowLink missing string 'status'".to_owned(),
                )
            })
            .and_then(|s| {
                WorkflowStatus::parse(s).ok_or_else(|| {
                    WorkflowExecError::CorruptSnapshot(format!("unknown workflow status '{s}'"))
                })
            })?;
        Ok(Self {
            branch_id,
            child_instance_id,
            child_def_id,
            status,
        })
    }
}

/// Synchronization barrier policy for [`WorkflowNode::ParallelFork`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinPolicy {
    /// Wait until every forked branch arrives at `join_next`.
    WaitAll,
    /// Advance `join_next` as soon as the first branch finishes and cancel remaining branches.
    FirstCompleted,
    /// Advance `join_next` once `N` branches arrive and cancel remaining branches.
    Quorum(NonZeroU16),
}

/// Single timed escalation tier within an [`SlaPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscalationTier {
    /// Seconds after task creation before this escalation fires.
    pub after_secs: NonZeroU64,
    /// New assignee target upon escalation.
    pub escalate_to: AssigneeTarget,
    /// Human-readable notification message emitted with the escalation event.
    pub notify_message: String,
}

/// Action taken when a task's SLA expiration timer fires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpirationAction {
    /// Reject the task (routes to `on_reject` for approvals, or expires the workflow).
    AutoReject,
    /// Approve/complete the task automatically (routes to `on_approve` or `next`).
    AutoApprove,
    /// Transition the branch token directly to an explicit fallback step.
    TransitionTo(StepId),
    /// Escalate the task to a target and keep the workflow active awaiting manual resolution.
    EscalateAndHold(AssigneeTarget),
}

/// Time-based reminder, tiered escalation, and expiration policy attached to wait steps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlaPolicy {
    /// Optional reminder offset in seconds from task creation.
    pub reminder_after_secs: Option<NonZeroU64>,
    /// Ordered, strictly increasing escalation tiers.
    pub escalations: Vec<EscalationTier>,
    /// Optional expiration deadline in seconds from task creation.
    pub expire_after_secs: Option<NonZeroU64>,
    /// Action taken when `expire_after_secs` elapses.
    pub on_expire: ExpirationAction,
}

/// Final outcome of a terminated workflow instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TerminalOutcome {
    /// Workflow finished all steps successfully.
    Completed,
    /// Workflow ended via explicit rejection.
    Rejected,
    /// Workflow ended due to SLA expiration.
    Expired,
    /// Workflow was explicitly cancelled by an authorized actor.
    Cancelled,
}

impl TerminalOutcome {
    /// Returns the canonical `snake_case` string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Rejected => "rejected",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Kind of materialized human task stored in `workflow_tasks`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaskKind {
    /// Multi-outcome approval task.
    Approval,
    /// Read receipt / compliance acknowledgement task.
    Acknowledgement,
    /// Structured human work task.
    HumanTask,
}

impl TaskKind {
    /// Returns the canonical `snake_case` database representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approval => "approval",
            Self::Acknowledgement => "acknowledgement",
            Self::HumanTask => "human_task",
        }
    }
}

/// Lifecycle status of a materialized workflow task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaskStatus {
    /// Task is open and unassigned to a specific claimer.
    Open,
    /// Task has been claimed by an actor.
    Claimed,
    /// Task has escalated past at least one SLA tier.
    Escalated,
    /// Task was completed via submission.
    Completed,
    /// Task expired via SLA timeout.
    Expired,
    /// Task was cancelled (e.g. parallel join short-circuit or workflow cancellation).
    Cancelled,
}

impl TaskStatus {
    /// Returns `true` if the task is still actionable (`Open`, `Claimed`, or `Escalated`).
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Open | Self::Claimed | Self::Escalated)
    }

    /// Returns the canonical `snake_case` database representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Claimed => "claimed",
            Self::Escalated => "escalated",
            Self::Completed => "completed",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Actor decision submitted when resolving a workflow task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaskOutcome {
    /// Approves an [`TaskKind::Approval`] task.
    Approved,
    /// Rejects an [`TaskKind::Approval`] task.
    Rejected,
    /// Requests rework on an [`TaskKind::Approval`] task.
    ChangesRequested,
    /// Acknowledges an [`TaskKind::Acknowledgement`] task.
    Acknowledged,
    /// Completes a [`TaskKind::HumanTask`] task.
    Completed,
}

impl TaskOutcome {
    /// Returns the canonical `snake_case` string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::ChangesRequested => "changes_requested",
            Self::Acknowledged => "acknowledged",
            Self::Completed => "completed",
        }
    }
}

/// Kind of durable workflow timer stored in `workflow_timers`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimerKind {
    /// Reminder notification before escalation.
    Reminder,
    /// Tiered escalation reassigning/notifying a higher authority.
    Escalation,
    /// Task SLA expiration trigger.
    Expiration,
    /// Wall-clock [`WorkflowNode::Delay`] wait timer.
    Delay,
}

impl TimerKind {
    /// Returns the canonical `snake_case` database representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reminder => "reminder",
            Self::Escalation => "escalation",
            Self::Expiration => "expiration",
            Self::Delay => "delay",
        }
    }
}

/// Persisted status of a workflow instance (`portico_kernel.workflow_instances.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WorkflowStatus {
    /// Created but not yet started.
    Pending,
    /// Currently executing automated steps.
    Running,
    /// Waiting on one or more human tasks or delay timers.
    Waiting,
    /// Terminated with [`TerminalOutcome::Completed`].
    Completed,
    /// Terminated with [`TerminalOutcome::Rejected`].
    Rejected,
    /// Terminated with [`TerminalOutcome::Expired`].
    Expired,
    /// Terminated with [`TerminalOutcome::Cancelled`].
    Cancelled,
}

impl WorkflowStatus {
    /// Returns the corresponding [`TerminalOutcome`] if this status is terminal.
    pub const fn terminal_outcome(self) -> Option<TerminalOutcome> {
        match self {
            Self::Completed => Some(TerminalOutcome::Completed),
            Self::Rejected => Some(TerminalOutcome::Rejected),
            Self::Expired => Some(TerminalOutcome::Expired),
            Self::Cancelled => Some(TerminalOutcome::Cancelled),
            Self::Pending | Self::Running | Self::Waiting => None,
        }
    }

    /// Returns the canonical `snake_case` database representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Waiting => "waiting",
            Self::Completed => "completed",
            Self::Rejected => "rejected",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
        }
    }

    /// Parses a `snake_case` workflow status string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pending" => Some(Self::Pending),
            "running" => Some(Self::Running),
            "waiting" => Some(Self::Waiting),
            "completed" => Some(Self::Completed),
            "rejected" => Some(Self::Rejected),
            "expired" => Some(Self::Expired),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }

    const fn from_terminal(outcome: TerminalOutcome) -> Self {
        match outcome {
            TerminalOutcome::Completed => Self::Completed,
            TerminalOutcome::Rejected => Self::Rejected,
            TerminalOutcome::Expired => Self::Expired,
            TerminalOutcome::Cancelled => Self::Cancelled,
        }
    }
}

/// Structured workflow control-flow AST node.
#[derive(Debug, Clone, PartialEq)]
pub enum WorkflowNode {
    /// Approval step with M-of-N quorum, `SoD` enforcement, typed form, and SLA timers.
    Approval {
        /// Unique step identifier.
        id: StepId,
        /// Human-readable step title.
        title: String,
        /// Initial approver target.
        assignee: AssigneeTarget,
        /// Approval quorum requirement.
        quorum: QuorumRule,
        /// Separation of duties policy.
        sod: SodPolicy,
        /// Required form schema for reviewer input.
        form_schema_id: FormSchemaId,
        /// Optional SLA reminder/escalation/expiration policy.
        sla: Option<SlaPolicy>,
        /// Target step when approved.
        on_approve: StepId,
        /// Target step when rejected.
        on_reject: StepId,
        /// Optional target step when changes are requested.
        on_changes_requested: Option<StepId>,
    },
    /// Compliance attestation or notification acknowledgement step.
    Acknowledgement {
        /// Unique step identifier.
        id: StepId,
        /// Human-readable step title.
        title: String,
        /// Target recipient(s).
        recipients: RecipientSpec,
        /// Optional attestation form schema.
        attestation_form_id: Option<FormSchemaId>,
        /// Optional SLA policy.
        sla: Option<SlaPolicy>,
        /// Next step after acknowledgement.
        next: StepId,
    },
    /// General human work task bound to a typed form.
    HumanTask {
        /// Unique step identifier.
        id: StepId,
        /// Human-readable step title.
        title: String,
        /// Initial task assignee.
        assignee: AssigneeTarget,
        /// Required form schema.
        form_schema_id: FormSchemaId,
        /// Optional SLA policy.
        sla: Option<SlaPolicy>,
        /// Next step after task completion.
        next: StepId,
    },
    /// Automated idempotent service step.
    ServiceTask {
        /// Unique step identifier.
        id: StepId,
        /// Human-readable step title.
        title: String,
        /// Automated action specification.
        action: ServiceActionSpec,
        /// Next step on success.
        on_success: StepId,
        /// Fallback step on failure.
        on_failure: StepId,
    },
    /// Deterministic XOR branch evaluated over workflow state JSON.
    ExclusiveBranch {
        /// Unique step identifier.
        id: StepId,
        /// Ordered guarded branches (first matching predicate wins).
        branches: Vec<GuardedBranch>,
        /// Mandatory exhaustive fallback target when no guard matches.
        default_next: StepId,
    },
    /// Structured parallel fork with explicit join barrier.
    ParallelFork {
        /// Unique step identifier.
        id: StepId,
        /// Parallel branches (must contain at least 2 distinct `BranchId`s).
        branches: Vec<ParallelBranch>,
        /// Join synchronization policy.
        join_policy: JoinPolicy,
        /// Step executed once the join barrier is satisfied.
        join_next: StepId,
    },
    /// Workflow-of-workflows fork spawning independent child workflow instances with join barrier.
    SubWorkflowFork {
        /// Unique step identifier.
        id: StepId,
        /// Human-readable step title.
        title: String,
        /// Non-empty list of child workflow branches with distinct `BranchId`s.
        branches: Vec<SubWorkflowBranch>,
        /// Join synchronization policy across spawned child workflows.
        join_policy: JoinPolicy,
        /// Step executed once the join barrier is satisfied (or immediately when 0 branches match).
        join_next: StepId,
        /// Step executed if any spawned child workflow terminates as `Rejected`, `Cancelled`, or `Expired`.
        on_child_rejected: StepId,
    },
    /// Durable wall-clock wait delay.
    Delay {
        /// Unique step identifier.
        id: StepId,
        /// Wait duration in seconds.
        duration_secs: NonZeroU64,
        /// Next step once the delay timer fires.
        next: StepId,
    },
    /// Explicit terminal workflow state.
    Terminal {
        /// Unique step identifier.
        id: StepId,
        /// Final workflow outcome.
        outcome: TerminalOutcome,
    },
}

impl WorkflowNode {
    /// Returns the [`StepId`] of this workflow node.
    pub fn id(&self) -> &StepId {
        match self {
            Self::Approval { id, .. }
            | Self::Acknowledgement { id, .. }
            | Self::HumanTask { id, .. }
            | Self::ServiceTask { id, .. }
            | Self::ExclusiveBranch { id, .. }
            | Self::ParallelFork { id, .. }
            | Self::SubWorkflowFork { id, .. }
            | Self::Delay { id, .. }
            | Self::Terminal { id, .. } => id,
        }
    }

    fn sla(&self) -> Option<&SlaPolicy> {
        match self {
            Self::Approval { sla, .. }
            | Self::Acknowledgement { sla, .. }
            | Self::HumanTask { sla, .. } => sla.as_ref(),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Parse-Don't-Validate Workflow Definition
// ---------------------------------------------------------------------------

/// Unvalidated raw workflow definition parsed from configuration or JSON.
///
/// Cannot be executed directly; MUST be validated via [`ValidatedWorkflowDef::parse`].
#[derive(Debug, Clone, PartialEq)]
pub struct RawWorkflowDef {
    /// Workflow definition identifier.
    pub id: WorkflowDefId,
    /// Strictly positive version number.
    pub version: WorkflowVersion,
    /// Vertical slice owning this workflow definition.
    pub owner_slice: SliceId,
    /// Human-readable title.
    pub title: String,
    /// Human-readable description.
    pub description: String,
    /// Initial step identifier executed on workflow start.
    pub entry_step: StepId,
    /// Optional start form schema used to initialize workflow state.
    pub start_form_schema_id: Option<FormSchemaId>,
    /// Ordered list of workflow nodes.
    pub nodes: Vec<WorkflowNode>,
}

/// Error returned when validating or parsing a workflow definition fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkflowDefError {
    /// JSON syntax failure.
    JsonSyntax(String),
    /// Missing or invalid JSON field.
    InvalidFormat {
        /// JSON path where validation failed.
        path: String,
        /// Reason for failure.
        message: String,
    },
    /// Two nodes shared the same [`StepId`].
    DuplicateStepId(StepId),
    /// Entry step does not exist in `nodes`.
    MissingEntryStep(StepId),
    /// A node transition referenced a non-existent [`StepId`].
    MissingTransitionTarget {
        /// Source step containing the broken edge.
        from: StepId,
        /// Missing target step identifier.
        target: StepId,
    },
    /// A [`WorkflowNode::ParallelFork`] violated fork/join invariants.
    InvalidParallelFork {
        /// Fork step identifier.
        step: StepId,
        /// Explanation of the violated invariant.
        reason: String,
    },
    /// A [`WorkflowNode::SubWorkflowFork`] violated fork/join or acyclicity invariants.
    InvalidSubWorkflowFork {
        /// Fork step identifier.
        step: StepId,
        /// Explanation of the violated invariant.
        reason: String,
    },
    /// A node or start form referenced a [`FormSchemaId`] not present in `form_schemas`.
    MissingFormSchema {
        /// Context (`"start_form"` or step id).
        context: String,
        /// Missing form schema identifier.
        schema_id: FormSchemaId,
    },
    /// An [`SlaPolicy`] had non-monotonic escalation tiers or tiers `>= expire_after_secs`.
    InvalidSlaPolicy {
        /// Step carrying the invalid SLA policy.
        step: StepId,
        /// Explanation of the violated invariant.
        reason: String,
    },
}

impl fmt::Display for WorkflowDefError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::JsonSyntax(msg) => write!(f, "workflow JSON syntax error: {msg}"),
            Self::InvalidFormat { path, message } => {
                write!(f, "invalid workflow definition at '{path}': {message}")
            }
            Self::DuplicateStepId(step) => write!(f, "duplicate workflow step id '{step}'"),
            Self::MissingEntryStep(step) => {
                write!(f, "workflow entry_step '{step}' does not exist in nodes")
            }
            Self::MissingTransitionTarget { from, target } => write!(
                f,
                "workflow step '{from}' references non-existent target step '{target}'"
            ),
            Self::InvalidParallelFork { step, reason } => {
                write!(f, "invalid ParallelFork at step '{step}': {reason}")
            }
            Self::InvalidSubWorkflowFork { step, reason } => {
                write!(f, "invalid SubWorkflowFork at step '{step}': {reason}")
            }
            Self::MissingFormSchema { context, schema_id } => write!(
                f,
                "workflow {context} references unknown form schema '{schema_id}'"
            ),
            Self::InvalidSlaPolicy { step, reason } => {
                write!(f, "invalid SLA policy on step '{step}': {reason}")
            }
        }
    }
}

impl std::error::Error for WorkflowDefError {}

/// Validated workflow definition proving all structural, form, and SLA invariants at parse time.
#[derive(Debug, Clone, PartialEq)]
pub struct ValidatedWorkflowDef {
    id: WorkflowDefId,
    version: WorkflowVersion,
    owner_slice: SliceId,
    title: String,
    description: String,
    entry_step: StepId,
    start_form_schema_id: Option<FormSchemaId>,
    nodes: BTreeMap<StepId, WorkflowNode>,
    node_order: Vec<StepId>,
    form_schemas: BTreeMap<FormSchemaId, FormSchema>,
}

impl ValidatedWorkflowDef {
    /// Validates a [`RawWorkflowDef`] against registered [`FormSchema`]s, proving:
    /// 1. Every node has a unique [`StepId`].
    /// 2. `entry_step` exists.
    /// 3. Every transition target (including `SodPolicy::NotActorOf` and `ExpirationAction::TransitionTo`) exists.
    /// 4. Every `ParallelFork` has `>= 2` distinct `BranchId`s, valid branch entries, valid `join_next`, and `Quorum <= branches.len()`.
    /// 5. Every referenced `FormSchemaId` exists in `form_schemas`.
    /// 6. Every `SlaPolicy` has strictly increasing escalation tiers `< expire_after_secs` (and `reminder_after_secs < expire_after_secs`).
    pub fn parse(
        raw: RawWorkflowDef,
        form_schemas: &BTreeMap<FormSchemaId, FormSchema>,
    ) -> Result<Self, WorkflowDefError> {
        let mut nodes = BTreeMap::new();
        let mut node_order = Vec::with_capacity(raw.nodes.len());

        for node in raw.nodes {
            let id = node.id().clone();
            if nodes.contains_key(&id) {
                return Err(WorkflowDefError::DuplicateStepId(id));
            }
            node_order.push(id.clone());
            nodes.insert(id, node);
        }

        if !nodes.contains_key(&raw.entry_step) {
            return Err(WorkflowDefError::MissingEntryStep(raw.entry_step));
        }

        if let Some(ref start_fid) = raw.start_form_schema_id {
            if !form_schemas.contains_key(start_fid) {
                return Err(WorkflowDefError::MissingFormSchema {
                    context: "start_form".to_owned(),
                    schema_id: start_fid.clone(),
                });
            }
        }

        for node in nodes.values() {
            validate_node_invariants(&raw.id, node, &nodes, form_schemas)?;
        }

        Ok(Self {
            id: raw.id,
            version: raw.version,
            owner_slice: raw.owner_slice,
            title: raw.title,
            description: raw.description,
            entry_step: raw.entry_step,
            start_form_schema_id: raw.start_form_schema_id,
            nodes,
            node_order,
            form_schemas: form_schemas.clone(),
        })
    }

    /// Parses and validates a workflow definition + form schemas directly from JSON strings.
    ///
    /// `forms_json` may be either a JSON object mapping `schema_id -> FormSchema` or a JSON array
    /// of `FormSchema` objects.
    pub fn from_json_str(def_json: &str, forms_json: &str) -> Result<Self, WorkflowDefError> {
        let forms_map = parse_forms_json(forms_json)?;
        let def_val =
            JsonValue::parse(def_json).map_err(|e| WorkflowDefError::JsonSyntax(e.to_string()))?;
        let raw = parse_raw_workflow_def(&def_val)?;
        Self::parse(raw, &forms_map)
    }

    /// Serializes this validated workflow definition to pretty JSON.
    pub fn to_json_str(&self) -> String {
        let mut obj = BTreeMap::new();
        obj.insert(
            "id".to_owned(),
            JsonValue::String(self.id.as_str().to_owned()),
        );
        obj.insert(
            "version".to_owned(),
            JsonValue::Number(f64::from(self.version.get())),
        );
        obj.insert(
            "owner_slice".to_owned(),
            JsonValue::String(self.owner_slice.as_str().to_owned()),
        );
        obj.insert("title".to_owned(), JsonValue::String(self.title.clone()));
        obj.insert(
            "description".to_owned(),
            JsonValue::String(self.description.clone()),
        );
        obj.insert(
            "entry_step".to_owned(),
            JsonValue::String(self.entry_step.as_str().to_owned()),
        );
        if let Some(ref fid) = self.start_form_schema_id {
            obj.insert(
                "start_form_schema_id".to_owned(),
                JsonValue::String(fid.as_str().to_owned()),
            );
        }
        let ordered_nodes = self
            .node_order
            .iter()
            .filter_map(|id| self.nodes.get(id))
            .map(node_to_json)
            .collect();
        obj.insert("nodes".to_owned(), JsonValue::Array(ordered_nodes));
        JsonValue::Object(obj).to_pretty_string()
    }

    /// Serializes the registered form schemas map to pretty JSON.
    pub fn form_schemas_json_str(&self) -> String {
        let map = self
            .form_schemas
            .iter()
            .map(|(id, schema)| (id.as_str().to_owned(), schema.to_json_value()))
            .collect();
        JsonValue::Object(map).to_pretty_string()
    }

    /// Returns the validated [`WorkflowDefId`].
    pub fn id(&self) -> &WorkflowDefId {
        &self.id
    }

    /// Returns the validated [`WorkflowVersion`].
    pub const fn version(&self) -> WorkflowVersion {
        self.version
    }

    /// Returns the owning [`SliceId`].
    pub fn owner_slice(&self) -> &SliceId {
        &self.owner_slice
    }

    /// Returns the human-readable title.
    pub fn title(&self) -> &str {
        &self.title
    }

    /// Returns the human-readable description.
    pub fn description(&self) -> &str {
        &self.description
    }

    /// Returns the entry [`StepId`].
    pub fn entry_step(&self) -> &StepId {
        &self.entry_step
    }

    /// Returns the optional start [`FormSchemaId`].
    pub fn start_form_schema_id(&self) -> Option<&FormSchemaId> {
        self.start_form_schema_id.as_ref()
    }

    /// Looks up a node by [`StepId`].
    pub fn node(&self, step_id: &StepId) -> Option<&WorkflowNode> {
        self.nodes.get(step_id)
    }

    /// Returns an iterator over all nodes in declaration order.
    pub fn nodes(&self) -> impl Iterator<Item = &WorkflowNode> {
        self.node_order
            .iter()
            .filter_map(|id| self.nodes.get(id))
    }

    /// Looks up a registered [`FormSchema`] by [`FormSchemaId`].
    pub fn form_schema(&self, schema_id: &FormSchemaId) -> Option<&FormSchema> {
        self.form_schemas.get(schema_id)
    }

    /// Returns the map of all registered [`FormSchema`]s.
    pub fn form_schemas(&self) -> &BTreeMap<FormSchemaId, FormSchema> {
        &self.form_schemas
    }
}

fn validate_node_invariants(
    def_id: &WorkflowDefId,
    node: &WorkflowNode,
    nodes: &BTreeMap<StepId, WorkflowNode>,
    form_schemas: &BTreeMap<FormSchemaId, FormSchema>,
) -> Result<(), WorkflowDefError> {
    let ensure_target = |from: &StepId, target: &StepId| -> Result<(), WorkflowDefError> {
        if nodes.contains_key(target) {
            Ok(())
        } else {
            Err(WorkflowDefError::MissingTransitionTarget {
                from: from.clone(),
                target: target.clone(),
            })
        }
    };

    let ensure_form = |step: &StepId, fid: &FormSchemaId| -> Result<(), WorkflowDefError> {
        if form_schemas.contains_key(fid) {
            Ok(())
        } else {
            Err(WorkflowDefError::MissingFormSchema {
                context: format!("step '{step}'"),
                schema_id: fid.clone(),
            })
        }
    };

    match node {
        WorkflowNode::Approval {
            id,
            sod,
            form_schema_id,
            sla,
            on_approve,
            on_reject,
            on_changes_requested,
            ..
        } => {
            ensure_form(id, form_schema_id)?;
            ensure_target(id, on_approve)?;
            ensure_target(id, on_reject)?;
            if let Some(target) = on_changes_requested {
                ensure_target(id, target)?;
            }
            if let SodPolicy::NotActorOf(prior_step) = sod {
                ensure_target(id, prior_step)?;
            }
            if let Some(sla_policy) = sla {
                validate_sla_policy(id, sla_policy, nodes)?;
            }
        }
        WorkflowNode::Acknowledgement {
            id,
            attestation_form_id,
            sla,
            next,
            ..
        } => {
            if let Some(fid) = attestation_form_id {
                ensure_form(id, fid)?;
            }
            ensure_target(id, next)?;
            if let Some(sla_policy) = sla {
                validate_sla_policy(id, sla_policy, nodes)?;
            }
        }
        WorkflowNode::HumanTask {
            id,
            form_schema_id,
            sla,
            next,
            ..
        } => {
            ensure_form(id, form_schema_id)?;
            ensure_target(id, next)?;
            if let Some(sla_policy) = sla {
                validate_sla_policy(id, sla_policy, nodes)?;
            }
        }
        WorkflowNode::ServiceTask {
            id,
            on_success,
            on_failure,
            ..
        } => {
            ensure_target(id, on_success)?;
            ensure_target(id, on_failure)?;
        }
        WorkflowNode::ExclusiveBranch {
            id,
            branches,
            default_next,
        } => {
            for b in branches {
                ensure_target(id, &b.target)?;
            }
            ensure_target(id, default_next)?;
        }
        WorkflowNode::ParallelFork {
            id,
            branches,
            join_policy,
            join_next,
        } => {
            if branches.len() < 2 {
                return Err(WorkflowDefError::InvalidParallelFork {
                    step: id.clone(),
                    reason: "ParallelFork requires at least 2 branches".to_owned(),
                });
            }
            let mut seen_branch_ids = BTreeSet::new();
            for b in branches {
                if !seen_branch_ids.insert(b.branch_id.clone()) {
                    return Err(WorkflowDefError::InvalidParallelFork {
                        step: id.clone(),
                        reason: format!("duplicate branch_id '{}'", b.branch_id),
                    });
                }
                ensure_target(id, &b.entry_step)?;
            }
            ensure_target(id, join_next)?;
            if let JoinPolicy::Quorum(q) = join_policy {
                if usize::from(q.get()) > branches.len() {
                    return Err(WorkflowDefError::InvalidParallelFork {
                        step: id.clone(),
                        reason: format!(
                            "JoinPolicy::Quorum({}) exceeds branch count ({})",
                            q.get(),
                            branches.len()
                        ),
                    });
                }
            }
        }
        WorkflowNode::SubWorkflowFork {
            id,
            branches,
            join_policy,
            join_next,
            on_child_rejected,
            ..
        } => {
            if branches.is_empty() {
                return Err(WorkflowDefError::InvalidSubWorkflowFork {
                    step: id.clone(),
                    reason: "SubWorkflowFork requires at least 1 branch".to_owned(),
                });
            }
            let mut seen_branch_ids = BTreeSet::new();
            for b in branches {
                if !seen_branch_ids.insert(b.branch_id.clone()) {
                    return Err(WorkflowDefError::InvalidSubWorkflowFork {
                        step: id.clone(),
                        reason: format!("duplicate branch_id '{}'", b.branch_id),
                    });
                }
                if &b.child_def_id == def_id {
                    return Err(WorkflowDefError::InvalidSubWorkflowFork {
                        step: id.clone(),
                        reason: format!(
                            "cycle detected: branch '{}' cannot spawn parent workflow '{}'",
                            b.branch_id, def_id
                        ),
                    });
                }
            }
            ensure_target(id, join_next)?;
            ensure_target(id, on_child_rejected)?;
            if let JoinPolicy::Quorum(q) = join_policy {
                if usize::from(q.get()) > branches.len() {
                    return Err(WorkflowDefError::InvalidSubWorkflowFork {
                        step: id.clone(),
                        reason: format!(
                            "JoinPolicy::Quorum({}) exceeds branch count ({})",
                            q.get(),
                            branches.len()
                        ),
                    });
                }
            }
            if can_reach_step(nodes, join_next, id) || can_reach_step(nodes, on_child_rejected, id)
            {
                return Err(WorkflowDefError::InvalidSubWorkflowFork {
                    step: id.clone(),
                    reason: format!(
                        "cycle detected: step '{id}' is reachable from its own outgoing transitions"
                    ),
                });
            }
        }
        WorkflowNode::Delay { id, next, .. } => {
            ensure_target(id, next)?;
        }
        WorkflowNode::Terminal { .. } => {}
    }

    Ok(())
}

fn can_reach_step(
    nodes: &BTreeMap<StepId, WorkflowNode>,
    start: &StepId,
    target: &StepId,
) -> bool {
    let mut visited = BTreeSet::new();
    let mut stack = vec![start];
    while let Some(curr) = stack.pop() {
        if curr == target {
            return true;
        }
        if !visited.insert(curr) {
            continue;
        }
        let Some(node) = nodes.get(curr) else {
            continue;
        };
        match node {
            WorkflowNode::Approval {
                on_approve,
                on_reject,
                on_changes_requested,
                sla,
                ..
            } => {
                stack.push(on_approve);
                stack.push(on_reject);
                if let Some(ocr) = on_changes_requested {
                    stack.push(ocr);
                }
                if let Some(SlaPolicy {
                    on_expire: ExpirationAction::TransitionTo(t),
                    ..
                }) = sla
                {
                    stack.push(t);
                }
            }
            WorkflowNode::Acknowledgement { next, sla, .. }
            | WorkflowNode::HumanTask { next, sla, .. } => {
                stack.push(next);
                if let Some(SlaPolicy {
                    on_expire: ExpirationAction::TransitionTo(t),
                    ..
                }) = sla
                {
                    stack.push(t);
                }
            }
            WorkflowNode::ServiceTask {
                on_success,
                on_failure,
                ..
            } => {
                stack.push(on_success);
                stack.push(on_failure);
            }
            WorkflowNode::ExclusiveBranch {
                branches,
                default_next,
                ..
            } => {
                for b in branches {
                    stack.push(&b.target);
                }
                stack.push(default_next);
            }
            WorkflowNode::ParallelFork {
                branches,
                join_next,
                ..
            } => {
                for b in branches {
                    stack.push(&b.entry_step);
                }
                stack.push(join_next);
            }
            WorkflowNode::SubWorkflowFork {
                join_next,
                on_child_rejected,
                ..
            } => {
                stack.push(join_next);
                stack.push(on_child_rejected);
            }
            WorkflowNode::Delay { next, .. } => {
                stack.push(next);
            }
            WorkflowNode::Terminal { .. } => {}
        }
    }
    false
}

fn validate_sla_policy(
    step: &StepId,
    sla: &SlaPolicy,
    nodes: &BTreeMap<StepId, WorkflowNode>,
) -> Result<(), WorkflowDefError> {
    let mut prev_secs: Option<u64> = None;
    for (idx, tier) in sla.escalations.iter().enumerate() {
        let secs = tier.after_secs.get();
        if let Some(prev) = prev_secs {
            if secs <= prev {
                return Err(WorkflowDefError::InvalidSlaPolicy {
                    step: step.clone(),
                    reason: format!(
                        "escalation tier {} ({secs}s) must be strictly greater than previous tier ({prev}s)",
                        idx + 1
                    ),
                });
            }
        }
        if let Some(exp) = sla.expire_after_secs {
            if secs >= exp.get() {
                return Err(WorkflowDefError::InvalidSlaPolicy {
                    step: step.clone(),
                    reason: format!(
                        "escalation tier {} ({secs}s) must be strictly less than expire_after_secs ({}s)",
                        idx + 1,
                        exp.get()
                    ),
                });
            }
        }
        prev_secs = Some(secs);
    }

    if let (Some(rem), Some(exp)) = (sla.reminder_after_secs, sla.expire_after_secs) {
        if rem.get() >= exp.get() {
            return Err(WorkflowDefError::InvalidSlaPolicy {
                step: step.clone(),
                reason: format!(
                    "reminder_after_secs ({}s) must be strictly less than expire_after_secs ({}s)",
                    rem.get(),
                    exp.get()
                ),
            });
        }
    }

    if let ExpirationAction::TransitionTo(ref target) = sla.on_expire {
        if !nodes.contains_key(target) {
            return Err(WorkflowDefError::MissingTransitionTarget {
                from: step.clone(),
                target: target.clone(),
            });
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 3. Compile-Time Typestate Workflow Execution Machine
// ---------------------------------------------------------------------------

/// Zero-sized typestate marker: newly created instance awaiting [`WorkflowInstance::start`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pending;

/// Zero-sized typestate marker: active workflow instance accepting task submissions, timers, or cancellation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Active;

/// Zero-sized typestate marker: terminated workflow instance exposing read-only inspection only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Terminated;

/// Execution cursor for a single active control-flow branch inside a workflow instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveToken {
    /// Branch identifier (`main` for root flow, or the forked [`BranchId`]).
    pub branch_id: BranchId,
    /// Current step where this token is waiting or executing.
    pub step_id: StepId,
    /// Owning [`WorkflowNode::ParallelFork`] step if executing inside a parallel branch.
    pub fork_id: Option<StepId>,
}

/// Join synchronization tracking for a single active [`WorkflowNode::ParallelFork`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkJoinState {
    /// Distinct branches that have arrived at `join_next`.
    pub completed_branches: Vec<BranchId>,
    /// Total number of branches launched by this fork.
    pub total_branches: usize,
    /// Whether the join barrier has already fired.
    pub joined: bool,
}

/// Materialized human/approval/acknowledgement task snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskRecord {
    /// Unique task identifier.
    pub task_id: TaskId,
    /// Owning workflow instance identifier.
    pub instance_id: WorkflowInstanceId,
    /// Tenant identifier.
    pub tenant_id: String,
    /// Workflow step identifier.
    pub step_id: StepId,
    /// Active branch identifier.
    pub branch_id: BranchId,
    /// Task kind (`approval`, `acknowledgement`, `human_task`).
    pub kind: TaskKind,
    /// Human-readable task title.
    pub title: String,
    /// Assigned Cedar role (if role-targeted).
    pub assignee_role: Option<RoleName>,
    /// Assigned specific user (if user-targeted).
    pub assignee_user: Option<UserId>,
    /// Organizational scope inherited from the workflow instance.
    pub domain_scope: DomainScope,
    /// Current task lifecycle status.
    pub status: TaskStatus,
    /// Current SLA escalation tier (`0` before any escalation).
    pub escalation_tier: u16,
    /// Optional form schema identifier required for submission.
    pub form_schema_id: Option<FormSchemaId>,
    /// Optional due/expiration timestamp in Unix epoch seconds.
    pub due_at_unix: Option<u64>,
    /// Optional actor who claimed the task.
    pub claimed_by: Option<UserId>,
    /// Optional actor who completed the task.
    pub completed_by: Option<UserId>,
    /// Optional outcome recorded upon completion or expiration.
    pub outcome: Option<TaskOutcome>,
    /// Optional immutable JSON snapshot of the validated submission.
    pub submission_json: Option<String>,
    /// Optimistic lock version.
    pub version: u64,
    /// Creation timestamp in Unix epoch seconds.
    pub created_at_unix: u64,
    /// Completion/expiration/cancellation timestamp in Unix epoch seconds.
    pub completed_at_unix: Option<u64>,
}

/// Durable scheduled SLA or delay timer snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledTimer {
    /// Unique timer identifier.
    pub timer_id: TimerId,
    /// Optional associated task identifier (`None` for [`TimerKind::Delay`]).
    pub task_id: Option<TaskId>,
    /// Timer kind.
    pub kind: TimerKind,
    /// Escalation tier (`1..=N` for escalations, `0` otherwise).
    pub tier: u16,
    /// Scheduled firing timestamp in Unix epoch seconds.
    pub fire_at_unix: u64,
    /// Structured JSON metadata for timer execution.
    pub payload_json: String,
    /// Timestamp when this timer fired (`None` if pending or cancelled).
    pub fired_at_unix: Option<u64>,
    /// Timestamp when this timer was cancelled (`None` if pending or fired).
    pub cancelled_at_unix: Option<u64>,
}

impl ScheduledTimer {
    /// Returns `true` if this timer has neither fired nor been cancelled.
    pub const fn is_pending(&self) -> bool {
        self.fired_at_unix.is_none() && self.cancelled_at_unix.is_none()
    }
}

/// Pure domain side-effect emitted by a workflow state transition for atomic persistence.
#[derive(Debug, Clone, PartialEq)]
pub enum WorkflowEffect {
    /// Insert a newly created task row into `workflow_tasks`.
    CreateTask(TaskRecord),
    /// Update an existing task row in `workflow_tasks`.
    UpdateTask(TaskRecord),
    /// Mark a task cancelled with a reason.
    CancelTask {
        /// Task identifier.
        task_id: TaskId,
        /// Cancellation reason.
        reason: String,
    },
    /// Reassign or delegate an active task to a new role or user target.
    TaskReassigned {
        /// Reassigned task identifier.
        task_id: TaskId,
        /// Workflow step identifier.
        step_id: StepId,
        /// Previously assigned Cedar role, if any.
        previous_role: Option<RoleName>,
        /// Previously assigned specific user, if any.
        previous_user: Option<UserId>,
        /// New assignee target.
        new_assignee: AssigneeTarget,
        /// Actor who performed the reassignment.
        reassigned_by: UserId,
        /// Audit justification reason for the reassignment.
        reason: String,
    },
    /// Insert a newly scheduled timer row into `workflow_timers`.
    ScheduleTimer(ScheduledTimer),
    /// Cancel all pending timers associated with a task.
    CancelTaskTimers {
        /// Task identifier whose timers should be cancelled.
        task_id: TaskId,
    },
    /// Cancel all open tasks belonging to a superseded parallel branch.
    CancelBranchTasks {
        /// Parallel fork step identifier.
        fork_id: StepId,
        /// Cancelled branch identifier.
        branch_id: BranchId,
    },
    /// Append an immutable row to `workflow_events`.
    EmitEvent {
        /// Event kind string (e.g. `"workflow_started"`, `"task_completed"`).
        event_kind: String,
        /// Step identifier (or empty string for instance-level events).
        step_id: String,
        /// Optional associated task identifier.
        task_id: Option<TaskId>,
        /// Actor identifier (`"system"` for automated/timer events).
        actor_id: String,
        /// Structured JSON event payload.
        payload_json: String,
    },
    /// Execute an automated [`ServiceActionSpec`] side-effect.
    ExecuteServiceAction {
        /// Service task step identifier.
        step_id: StepId,
        /// Human-readable step title.
        title: String,
        /// Action specification.
        action: ServiceActionSpec,
    },
    /// Write a message to the transactional `portico_outbox` table.
    WriteOutbox {
        /// Outbox topic name.
        topic: String,
        /// JSON message payload.
        payload_json: String,
    },
    /// Spawn independent child workflow instances from a [`WorkflowNode::SubWorkflowFork`].
    SpawnSubWorkflows {
        /// Parent workflow instance identifier.
        parent_instance_id: WorkflowInstanceId,
        /// Fork step identifier on the parent workflow.
        step_id: StepId,
        /// Active child workflow branches whose predicates evaluated to `true`.
        branches: Vec<SubWorkflowBranch>,
    },
}

/// Error returned during workflow execution transitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkflowExecError {
    /// Provided [`ValidatedWorkflowDef`] does not match the instance's `(def_id, def_version)`.
    DefinitionMismatch {
        /// Expected definition identifier.
        expected_id: WorkflowDefId,
        /// Expected version.
        expected_version: WorkflowVersion,
    },
    /// Workflow state JSON was malformed or not an object.
    InvalidStateJson(String),
    /// Referenced task does not exist on this workflow instance.
    TaskNotFound(TaskId),
    /// Referenced task is already completed, expired, or cancelled.
    TaskNotActive {
        /// Task identifier.
        task_id: TaskId,
        /// Current status.
        status: TaskStatus,
    },
    /// Actor is not authorized by the task's assignee role or user target.
    UnauthorizedActor {
        /// Task identifier.
        task_id: TaskId,
        /// Actor who attempted the action.
        actor_id: UserId,
        /// Explanation.
        reason: String,
    },
    /// Actor violated the step's Separation of Duties policy.
    SodViolation {
        /// Violated `SoD` policy.
        policy: SodPolicy,
        /// Actor who attempted the approval.
        actor_id: UserId,
        /// Explanation.
        reason: String,
    },
    /// Actor already contributed an approval toward this step's quorum.
    DuplicateQuorumActor {
        /// Step identifier.
        step_id: StepId,
        /// Duplicate actor.
        actor_id: UserId,
    },
    /// Submitted [`TaskOutcome`] is invalid for this step's [`TaskKind`] or transitions.
    InvalidOutcome {
        /// Step identifier.
        step_id: StepId,
        /// Submitted outcome.
        outcome: TaskOutcome,
        /// Explanation.
        reason: String,
    },
    /// Step requires a validated form submission that was not supplied.
    MissingFormSubmission {
        /// Expected form schema identifier.
        expected_schema: FormSchemaId,
    },
    /// Supplied form submission was parsed against a different [`FormSchemaId`].
    FormSchemaMismatch {
        /// Expected schema identifier (or `None` when no form is allowed).
        expected: Option<FormSchemaId>,
        /// Actual submission schema identifier.
        actual: FormSchemaId,
    },
    /// Referenced timer does not exist on this workflow instance.
    TimerNotFound(TimerId),
    /// Referenced timer has already fired or been cancelled.
    TimerAlreadyResolved(TimerId),
    /// Referenced timer's `fire_at_unix` is still in the future.
    TimerNotDue {
        /// Timer identifier.
        timer_id: TimerId,
        /// Scheduled firing timestamp.
        fire_at_unix: u64,
        /// Current clock timestamp.
        now_unix: u64,
    },
    /// Automatic step advancement exceeded safety hop limit (cycle guard).
    MaxTransitionsExceeded,
    /// Referenced child workflow instance is not registered on this parent instance.
    ChildWorkflowNotFound(WorkflowInstanceId),
    /// Invalid domain input parameter (e.g. blank reassignment justification).
    InvalidInput(String),
    /// Storage snapshot had inconsistent status/state invariants.
    CorruptSnapshot(String),
}

impl fmt::Display for WorkflowExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DefinitionMismatch {
                expected_id,
                expected_version,
            } => write!(
                f,
                "workflow definition mismatch: expected {expected_id} v{expected_version}"
            ),
            Self::InvalidStateJson(msg) => write!(f, "invalid workflow state JSON: {msg}"),
            Self::TaskNotFound(id) => write!(f, "workflow task '{id}' not found"),
            Self::TaskNotActive { task_id, status } => {
                write!(
                    f,
                    "workflow task '{task_id}' is not active (status: {})",
                    status.as_str()
                )
            }
            Self::UnauthorizedActor {
                task_id,
                actor_id,
                reason,
            } => write!(
                f,
                "actor '{actor_id}' is not authorized for task '{task_id}': {reason}"
            ),
            Self::SodViolation {
                actor_id, reason, ..
            } => write!(f, "separation of duties violation for '{actor_id}': {reason}"),
            Self::DuplicateQuorumActor { step_id, actor_id } => write!(
                f,
                "actor '{actor_id}' already approved quorum step '{step_id}'"
            ),
            Self::InvalidOutcome {
                step_id,
                outcome,
                reason,
            } => write!(
                f,
                "invalid outcome '{}' for step '{step_id}': {reason}",
                outcome.as_str()
            ),
            Self::MissingFormSubmission { expected_schema } => {
                write!(f, "missing required form submission for schema '{expected_schema}'")
            }
            Self::FormSchemaMismatch { expected, actual } => write!(
                f,
                "form schema mismatch: expected {}, got '{actual}'",
                expected.as_ref().map_or("none", FormSchemaId::as_str)
            ),
            Self::TimerNotFound(id) => write!(f, "workflow timer '{id}' not found"),
            Self::TimerAlreadyResolved(id) => {
                write!(f, "workflow timer '{id}' is already fired or cancelled")
            }
            Self::TimerNotDue {
                timer_id,
                fire_at_unix,
                now_unix,
            } => write!(
                f,
                "workflow timer '{timer_id}' is not due until {fire_at_unix} (now={now_unix})"
            ),
            Self::MaxTransitionsExceeded => write!(
                f,
                "workflow exceeded maximum synchronous step transitions ({MAX_AUTO_TRANSITIONS})"
            ),
            Self::ChildWorkflowNotFound(id) => {
                write!(f, "child workflow instance '{id}' not found on parent")
            }
            Self::InvalidInput(msg) => write!(f, "invalid workflow input: {msg}"),
            Self::CorruptSnapshot(msg) => write!(f, "corrupt workflow snapshot: {msg}"),
        }
    }
}

impl std::error::Error for WorkflowExecError {}

/// Serializable snapshot of a workflow instance for persistence adapters (`portico-kernel`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowInstanceSnapshot {
    /// Instance identifier.
    pub instance_id: WorkflowInstanceId,
    /// Tenant identifier.
    pub tenant_id: String,
    /// Definition identifier.
    pub def_id: WorkflowDefId,
    /// Definition version.
    pub def_version: WorkflowVersion,
    /// Lifecycle status.
    pub status: WorkflowStatus,
    /// Optimistic concurrency version.
    pub version: u64,
    /// Initiating user identifier.
    pub initiator_id: UserId,
    /// Organizational domain scope.
    pub domain_scope: DomainScope,
    /// Shared JSON state object.
    pub state_json: String,
    /// Active execution branch tokens.
    pub active_tokens: Vec<ActiveToken>,
    /// Materialized task records.
    pub tasks: Vec<TaskRecord>,
    /// Scheduled and historical timers.
    pub timers: Vec<ScheduledTimer>,
    /// Parallel fork barrier tracking.
    pub fork_joins: BTreeMap<StepId, ForkJoinState>,
    /// Actors recorded per completed step (enforces [`SodPolicy::NotActorOf`]).
    pub step_actors: BTreeMap<StepId, Vec<UserId>>,
    /// Distinct approvals collected per `(branch_id, step_id)` (enforces [`QuorumRule`]).
    pub step_approvals: BTreeMap<(BranchId, StepId), Vec<UserId>>,
    /// Monotonic local sequence counter for deterministic ID minting.
    pub next_seq: u64,
    /// Start timestamp in Unix epoch seconds.
    pub started_at_unix: u64,
    /// Last update timestamp in Unix epoch seconds.
    pub updated_at_unix: u64,
    /// Completion timestamp in Unix epoch seconds (`Some` iff terminal).
    pub completed_at_unix: Option<u64>,
    /// Optional parent workflow instance identifier if this instance was spawned as a child workflow.
    pub parent_instance_id: Option<WorkflowInstanceId>,
    /// Optional parent fork branch identifier if this instance was spawned as a child workflow.
    pub parent_branch_id: Option<BranchId>,
    /// Spawned child workflow linkages tracked by [`WorkflowNode::SubWorkflowFork`] steps.
    pub child_workflows: Vec<ChildWorkflowLink>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WorkflowInstanceCore {
    instance_id: WorkflowInstanceId,
    tenant_id: String,
    def_id: WorkflowDefId,
    def_version: WorkflowVersion,
    status: WorkflowStatus,
    version: u64,
    initiator_id: UserId,
    domain_scope: DomainScope,
    state_json: String,
    active_tokens: Vec<ActiveToken>,
    tasks: Vec<TaskRecord>,
    timers: Vec<ScheduledTimer>,
    fork_joins: BTreeMap<StepId, ForkJoinState>,
    step_actors: BTreeMap<StepId, Vec<UserId>>,
    step_approvals: BTreeMap<(BranchId, StepId), Vec<UserId>>,
    next_seq: u64,
    started_at_unix: u64,
    updated_at_unix: u64,
    completed_at_unix: Option<u64>,
    parent_instance_id: Option<WorkflowInstanceId>,
    parent_branch_id: Option<BranchId>,
    child_workflows: Vec<ChildWorkflowLink>,
}

impl WorkflowInstanceCore {
    fn next_task_id(&mut self) -> TaskId {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        TaskId::parse(format!("{}-task-{seq}", self.instance_id.as_str()))
            .expect("derived task id is valid opaque id")
    }

    fn next_timer_id(&mut self) -> TimerId {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        TimerId::parse(format!("{}-timer-{seq}", self.instance_id.as_str()))
            .expect("derived timer id is valid opaque id")
    }

    fn record_step_actor(&mut self, step_id: &StepId, actor_id: &UserId) {
        let actors = self.step_actors.entry(step_id.clone()).or_default();
        if !actors.contains(actor_id) {
            actors.push(actor_id.clone());
        }
    }

    fn cancel_task_timers(&mut self, task_id: &TaskId, now_unix: u64, effects: &mut Vec<WorkflowEffect>) {
        let mut any_cancelled = false;
        for timer in &mut self.timers {
            if timer.task_id.as_ref() == Some(task_id) && timer.is_pending() {
                timer.cancelled_at_unix = Some(now_unix);
                any_cancelled = true;
            }
        }
        if any_cancelled {
            effects.push(WorkflowEffect::CancelTaskTimers {
                task_id: task_id.clone(),
            });
        }
    }

    fn cancel_all_open_tasks_and_timers(
        &mut self,
        reason: &str,
        now_unix: u64,
        effects: &mut Vec<WorkflowEffect>,
    ) {
        let open_ids: Vec<TaskId> = self
            .tasks
            .iter()
            .filter(|t| t.status.is_active())
            .map(|t| t.task_id.clone())
            .collect();

        for task_id in open_ids {
            if let Some(task) = self.tasks.iter_mut().find(|t| t.task_id == task_id) {
                task.status = TaskStatus::Cancelled;
                task.completed_at_unix = Some(now_unix);
                task.version = task.version.saturating_add(1);
            }
            self.cancel_task_timers(&task_id, now_unix, effects);
            effects.push(WorkflowEffect::CancelTask {
                task_id,
                reason: reason.to_owned(),
            });
        }

        // Also cancel any standalone Delay timers
        for timer in &mut self.timers {
            if timer.is_pending() {
                timer.cancelled_at_unix = Some(now_unix);
            }
        }
    }

    fn cancel_branch_tasks(
        &mut self,
        fork_id: &StepId,
        branch_id: &BranchId,
        reason: &str,
        now_unix: u64,
        effects: &mut Vec<WorkflowEffect>,
    ) {
        let branch_task_ids: Vec<TaskId> = self
            .tasks
            .iter()
            .filter(|t| &t.branch_id == branch_id && t.status.is_active())
            .map(|t| t.task_id.clone())
            .collect();

        for task_id in branch_task_ids {
            if let Some(task) = self.tasks.iter_mut().find(|t| t.task_id == task_id) {
                task.status = TaskStatus::Cancelled;
                task.completed_at_unix = Some(now_unix);
                task.version = task.version.saturating_add(1);
            }
            self.cancel_task_timers(&task_id, now_unix, effects);
            effects.push(WorkflowEffect::CancelTask {
                task_id,
                reason: reason.to_owned(),
            });
        }

        effects.push(WorkflowEffect::CancelBranchTasks {
            fork_id: fork_id.clone(),
            branch_id: branch_id.clone(),
        });
    }

    fn to_snapshot(&self) -> WorkflowInstanceSnapshot {
        WorkflowInstanceSnapshot {
            instance_id: self.instance_id.clone(),
            tenant_id: self.tenant_id.clone(),
            def_id: self.def_id.clone(),
            def_version: self.def_version,
            status: self.status,
            version: self.version,
            initiator_id: self.initiator_id.clone(),
            domain_scope: self.domain_scope.clone(),
            state_json: self.state_json.clone(),
            active_tokens: self.active_tokens.clone(),
            tasks: self.tasks.clone(),
            timers: self.timers.clone(),
            fork_joins: self.fork_joins.clone(),
            step_actors: self.step_actors.clone(),
            step_approvals: self.step_approvals.clone(),
            next_seq: self.next_seq,
            started_at_unix: self.started_at_unix,
            updated_at_unix: self.updated_at_unix,
            completed_at_unix: self.completed_at_unix,
            parent_instance_id: self.parent_instance_id.clone(),
            parent_branch_id: self.parent_branch_id.clone(),
            child_workflows: self.child_workflows.clone(),
        }
    }

    fn from_snapshot(s: WorkflowInstanceSnapshot) -> Self {
        Self {
            instance_id: s.instance_id,
            tenant_id: s.tenant_id,
            def_id: s.def_id,
            def_version: s.def_version,
            status: s.status,
            version: s.version,
            initiator_id: s.initiator_id,
            domain_scope: s.domain_scope,
            state_json: s.state_json,
            active_tokens: s.active_tokens,
            tasks: s.tasks,
            timers: s.timers,
            fork_joins: s.fork_joins,
            step_actors: s.step_actors,
            step_approvals: s.step_approvals,
            next_seq: s.next_seq,
            started_at_unix: s.started_at_unix,
            updated_at_unix: s.updated_at_unix,
            completed_at_unix: s.completed_at_unix,
            parent_instance_id: s.parent_instance_id,
            parent_branch_id: s.parent_branch_id,
            child_workflows: s.child_workflows,
        }
    }
}

/// Compile-time typestate workflow instance (`S` is [`Pending`], [`Active`], or [`Terminated`]).
///
/// Inner fields are private so state transitions can ONLY occur through the typestate API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowInstance<S> {
    core: WorkflowInstanceCore,
    _state: PhantomData<S>,
}

/// Result of a transition that may either keep the workflow [`Active`] or finish it as [`Terminated`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkflowTransitionResult {
    /// Workflow remains active with open tasks or delay timers.
    RemainsActive(WorkflowInstance<Active>),
    /// Workflow reached a terminal outcome and can no longer be mutated.
    Finished(WorkflowInstance<Terminated>),
}

/// Dynamic storage-boundary enum reconstructing typed workflow instances from persistence rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersistedWorkflow {
    /// Reconstructed active workflow instance.
    Active(WorkflowInstance<Active>),
    /// Reconstructed terminated workflow instance (read-only).
    Terminated(WorkflowInstance<Terminated>),
}

impl PersistedWorkflow {
    /// Parses a [`WorkflowInstanceSnapshot`] into either [`PersistedWorkflow::Active`] or
    /// [`PersistedWorkflow::Terminated`], enforcing status/completion invariants.
    pub fn from_snapshot(snapshot: WorkflowInstanceSnapshot) -> Result<Self, WorkflowExecError> {
        if snapshot.status == WorkflowStatus::Pending {
            return Err(WorkflowExecError::CorruptSnapshot(
                "persisted workflow cannot be in Pending status".to_owned(),
            ));
        }
        let is_terminal = snapshot.status.terminal_outcome().is_some();
        let core = WorkflowInstanceCore::from_snapshot(snapshot);
        if is_terminal {
            Ok(Self::Terminated(WorkflowInstance {
                core,
                _state: PhantomData,
            }))
        } else {
            Ok(Self::Active(WorkflowInstance {
                core,
                _state: PhantomData,
            }))
        }
    }
}

impl<S> WorkflowInstance<S> {
    /// Returns the workflow instance identifier.
    pub fn id(&self) -> &WorkflowInstanceId {
        &self.core.instance_id
    }

    /// Returns the tenant identifier.
    pub fn tenant_id(&self) -> &str {
        &self.core.tenant_id
    }

    /// Returns the workflow definition identifier.
    pub fn def_id(&self) -> &WorkflowDefId {
        &self.core.def_id
    }

    /// Returns the workflow definition version.
    pub const fn def_version(&self) -> WorkflowVersion {
        self.core.def_version
    }

    /// Returns the current lifecycle status.
    pub const fn status(&self) -> WorkflowStatus {
        self.core.status
    }

    /// Returns the optimistic concurrency version.
    pub const fn version(&self) -> u64 {
        self.core.version
    }

    /// Returns the workflow initiator's user identifier.
    pub fn initiator_id(&self) -> &UserId {
        &self.core.initiator_id
    }

    /// Returns the organizational [`DomainScope`].
    pub fn domain_scope(&self) -> &DomainScope {
        &self.core.domain_scope
    }

    /// Returns the shared JSON workflow state string.
    pub fn state_json(&self) -> &str {
        &self.core.state_json
    }

    /// Returns the active branch execution tokens.
    pub fn active_tokens(&self) -> &[ActiveToken] {
        &self.core.active_tokens
    }

    /// Returns all materialized tasks (open and historical).
    pub fn tasks(&self) -> &[TaskRecord] {
        &self.core.tasks
    }

    /// Returns all currently active (`Open | Claimed | Escalated`) tasks.
    pub fn active_tasks(&self) -> impl Iterator<Item = &TaskRecord> {
        self.core.tasks.iter().filter(|t| t.status.is_active())
    }

    /// Returns all scheduled and historical timers.
    pub fn timers(&self) -> &[ScheduledTimer] {
        &self.core.timers
    }

    /// Returns all pending (unfired, uncancelled) timers.
    pub fn pending_timers(&self) -> impl Iterator<Item = &ScheduledTimer> {
        self.core.timers.iter().filter(|t| t.is_pending())
    }

    /// Returns the start timestamp in Unix epoch seconds.
    pub const fn started_at_unix(&self) -> u64 {
        self.core.started_at_unix
    }

    /// Returns the last updated timestamp in Unix epoch seconds.
    pub const fn updated_at_unix(&self) -> u64 {
        self.core.updated_at_unix
    }

    /// Returns the completion timestamp in Unix epoch seconds (`Some` iff terminal).
    pub const fn completed_at_unix(&self) -> Option<u64> {
        self.core.completed_at_unix
    }

    /// Returns the terminal outcome if this workflow has terminated.
    pub const fn terminal_outcome(&self) -> Option<TerminalOutcome> {
        self.core.status.terminal_outcome()
    }

    /// Returns the optional parent workflow instance identifier (when spawned as a child workflow).
    pub fn parent_instance_id(&self) -> Option<&WorkflowInstanceId> {
        self.core.parent_instance_id.as_ref()
    }

    /// Returns the optional parent fork branch identifier (when spawned as a child workflow).
    pub fn parent_branch_id(&self) -> Option<&BranchId> {
        self.core.parent_branch_id.as_ref()
    }

    /// Returns all registered child workflow linkages spawned by this workflow instance.
    pub fn child_workflows(&self) -> &[ChildWorkflowLink] {
        &self.core.child_workflows
    }

    /// Produces a serializable [`WorkflowInstanceSnapshot`] for persistence layers.
    pub fn to_snapshot(&self) -> WorkflowInstanceSnapshot {
        self.core.to_snapshot()
    }
}

impl WorkflowInstance<Terminated> {
    /// Returns the guaranteed [`TerminalOutcome`] of this terminated workflow.
    pub fn outcome(&self) -> TerminalOutcome {
        self.core
            .status
            .terminal_outcome()
            .expect("Terminated typestate always holds a terminal status")
    }
}

impl WorkflowInstance<Pending> {
    /// Instantiates a new [`Pending`] workflow instance bound to a [`ValidatedWorkflowDef`].
    pub fn new(
        id: WorkflowInstanceId,
        tenant_id: impl Into<String>,
        def: &ValidatedWorkflowDef,
        initiator_id: UserId,
        scope: DomainScope,
        initial_state_json: impl Into<String>,
        now_unix: u64,
    ) -> Self {
        let raw_state = initial_state_json.into();
        let state_json = if raw_state.trim().is_empty() {
            "{}".to_owned()
        } else {
            raw_state
        };
        Self {
            core: WorkflowInstanceCore {
                instance_id: id,
                tenant_id: tenant_id.into(),
                def_id: def.id().clone(),
                def_version: def.version(),
                status: WorkflowStatus::Pending,
                version: 1,
                initiator_id,
                domain_scope: scope,
                state_json,
                active_tokens: Vec::new(),
                tasks: Vec::new(),
                timers: Vec::new(),
                fork_joins: BTreeMap::new(),
                step_actors: BTreeMap::new(),
                step_approvals: BTreeMap::new(),
                next_seq: 1,
                started_at_unix: now_unix,
                updated_at_unix: now_unix,
                completed_at_unix: None,
                parent_instance_id: None,
                parent_branch_id: None,
                child_workflows: Vec::new(),
            },
            _state: PhantomData,
        }
    }

    /// Associates this [`Pending`] workflow instance as a child workflow spawned from a parent's
    /// [`WorkflowNode::SubWorkflowFork`] branch.
    #[must_use]
    pub fn with_parent(
        mut self,
        parent_instance_id: WorkflowInstanceId,
        parent_branch_id: BranchId,
    ) -> Self {
        self.core.parent_instance_id = Some(parent_instance_id);
        self.core.parent_branch_id = Some(parent_branch_id);
        self
    }

    /// Starts this [`Pending`] workflow, automatically advancing through initial
    /// `ExclusiveBranch`, `ParallelFork`, and `ServiceTask` nodes until reaching wait states
    /// or a [`WorkflowNode::Terminal`] node.
    pub fn start(
        mut self,
        def: &ValidatedWorkflowDef,
        now_unix: u64,
    ) -> Result<(WorkflowTransitionResult, Vec<WorkflowEffect>), WorkflowExecError> {
        verify_def_matches(&self.core, def)?;
        let parsed_state = JsonValue::parse(&self.core.state_json)
            .map_err(|e| WorkflowExecError::InvalidStateJson(e.to_string()))?;
        if parsed_state.as_object().is_none() {
            return Err(WorkflowExecError::InvalidStateJson(
                "initial state_json must be a JSON object".to_owned(),
            ));
        }

        let mut effects = Vec::new();
        self.core.status = WorkflowStatus::Running;
        self.core.updated_at_unix = now_unix;

        effects.push(WorkflowEffect::EmitEvent {
            event_kind: "workflow_started".to_owned(),
            step_id: def.entry_step().as_str().to_owned(),
            task_id: None,
            actor_id: self.core.initiator_id.as_str().to_owned(),
            payload_json: format!(
                "{{\"def_id\":\"{}\",\"def_version\":{}}}",
                def.id().as_str(),
                def.version().get()
            ),
        });

        let root_token = ActiveToken {
            branch_id: BranchId::main(),
            step_id: def.entry_step().clone(),
            fork_id: None,
        };
        self.core.active_tokens.push(root_token.clone());

        let result = advance_from_token(self.core, def, root_token, now_unix, &mut effects)?;
        Ok((result, effects))
    }
}

impl WorkflowInstance<Active> {
    /// Claims an open or escalated task for a specific authorized actor.
    pub fn claim_task(
        mut self,
        task_id: &TaskId,
        actor_id: &UserId,
        actor_roles: &[RoleName],
        now_unix: u64,
    ) -> Result<(Self, Vec<WorkflowEffect>), WorkflowExecError> {
        let task_idx = self
            .core
            .tasks
            .iter()
            .position(|t| &t.task_id == task_id)
            .ok_or_else(|| WorkflowExecError::TaskNotFound(task_id.clone()))?;

        let task_status = self.core.tasks[task_idx].status;
        if !task_status.is_active() {
            return Err(WorkflowExecError::TaskNotActive {
                task_id: task_id.clone(),
                status: task_status,
            });
        }
        verify_task_actor_authorized(&self.core.tasks[task_idx], actor_id, actor_roles)?;

        let task = &mut self.core.tasks[task_idx];
        task.claimed_by = Some(actor_id.clone());
        if task.status == TaskStatus::Open {
            task.status = TaskStatus::Claimed;
        }
        task.version = task.version.saturating_add(1);
        let updated_task = task.clone();

        self.core.version = self.core.version.saturating_add(1);
        self.core.updated_at_unix = now_unix;

        let effects = vec![
            WorkflowEffect::UpdateTask(updated_task.clone()),
            WorkflowEffect::EmitEvent {
                event_kind: "task_claimed".to_owned(),
                step_id: updated_task.step_id.as_str().to_owned(),
                task_id: Some(task_id.clone()),
                actor_id: actor_id.as_str().to_owned(),
                payload_json: "{}".to_owned(),
            },
        ];

        Ok((self, effects))
    }

    /// Reassigns or delegates an active task to a new role or user target.
    ///
    /// Enforces:
    /// - Definition `(id, version)` match
    /// - Non-empty trimmed audit `reason` (`>= 3` characters)
    /// - Task exists and is currently active (`Open | Claimed | Escalated`)
    /// - Separation of Duties (`NotInitiator`, `NotActorOf`) when targeting a specific user
    /// - Clears `claimed_by` when reassigning to a role or a different user (reverting `Claimed` to `Open`)
    pub fn reassign_task(
        mut self,
        def: &ValidatedWorkflowDef,
        task_id: &TaskId,
        actor_id: &UserId,
        new_assignee: AssigneeTarget,
        reason: &str,
        now_unix: u64,
    ) -> Result<(Self, Vec<WorkflowEffect>), WorkflowExecError> {
        verify_def_matches(&self.core, def)?;

        let trimmed_reason = reason.trim();
        if trimmed_reason.chars().count() < 3 {
            return Err(WorkflowExecError::InvalidInput(
                "reassignment reason must be at least 3 non-whitespace characters".to_owned(),
            ));
        }

        let task_idx = self
            .core
            .tasks
            .iter()
            .position(|t| &t.task_id == task_id)
            .ok_or_else(|| WorkflowExecError::TaskNotFound(task_id.clone()))?;

        let task_status = self.core.tasks[task_idx].status;
        if !task_status.is_active() {
            return Err(WorkflowExecError::TaskNotActive {
                task_id: task_id.clone(),
                status: task_status,
            });
        }

        let step_id = self.core.tasks[task_idx].step_id.clone();
        let node = def.node(&step_id).ok_or_else(|| {
            WorkflowExecError::CorruptSnapshot(format!(
                "task step '{step_id}' missing from definition"
            ))
        })?;

        if let AssigneeTarget::User(ref target_uid) = new_assignee
            && let WorkflowNode::Approval { sod, .. } = node
        {
            verify_sod(&self.core, sod, target_uid)?;
        }

        let previous_role = self.core.tasks[task_idx].assignee_role.clone();
        let previous_user = self.core.tasks[task_idx].assignee_user.clone();
        let (new_role, new_user) = new_assignee.to_assignee_fields();

        let keep_claim = match (&new_assignee, &self.core.tasks[task_idx].claimed_by) {
            (AssigneeTarget::User(target_uid), Some(claimer)) => target_uid == claimer,
            _ => false,
        };

        {
            let task = &mut self.core.tasks[task_idx];
            task.assignee_role = new_role;
            task.assignee_user = new_user;
            if !keep_claim {
                task.claimed_by = None;
                if task.status == TaskStatus::Claimed {
                    task.status = TaskStatus::Open;
                }
            }
            task.version = task.version.saturating_add(1);
        }

        self.core.version = self.core.version.saturating_add(1);
        self.core.updated_at_unix = now_unix;

        let effect = WorkflowEffect::TaskReassigned {
            task_id: task_id.clone(),
            step_id,
            previous_role,
            previous_user,
            new_assignee,
            reassigned_by: actor_id.clone(),
            reason: trimmed_reason.to_owned(),
        };

        Ok((self, vec![effect]))
    }

    /// Applies an authorized actor's decision and validated form submission to an active task.
    ///
    /// Enforces:
    /// - Definition `(id, version)` match
    /// - Task active status & assignee role/user authorization
    /// - Separation of Duties (`NotInitiator`, `NotActorOf`)
    /// - Form schema match + bidirectional state patching (`binding.write_to`)
    /// - Approval quorum counting (`AnyOne`, `AtLeast`, `Unanimous`)
    /// - Parallel fork/join barrier convergence & superseded timer/branch cancellation
    #[allow(clippy::too_many_arguments)]
    pub fn apply_task_submission(
        mut self,
        def: &ValidatedWorkflowDef,
        task_id: &TaskId,
        actor_id: &UserId,
        actor_roles: &[RoleName],
        outcome: TaskOutcome,
        submission: Option<&ParsedFormSubmission<Validated>>,
        now_unix: u64,
    ) -> Result<(WorkflowTransitionResult, Vec<WorkflowEffect>), WorkflowExecError> {
        verify_def_matches(&self.core, def)?;

        let task_idx = self
            .core
            .tasks
            .iter()
            .position(|t| &t.task_id == task_id)
            .ok_or_else(|| WorkflowExecError::TaskNotFound(task_id.clone()))?;

        let task_snapshot = self.core.tasks[task_idx].clone();
        if !task_snapshot.status.is_active() {
            return Err(WorkflowExecError::TaskNotActive {
                task_id: task_id.clone(),
                status: task_snapshot.status,
            });
        }

        verify_task_actor_authorized(&task_snapshot, actor_id, actor_roles)?;

        let node = def
            .node(&task_snapshot.step_id)
            .ok_or_else(|| WorkflowExecError::CorruptSnapshot(format!(
                "task step '{}' missing from definition",
                task_snapshot.step_id
            )))?;

        // Validate outcome, SoD, and expected form schema per node variant.
        let expected_form_id = match node {
            WorkflowNode::Approval {
                id,
                sod,
                form_schema_id,
                on_changes_requested,
                ..
            } => {
                verify_sod(&self.core, sod, actor_id)?;
                match outcome {
                    TaskOutcome::Approved | TaskOutcome::Rejected => {}
                    TaskOutcome::ChangesRequested => {
                        if on_changes_requested.is_none() {
                            return Err(WorkflowExecError::InvalidOutcome {
                                step_id: id.clone(),
                                outcome,
                                reason: "step does not define an on_changes_requested transition"
                                    .to_owned(),
                            });
                        }
                    }
                    _ => {
                        return Err(WorkflowExecError::InvalidOutcome {
                            step_id: id.clone(),
                            outcome,
                            reason: "approval step expects approved, rejected, or changes_requested"
                                .to_owned(),
                        });
                    }
                }
                Some(form_schema_id)
            }
            WorkflowNode::Acknowledgement {
                id,
                attestation_form_id,
                ..
            } => {
                if outcome != TaskOutcome::Acknowledged {
                    return Err(WorkflowExecError::InvalidOutcome {
                        step_id: id.clone(),
                        outcome,
                        reason: "acknowledgement step expects 'acknowledged' outcome".to_owned(),
                    });
                }
                attestation_form_id.as_ref()
            }
            WorkflowNode::HumanTask {
                id, form_schema_id, ..
            } => {
                if outcome != TaskOutcome::Completed {
                    return Err(WorkflowExecError::InvalidOutcome {
                        step_id: id.clone(),
                        outcome,
                        reason: "human task step expects 'completed' outcome".to_owned(),
                    });
                }
                Some(form_schema_id)
            }
            _ => {
                return Err(WorkflowExecError::CorruptSnapshot(format!(
                    "step '{}' is not a task node",
                    task_snapshot.step_id
                )));
            }
        };

        // Check form schema match and prepare updated state_json.
        let (new_state_json, submission_json_opt) = match (expected_form_id, submission) {
            (Some(exp_id), None) => {
                return Err(WorkflowExecError::MissingFormSubmission {
                    expected_schema: exp_id.clone(),
                });
            }
            (Some(exp_id), Some(sub)) => {
                if sub.schema_id() != exp_id {
                    return Err(WorkflowExecError::FormSchemaMismatch {
                        expected: Some(exp_id.clone()),
                        actual: sub.schema_id().clone(),
                    });
                }
                let schema = def.form_schema(exp_id).ok_or_else(|| {
                    WorkflowExecError::CorruptSnapshot(format!("missing form schema '{exp_id}'"))
                })?;
                let patched = schema
                    .apply_submission_to_state_json(&self.core.state_json, sub)
                    .map_err(WorkflowExecError::InvalidStateJson)?;
                (patched, Some(sub.to_json_str()))
            }
            (None, None) => (self.core.state_json.clone(), None),
            (None, Some(sub)) => {
                return Err(WorkflowExecError::FormSchemaMismatch {
                    expected: None,
                    actual: sub.schema_id().clone(),
                });
            }
        };

        // Handle Approval quorum tracking before mutating state.
        if let WorkflowNode::Approval { id, quorum, .. } = node {
            if outcome == TaskOutcome::Approved {
                let key = (task_snapshot.branch_id.clone(), id.clone());
                let existing = self.core.step_approvals.entry(key.clone()).or_default();
                if existing.contains(actor_id) {
                    return Err(WorkflowExecError::DuplicateQuorumActor {
                        step_id: id.clone(),
                        actor_id: actor_id.clone(),
                    });
                }
                existing.push(actor_id.clone());
                let approved_count = existing.len();
                let required = usize::from(quorum.required_count());

                self.core.state_json = new_state_json;
                self.core.record_step_actor(id, actor_id);
                self.core.version = self.core.version.saturating_add(1);
                self.core.updated_at_unix = now_unix;

                if approved_count < required {
                    // Partial quorum: keep task open for next distinct approver.
                    let task = &mut self.core.tasks[task_idx];
                    if task.claimed_by.as_ref() == Some(actor_id) {
                        task.claimed_by = None;
                        if task.status == TaskStatus::Claimed {
                            task.status = TaskStatus::Open;
                        }
                    }
                    task.version = task.version.saturating_add(1);
                    let updated_task = task.clone();
                    let effects = vec![
                        WorkflowEffect::UpdateTask(updated_task),
                        WorkflowEffect::EmitEvent {
                            event_kind: "approval_quorum_recorded".to_owned(),
                            step_id: id.as_str().to_owned(),
                            task_id: Some(task_id.clone()),
                            actor_id: actor_id.as_str().to_owned(),
                            payload_json: format!(
                                "{{\"approvals\":{approved_count},\"required\":{required}}}"
                            ),
                        },
                    ];
                    return Ok((WorkflowTransitionResult::RemainsActive(self), effects));
                }
            } else {
                self.core.state_json = new_state_json;
                self.core.record_step_actor(id, actor_id);
                self.core.version = self.core.version.saturating_add(1);
                self.core.updated_at_unix = now_unix;
            }
        } else {
            self.core.state_json = new_state_json;
            self.core.record_step_actor(&task_snapshot.step_id, actor_id);
            self.core.version = self.core.version.saturating_add(1);
            self.core.updated_at_unix = now_unix;
        }

        // Complete the task and cancel superseded timers.
        let mut effects = Vec::new();
        {
            let task = &mut self.core.tasks[task_idx];
            task.status = TaskStatus::Completed;
            task.completed_by = Some(actor_id.clone());
            task.outcome = Some(outcome);
            task.submission_json = submission_json_opt;
            task.completed_at_unix = Some(now_unix);
            task.version = task.version.saturating_add(1);
            effects.push(WorkflowEffect::UpdateTask(task.clone()));
        }
        self.core.cancel_task_timers(task_id, now_unix, &mut effects);
        effects.push(WorkflowEffect::EmitEvent {
            event_kind: "task_completed".to_owned(),
            step_id: task_snapshot.step_id.as_str().to_owned(),
            task_id: Some(task_id.clone()),
            actor_id: actor_id.as_str().to_owned(),
            payload_json: format!("{{\"outcome\":\"{}\"}}", outcome.as_str()),
        });

        let target_step = match node {
            WorkflowNode::Approval {
                on_approve,
                on_reject,
                on_changes_requested,
                ..
            } => match outcome {
                TaskOutcome::Approved => on_approve.clone(),
                TaskOutcome::Rejected => on_reject.clone(),
                TaskOutcome::ChangesRequested => on_changes_requested
                    .clone()
                    .expect("validated on_changes_requested"),
                _ => unreachable!(),
            },
            WorkflowNode::Acknowledgement { next, .. }
            | WorkflowNode::HumanTask { next, .. } => next.clone(),
            _ => unreachable!(),
        };

        let result = transition_branch_to_step(
            self.core,
            def,
            &task_snapshot.branch_id,
            &task_snapshot.step_id,
            target_step,
            now_unix,
            &mut effects,
        )?;

        Ok((result, effects))
    }

    /// Fires a due durable timer (`Reminder`, `Escalation`, `Expiration`, or `Delay`).
    pub fn fire_due_timer(
        mut self,
        def: &ValidatedWorkflowDef,
        timer_id: &TimerId,
        now_unix: u64,
    ) -> Result<(WorkflowTransitionResult, Vec<WorkflowEffect>), WorkflowExecError> {
        verify_def_matches(&self.core, def)?;

        let timer_idx = self
            .core
            .timers
            .iter()
            .position(|t| &t.timer_id == timer_id)
            .ok_or_else(|| WorkflowExecError::TimerNotFound(timer_id.clone()))?;

        let timer_snap = self.core.timers[timer_idx].clone();
        if !timer_snap.is_pending() {
            return Err(WorkflowExecError::TimerAlreadyResolved(timer_id.clone()));
        }
        if now_unix < timer_snap.fire_at_unix {
            return Err(WorkflowExecError::TimerNotDue {
                timer_id: timer_id.clone(),
                fire_at_unix: timer_snap.fire_at_unix,
                now_unix,
            });
        }

        self.core.timers[timer_idx].fired_at_unix = Some(now_unix);
        self.core.version = self.core.version.saturating_add(1);
        self.core.updated_at_unix = now_unix;

        let mut effects = Vec::new();

        match timer_snap.kind {
            TimerKind::Reminder => {
                let Some(ref tid) = timer_snap.task_id else {
                    return Ok((WorkflowTransitionResult::RemainsActive(self), effects));
                };
                let Some(task) = self.core.tasks.iter().find(|t| &t.task_id == tid) else {
                    return Ok((WorkflowTransitionResult::RemainsActive(self), effects));
                };
                if !task.status.is_active() {
                    return Ok((WorkflowTransitionResult::RemainsActive(self), effects));
                }
                let payload = format!(
                    "{{\"instance_id\":\"{}\",\"task_id\":\"{}\",\"step_id\":\"{}\"}}",
                    self.core.instance_id.as_str(),
                    tid.as_str(),
                    task.step_id.as_str()
                );
                effects.push(WorkflowEffect::EmitEvent {
                    event_kind: "task_reminder".to_owned(),
                    step_id: task.step_id.as_str().to_owned(),
                    task_id: Some(tid.clone()),
                    actor_id: "system".to_owned(),
                    payload_json: payload.clone(),
                });
                effects.push(WorkflowEffect::WriteOutbox {
                    topic: "portico.workflow.task_reminder".to_owned(),
                    payload_json: payload,
                });
                Ok((WorkflowTransitionResult::RemainsActive(self), effects))
            }
            TimerKind::Escalation => {
                let Some(ref tid) = timer_snap.task_id else {
                    return Ok((WorkflowTransitionResult::RemainsActive(self), effects));
                };
                let Some(task_idx) = self.core.tasks.iter().position(|t| &t.task_id == tid) else {
                    return Ok((WorkflowTransitionResult::RemainsActive(self), effects));
                };
                if !self.core.tasks[task_idx].status.is_active() {
                    return Ok((WorkflowTransitionResult::RemainsActive(self), effects));
                }
                let step_id = self.core.tasks[task_idx].step_id.clone();
                let tier_spec = def
                    .node(&step_id)
                    .and_then(WorkflowNode::sla)
                    .and_then(|sla| {
                        sla.escalations
                            .get(usize::from(timer_snap.tier.saturating_sub(1)))
                    })
                    .cloned();

                let Some(esc) = tier_spec else {
                    return Ok((WorkflowTransitionResult::RemainsActive(self), effects));
                };

                let (new_role, new_user) = esc.escalate_to.to_assignee_fields();
                let updated_task = {
                    let task = &mut self.core.tasks[task_idx];
                    task.status = TaskStatus::Escalated;
                    task.escalation_tier = timer_snap.tier;
                    task.assignee_role = new_role;
                    task.assignee_user = new_user;
                    task.claimed_by = None;
                    task.version = task.version.saturating_add(1);
                    task.clone()
                };

                let payload = format!(
                    "{{\"instance_id\":\"{}\",\"task_id\":\"{}\",\"tier\":{},\"message\":{}}}",
                    self.core.instance_id.as_str(),
                    tid.as_str(),
                    timer_snap.tier,
                    JsonValue::String(esc.notify_message).to_compact_string()
                );
                effects.push(WorkflowEffect::UpdateTask(updated_task));
                effects.push(WorkflowEffect::EmitEvent {
                    event_kind: "task_escalated".to_owned(),
                    step_id: step_id.as_str().to_owned(),
                    task_id: Some(tid.clone()),
                    actor_id: "system".to_owned(),
                    payload_json: payload.clone(),
                });
                effects.push(WorkflowEffect::WriteOutbox {
                    topic: "portico.workflow.task_escalated".to_owned(),
                    payload_json: payload,
                });
                Ok((WorkflowTransitionResult::RemainsActive(self), effects))
            }
            TimerKind::Expiration => {
                let Some(ref tid) = timer_snap.task_id else {
                    return Ok((WorkflowTransitionResult::RemainsActive(self), effects));
                };
                let Some(task_idx) = self.core.tasks.iter().position(|t| &t.task_id == tid) else {
                    return Ok((WorkflowTransitionResult::RemainsActive(self), effects));
                };
                if !self.core.tasks[task_idx].status.is_active() {
                    return Ok((WorkflowTransitionResult::RemainsActive(self), effects));
                }
                let task_snap = self.core.tasks[task_idx].clone();
                let Some(node) = def.node(&task_snap.step_id) else {
                    return Err(WorkflowExecError::CorruptSnapshot(format!(
                        "missing node '{}'",
                        task_snap.step_id
                    )));
                };
                let Some(sla) = node.sla() else {
                    return Ok((WorkflowTransitionResult::RemainsActive(self), effects));
                };

                match &sla.on_expire {
                    ExpirationAction::EscalateAndHold(target) => {
                        let (new_role, new_user) = target.to_assignee_fields();
                        let updated_task = {
                            let task = &mut self.core.tasks[task_idx];
                            task.status = TaskStatus::Escalated;
                            task.escalation_tier = task.escalation_tier.saturating_add(1);
                            task.assignee_role = new_role;
                            task.assignee_user = new_user;
                            task.claimed_by = None;
                            task.version = task.version.saturating_add(1);
                            task.clone()
                        };
                        let payload = format!(
                            "{{\"instance_id\":\"{}\",\"task_id\":\"{}\",\"action\":\"escalate_and_hold\"}}",
                            self.core.instance_id.as_str(),
                            tid.as_str()
                        );
                        effects.push(WorkflowEffect::UpdateTask(updated_task));
                        effects.push(WorkflowEffect::EmitEvent {
                            event_kind: "task_escalated_and_held".to_owned(),
                            step_id: task_snap.step_id.as_str().to_owned(),
                            task_id: Some(tid.clone()),
                            actor_id: "system".to_owned(),
                            payload_json: payload.clone(),
                        });
                        effects.push(WorkflowEffect::WriteOutbox {
                            topic: "portico.workflow.task_escalated".to_owned(),
                            payload_json: payload,
                        });
                        Ok((WorkflowTransitionResult::RemainsActive(self), effects))
                    }
                    ExpirationAction::AutoReject => {
                        {
                            let task = &mut self.core.tasks[task_idx];
                            task.status = TaskStatus::Expired;
                            task.outcome = Some(TaskOutcome::Rejected);
                            task.completed_at_unix = Some(now_unix);
                            task.version = task.version.saturating_add(1);
                            effects.push(WorkflowEffect::UpdateTask(task.clone()));
                        }
                        self.core.cancel_task_timers(tid, now_unix, &mut effects);
                        effects.push(WorkflowEffect::EmitEvent {
                            event_kind: "task_expired".to_owned(),
                            step_id: task_snap.step_id.as_str().to_owned(),
                            task_id: Some(tid.clone()),
                            actor_id: "system".to_owned(),
                            payload_json: "{\"action\":\"auto_reject\"}".to_owned(),
                        });

                        if let WorkflowNode::Approval { on_reject, .. } = node {
                            let res = transition_branch_to_step(
                                self.core,
                                def,
                                &task_snap.branch_id,
                                &task_snap.step_id,
                                on_reject.clone(),
                                now_unix,
                                &mut effects,
                            )?;
                            Ok((res, effects))
                        } else {
                            let terminated = finalize_instance(
                                self.core,
                                TerminalOutcome::Expired,
                                "task expired with auto_reject",
                                now_unix,
                                &mut effects,
                            );
                            Ok((WorkflowTransitionResult::Finished(terminated), effects))
                        }
                    }
                    ExpirationAction::AutoApprove => {
                        let auto_outcome = match node {
                            WorkflowNode::Approval { .. } => TaskOutcome::Approved,
                            WorkflowNode::Acknowledgement { .. } => TaskOutcome::Acknowledged,
                            _ => TaskOutcome::Completed,
                        };
                        {
                            let task = &mut self.core.tasks[task_idx];
                            task.status = TaskStatus::Expired;
                            task.outcome = Some(auto_outcome);
                            task.completed_at_unix = Some(now_unix);
                            task.version = task.version.saturating_add(1);
                            effects.push(WorkflowEffect::UpdateTask(task.clone()));
                        }
                        self.core.cancel_task_timers(tid, now_unix, &mut effects);
                        effects.push(WorkflowEffect::EmitEvent {
                            event_kind: "task_expired".to_owned(),
                            step_id: task_snap.step_id.as_str().to_owned(),
                            task_id: Some(tid.clone()),
                            actor_id: "system".to_owned(),
                            payload_json: "{\"action\":\"auto_approve\"}".to_owned(),
                        });

                        let next_step = match node {
                            WorkflowNode::Approval { on_approve, .. } => on_approve.clone(),
                            WorkflowNode::Acknowledgement { next, .. }
                            | WorkflowNode::HumanTask { next, .. } => next.clone(),
                            _ => unreachable!(),
                        };
                        let res = transition_branch_to_step(
                            self.core,
                            def,
                            &task_snap.branch_id,
                            &task_snap.step_id,
                            next_step,
                            now_unix,
                            &mut effects,
                        )?;
                        Ok((res, effects))
                    }
                    ExpirationAction::TransitionTo(target_step) => {
                        {
                            let task = &mut self.core.tasks[task_idx];
                            task.status = TaskStatus::Expired;
                            task.completed_at_unix = Some(now_unix);
                            task.version = task.version.saturating_add(1);
                            effects.push(WorkflowEffect::UpdateTask(task.clone()));
                        }
                        self.core.cancel_task_timers(tid, now_unix, &mut effects);
                        effects.push(WorkflowEffect::EmitEvent {
                            event_kind: "task_expired".to_owned(),
                            step_id: task_snap.step_id.as_str().to_owned(),
                            task_id: Some(tid.clone()),
                            actor_id: "system".to_owned(),
                            payload_json: format!(
                                "{{\"action\":\"transition_to\",\"target\":\"{}\"}}",
                                target_step.as_str()
                            ),
                        });
                        let res = transition_branch_to_step(
                            self.core,
                            def,
                            &task_snap.branch_id,
                            &task_snap.step_id,
                            target_step.clone(),
                            now_unix,
                            &mut effects,
                        )?;
                        Ok((res, effects))
                    }
                }
            }
            TimerKind::Delay => {
                let payload = JsonValue::parse(&timer_snap.payload_json)
                    .map_err(|e| WorkflowExecError::CorruptSnapshot(e.to_string()))?;
                let map = payload.as_object().ok_or_else(|| {
                    WorkflowExecError::CorruptSnapshot("delay payload must be JSON object".to_owned())
                })?;
                let step_id = map
                    .get("step_id")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| {
                        WorkflowExecError::CorruptSnapshot("delay payload missing step_id".to_owned())
                    })
                    .and_then(|s| {
                        StepId::parse(s)
                            .map_err(|e| WorkflowExecError::CorruptSnapshot(e.to_string()))
                    })?;
                let branch_id = map
                    .get("branch_id")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| {
                        WorkflowExecError::CorruptSnapshot(
                            "delay payload missing branch_id".to_owned(),
                        )
                    })
                    .and_then(|s| {
                        BranchId::parse(s)
                            .map_err(|e| WorkflowExecError::CorruptSnapshot(e.to_string()))
                    })?;

                let Some(WorkflowNode::Delay { next, .. }) = def.node(&step_id) else {
                    return Err(WorkflowExecError::CorruptSnapshot(format!(
                        "delay timer references non-Delay step '{step_id}'"
                    )));
                };

                effects.push(WorkflowEffect::EmitEvent {
                    event_kind: "delay_completed".to_owned(),
                    step_id: step_id.as_str().to_owned(),
                    task_id: None,
                    actor_id: "system".to_owned(),
                    payload_json: "{}".to_owned(),
                });

                let res = transition_branch_to_step(
                    self.core,
                    def,
                    &branch_id,
                    &step_id,
                    next.clone(),
                    now_unix,
                    &mut effects,
                )?;
                Ok((res, effects))
            }
        }
    }

    /// Cancels an active workflow, closing all open tasks and pending timers immediately.
    pub fn cancel(
        mut self,
        actor_id: &UserId,
        reason: impl Into<String>,
        now_unix: u64,
    ) -> (WorkflowInstance<Terminated>, Vec<WorkflowEffect>) {
        let reason_str = reason.into();
        let mut effects = Vec::new();
        self.core.version = self.core.version.saturating_add(1);
        self.core.updated_at_unix = now_unix;
        self.core.active_tokens.clear();
        self.core
            .cancel_all_open_tasks_and_timers(&reason_str, now_unix, &mut effects);
        self.core.status = WorkflowStatus::Cancelled;
        self.core.completed_at_unix = Some(now_unix);

        let payload = format!(
            "{{\"reason\":{}}}",
            JsonValue::String(reason_str).to_compact_string()
        );
        effects.push(WorkflowEffect::EmitEvent {
            event_kind: "workflow_cancelled".to_owned(),
            step_id: String::new(),
            task_id: None,
            actor_id: actor_id.as_str().to_owned(),
            payload_json: payload.clone(),
        });
        effects.push(WorkflowEffect::WriteOutbox {
            topic: "portico.workflow.terminated".to_owned(),
            payload_json: format!(
                "{{\"instance_id\":\"{}\",\"outcome\":\"cancelled\"}}",
                self.core.instance_id.as_str()
            ),
        });

        (
            WorkflowInstance {
                core: self.core,
                _state: PhantomData,
            },
            effects,
        )
    }

    /// Registers (or updates) a spawned child workflow linkage on this active parent instance.
    pub fn register_child_workflow(&mut self, link: ChildWorkflowLink) {
        if let Some(existing) = self
            .core
            .child_workflows
            .iter_mut()
            .find(|c| c.child_instance_id == link.child_instance_id)
        {
            *existing = link;
        } else {
            self.core.child_workflows.push(link);
        }
    }

    /// Notifies this active parent workflow that one of its spawned child workflows reached a
    /// terminal status (`Completed`, `Rejected`, `Cancelled`, or `Expired`).
    ///
    /// - Updates the matching [`ChildWorkflowLink::status`].
    /// - If `child_status` is `Rejected`, `Cancelled`, or `Expired`, transitions the parent to
    ///   `on_child_rejected`.
    /// - If `child_status` is `Completed`, merges optional `child_context_json` under
    ///   `children.<branch_id>` in parent `state_json`, and once the fork's [`JoinPolicy`]
    ///   (e.g. `WaitAll`) is satisfied across all spawned children, advances the parent to
    ///   `join_next` (which executes any subsequent `ServiceTask` or terminal step).
    pub fn notify_child_terminal(
        &mut self,
        def: &ValidatedWorkflowDef,
        child_instance_id: &WorkflowInstanceId,
        child_status: WorkflowStatus,
        child_context_json: Option<&str>,
        now_unix: u64,
    ) -> Result<WorkflowTransitionResult, WorkflowExecError> {
        let (result, _effects) = self.notify_child_terminal_with_effects(
            def,
            child_instance_id,
            child_status,
            child_context_json,
            now_unix,
        )?;
        Ok(result)
    }

    /// Same as [`Self::notify_child_terminal`], also returning all emitted [`WorkflowEffect`]s
    /// (e.g. `ExecuteServiceAction`, `EmitEvent`, `WriteOutbox`) for atomic persistence.
    pub fn notify_child_terminal_with_effects(
        &mut self,
        def: &ValidatedWorkflowDef,
        child_instance_id: &WorkflowInstanceId,
        child_status: WorkflowStatus,
        child_context_json: Option<&str>,
        now_unix: u64,
    ) -> Result<(WorkflowTransitionResult, Vec<WorkflowEffect>), WorkflowExecError> {
        verify_def_matches(&self.core, def)?;

        if child_status.terminal_outcome().is_none() {
            return Err(WorkflowExecError::InvalidInput(format!(
                "child_status '{}' must be a terminal workflow status",
                child_status.as_str()
            )));
        }

        let link_idx = self
            .core
            .child_workflows
            .iter()
            .position(|c| &c.child_instance_id == child_instance_id)
            .ok_or_else(|| WorkflowExecError::ChildWorkflowNotFound(child_instance_id.clone()))?;

        let branch_id = self.core.child_workflows[link_idx].branch_id.clone();

        // Find the active token waiting at a SubWorkflowFork that owns `branch_id`.
        let fork_info = self
            .core
            .active_tokens
            .iter()
            .find_map(|tok| {
                let WorkflowNode::SubWorkflowFork {
                    id,
                    branches,
                    join_policy,
                    join_next,
                    on_child_rejected,
                    ..
                } = def.node(&tok.step_id)?
                else {
                    return None;
                };
                if branches.iter().any(|b| b.branch_id == branch_id) {
                    let valid_branch_ids: BTreeSet<BranchId> =
                        branches.iter().map(|b| b.branch_id.clone()).collect();
                    Some((
                        tok.branch_id.clone(),
                        id.clone(),
                        *join_policy,
                        join_next.clone(),
                        on_child_rejected.clone(),
                        valid_branch_ids,
                    ))
                } else {
                    None
                }
            })
            .ok_or_else(|| {
                WorkflowExecError::CorruptSnapshot(format!(
                    "no active SubWorkflowFork token waiting for child branch '{branch_id}'"
                ))
            })?;

        let (
            parent_token_branch,
            fork_step_id,
            join_policy,
            join_next,
            on_child_rejected,
            fork_branch_ids,
        ) = fork_info;

        // Parse optional child context before mutating state so failures are atomic.
        let parsed_child_ctx = match child_context_json {
            Some(raw) if !raw.trim().is_empty() => Some(
                JsonValue::parse(raw)
                    .map_err(|e| WorkflowExecError::InvalidStateJson(e.to_string()))?,
            ),
            _ => None,
        };

        // Update matching child link status and metadata.
        self.core.child_workflows[link_idx].status = child_status;
        self.core.version = self.core.version.saturating_add(1);
        self.core.updated_at_unix = now_unix;

        let mut effects = Vec::new();

        match child_status {
            WorkflowStatus::Completed => {
                if let Some(child_val) = parsed_child_ctx {
                    let mut root = JsonValue::parse(&self.core.state_json)
                        .map_err(|e| WorkflowExecError::InvalidStateJson(e.to_string()))?;
                    let root_map = root.as_object_mut().ok_or_else(|| {
                        WorkflowExecError::InvalidStateJson(
                            "parent workflow state_json must be a JSON object".to_owned(),
                        )
                    })?;
                    let children_entry = root_map
                        .entry("children".to_owned())
                        .or_insert_with(|| JsonValue::Object(BTreeMap::new()));
                    if !matches!(children_entry, JsonValue::Object(_)) {
                        *children_entry = JsonValue::Object(BTreeMap::new());
                    }
                    if let Some(children_map) = children_entry.as_object_mut() {
                        children_map.insert(branch_id.as_str().to_owned(), child_val);
                    }
                    self.core.state_json = root.to_compact_string();
                }

                effects.push(WorkflowEffect::EmitEvent {
                    event_kind: "child_workflow_completed".to_owned(),
                    step_id: fork_step_id.as_str().to_owned(),
                    task_id: None,
                    actor_id: "system".to_owned(),
                    payload_json: format!(
                        "{{\"branch_id\":\"{}\",\"child_instance_id\":\"{}\"}}",
                        branch_id.as_str(),
                        child_instance_id.as_str()
                    ),
                });

                let fork_links: Vec<&ChildWorkflowLink> = self
                    .core
                    .child_workflows
                    .iter()
                    .filter(|c| fork_branch_ids.contains(&c.branch_id))
                    .collect();
                let expected_total = self
                    .core
                    .fork_joins
                    .get(&fork_step_id)
                    .map_or(fork_links.len(), |fj| fj.total_branches.max(fork_links.len()));
                let all_fork_links_completed =
                    !fork_links.is_empty() && fork_links.iter().all(|c| c.status == WorkflowStatus::Completed);

                let join_state = self
                    .core
                    .fork_joins
                    .entry(fork_step_id.clone())
                    .or_insert_with(|| ForkJoinState {
                        completed_branches: Vec::new(),
                        total_branches: expected_total,
                        joined: false,
                    });
                if !join_state.completed_branches.contains(&branch_id) {
                    join_state.completed_branches.push(branch_id);
                }
                let completed_count = join_state.completed_branches.len();
                let satisfied = match join_policy {
                    JoinPolicy::WaitAll => {
                        completed_count >= expected_total && all_fork_links_completed
                    }
                    JoinPolicy::FirstCompleted => completed_count >= 1,
                    JoinPolicy::Quorum(q) => completed_count >= usize::from(q.get()),
                };

                if !satisfied || join_state.joined {
                    self.core.status = WorkflowStatus::Waiting;
                    return Ok((WorkflowTransitionResult::RemainsActive(self.clone()), effects));
                }

                join_state.joined = true;
                effects.push(WorkflowEffect::EmitEvent {
                    event_kind: "sub_workflow_join_completed".to_owned(),
                    step_id: fork_step_id.as_str().to_owned(),
                    task_id: None,
                    actor_id: "system".to_owned(),
                    payload_json: format!(
                        "{{\"join_next\":\"{}\",\"completed_branches\":{completed_count}}}",
                        join_next.as_str()
                    ),
                });

                let next_res = transition_branch_to_step(
                    self.core.clone(),
                    def,
                    &parent_token_branch,
                    &fork_step_id,
                    join_next,
                    now_unix,
                    &mut effects,
                )?;
                sync_core_from_transition(&mut self.core, &next_res);
                Ok((next_res, effects))
            }
            WorkflowStatus::Rejected | WorkflowStatus::Cancelled | WorkflowStatus::Expired => {
                effects.push(WorkflowEffect::EmitEvent {
                    event_kind: "child_workflow_rejected".to_owned(),
                    step_id: fork_step_id.as_str().to_owned(),
                    task_id: None,
                    actor_id: "system".to_owned(),
                    payload_json: format!(
                        "{{\"branch_id\":\"{}\",\"child_instance_id\":\"{}\",\"status\":\"{}\"}}",
                        branch_id.as_str(),
                        child_instance_id.as_str(),
                        child_status.as_str()
                    ),
                });

                if let Some(join_state) = self.core.fork_joins.get_mut(&fork_step_id) {
                    if join_state.joined {
                        return Ok((WorkflowTransitionResult::RemainsActive(self.clone()), effects));
                    }
                    join_state.joined = true;
                }

                let next_res = transition_branch_to_step(
                    self.core.clone(),
                    def,
                    &parent_token_branch,
                    &fork_step_id,
                    on_child_rejected,
                    now_unix,
                    &mut effects,
                )?;
                sync_core_from_transition(&mut self.core, &next_res);
                Ok((next_res, effects))
            }
            WorkflowStatus::Pending | WorkflowStatus::Running | WorkflowStatus::Waiting => {
                unreachable!("terminal_outcome was already verified")
            }
        }
    }
}

fn sync_core_from_transition(core: &mut WorkflowInstanceCore, res: &WorkflowTransitionResult) {
    match res {
        WorkflowTransitionResult::RemainsActive(active) => {
            *core = active.core.clone();
        }
        WorkflowTransitionResult::Finished(terminated) => {
            *core = terminated.core.clone();
        }
    }
}

// ---------------------------------------------------------------------------
// Internal Execution Engine Helpers
// ---------------------------------------------------------------------------

fn verify_def_matches(
    core: &WorkflowInstanceCore,
    def: &ValidatedWorkflowDef,
) -> Result<(), WorkflowExecError> {
    if &core.def_id == def.id() && core.def_version == def.version() {
        Ok(())
    } else {
        Err(WorkflowExecError::DefinitionMismatch {
            expected_id: core.def_id.clone(),
            expected_version: core.def_version,
        })
    }
}

fn verify_task_actor_authorized(
    task: &TaskRecord,
    actor_id: &UserId,
    actor_roles: &[RoleName],
) -> Result<(), WorkflowExecError> {
    if let Some(ref target_user) = task.assignee_user {
        if actor_id == target_user {
            return Ok(());
        }
        return Err(WorkflowExecError::UnauthorizedActor {
            task_id: task.task_id.clone(),
            actor_id: actor_id.clone(),
            reason: format!("task is assigned specifically to user '{target_user}'"),
        });
    }
    if let Some(ref target_role) = task.assignee_role {
        if actor_roles.iter().any(|r| r == target_role) {
            return Ok(());
        }
        return Err(WorkflowExecError::UnauthorizedActor {
            task_id: task.task_id.clone(),
            actor_id: actor_id.clone(),
            reason: format!("actor lacks required role '{target_role}'"),
        });
    }
    Ok(())
}

fn verify_sod(
    core: &WorkflowInstanceCore,
    policy: &SodPolicy,
    actor_id: &UserId,
) -> Result<(), WorkflowExecError> {
    match policy {
        SodPolicy::None => Ok(()),
        SodPolicy::NotInitiator => {
            if actor_id == &core.initiator_id {
                Err(WorkflowExecError::SodViolation {
                    policy: SodPolicy::NotInitiator,
                    actor_id: actor_id.clone(),
                    reason: "workflow initiator cannot approve their own request".to_owned(),
                })
            } else {
                Ok(())
            }
        }
        SodPolicy::NotActorOf(prior_step) => {
            if core
                .step_actors
                .get(prior_step)
                .is_some_and(|actors| actors.contains(actor_id))
            {
                Err(WorkflowExecError::SodViolation {
                    policy: SodPolicy::NotActorOf(prior_step.clone()),
                    actor_id: actor_id.clone(),
                    reason: format!("actor already completed prior step '{prior_step}'"),
                })
            } else {
                Ok(())
            }
        }
    }
}

fn transition_branch_to_step(
    mut core: WorkflowInstanceCore,
    def: &ValidatedWorkflowDef,
    branch_id: &BranchId,
    from_step: &StepId,
    target_step: StepId,
    now_unix: u64,
    effects: &mut Vec<WorkflowEffect>,
) -> Result<WorkflowTransitionResult, WorkflowExecError> {
    let token_idx = core
        .active_tokens
        .iter()
        .position(|t| &t.branch_id == branch_id && &t.step_id == from_step)
        .ok_or_else(|| {
            WorkflowExecError::CorruptSnapshot(format!(
                "missing active token for branch '{branch_id}' at step '{from_step}'"
            ))
        })?;
    let mut token = core.active_tokens.remove(token_idx);

    // Check if this token belongs to an active ParallelFork and has reached join_next.
    if let Some(ref fork_id) = token.fork_id.clone() {
        if let Some(WorkflowNode::ParallelFork {
            branches,
            join_policy,
            join_next,
            ..
        }) = def.node(fork_id)
        {
            if &target_step == join_next {
                let join_state = core
                    .fork_joins
                    .entry(fork_id.clone())
                    .or_insert_with(|| ForkJoinState {
                        completed_branches: Vec::new(),
                        total_branches: branches.len(),
                        joined: false,
                    });
                if !join_state.completed_branches.contains(&token.branch_id) {
                    join_state.completed_branches.push(token.branch_id.clone());
                }
                let completed = join_state.completed_branches.len();
                let satisfied = match join_policy {
                    JoinPolicy::WaitAll => completed >= join_state.total_branches,
                    JoinPolicy::FirstCompleted => completed >= 1,
                    JoinPolicy::Quorum(q) => completed >= usize::from(q.get()),
                };

                if !satisfied {
                    core.status = WorkflowStatus::Waiting;
                    return Ok(WorkflowTransitionResult::RemainsActive(WorkflowInstance {
                        core,
                        _state: PhantomData,
                    }));
                }

                if !join_state.joined {
                    join_state.joined = true;
                    // Cancel remaining sibling branch tokens & tasks.
                    let sibling_branches: Vec<BranchId> = core
                        .active_tokens
                        .iter()
                        .filter(|t| t.fork_id.as_ref() == Some(fork_id))
                        .map(|t| t.branch_id.clone())
                        .collect();
                    core.active_tokens
                        .retain(|t| t.fork_id.as_ref() != Some(fork_id));
                    for sib in sibling_branches {
                        core.cancel_branch_tasks(
                            fork_id,
                            &sib,
                            "parallel join barrier satisfied",
                            now_unix,
                            effects,
                        );
                    }

                    effects.push(WorkflowEffect::EmitEvent {
                        event_kind: "parallel_join_completed".to_owned(),
                        step_id: fork_id.as_str().to_owned(),
                        task_id: None,
                        actor_id: "system".to_owned(),
                        payload_json: format!(
                            "{{\"join_next\":\"{}\",\"completed_branches\":{completed}}}",
                            join_next.as_str()
                        ),
                    });

                    let converged = ActiveToken {
                        branch_id: BranchId::main(),
                        step_id: join_next.clone(),
                        fork_id: None,
                    };
                    core.active_tokens.push(converged.clone());
                    return advance_from_token(core, def, converged, now_unix, effects);
                }

                core.status = WorkflowStatus::Waiting;
                return Ok(WorkflowTransitionResult::RemainsActive(WorkflowInstance {
                    core,
                    _state: PhantomData,
                }));
            }
        }
    }

    token.step_id = target_step;
    core.active_tokens.push(token.clone());
    advance_from_token(core, def, token, now_unix, effects)
}

fn advance_from_token(
    mut core: WorkflowInstanceCore,
    def: &ValidatedWorkflowDef,
    initial_token: ActiveToken,
    now_unix: u64,
    effects: &mut Vec<WorkflowEffect>,
) -> Result<WorkflowTransitionResult, WorkflowExecError> {
    let mut queue = vec![initial_token];
    let mut hops = 0usize;

    while let Some(token) = queue.pop() {
        hops += 1;
        if hops > MAX_AUTO_TRANSITIONS {
            return Err(WorkflowExecError::MaxTransitionsExceeded);
        }

        let node = def.node(&token.step_id).ok_or_else(|| {
            WorkflowExecError::CorruptSnapshot(format!(
                "missing node '{}' in validated definition",
                token.step_id
            ))
        })?;

        match node {
            WorkflowNode::Approval {
                id,
                title,
                assignee,
                form_schema_id,
                sla,
                ..
            } => {
                let (role, user) = assignee.to_assignee_fields();
                let task = create_wait_task(
                    &mut core,
                    id,
                    &token.branch_id,
                    TaskKind::Approval,
                    title,
                    role,
                    user,
                    Some(form_schema_id.clone()),
                    sla.as_ref(),
                    now_unix,
                    effects,
                );
                core.tasks.push(task);
            }
            WorkflowNode::Acknowledgement {
                id,
                title,
                recipients,
                attestation_form_id,
                sla,
                ..
            } => {
                let (role, user) = recipients.to_assignee_fields();
                let task = create_wait_task(
                    &mut core,
                    id,
                    &token.branch_id,
                    TaskKind::Acknowledgement,
                    title,
                    role,
                    user,
                    attestation_form_id.clone(),
                    sla.as_ref(),
                    now_unix,
                    effects,
                );
                core.tasks.push(task);
            }
            WorkflowNode::HumanTask {
                id,
                title,
                assignee,
                form_schema_id,
                sla,
                ..
            } => {
                let (role, user) = assignee.to_assignee_fields();
                let task = create_wait_task(
                    &mut core,
                    id,
                    &token.branch_id,
                    TaskKind::HumanTask,
                    title,
                    role,
                    user,
                    Some(form_schema_id.clone()),
                    sla.as_ref(),
                    now_unix,
                    effects,
                );
                core.tasks.push(task);
            }
            WorkflowNode::ServiceTask {
                id,
                title,
                action,
                on_success,
                ..
            } => {
                effects.push(WorkflowEffect::ExecuteServiceAction {
                    step_id: id.clone(),
                    title: title.clone(),
                    action: action.clone(),
                });
                if let ServiceActionSpec::EmitOutboxEvent { topic } = action {
                    effects.push(WorkflowEffect::WriteOutbox {
                        topic: topic.clone(),
                        payload_json: core.state_json.clone(),
                    });
                }
                effects.push(WorkflowEffect::EmitEvent {
                    event_kind: "service_task_executed".to_owned(),
                    step_id: id.as_str().to_owned(),
                    task_id: None,
                    actor_id: "system".to_owned(),
                    payload_json: "{}".to_owned(),
                });

                // Move this token forward to `on_success`.
                let next_token = move_token_in_place(&mut core, &token, on_success.clone());
                if let Some(res) = handle_fork_arrival_if_needed(
                    &mut core,
                    def,
                    &next_token,
                    now_unix,
                    effects,
                    &mut queue,
                ) {
                    return Ok(res);
                }
            }
            WorkflowNode::ExclusiveBranch {
                id,
                branches,
                default_next,
            } => {
                let chosen = branches
                    .iter()
                    .find(|b| b.condition.evaluate(&core.state_json))
                    .map_or_else(|| default_next.clone(), |b| b.target.clone());
                effects.push(WorkflowEffect::EmitEvent {
                    event_kind: "exclusive_branch_evaluated".to_owned(),
                    step_id: id.as_str().to_owned(),
                    task_id: None,
                    actor_id: "system".to_owned(),
                    payload_json: format!("{{\"target\":\"{}\"}}", chosen.as_str()),
                });
                let next_token = move_token_in_place(&mut core, &token, chosen);
                if let Some(res) = handle_fork_arrival_if_needed(
                    &mut core,
                    def,
                    &next_token,
                    now_unix,
                    effects,
                    &mut queue,
                ) {
                    return Ok(res);
                }
            }
            WorkflowNode::ParallelFork { id, branches, .. } => {
                // Remove parent token and spawn one token per parallel branch.
                core.active_tokens
                    .retain(|t| !(t.branch_id == token.branch_id && t.step_id == token.step_id));
                core.fork_joins.insert(
                    id.clone(),
                    ForkJoinState {
                        completed_branches: Vec::new(),
                        total_branches: branches.len(),
                        joined: false,
                    },
                );
                effects.push(WorkflowEffect::EmitEvent {
                    event_kind: "parallel_fork_started".to_owned(),
                    step_id: id.as_str().to_owned(),
                    task_id: None,
                    actor_id: "system".to_owned(),
                    payload_json: format!("{{\"branches\":{}}}", branches.len()),
                });
                // Push in reverse onto stack so declaration order is executed first.
                for branch in branches.iter().rev() {
                    let child = ActiveToken {
                        branch_id: branch.branch_id.clone(),
                        step_id: branch.entry_step.clone(),
                        fork_id: Some(id.clone()),
                    };
                    core.active_tokens.push(child.clone());
                    queue.push(child);
                }
            }
            WorkflowNode::SubWorkflowFork {
                id,
                branches,
                join_next,
                ..
            } => {
                let active_branches: Vec<SubWorkflowBranch> = branches
                    .iter()
                    .filter(|b| {
                        b.condition
                            .as_ref()
                            .is_none_or(|cond| cond.evaluate(&core.state_json))
                    })
                    .cloned()
                    .collect();

                if active_branches.is_empty() {
                    effects.push(WorkflowEffect::EmitEvent {
                        event_kind: "sub_workflow_fork_skipped".to_owned(),
                        step_id: id.as_str().to_owned(),
                        task_id: None,
                        actor_id: "system".to_owned(),
                        payload_json: format!(
                            "{{\"matched_branches\":0,\"join_next\":\"{}\"}}",
                            join_next.as_str()
                        ),
                    });
                    let next_token = move_token_in_place(&mut core, &token, join_next.clone());
                    if let Some(res) = handle_fork_arrival_if_needed(
                        &mut core,
                        def,
                        &next_token,
                        now_unix,
                        effects,
                        &mut queue,
                    ) {
                        return Ok(res);
                    }
                } else {
                    core.fork_joins.insert(
                        id.clone(),
                        ForkJoinState {
                            completed_branches: Vec::new(),
                            total_branches: active_branches.len(),
                            joined: false,
                        },
                    );
                    effects.push(WorkflowEffect::EmitEvent {
                        event_kind: "sub_workflow_fork_started".to_owned(),
                        step_id: id.as_str().to_owned(),
                        task_id: None,
                        actor_id: "system".to_owned(),
                        payload_json: format!("{{\"branches\":{}}}", active_branches.len()),
                    });
                    effects.push(WorkflowEffect::SpawnSubWorkflows {
                        parent_instance_id: core.instance_id.clone(),
                        step_id: id.clone(),
                        branches: active_branches,
                    });
                }
            }
            WorkflowNode::Delay {
                id, duration_secs, ..
            } => {
                let timer_id = core.next_timer_id();
                let timer = ScheduledTimer {
                    timer_id,
                    task_id: None,
                    kind: TimerKind::Delay,
                    tier: 0,
                    fire_at_unix: now_unix.saturating_add(duration_secs.get()),
                    payload_json: format!(
                        "{{\"step_id\":\"{}\",\"branch_id\":\"{}\"}}",
                        id.as_str(),
                        token.branch_id.as_str()
                    ),
                    fired_at_unix: None,
                    cancelled_at_unix: None,
                };
                effects.push(WorkflowEffect::ScheduleTimer(timer.clone()));
                core.timers.push(timer);
            }
            WorkflowNode::Terminal { outcome, .. } => {
                let terminated = finalize_instance(
                    core,
                    *outcome,
                    "workflow reached terminal step",
                    now_unix,
                    effects,
                );
                return Ok(WorkflowTransitionResult::Finished(terminated));
            }
        }
    }

    core.status = WorkflowStatus::Waiting;
    Ok(WorkflowTransitionResult::RemainsActive(WorkflowInstance {
        core,
        _state: PhantomData,
    }))
}

fn move_token_in_place(
    core: &mut WorkflowInstanceCore,
    prev: &ActiveToken,
    next_step: StepId,
) -> ActiveToken {
    if let Some(tok) = core
        .active_tokens
        .iter_mut()
        .find(|t| t.branch_id == prev.branch_id && t.step_id == prev.step_id)
    {
        tok.step_id = next_step;
        tok.clone()
    } else {
        let next = ActiveToken {
            branch_id: prev.branch_id.clone(),
            step_id: next_step,
            fork_id: prev.fork_id.clone(),
        };
        core.active_tokens.push(next.clone());
        next
    }
}

fn handle_fork_arrival_if_needed(
    core: &mut WorkflowInstanceCore,
    def: &ValidatedWorkflowDef,
    token: &ActiveToken,
    now_unix: u64,
    effects: &mut Vec<WorkflowEffect>,
    queue: &mut Vec<ActiveToken>,
) -> Option<WorkflowTransitionResult> {
    if let Some(ref fork_id) = token.fork_id {
        if let Some(WorkflowNode::ParallelFork {
            branches,
            join_policy,
            join_next,
            ..
        }) = def.node(fork_id)
        {
            if &token.step_id == join_next {
                core.active_tokens
                    .retain(|t| !(t.branch_id == token.branch_id && t.step_id == token.step_id));
                let join_state = core
                    .fork_joins
                    .entry(fork_id.clone())
                    .or_insert_with(|| ForkJoinState {
                        completed_branches: Vec::new(),
                        total_branches: branches.len(),
                        joined: false,
                    });
                if !join_state.completed_branches.contains(&token.branch_id) {
                    join_state.completed_branches.push(token.branch_id.clone());
                }
                let completed = join_state.completed_branches.len();
                let satisfied = match join_policy {
                    JoinPolicy::WaitAll => completed >= join_state.total_branches,
                    JoinPolicy::FirstCompleted => completed >= 1,
                    JoinPolicy::Quorum(q) => completed >= usize::from(q.get()),
                };
                if satisfied && !join_state.joined {
                    join_state.joined = true;
                    let sibling_branches: Vec<BranchId> = core
                        .active_tokens
                        .iter()
                        .filter(|t| t.fork_id.as_ref() == Some(fork_id))
                        .map(|t| t.branch_id.clone())
                        .collect();
                    core.active_tokens
                        .retain(|t| t.fork_id.as_ref() != Some(fork_id));
                    for sib in sibling_branches {
                        core.cancel_branch_tasks(
                            fork_id,
                            &sib,
                            "parallel join barrier satisfied",
                            now_unix,
                            effects,
                        );
                    }
                    let converged = ActiveToken {
                        branch_id: BranchId::main(),
                        step_id: join_next.clone(),
                        fork_id: None,
                    };
                    core.active_tokens.push(converged.clone());
                    queue.push(converged);
                }
                return None;
            }
        }
    }
    queue.push(token.clone());
    None
}

#[allow(clippy::too_many_arguments)]
fn create_wait_task(
    core: &mut WorkflowInstanceCore,
    step_id: &StepId,
    branch_id: &BranchId,
    kind: TaskKind,
    title: &str,
    assignee_role: Option<RoleName>,
    assignee_user: Option<UserId>,
    form_schema_id: Option<FormSchemaId>,
    sla: Option<&SlaPolicy>,
    now_unix: u64,
    effects: &mut Vec<WorkflowEffect>,
) -> TaskRecord {
    let task_id = core.next_task_id();
    let due_at_unix = sla.and_then(|s| {
        s.expire_after_secs
            .or_else(|| s.escalations.first().map(|e| e.after_secs))
            .or(s.reminder_after_secs)
            .map(|secs| now_unix.saturating_add(secs.get()))
    });

    let task = TaskRecord {
        task_id: task_id.clone(),
        instance_id: core.instance_id.clone(),
        tenant_id: core.tenant_id.clone(),
        step_id: step_id.clone(),
        branch_id: branch_id.clone(),
        kind,
        title: title.to_owned(),
        assignee_role,
        assignee_user,
        domain_scope: core.domain_scope.clone(),
        status: TaskStatus::Open,
        escalation_tier: 0,
        form_schema_id,
        due_at_unix,
        claimed_by: None,
        completed_by: None,
        outcome: None,
        submission_json: None,
        version: 1,
        created_at_unix: now_unix,
        completed_at_unix: None,
    };

    effects.push(WorkflowEffect::CreateTask(task.clone()));
    effects.push(WorkflowEffect::EmitEvent {
        event_kind: "task_created".to_owned(),
        step_id: step_id.as_str().to_owned(),
        task_id: Some(task_id.clone()),
        actor_id: "system".to_owned(),
        payload_json: format!("{{\"kind\":\"{}\"}}", kind.as_str()),
    });

    if let Some(sla_policy) = sla {
        schedule_sla_timers(core, &task_id, step_id, sla_policy, now_unix, effects);
    }

    task
}

fn schedule_sla_timers(
    core: &mut WorkflowInstanceCore,
    task_id: &TaskId,
    step_id: &StepId,
    sla: &SlaPolicy,
    now_unix: u64,
    effects: &mut Vec<WorkflowEffect>,
) {
    if let Some(rem) = sla.reminder_after_secs {
        let timer = ScheduledTimer {
            timer_id: core.next_timer_id(),
            task_id: Some(task_id.clone()),
            kind: TimerKind::Reminder,
            tier: 0,
            fire_at_unix: now_unix.saturating_add(rem.get()),
            payload_json: format!("{{\"step_id\":\"{}\"}}", step_id.as_str()),
            fired_at_unix: None,
            cancelled_at_unix: None,
        };
        effects.push(WorkflowEffect::ScheduleTimer(timer.clone()));
        core.timers.push(timer);
    }

    for (idx, esc) in sla.escalations.iter().enumerate() {
        let escalation_level = u16::try_from(idx + 1).unwrap_or(u16::MAX);
        let timer = ScheduledTimer {
            timer_id: core.next_timer_id(),
            task_id: Some(task_id.clone()),
            kind: TimerKind::Escalation,
            tier: escalation_level,
            fire_at_unix: now_unix.saturating_add(esc.after_secs.get()),
            payload_json: format!(
                "{{\"step_id\":\"{}\",\"tier\":{escalation_level}}}",
                step_id.as_str()
            ),
            fired_at_unix: None,
            cancelled_at_unix: None,
        };
        effects.push(WorkflowEffect::ScheduleTimer(timer.clone()));
        core.timers.push(timer);
    }

    if let Some(exp) = sla.expire_after_secs {
        let timer = ScheduledTimer {
            timer_id: core.next_timer_id(),
            task_id: Some(task_id.clone()),
            kind: TimerKind::Expiration,
            tier: 0,
            fire_at_unix: now_unix.saturating_add(exp.get()),
            payload_json: format!("{{\"step_id\":\"{}\"}}", step_id.as_str()),
            fired_at_unix: None,
            cancelled_at_unix: None,
        };
        effects.push(WorkflowEffect::ScheduleTimer(timer.clone()));
        core.timers.push(timer);
    }
}

fn finalize_instance(
    mut core: WorkflowInstanceCore,
    outcome: TerminalOutcome,
    reason: &str,
    now_unix: u64,
    effects: &mut Vec<WorkflowEffect>,
) -> WorkflowInstance<Terminated> {
    core.active_tokens.clear();
    core.cancel_all_open_tasks_and_timers(reason, now_unix, effects);
    core.status = WorkflowStatus::from_terminal(outcome);
    core.completed_at_unix = Some(now_unix);
    core.updated_at_unix = now_unix;

    let payload = format!(
        "{{\"instance_id\":\"{}\",\"outcome\":\"{}\"}}",
        core.instance_id.as_str(),
        outcome.as_str()
    );
    effects.push(WorkflowEffect::EmitEvent {
        event_kind: "workflow_terminated".to_owned(),
        step_id: String::new(),
        task_id: None,
        actor_id: "system".to_owned(),
        payload_json: payload.clone(),
    });
    effects.push(WorkflowEffect::WriteOutbox {
        topic: "portico.workflow.terminated".to_owned(),
        payload_json: payload,
    });

    WorkflowInstance {
        core,
        _state: PhantomData,
    }
}

// ---------------------------------------------------------------------------
// 4. Zero-Dep JSON Serialization & Parsing for Workflow Definitions
// ---------------------------------------------------------------------------

fn parse_forms_json(forms_json: &str) -> Result<BTreeMap<FormSchemaId, FormSchema>, WorkflowDefError> {
    if forms_json.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    let val =
        JsonValue::parse(forms_json).map_err(|e| WorkflowDefError::JsonSyntax(e.to_string()))?;
    let mut map = BTreeMap::new();
    match val {
        JsonValue::Object(entries) => {
            for (k, v) in entries {
                let schema = FormSchema::from_json_value(&v).map_err(|e| {
                    WorkflowDefError::InvalidFormat {
                        path: format!("form_schemas.{k}"),
                        message: e.to_string(),
                    }
                })?;
                map.insert(schema.id.clone(), schema);
            }
        }
        JsonValue::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let schema = FormSchema::from_json_value(item).map_err(|e| {
                    WorkflowDefError::InvalidFormat {
                        path: format!("form_schemas[{idx}]"),
                        message: e.to_string(),
                    }
                })?;
                map.insert(schema.id.clone(), schema);
            }
        }
        _ => {
            return Err(WorkflowDefError::InvalidFormat {
                path: "form_schemas".to_owned(),
                message: "expected JSON object or array of form schemas".to_owned(),
            });
        }
    }
    Ok(map)
}

fn parse_raw_workflow_def(val: &JsonValue) -> Result<RawWorkflowDef, WorkflowDefError> {
    let m = val.as_object().ok_or_else(|| WorkflowDefError::InvalidFormat {
        path: "$".to_owned(),
        message: "expected JSON object".to_owned(),
    })?;

    let id = parse_id::<WorkflowDefId>(req_str(m, "id", "id")?, "id")?;
    let version_u64 = req_u64(m, "version", "version")?;
    let version_u32 = u32::try_from(version_u64).map_err(|_| WorkflowDefError::InvalidFormat {
        path: "version".to_owned(),
        message: "version out of u32 range".to_owned(),
    })?;
    let version = WorkflowVersion::try_new(version_u32).map_err(|e| {
        WorkflowDefError::InvalidFormat {
            path: "version".to_owned(),
            message: e.to_string(),
        }
    })?;
    let owner_slice = parse_id::<SliceId>(req_str(m, "owner_slice", "owner_slice")?, "owner_slice")?;
    let title = req_str(m, "title", "title")?.to_owned();
    let description = opt_str(m, "description", "description")?
        .unwrap_or("")
        .to_owned();
    let entry_step = parse_id::<StepId>(req_str(m, "entry_step", "entry_step")?, "entry_step")?;
    let start_form_schema_id = match opt_str(m, "start_form_schema_id", "start_form_schema_id")? {
        Some(s) => Some(parse_id::<FormSchemaId>(s, "start_form_schema_id")?),
        None => None,
    };

    let nodes_arr = m
        .get("nodes")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| WorkflowDefError::InvalidFormat {
            path: "nodes".to_owned(),
            message: "missing required 'nodes' array".to_owned(),
        })?;
    let nodes = nodes_arr
        .iter()
        .enumerate()
        .map(|(idx, item)| parse_node(item, &format!("nodes[{idx}]")))
        .collect::<Result<Vec<_>, _>>()?;

    Ok(RawWorkflowDef {
        id,
        version,
        owner_slice,
        title,
        description,
        entry_step,
        start_form_schema_id,
        nodes,
    })
}

fn node_to_json(node: &WorkflowNode) -> JsonValue {
    let mut obj = BTreeMap::new();
    match node {
        WorkflowNode::Approval {
            id,
            title,
            assignee,
            quorum,
            sod,
            form_schema_id,
            sla,
            on_approve,
            on_reject,
            on_changes_requested,
        } => {
            obj.insert("kind".to_owned(), JsonValue::String("approval".to_owned()));
            obj.insert("id".to_owned(), JsonValue::String(id.as_str().to_owned()));
            obj.insert("title".to_owned(), JsonValue::String(title.clone()));
            obj.insert("assignee".to_owned(), assignee_to_json(assignee));
            obj.insert("quorum".to_owned(), quorum_to_json(*quorum));
            obj.insert("sod".to_owned(), sod_to_json(sod));
            obj.insert(
                "form_schema_id".to_owned(),
                JsonValue::String(form_schema_id.as_str().to_owned()),
            );
            if let Some(s) = sla {
                obj.insert("sla".to_owned(), sla_to_json(s));
            }
            obj.insert(
                "on_approve".to_owned(),
                JsonValue::String(on_approve.as_str().to_owned()),
            );
            obj.insert(
                "on_reject".to_owned(),
                JsonValue::String(on_reject.as_str().to_owned()),
            );
            if let Some(ocr) = on_changes_requested {
                obj.insert(
                    "on_changes_requested".to_owned(),
                    JsonValue::String(ocr.as_str().to_owned()),
                );
            }
        }
        WorkflowNode::Acknowledgement {
            id,
            title,
            recipients,
            attestation_form_id,
            sla,
            next,
        } => {
            obj.insert(
                "kind".to_owned(),
                JsonValue::String("acknowledgement".to_owned()),
            );
            obj.insert("id".to_owned(), JsonValue::String(id.as_str().to_owned()));
            obj.insert("title".to_owned(), JsonValue::String(title.clone()));
            obj.insert("recipients".to_owned(), recipient_to_json(recipients));
            if let Some(fid) = attestation_form_id {
                obj.insert(
                    "attestation_form_id".to_owned(),
                    JsonValue::String(fid.as_str().to_owned()),
                );
            }
            if let Some(s) = sla {
                obj.insert("sla".to_owned(), sla_to_json(s));
            }
            obj.insert(
                "next".to_owned(),
                JsonValue::String(next.as_str().to_owned()),
            );
        }
        WorkflowNode::HumanTask {
            id,
            title,
            assignee,
            form_schema_id,
            sla,
            next,
        } => {
            obj.insert(
                "kind".to_owned(),
                JsonValue::String("human_task".to_owned()),
            );
            obj.insert("id".to_owned(), JsonValue::String(id.as_str().to_owned()));
            obj.insert("title".to_owned(), JsonValue::String(title.clone()));
            obj.insert("assignee".to_owned(), assignee_to_json(assignee));
            obj.insert(
                "form_schema_id".to_owned(),
                JsonValue::String(form_schema_id.as_str().to_owned()),
            );
            if let Some(s) = sla {
                obj.insert("sla".to_owned(), sla_to_json(s));
            }
            obj.insert(
                "next".to_owned(),
                JsonValue::String(next.as_str().to_owned()),
            );
        }
        WorkflowNode::ServiceTask {
            id,
            title,
            action,
            on_success,
            on_failure,
        } => {
            obj.insert(
                "kind".to_owned(),
                JsonValue::String("service_task".to_owned()),
            );
            obj.insert("id".to_owned(), JsonValue::String(id.as_str().to_owned()));
            obj.insert("title".to_owned(), JsonValue::String(title.clone()));
            obj.insert("action".to_owned(), service_action_to_json(action));
            obj.insert(
                "on_success".to_owned(),
                JsonValue::String(on_success.as_str().to_owned()),
            );
            obj.insert(
                "on_failure".to_owned(),
                JsonValue::String(on_failure.as_str().to_owned()),
            );
        }
        WorkflowNode::ExclusiveBranch {
            id,
            branches,
            default_next,
        } => {
            obj.insert(
                "kind".to_owned(),
                JsonValue::String("exclusive_branch".to_owned()),
            );
            obj.insert("id".to_owned(), JsonValue::String(id.as_str().to_owned()));
            obj.insert(
                "branches".to_owned(),
                JsonValue::Array(
                    branches
                        .iter()
                        .map(|b| {
                            let mut bm = BTreeMap::new();
                            bm.insert("condition".to_owned(), predicate_to_json(&b.condition));
                            bm.insert(
                                "target".to_owned(),
                                JsonValue::String(b.target.as_str().to_owned()),
                            );
                            JsonValue::Object(bm)
                        })
                        .collect(),
                ),
            );
            obj.insert(
                "default_next".to_owned(),
                JsonValue::String(default_next.as_str().to_owned()),
            );
        }
        WorkflowNode::ParallelFork {
            id,
            branches,
            join_policy,
            join_next,
        } => {
            obj.insert(
                "kind".to_owned(),
                JsonValue::String("parallel_fork".to_owned()),
            );
            obj.insert("id".to_owned(), JsonValue::String(id.as_str().to_owned()));
            obj.insert(
                "branches".to_owned(),
                JsonValue::Array(
                    branches
                        .iter()
                        .map(|b| {
                            let mut bm = BTreeMap::new();
                            bm.insert(
                                "branch_id".to_owned(),
                                JsonValue::String(b.branch_id.as_str().to_owned()),
                            );
                            bm.insert(
                                "entry_step".to_owned(),
                                JsonValue::String(b.entry_step.as_str().to_owned()),
                            );
                            JsonValue::Object(bm)
                        })
                        .collect(),
                ),
            );
            obj.insert("join_policy".to_owned(), join_policy_to_json(*join_policy));
            obj.insert(
                "join_next".to_owned(),
                JsonValue::String(join_next.as_str().to_owned()),
            );
        }
        WorkflowNode::SubWorkflowFork {
            id,
            title,
            branches,
            join_policy,
            join_next,
            on_child_rejected,
        } => {
            obj.insert(
                "kind".to_owned(),
                JsonValue::String("sub_workflow_fork".to_owned()),
            );
            obj.insert("id".to_owned(), JsonValue::String(id.as_str().to_owned()));
            obj.insert("title".to_owned(), JsonValue::String(title.clone()));
            obj.insert(
                "branches".to_owned(),
                JsonValue::Array(
                    branches
                        .iter()
                        .map(|b| {
                            let mut bm = BTreeMap::new();
                            bm.insert(
                                "branch_id".to_owned(),
                                JsonValue::String(b.branch_id.as_str().to_owned()),
                            );
                            bm.insert(
                                "child_def_id".to_owned(),
                                JsonValue::String(b.child_def_id.as_str().to_owned()),
                            );
                            if let Some(cond) = &b.condition {
                                bm.insert("condition".to_owned(), predicate_to_json(cond));
                            }
                            JsonValue::Object(bm)
                        })
                        .collect(),
                ),
            );
            obj.insert("join_policy".to_owned(), join_policy_to_json(*join_policy));
            obj.insert(
                "join_next".to_owned(),
                JsonValue::String(join_next.as_str().to_owned()),
            );
            obj.insert(
                "on_child_rejected".to_owned(),
                JsonValue::String(on_child_rejected.as_str().to_owned()),
            );
        }
        WorkflowNode::Delay {
            id,
            duration_secs,
            next,
        } => {
            obj.insert("kind".to_owned(), JsonValue::String("delay".to_owned()));
            obj.insert("id".to_owned(), JsonValue::String(id.as_str().to_owned()));
            #[allow(clippy::cast_precision_loss)]
            obj.insert(
                "duration_secs".to_owned(),
                JsonValue::Number(duration_secs.get() as f64),
            );
            obj.insert(
                "next".to_owned(),
                JsonValue::String(next.as_str().to_owned()),
            );
        }
        WorkflowNode::Terminal { id, outcome } => {
            obj.insert("kind".to_owned(), JsonValue::String("terminal".to_owned()));
            obj.insert("id".to_owned(), JsonValue::String(id.as_str().to_owned()));
            obj.insert(
                "outcome".to_owned(),
                JsonValue::String(outcome.as_str().to_owned()),
            );
        }
    }
    JsonValue::Object(obj)
}

fn assignee_to_json(a: &AssigneeTarget) -> JsonValue {
    a.to_json_value()
}

fn quorum_to_json(q: QuorumRule) -> JsonValue {
    let mut m = BTreeMap::new();
    match q {
        QuorumRule::AnyOne => {
            m.insert("type".to_owned(), JsonValue::String("any_one".to_owned()));
        }
        QuorumRule::AtLeast(n) => {
            m.insert("type".to_owned(), JsonValue::String("at_least".to_owned()));
            m.insert("count".to_owned(), JsonValue::Number(f64::from(n.get())));
        }
        QuorumRule::Unanimous(n) => {
            m.insert("type".to_owned(), JsonValue::String("unanimous".to_owned()));
            m.insert("count".to_owned(), JsonValue::Number(f64::from(n.get())));
        }
    }
    JsonValue::Object(m)
}

fn sod_to_json(s: &SodPolicy) -> JsonValue {
    let mut m = BTreeMap::new();
    match s {
        SodPolicy::None => {
            m.insert("type".to_owned(), JsonValue::String("none".to_owned()));
        }
        SodPolicy::NotInitiator => {
            m.insert(
                "type".to_owned(),
                JsonValue::String("not_initiator".to_owned()),
            );
        }
        SodPolicy::NotActorOf(step) => {
            m.insert(
                "type".to_owned(),
                JsonValue::String("not_actor_of".to_owned()),
            );
            m.insert(
                "step_id".to_owned(),
                JsonValue::String(step.as_str().to_owned()),
            );
        }
    }
    JsonValue::Object(m)
}

fn recipient_to_json(r: &RecipientSpec) -> JsonValue {
    let mut m = BTreeMap::new();
    match r {
        RecipientSpec::Single(target) => {
            m.insert("type".to_owned(), JsonValue::String("single".to_owned()));
            m.insert("target".to_owned(), assignee_to_json(target));
        }
        RecipientSpec::AllInRole(role) => {
            m.insert(
                "type".to_owned(),
                JsonValue::String("all_in_role".to_owned()),
            );
            m.insert(
                "role".to_owned(),
                JsonValue::String(role.as_str().to_owned()),
            );
        }
    }
    JsonValue::Object(m)
}

fn service_action_to_json(a: &ServiceActionSpec) -> JsonValue {
    let mut m = BTreeMap::new();
    match a {
        ServiceActionSpec::EmitOutboxEvent { topic } => {
            m.insert(
                "type".to_owned(),
                JsonValue::String("emit_outbox_event".to_owned()),
            );
            m.insert("topic".to_owned(), JsonValue::String(topic.clone()));
        }
        ServiceActionSpec::InvokeSliceWebhook { slice_id, path } => {
            m.insert(
                "type".to_owned(),
                JsonValue::String("invoke_slice_webhook".to_owned()),
            );
            m.insert(
                "slice_id".to_owned(),
                JsonValue::String(slice_id.as_str().to_owned()),
            );
            m.insert("path".to_owned(), JsonValue::String(path.clone()));
        }
        ServiceActionSpec::PromoteCedarPolicy => {
            m.insert(
                "type".to_owned(),
                JsonValue::String("promote_cedar_policy".to_owned()),
            );
        }
        ServiceActionSpec::PromoteCanary {
            widget_id,
            target_ring,
        } => {
            m.insert(
                "type".to_owned(),
                JsonValue::String("promote_canary".to_owned()),
            );
            m.insert("widget_id".to_owned(), JsonValue::String(widget_id.clone()));
            m.insert(
                "target_ring".to_owned(),
                JsonValue::String(target_ring.clone()),
            );
        }
        ServiceActionSpec::GrantDatasetAccess => {
            m.insert(
                "type".to_owned(),
                JsonValue::String("grant_dataset_access".to_owned()),
            );
        }
        ServiceActionSpec::PromoteScript { script_id } => {
            m.insert(
                "type".to_owned(),
                JsonValue::String("promote_script".to_owned()),
            );
            m.insert("script_id".to_owned(), JsonValue::String(script_id.clone()));
        }
    }
    JsonValue::Object(m)
}

fn predicate_to_json(p: &PredicateExpr) -> JsonValue {
    let mut m = BTreeMap::new();
    match p {
        PredicateExpr::Eq { path, expected } => {
            m.insert("op".to_owned(), JsonValue::String("eq".to_owned()));
            m.insert(
                "path".to_owned(),
                JsonValue::String(path.as_str().to_owned()),
            );
            m.insert("expected".to_owned(), JsonValue::String(expected.clone()));
        }
        PredicateExpr::Neq { path, expected } => {
            m.insert("op".to_owned(), JsonValue::String("neq".to_owned()));
            m.insert(
                "path".to_owned(),
                JsonValue::String(path.as_str().to_owned()),
            );
            m.insert("expected".to_owned(), JsonValue::String(expected.clone()));
        }
        PredicateExpr::BoolTrue { path } => {
            m.insert("op".to_owned(), JsonValue::String("bool_true".to_owned()));
            m.insert(
                "path".to_owned(),
                JsonValue::String(path.as_str().to_owned()),
            );
        }
        PredicateExpr::BoolFalse { path } => {
            m.insert("op".to_owned(), JsonValue::String("bool_false".to_owned()));
            m.insert(
                "path".to_owned(),
                JsonValue::String(path.as_str().to_owned()),
            );
        }
        PredicateExpr::Gt { path, threshold } => {
            m.insert("op".to_owned(), JsonValue::String("gt".to_owned()));
            m.insert(
                "path".to_owned(),
                JsonValue::String(path.as_str().to_owned()),
            );
            m.insert("threshold".to_owned(), JsonValue::Number(*threshold));
        }
        PredicateExpr::In { path, values } => {
            m.insert("op".to_owned(), JsonValue::String("in".to_owned()));
            m.insert(
                "path".to_owned(),
                JsonValue::String(path.as_str().to_owned()),
            );
            m.insert(
                "values".to_owned(),
                JsonValue::Array(values.iter().cloned().map(JsonValue::String).collect()),
            );
        }
        PredicateExpr::And(exprs) => {
            m.insert("op".to_owned(), JsonValue::String("and".to_owned()));
            m.insert(
                "exprs".to_owned(),
                JsonValue::Array(exprs.iter().map(predicate_to_json).collect()),
            );
        }
        PredicateExpr::Or(exprs) => {
            m.insert("op".to_owned(), JsonValue::String("or".to_owned()));
            m.insert(
                "exprs".to_owned(),
                JsonValue::Array(exprs.iter().map(predicate_to_json).collect()),
            );
        }
        PredicateExpr::RocScript { source, max_steps } => {
            m.insert("op".to_owned(), JsonValue::String("roc_script".to_owned()));
            m.insert("source".to_owned(), JsonValue::String(source.clone()));
            #[allow(clippy::cast_precision_loss)]
            m.insert("max_steps".to_owned(), JsonValue::Number(*max_steps as f64));
        }
    }
    JsonValue::Object(m)
}

fn join_policy_to_json(jp: JoinPolicy) -> JsonValue {
    let mut m = BTreeMap::new();
    match jp {
        JoinPolicy::WaitAll => {
            m.insert("type".to_owned(), JsonValue::String("wait_all".to_owned()));
        }
        JoinPolicy::FirstCompleted => {
            m.insert(
                "type".to_owned(),
                JsonValue::String("first_completed".to_owned()),
            );
        }
        JoinPolicy::Quorum(n) => {
            m.insert("type".to_owned(), JsonValue::String("quorum".to_owned()));
            m.insert("count".to_owned(), JsonValue::Number(f64::from(n.get())));
        }
    }
    JsonValue::Object(m)
}

#[allow(clippy::cast_precision_loss)]
fn sla_to_json(sla: &SlaPolicy) -> JsonValue {
    let mut m = BTreeMap::new();
    if let Some(r) = sla.reminder_after_secs {
        m.insert(
            "reminder_after_secs".to_owned(),
            JsonValue::Number(r.get() as f64),
        );
    }
    m.insert(
        "escalations".to_owned(),
        JsonValue::Array(
            sla.escalations
                .iter()
                .map(|e| {
                    let mut em = BTreeMap::new();
                    em.insert(
                        "after_secs".to_owned(),
                        JsonValue::Number(e.after_secs.get() as f64),
                    );
                    em.insert("escalate_to".to_owned(), assignee_to_json(&e.escalate_to));
                    em.insert(
                        "notify_message".to_owned(),
                        JsonValue::String(e.notify_message.clone()),
                    );
                    JsonValue::Object(em)
                })
                .collect(),
        ),
    );
    if let Some(exp) = sla.expire_after_secs {
        m.insert(
            "expire_after_secs".to_owned(),
            JsonValue::Number(exp.get() as f64),
        );
    }
    m.insert("on_expire".to_owned(), expiration_to_json(&sla.on_expire));
    JsonValue::Object(m)
}

fn expiration_to_json(exp: &ExpirationAction) -> JsonValue {
    let mut m = BTreeMap::new();
    match exp {
        ExpirationAction::AutoReject => {
            m.insert(
                "type".to_owned(),
                JsonValue::String("auto_reject".to_owned()),
            );
        }
        ExpirationAction::AutoApprove => {
            m.insert(
                "type".to_owned(),
                JsonValue::String("auto_approve".to_owned()),
            );
        }
        ExpirationAction::TransitionTo(step) => {
            m.insert(
                "type".to_owned(),
                JsonValue::String("transition_to".to_owned()),
            );
            m.insert(
                "target".to_owned(),
                JsonValue::String(step.as_str().to_owned()),
            );
        }
        ExpirationAction::EscalateAndHold(target) => {
            m.insert(
                "type".to_owned(),
                JsonValue::String("escalate_and_hold".to_owned()),
            );
            m.insert("target".to_owned(), assignee_to_json(target));
        }
    }
    JsonValue::Object(m)
}

fn parse_node(val: &JsonValue, path: &str) -> Result<WorkflowNode, WorkflowDefError> {
    let m = val.as_object().ok_or_else(|| WorkflowDefError::InvalidFormat {
        path: path.to_owned(),
        message: "expected node object".to_owned(),
    })?;
    let kind = req_str(m, "kind", &format!("{path}.kind"))?;
    let id = parse_id::<StepId>(req_str(m, "id", &format!("{path}.id"))?, &format!("{path}.id"))?;
    match kind {
        "approval" => Ok(WorkflowNode::Approval {
            id,
            title: req_str(m, "title", &format!("{path}.title"))?.to_owned(),
            assignee: parse_assignee(
                req_val(m, "assignee", &format!("{path}.assignee"))?,
                &format!("{path}.assignee"),
            )?,
            quorum: match m.get("quorum") {
                None | Some(JsonValue::Null) => QuorumRule::AnyOne,
                Some(qv) => parse_quorum(qv, &format!("{path}.quorum"))?,
            },
            sod: match m.get("sod") {
                None | Some(JsonValue::Null) => SodPolicy::None,
                Some(sv) => parse_sod(sv, &format!("{path}.sod"))?,
            },
            form_schema_id: parse_id::<FormSchemaId>(
                req_str(m, "form_schema_id", &format!("{path}.form_schema_id"))?,
                &format!("{path}.form_schema_id"),
            )?,
            sla: parse_opt_sla(m, &format!("{path}.sla"))?,
            on_approve: parse_id::<StepId>(
                req_str(m, "on_approve", &format!("{path}.on_approve"))?,
                &format!("{path}.on_approve"),
            )?,
            on_reject: parse_id::<StepId>(
                req_str(m, "on_reject", &format!("{path}.on_reject"))?,
                &format!("{path}.on_reject"),
            )?,
            on_changes_requested: match opt_str(
                m,
                "on_changes_requested",
                &format!("{path}.on_changes_requested"),
            )? {
                Some(s) => Some(parse_id::<StepId>(s, &format!("{path}.on_changes_requested"))?),
                None => None,
            },
        }),
        "acknowledgement" => Ok(WorkflowNode::Acknowledgement {
            id,
            title: req_str(m, "title", &format!("{path}.title"))?.to_owned(),
            recipients: parse_recipient(
                req_val(m, "recipients", &format!("{path}.recipients"))?,
                &format!("{path}.recipients"),
            )?,
            attestation_form_id: match opt_str(
                m,
                "attestation_form_id",
                &format!("{path}.attestation_form_id"),
            )? {
                Some(s) => Some(parse_id::<FormSchemaId>(
                    s,
                    &format!("{path}.attestation_form_id"),
                )?),
                None => None,
            },
            sla: parse_opt_sla(m, &format!("{path}.sla"))?,
            next: parse_id::<StepId>(
                req_str(m, "next", &format!("{path}.next"))?,
                &format!("{path}.next"),
            )?,
        }),
        "human_task" => Ok(WorkflowNode::HumanTask {
            id,
            title: req_str(m, "title", &format!("{path}.title"))?.to_owned(),
            assignee: parse_assignee(
                req_val(m, "assignee", &format!("{path}.assignee"))?,
                &format!("{path}.assignee"),
            )?,
            form_schema_id: parse_id::<FormSchemaId>(
                req_str(m, "form_schema_id", &format!("{path}.form_schema_id"))?,
                &format!("{path}.form_schema_id"),
            )?,
            sla: parse_opt_sla(m, &format!("{path}.sla"))?,
            next: parse_id::<StepId>(
                req_str(m, "next", &format!("{path}.next"))?,
                &format!("{path}.next"),
            )?,
        }),
        "service_task" => Ok(WorkflowNode::ServiceTask {
            id,
            title: req_str(m, "title", &format!("{path}.title"))?.to_owned(),
            action: parse_service_action(
                req_val(m, "action", &format!("{path}.action"))?,
                &format!("{path}.action"),
            )?,
            on_success: parse_id::<StepId>(
                req_str(m, "on_success", &format!("{path}.on_success"))?,
                &format!("{path}.on_success"),
            )?,
            on_failure: parse_id::<StepId>(
                req_str(m, "on_failure", &format!("{path}.on_failure"))?,
                &format!("{path}.on_failure"),
            )?,
        }),
        "exclusive_branch" => {
            let branches_arr = m
                .get("branches")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| WorkflowDefError::InvalidFormat {
                    path: format!("{path}.branches"),
                    message: "expected array of guarded branches".to_owned(),
                })?;
            let branches = branches_arr
                .iter()
                .enumerate()
                .map(|(i, item)| {
                    let bp = format!("{path}.branches[{i}]");
                    let bm = item.as_object().ok_or_else(|| WorkflowDefError::InvalidFormat {
                        path: bp.clone(),
                        message: "expected branch object".to_owned(),
                    })?;
                    Ok(GuardedBranch {
                        condition: parse_predicate(
                            req_val(bm, "condition", &format!("{bp}.condition"))?,
                            &format!("{bp}.condition"),
                        )?,
                        target: parse_id::<StepId>(
                            req_str(bm, "target", &format!("{bp}.target"))?,
                            &format!("{bp}.target"),
                        )?,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(WorkflowNode::ExclusiveBranch {
                id,
                branches,
                default_next: parse_id::<StepId>(
                    req_str(m, "default_next", &format!("{path}.default_next"))?,
                    &format!("{path}.default_next"),
                )?,
            })
        }
        "parallel_fork" => {
            let branches_arr = m
                .get("branches")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| WorkflowDefError::InvalidFormat {
                    path: format!("{path}.branches"),
                    message: "expected array of parallel branches".to_owned(),
                })?;
            let branches = branches_arr
                .iter()
                .enumerate()
                .map(|(i, item)| {
                    let bp = format!("{path}.branches[{i}]");
                    let bm = item.as_object().ok_or_else(|| WorkflowDefError::InvalidFormat {
                        path: bp.clone(),
                        message: "expected parallel branch object".to_owned(),
                    })?;
                    Ok(ParallelBranch {
                        branch_id: parse_id::<BranchId>(
                            req_str(bm, "branch_id", &format!("{bp}.branch_id"))?,
                            &format!("{bp}.branch_id"),
                        )?,
                        entry_step: parse_id::<StepId>(
                            req_str(bm, "entry_step", &format!("{bp}.entry_step"))?,
                            &format!("{bp}.entry_step"),
                        )?,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(WorkflowNode::ParallelFork {
                id,
                branches,
                join_policy: parse_join_policy(
                    req_val(m, "join_policy", &format!("{path}.join_policy"))?,
                    &format!("{path}.join_policy"),
                )?,
                join_next: parse_id::<StepId>(
                    req_str(m, "join_next", &format!("{path}.join_next"))?,
                    &format!("{path}.join_next"),
                )?,
            })
        }
        "sub_workflow_fork" => {
            let title = opt_str(m, "title", &format!("{path}.title"))?
                .unwrap_or("")
                .to_owned();
            let branches_arr = m
                .get("branches")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| WorkflowDefError::InvalidFormat {
                    path: format!("{path}.branches"),
                    message: "expected array of sub-workflow branches".to_owned(),
                })?;
            let branches = branches_arr
                .iter()
                .enumerate()
                .map(|(i, item)| {
                    let bp = format!("{path}.branches[{i}]");
                    let bm = item.as_object().ok_or_else(|| WorkflowDefError::InvalidFormat {
                        path: bp.clone(),
                        message: "expected sub-workflow branch object".to_owned(),
                    })?;
                    let condition = match bm.get("condition") {
                        None | Some(JsonValue::Null) => None,
                        Some(cv) => Some(parse_predicate(cv, &format!("{bp}.condition"))?),
                    };
                    Ok(SubWorkflowBranch {
                        branch_id: parse_id::<BranchId>(
                            req_str(bm, "branch_id", &format!("{bp}.branch_id"))?,
                            &format!("{bp}.branch_id"),
                        )?,
                        child_def_id: parse_id::<WorkflowDefId>(
                            req_str(bm, "child_def_id", &format!("{bp}.child_def_id"))?,
                            &format!("{bp}.child_def_id"),
                        )?,
                        condition,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(WorkflowNode::SubWorkflowFork {
                id,
                title,
                branches,
                join_policy: parse_join_policy(
                    req_val(m, "join_policy", &format!("{path}.join_policy"))?,
                    &format!("{path}.join_policy"),
                )?,
                join_next: parse_id::<StepId>(
                    req_str(m, "join_next", &format!("{path}.join_next"))?,
                    &format!("{path}.join_next"),
                )?,
                on_child_rejected: parse_id::<StepId>(
                    req_str(
                        m,
                        "on_child_rejected",
                        &format!("{path}.on_child_rejected"),
                    )?,
                    &format!("{path}.on_child_rejected"),
                )?,
            })
        }
        "delay" => {
            let secs = req_u64(m, "duration_secs", &format!("{path}.duration_secs"))?;
            let duration_secs = NonZeroU64::new(secs).ok_or_else(|| {
                WorkflowDefError::InvalidFormat {
                    path: format!("{path}.duration_secs"),
                    message: "duration_secs must be >= 1".to_owned(),
                }
            })?;
            Ok(WorkflowNode::Delay {
                id,
                duration_secs,
                next: parse_id::<StepId>(
                    req_str(m, "next", &format!("{path}.next"))?,
                    &format!("{path}.next"),
                )?,
            })
        }
        "terminal" => {
            let outcome = match req_str(m, "outcome", &format!("{path}.outcome"))? {
                "completed" => TerminalOutcome::Completed,
                "rejected" => TerminalOutcome::Rejected,
                "expired" => TerminalOutcome::Expired,
                "cancelled" => TerminalOutcome::Cancelled,
                other => {
                    return Err(WorkflowDefError::InvalidFormat {
                        path: format!("{path}.outcome"),
                        message: format!("unknown terminal outcome '{other}'"),
                    });
                }
            };
            Ok(WorkflowNode::Terminal { id, outcome })
        }
        other => Err(WorkflowDefError::InvalidFormat {
            path: format!("{path}.kind"),
            message: format!("unknown workflow node kind '{other}'"),
        }),
    }
}

fn parse_assignee(val: &JsonValue, path: &str) -> Result<AssigneeTarget, WorkflowDefError> {
    let m = val.as_object().ok_or_else(|| WorkflowDefError::InvalidFormat {
        path: path.to_owned(),
        message: "expected assignee object".to_owned(),
    })?;
    match req_str(m, "type", &format!("{path}.type"))? {
        "role" => Ok(AssigneeTarget::Role(parse_id::<RoleName>(
            req_str(m, "role", &format!("{path}.role"))?,
            &format!("{path}.role"),
        )?)),
        "role_in_scope" => Ok(AssigneeTarget::RoleInScope(parse_id::<RoleName>(
            req_str(m, "role", &format!("{path}.role"))?,
            &format!("{path}.role"),
        )?)),
        "user" => Ok(AssigneeTarget::User(parse_id::<UserId>(
            req_str(m, "user", &format!("{path}.user"))?,
            &format!("{path}.user"),
        )?)),
        other => Err(WorkflowDefError::InvalidFormat {
            path: format!("{path}.type"),
            message: format!("unknown assignee type '{other}'"),
        }),
    }
}

fn parse_quorum(val: &JsonValue, path: &str) -> Result<QuorumRule, WorkflowDefError> {
    let m = val.as_object().ok_or_else(|| WorkflowDefError::InvalidFormat {
        path: path.to_owned(),
        message: "expected quorum object".to_owned(),
    })?;
    match req_str(m, "type", &format!("{path}.type"))? {
        "any_one" => Ok(QuorumRule::AnyOne),
        "at_least" => Ok(QuorumRule::AtLeast(req_non_zero_u16(
            m,
            "count",
            &format!("{path}.count"),
        )?)),
        "unanimous" => Ok(QuorumRule::Unanimous(req_non_zero_u16(
            m,
            "count",
            &format!("{path}.count"),
        )?)),
        other => Err(WorkflowDefError::InvalidFormat {
            path: format!("{path}.type"),
            message: format!("unknown quorum type '{other}'"),
        }),
    }
}

fn parse_sod(val: &JsonValue, path: &str) -> Result<SodPolicy, WorkflowDefError> {
    let m = val.as_object().ok_or_else(|| WorkflowDefError::InvalidFormat {
        path: path.to_owned(),
        message: "expected sod object".to_owned(),
    })?;
    match req_str(m, "type", &format!("{path}.type"))? {
        "none" => Ok(SodPolicy::None),
        "not_initiator" => Ok(SodPolicy::NotInitiator),
        "not_actor_of" => Ok(SodPolicy::NotActorOf(parse_id::<StepId>(
            req_str(m, "step_id", &format!("{path}.step_id"))?,
            &format!("{path}.step_id"),
        )?)),
        other => Err(WorkflowDefError::InvalidFormat {
            path: format!("{path}.type"),
            message: format!("unknown sod type '{other}'"),
        }),
    }
}

fn parse_recipient(val: &JsonValue, path: &str) -> Result<RecipientSpec, WorkflowDefError> {
    let m = val.as_object().ok_or_else(|| WorkflowDefError::InvalidFormat {
        path: path.to_owned(),
        message: "expected recipient object".to_owned(),
    })?;
    match req_str(m, "type", &format!("{path}.type"))? {
        "single" => Ok(RecipientSpec::Single(parse_assignee(
            req_val(m, "target", &format!("{path}.target"))?,
            &format!("{path}.target"),
        )?)),
        "all_in_role" => Ok(RecipientSpec::AllInRole(parse_id::<RoleName>(
            req_str(m, "role", &format!("{path}.role"))?,
            &format!("{path}.role"),
        )?)),
        other => Err(WorkflowDefError::InvalidFormat {
            path: format!("{path}.type"),
            message: format!("unknown recipient type '{other}'"),
        }),
    }
}

fn parse_service_action(val: &JsonValue, path: &str) -> Result<ServiceActionSpec, WorkflowDefError> {
    let m = val.as_object().ok_or_else(|| WorkflowDefError::InvalidFormat {
        path: path.to_owned(),
        message: "expected service action object".to_owned(),
    })?;
    match req_str(m, "type", &format!("{path}.type"))? {
        "emit_outbox_event" => Ok(ServiceActionSpec::EmitOutboxEvent {
            topic: req_str(m, "topic", &format!("{path}.topic"))?.to_owned(),
        }),
        "invoke_slice_webhook" => Ok(ServiceActionSpec::InvokeSliceWebhook {
            slice_id: parse_id::<SliceId>(
                req_str(m, "slice_id", &format!("{path}.slice_id"))?,
                &format!("{path}.slice_id"),
            )?,
            path: req_str(m, "path", &format!("{path}.path"))?.to_owned(),
        }),
        "promote_cedar_policy" => Ok(ServiceActionSpec::PromoteCedarPolicy),
        "promote_canary" => Ok(ServiceActionSpec::PromoteCanary {
            widget_id: req_str(m, "widget_id", &format!("{path}.widget_id"))?.to_owned(),
            target_ring: req_str(m, "target_ring", &format!("{path}.target_ring"))?.to_owned(),
        }),
        "grant_dataset_access" => Ok(ServiceActionSpec::GrantDatasetAccess),
        "promote_script" => Ok(ServiceActionSpec::PromoteScript {
            script_id: req_str(m, "script_id", &format!("{path}.script_id"))?.to_owned(),
        }),
        other => Err(WorkflowDefError::InvalidFormat {
            path: format!("{path}.type"),
            message: format!("unknown service action type '{other}'"),
        }),
    }
}

fn parse_predicate(val: &JsonValue, path: &str) -> Result<PredicateExpr, WorkflowDefError> {
    let m = val.as_object().ok_or_else(|| WorkflowDefError::InvalidFormat {
        path: path.to_owned(),
        message: "expected predicate object".to_owned(),
    })?;
    match req_str(m, "op", &format!("{path}.op"))? {
        "eq" => Ok(PredicateExpr::Eq {
            path: parse_id::<StatePath>(
                req_str(m, "path", &format!("{path}.path"))?,
                &format!("{path}.path"),
            )?,
            expected: req_str(m, "expected", &format!("{path}.expected"))?.to_owned(),
        }),
        "neq" => Ok(PredicateExpr::Neq {
            path: parse_id::<StatePath>(
                req_str(m, "path", &format!("{path}.path"))?,
                &format!("{path}.path"),
            )?,
            expected: req_str(m, "expected", &format!("{path}.expected"))?.to_owned(),
        }),
        "bool_true" => Ok(PredicateExpr::BoolTrue {
            path: parse_id::<StatePath>(
                req_str(m, "path", &format!("{path}.path"))?,
                &format!("{path}.path"),
            )?,
        }),
        "bool_false" => Ok(PredicateExpr::BoolFalse {
            path: parse_id::<StatePath>(
                req_str(m, "path", &format!("{path}.path"))?,
                &format!("{path}.path"),
            )?,
        }),
        "gt" => {
            let threshold = m
                .get("threshold")
                .and_then(JsonValue::as_f64)
                .ok_or_else(|| WorkflowDefError::InvalidFormat {
                    path: format!("{path}.threshold"),
                    message: "expected numeric 'threshold'".to_owned(),
                })?;
            Ok(PredicateExpr::Gt {
                path: parse_id::<StatePath>(
                    req_str(m, "path", &format!("{path}.path"))?,
                    &format!("{path}.path"),
                )?,
                threshold,
            })
        }
        "in" => {
            let arr = m
                .get("values")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| WorkflowDefError::InvalidFormat {
                    path: format!("{path}.values"),
                    message: "expected string array 'values'".to_owned(),
                })?;
            let values = arr
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| WorkflowDefError::InvalidFormat {
                            path: format!("{path}.values"),
                            message: "entries must be strings".to_owned(),
                        })
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(PredicateExpr::In {
                path: parse_id::<StatePath>(
                    req_str(m, "path", &format!("{path}.path"))?,
                    &format!("{path}.path"),
                )?,
                values,
            })
        }
        "and" => {
            let arr = m
                .get("exprs")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| WorkflowDefError::InvalidFormat {
                    path: format!("{path}.exprs"),
                    message: "expected predicate array 'exprs'".to_owned(),
                })?;
            let exprs = arr
                .iter()
                .enumerate()
                .map(|(i, e)| parse_predicate(e, &format!("{path}.exprs[{i}]")))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(PredicateExpr::And(exprs))
        }
        "or" => {
            let arr = m
                .get("exprs")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| WorkflowDefError::InvalidFormat {
                    path: format!("{path}.exprs"),
                    message: "expected predicate array 'exprs'".to_owned(),
                })?;
            let exprs = arr
                .iter()
                .enumerate()
                .map(|(i, e)| parse_predicate(e, &format!("{path}.exprs[{i}]")))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(PredicateExpr::Or(exprs))
        }
        "roc_script" => {
            let source = req_str(m, "source", &format!("{path}.source"))?.to_owned();
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let max_steps = m
                .get("max_steps")
                .and_then(JsonValue::as_f64)
                .map_or(50_000, |n| (n.max(1.0)) as u64);
            Ok(PredicateExpr::RocScript { source, max_steps })
        }
        other => Err(WorkflowDefError::InvalidFormat {
            path: format!("{path}.op"),
            message: format!("unknown predicate op '{other}'"),
        }),
    }
}

fn parse_join_policy(val: &JsonValue, path: &str) -> Result<JoinPolicy, WorkflowDefError> {
    let m = val.as_object().ok_or_else(|| WorkflowDefError::InvalidFormat {
        path: path.to_owned(),
        message: "expected join_policy object".to_owned(),
    })?;
    match req_str(m, "type", &format!("{path}.type"))? {
        "wait_all" => Ok(JoinPolicy::WaitAll),
        "first_completed" => Ok(JoinPolicy::FirstCompleted),
        "quorum" => Ok(JoinPolicy::Quorum(req_non_zero_u16(
            m,
            "count",
            &format!("{path}.count"),
        )?)),
        other => Err(WorkflowDefError::InvalidFormat {
            path: format!("{path}.type"),
            message: format!("unknown join_policy type '{other}'"),
        }),
    }
}

fn parse_opt_sla(
    m: &BTreeMap<String, JsonValue>,
    path: &str,
) -> Result<Option<SlaPolicy>, WorkflowDefError> {
    let Some(v) = m.get("sla").filter(|v| !matches!(v, JsonValue::Null)) else {
        return Ok(None);
    };
    let sm = v.as_object().ok_or_else(|| WorkflowDefError::InvalidFormat {
        path: path.to_owned(),
        message: "expected sla object".to_owned(),
    })?;
    let reminder_after_secs = opt_non_zero_u64(
        sm,
        "reminder_after_secs",
        &format!("{path}.reminder_after_secs"),
    )?;
    let expire_after_secs =
        opt_non_zero_u64(sm, "expire_after_secs", &format!("{path}.expire_after_secs"))?;
    let escalations = match sm.get("escalations") {
        None | Some(JsonValue::Null) => Vec::new(),
        Some(JsonValue::Array(items)) => items
            .iter()
            .enumerate()
            .map(|(i, item)| {
                let ep = format!("{path}.escalations[{i}]");
                let em = item.as_object().ok_or_else(|| WorkflowDefError::InvalidFormat {
                    path: ep.clone(),
                    message: "expected escalation object".to_owned(),
                })?;
                let after = req_u64(em, "after_secs", &format!("{ep}.after_secs"))?;
                let after_secs = NonZeroU64::new(after).ok_or_else(|| {
                    WorkflowDefError::InvalidFormat {
                        path: format!("{ep}.after_secs"),
                        message: "after_secs must be >= 1".to_owned(),
                    }
                })?;
                Ok(EscalationTier {
                    after_secs,
                    escalate_to: parse_assignee(
                        req_val(em, "escalate_to", &format!("{ep}.escalate_to"))?,
                        &format!("{ep}.escalate_to"),
                    )?,
                    notify_message: opt_str(em, "notify_message", &format!("{ep}.notify_message"))?
                        .unwrap_or("")
                        .to_owned(),
                })
            })
            .collect::<Result<Vec<_>, _>>()?,
        Some(_) => {
            return Err(WorkflowDefError::InvalidFormat {
                path: format!("{path}.escalations"),
                message: "expected array".to_owned(),
            });
        }
    };
    let on_expire = match sm.get("on_expire") {
        None | Some(JsonValue::Null) => ExpirationAction::AutoReject,
        Some(ev) => parse_expiration_action(ev, &format!("{path}.on_expire"))?,
    };
    Ok(Some(SlaPolicy {
        reminder_after_secs,
        escalations,
        expire_after_secs,
        on_expire,
    }))
}

fn parse_expiration_action(
    val: &JsonValue,
    path: &str,
) -> Result<ExpirationAction, WorkflowDefError> {
    let m = val.as_object().ok_or_else(|| WorkflowDefError::InvalidFormat {
        path: path.to_owned(),
        message: "expected on_expire object".to_owned(),
    })?;
    match req_str(m, "type", &format!("{path}.type"))? {
        "auto_reject" => Ok(ExpirationAction::AutoReject),
        "auto_approve" => Ok(ExpirationAction::AutoApprove),
        "transition_to" => Ok(ExpirationAction::TransitionTo(parse_id::<StepId>(
            req_str(m, "target", &format!("{path}.target"))?,
            &format!("{path}.target"),
        )?)),
        "escalate_and_hold" => Ok(ExpirationAction::EscalateAndHold(parse_assignee(
            req_val(m, "target", &format!("{path}.target"))?,
            &format!("{path}.target"),
        )?)),
        other => Err(WorkflowDefError::InvalidFormat {
            path: format!("{path}.type"),
            message: format!("unknown expiration action '{other}'"),
        }),
    }
}

fn parse_id<T>(raw: &str, path: &str) -> Result<T, WorkflowDefError>
where
    T: std::str::FromStr,
    T::Err: fmt::Display,
{
    raw.parse::<T>().map_err(|e| WorkflowDefError::InvalidFormat {
        path: path.to_owned(),
        message: e.to_string(),
    })
}

fn req_val<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> Result<&'a JsonValue, WorkflowDefError> {
    map.get(key).ok_or_else(|| WorkflowDefError::InvalidFormat {
        path: path.to_owned(),
        message: format!("missing required field '{key}'"),
    })
}

fn req_str<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> Result<&'a str, WorkflowDefError> {
    map.get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| WorkflowDefError::InvalidFormat {
            path: path.to_owned(),
            message: format!("missing required string field '{key}'"),
        })
}

fn opt_str<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> Result<Option<&'a str>, WorkflowDefError> {
    match map.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(WorkflowDefError::InvalidFormat {
            path: path.to_owned(),
            message: format!("expected string for '{key}'"),
        }),
    }
}

fn req_u64(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> Result<u64, WorkflowDefError> {
    map.get(key)
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| WorkflowDefError::InvalidFormat {
            path: path.to_owned(),
            message: format!("missing required non-negative integer '{key}'"),
        })
}

fn req_non_zero_u16(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> Result<NonZeroU16, WorkflowDefError> {
    let raw = req_u64(map, key, path)?;
    let n16 = u16::try_from(raw).map_err(|_| WorkflowDefError::InvalidFormat {
        path: path.to_owned(),
        message: format!("'{key}' out of u16 range"),
    })?;
    NonZeroU16::new(n16).ok_or_else(|| WorkflowDefError::InvalidFormat {
        path: path.to_owned(),
        message: format!("'{key}' must be >= 1"),
    })
}

fn opt_non_zero_u64(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> Result<Option<NonZeroU64>, WorkflowDefError> {
    match map.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| WorkflowDefError::InvalidFormat {
                path: path.to_owned(),
                message: format!("expected non-negative integer for '{key}'"),
            })?;
            NonZeroU64::new(n)
                .map(Some)
                .ok_or_else(|| WorkflowDefError::InvalidFormat {
                    path: path.to_owned(),
                    message: format!("'{key}' must be >= 1"),
                })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forms::{FieldKind, FormFieldSpec, StateBinding};
    use crate::types::FieldKey;

    fn sid(s: &str) -> StepId {
        StepId::parse(s).unwrap()
    }

    fn bid(s: &str) -> BranchId {
        BranchId::parse(s).unwrap()
    }

    fn fid(s: &str) -> FormSchemaId {
        FormSchemaId::parse(s).unwrap()
    }

    fn role(s: &str) -> RoleName {
        RoleName::parse(s).unwrap()
    }

    fn user(s: &str) -> UserId {
        UserId::parse(s).unwrap()
    }

    fn review_form(id: &str, write_path: &str) -> FormSchema {
        FormSchema {
            id: fid(id),
            title: format!("Form {id}"),
            description: String::new(),
            fields: vec![FormFieldSpec {
                key: FieldKey::parse("comment").unwrap(),
                label: "Comment".to_owned(),
                help_text: String::new(),
                kind: FieldKind::Text {
                    min_len: 3,
                    max_len: 200,
                    multiline: false,
                },
                required: true,
                binding: StateBinding {
                    read_from: None,
                    write_to: Some(StatePath::parse(write_path).unwrap()),
                },
            }],
        }
    }

    fn attestation_form(id: &str) -> FormSchema {
        FormSchema {
            id: fid(id),
            title: "Compliance Attestation".to_owned(),
            description: String::new(),
            fields: vec![FormFieldSpec {
                key: FieldKey::parse("accepted").unwrap(),
                label: "Accept Terms".to_owned(),
                help_text: String::new(),
                kind: FieldKind::Attestation {
                    statement: "I agree to abide by Caspian data handling rules.".to_owned(),
                },
                required: true,
                binding: StateBinding {
                    read_from: None,
                    write_to: Some(StatePath::parse("ack.accepted").unwrap()),
                },
            }],
        }
    }

    fn forms_map(list: Vec<FormSchema>) -> BTreeMap<FormSchemaId, FormSchema> {
        list.into_iter().map(|f| (f.id.clone(), f)).collect()
    }

    #[test]
    fn validated_workflow_def_rejects_broken_invariants() {
        let forms = forms_map(vec![review_form("f1", "review.note")]);

        // 1. Missing entry step
        let bad_entry = RawWorkflowDef {
            id: WorkflowDefId::parse("bad_entry").unwrap(),
            version: WorkflowVersion::try_new(1).unwrap(),
            owner_slice: SliceId::parse("access_requests").unwrap(),
            title: "Bad".to_owned(),
            description: String::new(),
            entry_step: sid("ghost"),
            start_form_schema_id: None,
            nodes: vec![WorkflowNode::Terminal {
                id: sid("done"),
                outcome: TerminalOutcome::Completed,
            }],
        };
        assert!(matches!(
            ValidatedWorkflowDef::parse(bad_entry, &forms),
            Err(WorkflowDefError::MissingEntryStep(_))
        ));

        // 2. Broken transition target
        let bad_edge = RawWorkflowDef {
            id: WorkflowDefId::parse("bad_edge").unwrap(),
            version: WorkflowVersion::try_new(1).unwrap(),
            owner_slice: SliceId::parse("access_requests").unwrap(),
            title: "Bad Edge".to_owned(),
            description: String::new(),
            entry_step: sid("step1"),
            start_form_schema_id: None,
            nodes: vec![WorkflowNode::HumanTask {
                id: sid("step1"),
                title: "T".to_owned(),
                assignee: AssigneeTarget::Role(role("data_steward")),
                form_schema_id: fid("f1"),
                sla: None,
                next: sid("missing_target"),
            }],
        };
        assert!(matches!(
            ValidatedWorkflowDef::parse(bad_edge, &forms),
            Err(WorkflowDefError::MissingTransitionTarget { .. })
        ));

        // 3. Duplicate branch IDs in ParallelFork
        let dup_branch = RawWorkflowDef {
            id: WorkflowDefId::parse("dup_branch").unwrap(),
            version: WorkflowVersion::try_new(1).unwrap(),
            owner_slice: SliceId::parse("access_requests").unwrap(),
            title: "Dup Branch".to_owned(),
            description: String::new(),
            entry_step: sid("fork"),
            start_form_schema_id: None,
            nodes: vec![
                WorkflowNode::ParallelFork {
                    id: sid("fork"),
                    branches: vec![
                        ParallelBranch {
                            branch_id: bid("same"),
                            entry_step: sid("done"),
                        },
                        ParallelBranch {
                            branch_id: bid("same"),
                            entry_step: sid("done"),
                        },
                    ],
                    join_policy: JoinPolicy::WaitAll,
                    join_next: sid("done"),
                },
                WorkflowNode::Terminal {
                    id: sid("done"),
                    outcome: TerminalOutcome::Completed,
                },
            ],
        };
        assert!(matches!(
            ValidatedWorkflowDef::parse(dup_branch, &forms),
            Err(WorkflowDefError::InvalidParallelFork { .. })
        ));

        // 4. Missing form schema
        let missing_form = RawWorkflowDef {
            id: WorkflowDefId::parse("missing_form").unwrap(),
            version: WorkflowVersion::try_new(1).unwrap(),
            owner_slice: SliceId::parse("access_requests").unwrap(),
            title: "Missing Form".to_owned(),
            description: String::new(),
            entry_step: sid("step1"),
            start_form_schema_id: None,
            nodes: vec![
                WorkflowNode::HumanTask {
                    id: sid("step1"),
                    title: "T".to_owned(),
                    assignee: AssigneeTarget::Role(role("data_steward")),
                    form_schema_id: fid("unknown_form"),
                    sla: None,
                    next: sid("done"),
                },
                WorkflowNode::Terminal {
                    id: sid("done"),
                    outcome: TerminalOutcome::Completed,
                },
            ],
        };
        assert!(matches!(
            ValidatedWorkflowDef::parse(missing_form, &forms),
            Err(WorkflowDefError::MissingFormSchema { .. })
        ));

        // 5. Non-monotonic SLA tiers & tier >= expire_after_secs
        let bad_sla = RawWorkflowDef {
            id: WorkflowDefId::parse("bad_sla").unwrap(),
            version: WorkflowVersion::try_new(1).unwrap(),
            owner_slice: SliceId::parse("access_requests").unwrap(),
            title: "Bad SLA".to_owned(),
            description: String::new(),
            entry_step: sid("step1"),
            start_form_schema_id: None,
            nodes: vec![
                WorkflowNode::HumanTask {
                    id: sid("step1"),
                    title: "T".to_owned(),
                    assignee: AssigneeTarget::Role(role("data_steward")),
                    form_schema_id: fid("f1"),
                    sla: Some(SlaPolicy {
                        reminder_after_secs: NonZeroU64::new(60),
                        escalations: vec![
                            EscalationTier {
                                after_secs: NonZeroU64::new(300).unwrap(),
                                escalate_to: AssigneeTarget::Role(role("data_owner")),
                                notify_message: "Tier 1".to_owned(),
                            },
                            EscalationTier {
                                after_secs: NonZeroU64::new(200).unwrap(),
                                escalate_to: AssigneeTarget::Role(role("data_governor")),
                                notify_message: "Tier 2 out of order".to_owned(),
                            },
                        ],
                        expire_after_secs: NonZeroU64::new(600),
                        on_expire: ExpirationAction::AutoReject,
                    }),
                    next: sid("done"),
                },
                WorkflowNode::Terminal {
                    id: sid("done"),
                    outcome: TerminalOutcome::Completed,
                },
            ],
        };
        assert!(matches!(
            ValidatedWorkflowDef::parse(bad_sla, &forms),
            Err(WorkflowDefError::InvalidSlaPolicy { .. })
        ));
    }

    #[test]
    fn sequential_approvals_enforce_sod_and_commit_form_state() {
        let f_step1 = review_form("step1_form", "review.first_note");
        let f_step2 = review_form("step2_form", "review.second_note");
        let forms = forms_map(vec![f_step1.clone(), f_step2.clone()]);

        let raw = RawWorkflowDef {
            id: WorkflowDefId::parse("cedar_policy_sod").unwrap(),
            version: WorkflowVersion::try_new(1).unwrap(),
            owner_slice: SliceId::parse("access_requests").unwrap(),
            title: "Cedar Policy SoD Promotion".to_owned(),
            description: "Two-stage approval enforcing NotInitiator and NotActorOf".to_owned(),
            entry_step: sid("first_approval"),
            start_form_schema_id: None,
            nodes: vec![
                WorkflowNode::Approval {
                    id: sid("first_approval"),
                    title: "First Governor Review".to_owned(),
                    assignee: AssigneeTarget::Role(role("data_governor")),
                    quorum: QuorumRule::AnyOne,
                    sod: SodPolicy::NotInitiator,
                    form_schema_id: fid("step1_form"),
                    sla: None,
                    on_approve: sid("second_approval"),
                    on_reject: sid("rejected"),
                    on_changes_requested: None,
                },
                WorkflowNode::Approval {
                    id: sid("second_approval"),
                    title: "Second Governor Sign-off".to_owned(),
                    assignee: AssigneeTarget::Role(role("data_governor")),
                    quorum: QuorumRule::AnyOne,
                    sod: SodPolicy::NotActorOf(sid("first_approval")),
                    form_schema_id: fid("step2_form"),
                    sla: None,
                    on_approve: sid("promote"),
                    on_reject: sid("rejected"),
                    on_changes_requested: None,
                },
                WorkflowNode::ServiceTask {
                    id: sid("promote"),
                    title: "Promote Cedar Policy".to_owned(),
                    action: ServiceActionSpec::PromoteCedarPolicy,
                    on_success: sid("completed"),
                    on_failure: sid("rejected"),
                },
                WorkflowNode::Terminal {
                    id: sid("completed"),
                    outcome: TerminalOutcome::Completed,
                },
                WorkflowNode::Terminal {
                    id: sid("rejected"),
                    outcome: TerminalOutcome::Rejected,
                },
            ],
        };

        let def = ValidatedWorkflowDef::parse(raw, &forms).expect("valid def");
        // Verify JSON round-trip of validated definition + form schemas
        let reparsed = ValidatedWorkflowDef::from_json_str(
            &def.to_json_str(),
            &def.form_schemas_json_str(),
        )
        .expect("json roundtrip");
        assert_eq!(reparsed, def);

        let now = 1_760_000_000;
        let pending = WorkflowInstance::<Pending>::new(
            WorkflowInstanceId::parse("wf-sod-1").unwrap(),
            "caspian",
            &def,
            user("carol"),
            DomainScope::Enterprise,
            r#"{"policy_id":"pol-42"}"#,
            now,
        );
        let (WorkflowTransitionResult::RemainsActive(active), _) =
            pending.start(&def, now).expect("start")
        else {
            panic!("expected active workflow");
        };

        let t1 = active.active_tasks().next().unwrap().task_id.clone();
        let sub1 = f_step1
            .parse_submission_json(r#"{"comment":"Verified Cedar rules"}"#, now)
            .unwrap();

        // Initiator `carol` must be rejected by SodPolicy::NotInitiator!
        let sod_err = active
            .clone()
            .apply_task_submission(
                &def,
                &t1,
                &user("carol"),
                &[role("data_governor")],
                TaskOutcome::Approved,
                Some(&sub1),
                now + 10,
            )
            .expect_err("initiator must fail SoD");
        assert!(matches!(
            sod_err,
            WorkflowExecError::SodViolation {
                policy: SodPolicy::NotInitiator,
                ..
            }
        ));

        // `dave` approves first step -> advances to second_approval
        let (WorkflowTransitionResult::RemainsActive(active2), _) = active
            .apply_task_submission(
                &def,
                &t1,
                &user("dave"),
                &[role("data_governor")],
                TaskOutcome::Approved,
                Some(&sub1),
                now + 20,
            )
            .expect("dave approves step 1")
        else {
            panic!("expected active workflow at step 2");
        };

        let t2 = active2.active_tasks().next().unwrap().task_id.clone();
        let sub2 = f_step2
            .parse_submission_json(r#"{"comment":"Second pair of eyes ok"}"#, now)
            .unwrap();

        // `dave` cannot also approve step 2 due to NotActorOf(first_approval)
        let sod_err2 = active2
            .clone()
            .apply_task_submission(
                &def,
                &t2,
                &user("dave"),
                &[role("data_governor")],
                TaskOutcome::Approved,
                Some(&sub2),
                now + 30,
            )
            .expect_err("same actor must fail NotActorOf");
        assert!(matches!(
            sod_err2,
            WorkflowExecError::SodViolation {
                policy: SodPolicy::NotActorOf(_),
                ..
            }
        ));

        // `alice` (also holding governor role here) approves step 2 -> PromoteCedarPolicy -> Completed!
        let (WorkflowTransitionResult::Finished(done), effects) = active2
            .apply_task_submission(
                &def,
                &t2,
                &user("alice"),
                &[role("data_governor")],
                TaskOutcome::Approved,
                Some(&sub2),
                now + 40,
            )
            .expect("alice approves step 2")
        else {
            panic!("expected finished workflow");
        };

        assert_eq!(done.outcome(), TerminalOutcome::Completed);
        assert!(effects.iter().any(|e| matches!(
            e,
            WorkflowEffect::ExecuteServiceAction {
                action: ServiceActionSpec::PromoteCedarPolicy,
                ..
            }
        )));
        let final_state = JsonValue::parse(done.state_json()).unwrap();
        assert_eq!(
            final_state
                .get_path(&StatePath::parse("review.first_note").unwrap())
                .and_then(JsonValue::as_str),
            Some("Verified Cedar rules")
        );
        assert_eq!(
            final_state
                .get_path(&StatePath::parse("review.second_note").unwrap())
                .and_then(JsonValue::as_str),
            Some("Second pair of eyes ok")
        );
    }

    #[test]
    fn exclusive_branch_parallel_fork_wait_all_and_attestation_ack() {
        let f_owner = review_form("owner_form", "review.owner_note");
        let f_steward = review_form("steward_form", "review.steward_note");
        let f_ack = attestation_form("ack_form");
        let forms = forms_map(vec![f_owner.clone(), f_steward.clone(), f_ack.clone()]);

        let raw = RawWorkflowDef {
            id: WorkflowDefId::parse("dataset_access_approval").unwrap(),
            version: WorkflowVersion::try_new(1).unwrap(),
            owner_slice: SliceId::parse("access_requests").unwrap(),
            title: "Dataset Access Approval".to_owned(),
            description: "ExclusiveBranch -> ParallelFork(WaitAll) -> Acknowledgement -> Grant"
                .to_owned(),
            entry_step: sid("route_tier"),
            start_form_schema_id: None,
            nodes: vec![
                WorkflowNode::ExclusiveBranch {
                    id: sid("route_tier"),
                    branches: vec![GuardedBranch {
                        condition: PredicateExpr::Eq {
                            path: StatePath::parse("request.tier").unwrap(),
                            expected: "CONFIDENTIAL".to_owned(),
                        },
                        target: sid("parallel_review"),
                    }],
                    default_next: sid("steward_only"),
                },
                WorkflowNode::ParallelFork {
                    id: sid("parallel_review"),
                    branches: vec![
                        ParallelBranch {
                            branch_id: bid("owner_branch"),
                            entry_step: sid("owner_approval"),
                        },
                        ParallelBranch {
                            branch_id: bid("steward_branch"),
                            entry_step: sid("steward_approval"),
                        },
                    ],
                    join_policy: JoinPolicy::WaitAll,
                    join_next: sid("requester_ack"),
                },
                WorkflowNode::Approval {
                    id: sid("owner_approval"),
                    title: "Owner Approval".to_owned(),
                    assignee: AssigneeTarget::RoleInScope(role("data_owner")),
                    quorum: QuorumRule::AnyOne,
                    sod: SodPolicy::NotInitiator,
                    form_schema_id: fid("owner_form"),
                    sla: None,
                    on_approve: sid("requester_ack"),
                    on_reject: sid("rejected"),
                    on_changes_requested: None,
                },
                WorkflowNode::Approval {
                    id: sid("steward_approval"),
                    title: "Steward Approval".to_owned(),
                    assignee: AssigneeTarget::RoleInScope(role("data_steward")),
                    quorum: QuorumRule::AnyOne,
                    sod: SodPolicy::NotInitiator,
                    form_schema_id: fid("steward_form"),
                    sla: None,
                    on_approve: sid("requester_ack"),
                    on_reject: sid("rejected"),
                    on_changes_requested: None,
                },
                WorkflowNode::Approval {
                    id: sid("steward_only"),
                    title: "Internal Steward Approval".to_owned(),
                    assignee: AssigneeTarget::RoleInScope(role("data_steward")),
                    quorum: QuorumRule::AnyOne,
                    sod: SodPolicy::NotInitiator,
                    form_schema_id: fid("steward_form"),
                    sla: None,
                    on_approve: sid("requester_ack"),
                    on_reject: sid("rejected"),
                    on_changes_requested: None,
                },
                WorkflowNode::Acknowledgement {
                    id: sid("requester_ack"),
                    title: "Compliance Acknowledgement".to_owned(),
                    recipients: RecipientSpec::Single(AssigneeTarget::User(user("bob"))),
                    attestation_form_id: Some(fid("ack_form")),
                    sla: None,
                    next: sid("grant_access"),
                },
                WorkflowNode::ServiceTask {
                    id: sid("grant_access"),
                    title: "Grant Dataset Access".to_owned(),
                    action: ServiceActionSpec::GrantDatasetAccess,
                    on_success: sid("completed"),
                    on_failure: sid("rejected"),
                },
                WorkflowNode::Terminal {
                    id: sid("completed"),
                    outcome: TerminalOutcome::Completed,
                },
                WorkflowNode::Terminal {
                    id: sid("rejected"),
                    outcome: TerminalOutcome::Rejected,
                },
            ],
        };

        let def = ValidatedWorkflowDef::parse(raw, &forms).expect("valid access workflow");
        let now = 1_760_000_000;

        // CONFIDENTIAL -> forks into 2 parallel approval tasks
        let pending = WorkflowInstance::<Pending>::new(
            WorkflowInstanceId::parse("wf-access-1").unwrap(),
            "caspian",
            &def,
            user("bob"),
            DomainScope::SubDomain {
                domain: "Capital Markets".to_owned(),
                sub_domain: "US Equities Execution".to_owned(),
            },
            r#"{"request":{"dataset_id":"caspian.trades","tier":"CONFIDENTIAL"}}"#,
            now,
        );
        let (WorkflowTransitionResult::RemainsActive(active), _) =
            pending.start(&def, now).expect("start")
        else {
            panic!("expected active");
        };
        let open_tasks: Vec<TaskRecord> = active.active_tasks().cloned().collect();
        assert_eq!(open_tasks.len(), 2);

        let owner_task = open_tasks
            .iter()
            .find(|t| t.step_id == sid("owner_approval"))
            .unwrap()
            .task_id
            .clone();
        let steward_task = open_tasks
            .iter()
            .find(|t| t.step_id == sid("steward_approval"))
            .unwrap()
            .task_id
            .clone();

        // Owner approves first -> WaitAll holds at join barrier (still 1 open task: steward)
        let owner_sub = f_owner
            .parse_submission_json(r#"{"comment":"Owner approves"}"#, now)
            .unwrap();
        let (WorkflowTransitionResult::RemainsActive(active2), _) = active
            .apply_task_submission(
                &def,
                &owner_task,
                &user("alice"),
                &[role("data_owner")],
                TaskOutcome::Approved,
                Some(&owner_sub),
                now + 10,
            )
            .expect("owner approves")
        else {
            panic!("should wait for steward");
        };
        assert_eq!(active2.active_tasks().count(), 1);
        assert_eq!(
            active2.active_tasks().next().unwrap().step_id,
            sid("steward_approval")
        );

        // Steward approves -> WaitAll barrier fires -> requester_ack task created!
        let steward_sub = f_steward
            .parse_submission_json(r#"{"comment":"CLS verified"}"#, now)
            .unwrap();
        let (WorkflowTransitionResult::RemainsActive(active3), _) = active2
            .apply_task_submission(
                &def,
                &steward_task,
                &user("elena"),
                &[role("data_steward")],
                TaskOutcome::Approved,
                Some(&steward_sub),
                now + 20,
            )
            .expect("steward approves")
        else {
            panic!("should move to requester_ack");
        };
        let ack_task = active3.active_tasks().next().unwrap();
        assert_eq!(ack_task.step_id, sid("requester_ack"));
        assert_eq!(ack_task.kind, TaskKind::Acknowledgement);
        let ack_task_id = ack_task.task_id.clone();

        // False attestation fails form parsing!
        assert!(f_ack
            .parse_submission_json(r#"{"accepted":false}"#, now)
            .is_err());

        // True attestation completes acknowledgement -> GrantDatasetAccess -> Completed!
        let ack_sub = f_ack
            .parse_submission_json(r#"{"accepted":true}"#, now)
            .unwrap();
        let (WorkflowTransitionResult::Finished(done), effects) = active3
            .apply_task_submission(
                &def,
                &ack_task_id,
                &user("bob"),
                &[role("data_consumer")],
                TaskOutcome::Acknowledged,
                Some(&ack_sub),
                now + 30,
            )
            .expect("bob acknowledges")
        else {
            panic!("should finish");
        };
        assert_eq!(done.outcome(), TerminalOutcome::Completed);
        assert!(effects.iter().any(|e| matches!(
            e,
            WorkflowEffect::ExecuteServiceAction {
                action: ServiceActionSpec::GrantDatasetAccess,
                ..
            }
        )));
    }

    #[test]
    fn parallel_fork_first_completed_cancels_sibling_branch_tasks() {
        let f_review = review_form("rev", "review.note");
        let forms = forms_map(vec![f_review.clone()]);

        let raw = RawWorkflowDef {
            id: WorkflowDefId::parse("first_wins_triage").unwrap(),
            version: WorkflowVersion::try_new(1).unwrap(),
            owner_slice: SliceId::parse("access_requests").unwrap(),
            title: "First Completed Triage".to_owned(),
            description: String::new(),
            entry_step: sid("fork"),
            start_form_schema_id: None,
            nodes: vec![
                WorkflowNode::ParallelFork {
                    id: sid("fork"),
                    branches: vec![
                        ParallelBranch {
                            branch_id: bid("sme_branch"),
                            entry_step: sid("sme_task"),
                        },
                        ParallelBranch {
                            branch_id: bid("creator_branch"),
                            entry_step: sid("creator_task"),
                        },
                    ],
                    join_policy: JoinPolicy::FirstCompleted,
                    join_next: sid("done"),
                },
                WorkflowNode::HumanTask {
                    id: sid("sme_task"),
                    title: "SME Investigate".to_owned(),
                    assignee: AssigneeTarget::Role(role("data_sme")),
                    form_schema_id: fid("rev"),
                    sla: None,
                    next: sid("done"),
                },
                WorkflowNode::HumanTask {
                    id: sid("creator_task"),
                    title: "Creator Investigate".to_owned(),
                    assignee: AssigneeTarget::Role(role("product_creator")),
                    form_schema_id: fid("rev"),
                    sla: None,
                    next: sid("done"),
                },
                WorkflowNode::Terminal {
                    id: sid("done"),
                    outcome: TerminalOutcome::Completed,
                },
            ],
        };

        let def = ValidatedWorkflowDef::parse(raw, &forms).unwrap();
        let now = 1_760_000_000;
        let (WorkflowTransitionResult::RemainsActive(active), _) = WorkflowInstance::<Pending>::new(
            WorkflowInstanceId::parse("wf-first-1").unwrap(),
            "caspian",
            &def,
            user("elena"),
            DomainScope::Enterprise,
            "{}",
            now,
        )
        .start(&def, now)
        .unwrap()
        else {
            panic!("expected active");
        };
        assert_eq!(active.active_tasks().count(), 2);

        let sme_task_id = active
            .active_tasks()
            .find(|t| t.step_id == sid("sme_task"))
            .unwrap()
            .task_id
            .clone();
        let sub = f_review
            .parse_submission_json(r#"{"comment":"Root cause isolated"}"#, now)
            .unwrap();

        let (WorkflowTransitionResult::Finished(done), effects) = active
            .apply_task_submission(
                &def,
                &sme_task_id,
                &user("marcus"),
                &[role("data_sme")],
                TaskOutcome::Completed,
                Some(&sub),
                now + 15,
            )
            .expect("sme completes first")
        else {
            panic!("FirstCompleted should finish immediately");
        };

        assert_eq!(done.outcome(), TerminalOutcome::Completed);
        assert!(effects.iter().any(|e| matches!(
            e,
            WorkflowEffect::CancelBranchTasks { branch_id, .. } if branch_id == &bid("creator_branch")
        )));
        let creator_task = done
            .tasks()
            .iter()
            .find(|t| t.step_id == sid("creator_task"))
            .unwrap();
        assert_eq!(creator_task.status, TaskStatus::Cancelled);
    }

    #[test]
    fn sla_timers_escalate_reassign_and_expire_cleanly() {
        let f_review = review_form("rev", "review.note");
        let forms = forms_map(vec![f_review]);

        let raw = RawWorkflowDef {
            id: WorkflowDefId::parse("sla_escalation_demo").unwrap(),
            version: WorkflowVersion::try_new(1).unwrap(),
            owner_slice: SliceId::parse("access_requests").unwrap(),
            title: "SLA Escalation Demo".to_owned(),
            description: String::new(),
            entry_step: sid("steward_review"),
            start_form_schema_id: None,
            nodes: vec![
                WorkflowNode::Approval {
                    id: sid("steward_review"),
                    title: "Steward Review".to_owned(),
                    assignee: AssigneeTarget::Role(role("data_steward")),
                    quorum: QuorumRule::AnyOne,
                    sod: SodPolicy::None,
                    form_schema_id: fid("rev"),
                    sla: Some(SlaPolicy {
                        reminder_after_secs: NonZeroU64::new(3_600),
                        escalations: vec![EscalationTier {
                            after_secs: NonZeroU64::new(14_400).unwrap(),
                            escalate_to: AssigneeTarget::Role(role("enterprise_data_governor")),
                            notify_message: "Escalated to Enterprise Governor after 4h".to_owned(),
                        }],
                        expire_after_secs: NonZeroU64::new(86_400),
                        on_expire: ExpirationAction::AutoReject,
                    }),
                    on_approve: sid("completed"),
                    on_reject: sid("expired_or_rejected"),
                    on_changes_requested: None,
                },
                WorkflowNode::Terminal {
                    id: sid("completed"),
                    outcome: TerminalOutcome::Completed,
                },
                WorkflowNode::Terminal {
                    id: sid("expired_or_rejected"),
                    outcome: TerminalOutcome::Expired,
                },
            ],
        };

        let def = ValidatedWorkflowDef::parse(raw, &forms).unwrap();
        let t0 = 1_760_000_000;
        let (WorkflowTransitionResult::RemainsActive(active), _) = WorkflowInstance::<Pending>::new(
            WorkflowInstanceId::parse("wf-sla-1").unwrap(),
            "caspian",
            &def,
            user("bob"),
            DomainScope::Enterprise,
            "{}",
            t0,
        )
        .start(&def, t0)
        .unwrap()
        else {
            panic!("expected active");
        };

        assert_eq!(active.pending_timers().count(), 3);
        let esc_timer = active
            .pending_timers()
            .find(|t| t.kind == TimerKind::Escalation)
            .unwrap()
            .timer_id
            .clone();
        let exp_timer = active
            .pending_timers()
            .find(|t| t.kind == TimerKind::Expiration)
            .unwrap()
            .timer_id
            .clone();

        // Firing before due timestamp fails with TimerNotDue
        assert!(matches!(
            active.clone().fire_due_timer(&def, &esc_timer, t0 + 100),
            Err(WorkflowExecError::TimerNotDue { .. })
        ));

        // Fire escalation at +4h -> task becomes Escalated, tier 1, reassigned to enterprise_data_governor
        let (WorkflowTransitionResult::RemainsActive(escalated), esc_effects) = active
            .fire_due_timer(&def, &esc_timer, t0 + 14_400)
            .expect("fire escalation")
        else {
            panic!("escalation keeps workflow active");
        };
        let task = escalated.active_tasks().next().unwrap();
        assert_eq!(task.status, TaskStatus::Escalated);
        assert_eq!(task.escalation_tier, 1);
        assert_eq!(task.assignee_role, Some(role("enterprise_data_governor")));
        assert!(esc_effects
            .iter()
            .any(|e| matches!(e, WorkflowEffect::WriteOutbox { topic, .. } if topic == "portico.workflow.task_escalated")));

        // Fire expiration at +24h -> AutoReject routes to Terminal(Expired)
        let (WorkflowTransitionResult::Finished(expired), _) = escalated
            .fire_due_timer(&def, &exp_timer, t0 + 86_400)
            .expect("fire expiration")
        else {
            panic!("expiration should terminate workflow");
        };
        assert_eq!(expired.outcome(), TerminalOutcome::Expired);
        assert_eq!(expired.pending_timers().count(), 0);

        // Verify PersistedWorkflow storage boundary reconstruction
        let persisted = PersistedWorkflow::from_snapshot(expired.to_snapshot()).unwrap();
        assert!(matches!(persisted, PersistedWorkflow::Terminated(_)));
    }

    #[test]
    fn predicates_quorum_delay_and_cancel_work_end_to_end() {
        let state = r#"{"score":85.5,"flag":true,"muted":false,"env":"prod"}"#;
        let complex = PredicateExpr::And(vec![
            PredicateExpr::Gt {
                path: StatePath::parse("score").unwrap(),
                threshold: 80.0,
            },
            PredicateExpr::BoolTrue {
                path: StatePath::parse("flag").unwrap(),
            },
            PredicateExpr::BoolFalse {
                path: StatePath::parse("muted").unwrap(),
            },
            PredicateExpr::Neq {
                path: StatePath::parse("env").unwrap(),
                expected: "dev".to_owned(),
            },
            PredicateExpr::Or(vec![PredicateExpr::In {
                path: StatePath::parse("env").unwrap(),
                values: vec!["staging".to_owned(), "prod".to_owned()],
            }]),
        ]);
        assert_eq!(complex.op(), PredicateOp::And);
        assert!(complex.evaluate(state));

        let f_rev = review_form("rev", "review.note");
        let forms = forms_map(vec![f_rev.clone()]);
        let raw = RawWorkflowDef {
            id: WorkflowDefId::parse("quorum_and_delay").unwrap(),
            version: WorkflowVersion::try_new(1).unwrap(),
            owner_slice: SliceId::parse("access_requests").unwrap(),
            title: "Quorum & Delay".to_owned(),
            description: String::new(),
            entry_step: sid("dual_approval"),
            start_form_schema_id: None,
            nodes: vec![
                WorkflowNode::Approval {
                    id: sid("dual_approval"),
                    title: "2-of-N Governor Approval".to_owned(),
                    assignee: AssigneeTarget::Role(role("data_governor")),
                    quorum: QuorumRule::AtLeast(NonZeroU16::new(2).unwrap()),
                    sod: SodPolicy::NotInitiator,
                    form_schema_id: fid("rev"),
                    sla: None,
                    on_approve: sid("cooldown"),
                    on_reject: sid("rejected"),
                    on_changes_requested: None,
                },
                WorkflowNode::Delay {
                    id: sid("cooldown"),
                    duration_secs: NonZeroU64::new(60).unwrap(),
                    next: sid("done"),
                },
                WorkflowNode::Terminal {
                    id: sid("done"),
                    outcome: TerminalOutcome::Completed,
                },
                WorkflowNode::Terminal {
                    id: sid("rejected"),
                    outcome: TerminalOutcome::Rejected,
                },
            ],
        };

        let def = ValidatedWorkflowDef::parse(raw, &forms).unwrap();
        let t0 = 1_760_000_000;
        let (WorkflowTransitionResult::RemainsActive(active), _) = WorkflowInstance::<Pending>::new(
            WorkflowInstanceId::parse("wf-qd-1").unwrap(),
            "caspian",
            &def,
            user("bob"),
            DomainScope::Enterprise,
            "{}",
            t0,
        )
        .start(&def, t0)
        .unwrap()
        else {
            panic!("expected active");
        };

        let tid = active.active_tasks().next().unwrap().task_id.clone();
        let sub = f_rev
            .parse_submission_json(r#"{"comment":"Looks good"}"#, t0)
            .unwrap();

        // First approval records partial quorum (1/2)
        let (WorkflowTransitionResult::RemainsActive(after_one), _) = active
            .apply_task_submission(
                &def,
                &tid,
                &user("carol"),
                &[role("data_governor")],
                TaskOutcome::Approved,
                Some(&sub),
                t0 + 10,
            )
            .unwrap()
        else {
            panic!("should remain active awaiting 2nd approver");
        };

        // Duplicate actor rejected
        assert!(matches!(
            after_one.clone().apply_task_submission(
                &def,
                &tid,
                &user("carol"),
                &[role("data_governor")],
                TaskOutcome::Approved,
                Some(&sub),
                t0 + 15,
            ),
            Err(WorkflowExecError::DuplicateQuorumActor { .. })
        ));

        // Second distinct approver satisfies quorum -> enters Delay(60s)
        let (WorkflowTransitionResult::RemainsActive(waiting_delay), _) = after_one
            .apply_task_submission(
                &def,
                &tid,
                &user("dave"),
                &[role("data_governor")],
                TaskOutcome::Approved,
                Some(&sub),
                t0 + 20,
            )
            .unwrap()
        else {
            panic!("should wait at Delay");
        };
        let delay_timer = waiting_delay
            .pending_timers()
            .find(|t| t.kind == TimerKind::Delay)
            .unwrap()
            .timer_id
            .clone();

        // Branch 1: firing delay timer completes workflow
        let (WorkflowTransitionResult::Finished(done), _) = waiting_delay
            .clone()
            .fire_due_timer(&def, &delay_timer, t0 + 80)
            .unwrap()
        else {
            panic!("delay should advance to Terminal::Completed");
        };
        assert_eq!(done.outcome(), TerminalOutcome::Completed);

        // Branch 2: cancelling while waiting transitions to Terminal::Cancelled
        let (cancelled, cancel_effects) =
            waiting_delay.cancel(&user("carol"), "superseded", t0 + 30);
        assert_eq!(cancelled.outcome(), TerminalOutcome::Cancelled);
        assert_eq!(cancelled.pending_timers().count(), 0);
        assert!(cancel_effects
            .iter()
            .any(|e| matches!(e, WorkflowEffect::EmitEvent { event_kind, .. } if event_kind == "workflow_cancelled")));
    }

    #[test]
    fn reassign_task_supports_role_and_user_targets_and_clears_claim() {
        let f_rev = review_form("rev", "review.note");
        let forms = forms_map(vec![f_rev]);
        let raw = RawWorkflowDef {
            id: WorkflowDefId::parse("delegation_demo").unwrap(),
            version: WorkflowVersion::try_new(1).unwrap(),
            owner_slice: SliceId::parse("access_requests").unwrap(),
            title: "Delegation Demo".to_owned(),
            description: String::new(),
            entry_step: sid("steward_review"),
            start_form_schema_id: None,
            nodes: vec![
                WorkflowNode::Approval {
                    id: sid("steward_review"),
                    title: "Steward Review".to_owned(),
                    assignee: AssigneeTarget::RoleInScope(role("data_steward")),
                    quorum: QuorumRule::AnyOne,
                    sod: SodPolicy::NotInitiator,
                    form_schema_id: fid("rev"),
                    sla: None,
                    on_approve: sid("done"),
                    on_reject: sid("rejected"),
                    on_changes_requested: None,
                },
                WorkflowNode::Terminal {
                    id: sid("done"),
                    outcome: TerminalOutcome::Completed,
                },
                WorkflowNode::Terminal {
                    id: sid("rejected"),
                    outcome: TerminalOutcome::Rejected,
                },
            ],
        };
        let def = ValidatedWorkflowDef::parse(raw, &forms).unwrap();
        let t0 = 1_760_100_000;
        let (WorkflowTransitionResult::RemainsActive(active), _) = WorkflowInstance::<Pending>::new(
            WorkflowInstanceId::parse("wf-reassign-1").unwrap(),
            "acme",
            &def,
            user("alice"),
            DomainScope::Enterprise,
            "{}",
            t0,
        )
        .start(&def, t0)
        .unwrap()
        else {
            panic!("expected active");
        };

        let tid = active.active_tasks().next().unwrap().task_id.clone();

        // Bob claims the task first (version 1 -> 2)
        let (claimed, _) = active
            .claim_task(&tid, &user("bob"), &[role("data_steward")], t0 + 10)
            .expect("bob claims task");
        assert_eq!(claimed.active_tasks().next().unwrap().claimed_by, Some(user("bob")));
        assert_eq!(claimed.active_tasks().next().unwrap().status, TaskStatus::Claimed);

        // 1. Reassign to a specific user (carol): clears claimed_by, sets assignee_user, clears assignee_role
        let (to_user, effects_user) = claimed
            .reassign_task(
                &def,
                &tid,
                &user("manager"),
                AssigneeTarget::User(user("carol")),
                "  Covering OOO rotation  ",
                t0 + 20,
            )
            .expect("user reassignment succeeds");
        assert_eq!(to_user.version(), 3);
        assert_eq!(to_user.updated_at_unix(), t0 + 20);
        let task_after_user = to_user.active_tasks().next().unwrap();
        assert_eq!(task_after_user.assignee_role, None);
        assert_eq!(task_after_user.assignee_user, Some(user("carol")));
        assert_eq!(task_after_user.claimed_by, None);
        assert_eq!(task_after_user.status, TaskStatus::Open);
        assert_eq!(task_after_user.version, 3);
        assert_eq!(
            effects_user,
            vec![WorkflowEffect::TaskReassigned {
                task_id: tid.clone(),
                step_id: sid("steward_review"),
                previous_role: Some(role("data_steward")),
                previous_user: None,
                new_assignee: AssigneeTarget::User(user("carol")),
                reassigned_by: user("manager"),
                reason: "Covering OOO rotation".to_owned(),
            }]
        );

        // 2. Reassign from user carol to a role (data_owner): sets assignee_role, clears assignee_user
        let (to_role, effects_role) = to_user
            .reassign_task(
                &def,
                &tid,
                &user("carol"),
                AssigneeTarget::Role(role("data_owner")),
                "Escalating to domain owner pool",
                t0 + 30,
            )
            .expect("role reassignment succeeds");
        assert_eq!(to_role.version(), 4);
        assert_eq!(to_role.updated_at_unix(), t0 + 30);
        let task_after_role = to_role.active_tasks().next().unwrap();
        assert_eq!(task_after_role.assignee_role, Some(role("data_owner")));
        assert_eq!(task_after_role.assignee_user, None);
        assert_eq!(task_after_role.claimed_by, None);
        assert_eq!(
            effects_role,
            vec![WorkflowEffect::TaskReassigned {
                task_id: tid,
                step_id: sid("steward_review"),
                previous_role: None,
                previous_user: Some(user("carol")),
                new_assignee: AssigneeTarget::Role(role("data_owner")),
                reassigned_by: user("carol"),
                reason: "Escalating to domain owner pool".to_owned(),
            }]
        );
    }

    #[test]
    fn reassign_task_enforces_sod_and_rejects_invalid_inputs_and_closed_tasks() {
        let f_rev = review_form("rev", "review.note");
        let forms = forms_map(vec![f_rev.clone()]);
        let raw = RawWorkflowDef {
            id: WorkflowDefId::parse("sod_reassign_demo").unwrap(),
            version: WorkflowVersion::try_new(1).unwrap(),
            owner_slice: SliceId::parse("access_requests").unwrap(),
            title: "SoD Reassignment Demo".to_owned(),
            description: String::new(),
            entry_step: sid("step1"),
            start_form_schema_id: None,
            nodes: vec![
                WorkflowNode::Approval {
                    id: sid("step1"),
                    title: "First Review".to_owned(),
                    assignee: AssigneeTarget::Role(role("data_steward")),
                    quorum: QuorumRule::AnyOne,
                    sod: SodPolicy::NotInitiator,
                    form_schema_id: fid("rev"),
                    sla: None,
                    on_approve: sid("step2"),
                    on_reject: sid("rejected"),
                    on_changes_requested: None,
                },
                WorkflowNode::Approval {
                    id: sid("step2"),
                    title: "Second Review".to_owned(),
                    assignee: AssigneeTarget::Role(role("data_owner")),
                    quorum: QuorumRule::AnyOne,
                    sod: SodPolicy::NotActorOf(sid("step1")),
                    form_schema_id: fid("rev"),
                    sla: None,
                    on_approve: sid("done"),
                    on_reject: sid("rejected"),
                    on_changes_requested: None,
                },
                WorkflowNode::Terminal {
                    id: sid("done"),
                    outcome: TerminalOutcome::Completed,
                },
                WorkflowNode::Terminal {
                    id: sid("rejected"),
                    outcome: TerminalOutcome::Rejected,
                },
            ],
        };
        let def = ValidatedWorkflowDef::parse(raw, &forms).unwrap();
        let t0 = 1_760_200_000;
        let (WorkflowTransitionResult::RemainsActive(active), _) = WorkflowInstance::<Pending>::new(
            WorkflowInstanceId::parse("wf-reassign-sod").unwrap(),
            "acme",
            &def,
            user("alice"),
            DomainScope::Enterprise,
            "{}",
            t0,
        )
        .start(&def, t0)
        .unwrap()
        else {
            panic!("expected active");
        };

        let task1_id = active.active_tasks().next().unwrap().task_id.clone();

        // 1. Blank or too-short reason rejected with InvalidInput
        assert!(matches!(
            active.clone().reassign_task(
                &def,
                &task1_id,
                &user("manager"),
                AssigneeTarget::User(user("bob")),
                "   ",
                t0 + 5,
            ),
            Err(WorkflowExecError::InvalidInput(_))
        ));
        assert!(matches!(
            active.clone().reassign_task(
                &def,
                &task1_id,
                &user("manager"),
                AssigneeTarget::User(user("bob")),
                "ok",
                t0 + 5,
            ),
            Err(WorkflowExecError::InvalidInput(_))
        ));

        // 2. Unknown task rejected with TaskNotFound
        let bogus = TaskId::parse("wf-missing-task").unwrap();
        assert_eq!(
            active.clone().reassign_task(
                &def,
                &bogus,
                &user("manager"),
                AssigneeTarget::User(user("bob")),
                "Valid reason here",
                t0 + 5,
            ),
            Err(WorkflowExecError::TaskNotFound(bogus))
        );

        // 3. SoD NotInitiator: cannot reassign step1 to initiator `alice`
        assert!(matches!(
            active.clone().reassign_task(
                &def,
                &task1_id,
                &user("manager"),
                AssigneeTarget::User(user("alice")),
                "Attempting self-approval delegation",
                t0 + 10,
            ),
            Err(WorkflowExecError::SodViolation {
                policy: SodPolicy::NotInitiator,
                actor_id,
                ..
            }) if actor_id == user("alice")
        ));

        // 4. Advance step1 via `bob` -> step1 becomes Completed, step2 opens with NotActorOf(step1)
        let sub = f_rev
            .parse_submission_json(r#"{"comment":"Step 1 approved"}"#, t0 + 15)
            .unwrap();
        let (WorkflowTransitionResult::RemainsActive(stage2), _) = active
            .apply_task_submission(
                &def,
                &task1_id,
                &user("bob"),
                &[role("data_steward")],
                TaskOutcome::Approved,
                Some(&sub),
                t0 + 15,
            )
            .expect("step 1 completes")
        else {
            panic!("expected stage2 active");
        };

        // 5. Reassigning completed task1 fails with TaskNotActive
        assert_eq!(
            stage2.clone().reassign_task(
                &def,
                &task1_id,
                &user("manager"),
                AssigneeTarget::User(user("carol")),
                "Cannot move completed task",
                t0 + 20,
            ),
            Err(WorkflowExecError::TaskNotActive {
                task_id: task1_id,
                status: TaskStatus::Completed,
            })
        );

        // 6. SoD NotActorOf(step1): cannot reassign step2 to `bob` who completed step1
        let task2_id = stage2.active_tasks().next().unwrap().task_id.clone();
        assert!(matches!(
            stage2.clone().reassign_task(
                &def,
                &task2_id,
                &user("manager"),
                AssigneeTarget::User(user("bob")),
                "Trying to delegate stage 2 to stage 1 actor",
                t0 + 25,
            ),
            Err(WorkflowExecError::SodViolation {
                policy: SodPolicy::NotActorOf(prev),
                actor_id,
                ..
            }) if prev == sid("step1") && actor_id == user("bob")
        ));

        // 7. Distinct user `carol` succeeds on step2
        let (reassigned_s2, _) = stage2
            .reassign_task(
                &def,
                &task2_id,
                &user("manager"),
                AssigneeTarget::User(user("carol")),
                "Delegating final signoff to backup owner",
                t0 + 30,
            )
            .expect("distinct user reassignment succeeds");
        assert_eq!(
            reassigned_s2.active_tasks().next().unwrap().assignee_user,
            Some(user("carol"))
        );
    }

    fn build_change_bundle_def() -> ValidatedWorkflowDef {
        let forms = BTreeMap::new();
        let raw = RawWorkflowDef {
            id: WorkflowDefId::parse("governance_change_bundle").unwrap(),
            version: WorkflowVersion::try_new(1).unwrap(),
            owner_slice: SliceId::parse("governance").unwrap(),
            title: "Governance Change Bundle".to_owned(),
            description: "Macro workflow fanning out conditional child governance workflows"
                .to_owned(),
            entry_step: sid("fork_reviews"),
            start_form_schema_id: None,
            nodes: vec![
                WorkflowNode::SubWorkflowFork {
                    id: sid("fork_reviews"),
                    title: "Fan-Out Governance Reviews".to_owned(),
                    branches: vec![
                        SubWorkflowBranch {
                            branch_id: bid("breaking_schema"),
                            child_def_id: WorkflowDefId::parse("breaking_schema_approval").unwrap(),
                            condition: Some(PredicateExpr::BoolTrue {
                                path: StatePath::parse("has_breaking_schema").unwrap(),
                            }),
                        },
                        SubWorkflowBranch {
                            branch_id: bid("semantic_mapping"),
                            child_def_id: WorkflowDefId::parse("semantic_model_approval").unwrap(),
                            condition: Some(PredicateExpr::BoolTrue {
                                path: StatePath::parse("has_semantic_mapping").unwrap(),
                            }),
                        },
                        SubWorkflowBranch {
                            branch_id: bid("cls_review"),
                            child_def_id: WorkflowDefId::parse("cls_policy_review").unwrap(),
                            condition: Some(PredicateExpr::BoolTrue {
                                path: StatePath::parse("has_classification_or_cls").unwrap(),
                            }),
                        },
                    ],
                    join_policy: JoinPolicy::WaitAll,
                    join_next: sid("commit_bundle"),
                    on_child_rejected: sid("bundle_rejected"),
                },
                WorkflowNode::ServiceTask {
                    id: sid("commit_bundle"),
                    title: "Commit Change Bundle".to_owned(),
                    action: ServiceActionSpec::EmitOutboxEvent {
                        topic: "portico.governance.commit_change_bundle".to_owned(),
                    },
                    on_success: sid("bundle_completed"),
                    on_failure: sid("bundle_rejected"),
                },
                WorkflowNode::Terminal {
                    id: sid("bundle_completed"),
                    outcome: TerminalOutcome::Completed,
                },
                WorkflowNode::Terminal {
                    id: sid("bundle_rejected"),
                    outcome: TerminalOutcome::Rejected,
                },
            ],
        };
        let def = ValidatedWorkflowDef::parse(raw, &forms).expect("valid SubWorkflowFork def");
        // Verify JSON serialization + re-parse round-trip
        let reparsed = ValidatedWorkflowDef::from_json_str(
            &def.to_json_str(),
            &def.form_schemas_json_str(),
        )
        .expect("SubWorkflowFork JSON round-trip");
        assert_eq!(reparsed, def);
        def
    }

    #[test]
    fn sub_workflow_fork_validation_rejects_empty_duplicates_missing_targets_and_cycles() {
        let forms = BTreeMap::new();

        // 1. Empty branches rejected
        let empty = RawWorkflowDef {
            id: WorkflowDefId::parse("bad_swf_empty").unwrap(),
            version: WorkflowVersion::try_new(1).unwrap(),
            owner_slice: SliceId::parse("governance").unwrap(),
            title: "Empty".to_owned(),
            description: String::new(),
            entry_step: sid("fork"),
            start_form_schema_id: None,
            nodes: vec![
                WorkflowNode::SubWorkflowFork {
                    id: sid("fork"),
                    title: "Fork".to_owned(),
                    branches: Vec::new(),
                    join_policy: JoinPolicy::WaitAll,
                    join_next: sid("done"),
                    on_child_rejected: sid("rejected"),
                },
                WorkflowNode::Terminal {
                    id: sid("done"),
                    outcome: TerminalOutcome::Completed,
                },
                WorkflowNode::Terminal {
                    id: sid("rejected"),
                    outcome: TerminalOutcome::Rejected,
                },
            ],
        };
        assert!(matches!(
            ValidatedWorkflowDef::parse(empty, &forms),
            Err(WorkflowDefError::InvalidSubWorkflowFork { .. })
        ));

        // 2. Duplicate branch_id rejected
        let dup = RawWorkflowDef {
            id: WorkflowDefId::parse("bad_swf_dup").unwrap(),
            version: WorkflowVersion::try_new(1).unwrap(),
            owner_slice: SliceId::parse("governance").unwrap(),
            title: "Dup".to_owned(),
            description: String::new(),
            entry_step: sid("fork"),
            start_form_schema_id: None,
            nodes: vec![
                WorkflowNode::SubWorkflowFork {
                    id: sid("fork"),
                    title: "Fork".to_owned(),
                    branches: vec![
                        SubWorkflowBranch {
                            branch_id: bid("same"),
                            child_def_id: WorkflowDefId::parse("child_a").unwrap(),
                            condition: None,
                        },
                        SubWorkflowBranch {
                            branch_id: bid("same"),
                            child_def_id: WorkflowDefId::parse("child_b").unwrap(),
                            condition: None,
                        },
                    ],
                    join_policy: JoinPolicy::WaitAll,
                    join_next: sid("done"),
                    on_child_rejected: sid("rejected"),
                },
                WorkflowNode::Terminal {
                    id: sid("done"),
                    outcome: TerminalOutcome::Completed,
                },
                WorkflowNode::Terminal {
                    id: sid("rejected"),
                    outcome: TerminalOutcome::Rejected,
                },
            ],
        };
        assert!(matches!(
            ValidatedWorkflowDef::parse(dup, &forms),
            Err(WorkflowDefError::InvalidSubWorkflowFork { .. })
        ));

        // 3. Self-spawning workflow cycle rejected
        let self_spawn = RawWorkflowDef {
            id: WorkflowDefId::parse("recursive_macro").unwrap(),
            version: WorkflowVersion::try_new(1).unwrap(),
            owner_slice: SliceId::parse("governance").unwrap(),
            title: "Recursive".to_owned(),
            description: String::new(),
            entry_step: sid("fork"),
            start_form_schema_id: None,
            nodes: vec![
                WorkflowNode::SubWorkflowFork {
                    id: sid("fork"),
                    title: "Fork".to_owned(),
                    branches: vec![SubWorkflowBranch {
                        branch_id: bid("self_branch"),
                        child_def_id: WorkflowDefId::parse("recursive_macro").unwrap(),
                        condition: None,
                    }],
                    join_policy: JoinPolicy::WaitAll,
                    join_next: sid("done"),
                    on_child_rejected: sid("rejected"),
                },
                WorkflowNode::Terminal {
                    id: sid("done"),
                    outcome: TerminalOutcome::Completed,
                },
                WorkflowNode::Terminal {
                    id: sid("rejected"),
                    outcome: TerminalOutcome::Rejected,
                },
            ],
        };
        assert!(matches!(
            ValidatedWorkflowDef::parse(self_spawn, &forms),
            Err(WorkflowDefError::InvalidSubWorkflowFork { .. })
        ));

        // 4. Graph cycle looping back into SubWorkflowFork rejected
        let graph_cycle = RawWorkflowDef {
            id: WorkflowDefId::parse("cyclic_swf").unwrap(),
            version: WorkflowVersion::try_new(1).unwrap(),
            owner_slice: SliceId::parse("governance").unwrap(),
            title: "Cyclic".to_owned(),
            description: String::new(),
            entry_step: sid("fork"),
            start_form_schema_id: None,
            nodes: vec![
                WorkflowNode::SubWorkflowFork {
                    id: sid("fork"),
                    title: "Fork".to_owned(),
                    branches: vec![SubWorkflowBranch {
                        branch_id: bid("b1"),
                        child_def_id: WorkflowDefId::parse("child_a").unwrap(),
                        condition: None,
                    }],
                    join_policy: JoinPolicy::WaitAll,
                    join_next: sid("loop_back"),
                    on_child_rejected: sid("rejected"),
                },
                WorkflowNode::Delay {
                    id: sid("loop_back"),
                    duration_secs: NonZeroU64::new(10).unwrap(),
                    next: sid("fork"),
                },
                WorkflowNode::Terminal {
                    id: sid("rejected"),
                    outcome: TerminalOutcome::Rejected,
                },
            ],
        };
        assert!(matches!(
            ValidatedWorkflowDef::parse(graph_cycle, &forms),
            Err(WorkflowDefError::InvalidSubWorkflowFork { .. })
        ));

        // 5. Missing on_child_rejected target rejected
        let missing_reject = RawWorkflowDef {
            id: WorkflowDefId::parse("missing_reject_swf").unwrap(),
            version: WorkflowVersion::try_new(1).unwrap(),
            owner_slice: SliceId::parse("governance").unwrap(),
            title: "Missing Reject".to_owned(),
            description: String::new(),
            entry_step: sid("fork"),
            start_form_schema_id: None,
            nodes: vec![
                WorkflowNode::SubWorkflowFork {
                    id: sid("fork"),
                    title: "Fork".to_owned(),
                    branches: vec![SubWorkflowBranch {
                        branch_id: bid("b1"),
                        child_def_id: WorkflowDefId::parse("child_a").unwrap(),
                        condition: None,
                    }],
                    join_policy: JoinPolicy::WaitAll,
                    join_next: sid("done"),
                    on_child_rejected: sid("ghost"),
                },
                WorkflowNode::Terminal {
                    id: sid("done"),
                    outcome: TerminalOutcome::Completed,
                },
            ],
        };
        assert!(matches!(
            ValidatedWorkflowDef::parse(missing_reject, &forms),
            Err(WorkflowDefError::MissingTransitionTarget { .. })
        ));
    }

    #[test]
    fn sub_workflow_fork_dynamic_activation_wait_all_barrier_and_zero_branch_fallthrough() {
        let def = build_change_bundle_def();
        let t0 = 1_760_300_000;

        // Case A: 0 branches match -> falls through cleanly to join_next (CommitChangeBundle -> Completed)
        let pending_empty = WorkflowInstance::<Pending>::new(
            WorkflowInstanceId::parse("wf-bundle-empty").unwrap(),
            "caspian",
            &def,
            user("alice"),
            DomainScope::Enterprise,
            r#"{"has_breaking_schema":false,"has_semantic_mapping":false,"has_classification_or_cls":false}"#,
            t0,
        );
        let (WorkflowTransitionResult::Finished(done_empty), empty_effects) =
            pending_empty.start(&def, t0).expect("zero-branch fallthrough")
        else {
            panic!("expected immediate completion when 0 sub-workflow branches match");
        };
        assert_eq!(done_empty.outcome(), TerminalOutcome::Completed);
        assert!(empty_effects.iter().any(|e| matches!(
            e,
            WorkflowEffect::ExecuteServiceAction { step_id, .. } if step_id == &sid("commit_bundle")
        )));
        assert!(!empty_effects
            .iter()
            .any(|e| matches!(e, WorkflowEffect::SpawnSubWorkflows { .. })));

        // Case B: 2 of 3 branches match -> spawns only those 2, WaitAll merges context & commits!
        let pending = WorkflowInstance::<Pending>::new(
            WorkflowInstanceId::parse("wf-bundle-1").unwrap(),
            "caspian",
            &def,
            user("alice"),
            DomainScope::Enterprise,
            r#"{"has_breaking_schema":true,"has_semantic_mapping":true,"has_classification_or_cls":false}"#,
            t0,
        );
        let (WorkflowTransitionResult::RemainsActive(mut parent), start_effects) =
            pending.start(&def, t0).expect("start macro bundle")
        else {
            panic!("expected parent waiting on sub-workflows");
        };

        let spawned = start_effects
            .iter()
            .find_map(|e| match e {
                WorkflowEffect::SpawnSubWorkflows { branches, .. } => Some(branches.clone()),
                _ => None,
            })
            .expect("must emit SpawnSubWorkflows effect");
        assert_eq!(spawned.len(), 2);
        assert_eq!(spawned[0].branch_id, bid("breaking_schema"));
        assert_eq!(spawned[1].branch_id, bid("semantic_mapping"));

        let child1_id = WorkflowInstanceId::parse("wf-child-schema-1").unwrap();
        let child2_id = WorkflowInstanceId::parse("wf-child-semantic-1").unwrap();

        parent.register_child_workflow(ChildWorkflowLink {
            branch_id: bid("breaking_schema"),
            child_instance_id: child1_id.clone(),
            child_def_id: WorkflowDefId::parse("breaking_schema_approval").unwrap(),
            status: WorkflowStatus::Waiting,
        });
        parent.register_child_workflow(ChildWorkflowLink {
            branch_id: bid("semantic_mapping"),
            child_instance_id: child2_id.clone(),
            child_def_id: WorkflowDefId::parse("semantic_model_approval").unwrap(),
            status: WorkflowStatus::Waiting,
        });
        assert_eq!(parent.child_workflows().len(), 2);

        // First child completes -> WaitAll keeps parent active and merges context under children.breaking_schema
        let res1 = parent
            .notify_child_terminal(
                &def,
                &child1_id,
                WorkflowStatus::Completed,
                Some(r#"{"approved_by":"dave","ticket":"CHG-101"}"#),
                t0 + 100,
            )
            .expect("first child completion");
        assert!(matches!(res1, WorkflowTransitionResult::RemainsActive(_)));
        assert_eq!(parent.status(), WorkflowStatus::Waiting);

        // Second child completes -> WaitAll barrier satisfied -> CommitChangeBundle fires -> Completed!
        let (res2, effects2) = parent
            .notify_child_terminal_with_effects(
                &def,
                &child2_id,
                WorkflowStatus::Completed,
                Some(r#"{"approved_by":"elena","model_version":"2.0.0"}"#),
                t0 + 200,
            )
            .expect("second child completion");
        let WorkflowTransitionResult::Finished(done) = res2 else {
            panic!("expected parent bundle to complete after all children completed");
        };
        assert_eq!(done.outcome(), TerminalOutcome::Completed);
        assert!(effects2.iter().any(|e| matches!(
            e,
            WorkflowEffect::ExecuteServiceAction { step_id, .. } if step_id == &sid("commit_bundle")
        )));
        assert!(effects2.iter().any(|e| matches!(
            e,
            WorkflowEffect::WriteOutbox { topic, .. } if topic == "portico.governance.commit_change_bundle"
        )));

        let final_state = JsonValue::parse(done.state_json()).unwrap();
        assert_eq!(
            final_state
                .get_path(&StatePath::parse("children.breaking_schema.ticket").unwrap())
                .and_then(JsonValue::as_str),
            Some("CHG-101")
        );
        assert_eq!(
            final_state
                .get_path(&StatePath::parse("children.semantic_mapping.model_version").unwrap())
                .and_then(JsonValue::as_str),
            Some("2.0.0")
        );

        // Verify snapshot linkage and ChildWorkflowLink JSON round-trip
        let snap = done.to_snapshot();
        assert_eq!(snap.child_workflows.len(), 2);
        for link in &snap.child_workflows {
            let round = ChildWorkflowLink::from_json_value(&link.to_json_value()).unwrap();
            assert_eq!(&round, link);
        }
    }

    #[test]
    fn sub_workflow_fork_single_child_rejection_halts_parent_bundle() {
        let def = build_change_bundle_def();
        let t0 = 1_760_400_000;

        let pending = WorkflowInstance::<Pending>::new(
            WorkflowInstanceId::parse("wf-bundle-reject").unwrap(),
            "caspian",
            &def,
            user("alice"),
            DomainScope::Enterprise,
            r#"{"has_breaking_schema":true,"has_semantic_mapping":true,"has_classification_or_cls":false}"#,
            t0,
        );
        let (WorkflowTransitionResult::RemainsActive(mut parent), _) =
            pending.start(&def, t0).expect("start")
        else {
            panic!("expected active");
        };

        let child1_id = WorkflowInstanceId::parse("wf-child-rej-1").unwrap();
        let child2_id = WorkflowInstanceId::parse("wf-child-rej-2").unwrap();
        parent.register_child_workflow(ChildWorkflowLink {
            branch_id: bid("breaking_schema"),
            child_instance_id: child1_id.clone(),
            child_def_id: WorkflowDefId::parse("breaking_schema_approval").unwrap(),
            status: WorkflowStatus::Waiting,
        });
        parent.register_child_workflow(ChildWorkflowLink {
            branch_id: bid("semantic_mapping"),
            child_instance_id: child2_id,
            child_def_id: WorkflowDefId::parse("semantic_model_approval").unwrap(),
            status: WorkflowStatus::Waiting,
        });

        // Single child rejection immediately routes parent to `on_child_rejected` -> Terminal(Rejected)!
        let (res, effects) = parent
            .notify_child_terminal_with_effects(
                &def,
                &child1_id,
                WorkflowStatus::Rejected,
                None,
                t0 + 50,
            )
            .expect("child rejection");
        let WorkflowTransitionResult::Finished(rejected_parent) = res else {
            panic!("expected parent to terminate as Rejected");
        };
        assert_eq!(rejected_parent.outcome(), TerminalOutcome::Rejected);
        assert!(!effects.iter().any(|e| matches!(
            e,
            WorkflowEffect::ExecuteServiceAction { step_id, .. } if step_id == &sid("commit_bundle")
        )));
    }
}
