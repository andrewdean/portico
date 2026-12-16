//! Brand-neutral SSR page handlers and JSON REST APIs for Persona Landing Pages
//! and the Durable Workflow Engine (`portico-web`).

use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use portico_core::{
    ActionName, AssigneeTarget, AuditDecision, BranchId, ChildWorkflowLink, CompositionPolicy,
    DomainScope, FormSchema, FormSchemaId, RoleName, RoleRegistry, ServiceActionSpec, SliceId,
    StepId, SubWorkflowBranch, TaskId, TaskOutcome, TaskStatus, TimerKind, UserId,
    ValidatedWorkflowDef, WidgetRuntime, WorkflowDefId, WorkflowEffect, WorkflowExecError,
    WorkflowInstanceId, WorkflowNode, WorkflowStatus,
};
use portico_kernel::{
    FiredTimerReport, WorkflowEventRecord, WorkflowInstanceView, WorkflowStoreError,
    WorkflowTaskView,
};
use serde::Deserialize;

use crate::handlers::{
    PageQuery, PortalSseEvent, PortalState, jwt_unauthorized_json, parse_mfe_override,
};
use crate::persona::{
    PersonaExperienceMeta, PersonaExperienceSpec, PersonaPortletSlot, PersonaSectionSpec,
    ResolvedPersonaChoice, resolve_active_persona,
};
use crate::principal::ResolvedPrincipal;
use crate::proxy::fetch_render_slot_ssr_html;
use crate::registry::CatalogWidget;
use crate::views::{
    HydratedPersonaSlot, PersonaHomeRenderContext, WorkflowsConsoleRenderContext,
    render_persona_home_body, render_workflow_detail_body_with_parent,
    render_workflows_console_body,
};

// ---------------------------------------------------------------------------
// Request Query & Body DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, Default)]
pub struct WorkflowsConsoleQuery {
    pub principal: Option<String>,
    pub tenant: Option<String>,
    #[serde(rename = "mfe-override")]
    pub mfe_override: Option<String>,
    pub instance: Option<String>,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct PersonaExperienceQuery {
    pub principal: Option<String>,
    pub tenant: Option<String>,
    pub persona: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct WorkflowTasksQuery {
    pub principal: Option<String>,
    pub tenant: Option<String>,
    pub all: Option<String>,
    pub include_closed: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct StartWorkflowRequest {
    #[serde(alias = "definition_id", alias = "id")]
    pub def_id: String,
    #[serde(default, alias = "initial_values")]
    pub values: Option<serde_json::Value>,
    #[serde(default, alias = "domain_scope")]
    pub scope: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize, Default)]
pub struct CancelWorkflowRequest {
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SubmitTaskRequest {
    pub outcome: String,
    #[serde(default)]
    pub values: Option<serde_json::Value>,
    #[serde(default)]
    pub expected_version: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct ReassignWorkflowTaskRequest {
    #[serde(default)]
    pub target_role: Option<String>,
    #[serde(default)]
    pub target_user: Option<String>,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub expected_version: Option<u64>,
}

#[derive(Debug, Deserialize, Default)]
pub struct TimerTickRequest {
    #[serde(default)]
    pub advance_secs: u64,
}

// ---------------------------------------------------------------------------
// Pure Helpers (Authz, Parsing, JSON Serialization)
// ---------------------------------------------------------------------------

fn parse_bool_flag(raw: Option<&str>) -> bool {
    raw.map(str::trim).is_some_and(|v| {
        v.eq_ignore_ascii_case("1")
            || v.eq_ignore_ascii_case("true")
            || v.eq_ignore_ascii_case("yes")
    })
}

fn effective_roles_vec(resolved: &ResolvedPrincipal) -> Vec<RoleName> {
    RoleRegistry::default_portico()
        .effective_roles(&resolved.subject_roles)
        .into_iter()
        .collect()
}

fn actor_user_id(resolved: &ResolvedPrincipal) -> UserId {
    UserId::parse(resolved.principal.actor_id())
        .or_else(|_| UserId::parse(&resolved.principal_slug))
        .unwrap_or_else(|_| UserId::parse("anonymous").expect("constant valid user"))
}

fn parse_task_outcome(raw: &str) -> Result<TaskOutcome, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "approved" | "approve" => Ok(TaskOutcome::Approved),
        "rejected" | "reject" => Ok(TaskOutcome::Rejected),
        "changes_requested" | "request_changes" => Ok(TaskOutcome::ChangesRequested),
        "acknowledged" | "acknowledge" => Ok(TaskOutcome::Acknowledged),
        "completed" | "complete" | "submit" => Ok(TaskOutcome::Completed),
        other => Err(format!(
            "unsupported task outcome '{other}' (expected approved, rejected, changes_requested, acknowledged, or completed)"
        )),
    }
}

fn parse_json_str_or_empty(raw: &str) -> serde_json::Value {
    serde_json::from_str(raw).unwrap_or_else(|_| serde_json::json!({}))
}

fn serialize_domain_scope(scope: &DomainScope) -> serde_json::Value {
    parse_json_str_or_empty(&scope.to_json_str())
}

fn serialize_form_schema(schema: &FormSchema) -> serde_json::Value {
    parse_json_str_or_empty(&schema.to_json_str())
}

fn serialize_definition(def: &ValidatedWorkflowDef) -> serde_json::Value {
    let mut schemas_map = serde_json::Map::new();
    for (fid, schema) in def.form_schemas() {
        schemas_map.insert(fid.as_str().to_owned(), serialize_form_schema(schema));
    }
    let start_form_schema = def
        .start_form_schema_id()
        .and_then(|fid| def.form_schema(fid))
        .map(serialize_form_schema);

    serde_json::json!({
        "id": def.id().as_str(),
        "def_id": def.id().as_str(),
        "version": def.version().get(),
        "owner_slice": def.owner_slice().as_str(),
        "title": def.title(),
        "name": def.title(),
        "description": def.description(),
        "entry_step": def.entry_step().as_str(),
        "start_form_schema_id": def.start_form_schema_id().map(FormSchemaId::as_str),
        "start_form_schema": start_form_schema,
        "form_schemas": serde_json::Value::Object(schemas_map),
        "node_count": def.nodes().count(),
    })
}

fn serialize_task_record(
    task: &portico_core::TaskRecord,
    def_id: &str,
    def_title: &str,
    instance_version: u64,
    allowed_outcomes: &[TaskOutcome],
    read_only: bool,
) -> serde_json::Value {
    let outcomes: Vec<&str> = allowed_outcomes.iter().map(|o| o.as_str()).collect();
    serde_json::json!({
        "task_id": task.task_id.as_str(),
        "instance_id": task.instance_id.as_str(),
        "def_id": def_id,
        "def_title": def_title,
        "workflow_name": def_title,
        "step_id": task.step_id.as_str(),
        "branch_id": task.branch_id.as_str(),
        "task_kind": task.kind.as_str(),
        "kind": task.kind.as_str(),
        "title": task.title,
        "status": task.status.as_str(),
        "escalation_tier": task.escalation_tier,
        "due_at_unix": task.due_at_unix,
        "assignee_role": task.assignee_role.as_ref().map(RoleName::as_str),
        "assignee_user": task.assignee_user.as_ref().map(UserId::as_str),
        "claimed_by": task.claimed_by.as_ref().map(UserId::as_str),
        "completed_by": task.completed_by.as_ref().map(UserId::as_str),
        "outcome": task.outcome.map(TaskOutcome::as_str),
        "allowed_outcomes": outcomes,
        "instance_version": instance_version,
        "domain_scope": serialize_domain_scope(&task.domain_scope),
        "domain_scope_label": task.domain_scope.label(),
        "created_at_unix": task.created_at_unix,
        "completed_at_unix": task.completed_at_unix,
        "read_only": read_only || !task.status.is_active(),
    })
}

fn serialize_task_view_summary(tv: &WorkflowTaskView, read_only: bool) -> serde_json::Value {
    serialize_task_record(
        &tv.task,
        tv.def_id.as_str(),
        &tv.def_title,
        tv.instance_version,
        &tv.allowed_outcomes,
        read_only,
    )
}

fn serialize_task_view_detail(tv: &WorkflowTaskView, read_only: bool) -> serde_json::Value {
    let effective_read_only = read_only || !tv.task.status.is_active();
    let task_summary = serialize_task_view_summary(tv, effective_read_only);
    let form_schema = tv.form_schema.as_ref().map(serialize_form_schema);
    let initial_values = parse_json_str_or_empty(&tv.hydrated_values_json);
    let outcomes: Vec<&str> = tv.allowed_outcomes.iter().map(|o| o.as_str()).collect();

    serde_json::json!({
        "ok": true,
        "task_id": tv.task.task_id.as_str(),
        "instance_id": tv.task.instance_id.as_str(),
        "def_id": tv.def_id.as_str(),
        "definition_id": tv.def_id.as_str(),
        "def_title": tv.def_title,
        "workflow_name": tv.def_title,
        "step_id": tv.task.step_id.as_str(),
        "task_kind": tv.task.kind.as_str(),
        "kind": tv.task.kind.as_str(),
        "title": tv.task.title,
        "status": tv.task.status.as_str(),
        "escalation_tier": tv.task.escalation_tier,
        "due_at_unix": tv.task.due_at_unix,
        "assignee_role": tv.task.assignee_role.as_ref().map(RoleName::as_str),
        "assignee_user": tv.task.assignee_user.as_ref().map(UserId::as_str),
        "claimed_by": tv.task.claimed_by.as_ref().map(UserId::as_str),
        "instance_status": tv.instance_status.as_str(),
        "instance_version": tv.instance_version,
        "domain_scope": serialize_domain_scope(&tv.domain_scope),
        "domain_scope_label": tv.domain_scope.label(),
        "form_schema": form_schema,
        "initial_values": initial_values,
        "allowed_outcomes": outcomes,
        "read_only": effective_read_only,
        "task": task_summary,
    })
}

fn serialize_event_record(ev: &WorkflowEventRecord) -> serde_json::Value {
    serde_json::json!({
        "seq": ev.seq,
        "instance_id": ev.instance_id.as_str(),
        "event_kind": ev.event_kind,
        "step_id": ev.step_id,
        "task_id": ev.task_id,
        "actor_id": ev.actor_id,
        "payload": parse_json_str_or_empty(&ev.payload_json),
        "recorded_at_unix": ev.recorded_at_unix,
    })
}

fn serialize_instance_view(view: &WorkflowInstanceView, read_only: bool) -> serde_json::Value {
    let snap = &view.snapshot;
    let tasks: Vec<serde_json::Value> = view
        .tasks
        .iter()
        .map(|t| {
            serialize_task_record(
                t,
                snap.def_id.as_str(),
                &view.def_title,
                snap.version,
                &[],
                read_only,
            )
        })
        .collect();
    let timers: Vec<serde_json::Value> = view
        .timers
        .iter()
        .map(|tm| {
            serde_json::json!({
                "timer_id": tm.timer_id.as_str(),
                "task_id": tm.task_id.as_ref().map(TaskId::as_str),
                "kind": tm.kind.as_str(),
                "tier": tm.tier,
                "fire_at_unix": tm.fire_at_unix,
                "fired_at_unix": tm.fired_at_unix,
                "cancelled_at_unix": tm.cancelled_at_unix,
                "pending": tm.is_pending(),
            })
        })
        .collect();
    let events: Vec<serde_json::Value> = view.events.iter().map(serialize_event_record).collect();
    let node_summaries: Vec<serde_json::Value> = view
        .node_summaries
        .iter()
        .map(|ns| {
            let next: Vec<&str> = ns.next_steps.iter().map(portico_core::StepId::as_str).collect();
            serde_json::json!({
                "step_id": ns.step_id.as_str(),
                "kind": ns.kind,
                "title": ns.title,
                "status": ns.status,
                "next_steps": next,
            })
        })
        .collect();

    let child_workflows: Vec<serde_json::Value> = snap
        .child_workflows
        .iter()
        .map(|link| {
            serde_json::json!({
                "branch_id": link.branch_id.as_str(),
                "child_instance_id": link.child_instance_id.as_str(),
                "child_def_id": link.child_def_id.as_str(),
                "status": link.status.as_str(),
            })
        })
        .collect();

    serde_json::json!({
        "instance_id": snap.instance_id.as_str(),
        "tenant_id": snap.tenant_id,
        "def_id": snap.def_id.as_str(),
        "def_version": snap.def_version.get(),
        "def_title": view.def_title,
        "status": snap.status.as_str(),
        "version": snap.version,
        "initiator_id": snap.initiator_id.as_str(),
        "domain_scope": serialize_domain_scope(&snap.domain_scope),
        "domain_scope_label": snap.domain_scope.label(),
        "state": parse_json_str_or_empty(&snap.state_json),
        "parent_instance_id": snap.parent_instance_id.as_ref().map(WorkflowInstanceId::as_str),
        "parent_branch_id": snap.parent_branch_id.as_ref().map(BranchId::as_str),
        "child_workflows": child_workflows,
        "tasks": tasks,
        "timers": timers,
        "events": events,
        "node_summaries": node_summaries,
        "started_at_unix": snap.started_at_unix,
        "updated_at_unix": snap.updated_at_unix,
        "completed_at_unix": snap.completed_at_unix,
    })
}

fn serialize_fired_report(report: &FiredTimerReport) -> serde_json::Value {
    serde_json::json!({
        "timer_id": report.timer_id.as_str(),
        "instance_id": report.instance_id.as_str(),
        "task_id": report.task_id.as_ref().map(TaskId::as_str),
        "kind": report.kind.as_str(),
        "tier": report.tier,
        "outcome_summary": report.outcome_summary,
    })
}

fn map_workflow_error(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
    action_str: &str,
    resource: &str,
    err: WorkflowStoreError,
) -> Response {
    match err {
        WorkflowStoreError::ValidationFailed(errs) => {
            let summary = errs
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ");
            let err_list: Vec<serde_json::Value> = errs
                .into_iter()
                .map(|e| {
                    serde_json::json!({
                        "field": e.field.as_str(),
                        "message": e.message,
                    })
                })
                .collect();
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_FORM_VALIDATION",
                    "error": summary,
                    "errors": err_list,
                })),
            )
                .into_response()
        }
        WorkflowStoreError::Conflict {
            expected_version,
            actual_version,
        } => {
            let msg = format!(
                "workflow version conflict: expected {expected_version}, actual {actual_version}"
            );
            (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_WORKFLOW_CONFLICT",
                    "error": msg,
                    "expected_version": expected_version,
                    "actual_version": actual_version,
                })),
            )
                .into_response()
        }
        WorkflowStoreError::Forbidden(msg)
        | WorkflowStoreError::Execution(
            WorkflowExecError::SodViolation { reason: msg, .. }
            | WorkflowExecError::UnauthorizedActor { reason: msg, .. },
        ) => {
            record_workflow_audit(state, resolved, action_str, resource, AuditDecision::Deny, &msg);
            (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_WORKFLOW_FORBIDDEN",
                    "error": msg,
                    "error_reason": msg,
                })),
            )
                .into_response()
        }
        WorkflowStoreError::DefinitionNotFound(msg)
        | WorkflowStoreError::InstanceNotFound(msg)
        | WorkflowStoreError::TaskNotFound(msg) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_WORKFLOW_NOT_FOUND",
                "error": msg,
            })),
        )
            .into_response(),
        WorkflowStoreError::Execution(WorkflowExecError::InvalidInput(msg)) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_WORKFLOW_INVALID_INPUT",
                "error": msg,
            })),
        )
            .into_response(),
        WorkflowStoreError::Execution(exec_err) => {
            let msg = exec_err.to_string();
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_WORKFLOW_EXECUTION",
                    "error": msg,
                })),
            )
                .into_response()
        }
        WorkflowStoreError::InvalidInput(msg) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_WORKFLOW_INVALID_INPUT",
                "error": msg,
            })),
        )
            .into_response(),
        WorkflowStoreError::Storage(msg) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_WORKFLOW_STORAGE",
                "error": msg,
            })),
        )
            .into_response(),
    }
}

fn record_workflow_audit(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
    action_str: &str,
    resource: &str,
    decision: AuditDecision,
    reason: &str,
) -> u64 {
    let action = ActionName::parse(action_str)
        .unwrap_or_else(|_| ActionName::parse("Action::WorkflowAction").expect("valid fallback"));
    state
        .audit
        .record_for_principal(
            &resolved.principal,
            action,
            resource,
            decision,
            Vec::new(),
            reason.to_owned(),
        )
        .sequence
}

fn parse_service_action_from_value(val: &serde_json::Value) -> Option<ServiceActionSpec> {
    let obj = val.as_object()?;
    let kind = obj.get("type").and_then(serde_json::Value::as_str)?;
    match kind {
        "emit_outbox_event" => Some(ServiceActionSpec::EmitOutboxEvent {
            topic: obj
                .get("topic")
                .and_then(serde_json::Value::as_str)?
                .to_owned(),
        }),
        "invoke_slice_webhook" => {
            let slice_raw = obj.get("slice_id").and_then(serde_json::Value::as_str)?;
            let slice_id = SliceId::parse(slice_raw).ok()?;
            let path = obj
                .get("path")
                .and_then(serde_json::Value::as_str)?
                .to_owned();
            Some(ServiceActionSpec::InvokeSliceWebhook { slice_id, path })
        }
        "promote_cedar_policy" => Some(ServiceActionSpec::PromoteCedarPolicy),
        "promote_canary" => Some(ServiceActionSpec::PromoteCanary {
            widget_id: obj
                .get("widget_id")
                .and_then(serde_json::Value::as_str)?
                .to_owned(),
            target_ring: obj
                .get("target_ring")
                .and_then(serde_json::Value::as_str)?
                .to_owned(),
        }),
        "grant_dataset_access" => Some(ServiceActionSpec::GrantDatasetAccess),
        "promote_script" => Some(ServiceActionSpec::PromoteScript {
            script_id: obj
                .get("script_id")
                .and_then(serde_json::Value::as_str)?
                .to_owned(),
        }),
        _ => None,
    }
}

fn resolve_service_action_for_event(
    ev: &WorkflowEventRecord,
    def: Option<&ValidatedWorkflowDef>,
) -> Option<ServiceActionSpec> {
    if !matches!(
        ev.event_kind.as_str(),
        "service_action_requested" | "service_task_executed"
    ) {
        return None;
    }
    let payload = parse_json_str_or_empty(&ev.payload_json);
    if let Some(action) = payload
        .get("action")
        .and_then(parse_service_action_from_value)
        .or_else(|| parse_service_action_from_value(&payload))
    {
        return Some(action);
    }
    let step_id = StepId::parse(ev.step_id.as_str()).ok()?;
    match def?.node(&step_id)? {
        WorkflowNode::ServiceTask { action, .. } => Some(action.clone()),
        _ => None,
    }
}

/// Inspects workflow events appended after `prev_event_seq`, invokes
/// [`PortalExtension::execute_workflow_service_action`] for each `ServiceTask` action,
/// records an immutable `AuditRecord`, and broadcasts SSE updates.
pub(crate) fn run_new_service_actions(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
    view: &WorkflowInstanceView,
    prev_event_seq: u64,
) -> Vec<serde_json::Value> {
    let def = state
        .workflow_store()
        .get_definition(
            &resolved.tenant_id,
            &view.snapshot.def_id,
            view.snapshot.def_version,
        )
        .ok()
        .flatten();
    let iid = view.snapshot.instance_id.as_str();
    let def_id = view.snapshot.def_id.as_str();
    let policy_tag = format!("portico.workflow.{def_id}");
    let audit_action =
        ActionName::parse("Action::WorkflowServiceAction").expect("constant valid action");

    view.events
        .iter()
        .filter(|ev| ev.seq > prev_event_seq)
        .filter_map(|ev| {
            let action = resolve_service_action_for_event(ev, def.as_ref())?;
            let exec_res = state
                .extension
                .execute_workflow_service_action(state, resolved, view, &action);
            match exec_res {
                Ok(details) => {
                    let rec = state.audit.record_for_principal(
                        &resolved.principal,
                        audit_action.clone(),
                        format!("workflow:{iid}"),
                        AuditDecision::Allow,
                        vec![policy_tag.clone()],
                        format!(
                            "executed workflow service action at step '{}' on {iid} ({def_id})",
                            ev.step_id
                        ),
                    );
                    state.broadcast_sse(PortalSseEvent::AuditUpdated {
                        audit_count: state.audit.len(),
                        latest_sequence: rec.sequence,
                        message: format!("Workflow service action executed ({def_id})"),
                    });
                    let mut entry = match details {
                        serde_json::Value::Object(map) => map,
                        other => {
                            let mut map = serde_json::Map::new();
                            map.insert("result".to_owned(), other);
                            map
                        }
                    };
                    entry.insert("ok".to_owned(), serde_json::Value::Bool(true));
                    entry.insert(
                        "step_id".to_owned(),
                        serde_json::Value::String(ev.step_id.clone()),
                    );
                    entry.insert(
                        "event_seq".to_owned(),
                        serde_json::Value::Number(serde_json::Number::from(ev.seq)),
                    );
                    entry.insert(
                        "audit_sequence".to_owned(),
                        serde_json::Value::Number(serde_json::Number::from(rec.sequence)),
                    );
                    Some(serde_json::Value::Object(entry))
                }
                Err(err_msg) => {
                    let rec = state.audit.record_for_principal(
                        &resolved.principal,
                        audit_action.clone(),
                        format!("workflow:{iid}"),
                        AuditDecision::Deny,
                        vec![policy_tag.clone()],
                        format!(
                            "workflow service action failed at step '{}' on {iid}: {err_msg}",
                            ev.step_id
                        ),
                    );
                    state.broadcast_sse(PortalSseEvent::AuditUpdated {
                        audit_count: state.audit.len(),
                        latest_sequence: rec.sequence,
                        message: format!("Workflow service action failed ({def_id})"),
                    });
                    Some(serde_json::json!({
                        "ok": false,
                        "step_id": ev.step_id,
                        "event_seq": ev.seq,
                        "audit_sequence": rec.sequence,
                        "error": err_msg,
                    }))
                }
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Workflow-of-Workflows (SubWorkflowFork / Parent-Child Coordination)
// ---------------------------------------------------------------------------

const MAX_SUBWORKFLOW_SPAWN_DEPTH: usize = 4;

fn active_step_id_for_view(view: &WorkflowInstanceView) -> &str {
    view.tasks
        .iter()
        .find(|t| t.status.is_active())
        .map(|t| t.step_id.as_str())
        .or_else(|| {
            view.node_summaries
                .iter()
                .find(|ns| ns.status == "active")
                .map(|ns| ns.step_id.as_str())
        })
        .unwrap_or("")
}

/// Builds clean initial start values for a spawned child workflow from the parent's `state_json`:
/// 1. Pulls explicit overrides from `context.branch_inputs.<branch_id>` when present.
/// 2. Falls back to top-level `context` fields matching the child definition's `start_form_schema`
///    keys so typed form validation succeeds cleanly (or copies non-internal context keys when
///    the child has no `start_form_schema`).
fn build_child_initial_values_json(
    parent_state_json: &str,
    branch_id: &BranchId,
    child_def: Option<&ValidatedWorkflowDef>,
) -> String {
    let parent_obj = serde_json::from_str::<serde_json::Value>(parent_state_json)
        .ok()
        .and_then(|v| match v {
            serde_json::Value::Object(map) => Some(map),
            _ => None,
        })
        .unwrap_or_default();

    let mut child_map = parent_obj
        .get("branch_inputs")
        .and_then(serde_json::Value::as_object)
        .and_then(|bi| bi.get(branch_id.as_str()))
        .and_then(serde_json::Value::as_object)
        .cloned()
        .unwrap_or_default();

    let start_schema = child_def
        .and_then(|def| def.start_form_schema_id().and_then(|fid| def.form_schema(fid)));

    if let Some(schema) = start_schema {
        for field in &schema.fields {
            let key = field.key.as_str();
            if !child_map.contains_key(key)
                && let Some(val) = parent_obj.get(key)
            {
                child_map.insert(key.to_owned(), val.clone());
            }
        }
    } else if child_map.is_empty() {
        for (k, v) in &parent_obj {
            if !matches!(k.as_str(), "branch_inputs" | "children") {
                child_map.insert(k.clone(), v.clone());
            }
        }
    }

    serde_json::Value::Object(child_map).to_string()
}

fn parse_spawn_branches_from_events(
    events: &[WorkflowEventRecord],
    prev_event_seq: u64,
) -> Vec<(WorkflowInstanceId, Vec<(BranchId, WorkflowDefId)>)> {
    events
        .iter()
        .filter(|ev| ev.seq > prev_event_seq && ev.event_kind == "sub_workflows_spawn_requested")
        .filter_map(|ev| {
            let payload = parse_json_str_or_empty(&ev.payload_json);
            let branches: Vec<(BranchId, WorkflowDefId)> = payload
                .get("branches")
                .and_then(serde_json::Value::as_array)?
                .iter()
                .filter_map(|item| {
                    let bid = item
                        .get("branch_id")
                        .and_then(serde_json::Value::as_str)
                        .and_then(|s| BranchId::parse(s).ok())?;
                    let def_id = item
                        .get("child_def_id")
                        .and_then(serde_json::Value::as_str)
                        .and_then(|s| WorkflowDefId::parse(s).ok())?;
                    Some((bid, def_id))
                })
                .collect();
            (!branches.is_empty()).then_some((ev.instance_id.clone(), branches))
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn spawn_branches_for_parent(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
    parent_view: &mut WorkflowInstanceView,
    branches: &[(BranchId, WorkflowDefId)],
    initiator_id: &UserId,
    now_unix: u64,
    executed_service_actions: &mut Vec<serde_json::Value>,
    depth: usize,
) -> Result<(), WorkflowStoreError> {
    if depth >= MAX_SUBWORKFLOW_SPAWN_DEPTH || branches.is_empty() {
        return Ok(());
    }
    let parent_id = parent_view.snapshot.instance_id.clone();

    for (branch_id, child_def_id) in branches {
        let child_def = state
            .workflow_store()
            .latest_definition(&resolved.tenant_id, child_def_id)
            .ok()
            .flatten();
        let child_initial_json = build_child_initial_values_json(
            &parent_view.snapshot.state_json,
            branch_id,
            child_def.as_ref(),
        );
        let (mut child_view, child_effects) = state.workflow_store().start_child_instance(
            &resolved.tenant_id,
            child_def_id,
            initiator_id.clone(),
            &child_initial_json,
            parent_id.clone(),
            branch_id.clone(),
            now_unix,
        )?;
        executed_service_actions.extend(run_new_service_actions(state, resolved, &child_view, 0));

        let child_iid = child_view.snapshot.instance_id.as_str().to_owned();
        record_workflow_audit(
            state,
            resolved,
            "Action::StartWorkflow",
            &format!("workflow:{child_iid}"),
            AuditDecision::Allow,
            &format!(
                "spawned child workflow {} ({}) for parent {} branch '{}'",
                child_view.def_title,
                child_def_id.as_str(),
                parent_id.as_str(),
                branch_id.as_str(),
            ),
        );
        state.broadcast_workflow_event(
            &resolved.tenant_id,
            &child_iid,
            "started",
            active_step_id_for_view(&child_view),
            initiator_id.as_str(),
        );
        push_workflow_transition_notifications(
            state,
            &resolved.tenant_id,
            &child_view,
            "started",
            initiator_id.as_str(),
            None,
        );

        spawn_sub_workflows_from_effects(
            state,
            resolved,
            &mut child_view,
            &child_effects,
            initiator_id,
            now_unix,
            executed_service_actions,
            depth + 1,
        )?;

        let link = ChildWorkflowLink {
            branch_id: branch_id.clone(),
            child_instance_id: child_view.snapshot.instance_id.clone(),
            child_def_id: child_view.snapshot.def_id.clone(),
            status: child_view.snapshot.status,
        };
        *parent_view =
            state
                .workflow_store()
                .register_child_link(&resolved.tenant_id, &parent_id, link)?;

        if child_view.snapshot.status.terminal_outcome().is_some()
            && let Some(updated_parent) = propagate_child_terminal_to_parent(
                state,
                resolved,
                &child_view,
                now_unix,
                executed_service_actions,
                depth + 1,
            )
        {
            *parent_view = updated_parent;
        }
    }

    state.broadcast_workflow_event(
        &resolved.tenant_id,
        parent_id.as_str(),
        "sub_workflows_spawned",
        active_step_id_for_view(parent_view),
        initiator_id.as_str(),
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn spawn_sub_workflows_from_effects(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
    parent_view: &mut WorkflowInstanceView,
    effects: &[WorkflowEffect],
    initiator_id: &UserId,
    now_unix: u64,
    executed_service_actions: &mut Vec<serde_json::Value>,
    depth: usize,
) -> Result<(), WorkflowStoreError> {
    let branches: Vec<(BranchId, WorkflowDefId)> = effects
        .iter()
        .filter_map(|effect| match effect {
            WorkflowEffect::SpawnSubWorkflows { branches, .. } => Some(
                branches
                    .iter()
                    .map(|b: &SubWorkflowBranch| (b.branch_id.clone(), b.child_def_id.clone()))
                    .collect::<Vec<_>>(),
            ),
            _ => None,
        })
        .flatten()
        .collect();
    spawn_branches_for_parent(
        state,
        resolved,
        parent_view,
        &branches,
        initiator_id,
        now_unix,
        executed_service_actions,
        depth,
    )
}

fn spawn_sub_workflows_from_new_events(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
    parent_view: &mut WorkflowInstanceView,
    prev_event_seq: u64,
    initiator_id: &UserId,
    now_unix: u64,
    executed_service_actions: &mut Vec<serde_json::Value>,
) {
    let requests = parse_spawn_branches_from_events(&parent_view.events, prev_event_seq);
    for (_, branches) in requests {
        let _ = spawn_branches_for_parent(
            state,
            resolved,
            parent_view,
            &branches,
            initiator_id,
            now_unix,
            executed_service_actions,
            0,
        );
    }
}

/// Propagates a child workflow's terminal transition (`Completed`, `Rejected`, `Cancelled`, or
/// `Expired`) back to its parent workflow via [`WorkflowStore::notify_parent_child_terminal`],
/// executing any newly triggered parent `ServiceTask` actions and broadcasting SSE updates.
fn propagate_child_terminal_to_parent(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
    child_view: &WorkflowInstanceView,
    now_unix: u64,
    executed_service_actions: &mut Vec<serde_json::Value>,
    depth: usize,
) -> Option<WorkflowInstanceView> {
    if depth >= MAX_SUBWORKFLOW_SPAWN_DEPTH
        || child_view.snapshot.status.terminal_outcome().is_none()
    {
        return None;
    }
    let parent_id = child_view.snapshot.parent_instance_id.as_ref()?;
    let prev_parent_event_seq = state
        .workflow_store()
        .get_instance(&resolved.tenant_id, parent_id)
        .ok()
        .flatten()
        .map_or(0, |v| v.events.iter().map(|ev| ev.seq).max().unwrap_or(0));

    let Ok(Some((mut parent_view, parent_effects))) =
        state.workflow_store().notify_parent_child_terminal(
            &resolved.tenant_id,
            parent_id,
            &child_view.snapshot.instance_id,
            child_view.snapshot.status,
            Some(child_view.snapshot.state_json.as_str()),
            now_unix,
        )
    else {
        return None;
    };

    executed_service_actions.extend(run_new_service_actions(
        state,
        resolved,
        &parent_view,
        prev_parent_event_seq,
    ));

    let initiator_id = parent_view.snapshot.initiator_id.clone();
    let _ = spawn_sub_workflows_from_effects(
        state,
        resolved,
        &mut parent_view,
        &parent_effects,
        &initiator_id,
        now_unix,
        executed_service_actions,
        depth + 1,
    );

    let parent_instance_str = parent_view.snapshot.instance_id.as_str().to_owned();
    record_workflow_audit(
        state,
        resolved,
        "Action::WorkflowAction",
        &format!("workflow:{parent_instance_str}"),
        AuditDecision::Allow,
        &format!(
            "child workflow {} reached {} -> parent {parent_instance_str} is now {}",
            child_view.snapshot.instance_id.as_str(),
            child_view.snapshot.status.as_str(),
            parent_view.snapshot.status.as_str(),
        ),
    );
    state.broadcast_workflow_event(
        &resolved.tenant_id,
        &parent_instance_str,
        "child_terminal",
        active_step_id_for_view(&parent_view),
        resolved.principal.actor_id(),
    );
    push_workflow_transition_notifications(
        state,
        &resolved.tenant_id,
        &parent_view,
        "child_terminal",
        resolved.principal.actor_id(),
        None,
    );

    if parent_view.snapshot.status.terminal_outcome().is_some()
        && parent_view.snapshot.parent_instance_id.is_some()
    {
        let _ = propagate_child_terminal_to_parent(
            state,
            resolved,
            &parent_view,
            now_unix,
            executed_service_actions,
            depth + 1,
        );
    }

    Some(parent_view)
}

fn task_notification_targets(task: &portico_core::TaskRecord) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(ref uid) = task.assignee_user {
        out.push(format!("user:{}", uid.as_str()));
    }
    if let Some(ref role) = task.assignee_role {
        out.push(role.as_str().to_owned());
    }
    out
}

/// Pushes Valkey-persisted & SSE-broadcast notifications for newly open / escalated workflow
/// tasks (targeted to the assigned role or user) and for terminal workflow outcomes (targeted
/// to the workflow initiator).
pub(crate) fn push_workflow_transition_notifications(
    state: &PortalState,
    tenant_id: &str,
    view: &WorkflowInstanceView,
    event_kind: &str,
    actor_id: &str,
    outcome_label: Option<&str>,
) {
    let iid = view.snapshot.instance_id.as_str();
    let now = state.effective_now_unix();
    let link = format!("/workflows/{iid}");

    // 1. Notify assignees of currently actionable tasks (deduplicated by `wf-task-{task_id}`
    //    with `collect_notifications_for_principal` and pruned on task completion/reassignment).
    for task in &view.tasks {
        let is_actionable = matches!(
            task.status,
            TaskStatus::Open | TaskStatus::Claimed | TaskStatus::Escalated
        );
        if !is_actionable {
            continue;
        }
        let escalated = task.escalation_tier > 0 || task.status == TaskStatus::Escalated;
        let targets = task_notification_targets(task);
        let prefix = if escalated {
            "SLA Escalated"
        } else if event_kind == "started" {
            "New Task"
        } else {
            "Action Required"
        };
        state.push_notification(
            tenant_id,
            crate::handlers::PortalNotification {
                id: format!("wf-task-{}", task.task_id),
                severity: if escalated {
                    "danger".to_owned()
                } else {
                    "warning".to_owned()
                },
                category: "approvals".to_owned(),
                title: format!("{prefix}: {} · {}", view.def_title, task.title),
                message: format!(
                    "Workflow {iid} · status={} · triggered by {actor_id}",
                    task.status.as_str(),
                ),
                link: link.clone(),
                target_roles: targets,
                created_at_unix: task.created_at_unix.max(now),
            },
        );
    }

    // 2. When the workflow reaches a terminal outcome, notify the initiator directly so they
    //    see completion / approval / rejection in their Notification Center.
    if view.snapshot.status.terminal_outcome().is_some() {
        let status_str = view.snapshot.status.as_str();
        let severity = match status_str {
            "completed" => "success",
            "rejected" | "expired" => "danger",
            _ => "info",
        };
        let detail_suffix = outcome_label
            .filter(|s| !s.is_empty())
            .map_or_else(String::new, |o| format!(" (outcome: {o})"));
        state.push_notification(
            tenant_id,
            crate::handlers::PortalNotification {
                id: format!("wf-done-{iid}-{status_str}"),
                severity: severity.to_owned(),
                category: "approvals".to_owned(),
                title: format!("{} · {}", view.def_title, status_str.to_ascii_uppercase()),
                message: format!(
                    "Workflow {iid} reached '{status_str}'{detail_suffix} via {actor_id}."
                ),
                link,
                target_roles: vec![format!("user:{}", view.snapshot.initiator_id.as_str())],
                created_at_unix: now,
            },
        );
    }
}

/// Starts a workflow instance and automatically coordinates any [`WorkflowEffect::SpawnSubWorkflows`]
/// children, parent `ChildWorkflowLink` registrations, `ServiceTask` executions, audit entries,
/// and SSE `WorkflowUpdated` broadcasts.
pub fn start_workflow_with_subworkflows(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
    def_id: &WorkflowDefId,
    scope: DomainScope,
    initial_values_json: &str,
) -> Result<(WorkflowInstanceView, Vec<serde_json::Value>), WorkflowStoreError> {
    let initiator_id = actor_user_id(resolved);
    let now = state.effective_now_unix();
    let (mut view, effects) = state.workflow_store().start_instance_with_effects(
        &resolved.tenant_id,
        def_id,
        &initiator_id,
        scope,
        initial_values_json,
        now,
    )?;

    let iid = view.snapshot.instance_id.as_str().to_owned();
    let mut executed_service_actions = run_new_service_actions(state, resolved, &view, 0);
    record_workflow_audit(
        state,
        resolved,
        "Action::StartWorkflow",
        &format!("workflow:{iid}"),
        AuditDecision::Allow,
        &format!("started workflow {} ({})", view.def_title, def_id.as_str()),
    );
    state.broadcast_workflow_event(
        &resolved.tenant_id,
        &iid,
        "started",
        active_step_id_for_view(&view),
        initiator_id.as_str(),
    );
    push_workflow_transition_notifications(
        state,
        &resolved.tenant_id,
        &view,
        "started",
        initiator_id.as_str(),
        None,
    );

    spawn_sub_workflows_from_effects(
        state,
        resolved,
        &mut view,
        &effects,
        &initiator_id,
        now,
        &mut executed_service_actions,
        0,
    )?;
    state
        .extension
        .on_workflow_instance_updated(state, resolved, &view);

    Ok((view, executed_service_actions))
}

/// Cedar-prunes explicit `PortletGrid` slots and appends any manifest widgets declaring
/// `persona_affinities.contains(persona_id)` that are entitled for `resolved`.
fn resolve_entitled_portlet_slots(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
    persona_id: &str,
    declared_slots: &[PersonaPortletSlot],
    include_manifest_affinities: bool,
) -> Vec<(PersonaPortletSlot, CatalogWidget)> {
    let revocations = state.revocation_store();
    let live_eval = state.live_evaluator();
    let allowed_catalog: Vec<CatalogWidget> = state
        .registry
        .widget_catalog_for_with(&live_eval, resolved, &revocations)
        .into_iter()
        .filter(|cw| crate::feature_flags::is_widget_slice_visible(state, resolved, &cw.slice_id))
        .collect();
    let allowed_by_id: BTreeMap<&str, &CatalogWidget> = allowed_catalog
        .iter()
        .map(|cw| (cw.spec.id.as_str(), cw))
        .collect();

    let mut seen_widgets: BTreeSet<String> = BTreeSet::new();
    let mut out: Vec<(PersonaPortletSlot, CatalogWidget)> = Vec::new();

    for slot in declared_slots {
        if let Some(cw) = allowed_by_id.get(slot.widget_id.as_str()) {
            seen_widgets.insert(slot.widget_id.clone());
            out.push((slot.clone(), (*cw).clone()));
        }
    }

    if include_manifest_affinities {
        for cw in &allowed_catalog {
            let matches_persona = cw
                .spec
                .persona_affinities
                .iter()
                .any(|p| p.eq_ignore_ascii_case(persona_id));
            if matches_persona && seen_widgets.insert(cw.spec.id.clone()) {
                let tile_id = format!("persona-{persona_id}-{}", cw.spec.id);
                let slot = PersonaPortletSlot {
                    tile_id,
                    widget_id: cw.spec.id.clone(),
                    title: format!("{} ({})", cw.spec.id, cw.slice_id),
                    channel: "default".to_owned(),
                    cols: Some(
                cw.spec
                    .sizing
                    .min_cols
                    .clamp(crate::constants::GRID_MIN_COLS, crate::constants::GRID_MAX_COLS),
            ),
                    attrs: BTreeMap::new(),
                };
                out.push((slot, cw.clone()));
            }
        }
    }

    out
}

fn prune_experience_portlets(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
    spec: PersonaExperienceSpec,
) -> PersonaExperienceSpec {
    let persona_id = spec.meta.id.as_str().to_owned();
    let sections = spec
        .sections
        .into_iter()
        .map(|sec| match sec {
            PersonaSectionSpec::PortletGrid {
                title,
                subtitle,
                slots,
                include_manifest_affinities,
            } => {
                let resolved_slots = resolve_entitled_portlet_slots(
                    state,
                    resolved,
                    &persona_id,
                    &slots,
                    include_manifest_affinities,
                )
                .into_iter()
                .map(|(slot, _)| slot)
                .collect();
                PersonaSectionSpec::PortletGrid {
                    title,
                    subtitle,
                    slots: resolved_slots,
                    include_manifest_affinities,
                }
            }
            other => other,
        })
        .collect();

    PersonaExperienceSpec { sections, ..spec }
}

fn default_empty_persona_spec(resolved: &ResolvedPrincipal) -> (ResolvedPersonaChoice, PersonaExperienceSpec) {
    let meta = PersonaExperienceMeta {
        id: portico_core::PersonaId::parse("default").expect("constant valid persona id"),
        label: "Portal Home".to_owned(),
        short_label: "Home".to_owned(),
        tagline: "Role-scoped workspace overview and live workflow inbox.".to_owned(),
        match_roles: resolved.subject_roles.clone(),
        priority: 10,
        visual_accent: resolved.visual_accent,
    };
    let choice = ResolvedPersonaChoice {
        active: meta.clone(),
        eligible: vec![meta.clone()],
    };
    let spec = PersonaExperienceSpec {
        meta,
        scope_label: resolved.scope.label(),
        quick_actions: Vec::new(),
        sections: vec![PersonaSectionSpec::WorkflowInbox {
            title: "My Workflow Inbox".to_owned(),
            subtitle: "Actionable approvals, acknowledgements, and human tasks.".to_owned(),
            show_timer_tick: true,
            include_closed: false,
            empty_message: "No open workflow tasks assigned to your current principal.".to_owned(),
        }],
    };
    (choice, spec)
}

async fn render_persona_page(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
    requested_persona: Option<&str>,
    q: &PageQuery,
) -> Response {
    let metas = state.extension.persona_experiences();
    let mfe_override = parse_mfe_override(q.mfe_override.as_deref());

    let (choice, spec) = if metas.is_empty() {
        if let Some(req) = requested_persona.map(str::trim).filter(|s| !s.is_empty()) {
            let reason = format!("persona '{req}' is not configured on this portal");
            return render_restricted_persona_page(state, resolved, req, &reason, mfe_override.as_ref());
        }
        default_empty_persona_spec(resolved)
    } else {
        let choice = match resolve_active_persona(&metas, resolved, requested_persona) {
            Ok(c) => c,
            Err(reason) => {
                let target = requested_persona.unwrap_or("default");
                record_workflow_audit(
                    state,
                    resolved,
                    "Action::ViewPersona",
                    &format!("persona:{target}"),
                    AuditDecision::Deny,
                    &reason,
                );
                return render_restricted_persona_page(
                    state,
                    resolved,
                    target,
                    &reason,
                    mfe_override.as_ref(),
                );
            }
        };
        let spec = state
            .extension
            .build_persona_experience(state, resolved, &choice.active.id)
            .unwrap_or_else(|| PersonaExperienceSpec {
                meta: choice.active.clone(),
                scope_label: resolved.scope.label(),
                quick_actions: Vec::new(),
                sections: Vec::new(),
            });
        (choice, spec)
    };

    // Hydrate every WorkflowInbox and PortletGrid section cleanly.
    let eff_roles = effective_roles_vec(resolved);
    let mut inbox_tasks_by_section: BTreeMap<usize, Vec<WorkflowTaskView>> = BTreeMap::new();
    let mut portlets_by_section: BTreeMap<usize, Vec<HydratedPersonaSlot>> = BTreeMap::new();

    for (idx, section) in spec.sections.iter().enumerate() {
        match section {
            PersonaSectionSpec::WorkflowInbox { include_closed, .. } => {
                let tasks = state
                    .workflow_store()
                    .list_tasks_for_principal(
                        &resolved.tenant_id,
                        resolved.principal.actor_id(),
                        &eff_roles,
                        &resolved.scope,
                        *include_closed,
                    )
                    .unwrap_or_default();
                inbox_tasks_by_section.insert(idx, tasks);
            }
            PersonaSectionSpec::PortletGrid {
                slots,
                include_manifest_affinities,
                ..
            } => {
                let entitled = resolve_entitled_portlet_slots(
                    state,
                    resolved,
                    choice.active.id.as_str(),
                    slots,
                    *include_manifest_affinities,
                );
                let mut hydrated = Vec::with_capacity(entitled.len());
                for (slot, cw) in entitled {
                    let ssr_html = if cw.spec.runtime == WidgetRuntime::RenderSlot {
                        let sym = slot.attrs.get("symbol").map_or("ALL", String::as_str);
                        Some(fetch_render_slot_ssr_html(state, &cw.slice_id, resolved, sym).await)
                    } else {
                        None
                    };
                    let cols = slot
                .cols
                .unwrap_or(cw.spec.sizing.min_cols)
                .clamp(crate::constants::GRID_MIN_COLS, crate::constants::GRID_MAX_COLS);
                    hydrated.push(HydratedPersonaSlot {
                        tile_id: slot.tile_id,
                        widget_id: slot.widget_id,
                        title: slot.title,
                        channel: slot.channel,
                        cols,
                        attrs: slot.attrs,
                        widget: cw,
                        ssr_html,
                    });
                }
                portlets_by_section.insert(idx, hydrated);
            }
            _ => {}
        }
    }

    let mut page_resolved = resolved.clone();
    page_resolved.visual_accent = choice.active.visual_accent;
    let can_tick_timers = (resolved.is_governor() || !state.require_jwt())
        && state.is_feature_enabled_or("ui.workflows.sla_simulator", resolved, true);

    let scope_href = {
        let tax = state.taxonomy();
        let route = match &page_resolved.scope {
            portico_core::DomainScope::SubDomain { domain, sub_domain } => {
                let d = tax.find_domain(domain);
                let sd = tax.find_sub_domain(sub_domain, d.as_ref().map(|x| &x.id));
                match (d, sd) {
                    (Some(d), Some(sd)) => format!("/domains/{}/{}", d.id.as_str(), sd.id.as_str()),
                    (Some(d), None) => format!("/domains/{}", d.id.as_str()),
                    _ => "/domains".to_owned(),
                }
            }
            portico_core::DomainScope::Domain { domain } => tax
                .find_domain(domain)
                .map_or_else(|| "/domains".to_owned(), |d| format!("/domains/{}", d.id.as_str())),
            _ => "/domains".to_owned(),
        };
        Some(route)
    };

    let revocations = state.revocation_store();
    let live_eval = state.live_evaluator();
    let widget_catalog: Vec<CatalogWidget> = state
        .registry
        .widget_catalog_for_with(&live_eval, &page_resolved, &revocations)
        .into_iter()
        .filter(|cw| {
            crate::feature_flags::is_widget_slice_visible(state, &page_resolved, &cw.slice_id)
        })
        .collect();
    let custom_tabs = crate::handlers::load_sanitized_home_tabs(state, &page_resolved);
    let user_prefs = crate::handlers::load_user_preferences_for(state, &page_resolved);
    let effective_tab = q
        .tab
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            let pref_tab = user_prefs.default_home_tab.trim();
            if !pref_tab.is_empty()
                && pref_tab != crate::constants::HOME_DEFAULT_TAB_ID
                && custom_tabs.iter().any(|t| t.id == pref_tab)
            {
                Some(pref_tab.to_owned())
            } else {
                None
            }
        });

    let body = render_persona_home_body(&PersonaHomeRenderContext {
        choice: &choice,
        spec: &spec,
        resolved: &page_resolved,
        inbox_tasks_by_section: &inbox_tasks_by_section,
        portlets_by_section: &portlets_by_section,
        widget_catalog: &widget_catalog,
        custom_tabs: &custom_tabs,
        active_tab: effective_tab.as_deref(),
        now_unix: state.effective_now_unix(),
        can_tick_timers,
        scope_href,
    });

    let active_path = requested_persona.map_or_else(
        || "/home".to_owned(),
        |p| format!("/home/{p}"),
    );

    let breadcrumb_dynamic = if choice.eligible.len() > 1 {
        choice.active.short_label.as_str()
    } else {
        ""
    };

    state
        .render_shell_html(
            &page_resolved,
            &active_path,
            &choice.active.label,
            "Discover",
            "Home",
            breadcrumb_dynamic,
            CompositionPolicy::Configurable,
            mfe_override.as_ref(),
            &body,
        )
        .into_response()
}

fn render_restricted_persona_page(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
    requested: &str,
    reason: &str,
    mfe_override: Option<&crate::handlers::MfeOverride>,
) -> Response {
    let body = crate::generated::shell_views::render_restricted_persona_card_html(
        crate::generated::shell_views::PersonaRestrictedModel {
            requested: requested.to_owned(),
            reason: reason.to_owned(),
            principal_slug: resolved.principal_slug.clone(),
        },
    );
    let html = state.render_shell_html(
        resolved,
        &format!("/home/{requested}"),
        "Persona Restricted",
        "Discover",
        "Home",
        "Restricted",
        CompositionPolicy::Fixed,
        mfe_override,
        &body,
    );
    (StatusCode::FORBIDDEN, html).into_response()
}

// ---------------------------------------------------------------------------
// SSR Page Handlers
// ---------------------------------------------------------------------------

/// `GET /home` — Role-resolved Persona Landing Page (also mountable at `GET /`).
pub async fn page_persona_home(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );
    render_persona_page(&state, &resolved, None, &q).await
}

/// `GET /home/{persona}` — Explicit persona view (fail-closed `403` when caller lacks entitlement).
pub async fn page_persona_home_by_id(
    State(state): State<PortalState>,
    Path(persona): Path<String>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );
    render_persona_page(&state, &resolved, Some(persona.as_str()), &q).await
}

/// `GET /workflows` — Dedicated Durable Workflows Console with KPI strip, workflow definitions
/// catalog + visual DAG previews, filterable instances table, and live SLA & escalation monitor.
pub async fn page_workflows_console(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<WorkflowsConsoleQuery>,
) -> Response {
    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );
    let mfe_override = parse_mfe_override(q.mfe_override.as_deref());
    let definitions = state
        .workflow_store()
        .list_definitions(&resolved.tenant_id)
        .unwrap_or_default();
    let instances = state
        .workflow_store()
        .list_instances(&resolved.tenant_id)
        .unwrap_or_default();
    let eff_roles = effective_roles_vec(&resolved);
    let caller_open_tasks = state
        .workflow_store()
        .list_tasks_for_principal(
            &resolved.tenant_id,
            resolved.principal.actor_id(),
            &eff_roles,
            &resolved.scope,
            false,
        )
        .unwrap_or_default();
    let all_open_tasks = state
        .workflow_store()
        .list_all_tasks(&resolved.tenant_id, false)
        .unwrap_or_default();
    let can_tick_timers = (resolved.is_governor() || !state.require_jwt())
        && state.is_feature_enabled_or("ui.workflows.sla_simulator", &resolved, true);
    let focused_instance_id = q
        .instance
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let body = render_workflows_console_body(&WorkflowsConsoleRenderContext {
        resolved: &resolved,
        definitions: &definitions,
        instances: &instances,
        caller_open_tasks: &caller_open_tasks,
        all_open_tasks: &all_open_tasks,
        store_backend: state.workflow_store().backend_name(),
        now_unix: state.effective_now_unix(),
        can_tick_timers,
        focused_instance_id,
    });

    state
        .render_shell_html(
            &resolved,
            "/workflows",
            "Workflows Console",
            "Trust",
            "Workflows",
            "",
            CompositionPolicy::Fixed,
            mfe_override.as_ref(),
            &body,
        )
        .into_response()
}

#[derive(Debug, Deserialize, Default)]
pub struct WorkflowInboxFragmentQuery {
    pub principal: Option<String>,
    pub tenant: Option<String>,
    pub persona: Option<String>,
    #[serde(default)]
    pub section: usize,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
}

/// `GET /api/workflows/fragments/inbox` — Pure-Roc `Html` DSL SSR + Datastar/HTMX morphing
/// fragment for a Persona Home Workflow Inbox section.
#[allow(clippy::unused_async)]
pub async fn api_workflows_inbox_fragment(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<WorkflowInboxFragmentQuery>,
) -> Response {
    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );
    let metas = state.extension.persona_experiences();
    let spec = if metas.is_empty() {
        default_empty_persona_spec(&resolved).1
    } else {
        let Ok(choice) = resolve_active_persona(&metas, &resolved, q.persona.as_deref()) else {
            return (StatusCode::FORBIDDEN, "Access denied to persona inbox fragment")
                .into_response();
        };
        state
            .extension
            .build_persona_experience(&state, &resolved, &choice.active.id)
            .unwrap_or_else(|| PersonaExperienceSpec {
                meta: choice.active.clone(),
                scope_label: resolved.scope.label(),
                quick_actions: Vec::new(),
                sections: Vec::new(),
            })
    };

    let Some(PersonaSectionSpec::WorkflowInbox {
        title,
        subtitle,
        show_timer_tick,
        include_closed,
        empty_message,
    }) = spec.sections.get(q.section)
    else {
        return (StatusCode::NOT_FOUND, "Workflow inbox section not found").into_response();
    };

    let eff_roles = effective_roles_vec(&resolved);
    let tasks = state
        .workflow_store()
        .list_tasks_for_principal(
            &resolved.tenant_id,
            resolved.principal.actor_id(),
            &eff_roles,
            &resolved.scope,
            *include_closed,
        )
        .unwrap_or_default();
    let can_tick_timers = (resolved.is_governor() || !state.require_jwt())
        && state.is_feature_enabled_or("ui.workflows.sla_simulator", &resolved, true);
    let active_filter = q.filter.as_deref().unwrap_or("all");
    let query_str = q.q.as_deref().unwrap_or("");
    let html = crate::views::render_workflow_inbox_fragment(
        q.section,
        title,
        subtitle,
        empty_message,
        &tasks,
        &resolved.principal_slug,
        &resolved.tenant_id,
        spec.meta.id.as_str(),
        *show_timer_tick && can_tick_timers,
        resolved.read_only,
        state.effective_now_unix(),
        active_filter,
        query_str,
    );
    crate::roc_html::FragmentHtml::new(html)
        .with_swap("morph")
        .with_target(format!("#portico-wf-inbox-{}", q.section))
        .into_response()
}

/// `GET /api/workflows/fragments/instances` — Pure-Roc `Html` DSL SSR + Datastar/HTMX morphing
/// fragment for the Durable Workflows Console instances table & filter bar.
#[allow(clippy::unused_async)]
pub async fn api_workflows_instances_fragment(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<WorkflowsConsoleQuery>,
) -> Response {
    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );
    let definitions = state
        .workflow_store()
        .list_definitions(&resolved.tenant_id)
        .unwrap_or_default();
    let instances = state
        .workflow_store()
        .list_instances(&resolved.tenant_id)
        .unwrap_or_default();
    let eff_roles = effective_roles_vec(&resolved);
    let caller_open_tasks = state
        .workflow_store()
        .list_tasks_for_principal(
            &resolved.tenant_id,
            resolved.principal.actor_id(),
            &eff_roles,
            &resolved.scope,
            false,
        )
        .unwrap_or_default();
    let all_open_tasks = state
        .workflow_store()
        .list_all_tasks(&resolved.tenant_id, false)
        .unwrap_or_default();
    let can_tick_timers = (resolved.is_governor() || !state.require_jwt())
        && state.is_feature_enabled_or("ui.workflows.sla_simulator", &resolved, true);
    let focused_instance_id = q
        .instance
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let ctx = WorkflowsConsoleRenderContext {
        resolved: &resolved,
        definitions: &definitions,
        instances: &instances,
        caller_open_tasks: &caller_open_tasks,
        all_open_tasks: &all_open_tasks,
        store_backend: state.workflow_store().backend_name(),
        now_unix: state.effective_now_unix(),
        can_tick_timers,
        focused_instance_id,
    };
    let active_filter = q.filter.as_deref().unwrap_or("all");
    let query_str = q.q.as_deref().unwrap_or("");
    let html = crate::views::render_workflow_instances_fragment(&ctx, active_filter, query_str);
    crate::roc_html::FragmentHtml::new(html)
        .with_swap("morph")
        .with_target("#portico-wf-instances-region")
        .into_response()
}

/// `GET /workflows/{instance_id}` — Full visual DAG stepper, task actions, timers, state, and event log.
pub async fn page_workflow_detail(
    State(state): State<PortalState>,
    Path(instance_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );
    let mfe_override = parse_mfe_override(q.mfe_override.as_deref());

    let parsed_id = WorkflowInstanceId::parse(&instance_id).ok();
    let instance_view = parsed_id.and_then(|wf_id| {
        state
            .workflow_store()
            .get_instance(&resolved.tenant_id, &wf_id)
            .ok()
            .flatten()
    });

    let Some(view) = instance_view else {
        let body = crate::generated::shell_views::render_workflow_not_found_card_html(
            crate::generated::shell_views::WorkflowNotFoundModel {
                instance_id: instance_id.clone(),
                principal_slug: resolved.principal_slug.clone(),
            },
        );
        let html: Html<String> = state.render_shell_html(
            &resolved,
            &format!("/workflows/{instance_id}"),
            "Workflow Not Found",
            "Trust",
            "Workflow",
            &instance_id,
            CompositionPolicy::Fixed,
            mfe_override.as_ref(),
            &body,
        );
        return (StatusCode::NOT_FOUND, html).into_response();
    };

    let parent_view = view.snapshot.parent_instance_id.as_ref().and_then(|pid| {
        state
            .workflow_store()
            .get_instance(&resolved.tenant_id, pid)
            .ok()
            .flatten()
    });
    let can_tick_timers = (resolved.is_governor() || !state.require_jwt())
        && state.is_feature_enabled_or("ui.workflows.sla_simulator", &resolved, true);
    let body = render_workflow_detail_body_with_parent(
        &view,
        parent_view.as_ref(),
        &resolved,
        state.effective_now_unix(),
        can_tick_timers,
    );
    let page_title = format!("{} · {}", view.def_title, view.snapshot.instance_id.as_str());

    state
        .render_shell_html(
            &resolved,
            &format!("/workflows/{}", view.snapshot.instance_id.as_str()),
            &page_title,
            "Trust",
            "Workflow",
            view.snapshot.instance_id.as_str(),
            CompositionPolicy::Fixed,
            mfe_override.as_ref(),
            &body,
        )
        .into_response()
}

// ---------------------------------------------------------------------------
// JSON REST API Handlers
// ---------------------------------------------------------------------------

/// `GET /api/persona/experience` — Resolves active & eligible personas plus Cedar-pruned experience spec.
pub async fn api_persona_experience(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PersonaExperienceQuery>,
) -> Response {
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };

    let metas = state.extension.persona_experiences();
    let open_task_count = state.open_workflow_task_count_for(&resolved);

    if metas.is_empty() {
        if let Some(req) = q.persona.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_PERSONA_FORBIDDEN",
                    "error": format!("persona '{req}' is not configured"),
                })),
            )
                .into_response();
        }
        return Json(serde_json::json!({
            "ok": true,
            "active_persona": serde_json::Value::Null,
            "eligible_personas": [],
            "scope": serialize_domain_scope(&resolved.scope),
            "scope_label": resolved.scope.label(),
            "experience": serde_json::Value::Null,
            "open_task_count": open_task_count,
        }))
        .into_response();
    }

    let choice = match resolve_active_persona(&metas, &resolved, q.persona.as_deref()) {
        Ok(c) => c,
        Err(reason) => {
            record_workflow_audit(
                &state,
                &resolved,
                "Action::ViewPersona",
                &format!("persona:{}", q.persona.as_deref().unwrap_or("default")),
                AuditDecision::Deny,
                &reason,
            );
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_PERSONA_FORBIDDEN",
                    "error": reason,
                    "error_reason": reason,
                })),
            )
                .into_response();
        }
    };

    let experience = state
        .extension
        .build_persona_experience(&state, &resolved, &choice.active.id)
        .map(|spec| prune_experience_portlets(&state, &resolved, spec));

    Json(serde_json::json!({
        "ok": true,
        "active_persona": choice.active,
        "eligible_personas": choice.eligible,
        "scope": serialize_domain_scope(&resolved.scope),
        "scope_label": resolved.scope.label(),
        "experience": experience,
        "open_task_count": open_task_count,
    }))
    .into_response()
}

/// `GET /api/workflows/definitions` — Lists registered workflow definitions with parsed `form_schemas`.
pub async fn api_workflow_definitions_list(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };

    match state.workflow_store().list_definitions(&resolved.tenant_id) {
        Ok(defs) => {
            let items: Vec<serde_json::Value> = defs.iter().map(serialize_definition).collect();
            Json(serde_json::json!({
                "ok": true,
                "count": items.len(),
                "definitions": items,
            }))
            .into_response()
        }
        Err(err) => map_workflow_error(
            &state,
            &resolved,
            "Action::ListWorkflowDefinitions",
            "workflow:definitions",
            err,
        ),
    }
}

/// `GET /api/workflows/instances` — Lists workflow instances for the caller's tenant.
pub async fn api_workflow_instances_list(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };

    match state.workflow_store().list_instances(&resolved.tenant_id) {
        Ok(views) => {
            let items: Vec<serde_json::Value> = views
                .iter()
                .map(|v| serialize_instance_view(v, resolved.read_only))
                .collect();
            Json(serde_json::json!({
                "ok": true,
                "count": items.len(),
                "instances": items,
            }))
            .into_response()
        }
        Err(err) => map_workflow_error(
            &state,
            &resolved,
            "Action::ListWorkflowInstances",
            "workflow:instances",
            err,
        ),
    }
}

/// `POST /api/workflows/instances` — Starts a new durable workflow instance (`201 Created`).
pub async fn api_workflow_instances_create(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
    Json(body): Json<StartWorkflowRequest>,
) -> Response {
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };

    let def_id = match WorkflowDefId::parse(body.def_id.trim()) {
        Ok(id) => id,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_WORKFLOW_INVALID_INPUT",
                    "error": err.to_string(),
                })),
            )
                .into_response();
        }
    };

    let scope = match body.scope {
        Some(val) if !val.is_null() => {
            let raw = val.to_string();
            match DomainScope::from_json_str(&raw) {
                Ok(parsed) => parsed,
                Err(err) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({
                            "ok": false,
                            "error_code": "ERR_WORKFLOW_INVALID_INPUT",
                            "error": format!("invalid scope: {err}"),
                        })),
                    )
                        .into_response();
                }
            }
        }
        _ => resolved.scope.clone(),
    };

    let initial_values_json = body
        .values
        .map_or_else(|| "{}".to_owned(), |v| v.to_string());

    match start_workflow_with_subworkflows(
        &state,
        &resolved,
        &def_id,
        scope,
        &initial_values_json,
    ) {
        Ok((view, executed_service_actions)) => {
            let iid = view.snapshot.instance_id.as_str().to_owned();
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "ok": true,
                    "instance_id": iid,
                    "message": format!("Started workflow {}", view.def_title),
                    "instance": serialize_instance_view(&view, resolved.read_only),
                    "executed_service_actions": executed_service_actions,
                })),
            )
                .into_response()
        }
        Err(err) => map_workflow_error(
            &state,
            &resolved,
            "Action::StartWorkflow",
            &format!("workflow_def:{}", def_id.as_str()),
            err,
        ),
    }
}

/// `GET /api/workflows/instances/{instance_id}` — Returns full workflow instance snapshot, tasks, timers, and events.
pub async fn api_workflow_instance_get(
    State(state): State<PortalState>,
    Path(instance_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };

    let wf_id = match WorkflowInstanceId::parse(&instance_id) {
        Ok(id) => id,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_WORKFLOW_INVALID_INPUT",
                    "error": err.to_string(),
                })),
            )
                .into_response();
        }
    };

    match state
        .workflow_store()
        .get_instance(&resolved.tenant_id, &wf_id)
    {
        Ok(Some(view)) => Json(serde_json::json!({
            "ok": true,
            "instance": serialize_instance_view(&view, resolved.read_only),
        }))
        .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_WORKFLOW_NOT_FOUND",
                "error": format!("workflow instance '{instance_id}' not found"),
            })),
        )
            .into_response(),
        Err(err) => map_workflow_error(
            &state,
            &resolved,
            "Action::ViewWorkflow",
            &format!("workflow:{instance_id}"),
            err,
        ),
    }
}

/// `POST /api/workflows/instances/{instance_id}/cancel` — Cancels an active workflow instance.
pub async fn api_workflow_instance_cancel(
    State(state): State<PortalState>,
    Path(instance_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
    body: Option<Json<CancelWorkflowRequest>>,
) -> Response {
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };

    let wf_id = match WorkflowInstanceId::parse(&instance_id) {
        Ok(id) => id,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_WORKFLOW_INVALID_INPUT",
                    "error": err.to_string(),
                })),
            )
                .into_response();
        }
    };

    let actor_id = actor_user_id(&resolved);
    if let Ok(Some(existing)) = state
        .workflow_store()
        .get_instance(&resolved.tenant_id, &wf_id)
        && existing.snapshot.initiator_id != actor_id
        && !resolved.is_governor()
    {
        let reason = format!(
            "only workflow initiator '{}' or an authorized governor may cancel '{instance_id}'",
            existing.snapshot.initiator_id.as_str()
        );
        return map_workflow_error(
            &state,
            &resolved,
            "Action::CancelWorkflow",
            &format!("workflow:{instance_id}"),
            WorkflowStoreError::Forbidden(reason),
        );
    }

    let reason = body
        .and_then(|Json(req)| req.reason)
        .map(|r| r.trim().to_owned())
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| "Cancelled by user".to_owned());

    let now = state.effective_now_unix();
    match state.workflow_store().cancel_instance(
        &resolved.tenant_id,
        &wf_id,
        &actor_id,
        &reason,
        now,
    ) {
        Ok(view) => {
            let mut executed_service_actions = Vec::new();
            record_workflow_audit(
                &state,
                &resolved,
                "Action::CancelWorkflow",
                &format!("workflow:{instance_id}"),
                AuditDecision::Allow,
                &reason,
            );
            state.broadcast_workflow_event(
                &resolved.tenant_id,
                &instance_id,
                "cancelled",
                "",
                actor_id.as_str(),
            );
            for task in &view.tasks {
                state.prune_notification(
                    &resolved.tenant_id,
                    &format!("wf-task-{}", task.task_id),
                );
            }
            push_workflow_transition_notifications(
                &state,
                &resolved.tenant_id,
                &view,
                "cancelled",
                actor_id.as_str(),
                None,
            );
            if view.snapshot.parent_instance_id.is_some() {
                let _ = propagate_child_terminal_to_parent(
                    &state,
                    &resolved,
                    &view,
                    now,
                    &mut executed_service_actions,
                    0,
                );
            }
            Json(serde_json::json!({
                "ok": true,
                "message": format!("Cancelled workflow {instance_id}"),
                "instance": serialize_instance_view(&view, resolved.read_only),
                "executed_service_actions": executed_service_actions,
            }))
            .into_response()
        }
        Err(err) => map_workflow_error(
            &state,
            &resolved,
            "Action::CancelWorkflow",
            &format!("workflow:{instance_id}"),
            err,
        ),
    }
}

/// `GET /api/workflows/tasks` — Lists caller's role/scope-entitled tasks (or all tasks for governors with `?all=1`).
pub async fn api_workflow_tasks_list(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<WorkflowTasksQuery>,
) -> Response {
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };

    let include_closed = parse_bool_flag(q.include_closed.as_deref());
    let list_all = parse_bool_flag(q.all.as_deref()) && resolved.is_governor();
    let res = if list_all {
        state
            .workflow_store()
            .list_all_tasks(&resolved.tenant_id, include_closed)
    } else {
        let eff_roles = effective_roles_vec(&resolved);
        state.workflow_store().list_tasks_for_principal(
            &resolved.tenant_id,
            resolved.principal.actor_id(),
            &eff_roles,
            &resolved.scope,
            include_closed,
        )
    };

    match res {
        Ok(views) => {
            let tasks: Vec<serde_json::Value> = views
                .iter()
                .map(|tv| serialize_task_view_summary(tv, resolved.read_only))
                .collect();
            Json(serde_json::json!({
                "ok": true,
                "count": tasks.len(),
                "tasks": tasks,
            }))
            .into_response()
        }
        Err(err) => map_workflow_error(
            &state,
            &resolved,
            "Action::ListWorkflowTasks",
            "workflow:tasks",
            err,
        ),
    }
}

/// `GET /api/workflows/tasks/{task_id}` — Returns full task detail with parsed `form_schema`, `initial_values`, and `allowed_outcomes`.
pub async fn api_workflow_task_get(
    State(state): State<PortalState>,
    Path(task_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };

    let parsed_id = match TaskId::parse(&task_id) {
        Ok(id) => id,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_WORKFLOW_INVALID_INPUT",
                    "error": err.to_string(),
                })),
            )
                .into_response();
        }
    };

    match state
        .workflow_store()
        .get_task_view(&resolved.tenant_id, &parsed_id)
    {
        Ok(Some(tv)) => Json(serialize_task_view_detail(&tv, resolved.read_only)).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_WORKFLOW_NOT_FOUND",
                "error": format!("workflow task '{task_id}' not found"),
            })),
        )
            .into_response(),
        Err(err) => map_workflow_error(
            &state,
            &resolved,
            "Action::ViewWorkflowTask",
            &format!("workflow_task:{task_id}"),
            err,
        ),
    }
}

/// `POST /api/workflows/tasks/{task_id}/claim` — Claims an open or escalated workflow task for the caller.
pub async fn api_workflow_task_claim(
    State(state): State<PortalState>,
    Path(task_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };

    let parsed_id = match TaskId::parse(&task_id) {
        Ok(id) => id,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_WORKFLOW_INVALID_INPUT",
                    "error": err.to_string(),
                })),
            )
                .into_response();
        }
    };

    let actor_id = actor_user_id(&resolved);
    let eff_roles = effective_roles_vec(&resolved);

    match state.workflow_store().claim_task(
        &resolved.tenant_id,
        &parsed_id,
        &actor_id,
        &eff_roles,
        state.effective_now_unix(),
    ) {
        Ok(tv) => {
            let iid = tv.task.instance_id.as_str().to_owned();
            record_workflow_audit(
                &state,
                &resolved,
                "Action::ClaimWorkflowTask",
                &format!("workflow_task:{task_id}"),
                AuditDecision::Allow,
                &format!("claimed task {task_id} on workflow {iid}"),
            );
            state.broadcast_workflow_event(
                &resolved.tenant_id,
                &iid,
                "claimed",
                tv.task.step_id.as_str(),
                actor_id.as_str(),
            );
            Json(serde_json::json!({
                "ok": true,
                "message": format!("Claimed task {task_id}"),
                "task": serialize_task_view_summary(&tv, resolved.read_only),
            }))
            .into_response()
        }
        Err(err) => map_workflow_error(
            &state,
            &resolved,
            "Action::ClaimWorkflowTask",
            &format!("workflow_task:{task_id}"),
            err,
        ),
    }
}

/// `POST /api/workflows/tasks/{task_id}/submit` — Validates form values, enforces `SoD` & optimistic
/// concurrency, applies the transition, audits, and broadcasts SSE `workflow_updated`.
pub async fn api_workflow_task_submit(
    State(state): State<PortalState>,
    Path(task_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
    Json(body): Json<SubmitTaskRequest>,
) -> Response {
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };

    let parsed_id = match TaskId::parse(&task_id) {
        Ok(id) => id,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_WORKFLOW_INVALID_INPUT",
                    "error": err.to_string(),
                })),
            )
                .into_response();
        }
    };

    let outcome = match parse_task_outcome(&body.outcome) {
        Ok(o) => o,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_WORKFLOW_INVALID_INPUT",
                    "error": msg,
                })),
            )
                .into_response();
        }
    };

    let raw_values_json = body
        .values
        .map_or_else(|| "{}".to_owned(), |v| v.to_string());
    let actor_id = actor_user_id(&resolved);
    let eff_roles = effective_roles_vec(&resolved);

    let prev_event_seq = state
        .workflow_store()
        .get_task_view(&resolved.tenant_id, &parsed_id)
        .ok()
        .flatten()
        .and_then(|tv| {
            state
                .workflow_store()
                .get_instance(&resolved.tenant_id, &tv.task.instance_id)
                .ok()
                .flatten()
        })
        .map_or(0, |v| v.events.iter().map(|ev| ev.seq).max().unwrap_or(0));

    let now = state.effective_now_unix();
    match state.workflow_store().submit_task(
        &resolved.tenant_id,
        &parsed_id,
        &actor_id,
        &eff_roles,
        outcome,
        &raw_values_json,
        body.expected_version,
        now,
    ) {
        Ok(mut view) => {
            let iid = view.snapshot.instance_id.as_str().to_owned();
            let mut executed_service_actions =
                run_new_service_actions(&state, &resolved, &view, prev_event_seq);
            let spawn_initiator = view.snapshot.initiator_id.clone();
            spawn_sub_workflows_from_new_events(
                &state,
                &resolved,
                &mut view,
                prev_event_seq,
                &spawn_initiator,
                now,
                &mut executed_service_actions,
            );
            record_workflow_audit(
                &state,
                &resolved,
                "Action::SubmitWorkflowTask",
                &format!("workflow_task:{task_id}"),
                AuditDecision::Allow,
                &format!(
                    "submitted task {task_id} outcome={} (instance {iid} -> {})",
                    outcome.as_str(),
                    view.snapshot.status.as_str(),
                ),
            );
            let submitted_step_id = view
                .tasks
                .iter()
                .find(|t| t.task_id == parsed_id)
                .map_or("", |t| t.step_id.as_str());
            state.broadcast_workflow_event(
                &resolved.tenant_id,
                &iid,
                "submitted",
                submitted_step_id,
                actor_id.as_str(),
            );
            state.prune_notification(&resolved.tenant_id, &format!("wf-task-{task_id}"));
            push_workflow_transition_notifications(
                &state,
                &resolved.tenant_id,
                &view,
                "submitted",
                actor_id.as_str(),
                Some(outcome.as_str()),
            );
            if view.snapshot.status.terminal_outcome().is_some()
                && view.snapshot.parent_instance_id.is_some()
            {
                let _ = propagate_child_terminal_to_parent(
                    &state,
                    &resolved,
                    &view,
                    now,
                    &mut executed_service_actions,
                    0,
                );
            }
            state
                .extension
                .on_workflow_instance_updated(&state, &resolved, &view);
            Json(serde_json::json!({
                "ok": true,
                "message": format!("Task {task_id} submitted ({})", outcome.as_str()),
                "instance": serialize_instance_view(&view, resolved.read_only),
                "executed_service_actions": executed_service_actions,
            }))
            .into_response()
        }
        Err(err) => map_workflow_error(
            &state,
            &resolved,
            "Action::SubmitWorkflowTask",
            &format!("workflow_task:{task_id}"),
            err,
        ),
    }
}

/// `POST /api/workflows/timers/tick` — Advances simulated clock (when `advance_secs > 0`) and
/// sweeps all due SLA/delay timers. Allowed for governors or dev mode (`!state.require_jwt()`).
pub async fn api_workflow_timers_tick(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
    body: Option<Json<TimerTickRequest>>,
) -> Response {
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };

    if !resolved.is_governor() && state.require_jwt() {
        let reason = "only an authorized governor may tick workflow SLA timers in JWT mode";
        record_workflow_audit(
            &state,
            &resolved,
            "Action::TickWorkflowTimers",
            "workflow:timers",
            AuditDecision::Deny,
            reason,
        );
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_GOVERNOR_REQUIRED",
                "error": reason,
            })),
        )
            .into_response();
    }

    let advance_secs = body.map_or(0, |Json(req)| req.advance_secs);
    let effective_now = if advance_secs > 0 {
        state.advance_sim_clock_secs(advance_secs)
    } else {
        state.effective_now_unix()
    };

    let prev_seq_by_instance: BTreeMap<String, u64> = state
        .workflow_store()
        .list_instances(&resolved.tenant_id)
        .unwrap_or_default()
        .into_iter()
        .map(|v| {
            let max_seq = v.events.iter().map(|ev| ev.seq).max().unwrap_or(0);
            (v.snapshot.instance_id.as_str().to_owned(), max_seq)
        })
        .collect();

    match state.workflow_store().sweep_due_timers(effective_now, 100) {
        Ok(fired) => {
            let mut escalations = 0usize;
            let mut expirations = 0usize;
            let mut reminders = 0usize;
            let mut seen_instances: BTreeSet<String> = BTreeSet::new();
            let mut executed_service_actions: Vec<serde_json::Value> = Vec::new();
            for report in &fired {
                match report.kind {
                    TimerKind::Escalation => escalations += 1,
                    TimerKind::Expiration => expirations += 1,
                    TimerKind::Reminder => reminders += 1,
                    TimerKind::Delay => {}
                }
                let iid_str = report.instance_id.as_str();
                if seen_instances.insert(iid_str.to_owned())
                    && let Ok(Some(mut view)) = state
                        .workflow_store()
                        .get_instance(&resolved.tenant_id, &report.instance_id)
                {
                    let prev_seq = prev_seq_by_instance.get(iid_str).copied().unwrap_or(0);
                    executed_service_actions
                        .extend(run_new_service_actions(&state, &resolved, &view, prev_seq));
                    let spawn_initiator = view.snapshot.initiator_id.clone();
                    spawn_sub_workflows_from_new_events(
                        &state,
                        &resolved,
                        &mut view,
                        prev_seq,
                        &spawn_initiator,
                        effective_now,
                        &mut executed_service_actions,
                    );
                    if view.snapshot.status.terminal_outcome().is_some()
                        && view.snapshot.parent_instance_id.is_some()
                    {
                        let _ = propagate_child_terminal_to_parent(
                            &state,
                            &resolved,
                            &view,
                            effective_now,
                            &mut executed_service_actions,
                            0,
                        );
                    }
                    state
                        .extension
                        .on_workflow_instance_updated(&state, &resolved, &view);
                    push_workflow_transition_notifications(
                        &state,
                        &resolved.tenant_id,
                        &view,
                        "sla_timer_fired",
                        "sla_sweeper",
                        None,
                    );
                }
                record_workflow_audit(
                    &state,
                    &resolved,
                    "Action::TickWorkflowTimers",
                    &format!("workflow:{iid_str}"),
                    AuditDecision::Allow,
                    &report.outcome_summary,
                );
            }
            if !fired.is_empty() {
                for iid_str in &seen_instances {
                    state.broadcast_workflow_event(
                        &resolved.tenant_id,
                        iid_str,
                        "timers_swept",
                        "",
                        resolved.principal.actor_id(),
                    );
                }
            }
            let fired_json: Vec<serde_json::Value> =
                fired.iter().map(serialize_fired_report).collect();
            Json(serde_json::json!({
                "ok": true,
                "effective_now_unix": effective_now,
                "fired_count": fired_json.len(),
                "escalations": escalations,
                "expirations": expirations,
                "reminders": reminders,
                "fired": fired_json,
                "executed_service_actions": executed_service_actions,
            }))
            .into_response()
        }
        Err(err) => map_workflow_error(
            &state,
            &resolved,
            "Action::TickWorkflowTimers",
            "workflow:timers",
            err,
        ),
    }
}

/// `POST /api/workflows/tasks/{task_id}/reassign` — Reassigns or delegates an active workflow task
/// to a target role or user with caller authorization, `SoD` enforcement, optimistic concurrency,
/// immutable audit logging, and live SSE broadcast.
pub async fn api_workflow_reassign_task(
    State(state): State<PortalState>,
    Path(task_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
    Json(payload): Json<ReassignWorkflowTaskRequest>,
) -> Response {
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };

    if resolved.read_only {
        let reason = "read-only impersonation session cannot reassign workflow tasks";
        record_workflow_audit(
            &state,
            &resolved,
            "Action::ReassignWorkflowTask",
            &format!("workflow_task:{task_id}"),
            AuditDecision::Deny,
            reason,
        );
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_IMPERSONATION_READ_ONLY",
                "error": reason,
                "error_reason": reason,
            })),
        )
            .into_response();
    }

    let parsed_id = match TaskId::parse(&task_id) {
        Ok(id) => id,
        Err(err) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_WORKFLOW_INVALID_INPUT",
                    "error": err.to_string(),
                })),
            )
                .into_response();
        }
    };

    let target_user = payload
        .target_user
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let target_role = payload
        .target_role
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let new_assignee = match (target_user, target_role) {
        (Some(u), None) => match UserId::parse(u) {
            Ok(uid) => AssigneeTarget::User(uid),
            Err(err) => {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(serde_json::json!({
                        "ok": false,
                        "error_code": "ERR_WORKFLOW_INVALID_INPUT",
                        "error": format!("invalid target_user: {err}"),
                    })),
                )
                    .into_response();
            }
        },
        (None, Some(r)) => match RoleName::parse(r) {
            Ok(role) => AssigneeTarget::Role(role),
            Err(err) => {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(serde_json::json!({
                        "ok": false,
                        "error_code": "ERR_WORKFLOW_INVALID_INPUT",
                        "error": format!("invalid target_role: {err}"),
                    })),
                )
                    .into_response();
            }
        },
        (Some(_), Some(_)) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_WORKFLOW_INVALID_INPUT",
                    "error": "specify either target_user or target_role, not both",
                })),
            )
                .into_response();
        }
        (None, None) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_WORKFLOW_INVALID_INPUT",
                    "error": "either target_user or target_role must be supplied",
                })),
            )
                .into_response();
        }
    };

    let existing_tv = match state
        .workflow_store()
        .get_task_view(&resolved.tenant_id, &parsed_id)
    {
        Ok(Some(tv)) => tv,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_WORKFLOW_NOT_FOUND",
                    "error": format!("workflow task '{task_id}' not found"),
                })),
            )
                .into_response();
        }
        Err(err) => {
            return map_workflow_error(
                &state,
                &resolved,
                "Action::ReassignWorkflowTask",
                &format!("workflow_task:{task_id}"),
                err,
            );
        }
    };

    let actor_id = actor_user_id(&resolved);
    let caller_actor = resolved.principal.actor_id();
    let caller_slug = resolved.principal_slug.as_str();
    let eff_roles = effective_roles_vec(&resolved);

    let matches_caller = |uid: &UserId| {
        uid == &actor_id || uid.as_str() == caller_actor || uid.as_str() == caller_slug
    };

    let is_assignee_user = existing_tv
        .task
        .assignee_user
        .as_ref()
        .is_some_and(matches_caller);
    let is_claimer = existing_tv
        .task
        .claimed_by
        .as_ref()
        .is_some_and(matches_caller);
    let is_assignee_role = existing_tv
        .task
        .assignee_role
        .as_ref()
        .is_some_and(|role| eff_roles.contains(role));
    let is_initiator = state
        .workflow_store()
        .get_instance(&resolved.tenant_id, &existing_tv.task.instance_id)
        .ok()
        .flatten()
        .is_some_and(|view| matches_caller(&view.snapshot.initiator_id));

    if !(resolved.is_governor()
        || is_assignee_user
        || is_claimer
        || is_assignee_role
        || is_initiator)
    {
        let reason = format!(
            "principal '{}' is not authorized to reassign task '{task_id}'",
            actor_id.as_str()
        );
        return map_workflow_error(
            &state,
            &resolved,
            "Action::ReassignWorkflowTask",
            &format!("workflow_task:{task_id}"),
            WorkflowStoreError::Forbidden(reason),
        );
    }

    let target_label = match &new_assignee {
        AssigneeTarget::User(uid) => format!("user:{}", uid.as_str()),
        AssigneeTarget::Role(role) | AssigneeTarget::RoleInScope(role) => {
            format!("role:{}", role.as_str())
        }
    };

    match state.workflow_store().reassign_task(
        &resolved.tenant_id,
        &parsed_id,
        &actor_id,
        new_assignee,
        &payload.reason,
        payload.expected_version,
        state.effective_now_unix(),
    ) {
        Ok(updated) => {
            let iid = updated.task.instance_id.as_str().to_owned();
            let step_id = updated.task.step_id.as_str().to_owned();
            record_workflow_audit(
                &state,
                &resolved,
                "Action::ReassignWorkflowTask",
                &format!("workflow_task:{task_id}"),
                AuditDecision::Allow,
                &format!(
                    "reassigned task {task_id} on {iid} to {target_label}: {}",
                    payload.reason.trim()
                ),
            );
            state.broadcast_workflow_event(
                &resolved.tenant_id,
                &iid,
                "reassigned",
                &step_id,
                actor_id.as_str(),
            );
            state.prune_notification(&resolved.tenant_id, &format!("wf-task-{task_id}"));
            let target_entries = task_notification_targets(&updated.task);
            state.push_notification(
                &resolved.tenant_id,
                crate::handlers::PortalNotification {
                    id: format!("wf-task-{}", updated.task.task_id),
                    severity: "warning".to_owned(),
                    category: "approvals".to_owned(),
                    title: format!("Reassigned: {} · {}", updated.def_title, updated.task.title),
                    message: format!(
                        "Workflow {} reassigned by {} to {target_label}: {}",
                        updated.task.instance_id,
                        actor_id.as_str(),
                        payload.reason.trim(),
                    ),
                    link: format!("/workflows/{}", updated.task.instance_id),
                    target_roles: target_entries,
                    created_at_unix: state.effective_now_unix(),
                },
            );
            Json(serde_json::json!({
                "ok": true,
                "task": serialize_task_view_summary(&updated, resolved.read_only),
                "message": format!("Reassigned task {task_id} to {target_label}"),
            }))
            .into_response()
        }
        Err(err) => map_workflow_error(
            &state,
            &resolved,
            "Action::ReassignWorkflowTask",
            &format!("workflow_task:{task_id}"),
            err,
        ),
    }
}

fn instance_has_sla_breach(view: &WorkflowInstanceView) -> bool {
    view.snapshot.status == WorkflowStatus::Expired
        || view.tasks.iter().any(|t| {
            matches!(t.status, TaskStatus::Escalated | TaskStatus::Expired)
                || t.escalation_tier > 0
        })
}

fn instance_has_escalation(view: &WorkflowInstanceView) -> bool {
    view.tasks
        .iter()
        .any(|t| t.status == TaskStatus::Escalated || t.escalation_tier > 0)
}

/// Computes structured workflow telemetry, SLA attainment, role load, and top bottleneck steps
/// for `tenant_id` from the live [`portico_kernel::WorkflowStore`].
pub fn compute_workflow_metrics_json(state: &PortalState, tenant_id: &str) -> serde_json::Value {
    let store = state.workflow_store();
    let definitions_count = store.list_definitions(tenant_id).map_or(0, |d| d.len());
    let instances = store.list_instances(tenant_id).unwrap_or_default();

    let (
        mut active,
        mut waiting,
        mut running,
        mut completed,
        mut rejected,
        mut expired,
        mut cancelled,
    ) = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize);

    let mut pending_timers = 0usize;
    let mut escalated_instances = 0usize;
    let mut within_sla_instances = 0usize;
    let mut completed_cycle_sum = 0u64;
    let mut completed_cycle_count = 0u64;

    let (mut open_tasks, mut claimed_tasks, mut escalated_tasks) = (0usize, 0usize, 0usize);
    let mut role_load_map: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut step_load_map: BTreeMap<(String, String), (usize, usize)> = BTreeMap::new();

    for view in &instances {
        match view.snapshot.status {
            WorkflowStatus::Pending => active += 1,
            WorkflowStatus::Running => {
                active += 1;
                running += 1;
            }
            WorkflowStatus::Waiting => {
                active += 1;
                waiting += 1;
            }
            WorkflowStatus::Completed => {
                completed += 1;
                if let Some(done_at) = view.snapshot.completed_at_unix {
                    completed_cycle_sum = completed_cycle_sum
                        .saturating_add(done_at.saturating_sub(view.snapshot.started_at_unix));
                    completed_cycle_count += 1;
                }
            }
            WorkflowStatus::Rejected => rejected += 1,
            WorkflowStatus::Expired => expired += 1,
            WorkflowStatus::Cancelled => cancelled += 1,
        }
        pending_timers += view.timers.iter().filter(|tm| tm.is_pending()).count();
        if instance_has_escalation(view) {
            escalated_instances += 1;
        }
        if !instance_has_sla_breach(view) {
            within_sla_instances += 1;
        }

        // Compute active task metrics directly from `view.tasks` instead of running a
        // redundant second full-tenant `list_all_tasks` query.
        for task in &view.tasks {
            if !task.status.is_active() {
                continue;
            }
            match task.status {
                TaskStatus::Open => open_tasks += 1,
                TaskStatus::Claimed => claimed_tasks += 1,
                TaskStatus::Escalated => escalated_tasks += 1,
                TaskStatus::Completed | TaskStatus::Expired | TaskStatus::Cancelled => {}
            }
            let is_escalated = task.status == TaskStatus::Escalated || task.escalation_tier > 0;
            let role_key = task.assignee_role.as_ref().map_or_else(
                || {
                    task.assignee_user.as_ref().map_or_else(
                        || "unassigned".to_owned(),
                        |uid| format!("user:{}", uid.as_str()),
                    )
                },
                |role| role.as_str().to_owned(),
            );
            let role_entry = role_load_map.entry(role_key).or_insert((0, 0));
            role_entry.0 += 1;
            if is_escalated {
                role_entry.1 += 1;
            }

            let step_entry = step_load_map
                .entry((
                    view.snapshot.def_id.as_str().to_owned(),
                    task.step_id.as_str().to_owned(),
                ))
                .or_insert((0, 0));
            step_entry.0 += 1;
            if is_escalated {
                step_entry.1 += 1;
            }
        }
    }

    let total_instances = instances.len();
    #[allow(clippy::cast_precision_loss)]
    let sla_attainment_pct = if total_instances == 0 {
        100.0
    } else {
        ((within_sla_instances as f64 / total_instances as f64) * 1000.0).round() / 10.0
    };
    let avg_cycle_secs = completed_cycle_sum
        .checked_div(completed_cycle_count)
        .unwrap_or(0);

    let mut role_load_vec: Vec<(String, usize, usize)> = role_load_map
        .into_iter()
        .map(|(role, (open_count, esc_count))| (role, open_count, esc_count))
        .collect();
    role_load_vec.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.0.cmp(&b.0))
    });
    let role_load: Vec<serde_json::Value> = role_load_vec
        .into_iter()
        .map(|(role, open_count, escalated_count)| {
            serde_json::json!({
                "role": role,
                "open_count": open_count,
                "escalated_count": escalated_count,
            })
        })
        .collect();

    let mut bottleneck_vec: Vec<(String, String, usize, usize)> = step_load_map
        .into_iter()
        .map(|((def_id, step_id), (active_count, esc_count))| {
            (def_id, step_id, active_count, esc_count)
        })
        .collect();
    bottleneck_vec.sort_by(|a, b| {
        b.3.cmp(&a.3)
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.1.cmp(&b.1))
    });
    bottleneck_vec.truncate(8);
    let bottleneck_steps: Vec<serde_json::Value> = bottleneck_vec
        .into_iter()
        .map(|(def_id, step_id, active_count, escalated_count)| {
            serde_json::json!({
                "def_id": def_id,
                "step_id": step_id,
                "active_count": active_count,
                "escalated_count": escalated_count,
            })
        })
        .collect();

    serde_json::json!({
        "definitions_count": definitions_count,
        "instances": {
            "total": total_instances,
            "active": active,
            "waiting": waiting,
            "running": running,
            "completed": completed,
            "rejected": rejected,
            "expired": expired,
            "cancelled": cancelled,
        },
        "tasks": {
            "open": open_tasks,
            "claimed": claimed_tasks,
            "escalated": escalated_tasks,
            "total_active": open_tasks + claimed_tasks + escalated_tasks,
        },
        "sla": {
            "pending_timers": pending_timers,
            "escalated_instances": escalated_instances,
            "sla_attainment_pct": sla_attainment_pct,
            "avg_cycle_secs": avg_cycle_secs,
        },
        "role_load": role_load,
        "bottleneck_steps": bottleneck_steps,
    })
}

/// `GET /api/workflows/metrics` — Returns structured durable workflow KPIs, SLA attainment,
/// role queue load, and active bottleneck steps for the caller's tenant.
pub async fn api_workflow_metrics(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };

    let mut metrics = compute_workflow_metrics_json(&state, &resolved.tenant_id);
    if let Some(obj) = metrics.as_object_mut() {
        obj.insert("ok".to_owned(), serde_json::Value::Bool(true));
        obj.insert(
            "tenant_id".to_owned(),
            serde_json::Value::String(resolved.tenant_id),
        );
    }
    Json(metrics).into_response()
}

// ---------------------------------------------------------------------------
// Built-in Workflow MCP Tools (Track 4 — Contextual AI Copilot)
// ---------------------------------------------------------------------------

/// Built-in framework workflow MCP tool descriptors appended to `/api/mcp/tools` and `tools/list`.
pub(crate) fn builtin_workflow_mcp_tool_descriptors() -> Vec<serde_json::Value> {
    vec![
        serde_json::json!({
            "name": "workflows.list_tasks",
            "slice_id": "portico_workflows",
            "description": "List caller's open and escalated durable workflow tasks with SLA due timestamps and allowed outcomes.",
            "action": "Action::ListWorkflowTasks",
            "kind": "read_only",
            "mutating": false,
            "require_human_approval": false,
            "requires_human_approval": false,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "include_closed": {
                        "type": "boolean",
                        "description": "Include completed/closed tasks (defaults to false)."
                    }
                }
            }
        }),
        serde_json::json!({
            "name": "workflows.inspect",
            "slice_id": "portico_workflows",
            "description": "Inspect a durable workflow instance including status, version, active steps, tasks, timers, and recent events.",
            "action": "Action::ViewWorkflow",
            "kind": "read_only",
            "mutating": false,
            "require_human_approval": false,
            "requires_human_approval": false,
            "inputSchema": {
                "type": "object",
                "required": ["instance_id"],
                "properties": {
                    "instance_id": {
                        "type": "string",
                        "description": "Workflow instance identifier to inspect."
                    }
                }
            }
        }),
        serde_json::json!({
            "name": "workflows.start",
            "slice_id": "portico_workflows",
            "description": "Start a new durable workflow instance from a registered definition (mutating — requires Human-in-the-Loop approval).",
            "action": "Action::StartWorkflow",
            "kind": "mutating",
            "mutating": true,
            "require_human_approval": true,
            "requires_human_approval": true,
            "inputSchema": {
                "type": "object",
                "required": ["def_id"],
                "properties": {
                    "def_id": {
                        "type": "string",
                        "description": "Registered workflow definition identifier."
                    },
                    "values": {
                        "type": "object",
                        "description": "Optional initial form/state values matching the workflow's start_form field keys."
                    }
                }
            }
        }),
        serde_json::json!({
            "name": "workflows.list_definitions",
            "slice_id": "portico_workflows",
            "description": "List all registered durable workflow definitions including each def_id, title, description, and required start_form field schema before calling workflows.start.",
            "action": "Action::ViewWorkflow",
            "kind": "read_only",
            "mutating": false,
            "require_human_approval": false,
            "requires_human_approval": false,
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
    ]
}

/// Returns `true` when `tool_name` is handled by the built-in framework workflow MCP provider.
pub(crate) fn is_builtin_workflow_mcp_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "workflows.list_tasks"
            | "workflows.list_definitions"
            | "workflows.inspect"
            | "workflows.start"
    )
}

/// Typed outcome ADT returned by [`invoke_builtin_workflow_mcp_tool`].
#[derive(Debug, Clone)]
pub(crate) enum BuiltinWorkflowToolOutcome {
    Ok {
        tool_name: String,
        slice_id: &'static str,
        audit_sequence: u64,
        structured: serde_json::Value,
    },
    HumanApprovalRequired {
        tool_name: String,
        action: &'static str,
        reason: String,
        audit_sequence: u64,
    },
    Revoked {
        tool_name: String,
        reason: String,
        audit_sequence: u64,
    },
    ReadOnlyForbidden {
        tool_name: String,
        reason: String,
        audit_sequence: u64,
    },
    Error {
        rpc_code: i32,
        portico_code: &'static str,
        message: String,
    },
}

/// Invokes a built-in `workflows.*` MCP tool with OBO revocation, Read-Only Impersonation,
/// HITL human approval enforcement, and immutable `AuditLedger` recording.
pub(crate) fn invoke_builtin_workflow_mcp_tool(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
    tool_name: &str,
    arguments: &serde_json::Value,
    has_human_approval: bool,
) -> BuiltinWorkflowToolOutcome {
    let audit_action_str = match tool_name {
        "workflows.list_tasks" => "Action::ListWorkflowTasks",
        "workflows.inspect" => "Action::ViewWorkflow",
        "workflows.start" => "Action::StartWorkflow",
        _ => "Action::WorkflowAction",
    };

    // 1. Fail-closed OBO revocation check
    if state.is_principal_obo_revoked(resolved) {
        let reason = format!(
            "OBO delegation revoked for principal '{}' invoking MCP tool '{tool_name}'",
            resolved.principal.actor_id()
        );
        let audit_sequence = record_workflow_audit(
            state,
            resolved,
            audit_action_str,
            &format!("mcp:{tool_name}"),
            AuditDecision::Deny,
            &reason,
        );
        return BuiltinWorkflowToolOutcome::Revoked {
            tool_name: tool_name.to_owned(),
            reason,
            audit_sequence,
        };
    }

    match tool_name {
        "workflows.list_definitions" => {
            match state.workflow_store().list_definitions(&resolved.tenant_id) {
                Ok(defs) => {
                    let items: Vec<serde_json::Value> = defs
                        .iter()
                        .map(|d| {
                            let start_fields = d
                                .start_form_schema_id()
                                .and_then(|sid| d.form_schema(sid))
                                .and_then(|form| {
                                    serialize_form_schema(form)
                                        .get("fields")
                                        .cloned()
                                })
                                .unwrap_or_else(|| serde_json::json!([]));
                            serde_json::json!({
                                "def_id": d.id().as_str(),
                                "title": d.title(),
                                "description": d.description(),
                                "start_form_fields": start_fields,
                            })
                        })
                        .collect();
                    let audit_sequence = record_workflow_audit(
                        state,
                        resolved,
                        audit_action_str,
                        "mcp:workflows.list_definitions",
                        AuditDecision::Allow,
                        &format!("Listed {} workflow definitions via MCP", items.len()),
                    );
                    BuiltinWorkflowToolOutcome::Ok {
                        tool_name: tool_name.to_owned(),
                        slice_id: "portico_workflows",
                        audit_sequence,
                        structured: serde_json::json!({
                            "ok": true,
                            "count": items.len(),
                            "definitions": items,
                        }),
                    }
                }
                Err(err) => BuiltinWorkflowToolOutcome::Error {
                    rpc_code: -32000,
                    portico_code: "ERR_WORKFLOW_LIST_DEFINITIONS",
                    message: err.to_string(),
                },
            }
        }
        "workflows.list_tasks" => {
            let include_closed = arguments
                .get("include_closed")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let eff_roles = effective_roles_vec(resolved);
            match state.workflow_store().list_tasks_for_principal(
                &resolved.tenant_id,
                resolved.principal.actor_id(),
                &eff_roles,
                &resolved.scope,
                include_closed,
            ) {
                Ok(views) => {
                    let open_count = views
                        .iter()
                        .filter(|tv| tv.task.status.is_active())
                        .count();
                    let escalated_count = views
                        .iter()
                        .filter(|tv| {
                            tv.task.status == TaskStatus::Escalated || tv.task.escalation_tier > 0
                        })
                        .count();
                    let tasks: Vec<serde_json::Value> = views
                        .iter()
                        .map(|tv| {
                            let outcomes: Vec<&str> =
                                tv.allowed_outcomes.iter().map(|o| o.as_str()).collect();
                            serde_json::json!({
                                "task_id": tv.task.task_id.as_str(),
                                "instance_id": tv.task.instance_id.as_str(),
                                "def_id": tv.def_id.as_str(),
                                "title": tv.task.title,
                                "task_kind": tv.task.kind.as_str(),
                                "status": tv.task.status.as_str(),
                                "escalation_tier": tv.task.escalation_tier,
                                "due_at_unix": tv.task.due_at_unix,
                                "allowed_outcomes": outcomes,
                            })
                        })
                        .collect();
                    let structured = serde_json::json!({
                        "open_count": open_count,
                        "escalated_count": escalated_count,
                        "tasks": tasks,
                    });
                    let act = ActionName::parse(audit_action_str).expect("valid action");
                    let rec = state.audit.record_for_principal(
                        &resolved.principal,
                        act,
                        "mcp:workflows.list_tasks",
                        AuditDecision::Allow,
                        vec!["portico.mcp.workflows".to_owned()],
                        format!(
                            "MCP workflows.list_tasks returned {open_count} open ({escalated_count} escalated) tasks"
                        ),
                    );
                    BuiltinWorkflowToolOutcome::Ok {
                        tool_name: tool_name.to_owned(),
                        slice_id: "portico_workflows",
                        audit_sequence: rec.sequence,
                        structured,
                    }
                }
                Err(err) => BuiltinWorkflowToolOutcome::Error {
                    rpc_code: -32000,
                    portico_code: "ERR_EXECUTION_FAILED",
                    message: err.to_string(),
                },
            }
        }
        "workflows.inspect" => {
            let raw_id = arguments
                .get("instance_id")
                .and_then(serde_json::Value::as_str)
                .map_or("", str::trim);
            let wf_id = match WorkflowInstanceId::parse(raw_id) {
                Ok(id) => id,
                Err(err) => {
                    return BuiltinWorkflowToolOutcome::Error {
                        rpc_code: -32602,
                        portico_code: "ERR_WORKFLOW_INVALID_INPUT",
                        message: format!("invalid instance_id: {err}"),
                    };
                }
            };
            match state
                .workflow_store()
                .get_instance(&resolved.tenant_id, &wf_id)
            {
                Ok(Some(view)) => {
                    let snap = &view.snapshot;
                    let active_steps: Vec<serde_json::Value> = view
                        .node_summaries
                        .iter()
                        .filter(|ns| ns.status == "active")
                        .map(|ns| {
                            serde_json::json!({
                                "step_id": ns.step_id.as_str(),
                                "kind": ns.kind,
                                "title": ns.title,
                                "status": ns.status,
                            })
                        })
                        .collect();
                    let full = serialize_instance_view(&view, resolved.read_only);
                    let recent_events: Vec<serde_json::Value> = view
                        .events
                        .iter()
                        .rev()
                        .take(crate::constants::MAX_RECENT_WORKFLOW_ITEMS)
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                        .map(serialize_event_record)
                        .collect();
                    let structured = serde_json::json!({
                        "instance_id": snap.instance_id.as_str(),
                        "def_id": snap.def_id.as_str(),
                        "def_title": view.def_title,
                        "status": snap.status.as_str(),
                        "version": snap.version,
                        "parent_instance_id": full["parent_instance_id"],
                        "parent_branch_id": full["parent_branch_id"],
                        "child_workflows": full["child_workflows"],
                        "active_steps": active_steps,
                        "tasks": full["tasks"],
                        "timers": full["timers"],
                        "recent_events": recent_events,
                    });
                    let act = ActionName::parse(audit_action_str).expect("valid action");
                    let rec = state.audit.record_for_principal(
                        &resolved.principal,
                        act,
                        format!("workflow:{}", snap.instance_id.as_str()),
                        AuditDecision::Allow,
                        vec!["portico.mcp.workflows".to_owned()],
                        format!("MCP workflows.inspect read {}", snap.instance_id.as_str()),
                    );
                    BuiltinWorkflowToolOutcome::Ok {
                        tool_name: tool_name.to_owned(),
                        slice_id: "portico_workflows",
                        audit_sequence: rec.sequence,
                        structured,
                    }
                }
                Ok(None) => BuiltinWorkflowToolOutcome::Error {
                    rpc_code: -32004,
                    portico_code: "ERR_WORKFLOW_NOT_FOUND",
                    message: format!("workflow instance '{raw_id}' not found"),
                },
                Err(err) => BuiltinWorkflowToolOutcome::Error {
                    rpc_code: -32000,
                    portico_code: "ERR_EXECUTION_FAILED",
                    message: err.to_string(),
                },
            }
        }
        "workflows.start" => {
            // Defense-in-depth read-only impersonation guard (also enforced in middleware).
            if resolved.read_only {
                let reason = "ERR_IMPERSONATION_READ_ONLY: workflows.start is blocked during read-only impersonation";
                let audit_sequence = record_workflow_audit(
                    state,
                    resolved,
                    audit_action_str,
                    "mcp:workflows.start",
                    AuditDecision::Deny,
                    reason,
                );
                return BuiltinWorkflowToolOutcome::ReadOnlyForbidden {
                    tool_name: tool_name.to_owned(),
                    reason: reason.to_owned(),
                    audit_sequence,
                };
            }

            // 1. Pre-validate `def_id` and start-form schema BEFORE pausing for human approval
            //    so invalid inputs fail fast and never cause repeated HITL confirmation loops.
            let raw_def_id = arguments
                .get("def_id")
                .or_else(|| arguments.get("definition_id"))
                .and_then(serde_json::Value::as_str)
                .map_or("", str::trim);
            let def_id = match WorkflowDefId::parse(raw_def_id) {
                Ok(id) => id,
                Err(err) => {
                    return BuiltinWorkflowToolOutcome::Error {
                        rpc_code: -32602,
                        portico_code: "ERR_WORKFLOW_INVALID_INPUT",
                        message: format!(
                            "invalid def_id: {err}. Call workflows.list_definitions to inspect registered workflow definitions."
                        ),
                    };
                }
            };
            let initial_values_json = arguments
                .get("values")
                .or_else(|| arguments.get("initial_values"))
                .map_or_else(|| "{}".to_owned(), ToString::to_string);

            let defs = state
                .workflow_store()
                .list_definitions(&resolved.tenant_id)
                .unwrap_or_default();
            let Some(matched_def) = defs.iter().find(|d| d.id() == &def_id) else {
                let valid_ids: Vec<&str> = defs.iter().map(|d| d.id().as_str()).collect();
                return BuiltinWorkflowToolOutcome::Error {
                    rpc_code: -32602,
                    portico_code: "ERR_WORKFLOW_INVALID_INPUT",
                    message: format!(
                        "Workflow definition '{raw_def_id}' is not registered. Valid def_id values: [{}]. Call workflows.list_definitions to inspect their exact start_form_schema.",
                        valid_ids.join(", ")
                    ),
                };
            };

            if let Some(start_schema_id) = matched_def.start_form_schema_id()
                && let Some(start_form) = matched_def.form_schema(start_schema_id)
                && let Err(errs) =
                    start_form.parse_submission_json(&initial_values_json, state.effective_now_unix())
            {
                let err_list: Vec<String> = errs
                    .iter()
                    .map(|e| format!("{}: {}", e.field.as_str(), e.message))
                    .collect();
                let schema_json = serialize_form_schema(start_form);
                return BuiltinWorkflowToolOutcome::Error {
                    rpc_code: -32602,
                    portico_code: "ERR_WORKFLOW_INVALID_INPUT",
                    message: format!(
                        "Start form validation failed for '{}': [{}]. Required schema (note: entity_ref fields take 'kind:id' e.g. 'dataset:orders' or {{\"kind\":\"dataset\",\"id\":\"orders\"}}): {}",
                        def_id.as_str(),
                        err_list.join("; "),
                        schema_json
                    ),
                };
            }

            // 2. Fail-closed HITL human approval gate — only reached once def_id & values are 100% valid!
            if !has_human_approval {
                let reason = "Tool 'workflows.start' is mutating and requires explicit Human-in-the-Loop approval (has_human_approval: true).";
                let audit_sequence = record_workflow_audit(
                    state,
                    resolved,
                    audit_action_str,
                    "mcp:workflows.start",
                    AuditDecision::Deny,
                    reason,
                );
                return BuiltinWorkflowToolOutcome::HumanApprovalRequired {
                    tool_name: tool_name.to_owned(),
                    action: audit_action_str,
                    reason: reason.to_owned(),
                    audit_sequence,
                };
            }

            match start_workflow_with_subworkflows(
                state,
                resolved,
                &def_id,
                resolved.scope.clone(),
                &initial_values_json,
            ) {
                Ok((view, executed_service_actions)) => {
                    let iid = view.snapshot.instance_id.as_str().to_owned();
                    let act = ActionName::parse(audit_action_str).expect("valid action");
                    let rec = state.audit.record_for_principal(
                        &resolved.principal,
                        act,
                        format!("workflow:{iid}"),
                        AuditDecision::Allow,
                        vec!["portico.mcp.workflows.hitl".to_owned()],
                        format!(
                            "MCP workflows.start (HITL approved) started {} ({}) -> {iid}",
                            view.def_title,
                            def_id.as_str()
                        ),
                    );
                    let open_tasks: Vec<serde_json::Value> = view
                        .tasks
                        .iter()
                        .filter(|t| t.status.is_active())
                        .map(|t| {
                            serde_json::json!({
                                "task_id": t.task_id.as_str(),
                                "step_id": t.step_id.as_str(),
                                "title": t.title,
                                "task_kind": t.kind.as_str(),
                                "status": t.status.as_str(),
                                "due_at_unix": t.due_at_unix,
                            })
                        })
                        .collect();
                    let child_workflows: Vec<serde_json::Value> = view
                        .snapshot
                        .child_workflows
                        .iter()
                        .map(|c| {
                            serde_json::json!({
                                "branch_id": c.branch_id.as_str(),
                                "child_instance_id": c.child_instance_id.as_str(),
                                "child_def_id": c.child_def_id.as_str(),
                                "status": c.status.as_str(),
                            })
                        })
                        .collect();
                    let structured = serde_json::json!({
                        "ok": true,
                        "instance_id": iid,
                        "def_id": view.snapshot.def_id.as_str(),
                        "def_title": view.def_title,
                        "status": view.snapshot.status.as_str(),
                        "version": view.snapshot.version,
                        "child_workflows": child_workflows,
                        "open_tasks": open_tasks,
                        "executed_service_actions": executed_service_actions,
                    });
                    BuiltinWorkflowToolOutcome::Ok {
                        tool_name: tool_name.to_owned(),
                        slice_id: "portico_workflows",
                        audit_sequence: rec.sequence,
                        structured,
                    }
                }
                Err(err) => BuiltinWorkflowToolOutcome::Error {
                    rpc_code: -32000,
                    portico_code: "ERR_EXECUTION_FAILED",
                    message: err.to_string(),
                },
            }
        }
        _ => BuiltinWorkflowToolOutcome::Error {
            rpc_code: -32601,
            portico_code: "ERR_TOOL_NOT_FOUND",
            message: format!("MCP tool '{tool_name}' not found"),
        },
    }
}

/// Dispatches a built-in `workflows.*` MCP JSON-RPC `tools/call` request with OBO revocation,
/// Read-Only Impersonation, HITL human approval enforcement, and immutable audit logging.
pub(crate) fn dispatch_builtin_workflow_mcp_tool(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
    rpc_id: &serde_json::Value,
    tool_name: &str,
    arguments: &serde_json::Value,
    has_human_approval: bool,
) -> Response {
    match invoke_builtin_workflow_mcp_tool(
        state,
        resolved,
        tool_name,
        arguments,
        has_human_approval,
    ) {
        BuiltinWorkflowToolOutcome::Ok {
            tool_name,
            slice_id,
            audit_sequence,
            structured,
        } => {
            let text = structured.to_string();
            Json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "tool_name": tool_name,
                    "slice_id": slice_id,
                    "audit_sequence": audit_sequence,
                    "content": [{ "type": "text", "text": text }],
                    "structuredContent": structured,
                }
            }))
            .into_response()
        }
        BuiltinWorkflowToolOutcome::HumanApprovalRequired {
            tool_name,
            action,
            reason,
            ..
        } => Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "error": {
                "code": -32001,
                "message": reason,
                "data": {
                    "portico_code": "ERR_HUMAN_APPROVAL_REQUIRED",
                    "tool_name": tool_name,
                    "action": action,
                }
            }
        }))
        .into_response(),
        BuiltinWorkflowToolOutcome::Revoked {
            tool_name, reason, ..
        } => Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "error": {
                "code": -32003,
                "message": reason,
                "data": {
                    "portico_code": "ERR_DELEGATION_REVOKED",
                    "tool_name": tool_name,
                }
            }
        }))
        .into_response(),
        BuiltinWorkflowToolOutcome::ReadOnlyForbidden {
            tool_name, reason, ..
        } => (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {
                    "code": -32002,
                    "message": reason,
                    "data": {
                        "portico_code": "ERR_IMPERSONATION_READ_ONLY",
                        "tool_name": tool_name,
                    }
                }
            })),
        )
            .into_response(),
        BuiltinWorkflowToolOutcome::Error {
            rpc_code,
            portico_code,
            message,
        } => Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "error": {
                "code": rpc_code,
                "message": message,
                "data": { "portico_code": portico_code }
            }
        }))
        .into_response(),
    }
}
