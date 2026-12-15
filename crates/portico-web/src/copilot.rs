//! Conversational Multi-Tool AI Copilot backend (`POST /api/copilot/chat`,
//! `POST /api/copilot/chat/stream`, `GET`/`DELETE /api/copilot/history`).
//!
//! Orchestrates 1 to 3 chained MCP tool invocations per user prompt through the
//! real Cedar OBO intersection, `RevocationStore`, HITL approval gates, and
//! immutable `AuditLedger` (`McpGateway::invoke_tool_with` and built-in
//! `workflows.*` MCP tools). Persists bounded per-tenant, per-principal
//! multi-turn session history in Valkey and supports an optional OpenAI-compatible
//! planner via `PORTICO_COPILOT_LLM_URL` with automatic fallback to a fast,
//! deterministic multi-tool intent planner.

use std::collections::BTreeSet;
use std::convert::Infallible;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use portico_core::{ActionName, AuditDecision, RevocationStore};
use portico_kernel::{McpCallRequest, McpCallResult, McpToolSpec};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::extension::McpDispatchError;
use crate::handlers::{
    PageQuery, PortalState, jwt_unauthorized_json, now_unix, parse_http1_response,
    percent_encode_query,
};
use crate::principal::ResolvedPrincipal;
use crate::workflow_handlers::{
    BuiltinWorkflowToolOutcome, builtin_workflow_mcp_tool_descriptors,
    invoke_builtin_workflow_mcp_tool, is_builtin_workflow_mcp_tool,
};

const DETERMINISTIC_PLANNER_MODE: &str = "deterministic-multi-tool";
const MAX_PLANNED_STEPS: usize = 3;
const COPILOT_HISTORY_MAX_MESSAGES: usize = 24;
const COPILOT_HISTORY_TTL_SECS: u64 = 86_400;
const COPILOT_MAX_MESSAGE_BYTES: usize = 4_096;
const COPILOT_STREAM_WORDS_PER_CHUNK: usize = 3;

// ---------------------------------------------------------------------------
// Request, Response & Persisted Session History DTOs
// ---------------------------------------------------------------------------

/// JSON request payload for `POST /api/copilot/chat` and `POST /api/copilot/chat/stream`.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct CopilotChatRequest {
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub principal: Option<String>,
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub active_path: Option<String>,
    #[serde(default)]
    pub active_symbol: Option<String>,
    #[serde(default)]
    pub has_human_approval: bool,
    #[serde(default)]
    pub hitl_confirmed: bool,
    #[serde(default)]
    pub approved_tool: Option<String>,
    #[serde(default)]
    pub approved_args: Option<serde_json::Value>,
}

impl CopilotChatRequest {
    fn is_human_approved(&self) -> bool {
        self.has_human_approval || self.hitl_confirmed
    }
}

/// Execution outcome of a single planned Copilot tool step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CopilotStepStatus {
    Allow,
    HitlRequired,
    Denied,
}

impl CopilotStepStatus {
    const fn decision_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::HitlRequired => "hitl_required",
            Self::Denied => "deny",
        }
    }
}

/// Trace record for one executed MCP tool step inside a Copilot turn.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CopilotStepTrace {
    pub step: usize,
    pub tool: String,
    pub arguments: serde_json::Value,
    pub status: CopilotStepStatus,
    pub audit_sequence: u64,
    pub summary: String,
    pub structured_content: serde_json::Value,
}

/// Clickable relative navigation link synthesized from tool results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopilotDeepLink {
    pub label: String,
    pub href: String,
}

/// Pending Human-in-the-Loop confirmation descriptor for 1-click inline re-execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CopilotHitlPending {
    pub tool: String,
    pub arguments: serde_json::Value,
    pub reason: String,
}

/// Author role of a persisted Copilot conversation turn in Valkey.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CopilotTurnRole {
    User,
    Assistant,
}

/// Compact persisted conversation turn stored per `(tenant_id, principal_id)` in Valkey.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CopilotHistoryTurn {
    pub id: String,
    pub timestamp_unix: u64,
    pub role: CopilotTurnRole,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planner_mode: Option<String>,
    #[serde(default)]
    pub steps: Vec<CopilotStepTrace>,
    #[serde(default)]
    pub links: Vec<CopilotDeepLink>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hitl_pending: Option<CopilotHitlPending>,
}

/// Grounded multi-tool response returned by `POST /api/copilot/chat` and `event: done`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CopilotChatResponse {
    pub ok: bool,
    pub principal: String,
    pub actor_id: String,
    pub tenant_id: String,
    pub planner_mode: String,
    pub answer: String,
    pub steps: Vec<CopilotStepTrace>,
    pub deep_links: Vec<CopilotDeepLink>,
    pub links: Vec<CopilotDeepLink>,
    pub hitl_pending: Option<CopilotHitlPending>,
    pub history_count: usize,
}

// ---------------------------------------------------------------------------
// Internal Planner ADTs & Session Memory Context
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct VisibleTool {
    name: String,
    description: String,
    require_human_approval: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PlannedToolCall {
    tool: String,
    arguments: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PlannedAction {
    InvokeTool(PlannedToolCall),
    ListAuthorizedTools,
}

impl PlannedAction {
    fn dedup_key(&self) -> String {
        match self {
            Self::ListAuthorizedTools => "mcp.list_tools".to_owned(),
            Self::InvokeTool(call) => format!("{}:{}", call.tool, call.arguments),
        }
    }

    fn tool_name(&self) -> &str {
        match self {
            Self::ListAuthorizedTools => "mcp.list_tools",
            Self::InvokeTool(call) => call.tool.as_str(),
        }
    }

    fn arguments_value(&self) -> serde_json::Value {
        match self {
            Self::ListAuthorizedTools => serde_json::json!({}),
            Self::InvokeTool(call) => call.arguments.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct HistoryContext {
    asset_id: Option<String>,
    contract_id: Option<String>,
    product_id: Option<String>,
    column: Option<String>,
    workflow_instance_id: Option<String>,
    symbol: Option<String>,
    metric_term: Option<String>,
}

#[derive(Debug, Clone)]
struct PlannerContext<'a> {
    message: &'a str,
    active_path: Option<&'a str>,
    active_symbol: Option<&'a str>,
    visible_tools: &'a [VisibleTool],
    all_tool_names: &'a [String],
    workflow_def_ids: &'a [String],
    has_workflows: bool,
    history_context: &'a HistoryContext,
}

struct PreparedCopilotTurn {
    resolved: ResolvedPrincipal,
    revocations: RevocationStore,
    visible_manifest_specs: Vec<McpToolSpec>,
    visible_tools: Vec<VisibleTool>,
    all_tool_names: Vec<String>,
    workflow_def_ids: Vec<String>,
    has_workflows: bool,
    active_path: Option<String>,
    active_symbol: Option<String>,
    prior_history: Vec<CopilotHistoryTurn>,
    history_context: HistoryContext,
    has_human_approval: bool,
    approved_tool: Option<String>,
    approved_args: serde_json::Value,
    message: String,
}

// ---------------------------------------------------------------------------
// Per-Tenant & Per-Principal Valkey Session History Helpers
// ---------------------------------------------------------------------------

/// Computes the tenant-and-principal-scoped Valkey key for persisted Copilot history.
pub fn copilot_history_key(tenant_id: &str, principal_id: &str) -> String {
    format!("portico:kernel:copilot:history:{tenant_id}:{principal_id}")
}

fn load_copilot_history(
    state: &PortalState,
    tenant_id: &str,
    principal_id: &str,
) -> Vec<CopilotHistoryTurn> {
    let key = copilot_history_key(tenant_id, principal_id);
    state
        .valkey_backend()
        .get(&key)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<Vec<CopilotHistoryTurn>>(&raw).ok())
        .unwrap_or_default()
}

fn compact_step_for_history(step: &CopilotStepTrace) -> CopilotStepTrace {
    let serialized_len = serde_json::to_string(&step.structured_content)
        .map_or(0, |s| s.len());
    if serialized_len <= 2048 {
        return step.clone();
    }
    let mut compact = serde_json::Map::new();
    for field in [
        "asset_id",
        "dataset_id",
        "datasetId",
        "contract_id",
        "contractId",
        "product_id",
        "productId",
        "subscription_id",
        "subscriptionId",
        "product_count",
        "productCount",
        "total",
        "slice_id",
        "sliceId",
        "critical_count",
        "criticalCount",
        "warning_count",
        "warningCount",
        "breaking_count",
        "breakingCount",
        "id",
        "column",
        "instance_id",
        "workflow_instance_id",
        "def_title",
        "status",
        "open_count",
        "escalated_count",
        "term",
        "metric",
        "canonical_name",
        "perspective",
        "row_count",
        "portico_code",
        "reason",
    ] {
        if let Some(val) = step.structured_content.get(field) {
            compact.insert(field.to_owned(), val.clone());
        }
    }
    CopilotStepTrace {
        structured_content: serde_json::Value::Object(compact),
        ..step.clone()
    }
}

#[allow(clippy::too_many_arguments)]
fn persist_copilot_turn_to_history(
    state: &PortalState,
    tenant_id: &str,
    principal_id: &str,
    user_message: &str,
    route: Option<&str>,
    planner_mode: &str,
    answer: &str,
    steps: &[CopilotStepTrace],
    links: &[CopilotDeepLink],
    hitl_pending: Option<&CopilotHitlPending>,
) -> usize {
    let key = copilot_history_key(tenant_id, principal_id);
    let mut turns = load_copilot_history(state, tenant_id, principal_id);
    let now = now_unix();
    let seq_base = turns.len();

    turns.push(CopilotHistoryTurn {
        id: format!("turn-{now}-u-{}", seq_base + 1),
        timestamp_unix: now,
        role: CopilotTurnRole::User,
        message: user_message.to_owned(),
        route: route.map(str::to_owned),
        planner_mode: None,
        steps: Vec::new(),
        links: Vec::new(),
        hitl_pending: None,
    });

    turns.push(CopilotHistoryTurn {
        id: format!("turn-{now}-a-{}", seq_base + 2),
        timestamp_unix: now,
        role: CopilotTurnRole::Assistant,
        message: answer.to_owned(),
        route: route.map(str::to_owned),
        planner_mode: Some(planner_mode.to_owned()),
        steps: steps.iter().map(compact_step_for_history).collect(),
        links: links.to_vec(),
        hitl_pending: hitl_pending.cloned(),
    });

    if turns.len() > COPILOT_HISTORY_MAX_MESSAGES {
        let excess = turns.len() - COPILOT_HISTORY_MAX_MESSAGES;
        turns.drain(..excess);
    }

    if let Ok(encoded) = serde_json::to_string(&turns) {
        let _ = state
            .valkey_backend()
            .set(&key, &encoded, Some(COPILOT_HISTORY_TTL_SECS));
    }

    turns.len()
}

fn extract_history_context(
    history: &[CopilotHistoryTurn],
    all_tool_names: &[String],
) -> HistoryContext {
    let mut ctx = HistoryContext::default();

    for turn in history.iter().rev() {
        for step in turn.steps.iter().rev() {
            if ctx.asset_id.is_none() {
                ctx.asset_id = step
                    .structured_content
                    .get("asset_id")
                    .or_else(|| step.structured_content.get("datasetId"))
                    .or_else(|| step.structured_content.get("dataset_id"))
                    .or_else(|| {
                        step.structured_content
                            .get("id")
                            .filter(|v| {
                                v.as_str()
                                    .is_some_and(|s| is_valid_dot_asset_id(s, all_tool_names))
                            })
                    })
                    .or_else(|| step.arguments.get("asset_id"))
                    .or_else(|| {
                        step.arguments
                            .get("values")
                            .and_then(|v| v.get("dataset"))
                    })
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
            }

            if ctx.contract_id.is_none() {
                ctx.contract_id = step
                    .structured_content
                    .get("contractId")
                    .or_else(|| step.structured_content.get("contract_id"))
                    .or_else(|| step.arguments.get("contract_id"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
            }

            if ctx.product_id.is_none() {
                ctx.product_id = step
                    .structured_content
                    .get("product_id")
                    .or_else(|| step.structured_content.get("productId"))
                    .or_else(|| step.arguments.get("product_id"))
                    .or_else(|| step.arguments.get("productId"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
            }

            if ctx.column.is_none() {
                ctx.column = step
                    .structured_content
                    .get("column")
                    .or_else(|| step.arguments.get("column"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
            }

            if ctx.workflow_instance_id.is_none() {
                ctx.workflow_instance_id = step
                    .structured_content
                    .get("instance_id")
                    .or_else(|| step.arguments.get("instance_id"))
                    .or_else(|| {
                        step.structured_content
                            .get("tasks")
                            .and_then(serde_json::Value::as_array)
                            .and_then(|arr| arr.first())
                            .and_then(|t| t.get("instance_id"))
                    })
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
            }

            if ctx.symbol.is_none() {
                ctx.symbol = step
                    .arguments
                    .get("symbol")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
                    .map(str::to_owned);
            }

            if ctx.metric_term.is_none() {
                ctx.metric_term = step
                    .structured_content
                    .get("canonical_name")
                    .or_else(|| step.structured_content.get("metric"))
                    .or_else(|| step.structured_content.get("term"))
                    .or_else(|| step.arguments.get("metric"))
                    .or_else(|| step.arguments.get("term"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
            }
        }

        for link in turn.links.iter().rev() {
            if ctx.asset_id.is_none()
                && let Some(rest) = link.href.strip_prefix("/catalog/")
            {
                let seg = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
                if !seg.is_empty() {
                    ctx.asset_id = Some(seg.replace("%2E", ".").replace("%2e", "."));
                }
            }
            if ctx.workflow_instance_id.is_none()
                && let Some(rest) = link.href.strip_prefix("/workflows/")
            {
                let seg = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
                if seg.to_ascii_lowercase().starts_with("wf-") {
                    ctx.workflow_instance_id = Some(seg.to_owned());
                }
            }
            if ctx.product_id.is_none()
                && let Some(rest) = link.href.strip_prefix("/marketplace/")
            {
                let seg = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
                if !seg.is_empty() {
                    ctx.product_id = Some(seg.replace("%2E", ".").replace("%2e", "."));
                }
            }
        }

        if ctx.asset_id.is_none() {
            ctx.asset_id =
                extract_asset_id(&turn.message, turn.route.as_deref(), all_tool_names);
        }
        if ctx.contract_id.is_none() {
            ctx.contract_id = extract_contract_id(&turn.message);
        }
        if ctx.product_id.is_none() {
            ctx.product_id = extract_product_id(&turn.message, turn.route.as_deref());
        }
        if ctx.workflow_instance_id.is_none() {
            ctx.workflow_instance_id = extract_workflow_instance_id(&turn.message);
        }
        if ctx.column.is_none() {
            ctx.column = extract_column_name(&turn.message, ctx.asset_id.as_deref());
        }

        if ctx.asset_id.is_some()
            && ctx.contract_id.is_some()
            && ctx.product_id.is_some()
            && ctx.column.is_some()
            && ctx.workflow_instance_id.is_some()
            && ctx.symbol.is_some()
        {
            break;
        }
    }

    ctx
}

// ---------------------------------------------------------------------------
// Shared Request Validation, OBO Revocation Check & Planning
// ---------------------------------------------------------------------------

fn prepare_copilot_turn(
    state: &PortalState,
    headers: &HeaderMap,
    q: &PageQuery,
    req: &CopilotChatRequest,
    require_non_empty_message: bool,
) -> Result<PreparedCopilotTurn, Response> {
    let principal_param = req
        .principal
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(q.principal.as_deref());
    let tenant_param = req
        .tenant
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(q.tenant.as_deref());

    let resolved = state
        .resolve_request_principal_with_tenant(headers, principal_param, tenant_param)
        .map_err(|err| jwt_unauthorized_json(&err))?;

    let revocations = state.revocation_store();
    let caller_revoked = resolved
        .principal
        .delegation_id()
        .is_some_and(|del| revocations.is_delegation_revoked(del));

    if caller_revoked {
        let reason = format!(
            "OBO delegation revoked for principal '{}' invoking AI Copilot chat",
            resolved.principal.actor_id()
        );
        let act = ActionName::parse("Action::CopilotChat").expect("constant valid action");
        let rec = state.audit.record_for_principal(
            &resolved.principal,
            act,
            "copilot:chat",
            AuditDecision::Revoked,
            vec!["portico.copilot.obo_revocation_guard".to_owned()],
            reason.clone(),
        );
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_OBO_REVOKED",
                "reason": reason,
                "principal": resolved.principal_slug.as_str(),
                "actor_id": resolved.principal.actor_id(),
                "audit_sequence": rec.sequence,
            })),
        )
            .into_response());
    }

    if let Err(eval) = state.check_feature_flag("mcp.copilot_tools", &resolved) {
        return Err(crate::feature_flags::feature_disabled_json_response(&eval));
    }

    let trimmed_msg = req.message.trim();
    let approved_tool = req
        .approved_tool
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    if require_non_empty_message && trimmed_msg.is_empty() && approved_tool.is_none() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_EMPTY_MESSAGE",
                "reason": "Copilot message must not be empty.",
            })),
        )
            .into_response());
    }
    if trimmed_msg.len() > COPILOT_MAX_MESSAGE_BYTES {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_MESSAGE_TOO_LONG",
                "reason": format!("Copilot message exceeds {COPILOT_MAX_MESSAGE_BYTES} bytes."),
            })),
        )
            .into_response());
    }

    let visible_manifest_specs = state.mcp.list_tools_for(
        &resolved.principal,
        &resolved.subject_roles,
        &resolved.agent_roles,
        &state.live_evaluator(),
        &revocations,
    );
    let visible_tools = build_visible_tool_catalog(&visible_manifest_specs);
    let all_tool_names: Vec<String> = state
        .mcp
        .all_tools()
        .iter()
        .map(|spec| spec.name.clone())
        .chain(
            builtin_workflow_mcp_tool_descriptors()
                .into_iter()
                .filter_map(|v| {
                    v.get("name")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                }),
        )
        .collect();

    let workflow_def_ids: Vec<String> = state
        .workflow_store()
        .list_definitions(&resolved.tenant_id)
        .map(|defs| defs.into_iter().map(|d| d.id().as_str().to_owned()).collect())
        .unwrap_or_default();
    let has_workflows = !workflow_def_ids.is_empty();

    let active_path = req
        .active_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let active_symbol = req
        .active_symbol
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
        .map(str::to_owned);

    let prior_history = load_copilot_history(state, &resolved.tenant_id, &resolved.principal_slug);
    let history_context = extract_history_context(&prior_history, &all_tool_names);

    let effective_message = if trimmed_msg.is_empty() {
        approved_tool.as_deref().map_or_else(String::new, |tool| {
            format!("Approve HITL & execute {tool}")
        })
    } else {
        trimmed_msg.to_owned()
    };

    Ok(PreparedCopilotTurn {
        resolved,
        revocations,
        visible_manifest_specs,
        visible_tools,
        all_tool_names,
        workflow_def_ids,
        has_workflows,
        active_path,
        active_symbol,
        prior_history,
        history_context,
        has_human_approval: req.is_human_approved(),
        approved_tool,
        approved_args: req
            .approved_args
            .clone()
            .unwrap_or_else(|| serde_json::json!({})),
        message: effective_message,
    })
}

async fn plan_prepared_turn(prepared: &PreparedCopilotTurn) -> (String, Vec<PlannedAction>) {
    if let Some(ref approved_tool) = prepared.approved_tool {
        return (
            DETERMINISTIC_PLANNER_MODE.to_owned(),
            vec![PlannedAction::InvokeTool(PlannedToolCall {
                tool: approved_tool.clone(),
                arguments: prepared.approved_args.clone(),
            })],
        );
    }

    if let Some((llm_mode, llm_calls)) = try_plan_with_llm(
        &prepared.message,
        prepared.active_path.as_deref(),
        prepared.active_symbol.as_deref(),
        &prepared.visible_tools,
        &prepared.prior_history,
    )
    .await
    {
        return (
            llm_mode,
            llm_calls
                .into_iter()
                .map(PlannedAction::InvokeTool)
                .collect(),
        );
    }

    let ctx = PlannerContext {
        message: &prepared.message,
        active_path: prepared.active_path.as_deref(),
        active_symbol: prepared.active_symbol.as_deref(),
        visible_tools: &prepared.visible_tools,
        all_tool_names: &prepared.all_tool_names,
        workflow_def_ids: &prepared.workflow_def_ids,
        has_workflows: prepared.has_workflows,
        history_context: &prepared.history_context,
    };
    (
        DETERMINISTIC_PLANNER_MODE.to_owned(),
        plan_deterministic_actions(&ctx),
    )
}

fn describe_planned_actions(actions: &[PlannedAction]) -> (Vec<String>, String) {
    let planned_tools: Vec<String> = actions
        .iter()
        .take(MAX_PLANNED_STEPS)
        .map(|a| a.tool_name().to_owned())
        .collect();
    let intent_summary = if planned_tools.is_empty() {
        "No matching governed tools planned.".to_owned()
    } else {
        format!(
            "Planned {} governed tool step(s): {}",
            planned_tools.len(),
            planned_tools.join(", ")
        )
    };
    (planned_tools, intent_summary)
}

fn chunk_answer_tokens(answer: &str, words_per_chunk: usize) -> Vec<String> {
    if answer.is_empty() {
        return Vec::new();
    }
    let step = words_per_chunk.max(1);
    let mut chunks = Vec::new();
    let mut start = 0usize;
    let mut words_in_chunk = 0usize;
    let mut in_word = false;

    for (idx, ch) in answer.char_indices() {
        if ch.is_whitespace() {
            if in_word {
                in_word = false;
                words_in_chunk += 1;
                if words_in_chunk >= step {
                    let end = idx + ch.len_utf8();
                    chunks.push(answer[start..end].to_owned());
                    start = end;
                    words_in_chunk = 0;
                }
            }
        } else {
            in_word = true;
        }
    }

    if start < answer.len() {
        chunks.push(answer[start..].to_owned());
    }
    chunks
}

fn build_hitl_pending_from_trace(trace: &CopilotStepTrace) -> CopilotHitlPending {
    let reason = trace
        .structured_content
        .get("reason")
        .and_then(serde_json::Value::as_str)
        .map_or_else(|| trace.summary.clone(), str::to_owned);
    CopilotHitlPending {
        tool: trace.tool.clone(),
        arguments: trace.arguments.clone(),
        reason,
    }
}

// ---------------------------------------------------------------------------
// HTTP Handlers (`POST /api/copilot/chat`, `/stream`, `GET`/`DELETE /history`)
// ---------------------------------------------------------------------------

/// Conversational multi-tool AI Copilot endpoint (`POST /api/copilot/chat`).
pub async fn api_copilot_chat(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
    Json(req): Json<CopilotChatRequest>,
) -> Response {
    let prepared = match prepare_copilot_turn(&state, &headers, &q, &req, false) {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let (planner_mode, planned_actions) = plan_prepared_turn(&prepared).await;

    let mut steps: Vec<CopilotStepTrace> = Vec::with_capacity(planned_actions.len());
    let mut hitl_pending: Option<CopilotHitlPending> = None;

    for (idx, action) in planned_actions
        .into_iter()
        .take(MAX_PLANNED_STEPS)
        .enumerate()
    {
        let step_num = idx + 1;
        let trace = match action {
            PlannedAction::ListAuthorizedTools => execute_list_tools_step(
                &state,
                &prepared.resolved,
                &prepared.visible_tools,
                step_num,
            ),
            PlannedAction::InvokeTool(call) => execute_tool_step(
                &state,
                &prepared.resolved,
                &prepared.revocations,
                &prepared.visible_manifest_specs,
                &call,
                prepared.has_human_approval,
                step_num,
            ),
        };

        if trace.status == CopilotStepStatus::HitlRequired && hitl_pending.is_none() {
            hitl_pending = Some(build_hitl_pending_from_trace(&trace));
        }
        steps.push(trace);
    }

    let answer = synthesize_grounded_answer(&steps, hitl_pending.as_ref());
    let deep_links = synthesize_deep_links(&steps);
    let history_count = persist_copilot_turn_to_history(
        &state,
        &prepared.resolved.tenant_id,
        &prepared.resolved.principal_slug,
        &prepared.message,
        prepared.active_path.as_deref(),
        &planner_mode,
        &answer,
        &steps,
        &deep_links,
        hitl_pending.as_ref(),
    );

    Json(CopilotChatResponse {
        ok: true,
        principal: prepared.resolved.principal_slug,
        actor_id: prepared.resolved.principal.actor_id().to_owned(),
        tenant_id: prepared.resolved.tenant_id,
        planner_mode,
        answer,
        steps,
        links: deep_links.clone(),
        deep_links,
        hitl_pending,
        history_count,
    })
    .into_response()
}

/// Real-time SSE streaming AI Copilot endpoint (`POST /api/copilot/chat/stream`).
pub async fn api_copilot_chat_stream(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
    Json(req): Json<CopilotChatRequest>,
) -> Response {
    let prepared = match prepare_copilot_turn(&state, &headers, &q, &req, true) {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let (planner_mode, planned_actions) = plan_prepared_turn(&prepared).await;
    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(64);

    tokio::spawn(async move {
        let send_sse = |event_name: &'static str, payload: &serde_json::Value| {
            let data = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_owned());
            Event::default().event(event_name).data(data)
        };

        let route = prepared.active_path.as_deref().unwrap_or("/");
        let session_payload = serde_json::json!({
            "principal": prepared.resolved.principal_slug.as_str(),
            "tenant_id": prepared.resolved.tenant_id.as_str(),
            "route": route,
            "planner_mode": planner_mode.as_str(),
            "history_count": prepared.prior_history.len(),
        });
        if tx
            .send(Ok(send_sse("session", &session_payload)))
            .await
            .is_err()
        {
            return;
        }

        let (planned_tools, intent_summary) = describe_planned_actions(&planned_actions);
        let plan_payload = serde_json::json!({
            "planned_tools": planned_tools,
            "intent_summary": intent_summary,
        });
        if tx.send(Ok(send_sse("plan", &plan_payload))).await.is_err() {
            return;
        }

        let mut steps: Vec<CopilotStepTrace> = Vec::with_capacity(planned_actions.len());
        let mut hitl_pending: Option<CopilotHitlPending> = None;

        for (idx, action) in planned_actions
            .into_iter()
            .take(MAX_PLANNED_STEPS)
            .enumerate()
        {
            let step_num = idx + 1;
            let start_payload = serde_json::json!({
                "step": step_num,
                "tool": action.tool_name(),
                "arguments": action.arguments_value(),
            });
            if tx
                .send(Ok(send_sse("tool_start", &start_payload)))
                .await
                .is_err()
            {
                return;
            }
            tokio::task::yield_now().await;

            let trace = match action {
                PlannedAction::ListAuthorizedTools => execute_list_tools_step(
                    &state,
                    &prepared.resolved,
                    &prepared.visible_tools,
                    step_num,
                ),
                PlannedAction::InvokeTool(call) => execute_tool_step(
                    &state,
                    &prepared.resolved,
                    &prepared.revocations,
                    &prepared.visible_manifest_specs,
                    &call,
                    prepared.has_human_approval,
                    step_num,
                ),
            };

            if trace.status == CopilotStepStatus::HitlRequired && hitl_pending.is_none() {
                hitl_pending = Some(build_hitl_pending_from_trace(&trace));
            }

            let result_payload = serde_json::json!({
                "step": trace.step,
                "tool": trace.tool.as_str(),
                "decision": trace.status.decision_str(),
                "audit_sequence": trace.audit_sequence,
                "status": trace.status,
                "summary": trace.summary.as_str(),
                "hitl_required": trace.status == CopilotStepStatus::HitlRequired,
            });
            steps.push(trace);

            if tx
                .send(Ok(send_sse("tool_result", &result_payload)))
                .await
                .is_err()
            {
                return;
            }
            tokio::task::yield_now().await;
        }

        let answer = synthesize_grounded_answer(&steps, hitl_pending.as_ref());
        let deep_links = synthesize_deep_links(&steps);

        for delta in chunk_answer_tokens(&answer, COPILOT_STREAM_WORDS_PER_CHUNK) {
            let token_payload = serde_json::json!({ "delta": delta });
            if tx
                .send(Ok(send_sse("token", &token_payload)))
                .await
                .is_err()
            {
                return;
            }
            tokio::task::yield_now().await;
        }

        let history_count = persist_copilot_turn_to_history(
            &state,
            &prepared.resolved.tenant_id,
            &prepared.resolved.principal_slug,
            &prepared.message,
            prepared.active_path.as_deref(),
            &planner_mode,
            &answer,
            &steps,
            &deep_links,
            hitl_pending.as_ref(),
        );

        let final_response = CopilotChatResponse {
            ok: true,
            principal: prepared.resolved.principal_slug,
            actor_id: prepared.resolved.principal.actor_id().to_owned(),
            tenant_id: prepared.resolved.tenant_id,
            planner_mode,
            answer,
            steps,
            links: deep_links.clone(),
            deep_links,
            hitl_pending,
            history_count,
        };
        let done_payload =
            serde_json::to_value(&final_response).unwrap_or_else(|_| serde_json::json!({ "ok": true }));
        let _ = tx.send(Ok(send_sse("done", &done_payload))).await;
    });

    Sse::new(ReceiverStream::new(rx))
        .keep_alive(
            KeepAlive::new()
                .interval(crate::constants::SSE_KEEP_ALIVE_INTERVAL)
                .text("ping"),
        )
        .into_response()
}

/// Returns persisted multi-turn Copilot history for the authenticated `(tenant, principal)`
/// (`GET /api/copilot/history`).
pub async fn api_copilot_history(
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

    let turns = load_copilot_history(&state, &resolved.tenant_id, &resolved.principal_slug);

    Json(serde_json::json!({
        "ok": true,
        "principal": resolved.principal_slug,
        "tenant_id": resolved.tenant_id,
        "turns": turns,
    }))
    .into_response()
}

/// Clears persisted multi-turn Copilot history for the authenticated `(tenant, principal)`
/// (`DELETE /api/copilot/history`), enforcing the read-only impersonation guard.
pub async fn api_copilot_clear_history(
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

    if resolved.read_only {
        let imp = resolved
            .impersonator
            .as_deref()
            .unwrap_or("governor");
        let reason = format!(
            "ERR_IMPERSONATION_READ_ONLY: blocked DELETE /api/copilot/history while Governor '{imp}' is viewing as '{}' (READ-ONLY)",
            resolved.principal_slug
        );
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error": "ERR_IMPERSONATION_READ_ONLY",
                "error_code": "ERR_IMPERSONATION_READ_ONLY",
                "reason": reason,
            })),
        )
            .into_response();
    }

    let key = copilot_history_key(&resolved.tenant_id, &resolved.principal_slug);
    let _ = state.valkey_backend().del(&key);

    Json(serde_json::json!({
        "ok": true,
        "cleared": true,
        "principal": resolved.principal_slug,
        "tenant_id": resolved.tenant_id,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// Visible Tool Catalog & Execution Through Real Cedar + OBO + HITL + Audit
// ---------------------------------------------------------------------------

fn build_visible_tool_catalog(manifest_specs: &[McpToolSpec]) -> Vec<VisibleTool> {
    manifest_specs
        .iter()
        .map(|spec| VisibleTool {
            name: spec.name.clone(),
            description: spec.description.clone(),
            require_human_approval: spec.require_human_approval,
        })
        .chain(
            builtin_workflow_mcp_tool_descriptors()
                .into_iter()
                .filter_map(|val| {
                    let name = val.get("name")?.as_str()?.to_owned();
                    let description = val
                        .get("description")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let require_human_approval = val
                        .get("require_human_approval")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    Some(VisibleTool {
                        name,
                        description,
                        require_human_approval,
                    })
                }),
        )
        .collect()
}

fn latest_audit_sequence(state: &PortalState) -> u64 {
    state
        .audit
        .snapshot()
        .last()
        .map_or(0, |rec| rec.sequence)
}

fn execute_list_tools_step(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
    visible_tools: &[VisibleTool],
    step: usize,
) -> CopilotStepTrace {
    let act = ActionName::parse("Action::ListMcpTools").expect("constant valid action");
    let hitl_count = visible_tools
        .iter()
        .filter(|t| t.require_human_approval)
        .count();
    let rec = state.audit.record_for_principal(
        &resolved.principal,
        act,
        "mcp:tools",
        AuditDecision::Allow,
        vec!["portico.copilot.list_tools".to_owned()],
        format!(
            "Copilot listed {} authorized MCP tool(s) ({hitl_count} HITL-gated)",
            visible_tools.len()
        ),
    );
    let tools_json: Vec<serde_json::Value> = visible_tools
        .iter()
        .map(|t| {
            serde_json::json!({
                "name": t.name,
                "description": t.description,
                "require_human_approval": t.require_human_approval,
            })
        })
        .collect();
    let structured = serde_json::json!({
        "count": visible_tools.len(),
        "hitl_count": hitl_count,
        "tools": tools_json,
    });
    let tool_names: Vec<&str> = visible_tools.iter().map(|t| t.name.as_str()).collect();
    let preview = if tool_names.is_empty() {
        "none".to_owned()
    } else {
        tool_names.iter().take(6).copied().collect::<Vec<_>>().join(", ")
    };
    let summary = format!(
        "Authorized for {} MCP tool(s) ({hitl_count} HITL-gated): {preview}",
        visible_tools.len()
    );
    CopilotStepTrace {
        step,
        tool: "mcp.list_tools".to_owned(),
        arguments: serde_json::json!({}),
        status: CopilotStepStatus::Allow,
        audit_sequence: rec.sequence,
        summary,
        structured_content: structured,
    }
}

fn execute_tool_step(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
    revocations: &RevocationStore,
    visible_manifest_specs: &[McpToolSpec],
    call: &PlannedToolCall,
    has_human_approval: bool,
    step: usize,
) -> CopilotStepTrace {
    if is_builtin_workflow_mcp_tool(&call.tool) {
        return match invoke_builtin_workflow_mcp_tool(
            state,
            resolved,
            &call.tool,
            &call.arguments,
            has_human_approval,
        ) {
            BuiltinWorkflowToolOutcome::Ok {
                tool_name,
                audit_sequence,
                structured,
                ..
            } => {
                let summary = summarize_tool_output(&tool_name, &call.arguments, &structured);
                CopilotStepTrace {
                    step,
                    tool: tool_name,
                    arguments: call.arguments.clone(),
                    status: CopilotStepStatus::Allow,
                    audit_sequence,
                    summary,
                    structured_content: structured,
                }
            }
            BuiltinWorkflowToolOutcome::HumanApprovalRequired {
                tool_name,
                action,
                reason,
                audit_sequence,
            } => CopilotStepTrace {
                step,
                tool: tool_name.clone(),
                arguments: call.arguments.clone(),
                status: CopilotStepStatus::HitlRequired,
                audit_sequence,
                summary: format!("HITL approval required before executing {tool_name}."),
                structured_content: serde_json::json!({
                    "portico_code": "ERR_HUMAN_APPROVAL_REQUIRED",
                    "tool_name": tool_name,
                    "action": action,
                    "reason": reason,
                }),
            },
            BuiltinWorkflowToolOutcome::Revoked {
                tool_name,
                reason,
                audit_sequence,
            } => CopilotStepTrace {
                step,
                tool: tool_name.clone(),
                arguments: call.arguments.clone(),
                status: CopilotStepStatus::Denied,
                audit_sequence,
                summary: format!("OBO delegation revoked while calling {tool_name}."),
                structured_content: serde_json::json!({
                    "portico_code": "ERR_DELEGATION_REVOKED",
                    "tool_name": tool_name,
                    "reason": reason,
                }),
            },
            BuiltinWorkflowToolOutcome::ReadOnlyForbidden {
                tool_name,
                reason,
                audit_sequence,
            } => CopilotStepTrace {
                step,
                tool: tool_name.clone(),
                arguments: call.arguments.clone(),
                status: CopilotStepStatus::Denied,
                audit_sequence,
                summary: format!("Blocked {tool_name}: read-only impersonation active."),
                structured_content: serde_json::json!({
                    "portico_code": "ERR_IMPERSONATION_READ_ONLY",
                    "tool_name": tool_name,
                    "reason": reason,
                }),
            },
            BuiltinWorkflowToolOutcome::Error {
                portico_code, message, ..
            } => CopilotStepTrace {
                step,
                tool: call.tool.clone(),
                arguments: call.arguments.clone(),
                status: CopilotStepStatus::Denied,
                audit_sequence: latest_audit_sequence(state),
                summary: format!("{} failed: {message}", call.tool),
                structured_content: serde_json::json!({
                    "portico_code": portico_code,
                    "reason": message,
                }),
            },
        };
    }

    // For Copilot-proposed mutating/HITL manifest tools invoked on behalf of an authorized
    // human caller without explicit inline confirmation, pause for HITL approval just like
    // McpGateway does for AI agent principals. Unauthorized callers continue through
    // McpGateway::invoke_tool_with so Cedar produces an audited Deny decision.
    if !resolved.principal.is_agent()
        && !has_human_approval
        && let Some(spec) = visible_manifest_specs
            .iter()
            .find(|s| s.name == call.tool && s.require_human_approval)
    {
        let reason = format!(
            "tool '{}' requires explicit human-in-the-loop approval for action '{}'",
            spec.name,
            spec.action.as_str()
        );
        let rec = state.audit.record_for_principal(
            &resolved.principal,
            spec.action.clone(),
            spec.name.as_str(),
            AuditDecision::Deny,
            vec!["portico.copilot.hitl_gate".to_owned()],
            reason.clone(),
        );
        return CopilotStepTrace {
            step,
            tool: spec.name.clone(),
            arguments: call.arguments.clone(),
            status: CopilotStepStatus::HitlRequired,
            audit_sequence: rec.sequence,
            summary: format!("HITL approval required before executing {}.", spec.name),
            structured_content: serde_json::json!({
                "portico_code": "ERR_HUMAN_APPROVAL_REQUIRED",
                "tool_name": spec.name,
                "action": spec.action.as_str(),
                "reason": reason,
            }),
        };
    }

    let req = McpCallRequest {
        tool_name: call.tool.clone(),
        payload_json: call.arguments.to_string(),
        principal: resolved.principal.clone(),
        subject_roles: resolved.subject_roles.clone(),
        agent_roles: resolved.agent_roles.clone(),
        has_human_approval,
    };

    let mut custom_err: Option<McpDispatchError> = None;
    let outcome = state.mcp.invoke_tool_with(
        &req,
        &state.live_evaluator(),
        revocations,
        &state.audit,
        |tool, payload_json| {
            let args: serde_json::Value =
                serde_json::from_str(payload_json).unwrap_or_else(|_| serde_json::json!({}));
            match state
                .extension
                .dispatch_mcp_tool(state, resolved, &tool.name, &args)
            {
                Ok(val) => Ok(val.to_string()),
                Err(err) => {
                    let msg = err.message.clone();
                    custom_err = Some(err);
                    Err(msg)
                }
            }
        },
    );

    match outcome {
        McpCallResult::Ok {
            tool_name,
            response_json,
            audit_sequence,
            ..
        } => {
            let structured: serde_json::Value = serde_json::from_str(&response_json)
                .unwrap_or_else(|_| serde_json::json!({ "raw": response_json }));
            let summary = summarize_tool_output(&tool_name, &call.arguments, &structured);
            CopilotStepTrace {
                step,
                tool: tool_name,
                arguments: call.arguments.clone(),
                status: CopilotStepStatus::Allow,
                audit_sequence,
                summary,
                structured_content: structured,
            }
        }
        McpCallResult::HumanApprovalRequired {
            tool_name,
            action,
            reason,
        } => CopilotStepTrace {
            step,
            tool: tool_name.clone(),
            arguments: call.arguments.clone(),
            status: CopilotStepStatus::HitlRequired,
            audit_sequence: latest_audit_sequence(state),
            summary: format!("HITL approval required before executing {tool_name}."),
            structured_content: serde_json::json!({
                "portico_code": "ERR_HUMAN_APPROVAL_REQUIRED",
                "tool_name": tool_name,
                "action": action.as_str(),
                "reason": reason,
            }),
        },
        McpCallResult::Revoked { code, reason } => CopilotStepTrace {
            step,
            tool: call.tool.clone(),
            arguments: call.arguments.clone(),
            status: CopilotStepStatus::Denied,
            audit_sequence: latest_audit_sequence(state),
            summary: format!("Revoked while executing {}: {reason}", call.tool),
            structured_content: serde_json::json!({
                "portico_code": code,
                "reason": reason,
            }),
        },
        McpCallResult::Denied { code, reason } => CopilotStepTrace {
            step,
            tool: call.tool.clone(),
            arguments: call.arguments.clone(),
            status: CopilotStepStatus::Denied,
            audit_sequence: latest_audit_sequence(state),
            summary: format!("Denied {}: {reason}", call.tool),
            structured_content: serde_json::json!({
                "portico_code": code,
                "reason": reason,
            }),
        },
        McpCallResult::ToolNotFound { tool_name } => CopilotStepTrace {
            step,
            tool: tool_name.clone(),
            arguments: call.arguments.clone(),
            status: CopilotStepStatus::Denied,
            audit_sequence: latest_audit_sequence(state),
            summary: format!("MCP tool '{tool_name}' is not registered."),
            structured_content: serde_json::json!({
                "portico_code": "ERR_TOOL_NOT_FOUND",
                "reason": format!("MCP tool '{tool_name}' not found"),
            }),
        },
        McpCallResult::ExecutionFailed { tool_name, message } => {
            let err_msg = custom_err.map_or(message, |e| e.message);
            CopilotStepTrace {
                step,
                tool: tool_name.clone(),
                arguments: call.arguments.clone(),
                status: CopilotStepStatus::Denied,
                audit_sequence: latest_audit_sequence(state),
                summary: format!("{tool_name} failed: {err_msg}"),
                structured_content: serde_json::json!({
                    "portico_code": "ERR_EXECUTION_FAILED",
                    "reason": err_msg,
                }),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Optional Pluggable OpenAI-Compatible Planner (`PORTICO_COPILOT_LLM_URL`)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct LlmPlanPayload {
    #[serde(default)]
    calls: Vec<LlmPlannedCall>,
}

#[derive(Debug, Deserialize)]
struct LlmPlannedCall {
    tool: String,
    #[serde(default)]
    arguments: serde_json::Value,
}

async fn try_plan_with_llm(
    message: &str,
    active_path: Option<&str>,
    active_symbol: Option<&str>,
    visible_tools: &[VisibleTool],
    recent_history: &[CopilotHistoryTurn],
) -> Option<(String, Vec<PlannedToolCall>)> {
    let raw_url = std::env::var("PORTICO_COPILOT_LLM_URL")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())?;
    let trimmed_msg = message.trim();
    if trimmed_msg.is_empty() || visible_tools.is_empty() {
        return None;
    }

    let (authority, endpoint_path) = parse_openai_http_endpoint(&raw_url)?;
    let model = std::env::var("PORTICO_COPILOT_LLM_MODEL")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "gpt-4o-mini".to_owned());
    let api_key = std::env::var("PORTICO_COPILOT_LLM_API_KEY")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let tool_catalog: Vec<serde_json::Value> = visible_tools
        .iter()
        .map(|t| {
            serde_json::json!({
                "name": t.name,
                "description": t.description,
                "require_human_approval": t.require_human_approval,
            })
        })
        .collect();

    let system_prompt = "You are a governed Portico multi-tool planner. Given the conversation history, user message, route context, and authorized tool list, return strict JSON: {\"calls\":[{\"tool\":\"<name>\",\"arguments\":{}}]}. Choose 1 to 3 tools strictly from the authorized list.";
    let user_prompt = serde_json::json!({
        "message": trimmed_msg,
        "active_path": active_path,
        "active_symbol": active_symbol,
        "authorized_tools": tool_catalog,
    })
    .to_string();

    let history_start = recent_history.len().saturating_sub(6);
    let mut messages = vec![serde_json::json!({ "role": "system", "content": system_prompt })];
    messages.extend(recent_history[history_start..].iter().map(|turn| {
        let role_str = match turn.role {
            CopilotTurnRole::User => "user",
            CopilotTurnRole::Assistant => "assistant",
        };
        serde_json::json!({ "role": role_str, "content": turn.message })
    }));
    messages.push(serde_json::json!({ "role": "user", "content": user_prompt }));

    let body = serde_json::json!({
        "model": model,
        "temperature": 0,
        "response_format": { "type": "json_object" },
        "messages": messages,
    })
    .to_string();

    let auth_header = api_key
        .as_deref()
        .map_or_else(String::new, |key| format!("Authorization: Bearer {key}\r\n"));
    let raw_req = format!(
        "POST {endpoint_path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\n{auth_header}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );

    let connect_addr = if authority.contains(':') {
        authority.clone()
    } else {
        format!("{authority}:80")
    };

    let response_bytes = tokio::time::timeout(crate::constants::COPILOT_LLM_TIMEOUT, async move {
        let mut stream = TcpStream::connect(&connect_addr).await.ok()?;
        stream.write_all(raw_req.as_bytes()).await.ok()?;
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.ok()?;
        Some(buf)
    })
    .await
    .ok()??;

    let parsed_http = parse_http1_response(&response_bytes).ok()?;
    if parsed_http.status != 200 {
        return None;
    }

    let root: serde_json::Value = serde_json::from_slice(&parsed_http.body).ok()?;
    let content = root
        .get("choices")
        .and_then(|c| c.get(0))
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(serde_json::Value::as_str)?;

    let cleaned = strip_json_code_fence(content);
    let plan: LlmPlanPayload = serde_json::from_str(cleaned).ok()?;
    let allowed_names: BTreeSet<&str> = visible_tools.iter().map(|t| t.name.as_str()).collect();
    let calls: Vec<PlannedToolCall> = plan
        .calls
        .into_iter()
        .filter(|c| allowed_names.contains(c.tool.as_str()))
        .take(MAX_PLANNED_STEPS)
        .map(|c| PlannedToolCall {
            tool: c.tool,
            arguments: if c.arguments.is_object() {
                c.arguments
            } else {
                serde_json::json!({})
            },
        })
        .collect();

    if calls.is_empty() {
        return None;
    }

    Some((format!("llm-openai:{model}"), calls))
}

fn parse_openai_http_endpoint(raw_url: &str) -> Option<(String, String)> {
    let rest = raw_url.strip_prefix("http://")?;
    let (authority, path_part) = rest.split_once('/').map_or((rest, ""), |(a, p)| (a, p));
    if authority.is_empty() || authority.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return None;
    }
    let clean_path = path_part.trim_matches('/');
    let endpoint_path = if clean_path.ends_with("chat/completions") {
        format!("/{clean_path}")
    } else if clean_path.ends_with("v1") {
        format!("/{clean_path}/chat/completions")
    } else if clean_path.is_empty() {
        "/v1/chat/completions".to_owned()
    } else {
        format!("/{clean_path}/v1/chat/completions")
    };
    Some((authority.to_owned(), endpoint_path))
}

fn strip_json_code_fence(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("```json") {
        rest.trim().strip_suffix("```").map_or(rest.trim(), str::trim)
    } else if let Some(rest) = trimmed.strip_prefix("```") {
        rest.trim().strip_suffix("```").map_or(rest.trim(), str::trim)
    } else {
        trimmed
    }
}

// ---------------------------------------------------------------------------
// Deterministic Multi-Tool Intent Planner
// ---------------------------------------------------------------------------

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn find_tool_name(ctx: &PlannerContext<'_>, exact: &str, suffix: &str) -> Option<String> {
    ctx.visible_tools
        .iter()
        .find(|t| t.name == exact || t.name.ends_with(suffix))
        .map(|t| t.name.clone())
        .or_else(|| {
            ctx.all_tool_names
                .iter()
                .find(|name| name.as_str() == exact || name.ends_with(suffix))
                .cloned()
        })
}

fn find_search_tool_name(ctx: &PlannerContext<'_>) -> Option<String> {
    ctx.visible_tools
        .iter()
        .find(|t| t.name == "data_catalog.search_asset")
        .or_else(|| {
            ctx.visible_tools
                .iter()
                .find(|t| t.name.contains(".search_"))
        })
        .map(|t| t.name.clone())
        .or_else(|| {
            ctx.all_tool_names
                .iter()
                .find(|name| name.as_str() == "data_catalog.search_asset" || name.contains(".search_"))
                .cloned()
        })
}

fn find_export_tool_name(ctx: &PlannerContext<'_>) -> Option<String> {
    ctx.visible_tools
        .iter()
        .find(|t| t.name.ends_with(".export"))
        .or_else(|| {
            ctx.visible_tools
                .iter()
                .find(|t| t.require_human_approval && t.name.contains("export"))
        })
        .map(|t| t.name.clone())
        .or_else(|| {
            ctx.all_tool_names
                .iter()
                .find(|name| name.ends_with(".export") || name.contains("export"))
                .cloned()
        })
}

fn push_unique_action(actions: &mut Vec<PlannedAction>, seen: &mut BTreeSet<String>, action: PlannedAction) {
    if actions.len() >= MAX_PLANNED_STEPS {
        return;
    }
    if seen.insert(action.dedup_key()) {
        actions.push(action);
    }
}

fn has_pronoun_followup(lower: &str) -> bool {
    if contains_any(lower, &["what about", "how about", "and also"]) {
        return true;
    }
    lower.split_whitespace().any(|raw| {
        let tok = trim_token_punctuation(raw);
        matches!(
            tok,
            "it" | "its" | "that" | "this" | "same" | "previous" | "prior" | "above" | "them" | "those"
        )
    })
}

fn build_contract_tool_args(
    asset_id: Option<&str>,
    contract_id: Option<&str>,
) -> serde_json::Value {
    let mut args = serde_json::Map::new();
    if let Some(aid) = asset_id {
        args.insert("asset_id".to_owned(), serde_json::json!(aid));
    }
    if let Some(cid) = contract_id {
        args.insert("contract_id".to_owned(), serde_json::json!(cid));
    }
    serde_json::Value::Object(args)
}

fn plan_deterministic_actions(ctx: &PlannerContext<'_>) -> Vec<PlannedAction> {
    let lower = ctx.message.to_ascii_lowercase();
    let is_followup = has_pronoun_followup(&lower);

    let wants_contract_drift = contains_any(&lower, &["drift", "unprotected", "cedar drift"])
        || (lower.contains("compliance")
            && contains_any(&lower, &["contract", "odcs", "odps", "cedar"]));
    let wants_contract_diff = contains_any(&lower, &["diff", "breaking change", "compare"])
        && contains_any(&lower, &["contract", "odcs", "odps"]);
    let wants_contract_inspect = contains_any(&lower, &["contract", "odcs", "odps", "cde"])
        || (lower.contains("sla")
            && !contains_any(&lower, &["workflow", "task", "approval", "inbox", "escalat"]));
    let wants_any_contract =
        wants_contract_drift || wants_contract_diff || wants_contract_inspect;

    let explicit_msg_product = extract_product_id_from_message(ctx.message);
    let path_product = extract_product_id_from_path(ctx.active_path);
    let wants_marketplace_browse_explicit = contains_any(
        &lower,
        &["browse", "all products", "product catalog", "storefront", "subscriptions"],
    );
    let wants_marketplace_browse = contains_any(
        &lower,
        &[
            "marketplace",
            "data product",
            "product catalog",
            "storefront",
            "subscriptions",
        ],
    );
    let wants_marketplace_subscribe = lower.contains("subscribe")
        && (contains_any(
            &lower,
            &["product", "marketplace", "storefront", "subscription"],
        ) || explicit_msg_product.is_some()
            || path_product.is_some()
            || (is_followup && ctx.history_context.product_id.is_some()));
    let wants_any_marketplace = wants_marketplace_browse || wants_marketplace_subscribe;
    let product_id = explicit_msg_product
        .or_else(|| (!wants_marketplace_browse_explicit).then_some(path_product).flatten())
        .or_else(|| {
            (wants_marketplace_subscribe || (is_followup && wants_any_marketplace))
                .then(|| ctx.history_context.product_id.clone())
                .flatten()
        });

    let wants_lineage = contains_any(&lower, &["lineage", "downstream", "upstream", "impact"]);
    let wants_catalog_detail = contains_any(
        &lower,
        &["column", "cls", "mask", "schema", "inspect", "quality", "dq"],
    );
    let wants_explicit_catalog_non_contract = contains_any(
        &lower,
        &[
            "column", "cls", "mask", "schema", "quality", "dq", "catalog", "asset", "search",
            "find", "discover",
        ],
    );
    let wants_explicit_catalog_non_marketplace = contains_any(
        &lower,
        &["column", "cls", "mask", "schema", "quality", "dq", "asset"],
    );
    let wants_catalog = wants_catalog_detail || contains_any(&lower, &["catalog", "asset"]);
    let wants_catalog_search = contains_any(&lower, &["search", "find", "discover"]);
    let wants_start_workflow =
        lower.contains("start workflow") || lower.contains("workflows.start");
    let explicit_wf_id = extract_workflow_instance_id(ctx.message);
    let wf_instance_id = explicit_wf_id.or_else(|| {
        (is_followup
            && contains_any(
                &lower,
                &["workflow", "task", "approval", "sla", "inbox", "escalat", "status", "inspect"],
            ))
        .then(|| ctx.history_context.workflow_instance_id.clone())
        .flatten()
    });
    let wants_explicit_workflow = wants_start_workflow
        || wf_instance_id.is_some()
        || contains_any(&lower, &["workflow", "task", "approval", "inbox", "escalat"]);
    let wants_workflow = wants_explicit_workflow || lower.contains("sla");
    let wants_export = lower.contains("export");
    let wants_tools = contains_any(&lower, &["tool", "capabilit"]);

    let explicit_asset = extract_asset_id(ctx.message, ctx.active_path, ctx.all_tool_names);
    let resolved_asset_from_history = explicit_asset.is_none()
        && (is_followup
            || wants_any_contract
            || wants_lineage
            || wants_catalog_detail
            || wants_export
            || wants_start_workflow);
    let asset_id = explicit_asset.or_else(|| {
        resolved_asset_from_history
            .then(|| ctx.history_context.asset_id.clone())
            .flatten()
    });
    let explicit_contract_id = extract_contract_id(ctx.message);
    let contract_id = explicit_contract_id.or_else(|| {
        (is_followup && wants_any_contract)
            .then(|| ctx.history_context.contract_id.clone())
            .flatten()
    });
    let column_name = extract_column_name(ctx.message, asset_id.as_deref()).or_else(|| {
        (is_followup && wants_lineage)
            .then(|| ctx.history_context.column.clone())
            .flatten()
    });
    let effective_symbol = ctx.active_symbol.or(ctx.history_context.symbol.as_deref());
    let search_query = extract_search_query(ctx.message, effective_symbol);

    let resolve_semantic_tool =
        find_tool_name(ctx, "semantic_layer.resolve_metric", ".resolve_metric");
    let query_semantic_tool =
        find_tool_name(ctx, "semantic_layer.query_semantic", ".query_semantic");
    let propose_bundle_tool = find_tool_name(
        ctx,
        "semantic_layer.propose_change_bundle",
        ".propose_change_bundle",
    );
    let has_semantic_tools = resolve_semantic_tool.is_some()
        || query_semantic_tool.is_some()
        || propose_bundle_tool.is_some();

    let wants_semantic_propose = has_semantic_tools
        && contains_any(
            &lower,
            &[
                "propose change bundle",
                "propose mapping",
                "propose semantic",
            ],
        );
    let wants_semantic_query = has_semantic_tools
        && !wants_semantic_propose
        && (contains_any(&lower, &["query metric", "semantic query", "arrow flight"])
            || (contains_any(&lower, &["calculate", "compute"])
                && contains_any(
                    &lower,
                    &[
                        "metric",
                        "dimension",
                        " by ",
                        "semantic",
                        "perspective",
                        "measure",
                        "aggregate",
                        "kpi",
                    ],
                )));
    let wants_semantic_resolve_explicit = has_semantic_tools
        && contains_any(
            &lower,
            &[
                "disambiguate",
                "perspective",
                "metric definition",
                "semantic metric",
                "resolve metric",
                "semantic layer",
                "semantic model",
            ],
        );
    let wants_semantic_resolve_bare = resolve_semantic_tool.is_some()
        && !wants_any_contract
        && !wants_any_marketplace
        && !wants_lineage
        && !wants_catalog
        && !wants_workflow
        && !wants_export
        && !wants_tools
        && !wants_semantic_propose
        && !wants_semantic_query
        && is_bare_metric_lookup(ctx.message, &lower);
    let wants_semantic_resolve = wants_semantic_resolve_explicit || wants_semantic_resolve_bare;

    let semantic_term = extract_semantic_term(ctx.message)
        .or_else(|| {
            (is_followup || wants_semantic_query || wants_semantic_resolve || wants_semantic_propose)
                .then(|| ctx.history_context.metric_term.clone())
                .flatten()
        });
    let semantic_perspective = extract_semantic_perspective(ctx.message);
    let semantic_dimensions = extract_semantic_dimensions(ctx.message);

    let mut actions: Vec<PlannedAction> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    // 0b. Operational Ontology & Knowledge Graph intents (when `ontology.*` tools are registered)
    let onto_world_tool = find_tool_name(ctx, "ontology.describe_world", ".describe_world");
    let onto_resolve_tool = find_tool_name(ctx, "ontology.resolve", "ontology.resolve");
    let onto_traverse_tool = find_tool_name(ctx, "ontology.traverse", ".traverse");
    let onto_impact_tool = find_tool_name(ctx, "ontology.impact_analysis", ".impact_analysis");
    let onto_actions_tool = find_tool_name(ctx, "ontology.list_actions", ".list_actions");
    let onto_propose_tool = find_tool_name(ctx, "ontology.propose_action", ".propose_action");
    let has_ontology_tools = onto_world_tool.is_some()
        || onto_resolve_tool.is_some()
        || onto_traverse_tool.is_some()
        || onto_impact_tool.is_some()
        || onto_actions_tool.is_some()
        || onto_propose_tool.is_some();

    let extract_ontology_target = |raw: &str, low: &str| -> String {
        for (needle, canonical) in [
            ("official aum", "Official AUM"),
            ("aum", "Official AUM"),
            ("ex-ante var", "Ex-Ante VaR"),
            ("var", "Ex-Ante VaR"),
            ("client mandate", "client_mandate"),
            ("mandate", "client_mandate"),
            ("risk exposure", "risk_exposure"),
            ("trade execution", "trade_execution"),
            ("research filing", "research_filing"),
            ("desk briefing", "desk_briefing"),
            ("investment fund", "fund"),
            ("fund", "fund"),
        ] {
            if low.contains(needle) {
                return canonical.to_owned();
            }
        }
        semantic_term
            .clone()
            .or_else(|| asset_id.clone())
            .unwrap_or_else(|| raw.trim().to_owned())
    };

    let wants_onto_propose = has_ontology_tools
        && contains_any(
            &lower,
            &[
                "simulate",
                "var shock",
                "risk shock",
                "stress test",
                "certify domain sla",
                "certify fund",
                "launch ontology action",
                "propose ontology action",
            ],
        );
    let wants_onto_impact = has_ontology_tools
        && !wants_onto_propose
        && contains_any(
            &lower,
            &[
                "what depends on",
                "depends on",
                "blast radius",
                "ontology impact",
                "impact analysis",
                "downstream of",
                "affected by",
            ],
        );
    let wants_onto_traverse = has_ontology_tools
        && !wants_onto_propose
        && !wants_onto_impact
        && contains_any(
            &lower,
            &[
                "traverse",
                "connected to",
                "neighbors of",
                "relationships for",
                "ontology graph for",
                "linked to fund",
                "live fund instances",
            ],
        );
    let wants_onto_actions = has_ontology_tools
        && !wants_onto_propose
        && contains_any(
            &lower,
            &[
                "ontology actions",
                "what actions",
                "available actions",
                "permitted actions",
            ],
        );
    let wants_onto_world = has_ontology_tools
        && !wants_onto_propose
        && !wants_onto_impact
        && !wants_onto_traverse
        && !wants_onto_actions
        && contains_any(
            &lower,
            &[
                "describe ontology",
                "knowledge graph",
                "show ontology",
                "ontology world",
                "ontology overview",
                "business objects",
                "operational ontology",
            ],
        );
    let wants_onto_resolve = has_ontology_tools
        && !wants_onto_propose
        && !wants_onto_impact
        && !wants_onto_traverse
        && !wants_onto_actions
        && !wants_onto_world
        && contains_any(
            &lower,
            &[
                "resolve concept",
                "ontology resolve",
                "business concept",
                "concept for",
            ],
        );

    let mut planned_ontology_any = false;
    if wants_onto_propose
        && let Some(ref tool) = onto_propose_tool
    {
        let action_slug = if lower.contains("certify") || lower.contains("sla") {
            "certify_domain_sla"
        } else if lower.contains("access") {
            "request_object_access"
        } else if lower.contains("mapping") {
            "propose_semantic_mapping"
        } else {
            "simulate_fund_risk_blast_radius"
        };
        push_unique_action(
            &mut actions,
            &mut seen,
            PlannedAction::InvokeTool(PlannedToolCall {
                tool: tool.clone(),
                arguments: serde_json::json!({
                    "action_type_id": action_slug,
                    "object_ref": "urn:object:caspian:fund",
                    "parameters": { "shock_bps": "50" },
                    "justification": ctx.message,
                }),
            }),
        );
        planned_ontology_any = true;
    } else if wants_onto_impact
        && let Some(ref tool) = onto_impact_tool
    {
        let target = extract_ontology_target(ctx.message, &lower);
        push_unique_action(
            &mut actions,
            &mut seen,
            PlannedAction::InvokeTool(PlannedToolCall {
                tool: tool.clone(),
                arguments: serde_json::json!({ "node": target, "depth": 3 }),
            }),
        );
        if let Some(ref res_tool) = onto_resolve_tool {
            push_unique_action(
                &mut actions,
                &mut seen,
                PlannedAction::InvokeTool(PlannedToolCall {
                    tool: res_tool.clone(),
                    arguments: serde_json::json!({ "query": target }),
                }),
            );
        }
        planned_ontology_any = true;
    } else if wants_onto_traverse
        && let Some(ref tool) = onto_traverse_tool
    {
        let target = extract_ontology_target(ctx.message, &lower);
        push_unique_action(
            &mut actions,
            &mut seen,
            PlannedAction::InvokeTool(PlannedToolCall {
                tool: tool.clone(),
                arguments: serde_json::json!({
                    "node": target,
                    "depth": 2,
                    "include_instances": true
                }),
            }),
        );
        planned_ontology_any = true;
    } else if wants_onto_actions
        && let Some(ref tool) = onto_actions_tool
    {
        let target = extract_ontology_target(ctx.message, &lower);
        push_unique_action(
            &mut actions,
            &mut seen,
            PlannedAction::InvokeTool(PlannedToolCall {
                tool: tool.clone(),
                arguments: serde_json::json!({ "object_ref": target }),
            }),
        );
        planned_ontology_any = true;
    } else if wants_onto_world
        && let Some(ref tool) = onto_world_tool
    {
        push_unique_action(
            &mut actions,
            &mut seen,
            PlannedAction::InvokeTool(PlannedToolCall {
                tool: tool.clone(),
                arguments: serde_json::json!({}),
            }),
        );
        planned_ontology_any = true;
    } else if wants_onto_resolve
        && let Some(ref tool) = onto_resolve_tool
    {
        let target = extract_ontology_target(ctx.message, &lower);
        push_unique_action(
            &mut actions,
            &mut seen,
            PlannedAction::InvokeTool(PlannedToolCall {
                tool: tool.clone(),
                arguments: serde_json::json!({ "query": target }),
            }),
        );
        planned_ontology_any = true;
    }

    // 0d. Unified Discover Faceted Search intent (`search.faceted_query`)
    let faceted_search_tool = find_tool_name(ctx, "search.faceted_query", ".faceted_query");
    let wants_faceted_search = faceted_search_tool.is_some()
        && !planned_ontology_any
        && contains_any(
            &lower,
            &[
                "faceted search",
                "discover search",
                "search across",
                "find all",
                "find confidential",
                "find datasets",
                "find assets",
                "find metrics",
                "search for ",
                "look up ",
                "pv01",
                "dv01",
                "synonym",
                "homonym",
            ],
        );
    if wants_faceted_search
        && let Some(ref tool) = faceted_search_tool
    {
        let mut facets = serde_json::Map::new();
        for (needle, tier) in [
            ("highly_restricted", "HIGHLY_RESTRICTED"),
            ("restricted", "RESTRICTED"),
            ("confidential", "CONFIDENTIAL"),
            ("internal", "INTERNAL"),
            ("public", "PUBLIC"),
        ] {
            if lower.contains(needle) {
                facets.insert("classification".to_owned(), serde_json::json!([tier]));
                break;
            }
        }
        for (needle, dom) in [
            ("investment group", "ig"),
            (" ig ", "ig"),
            ("global finance", "gf"),
            (" gf ", "gf"),
            ("client group", "cg"),
            ("legal & compliance", "lc"),
            ("global technology", "gt"),
        ] {
            if lower.contains(needle) {
                facets.insert("domain_id".to_owned(), serde_json::json!([dom]));
                break;
            }
        }
        let cleaned_q = ctx
            .message
            .replace("faceted search", "")
            .replace("Faceted search", "")
            .replace("search across", "")
            .replace("find all", "")
            .replace("Find all", "")
            .replace("find confidential", "")
            .replace("Find confidential", "")
            .replace("search for", "")
            .replace("Search for", "")
            .trim()
            .to_owned();
        let q_arg = if cleaned_q.is_empty() {
            search_query.clone()
        } else {
            cleaned_q
        };
        let mut args = serde_json::Map::new();
        args.insert("query".to_owned(), serde_json::json!(q_arg));
        if !facets.is_empty() {
            args.insert("facets".to_owned(), serde_json::Value::Object(facets));
        }
        push_unique_action(
            &mut actions,
            &mut seen,
            PlannedAction::InvokeTool(PlannedToolCall {
                tool: tool.clone(),
                arguments: serde_json::Value::Object(args),
            }),
        );
    }

    // 0c. Brand-neutral Semantic Layer intents (when registered in McpGateway)
    let mut planned_semantic_any = planned_ontology_any;
    if !planned_ontology_any && wants_semantic_propose
        && let Some(ref propose_tool) = propose_bundle_tool
    {
        let mut args = serde_json::Map::new();
        args.insert("summary".to_owned(), serde_json::json!(ctx.message));
        if let Some(ref term) = semantic_term {
            args.insert("metric".to_owned(), serde_json::json!(term));
        }
        if let Some(ref aid) = asset_id {
            args.insert("asset_id".to_owned(), serde_json::json!(aid));
        }
        if let Some(ref persp) = semantic_perspective {
            args.insert("perspective".to_owned(), serde_json::json!(persp));
        }
        push_unique_action(
            &mut actions,
            &mut seen,
            PlannedAction::InvokeTool(PlannedToolCall {
                tool: propose_tool.clone(),
                arguments: serde_json::Value::Object(args),
            }),
        );
        planned_semantic_any = true;
    } else if !planned_ontology_any {
        if wants_semantic_resolve
            && let Some(ref resolve_tool) = resolve_semantic_tool
        {
            let mut args = serde_json::Map::new();
            if let Some(ref term) = semantic_term {
                args.insert("term".to_owned(), serde_json::json!(term));
            }
            if let Some(ref persp) = semantic_perspective {
                args.insert("perspective".to_owned(), serde_json::json!(persp));
            }
            push_unique_action(
                &mut actions,
                &mut seen,
                PlannedAction::InvokeTool(PlannedToolCall {
                    tool: resolve_tool.clone(),
                    arguments: serde_json::Value::Object(args),
                }),
            );
            planned_semantic_any = true;
        }
        if wants_semantic_query
            && let Some(ref query_tool) = query_semantic_tool
        {
            let mut args = serde_json::Map::new();
            if let Some(ref term) = semantic_term {
                args.insert("metric".to_owned(), serde_json::json!(term));
            }
            if !semantic_dimensions.is_empty() {
                args.insert(
                    "dimensions".to_owned(),
                    serde_json::json!(semantic_dimensions),
                );
            }
            if let Some(ref persp) = semantic_perspective {
                args.insert("perspective".to_owned(), serde_json::json!(persp));
            }
            push_unique_action(
                &mut actions,
                &mut seen,
                PlannedAction::InvokeTool(PlannedToolCall {
                    tool: query_tool.clone(),
                    arguments: serde_json::Value::Object(args),
                }),
            );
            planned_semantic_any = true;
        }
    }

    // 0. Brand-neutral ODCS/ODPS contract intents (when registered in McpGateway)
    let mut planned_contract_drift_or_diff = false;
    let mut planned_contract_any = false;
    if wants_contract_drift
        && let Some(drift_tool) =
            find_tool_name(ctx, "data_catalog.check_contract_drift", ".check_contract_drift")
    {
        push_unique_action(
            &mut actions,
            &mut seen,
            PlannedAction::InvokeTool(PlannedToolCall {
                tool: drift_tool,
                arguments: build_contract_tool_args(asset_id.as_deref(), contract_id.as_deref()),
            }),
        );
        planned_contract_drift_or_diff = true;
        planned_contract_any = true;
    }
    if wants_contract_diff
        && let Some(diff_tool) =
            find_tool_name(ctx, "data_catalog.diff_contract", ".diff_contract")
    {
        push_unique_action(
            &mut actions,
            &mut seen,
            PlannedAction::InvokeTool(PlannedToolCall {
                tool: diff_tool,
                arguments: build_contract_tool_args(asset_id.as_deref(), contract_id.as_deref()),
            }),
        );
        planned_contract_drift_or_diff = true;
        planned_contract_any = true;
    }
    let wants_companion_contract_inspect = !planned_contract_drift_or_diff
        || contains_any(&lower, &["sla", "cde", "odps", "inspect"]);
    if wants_contract_inspect
        && wants_companion_contract_inspect
        && let Some(inspect_contract_tool) =
            find_tool_name(ctx, "data_catalog.inspect_contract", ".inspect_contract")
    {
        push_unique_action(
            &mut actions,
            &mut seen,
            PlannedAction::InvokeTool(PlannedToolCall {
                tool: inspect_contract_tool,
                arguments: build_contract_tool_args(asset_id.as_deref(), contract_id.as_deref()),
            }),
        );
        planned_contract_any = true;
    }

    // 0b. Brand-neutral Data Marketplace intents (when registered in McpGateway)
    let mut planned_marketplace_any = false;
    if wants_marketplace_subscribe
        && let Some(sub_tool) = find_tool_name(
            ctx,
            "data_marketplace.request_subscription",
            ".request_subscription",
        )
    {
        let mut args = serde_json::Map::new();
        if let Some(ref pid) = product_id {
            args.insert("product_id".to_owned(), serde_json::json!(pid));
        }
        push_unique_action(
            &mut actions,
            &mut seen,
            PlannedAction::InvokeTool(PlannedToolCall {
                tool: sub_tool,
                arguments: serde_json::Value::Object(args),
            }),
        );
        planned_marketplace_any = true;
    } else if wants_marketplace_browse {
        if let Some(ref pid) = product_id
            && let Some(inspect_product_tool) = find_tool_name(
                ctx,
                "data_marketplace.inspect_product",
                ".inspect_product",
            )
        {
            push_unique_action(
                &mut actions,
                &mut seen,
                PlannedAction::InvokeTool(PlannedToolCall {
                    tool: inspect_product_tool,
                    arguments: serde_json::json!({ "product_id": pid }),
                }),
            );
            planned_marketplace_any = true;
        } else if let Some(browse_tool) = find_tool_name(
            ctx,
            "data_marketplace.browse_products",
            ".browse_products",
        ) {
            let mut args = serde_json::Map::new();
            let mp_query = extract_marketplace_search_query(ctx.message);
            if !mp_query.is_empty() {
                args.insert("query".to_owned(), serde_json::json!(mp_query));
            }
            push_unique_action(
                &mut actions,
                &mut seen,
                PlannedAction::InvokeTool(PlannedToolCall {
                    tool: browse_tool,
                    arguments: serde_json::Value::Object(args),
                }),
            );
            planned_marketplace_any = true;
        }
    }

    // 1. Lineage + optional companion asset inspection
    if wants_lineage {
        if let Some(lineage_tool) =
            find_tool_name(ctx, "data_catalog.trace_lineage", ".trace_lineage")
        {
            let direction = if lower.contains("upstream") && !lower.contains("downstream") {
                "upstream"
            } else if lower.contains("downstream") && !lower.contains("upstream") {
                "downstream"
            } else {
                "both"
            };
            let mut args = serde_json::Map::new();
            if let Some(ref aid) = asset_id {
                args.insert("asset_id".to_owned(), serde_json::json!(aid));
            }
            if let Some(ref col) = column_name {
                args.insert("column".to_owned(), serde_json::json!(col));
            }
            args.insert("direction".to_owned(), serde_json::json!(direction));
            push_unique_action(
                &mut actions,
                &mut seen,
                PlannedAction::InvokeTool(PlannedToolCall {
                    tool: lineage_tool,
                    arguments: serde_json::Value::Object(args),
                }),
            );
        }

        if wants_catalog_detail
            && let Some(ref aid) = asset_id
            && let Some(inspect_tool) =
                find_tool_name(ctx, "data_catalog.inspect_asset", ".inspect_asset")
        {
            push_unique_action(
                &mut actions,
                &mut seen,
                PlannedAction::InvokeTool(PlannedToolCall {
                    tool: inspect_tool,
                    arguments: serde_json::json!({ "asset_id": aid }),
                }),
            );
        }
    }

    // 2. Catalog / Asset / Masking / CLS / Schema / Quality
    if wants_catalog
        && (!planned_contract_any || wants_explicit_catalog_non_contract)
        && (!planned_marketplace_any || wants_explicit_catalog_non_marketplace)
        && (!planned_semantic_any || wants_explicit_catalog_non_marketplace)
    {
        if let Some(ref aid) = asset_id
            && let Some(inspect_tool) =
                find_tool_name(ctx, "data_catalog.inspect_asset", ".inspect_asset")
        {
            push_unique_action(
                &mut actions,
                &mut seen,
                PlannedAction::InvokeTool(PlannedToolCall {
                    tool: inspect_tool,
                    arguments: serde_json::json!({ "asset_id": aid }),
                }),
            );
        }
        if (asset_id.is_none() || wants_catalog_search)
            && let Some(search_tool) = find_search_tool_name(ctx)
        {
            push_unique_action(
                &mut actions,
                &mut seen,
                PlannedAction::InvokeTool(PlannedToolCall {
                    tool: search_tool,
                    arguments: serde_json::json!({ "query": search_query }),
                }),
            );
        }
    }

    // 3. Workflows / Tasks / Approvals / SLA / Inbox / Escalations
    if wants_workflow && (!planned_contract_any || wants_explicit_workflow) {
        if wants_start_workflow {
            let def_id = extract_workflow_def_id(ctx.message, ctx.workflow_def_ids)
                .unwrap_or_default();
            let mut values = serde_json::Map::new();
            if let Some(ref aid) = asset_id {
                values.insert("dataset".to_owned(), serde_json::json!(aid));
            }
            push_unique_action(
                &mut actions,
                &mut seen,
                PlannedAction::InvokeTool(PlannedToolCall {
                    tool: "workflows.start".to_owned(),
                    arguments: serde_json::json!({
                        "def_id": def_id,
                        "values": serde_json::Value::Object(values),
                    }),
                }),
            );
        } else {
            if let Some(ref iid) = wf_instance_id {
                push_unique_action(
                    &mut actions,
                    &mut seen,
                    PlannedAction::InvokeTool(PlannedToolCall {
                        tool: "workflows.inspect".to_owned(),
                        arguments: serde_json::json!({ "instance_id": iid }),
                    }),
                );
            }
            if wf_instance_id.is_none()
                || contains_any(&lower, &["task", "inbox", "approval", "sla", "escalat"])
            {
                let mut task_args = serde_json::Map::new();
                if is_followup
                    && let Some(ref aid) = asset_id
                {
                    task_args.insert("asset_id".to_owned(), serde_json::json!(aid));
                }
                push_unique_action(
                    &mut actions,
                    &mut seen,
                    PlannedAction::InvokeTool(PlannedToolCall {
                        tool: "workflows.list_tasks".to_owned(),
                        arguments: serde_json::Value::Object(task_args),
                    }),
                );
            }
        }
    }

    // 4. Export (HITL-gated)
    if wants_export && let Some(export_tool) = find_export_tool_name(ctx) {
        let mut args = serde_json::Map::new();
        if let Some(ref aid) = asset_id {
            args.insert("asset_id".to_owned(), serde_json::json!(aid));
        }
        if let Some(sym) = effective_symbol {
            args.insert("symbol".to_owned(), serde_json::json!(sym));
        }
        push_unique_action(
            &mut actions,
            &mut seen,
            PlannedAction::InvokeTool(PlannedToolCall {
                tool: export_tool,
                arguments: serde_json::Value::Object(args),
            }),
        );
    }

    // 5. Authorized MCP tools & capabilities
    if wants_tools {
        push_unique_action(&mut actions, &mut seen, PlannedAction::ListAuthorizedTools);
    }

    // 6. Default fallback when no specific intent matched
    if actions.is_empty() {
        if let Some(ref pid) = product_id
            && let Some(inspect_product_tool) = find_tool_name(
                ctx,
                "data_marketplace.inspect_product",
                ".inspect_product",
            )
        {
            push_unique_action(
                &mut actions,
                &mut seen,
                PlannedAction::InvokeTool(PlannedToolCall {
                    tool: inspect_product_tool,
                    arguments: serde_json::json!({ "product_id": pid }),
                }),
            );
        }

        if let Some(ref aid) = asset_id
            && let Some(inspect_tool) =
                find_tool_name(ctx, "data_catalog.inspect_asset", ".inspect_asset")
        {
            push_unique_action(
                &mut actions,
                &mut seen,
                PlannedAction::InvokeTool(PlannedToolCall {
                    tool: inspect_tool,
                    arguments: serde_json::json!({ "asset_id": aid }),
                }),
            );
        }

        if ctx.has_workflows {
            push_unique_action(
                &mut actions,
                &mut seen,
                PlannedAction::InvokeTool(PlannedToolCall {
                    tool: "workflows.list_tasks".to_owned(),
                    arguments: serde_json::json!({}),
                }),
            );
        }

        if !search_query.is_empty()
            && let Some(search_tool) = find_search_tool_name(ctx)
        {
            push_unique_action(
                &mut actions,
                &mut seen,
                PlannedAction::InvokeTool(PlannedToolCall {
                    tool: search_tool,
                    arguments: serde_json::json!({ "query": search_query }),
                }),
            );
        }

        if actions.is_empty() {
            if let Some(query_tool) = ctx
                .visible_tools
                .iter()
                .find(|t| !t.require_human_approval && !is_builtin_workflow_mcp_tool(&t.name))
            {
                let mut args = serde_json::Map::new();
                if let Some(sym) = effective_symbol {
                    args.insert("symbol".to_owned(), serde_json::json!(sym));
                }
                if !search_query.is_empty() {
                    args.insert("query".to_owned(), serde_json::json!(search_query));
                }
                push_unique_action(
                    &mut actions,
                    &mut seen,
                    PlannedAction::InvokeTool(PlannedToolCall {
                        tool: query_tool.name.clone(),
                        arguments: serde_json::Value::Object(args),
                    }),
                );
            } else {
                push_unique_action(&mut actions, &mut seen, PlannedAction::ListAuthorizedTools);
            }
        }
    }

    actions
}

// ---------------------------------------------------------------------------
// Pure Extraction Helpers
// ---------------------------------------------------------------------------

fn trim_token_punctuation(token: &str) -> &str {
    token.trim_matches(|c: char| {
        matches!(
            c,
            '`' | '\'' | '"' | ',' | ';' | ':' | '?' | '!' | '(' | ')' | '[' | ']' | '{' | '}' | '.'
        )
    })
}

fn is_valid_dot_asset_id(token: &str, all_tool_names: &[String]) -> bool {
    if !token.contains('.') || token.starts_with("workflows.") {
        return false;
    }
    if all_tool_names
        .iter()
        .any(|tool| tool.eq_ignore_ascii_case(token))
    {
        return false;
    }
    let segments: Vec<&str> = token.split('.').collect();
    if segments.len() < 2 || segments.len() > 4 {
        return false;
    }
    segments.iter().all(|seg| {
        let mut chars = seg.chars();
        chars.next().is_some_and(|first| first.is_ascii_alphabetic())
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    })
}

fn extract_asset_id(
    message: &str,
    active_path: Option<&str>,
    all_tool_names: &[String],
) -> Option<String> {
    if let Some(found) = message.split_whitespace().find_map(|raw| {
        let clean = trim_token_punctuation(raw);
        is_valid_dot_asset_id(clean, all_tool_names).then(|| clean.to_owned())
    }) {
        return Some(found);
    }

    let path = active_path?;
    let rest = path.strip_prefix("/catalog/")?;
    let seg = rest.split(['/', '?', '#']).next()?.trim();
    if seg.is_empty() {
        return None;
    }
    Some(seg.replace("%2E", ".").replace("%2e", "."))
}

fn is_column_stopword(word: &str) -> bool {
    matches!(
        word,
        "me" | "my"
            | "the"
            | "this"
            | "that"
            | "asset"
            | "assets"
            | "dataset"
            | "datasets"
            | "table"
            | "tables"
            | "all"
            | "current"
            | "active"
            | "screen"
            | "context"
            | "schema"
            | "lineage"
            | "workflow"
            | "workflows"
            | "task"
            | "tasks"
            | "export"
            | "approval"
            | "approvals"
            | "mask"
            | "masking"
            | "cls"
            | "quality"
            | "dq"
            | "upstream"
            | "downstream"
            | "impact"
    )
}

fn is_valid_column_ident(token: &str) -> bool {
    let mut chars = token.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn extract_column_name(message: &str, asset_id: Option<&str>) -> Option<String> {
    let tokens: Vec<&str> = message.split_whitespace().collect();
    for (idx, raw) in tokens.iter().enumerate() {
        let kw = trim_token_punctuation(raw).to_ascii_lowercase();
        let explicit_col_kw = matches!(kw.as_str(), "column" | "col" | "field");
        if (explicit_col_kw || kw == "for")
            && let Some(next_raw) = tokens.get(idx + 1)
        {
            let candidate = trim_token_punctuation(next_raw);
            let candidate_lower = candidate.to_ascii_lowercase();
            let matches_asset = asset_id.is_some_and(|aid| aid.eq_ignore_ascii_case(candidate));
            if !candidate.is_empty()
                && !matches_asset
                && is_valid_column_ident(candidate)
                && (explicit_col_kw || !is_column_stopword(&candidate_lower))
            {
                return Some(candidate.to_owned());
            }
        }
    }
    None
}

fn extract_workflow_instance_id(message: &str) -> Option<String> {
    message.split_whitespace().find_map(|raw| {
        let clean = trim_token_punctuation(raw);
        let lower = clean.to_ascii_lowercase();
        (lower.starts_with("wf-")
            && clean.len() > 3
            && clean
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .then(|| clean.to_owned())
    })
}

fn is_contract_id_stopword(word: &str) -> bool {
    matches!(
        word,
        "drift"
            | "diff"
            | "for"
            | "of"
            | "on"
            | "in"
            | "to"
            | "from"
            | "with"
            | "and"
            | "or"
            | "the"
            | "this"
            | "that"
            | "it"
            | "its"
            | "all"
            | "my"
            | "sla"
            | "slas"
            | "cde"
            | "cdes"
            | "odcs"
            | "odps"
            | "cedar"
            | "compliance"
            | "check"
            | "inspect"
            | "version"
            | "versions"
            | "status"
            | "summary"
            | "details"
            | "changes"
            | "schema"
            | "quality"
            | "policies"
            | "policy"
            | "asset"
            | "dataset"
    )
}

fn extract_contract_id(message: &str) -> Option<String> {
    if let Some(urn_or_slug) = message.split_whitespace().find_map(|raw| {
        let clean = trim_token_punctuation(raw);
        let lower = clean.to_ascii_lowercase();
        let is_prefixed = lower.starts_with("urn:datacontract:")
            || lower.starts_with("urn:odcs:")
            || lower.starts_with("urn:odps:")
            || (lower.starts_with("contract-") && clean.len() > "contract-".len())
            || (lower.starts_with("odcs-") && clean.len() > "odcs-".len())
            || (lower.starts_with("odps-") && clean.len() > "odps-".len());
        (is_prefixed
            && clean
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace()))
        .then(|| clean.to_owned())
    }) {
        return Some(urn_or_slug);
    }

    let tokens: Vec<&str> = message.split_whitespace().collect();
    for (idx, raw) in tokens.iter().enumerate() {
        let kw = trim_token_punctuation(raw).to_ascii_lowercase();
        if matches!(kw.as_str(), "contract" | "contract_id")
            && let Some(next_raw) = tokens.get(idx + 1)
        {
            let candidate = trim_token_punctuation(next_raw);
            let candidate_lower = candidate.to_ascii_lowercase();
            if candidate.len() >= 3
                && !candidate.contains('.')
                && !is_contract_id_stopword(&candidate_lower)
                && candidate
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':'))
                && candidate.chars().any(|c| c.is_ascii_alphabetic())
            {
                return Some(candidate.to_owned());
            }
        }
    }
    None
}

fn is_product_id_stopword(word: &str) -> bool {
    matches!(
        word,
        "catalog"
            | "storefront"
            | "marketplace"
            | "subscription"
            | "subscriptions"
            | "subscribe"
            | "product"
            | "products"
            | "data"
            | "list"
            | "browse"
            | "show"
            | "all"
            | "my"
            | "the"
            | "this"
            | "that"
            | "it"
            | "its"
            | "for"
            | "to"
            | "in"
            | "of"
            | "on"
            | "with"
            | "and"
            | "or"
            | "from"
            | "available"
            | "published"
            | "active"
            | "draft"
            | "details"
            | "detail"
            | "info"
            | "summary"
            | "status"
            | "sla"
            | "slas"
            | "contract"
            | "contracts"
            | "tier"
            | "tiers"
            | "access"
            | "request"
            | "requests"
            | "inspect"
            | "search"
            | "find"
            | "discover"
            | "port"
            | "ports"
            | "output"
            | "outputs"
            | "schema"
            | "certified"
            | "featured"
    )
}

fn extract_product_id_from_path(active_path: Option<&str>) -> Option<String> {
    let rest = active_path?.strip_prefix("/marketplace/")?;
    let seg = rest.split(['/', '?', '#']).next()?.trim();
    if seg.is_empty() {
        return None;
    }
    Some(seg.replace("%2E", ".").replace("%2e", "."))
}

fn extract_product_id_from_message(message: &str) -> Option<String> {
    if let Some(prefixed) = message.split_whitespace().find_map(|raw| {
        let clean = trim_token_punctuation(raw);
        let lower = clean.to_ascii_lowercase();
        let is_prefixed = lower.starts_with("urn:odps:")
            || lower.starts_with("urn:dataproduct:")
            || lower.starts_with("urn:product:")
            || (lower.starts_with("prod-") && clean.len() > "prod-".len())
            || (lower.starts_with("dp-") && clean.len() > "dp-".len())
            || (lower.starts_with("dp_") && clean.len() > "dp_".len())
            || (lower.starts_with("product-") && clean.len() > "product-".len())
            || (lower.starts_with("product_") && clean.len() > "product_".len());
        (is_prefixed
            && clean
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace()))
        .then(|| clean.to_owned())
    }) {
        return Some(prefixed);
    }

    let tokens: Vec<&str> = message.split_whitespace().collect();
    for (idx, raw) in tokens.iter().enumerate() {
        let kw = trim_token_punctuation(raw).to_ascii_lowercase();
        if matches!(kw.as_str(), "product" | "product_id")
            && let Some(next_raw) = tokens.get(idx + 1)
        {
            let candidate = trim_token_punctuation(next_raw);
            let candidate_lower = candidate.to_ascii_lowercase();
            if candidate.len() >= 3
                && !is_product_id_stopword(&candidate_lower)
                && candidate
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':' | '.'))
                && candidate.chars().any(|c| c.is_ascii_alphabetic())
            {
                return Some(candidate.to_owned());
            }
        }
    }
    None
}

fn extract_product_id(message: &str, active_path: Option<&str>) -> Option<String> {
    extract_product_id_from_message(message).or_else(|| extract_product_id_from_path(active_path))
}

fn extract_marketplace_search_query(message: &str) -> String {
    message
        .split_whitespace()
        .map(trim_token_punctuation)
        .filter(|tok| {
            let lower = tok.to_ascii_lowercase();
            tok.len() >= 2
                && !is_product_id_stopword(&lower)
                && !matches!(
                    lower.as_str(),
                    "me" | "get"
                        | "are"
                        | "is"
                        | "what"
                        | "which"
                        | "please"
                        | "about"
                        | "view"
                        | "open"
                        | "check"
                        | "current"
                        | "screen"
                        | "context"
                        | "summarize"
                )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn extract_workflow_def_id(message: &str, registered_defs: &[String]) -> Option<String> {
    let lower = message.to_ascii_lowercase();
    if let Some(matched) = registered_defs
        .iter()
        .find(|def| lower.contains(&def.to_ascii_lowercase()))
    {
        return Some(matched.clone());
    }
    if let Some(ident) = message.split_whitespace().find_map(|raw| {
        let clean = trim_token_punctuation(raw);
        let lower_tok = clean.to_ascii_lowercase();
        (clean.contains('_')
            && !clean.contains('.')
            && !matches!(lower_tok.as_str(), "start_workflow" | "list_tasks")
            && is_valid_column_ident(clean))
        .then(|| clean.to_owned())
    }) {
        return Some(ident);
    }
    registered_defs.first().cloned()
}

fn is_semantic_stopword(word: &str) -> bool {
    matches!(
        word,
        "a" | "an"
            | "the"
            | "is"
            | "are"
            | "was"
            | "were"
            | "be"
            | "to"
            | "of"
            | "in"
            | "on"
            | "for"
            | "from"
            | "with"
            | "by"
            | "at"
            | "as"
            | "or"
            | "and"
            | "me"
            | "my"
            | "our"
            | "your"
            | "this"
            | "that"
            | "it"
            | "its"
            | "what"
            | "what's"
            | "which"
            | "how"
            | "show"
            | "get"
            | "please"
            | "help"
            | "hello"
            | "hi"
            | "hey"
            | "thanks"
            | "status"
            | "disambiguate"
            | "resolve"
            | "define"
            | "definition"
            | "explain"
            | "perspective"
            | "perspectives"
            | "metric"
            | "metrics"
            | "semantic"
            | "layer"
            | "model"
            | "query"
            | "calculate"
            | "compute"
            | "arrow"
            | "flight"
            | "dimension"
            | "dimensions"
            | "propose"
            | "change"
            | "bundle"
            | "mapping"
            | "under"
            | "using"
            | "via"
            | "across"
            | "all"
            | "current"
            | "active"
            | "tool"
            | "tools"
    )
}

fn is_valid_semantic_term(token: &str) -> bool {
    let len = token.len();
    if !(2..=64).contains(&len) {
        return false;
    }
    let mut chars = token.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

fn is_bare_metric_lookup(message: &str, lower: &str) -> bool {
    let tokens: Vec<&str> = message
        .split_whitespace()
        .map(trim_token_punctuation)
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.is_empty() {
        return false;
    }
    if tokens.len() <= 2 {
        return tokens.iter().any(|tok| {
            let low = tok.to_ascii_lowercase();
            is_valid_semantic_term(tok) && !is_semantic_stopword(&low)
        });
    }
    let starts_with_def = lower.starts_with("what is ")
        || lower.starts_with("what's ")
        || lower.starts_with("define ")
        || lower.starts_with("explain ");
    starts_with_def
        && tokens.len() <= 5
        && tokens.iter().any(|tok| {
            let low = tok.to_ascii_lowercase();
            is_valid_semantic_term(tok) && !is_semantic_stopword(&low)
        })
}

fn extract_semantic_perspective(message: &str) -> Option<String> {
    let tokens: Vec<&str> = message
        .split_whitespace()
        .map(trim_token_punctuation)
        .filter(|t| !t.is_empty())
        .collect();
    for (idx, tok) in tokens.iter().enumerate() {
        if tok.eq_ignore_ascii_case("perspective") {
            if let Some(next) = tokens.get(idx + 1) {
                let low = next.to_ascii_lowercase();
                if is_valid_semantic_term(next) && !is_semantic_stopword(&low) {
                    return Some((*next).to_owned());
                }
            }
            if idx > 0
                && let Some(prev) = tokens.get(idx - 1)
            {
                let low = prev.to_ascii_lowercase();
                if is_valid_semantic_term(prev) && !is_semantic_stopword(&low) {
                    return Some((*prev).to_owned());
                }
            }
        }
    }
    None
}

fn extract_semantic_dimensions(message: &str) -> Vec<String> {
    let tokens: Vec<&str> = message
        .split_whitespace()
        .map(trim_token_punctuation)
        .filter(|t| !t.is_empty())
        .collect();
    let mut dims = Vec::new();
    let Some(by_pos) = tokens.iter().position(|t| t.eq_ignore_ascii_case("by")) else {
        return dims;
    };
    for tok in &tokens[by_pos + 1..] {
        let low = tok.to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "under" | "for" | "with" | "perspective" | "using" | "via" | "in" | "from"
        ) {
            break;
        }
        if low == "and" || low == "or" {
            continue;
        }
        if is_valid_semantic_term(tok) && !is_semantic_stopword(&low) && dims.len() < 4 {
            dims.push((*tok).to_owned());
        }
    }
    dims
}

fn extract_semantic_term(message: &str) -> Option<String> {
    let tokens: Vec<&str> = message
        .split_whitespace()
        .map(trim_token_punctuation)
        .filter(|t| !t.is_empty())
        .collect();
    let perspective = extract_semantic_perspective(message);
    let dims = extract_semantic_dimensions(message);
    let is_excluded = |tok: &str| {
        let low = tok.to_ascii_lowercase();
        is_semantic_stopword(&low)
            || perspective
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(tok))
            || dims.iter().any(|d| d.eq_ignore_ascii_case(tok))
    };

    // Prefer the token immediately following a semantic action keyword.
    for (idx, tok) in tokens.iter().enumerate() {
        let low = tok.to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "disambiguate"
                | "resolve"
                | "metric"
                | "definition"
                | "calculate"
                | "compute"
                | "define"
                | "query"
        ) {
            for candidate in tokens.iter().skip(idx + 1).take(3) {
                if is_valid_semantic_term(candidate) && !is_excluded(candidate) {
                    return Some((*candidate).to_owned());
                }
            }
        }
    }

    // Fallback: first non-stopword identifier token in the prompt (covers bare terms & "what is X?").
    tokens
        .iter()
        .find(|tok| is_valid_semantic_term(tok) && !is_excluded(tok))
        .map(|tok| (*tok).to_owned())
}

fn extract_search_query(message: &str, active_symbol: Option<&str>) -> String {
    let filtered: Vec<&str> = message
        .split_whitespace()
        .map(trim_token_punctuation)
        .filter(|tok| {
            let lower = tok.to_ascii_lowercase();
            tok.len() >= 2
                && !matches!(
                    lower.as_str(),
                    "search"
                        | "find"
                        | "list"
                        | "show"
                        | "get"
                        | "me"
                        | "my"
                        | "the"
                        | "in"
                        | "on"
                        | "of"
                        | "to"
                        | "for"
                        | "about"
                        | "all"
                        | "please"
                        | "catalog"
                        | "asset"
                        | "assets"
                        | "dataset"
                        | "datasets"
                        | "trace"
                        | "inspect"
                        | "context"
                        | "summarize"
                        | "summary"
                        | "current"
                        | "screen"
                )
        })
        .collect();
    if !filtered.is_empty() {
        return filtered.join(" ");
    }
    active_symbol.map_or_else(String::new, str::to_owned)
}

// ---------------------------------------------------------------------------
// Grounded Answer & Deep-Link Synthesis
// ---------------------------------------------------------------------------

fn summarize_tool_output(
    tool_name: &str,
    args: &serde_json::Value,
    structured: &serde_json::Value,
) -> String {
    match tool_name {
        "workflows.list_tasks" => {
            let open = structured
                .get("open_count")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let escalated = structured
                .get("escalated_count")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            format!("Found {open} open workflow task(s) ({escalated} escalated).")
        }
        "workflows.inspect" => {
            let iid = structured
                .get("instance_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("instance");
            let title = structured
                .get("def_title")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("workflow");
            let status = structured
                .get("status")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown");
            format!("Workflow {iid} ({title}) is currently {status}.")
        }
        "workflows.start" => {
            let iid = structured
                .get("instance_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("instance");
            let title = structured
                .get("def_title")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("workflow");
            let open = structured
                .get("open_tasks")
                .and_then(serde_json::Value::as_array)
                .map_or(0, Vec::len);
            format!("Started workflow {iid} ({title}) with {open} open task(s).")
        }
        "ontology.describe_world" => {
            let nodes = structured
                .get("node_count")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let edges = structured
                .get("edge_count")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let models = structured
                .get("models")
                .and_then(serde_json::Value::as_array)
                .map_or(0, Vec::len);
            format!(
                "Operational Ontology spans {models} domain model(s) with {nodes} visible node(s) and {edges} governed relationship(s) in your access scope."
            )
        }
        "ontology.resolve" => {
            let query = structured
                .get("query")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("term");
            let matches = structured
                .get("matches")
                .and_then(serde_json::Value::as_array);
            let count = matches.map_or(0, Vec::len);
            let names: Vec<&str> = matches
                .into_iter()
                .flatten()
                .take(4)
                .filter_map(|m| m.get("display_name").and_then(serde_json::Value::as_str))
                .collect();
            if names.is_empty() {
                format!("Ontology resolver found {count} match(es) for '{query}'.")
            } else {
                format!(
                    "Ontology resolved '{query}' to {count} canonical node(s): {}.",
                    names.join(", ")
                )
            }
        }
        "ontology.traverse" => {
            let seed = structured
                .get("seed")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("node");
            let n_cnt = structured
                .get("node_count")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let e_cnt = structured
                .get("edge_count")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let inst_cnt = structured
                .get("instances")
                .and_then(serde_json::Value::as_array)
                .map_or(0, Vec::len);
            format!(
                "Traversed {n_cnt} connected node(s) and {e_cnt} edge(s) around '{seed}' ({inst_cnt} live governed instance preview(s))."
            )
        }
        "search.faceted_query" => {
            let total = structured
                .get("total_matched")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let accessible = structured
                .get("total_accessible")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let q = structured
                .get("query")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let top_titles: Vec<&str> = structured
                .get("hits")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .take(4)
                .filter_map(|h| h.get("title").and_then(serde_json::Value::as_str))
                .collect();
            let disambig_note = structured
                .get("disambiguation")
                .and_then(|d| d.get("senses"))
                .and_then(serde_json::Value::as_array)
                .filter(|s| s.len() >= 2)
                .map_or_else(String::new, |s| {
                    format!(" ({} disambiguation perspectives available)", s.len())
                });
            if top_titles.is_empty() {
                format!(
                    "Faceted search for '{q}' matched {total} of {accessible} accessible enterprise items{disambig_note}."
                )
            } else {
                format!(
                    "Faceted search for '{q}' matched {total} of {accessible} accessible items{disambig_note}: {}.",
                    top_titles.join(", ")
                )
            }
        }
        "ontology.impact_analysis" => {
            let root = structured
                .get("root")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("node");
            let total = structured
                .get("total_impacted_nodes")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let metrics = structured
                .get("affected_metrics")
                .and_then(serde_json::Value::as_array)
                .map_or(0, Vec::len);
            let products = structured
                .get("affected_products")
                .and_then(serde_json::Value::as_array)
                .map_or(0, Vec::len);
            let contracts = structured
                .get("affected_contracts")
                .and_then(serde_json::Value::as_array)
                .map_or(0, Vec::len);
            format!(
                "Blast-radius analysis for '{root}': {total} connected node(s) impacted across {metrics} metric(s), {products} data product(s), and {contracts} data asset(s)."
            )
        }
        "ontology.list_actions" => {
            let count = structured
                .get("action_count")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let names: Vec<&str> = structured
                .get("actions")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .take(4)
                .filter_map(|a| a.get("display_name").and_then(serde_json::Value::as_str))
                .collect();
            if names.is_empty() {
                format!("Found {count} governed operational action(s).")
            } else {
                format!(
                    "Found {count} governed operational action(s): {}.",
                    names.join(", ")
                )
            }
        }
        "ontology.propose_action" => {
            if let Some(summary) = structured.get("summary").and_then(serde_json::Value::as_str) {
                summary.to_owned()
            } else if let Some(wf) = structured
                .get("workflow_instance_id")
                .and_then(serde_json::Value::as_str)
            {
                let act = structured
                    .get("action_name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("Ontology Action");
                format!("Launched governance workflow {wf} for '{act}'.")
            } else {
                "Executed governed operational ontology action.".to_owned()
            }
        }
        _ if tool_name.ends_with(".resolve_metric") => {
            let term = structured
                .get("canonical_name")
                .or_else(|| structured.get("metric"))
                .or_else(|| structured.get("term"))
                .or_else(|| args.get("term"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("metric");
            let status = structured
                .get("status")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let candidates = structured
                .get("candidates")
                .or_else(|| structured.get("perspectives"))
                .or_else(|| structured.get("definitions"))
                .and_then(serde_json::Value::as_array);
            if status.eq_ignore_ascii_case("ambiguous")
                || candidates.is_some_and(|arr| arr.len() > 1)
            {
                let items = candidates.map_or(&[][..], Vec::as_slice);
                let labels: Vec<String> = items
                    .iter()
                    .take(4)
                    .filter_map(|item| {
                        let name = item
                            .get("canonical_name")
                            .or_else(|| item.get("name"))
                            .or_else(|| item.get("metric"))
                            .and_then(serde_json::Value::as_str);
                        let persp = item
                            .get("perspective")
                            .and_then(serde_json::Value::as_str);
                        match (name, persp) {
                            (Some(n), Some(p)) => Some(format!("{n} ({p})")),
                            (Some(n), None) => Some(n.to_owned()),
                            (None, Some(p)) => Some(p.to_owned()),
                            (None, None) => None,
                        }
                    })
                    .collect();
                let count = items.len();
                if labels.is_empty() {
                    format!(
                        "Metric '{term}' matched {count} semantic perspective(s); specify a perspective to disambiguate."
                    )
                } else {
                    format!(
                        "Metric '{term}' has {count} perspective definition(s): {}. Specify a perspective to disambiguate.",
                        labels.join(", ")
                    )
                }
            } else {
                let persp = structured
                    .get("perspective")
                    .or_else(|| args.get("perspective"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let expr = structured
                    .get("expression")
                    .or_else(|| structured.get("formula"))
                    .or_else(|| structured.get("description"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let persp_part = persp.map_or_else(String::new, |p| format!(" ({p} perspective)"));
                let expr_part = expr.map_or_else(String::new, |e| format!(": {e}"));
                format!("Resolved semantic metric '{term}'{persp_part}{expr_part}.")
            }
        }
        _ if tool_name.ends_with(".query_semantic") => {
            let metric = structured
                .get("metric")
                .or_else(|| structured.get("canonical_name"))
                .or_else(|| args.get("metric"))
                .or_else(|| args.get("term"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("metric");
            let persp = structured
                .get("perspective")
                .or_else(|| args.get("perspective"))
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let row_count = structured
                .get("row_count")
                .or_else(|| structured.get("rowCount"))
                .and_then(serde_json::Value::as_u64)
                .or_else(|| {
                    structured
                        .get("rows")
                        .and_then(serde_json::Value::as_array)
                        .map(|a| a.len() as u64)
                });
            let persp_part = persp.map_or_else(String::new, |p| format!(" ({p})"));
            match row_count {
                Some(n) => format!(
                    "Executed governed semantic query for '{metric}'{persp_part}: returned {n} row(s)."
                ),
                None => format!("Executed governed semantic query for '{metric}'{persp_part}."),
            }
        }
        _ if tool_name.ends_with(".propose_change_bundle") => {
            let status = structured
                .get("status")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("proposed");
            let wf_id = structured
                .get("workflow_instance_id")
                .or_else(|| structured.get("instance_id"))
                .or_else(|| structured.get("bundle_id"))
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let branches = structured
                .get("branch_count")
                .and_then(serde_json::Value::as_u64)
                .or_else(|| {
                    structured
                        .get("branches")
                        .or_else(|| structured.get("child_workflows"))
                        .and_then(serde_json::Value::as_array)
                        .map(|a| a.len() as u64)
                });
            let branch_note = branches.map_or_else(String::new, |b| format!(", {b} sub-workflow branch(es)"));
            match wf_id {
                Some(iid) => format!(
                    "Proposed semantic change bundle (status: {status}, workflow: {iid}{branch_note})."
                ),
                None => format!(
                    "Proposed semantic change bundle (status: {status}{branch_note})."
                ),
            }
        }
        _ if tool_name.ends_with(".trace_lineage") => {
            let asset = structured
                .get("asset_id")
                .or_else(|| args.get("asset_id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("target asset");
            let upstream_n = structured
                .get("upstream")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len);
            let downstream_n = structured
                .get("downstream")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len);
            let col_note = structured
                .get("column")
                .or_else(|| args.get("column"))
                .and_then(serde_json::Value::as_str)
                .map_or_else(String::new, |c| format!(" (column `{c}`)"));
            if let (Some(u), Some(d)) = (upstream_n, downstream_n) {
                format!("Traced lineage for {asset}{col_note}: {u} upstream, {d} downstream.")
            } else {
                let edges_n = structured
                    .get("edges")
                    .and_then(serde_json::Value::as_array)
                    .map(Vec::len);
                if let Some(e) = edges_n {
                    format!("Traced lineage for {asset}{col_note} across {e} edge(s).")
                } else {
                    format!("Traced lineage for {asset}{col_note}.")
                }
            }
        }
        _ if tool_name.ends_with(".check_contract_drift") => {
            let target = structured
                .get("datasetId")
                .or_else(|| structured.get("dataset_id"))
                .or_else(|| structured.get("asset_id"))
                .or_else(|| structured.get("contractId"))
                .or_else(|| structured.get("contract_id"))
                .or_else(|| args.get("asset_id"))
                .or_else(|| args.get("contract_id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("target contract");
            let critical = structured
                .get("criticalCount")
                .or_else(|| structured.get("critical_count"))
                .or_else(|| structured.get("critical_findings"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let warnings = structured
                .get("warningCount")
                .or_else(|| structured.get("warning_count"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let slice = structured
                .get("draft_slice")
                .or_else(|| structured.get("sliceId"))
                .or_else(|| structured.get("slice_id"))
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let has_draft = structured
                .get("synthesizedCedarDraft")
                .or_else(|| structured.get("synthesized_cedar_draft"))
                .or_else(|| structured.get("draft_cedar"))
                .and_then(serde_json::Value::as_str)
                .is_some_and(|s| !s.trim().is_empty())
                || structured
                    .get("draft_staged")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
            if critical > 0 {
                let draft_note = match (has_draft, slice) {
                    (true, Some(sid)) => {
                        format!("; remediation Cedar draft ready for Policy Playground (capability `{sid}`)")
                    }
                    (true, None) => {
                        "; remediation Cedar draft ready for Policy Playground".to_owned()
                    }
                    (false, _) => String::new(),
                };
                format!(
                    "Contract drift check for {target}: {critical} critical finding(s), {warnings} warning(s){draft_note}."
                )
            } else if warnings > 0 {
                format!(
                    "Contract drift check for {target}: 0 critical findings, {warnings} warning(s)."
                )
            } else {
                format!(
                    "Contract drift check for {target}: compliant (0 critical findings, 0 warnings)."
                )
            }
        }
        _ if tool_name.ends_with(".inspect_contract") => {
            let cid = structured
                .get("contractId")
                .or_else(|| structured.get("contract_id"))
                .or_else(|| structured.get("datasetId"))
                .or_else(|| structured.get("dataset_id"))
                .or_else(|| structured.get("asset_id"))
                .or_else(|| structured.get("id"))
                .or_else(|| args.get("asset_id"))
                .or_else(|| args.get("contract_id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("contract");
            let ver = structured
                .get("version")
                .or_else(|| structured.get("contract_version"))
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let status = structured
                .get("status")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let mut details = Vec::new();
            if let Some(cols) = structured
                .get("column_count")
                .or_else(|| structured.get("columnCount"))
                .and_then(serde_json::Value::as_u64)
                .or_else(|| {
                    structured
                        .get("columns")
                        .and_then(serde_json::Value::as_array)
                        .map(|a| a.len() as u64)
                })
            {
                details.push(format!("{cols} column(s)"));
            }
            if let Some(cdes) = structured
                .get("cde_count")
                .or_else(|| structured.get("cdeCount"))
                .and_then(serde_json::Value::as_u64)
            {
                details.push(format!("{cdes} CDE(s)"));
            }
            if let Some(slas) = structured
                .get("sla_count")
                .or_else(|| structured.get("slaCount"))
                .and_then(serde_json::Value::as_u64)
                .or_else(|| {
                    structured
                        .get("slaProperties")
                        .or_else(|| structured.get("sla_properties"))
                        .and_then(serde_json::Value::as_array)
                        .map(|a| a.len() as u64)
                })
            {
                details.push(format!("{slas} SLA(s)"));
            }
            let ver_part = ver.map_or_else(String::new, |v| format!(" v{v}"));
            let status_part = status.map_or_else(String::new, |s| format!(" ({s})"));
            let detail_part = if details.is_empty() {
                String::new()
            } else {
                format!(": {}", details.join(", "))
            };
            format!("Inspected ODCS contract {cid}{ver_part}{status_part}{detail_part}.")
        }
        _ if tool_name.ends_with(".diff_contract") => {
            let target = structured
                .get("contractId")
                .or_else(|| structured.get("contract_id"))
                .or_else(|| structured.get("datasetId"))
                .or_else(|| structured.get("dataset_id"))
                .or_else(|| structured.get("asset_id"))
                .or_else(|| args.get("asset_id"))
                .or_else(|| args.get("contract_id"))
                .and_then(serde_json::Value::as_str);
            let from_ver = structured
                .get("fromVersion")
                .or_else(|| structured.get("from_version"))
                .and_then(serde_json::Value::as_str);
            let to_ver = structured
                .get("toVersion")
                .or_else(|| structured.get("to_version"))
                .and_then(serde_json::Value::as_str);
            let breaking = structured
                .get("breakingCount")
                .or_else(|| structured.get("breaking_count"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let non_breaking = structured
                .get("nonBreakingCount")
                .or_else(|| structured.get("non_breaking_count"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let target_part = target.map_or_else(String::new, |t| format!(" for {t}"));
            let range_part = match (from_ver, to_ver) {
                (Some(f), Some(t)) => format!(" ({f} -> {t})"),
                _ => String::new(),
            };
            format!(
                "Contract diff{target_part}{range_part}: {breaking} breaking, {non_breaking} non-breaking change(s)."
            )
        }
        _ if tool_name.ends_with(".browse_products") => {
            let arr = structured
                .get("products")
                .or_else(|| structured.get("items"))
                .or_else(|| structured.get("results"))
                .and_then(serde_json::Value::as_array);
            let count = arr.map(|a| a.len() as u64).or_else(|| {
                structured
                    .get("count")
                    .or_else(|| structured.get("total"))
                    .or_else(|| structured.get("product_count"))
                    .or_else(|| structured.get("productCount"))
                    .and_then(serde_json::Value::as_u64)
            });
            match count {
                Some(0) => "No matching data products found in the Data Marketplace.".to_owned(),
                Some(n) => {
                    let preview: Vec<String> = arr
                        .into_iter()
                        .flatten()
                        .take(3)
                        .filter_map(|p| {
                            let id = p
                                .get("product_id")
                                .or_else(|| p.get("productId"))
                                .or_else(|| p.get("id"))
                                .or_else(|| p.get("slug"))
                                .and_then(serde_json::Value::as_str);
                            let name = p
                                .get("name")
                                .or_else(|| p.get("title"))
                                .and_then(serde_json::Value::as_str);
                            match (name, id) {
                                (Some(nm), Some(pid)) if nm != pid => Some(format!("{nm} ({pid})")),
                                (Some(nm), _) => Some(nm.to_owned()),
                                (None, Some(pid)) => Some(pid.to_owned()),
                                (None, None) => None,
                            }
                        })
                        .collect();
                    if preview.is_empty() {
                        format!("Found {n} data product(s) in the Data Marketplace.")
                    } else {
                        format!(
                            "Found {n} data product(s) in the Data Marketplace: {}.",
                            preview.join(", ")
                        )
                    }
                }
                None => "Browsed Data Marketplace product catalog.".to_owned(),
            }
        }
        _ if tool_name.ends_with(".inspect_product") => {
            let pid = structured
                .get("product_id")
                .or_else(|| structured.get("productId"))
                .or_else(|| structured.get("id"))
                .or_else(|| structured.get("slug"))
                .or_else(|| args.get("product_id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("product");
            let name = structured
                .get("name")
                .or_else(|| structured.get("title"))
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let ver = structured
                .get("version")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let status = structured
                .get("status")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let mut details = Vec::new();
            if let Some(ports) = structured
                .get("output_ports")
                .or_else(|| structured.get("outputPorts"))
                .or_else(|| structured.get("ports"))
                .and_then(serde_json::Value::as_array)
                .map(Vec::len)
            {
                details.push(format!("{ports} output port(s)"));
            }
            if let Some(subs) = structured
                .get("subscriber_count")
                .or_else(|| structured.get("subscriberCount"))
                .and_then(serde_json::Value::as_u64)
                .or_else(|| {
                    structured
                        .get("subscribers")
                        .and_then(serde_json::Value::as_array)
                        .map(|a| a.len() as u64)
                })
            {
                details.push(format!("{subs} subscriber(s)"));
            }
            let label = match name {
                Some(nm) if nm != pid => format!("{nm} ({pid})"),
                _ => pid.to_owned(),
            };
            let ver_part = ver.map_or_else(String::new, |v| format!(" v{v}"));
            let status_part = status.map_or_else(String::new, |s| format!(" ({s})"));
            let detail_part = if details.is_empty() {
                String::new()
            } else {
                format!(": {}", details.join(", "))
            };
            format!("Inspected data product {label}{ver_part}{status_part}{detail_part}.")
        }
        _ if tool_name.ends_with(".request_subscription") => {
            let pid = structured
                .get("product_id")
                .or_else(|| structured.get("productId"))
                .or_else(|| args.get("product_id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("data product");
            let status = structured
                .get("status")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("submitted");
            let sub_ref = structured
                .get("subscription_id")
                .or_else(|| structured.get("subscriptionId"))
                .or_else(|| structured.get("workflow_instance_id"))
                .or_else(|| structured.get("instance_id"))
                .or_else(|| structured.get("id"))
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match sub_ref {
                Some(r) => format!(
                    "Submitted marketplace subscription request for {pid} (status: {status}, ref: {r})."
                ),
                None => format!(
                    "Submitted marketplace subscription request for {pid} (status: {status})."
                ),
            }
        }
        _ if tool_name.ends_with(".inspect_asset") => {
            let asset = structured
                .get("asset_id")
                .or_else(|| structured.get("id"))
                .or_else(|| args.get("asset_id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("asset");
            let cols = structured
                .get("columns")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len);
            let masked = structured
                .get("masked_columns")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len);
            match (cols, masked) {
                (Some(c), Some(m)) => {
                    format!("Inspected {asset}: {c} column(s), {m} CLS-masked.")
                }
                (Some(c), None) => format!("Inspected {asset}: {c} column(s) available."),
                _ => format!("Inspected catalog metadata for {asset}."),
            }
        }
        _ if tool_name.contains(".search_") => {
            let count = structured
                .get("hits")
                .or_else(|| structured.get("results"))
                .or_else(|| structured.get("assets"))
                .or_else(|| structured.get("items"))
                .and_then(serde_json::Value::as_array)
                .map(Vec::len);
            count.map_or_else(
                || format!("Executed {tool_name}."),
                |n| format!("Search via {tool_name} returned {n} matching item(s)."),
            )
        }
        _ => structured
            .get("summary")
            .or_else(|| structured.get("message"))
            .and_then(serde_json::Value::as_str)
            .map_or_else(|| format!("Executed {tool_name} successfully."), str::to_owned),
    }
}

fn synthesize_grounded_answer(
    steps: &[CopilotStepTrace],
    hitl_pending: Option<&CopilotHitlPending>,
) -> String {
    if steps.is_empty() {
        return "No matching tools were available for this request under your current entitlements."
            .to_owned();
    }
    let mut parts: Vec<String> = steps.iter().map(|s| s.summary.clone()).collect();
    if let Some(pending) = hitl_pending {
        parts.push(format!(
            "Review and click Approve HITL & Execute to run {}.",
            pending.tool
        ));
    }
    parts.join(" ")
}

fn push_unique_link(
    links: &mut Vec<CopilotDeepLink>,
    seen_hrefs: &mut BTreeSet<String>,
    label: impl Into<String>,
    href: impl Into<String>,
) {
    if links.len() >= 5 {
        return;
    }
    let href_str = href.into();
    if href_str.starts_with('/') && seen_hrefs.insert(href_str.clone()) {
        links.push(CopilotDeepLink {
            label: label.into(),
            href: href_str,
        });
    }
}

fn synthesize_deep_links(steps: &[CopilotStepTrace]) -> Vec<CopilotDeepLink> {
    let mut links: Vec<CopilotDeepLink> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    for step in steps {
        match step.tool.as_str() {
            "workflows.list_tasks" => {
                push_unique_link(&mut links, &mut seen, "Open Workflows Console", "/workflows");
                if let Some(tasks) = step
                    .structured_content
                    .get("tasks")
                    .and_then(serde_json::Value::as_array)
                {
                    for task in tasks.iter().take(2) {
                        if let Some(iid) = task
                            .get("instance_id")
                            .and_then(serde_json::Value::as_str)
                        {
                            push_unique_link(
                                &mut links,
                                &mut seen,
                                format!("Inspect {iid}"),
                                format!("/workflows/{iid}"),
                            );
                        }
                    }
                }
            }
            "workflows.inspect" | "workflows.start" => {
                if let Some(iid) = step
                    .structured_content
                    .get("instance_id")
                    .and_then(serde_json::Value::as_str)
                {
                    push_unique_link(
                        &mut links,
                        &mut seen,
                        format!("Open Workflow {iid}"),
                        format!("/workflows/{iid}"),
                    );
                }
            }
            "mcp.list_tools" => {
                push_unique_link(&mut links, &mut seen, "Open Agent & MCP Console", "/agents");
            }
            "search.faceted_query" => {
                let q = step
                    .structured_content
                    .get("query")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .trim();
                let href = if q.is_empty() {
                    "/search".to_owned()
                } else {
                    format!("/search?q={}", crate::handlers::percent_encode_query(q))
                };
                push_unique_link(&mut links, &mut seen, "Open Full Discover Search", href);
            }
            tool if tool.starts_with("ontology.") => {
                push_unique_link(
                    &mut links,
                    &mut seen,
                    "Open Operational Ontology",
                    "/semantic?tab=ontology",
                );
                if let Some(wf_href) = step
                    .structured_content
                    .get("workflow_href")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    let label = step
                        .structured_content
                        .get("workflow_instance_id")
                        .and_then(serde_json::Value::as_str)
                        .map_or_else(
                            || "Open Launched Workflow".to_owned(),
                            |iid| format!("Open Workflow {iid}"),
                        );
                    push_unique_link(&mut links, &mut seen, label, wf_href);
                }
            }
            tool if tool.ends_with(".resolve_metric") || tool.ends_with(".query_semantic") => {
                push_unique_link(
                    &mut links,
                    &mut seen,
                    "Open Semantic Layer",
                    "/semantic",
                );
                if let Some(iid) = step
                    .structured_content
                    .get("workflow_instance_id")
                    .or_else(|| step.structured_content.get("instance_id"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    push_unique_link(
                        &mut links,
                        &mut seen,
                        format!("Open Workflow {iid}"),
                        format!("/workflows?instance={}", percent_encode_query(iid)),
                    );
                }
            }
            tool if tool.ends_with(".propose_change_bundle") => {
                if let Some(iid) = step
                    .structured_content
                    .get("workflow_instance_id")
                    .or_else(|| step.structured_content.get("instance_id"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    push_unique_link(
                        &mut links,
                        &mut seen,
                        format!("Open Change Bundle {iid}"),
                        format!("/workflows?instance={}", percent_encode_query(iid)),
                    );
                }
                push_unique_link(
                    &mut links,
                    &mut seen,
                    "Open Semantic Layer",
                    "/semantic",
                );
            }
            tool if tool.ends_with(".check_contract_drift") => {
                let critical = step
                    .structured_content
                    .get("criticalCount")
                    .or_else(|| step.structured_content.get("critical_count"))
                    .or_else(|| step.structured_content.get("critical_findings"))
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let has_drift = critical > 0
                    || step
                        .structured_content
                        .get("hasCriticalDrift")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false)
                    || step
                        .structured_content
                        .get("synthesizedCedarDraft")
                        .or_else(|| step.structured_content.get("synthesized_cedar_draft"))
                        .or_else(|| step.structured_content.get("draft_cedar"))
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty());
                if has_drift
                    && let Some(slice_id) = step
                        .structured_content
                        .get("draft_slice")
                        .or_else(|| step.structured_content.get("sliceId"))
                        .or_else(|| step.structured_content.get("slice_id"))
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                {
                    let mut href =
                        format!("/policies?draft_slice={}", percent_encode_query(slice_id));
                    if let Some(cid) = step
                        .structured_content
                        .get("contractId")
                        .or_else(|| step.structured_content.get("contract_id"))
                        .or_else(|| step.arguments.get("contract_id"))
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        href.push_str("&contract_id=");
                        href.push_str(&percent_encode_query(cid));
                    }
                    push_unique_link(
                        &mut links,
                        &mut seen,
                        format!("Review Drift Draft ({slice_id})"),
                        href,
                    );
                }
                if let Some(aid) = step
                    .structured_content
                    .get("asset_id")
                    .or_else(|| step.structured_content.get("datasetId"))
                    .or_else(|| step.structured_content.get("dataset_id"))
                    .or_else(|| step.arguments.get("asset_id"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    push_unique_link(
                        &mut links,
                        &mut seen,
                        format!("Open {aid} Contract"),
                        format!("/catalog/{aid}?tab=contract"),
                    );
                }
            }
            tool if tool.ends_with(".inspect_contract") || tool.ends_with(".diff_contract") => {
                if let Some(aid) = step
                    .structured_content
                    .get("asset_id")
                    .or_else(|| step.structured_content.get("datasetId"))
                    .or_else(|| step.structured_content.get("dataset_id"))
                    .or_else(|| step.arguments.get("asset_id"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    push_unique_link(
                        &mut links,
                        &mut seen,
                        format!("Open {aid} Contract"),
                        format!("/catalog/{aid}?tab=contract"),
                    );
                }
                let has_drift = step
                    .structured_content
                    .get("hasCriticalDrift")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
                    || step
                        .structured_content
                        .get("criticalCount")
                        .or_else(|| step.structured_content.get("critical_count"))
                        .and_then(serde_json::Value::as_u64)
                        .is_some_and(|n| n > 0);
                if has_drift
                    && let Some(slice_id) = step
                        .structured_content
                        .get("draft_slice")
                        .or_else(|| step.structured_content.get("sliceId"))
                        .or_else(|| step.structured_content.get("slice_id"))
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                {
                    push_unique_link(
                        &mut links,
                        &mut seen,
                        format!("Review Drift Draft ({slice_id})"),
                        format!("/policies?draft_slice={}", percent_encode_query(slice_id)),
                    );
                }
            }
            tool if tool.ends_with(".browse_products") => {
                push_unique_link(
                    &mut links,
                    &mut seen,
                    "Open Data Marketplace",
                    "/marketplace",
                );
                if let Some(arr) = step
                    .structured_content
                    .get("products")
                    .or_else(|| step.structured_content.get("items"))
                    .or_else(|| step.structured_content.get("results"))
                    .and_then(serde_json::Value::as_array)
                {
                    for item in arr.iter().take(2) {
                        if let Some(pid) = item
                            .get("product_id")
                            .or_else(|| item.get("productId"))
                            .or_else(|| item.get("id"))
                            .or_else(|| item.get("slug"))
                            .and_then(serde_json::Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            let label = item
                                .get("name")
                                .or_else(|| item.get("title"))
                                .and_then(serde_json::Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .unwrap_or(pid);
                            push_unique_link(
                                &mut links,
                                &mut seen,
                                format!("View {label}"),
                                format!("/marketplace/{pid}"),
                            );
                        }
                    }
                }
            }
            tool if tool.ends_with(".inspect_product") => {
                if let Some(pid) = step
                    .structured_content
                    .get("product_id")
                    .or_else(|| step.structured_content.get("productId"))
                    .or_else(|| step.structured_content.get("id"))
                    .or_else(|| step.structured_content.get("slug"))
                    .or_else(|| step.arguments.get("product_id"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let label = step
                        .structured_content
                        .get("name")
                        .or_else(|| step.structured_content.get("title"))
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(pid);
                    push_unique_link(
                        &mut links,
                        &mut seen,
                        format!("Open {label}"),
                        format!("/marketplace/{pid}"),
                    );
                }
                push_unique_link(
                    &mut links,
                    &mut seen,
                    "Browse Data Marketplace",
                    "/marketplace",
                );
            }
            tool if tool.ends_with(".request_subscription") => {
                if let Some(pid) = step
                    .structured_content
                    .get("product_id")
                    .or_else(|| step.structured_content.get("productId"))
                    .or_else(|| step.arguments.get("product_id"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    push_unique_link(
                        &mut links,
                        &mut seen,
                        format!("Open {pid}"),
                        format!("/marketplace/{pid}"),
                    );
                }
                if let Some(iid) = step
                    .structured_content
                    .get("workflow_instance_id")
                    .or_else(|| step.structured_content.get("instance_id"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    push_unique_link(
                        &mut links,
                        &mut seen,
                        format!("Open Workflow {iid}"),
                        format!("/workflows/{iid}"),
                    );
                }
                push_unique_link(
                    &mut links,
                    &mut seen,
                    "Open Data Marketplace",
                    "/marketplace",
                );
            }
            tool if tool.ends_with(".trace_lineage") || tool.ends_with(".inspect_asset") => {
                if let Some(aid) = step
                    .structured_content
                    .get("asset_id")
                    .or_else(|| step.structured_content.get("id"))
                    .or_else(|| step.arguments.get("asset_id"))
                    .and_then(serde_json::Value::as_str)
                {
                    push_unique_link(
                        &mut links,
                        &mut seen,
                        format!("Open {aid}"),
                        format!("/catalog/{aid}"),
                    );
                }
            }
            tool if tool.contains(".search_") => {
                if let Some(arr) = step
                    .structured_content
                    .get("hits")
                    .or_else(|| step.structured_content.get("results"))
                    .or_else(|| step.structured_content.get("assets"))
                    .and_then(serde_json::Value::as_array)
                {
                    for item in arr.iter().take(2) {
                        if let Some(route) = item.get("route").and_then(serde_json::Value::as_str) {
                            let label = item
                                .get("title")
                                .or_else(|| item.get("id"))
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or(route);
                            push_unique_link(&mut links, &mut seen, label, route);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if steps.iter().any(|s| s.audit_sequence > 0) {
        push_unique_link(&mut links, &mut seen, "View Audit Trail", "/audit");
    }

    links
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_tools() -> Vec<VisibleTool> {
        vec![
            VisibleTool {
                name: "data_catalog.trace_lineage".to_owned(),
                description: "Trace upstream and downstream lineage".to_owned(),
                require_human_approval: false,
            },
            VisibleTool {
                name: "data_catalog.inspect_asset".to_owned(),
                description: "Inspect schema and CLS masking".to_owned(),
                require_human_approval: false,
            },
            VisibleTool {
                name: "data_catalog.search_asset".to_owned(),
                description: "Search catalog assets".to_owned(),
                require_human_approval: false,
            },
            VisibleTool {
                name: "data_catalog.export".to_owned(),
                description: "Export dataset snapshot".to_owned(),
                require_human_approval: true,
            },
            VisibleTool {
                name: "workflows.list_tasks".to_owned(),
                description: "List workflow tasks".to_owned(),
                require_human_approval: false,
            },
            VisibleTool {
                name: "workflows.start".to_owned(),
                description: "Start workflow".to_owned(),
                require_human_approval: true,
            },
        ]
    }

    #[test]
    fn planner_chains_lineage_and_asset_inspection_with_column() {
        let tools = sample_tools();
        let all_names: Vec<String> = tools.iter().map(|t| t.name.clone()).collect();
        let defs = vec!["dataset_access_review".to_owned()];
        let empty_history = HistoryContext::default();
        let ctx = PlannerContext {
            message: "Trace downstream lineage for analytics.orders column customer_email and inspect CLS masking",
            active_path: Some("/workspace"),
            active_symbol: None,
            visible_tools: &tools,
            all_tool_names: &all_names,
            workflow_def_ids: &defs,
            has_workflows: true,
            history_context: &empty_history,
        };

        let plan = plan_deterministic_actions(&ctx);
        assert_eq!(plan.len(), 2);
        assert_eq!(
            plan[0],
            PlannedAction::InvokeTool(PlannedToolCall {
                tool: "data_catalog.trace_lineage".to_owned(),
                arguments: serde_json::json!({
                    "asset_id": "analytics.orders",
                    "column": "customer_email",
                    "direction": "downstream"
                }),
            })
        );
        assert_eq!(
            plan[1],
            PlannedAction::InvokeTool(PlannedToolCall {
                tool: "data_catalog.inspect_asset".to_owned(),
                arguments: serde_json::json!({ "asset_id": "analytics.orders" }),
            })
        );
    }

    #[test]
    fn planner_extracts_active_catalog_route_and_chains_workflows() {
        let tools = sample_tools();
        let all_names: Vec<String> = tools.iter().map(|t| t.name.clone()).collect();
        let defs = vec!["dataset_access_review".to_owned()];
        let empty_history = HistoryContext::default();
        let ctx = PlannerContext {
            message: "Summarize context",
            active_path: Some("/catalog/core.customers"),
            active_symbol: None,
            visible_tools: &tools,
            all_tool_names: &all_names,
            workflow_def_ids: &defs,
            has_workflows: true,
            history_context: &empty_history,
        };

        let plan = plan_deterministic_actions(&ctx);
        assert_eq!(plan.len(), 2);
        assert_eq!(
            plan[0],
            PlannedAction::InvokeTool(PlannedToolCall {
                tool: "data_catalog.inspect_asset".to_owned(),
                arguments: serde_json::json!({ "asset_id": "core.customers" }),
            })
        );
        assert_eq!(
            plan[1],
            PlannedAction::InvokeTool(PlannedToolCall {
                tool: "workflows.list_tasks".to_owned(),
                arguments: serde_json::json!({}),
            })
        );
    }

    #[test]
    fn planner_resolves_pronoun_followups_from_history_context() {
        let tools = sample_tools();
        let all_names: Vec<String> = tools.iter().map(|t| t.name.clone()).collect();
        let defs = vec!["dataset_access_review".to_owned()];
        let turns = vec![
            CopilotHistoryTurn {
                id: "turn-1-u".to_owned(),
                timestamp_unix: 100,
                role: CopilotTurnRole::User,
                message: "Inspect analytics.orders column customer_email".to_owned(),
                route: Some("/workspace".to_owned()),
                planner_mode: None,
                steps: Vec::new(),
                links: Vec::new(),
                hitl_pending: None,
            },
            CopilotHistoryTurn {
                id: "turn-1-a".to_owned(),
                timestamp_unix: 100,
                role: CopilotTurnRole::Assistant,
                message: "Inspected analytics.orders.".to_owned(),
                route: Some("/workspace".to_owned()),
                planner_mode: Some(DETERMINISTIC_PLANNER_MODE.to_owned()),
                steps: vec![CopilotStepTrace {
                    step: 1,
                    tool: "data_catalog.inspect_asset".to_owned(),
                    arguments: serde_json::json!({ "asset_id": "analytics.orders" }),
                    status: CopilotStepStatus::Allow,
                    audit_sequence: 1,
                    summary: "Inspected analytics.orders".to_owned(),
                    structured_content: serde_json::json!({
                        "asset_id": "analytics.orders",
                        "column": "customer_email"
                    }),
                }],
                links: vec![CopilotDeepLink {
                    label: "Open analytics.orders".to_owned(),
                    href: "/catalog/analytics.orders".to_owned(),
                }],
                hitl_pending: None,
            },
        ];

        let hctx = extract_history_context(&turns, &all_names);
        assert_eq!(hctx.asset_id.as_deref(), Some("analytics.orders"));
        assert_eq!(hctx.column.as_deref(), Some("customer_email"));

        let export_ctx = PlannerContext {
            message: "export it",
            active_path: Some("/workspace"),
            active_symbol: None,
            visible_tools: &tools,
            all_tool_names: &all_names,
            workflow_def_ids: &defs,
            has_workflows: true,
            history_context: &hctx,
        };
        let export_plan = plan_deterministic_actions(&export_ctx);
        assert_eq!(
            export_plan,
            vec![PlannedAction::InvokeTool(PlannedToolCall {
                tool: "data_catalog.export".to_owned(),
                arguments: serde_json::json!({ "asset_id": "analytics.orders" }),
            })]
        );

        let tasks_ctx = PlannerContext {
            message: "what about its tasks?",
            active_path: Some("/workspace"),
            active_symbol: None,
            visible_tools: &tools,
            all_tool_names: &all_names,
            workflow_def_ids: &defs,
            has_workflows: true,
            history_context: &hctx,
        };
        let tasks_plan = plan_deterministic_actions(&tasks_ctx);
        assert_eq!(
            tasks_plan,
            vec![PlannedAction::InvokeTool(PlannedToolCall {
                tool: "workflows.list_tasks".to_owned(),
                arguments: serde_json::json!({ "asset_id": "analytics.orders" }),
            })]
        );
    }

    #[test]
    fn token_chunking_reconstructs_answer_verbatim() {
        let answer = "Traced lineage for analytics.orders: 1 upstream, 2 downstream. Found 3 open workflow task(s).";
        let chunks = chunk_answer_tokens(answer, 3);
        assert!(chunks.len() >= 3);
        assert_eq!(chunks.concat(), answer);
        assert!(chunk_answer_tokens("", 3).is_empty());
    }

    #[test]
    fn copilot_history_key_is_scoped_by_tenant_and_principal() {
        assert_eq!(
            copilot_history_key("production", "owner_one"),
            "portico:kernel:copilot:history:production:owner_one"
        );
        assert_ne!(
            copilot_history_key("production", "owner_one"),
            copilot_history_key("sandbox", "owner_one")
        );
    }

    #[test]
    fn parse_openai_endpoint_handles_base_and_full_urls() {
        assert_eq!(
            parse_openai_http_endpoint("http://127.0.0.1:11434"),
            Some(("127.0.0.1:11434".to_owned(), "/v1/chat/completions".to_owned()))
        );
        assert_eq!(
            parse_openai_http_endpoint("http://127.0.0.1:8000/v1"),
            Some(("127.0.0.1:8000".to_owned(), "/v1/chat/completions".to_owned()))
        );
        assert_eq!(
            parse_openai_http_endpoint("http://127.0.0.1:8000/v1/chat/completions"),
            Some(("127.0.0.1:8000".to_owned(), "/v1/chat/completions".to_owned()))
        );
        assert_eq!(parse_openai_http_endpoint("https://example.com"), None);
    }

    fn sample_tools_with_contracts() -> Vec<VisibleTool> {
        let mut tools = sample_tools();
        tools.extend([
            VisibleTool {
                name: "data_catalog.check_contract_drift".to_owned(),
                description: "Evaluate ODCS contract against live Cedar CLS policies".to_owned(),
                require_human_approval: false,
            },
            VisibleTool {
                name: "data_catalog.inspect_contract".to_owned(),
                description: "Inspect ODCS/ODPS contract schema, CDEs, and SLAs".to_owned(),
                require_human_approval: false,
            },
            VisibleTool {
                name: "data_catalog.diff_contract".to_owned(),
                description: "Diff two ODCS contract versions for breaking changes".to_owned(),
                require_human_approval: false,
            },
        ]);
        tools
    }

    #[test]
    fn planner_routes_contract_drift_inspect_and_diff_intents_when_registered() {
        let tools = sample_tools_with_contracts();
        let all_names: Vec<String> = tools.iter().map(|t| t.name.clone()).collect();
        let defs = vec!["dataset_access_review".to_owned()];
        let empty_history = HistoryContext::default();

        let make_ctx = |message: &'static str| PlannerContext {
            message,
            active_path: Some("/workspace"),
            active_symbol: None,
            visible_tools: &tools,
            all_tool_names: &all_names,
            workflow_def_ids: &defs,
            has_workflows: true,
            history_context: &empty_history,
        };

        let drift_plan = plan_deterministic_actions(&make_ctx("Check ODCS contract drift"));
        assert_eq!(
            drift_plan,
            vec![PlannedAction::InvokeTool(PlannedToolCall {
                tool: "data_catalog.check_contract_drift".to_owned(),
                arguments: serde_json::json!({}),
            })]
        );

        let drift_with_asset = plan_deterministic_actions(&make_ctx(
            "Check cedar drift for analytics.orders urn:datacontract:orders:v1",
        ));
        assert_eq!(
            drift_with_asset,
            vec![PlannedAction::InvokeTool(PlannedToolCall {
                tool: "data_catalog.check_contract_drift".to_owned(),
                arguments: serde_json::json!({
                    "asset_id": "analytics.orders",
                    "contract_id": "urn:datacontract:orders:v1",
                }),
            })]
        );

        let inspect_plan = plan_deterministic_actions(&make_ctx("Inspect ODCS contract"));
        assert_eq!(
            inspect_plan,
            vec![PlannedAction::InvokeTool(PlannedToolCall {
                tool: "data_catalog.inspect_contract".to_owned(),
                arguments: serde_json::json!({}),
            })]
        );

        let diff_plan =
            plan_deterministic_actions(&make_ctx("Diff ODCS contract for analytics.orders"));
        assert_eq!(
            diff_plan,
            vec![PlannedAction::InvokeTool(PlannedToolCall {
                tool: "data_catalog.diff_contract".to_owned(),
                arguments: serde_json::json!({ "asset_id": "analytics.orders" }),
            })]
        );
    }

    #[test]
    fn contract_summaries_and_deep_links_attach_playground_and_catalog_tab() {
        let drift_trace = CopilotStepTrace {
            step: 1,
            tool: "data_catalog.check_contract_drift".to_owned(),
            arguments: serde_json::json!({ "asset_id": "analytics.orders" }),
            status: CopilotStepStatus::Allow,
            audit_sequence: 11,
            summary: summarize_tool_output(
                "data_catalog.check_contract_drift",
                &serde_json::json!({ "asset_id": "analytics.orders" }),
                &serde_json::json!({
                    "contractId": "urn:datacontract:orders:v1",
                    "datasetId": "analytics.orders",
                    "sliceId": "orders_slice",
                    "criticalCount": 2,
                    "warningCount": 1,
                    "hasCriticalDrift": true,
                    "synthesizedCedarDraft": "forbid(principal, action, resource);"
                }),
            ),
            structured_content: serde_json::json!({
                "contractId": "urn:datacontract:orders:v1",
                "datasetId": "analytics.orders",
                "sliceId": "orders_slice",
                "criticalCount": 2,
                "warningCount": 1,
                "hasCriticalDrift": true,
                "synthesizedCedarDraft": "forbid(principal, action, resource);"
            }),
        };
        assert!(drift_trace.summary.contains("2 critical finding(s)"));
        assert!(drift_trace.summary.contains("Policy Playground"));

        let links = synthesize_deep_links(&[drift_trace]);
        assert!(
            links
                .iter()
                .any(|l| l.href.starts_with("/policies?draft_slice=orders_slice")),
            "expected /policies?draft_slice=... link, got {links:?}"
        );
        assert!(
            links
                .iter()
                .any(|l| l.href == "/catalog/analytics.orders?tab=contract"),
            "expected /catalog/analytics.orders?tab=contract link, got {links:?}"
        );

        let inspect_summary = summarize_tool_output(
            "data_catalog.inspect_contract",
            &serde_json::json!({ "asset_id": "analytics.orders" }),
            &serde_json::json!({
                "contractId": "urn:datacontract:orders:v1",
                "version": "1.2.0",
                "status": "active",
                "column_count": 5,
                "cde_count": 2,
                "sla_count": 1
            }),
        );
        assert!(inspect_summary.contains("urn:datacontract:orders:v1 v1.2.0 (active)"));
        assert!(inspect_summary.contains("2 CDE(s)"));

        let diff_summary = summarize_tool_output(
            "data_catalog.diff_contract",
            &serde_json::json!({ "asset_id": "analytics.orders" }),
            &serde_json::json!({
                "contractId": "urn:datacontract:orders:v1",
                "fromVersion": "1.0.0",
                "toVersion": "2.0.0",
                "breakingCount": 1,
                "nonBreakingCount": 3
            }),
        );
        assert!(diff_summary.contains("1.0.0 -> 2.0.0"));
        assert!(diff_summary.contains("1 breaking, 3 non-breaking"));
    }

    fn sample_tools_with_marketplace() -> Vec<VisibleTool> {
        let mut tools = sample_tools();
        tools.extend([
            VisibleTool {
                name: "data_marketplace.browse_products".to_owned(),
                description: "Browse published data products in the Data Marketplace".to_owned(),
                require_human_approval: false,
            },
            VisibleTool {
                name: "data_marketplace.inspect_product".to_owned(),
                description: "Inspect a specific data product specification and SLAs".to_owned(),
                require_human_approval: false,
            },
            VisibleTool {
                name: "data_marketplace.request_subscription".to_owned(),
                description: "Request subscription access to a data product (HITL)".to_owned(),
                require_human_approval: true,
            },
        ]);
        tools
    }

    #[test]
    fn planner_routes_marketplace_browse_inspect_and_subscribe_when_registered() {
        let tools = sample_tools_with_marketplace();
        let all_names: Vec<String> = tools.iter().map(|t| t.name.clone()).collect();
        let defs = vec!["dataset_access_review".to_owned()];
        let empty_history = HistoryContext::default();

        let make_ctx = |message: &'static str, active_path: &'static str| PlannerContext {
            message,
            active_path: Some(active_path),
            active_symbol: None,
            visible_tools: &tools,
            all_tool_names: &all_names,
            workflow_def_ids: &defs,
            has_workflows: true,
            history_context: &empty_history,
        };

        assert_eq!(
            plan_deterministic_actions(&make_ctx(
                "Browse data marketplace products",
                "/workspace"
            )),
            vec![PlannedAction::InvokeTool(PlannedToolCall {
                tool: "data_marketplace.browse_products".to_owned(),
                arguments: serde_json::json!({}),
            })]
        );

        assert_eq!(
            plan_deterministic_actions(&make_ctx(
                "Show product catalog storefront",
                "/workspace"
            )),
            vec![PlannedAction::InvokeTool(PlannedToolCall {
                tool: "data_marketplace.browse_products".to_owned(),
                arguments: serde_json::json!({}),
            })]
        );

        assert_eq!(
            plan_deterministic_actions(&make_ctx(
                "Search marketplace for billing",
                "/workspace"
            )),
            vec![PlannedAction::InvokeTool(PlannedToolCall {
                tool: "data_marketplace.browse_products".to_owned(),
                arguments: serde_json::json!({ "query": "billing" }),
            })]
        );

        assert_eq!(
            plan_deterministic_actions(&make_ctx(
                "Inspect data product prod-orders-gold",
                "/workspace"
            )),
            vec![PlannedAction::InvokeTool(PlannedToolCall {
                tool: "data_marketplace.inspect_product".to_owned(),
                arguments: serde_json::json!({ "product_id": "prod-orders-gold" }),
            })]
        );

        assert_eq!(
            plan_deterministic_actions(&make_ctx(
                "Subscribe to data product prod-orders-gold",
                "/workspace"
            )),
            vec![PlannedAction::InvokeTool(PlannedToolCall {
                tool: "data_marketplace.request_subscription".to_owned(),
                arguments: serde_json::json!({ "product_id": "prod-orders-gold" }),
            })]
        );

        assert_eq!(
            plan_deterministic_actions(&make_ctx(
                "Subscribe to this product",
                "/marketplace/prod-metrics-v2"
            )),
            vec![PlannedAction::InvokeTool(PlannedToolCall {
                tool: "data_marketplace.request_subscription".to_owned(),
                arguments: serde_json::json!({ "product_id": "prod-metrics-v2" }),
            })]
        );
    }

    #[test]
    fn marketplace_summaries_and_deep_links_emit_storefront_and_product_routes() {
        let browse_payload = serde_json::json!({
            "products": [
                { "product_id": "prod-orders-gold", "name": "Orders Gold" },
                { "product_id": "prod-metrics-v2", "name": "Metrics V2" }
            ]
        });
        let browse_trace = CopilotStepTrace {
            step: 1,
            tool: "data_marketplace.browse_products".to_owned(),
            arguments: serde_json::json!({}),
            status: CopilotStepStatus::Allow,
            audit_sequence: 15,
            summary: summarize_tool_output(
                "data_marketplace.browse_products",
                &serde_json::json!({}),
                &browse_payload,
            ),
            structured_content: browse_payload,
        };
        assert!(browse_trace.summary.contains("Found 2 data product(s)"));
        assert!(browse_trace.summary.contains("Orders Gold (prod-orders-gold)"));
        let browse_links = synthesize_deep_links(&[browse_trace]);
        assert!(browse_links.iter().any(|l| l.href == "/marketplace"));
        assert!(
            browse_links
                .iter()
                .any(|l| l.href == "/marketplace/prod-orders-gold")
        );

        let inspect_payload = serde_json::json!({
            "product_id": "prod-orders-gold",
            "name": "Orders Gold",
            "version": "1.2.0",
            "status": "active",
            "output_ports": ["sql", "arrow"],
            "subscriber_count": 4
        });
        let inspect_trace = CopilotStepTrace {
            step: 1,
            tool: "data_marketplace.inspect_product".to_owned(),
            arguments: serde_json::json!({ "product_id": "prod-orders-gold" }),
            status: CopilotStepStatus::Allow,
            audit_sequence: 16,
            summary: summarize_tool_output(
                "data_marketplace.inspect_product",
                &serde_json::json!({ "product_id": "prod-orders-gold" }),
                &inspect_payload,
            ),
            structured_content: inspect_payload,
        };
        assert!(
            inspect_trace
                .summary
                .contains("Orders Gold (prod-orders-gold) v1.2.0 (active)")
        );
        assert!(inspect_trace.summary.contains("2 output port(s)"));
        let inspect_links = synthesize_deep_links(&[inspect_trace]);
        assert!(
            inspect_links
                .iter()
                .any(|l| l.href == "/marketplace/prod-orders-gold")
        );

        let sub_payload = serde_json::json!({
            "product_id": "prod-orders-gold",
            "subscription_id": "sub-9001",
            "status": "pending_approval"
        });
        let sub_trace = CopilotStepTrace {
            step: 1,
            tool: "data_marketplace.request_subscription".to_owned(),
            arguments: serde_json::json!({ "product_id": "prod-orders-gold" }),
            status: CopilotStepStatus::Allow,
            audit_sequence: 17,
            summary: summarize_tool_output(
                "data_marketplace.request_subscription",
                &serde_json::json!({ "product_id": "prod-orders-gold" }),
                &sub_payload,
            ),
            structured_content: sub_payload,
        };
        assert!(sub_trace.summary.contains("prod-orders-gold"));
        assert!(sub_trace.summary.contains("sub-9001"));
        let sub_links = synthesize_deep_links(&[sub_trace]);
        assert!(
            sub_links
                .iter()
                .any(|l| l.href == "/marketplace/prod-orders-gold")
        );
        assert!(sub_links.iter().any(|l| l.href == "/marketplace"));
    }

    #[test]
    fn planner_routes_ontology_tools_summaries_and_deep_links() {
        let onto_tools = vec![
            VisibleTool {
                name: "ontology.describe_world".to_owned(),
                description: "Describe ontology".to_owned(),
                require_human_approval: false,
            },
            VisibleTool {
                name: "ontology.resolve".to_owned(),
                description: "Resolve term".to_owned(),
                require_human_approval: false,
            },
            VisibleTool {
                name: "ontology.traverse".to_owned(),
                description: "Traverse neighborhood".to_owned(),
                require_human_approval: false,
            },
            VisibleTool {
                name: "ontology.impact_analysis".to_owned(),
                description: "Impact analysis".to_owned(),
                require_human_approval: false,
            },
            VisibleTool {
                name: "ontology.list_actions".to_owned(),
                description: "List actions".to_owned(),
                require_human_approval: false,
            },
            VisibleTool {
                name: "ontology.propose_action".to_owned(),
                description: "Propose action".to_owned(),
                require_human_approval: true,
            },
        ];
        let all_tool_names: Vec<String> = onto_tools.iter().map(|t| t.name.clone()).collect();
        let history = HistoryContext::default();

        let plan = |msg: &str| {
            plan_deterministic_actions(&PlannerContext {
                message: msg,
                active_path: Some("/semantic"),
                active_symbol: None,
                visible_tools: &onto_tools,
                all_tool_names: &all_tool_names,
                has_workflows: false,
                workflow_def_ids: &[],
                history_context: &history,
            })
        };

        let impact = plan("What depends on Official AUM?");
        assert!(matches!(
            &impact[0],
            PlannedAction::InvokeTool(c) if c.tool == "ontology.impact_analysis"
        ));

        let sim = plan("Simulate a Fund VaR shock");
        assert!(matches!(
            &sim[0],
            PlannedAction::InvokeTool(c) if c.tool == "ontology.propose_action"
                && c.arguments["action_type_id"] == "simulate_fund_risk_blast_radius"
        ));

        let world = plan("Describe the operational ontology knowledge graph");
        assert!(matches!(
            &world[0],
            PlannedAction::InvokeTool(c) if c.tool == "ontology.describe_world"
        ));

        let trav = plan("Traverse relationships for fund");
        assert!(matches!(
            &trav[0],
            PlannedAction::InvokeTool(c) if c.tool == "ontology.traverse"
        ));

        let payload = serde_json::json!({
            "root": "concept:urn:concept:caspian:aum",
            "total_impacted_nodes": 19,
            "affected_metrics": ["asset_mgmt.finance.aum_gaap"],
            "affected_products": ["asset-mgmt-core"],
            "affected_contracts": ["am.positions_daily"],
        });
        let trace = CopilotStepTrace {
            step: 1,
            tool: "ontology.impact_analysis".to_owned(),
            arguments: serde_json::json!({ "node": "Official AUM" }),
            status: CopilotStepStatus::Allow,
            audit_sequence: 42,
            summary: summarize_tool_output(
                "ontology.impact_analysis",
                &serde_json::json!({ "node": "Official AUM" }),
                &payload,
            ),
            structured_content: payload,
        };
        assert!(trace.summary.contains("19 connected node(s)"));
        let links = synthesize_deep_links(&[trace]);
        assert!(links.iter().any(|l| l.href == "/semantic?tab=ontology"));
    }
}
