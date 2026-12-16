//! Governed Roc 0.1.0 scripting HTTP API routes (`/api/scripts/*`) for `portico-web`.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use portico_core::{DelegationId, Principal, ScriptId, ScriptSpec, ScriptVersion, UserId};
use portico_script::{
    CedarScriptExecutor, PorticoScriptError, RegisterScriptRequest, validate_roc_workflow_predicate,
};
use roc_forge_script::{EvalBudget, HostRegistry, ScriptValue};
use serde::{Deserialize, Serialize};

/// Shared Axum state for [`script_router`].
#[derive(Clone)]
pub struct ScriptRouterState {
    pub executor: Arc<CedarScriptExecutor>,
    pub default_tenant: String,
    pub policy_epoch: Arc<dyn Fn() -> u64 + Send + Sync>,
}

#[derive(Debug, Deserialize)]
pub struct ScriptQuery {
    pub tenant: Option<String>,
    pub principal: Option<String>,
    pub delegation_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ValidateScriptPayload {
    pub source: String,
    #[serde(default)]
    pub mode: String,
}

#[derive(Debug, Deserialize)]
pub struct EvalScriptPayload {
    pub script_id: Option<String>,
    pub source: Option<String>,
    pub function: String,
    #[serde(default)]
    pub args: Vec<serde_json::Value>,
    #[serde(default)]
    pub allow_draft: bool,
}

#[derive(Debug, Deserialize)]
pub struct PromoteScriptPayload {
    #[serde(default = "default_version_one")]
    pub version: u32,
}

const fn default_version_one() -> u32 {
    1
}

#[derive(Debug, Serialize)]
struct ScriptDto {
    tenant_id: String,
    script_id: String,
    version: u32,
    name: String,
    description: String,
    sha256: String,
    tier: String,
    engine: String,
    status: String,
    allowed_capabilities: Vec<String>,
    created_by: String,
}

impl From<ScriptSpec> for ScriptDto {
    fn from(s: ScriptSpec) -> Self {
        Self {
            tenant_id: s.tenant_id,
            script_id: s.id.as_str().to_owned(),
            version: s.version.get(),
            name: s.name,
            description: s.description,
            sha256: s.sha256,
            tier: s.tier.as_str().to_owned(),
            engine: s.engine.as_str().to_owned(),
            status: s.status.as_str().to_owned(),
            allowed_capabilities: s.allowed_capabilities,
            created_by: s.created_by,
        }
    }
}

/// Builds a standalone mountable Axum router for `/api/scripts/*`.
pub fn script_router(state: ScriptRouterState) -> Router {
    Router::new()
        .route("/api/scripts", get(api_scripts_list).post(api_scripts_register))
        .route("/api/scripts/validate", post(api_scripts_validate))
        .route("/api/scripts/eval", post(api_scripts_eval))
        .route("/api/scripts/{id}/promote", post(api_scripts_promote))
        .with_state(state)
}

fn principal_from_query(q: &ScriptQuery) -> Principal {
    let raw = q.principal.as_deref().unwrap_or("alice");
    let uid = UserId::parse(raw).unwrap_or_else(|_| UserId::parse("alice").expect("valid"));
    Principal::Human(uid)
}

fn map_err_response(err: &PorticoScriptError) -> (StatusCode, Json<serde_json::Value>) {
    let status = match err {
        PorticoScriptError::NotFound(_) => StatusCode::NOT_FOUND,
        PorticoScriptError::Unauthorized(_) => StatusCode::FORBIDDEN,
        PorticoScriptError::Script(e) if e.code() == "ERR_DELEGATION_REVOKED" => {
            StatusCode::FORBIDDEN
        }
        PorticoScriptError::Script(e) if e.code() == "ERR_SCRIPT_CAPABILITY_DENIED" => {
            StatusCode::FORBIDDEN
        }
        _ => StatusCode::BAD_REQUEST,
    };
    let code = match err {
        PorticoScriptError::Script(e) => e.code(),
        PorticoScriptError::NotFound(_) => "ERR_SCRIPT_NOT_FOUND",
        PorticoScriptError::NotActive { .. } => "ERR_SCRIPT_NOT_ACTIVE",
        PorticoScriptError::Unauthorized(_) => "ERR_SCRIPT_FORBIDDEN",
        PorticoScriptError::Spec(_) => "ERR_SCRIPT_INVALID_SPEC",
    };
    (
        status,
        Json(serde_json::json!({
            "ok": false,
            "error_code": code,
            "error": err.to_string(),
        })),
    )
}

async fn api_scripts_list(
    State(state): State<ScriptRouterState>,
    Query(q): Query<ScriptQuery>,
) -> impl IntoResponse {
    let tenant = q.tenant.as_deref().unwrap_or(&state.default_tenant);
    let items: Vec<ScriptDto> = state
        .executor
        .store()
        .list(tenant)
        .into_iter()
        .map(ScriptDto::from)
        .collect();
    Json(serde_json::json!({ "ok": true, "scripts": items }))
}

async fn api_scripts_register(
    State(state): State<ScriptRouterState>,
    Query(q): Query<ScriptQuery>,
    Json(mut req): Json<RegisterScriptRequest>,
) -> impl IntoResponse {
    if req.tenant_id.is_empty() {
        req.tenant_id = q
            .tenant
            .clone()
            .unwrap_or_else(|| state.default_tenant.clone());
    }
    let principal = principal_from_query(&q);
    match state.executor.register_draft(&principal, req) {
        Ok(spec) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "ok": true, "script": ScriptDto::from(spec) })),
        ),
        Err(err) => map_err_response(&err),
    }
}

async fn api_scripts_validate(Json(req): Json<ValidateScriptPayload>) -> impl IntoResponse {
    if req.mode == "predicate" {
        return match validate_roc_workflow_predicate(&req.source) {
            Ok(sha256) => (
                StatusCode::OK,
                Json(serde_json::json!({ "ok": true, "sha256": sha256 })),
            ),
            Err(err) => (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": err.code(),
                    "error": err.to_string(),
                })),
            ),
        };
    }
    #[allow(clippy::default_trait_access)]
    let check_res = roc_forge_script::ScriptPipeline::from_source("Validate", &req.source)
        .verify(&Default::default(), Default::default())
        .and_then(|v| v.authorize(roc_forge_script::CapabilityProfile::Pure));
    match check_res {
        Ok(auth) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "sha256": auth.sha256() })),
        ),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error_code": err.code(),
                "error": err.to_string(),
            })),
        ),
    }
}

async fn api_scripts_eval(
    State(state): State<ScriptRouterState>,
    Query(q): Query<ScriptQuery>,
    Json(req): Json<EvalScriptPayload>,
) -> impl IntoResponse {
    let principal = principal_from_query(&q);
    let sv_args: Vec<ScriptValue> = req.args.iter().map(ScriptValue::from_json).collect();
    if let Some(raw_id) = &req.script_id {
        let Ok(script_id) = ScriptId::parse(raw_id) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_SCRIPT_INVALID_SPEC",
                    "error": format!("invalid script_id `{raw_id}`"),
                })),
            );
        };
        let tenant = q.tenant.as_deref().unwrap_or(&state.default_tenant);
        let del_id = q
            .delegation_id
            .as_deref()
            .and_then(|d| DelegationId::parse(d).ok());
        let epoch = (state.policy_epoch)();
        return match state.executor.execute_registered(
            &principal,
            epoch,
            del_id.as_ref(),
            tenant,
            &script_id,
            &req.function,
            &sv_args,
            HostRegistry::empty(),
            EvalBudget::portal_default(),
            req.allow_draft,
        ) {
            Ok(receipt) => (
                StatusCode::OK,
                Json(serde_json::json!({ "ok": true, "receipt": receipt })),
            ),
            Err(err) => map_err_response(&err),
        };
    }

    let Some(source) = &req.source else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_SCRIPT_INVALID_SPEC",
                "error": "either `script_id` or `source` is required",
            })),
        );
    };
    match state.executor.dry_run_pure(
        &principal,
        source,
        &req.function,
        &sv_args,
        EvalBudget::portal_default(),
    ) {
        Ok(receipt) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "receipt": receipt })),
        ),
        Err(err) => map_err_response(&err),
    }
}

async fn api_scripts_promote(
    State(state): State<ScriptRouterState>,
    Path(raw_id): Path<String>,
    Query(q): Query<ScriptQuery>,
    Json(req): Json<PromoteScriptPayload>,
) -> impl IntoResponse {
    let Ok(script_id) = ScriptId::parse(&raw_id) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_SCRIPT_INVALID_SPEC",
                "error": format!("invalid script_id `{raw_id}`"),
            })),
        );
    };
    let Some(version) = ScriptVersion::new(req.version) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_SCRIPT_INVALID_SPEC",
                "error": "version must be >= 1",
            })),
        );
    };
    let tenant = q.tenant.as_deref().unwrap_or(&state.default_tenant);
    let principal = principal_from_query(&q);
    match state
        .executor
        .promote_active(&principal, tenant, &script_id, version)
    {
        Ok(spec) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "script": ScriptDto::from(spec) })),
        ),
        Err(err) => map_err_response(&err),
    }
}
