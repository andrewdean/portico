use std::env;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post, put};
use portico_kernel::{BackendBundle, OtlpSpan, TraceContext};
use tower_http::compression::predicate::{DefaultPredicate, NotForContentType, Predicate};
use tower_http::compression::CompressionLayer;

use crate::assets::build_static_router;
use crate::agent_handlers::{
    PortalMandateFactory, api_agent_assist, api_agent_assist_stream, api_agent_chat,
    api_agent_chat_stream, api_agent_event_dispatch, api_agent_mandate_run_now,
    api_agent_mandate_status, api_agent_mandates_create, api_agent_mandates_list,
    api_agent_run_decision, api_agent_runs_list, api_agent_scheduler_get,
    api_agent_scheduler_toggle, api_agent_session_delete, api_agent_sessions_list,
    api_agent_trace_get,
};
use crate::copilot::{
    api_copilot_chat, api_copilot_chat_stream, api_copilot_clear_history, api_copilot_history,
};
use crate::extension::{PortalBrand, PortalExtension};
use crate::handlers::{
    ACTIVE_CSP_NONCE, ACTIVE_TRACE_ID, PortalState, api_agents_catalog_fragment, api_assets_sri,
    api_audit, api_audit_ledger_fragment, api_audit_trace_fragment, api_audit_verify,
    api_auth_impersonate_start, api_auth_impersonate_stop, api_auth_mint_token,
    api_auth_pkce_callback, api_auth_pkce_demo_exchange, api_auth_pkce_login, api_auth_rotate_key,
    api_auth_session_login, api_auth_session_logout, api_auth_step_up, api_demo_reset,
    api_demo_status, api_dev_override_manifest, api_dev_widget_rebuilt, api_entitlements,
    api_healthz, api_kernel_relay, api_kernel_status,
    api_kernel_trust_probe, api_manifests, api_mcp_jsonrpc, api_mcp_tools, api_metrics,
    api_notifications, api_notifications_list_fragment, api_ops_backends_fragment, api_ops_canary_fragment, api_ops_jwks_fragment,
    api_ops_otlp_fragment, api_ops_rum_fragment, api_ops_slot_health_fragment, api_ops_summary,
    api_ops_waiting_fragment, api_ops_wf_bottlenecks_fragment, api_ops_wf_role_load_fragment,
    api_policies_draft_delete, api_policies_draft_get, api_policies_draft_put, api_policies_list,
    api_policies_proposals_approve, api_policies_proposals_create, api_policies_proposals_fragment,
    api_policies_proposals_list, api_policies_proposals_reject, api_policies_proposals_rollback,
    api_policies_simulate, api_policies_simulate_draft, api_presence_get, api_presence_heartbeat,
    api_registry_canary_post, api_registry_widgets_get, api_restore_delegation,
    api_revoke_delegation, api_rum_get, api_rum_post, api_search, api_slot_health_get,
    api_slot_health_post, api_telemetry_otlp_get, api_user_preferences_get,
    api_user_preferences_put, api_well_known_jwks, api_home_tabs_create, api_home_tabs_delete,
    api_home_tabs_get, api_home_tabs_update, api_home_workspace_pin, api_workspace_layout_delete,
    api_workspace_layout_get, api_workspace_layout_put, check_csrf_origin_guard,
    check_impersonation_read_only_guard, generate_csp_nonce, page_agents, page_audit, page_ops,
    page_policies, page_policy_detail, page_workspace, serve_favicon_ico, sse_portal_events,
};
use crate::pages::{page_manifest_route, page_slice_by_id};
use crate::proxy::proxy_manifest_slice;
use crate::registry::SliceRegistry;
use crate::workflow_handlers::{
    api_persona_experience, api_workflow_definitions_list, api_workflow_instance_cancel,
    api_workflow_instance_get, api_workflow_instances_create, api_workflow_instances_list,
    api_workflow_metrics, api_workflow_reassign_task, api_workflow_task_claim,
    api_workflow_task_get, api_workflow_task_submit, api_workflow_tasks_list,
    api_workflow_timers_tick, api_workflows_inbox_fragment, api_workflows_instances_fragment,
    page_persona_home, page_persona_home_by_id, page_workflow_detail, page_workflows_console,
};

fn attach_security_headers(res: &mut Response, csp_nonce: &str) {
    let is_pdf = res
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("application/pdf"));
    let object_src = if is_pdf { "'self'" } else { "'none'" };
    let csp = format!(
        "default-src 'self'; script-src 'self' 'nonce-{csp_nonce}'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self' ws: wss:; frame-src 'self'; frame-ancestors 'self'; object-src {object_src}; base-uri 'self'"
    );
    let hdrs = res.headers_mut();
    if let Ok(hv) = HeaderValue::from_str(&csp) {
        hdrs.insert(HeaderName::from_static("content-security-policy"), hv);
    }
    hdrs.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    hdrs.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    hdrs.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=()"),
    );
    hdrs.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("SAMEORIGIN"),
    );
}

async fn trace_and_metrics_middleware(
    State(state): State<PortalState>,
    mut req: axum::extract::Request,
    next: Next,
) -> Response {
    state.metrics().http_requests.fetch_add(1, Ordering::Relaxed);
    let started = Instant::now();
    let start_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let method_str = req.method().as_str().to_owned();
    let path_str = req.uri().path().to_owned();
    let tenant_hdr = req
        .headers()
        .get("x-portico-tenant")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let incoming_tp = req
        .headers()
        .get("traceparent")
        .and_then(|v| v.to_str().ok());
    let trace_ctx = TraceContext::from_header_or_new(incoming_tp);
    let tp_value = trace_ctx.traceparent();
    if let Ok(hv) = HeaderValue::from_str(&tp_value) {
        req.headers_mut()
            .insert(HeaderName::from_static("traceparent"), hv);
    }
    let csp_nonce = generate_csp_nonce();

    let is_probe = req
        .headers()
        .get("x-portico-ratelimit-bucket")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("probe"));
    let rl_key = if is_probe {
        req.headers()
            .get("x-portico-ratelimit-key")
            .and_then(|v| v.to_str().ok())
            .map_or_else(|| "probe-default".to_owned(), |s| s.trim().to_owned())
    } else {
        req.headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("local")
            .to_owned()
    };
    let rl_decision = if is_probe {
        state.probe_rate_limiter().check(&rl_key)
    } else if path_str.starts_with("/static/") {
        portico_kernel::RateLimitDecision {
            allowed: true,
            remaining: 600,
            limit: crate::constants::PORTAL_RATE_LIMIT_BURST,
            retry_after_secs: 0,
        }
    } else {
        state.rate_limiter().check(&rl_key)
    };

    let mut res = if rl_decision.allowed {
        let trace_id_owned = trace_ctx.trace_id().to_owned();
        let nonce_for_task = csp_nonce.clone();
        let state_for_task = state.clone();
        ACTIVE_TRACE_ID
            .scope(trace_id_owned, async move {
                ACTIVE_CSP_NONCE
                    .scope(nonce_for_task, async move {
                        if let Some(blocked) = check_csrf_origin_guard(
                            &state_for_task,
                            req.headers(),
                            req.method(),
                            req.uri().path(),
                        ) {
                            return blocked;
                        }
                        if let Some(blocked) = check_impersonation_read_only_guard(
                            &state_for_task,
                            req.headers(),
                            req.method(),
                            req.uri().path(),
                        ) {
                            return blocked;
                        }
                        next.run(req).await
                    })
                    .await
            })
            .await
    } else {
        let retry_secs = rl_decision.retry_after_secs.max(1);
        let mut denied = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_RATE_LIMITED",
                "reason": "Request rate limit exceeded; retry after backoff window.",
                "retry_after_secs": retry_secs,
                "limit": rl_decision.limit,
            })),
        )
            .into_response();
        if let Ok(hv) = HeaderValue::from_str(&retry_secs.to_string()) {
            denied.headers_mut().insert(header::RETRY_AFTER, hv);
        }
        denied
    };

    if !path_str.starts_with("/static/") {
        let dur_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        state.otlp_tracer().record(OtlpSpan {
            trace_id: trace_ctx.trace_id().to_owned(),
            span_id: trace_ctx.span_id().to_owned(),
            parent_span_id: None,
            name: format!("{method_str} {path_str}"),
            service: "portico-portal".to_owned(),
            method: method_str,
            path: path_str,
            status_code: res.status().as_u16(),
            duration_ms: dur_ms,
            start_unix_ms,
            tenant_id: tenant_hdr,
        });
    }

    attach_security_headers(&mut res, &csp_nonce);
    if let Ok(hv) = HeaderValue::from_str(&tp_value) {
        res.headers_mut()
            .insert(HeaderName::from_static("traceparent"), hv);
    }
    if let Ok(hv) = HeaderValue::from_str(trace_ctx.trace_id()) {
        res.headers_mut()
            .insert(HeaderName::from_static("x-portico-trace-id"), hv);
    }
    res
}

/// Builds a complete Axum [`Router`] from an already-constructed [`PortalState`].
pub fn build_router_from_state(state: PortalState) -> Router {
    let static_service = build_static_router::<PortalState>(state.static_dir().to_path_buf());

    let core_router = Router::new()
        // Core Portal Shell governance & persona screens
        .route("/home", get(page_persona_home))
        .route("/home/{persona}", get(page_persona_home_by_id))
        .route("/profile", get(crate::users::page_user_profile))
        .route("/workflows", get(page_workflows_console))
        .route("/workflows/{instance_id}", get(page_workflow_detail))
        .route("/workspace", get(page_workspace))
        .route("/audit", get(page_audit))
        .route("/ops", get(page_ops))
        .route("/policies", get(page_policies))
        .route("/policies/{slice_id}/{policy_id}", get(page_policy_detail))
        .route("/agents", get(page_agents))
        .route("/s/{slice_id}", get(page_slice_by_id))
        .route("/healthz", get(api_healthz))
        .route("/metrics", get(api_metrics))
        .route("/.well-known/jwks.json", get(api_well_known_jwks))
        // Platform Kernel APIs
        .route("/api/revocations/{delegation_id}", post(api_revoke_delegation))
        .route(
            "/api/revocations/{delegation_id}/restore",
            post(api_restore_delegation),
        )
        .route("/api/search", get(api_search))
        .route("/api/auth/token", post(api_auth_mint_token))
        .route(
            "/api/auth/session",
            post(api_auth_session_login).delete(api_auth_session_logout),
        )
        .route(
            "/api/auth/impersonate",
            post(api_auth_impersonate_start).delete(api_auth_impersonate_stop),
        )
        .route("/api/auth/rotate-key", post(api_auth_rotate_key))
        .route("/auth/login", get(api_auth_pkce_login))
        .route("/auth/callback", get(api_auth_pkce_callback))
        .route(
            "/api/auth/pkce/demo-exchange",
            post(api_auth_pkce_demo_exchange),
        )
        .route("/api/auth/step-up", post(api_auth_step_up))
        .route("/api/assets/sri", get(api_assets_sri))
        .route("/api/audit/verify", get(api_audit_verify))
        .route("/api/registry/widgets", get(api_registry_widgets_get))
        .route("/api/registry/canary", post(api_registry_canary_post))
        .route("/api/presence/heartbeat", post(api_presence_heartbeat))
        .route("/api/presence", get(api_presence_get))
        .route("/api/telemetry/otlp", get(api_telemetry_otlp_get))
        .route(
            "/api/user/preferences",
            get(api_user_preferences_get).put(api_user_preferences_put),
        )
        .route("/api/user/profile", get(crate::users::api_user_profile_get))
        .route("/api/users", get(crate::users::api_users_list))
        .route("/api/entitlements", get(api_entitlements))
        .route("/api/persona/experience", get(api_persona_experience))
        .route(
            "/api/workflows/definitions",
            get(api_workflow_definitions_list),
        )
        .route(
            "/api/workflows/instances",
            get(api_workflow_instances_list).post(api_workflow_instances_create),
        )
        .route(
            "/api/workflows/instances/{instance_id}",
            get(api_workflow_instance_get),
        )
        .route(
            "/api/workflows/instances/{instance_id}/cancel",
            post(api_workflow_instance_cancel),
        )
        .route("/api/workflows/tasks", get(api_workflow_tasks_list))
        .route("/api/workflows/tasks/{task_id}", get(api_workflow_task_get))
        .route(
            "/api/workflows/tasks/{task_id}/claim",
            post(api_workflow_task_claim),
        )
        .route(
            "/api/workflows/tasks/{task_id}/submit",
            post(api_workflow_task_submit),
        )
        .route(
            "/api/workflows/tasks/{task_id}/reassign",
            post(api_workflow_reassign_task),
        )
        .route("/api/workflows/timers/tick", post(api_workflow_timers_tick))
        .route("/api/workflows/metrics", get(api_workflow_metrics))
        .route(
            "/api/workflows/fragments/instances",
            get(api_workflows_instances_fragment),
        )
        .route(
            "/api/workflows/fragments/inbox",
            get(api_workflows_inbox_fragment),
        )
        .route("/favicon.ico", get(serve_favicon_ico))
        .route("/api/notifications", get(api_notifications))
        .route(
            "/api/notifications/fragments/list",
            get(api_notifications_list_fragment),
        )
        .route(
            "/api/feature-flags",
            get(crate::feature_flags::api_feature_flags_list),
        )
        .route(
            "/api/taxonomy",
            get(crate::taxonomy::api_taxonomy_list),
        )
        .route(
            "/api/roles",
            get(crate::handlers::api_roles_list),
        )
        .route(
            "/api/ops/feature-flags",
            post(crate::feature_flags::api_ops_feature_flag_create),
        )
        .route(
            "/api/ops/feature-flags/evaluate",
            get(crate::feature_flags::api_ops_feature_flag_evaluate),
        )
        .route(
            "/api/ops/feature-flags/{key}",
            axum::routing::put(crate::feature_flags::api_ops_feature_flag_update),
        )
        .route(
            "/api/ops/feature-flags/{key}/overrides",
            axum::routing::delete(crate::feature_flags::api_ops_feature_flag_clear_overrides),
        )
        .route("/api/ops/summary", get(api_ops_summary))
        .route(
            "/api/ops/fragments/slot-health",
            get(api_ops_slot_health_fragment),
        )
        .route("/api/ops/fragments/canary", get(api_ops_canary_fragment))
        .route("/api/ops/fragments/otlp", get(api_ops_otlp_fragment))
        .route("/api/ops/fragments/rum", get(api_ops_rum_fragment))
        .route("/api/ops/fragments/jwks", get(api_ops_jwks_fragment))
        .route("/api/ops/fragments/backends", get(api_ops_backends_fragment))
        .route(
            "/api/ops/fragments/wf-role-load",
            get(api_ops_wf_role_load_fragment),
        )
        .route(
            "/api/ops/fragments/wf-bottlenecks",
            get(api_ops_wf_bottlenecks_fragment),
        )
        .route("/api/ops/fragments/waiting", get(api_ops_waiting_fragment))
        .route(
            "/api/telemetry/slot-health",
            get(api_slot_health_get).post(api_slot_health_post),
        )
        .route(
            "/api/telemetry/rum",
            get(api_rum_get).post(api_rum_post),
        )
        .route("/api/policies", get(api_policies_list))
        .route(
            "/api/policies/draft",
            get(api_policies_draft_get)
                .put(api_policies_draft_put)
                .delete(api_policies_draft_delete),
        )
        .route("/api/policies/simulate", post(api_policies_simulate))
        .route(
            "/api/policies/simulate-draft",
            post(api_policies_simulate_draft),
        )
        .route(
            "/api/policies/proposals",
            get(api_policies_proposals_list).post(api_policies_proposals_create),
        )
        .route(
            "/api/policies/fragments/proposals",
            get(api_policies_proposals_fragment),
        )
        .route(
            "/api/agents/fragments/catalog",
            get(api_agents_catalog_fragment),
        )
        .route(
            "/api/policies/proposals/{proposal_id}/approve",
            post(api_policies_proposals_approve),
        )
        .route(
            "/api/policies/proposals/{proposal_id}/reject",
            post(api_policies_proposals_reject),
        )
        .route(
            "/api/policies/proposals/{proposal_id}/rollback",
            post(api_policies_proposals_rollback),
        )
        .route("/api/audit", get(api_audit))
        .route("/api/audit/fragments/ledger", get(api_audit_ledger_fragment))
        .route("/api/audit/fragments/trace", get(api_audit_trace_fragment))
        .route("/api/manifests", get(api_manifests))
        .route("/api/kernel", get(api_kernel_status))
        .route("/api/kernel/relay", post(api_kernel_relay))
        .route("/api/kernel/trust-probe", post(api_kernel_trust_probe))
        .route(
            "/api/workspace/layout",
            get(api_workspace_layout_get)
                .put(api_workspace_layout_put)
                .delete(api_workspace_layout_delete),
        )
        .route(
            "/api/home/tabs",
            get(api_home_tabs_get).post(api_home_tabs_create),
        )
        .route("/api/home/tabs/workspace/pin", post(api_home_workspace_pin))
        .route(
            "/api/home/tabs/{tab_id}",
            put(api_home_tabs_update).delete(api_home_tabs_delete),
        )
        .route("/api/mcp/tools", get(api_mcp_tools))
        .route("/api/mcp", post(api_mcp_jsonrpc))
        // Canonical Envoy AI Agent APIs (interactive Anthropic streaming, inline assists, 24×7 mandates & traces)
        .route("/api/agent/chat", post(api_agent_chat))
        .route("/api/agent/chat/stream", post(api_agent_chat_stream))
        .route("/api/agent/sessions", get(api_agent_sessions_list))
        .route(
            "/api/agent/sessions/{session_id}",
            axum::routing::delete(api_agent_session_delete),
        )
        .route("/api/agent/assist", post(api_agent_assist))
        .route("/api/agent/assist/stream", post(api_agent_assist_stream))
        .route(
            "/api/agent/mandates",
            get(api_agent_mandates_list).post(api_agent_mandates_create),
        )
        .route(
            "/api/agent/mandates/{mandate_id}/status",
            post(api_agent_mandate_status),
        )
        .route(
            "/api/agent/mandates/{mandate_id}/run",
            post(api_agent_mandate_run_now),
        )
        .route("/api/agent/events", post(api_agent_event_dispatch))
        .route("/api/agent/scheduler", get(api_agent_scheduler_get))
        .route("/api/agent/scheduler/toggle", post(api_agent_scheduler_toggle))
        .route("/api/agent/runs", get(api_agent_runs_list))
        .route("/api/agent/traces/{trace_or_run_id}", get(api_agent_trace_get))
        .route(
            "/api/agent/runs/{run_id}/decision",
            post(api_agent_run_decision),
        )
        // Legacy /api/copilot/* aliases preserved for backward compatibility
        .route("/api/copilot/chat", post(api_copilot_chat))
        .route("/api/copilot/chat/stream", post(api_copilot_chat_stream))
        .route(
            "/api/copilot/history",
            get(api_copilot_history).delete(api_copilot_clear_history),
        )
        .route("/sse/portal", get(sse_portal_events))
        .route("/api/demo/status", get(api_demo_status))
        .route("/api/demo/reset", post(api_demo_reset))
        .route("/api/dev/override-manifest", get(api_dev_override_manifest))
        .route("/api/dev/widget-rebuilt", post(api_dev_widget_rebuilt));

    let compression_predicate = DefaultPredicate::new()
        .and(NotForContentType::const_new("font/woff2"))
        .and(NotForContentType::const_new("font/woff"))
        .and(NotForContentType::const_new("text/event-stream"));
    let compression_layer = CompressionLayer::new()
        .br(true)
        .gzip(true)
        .compress_when(compression_predicate);

    // Mount domain-specific routes before generic `/mfe/{slice_id}/{*tail}` proxy and SSR fallback.
    state
        .extension
        .mount_routes(core_router, &state)
        .route("/mfe/{slice_id}/{*tail}", any(proxy_manifest_slice))
        .nest("/static", static_service)
        .fallback(get(page_manifest_route))
        .layer(compression_layer)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            trace_and_metrics_middleware,
        ))
        .with_state(state)
}

enum BackendMode {
    InMemory,
    FromEnv,
    Explicit(Box<BackendBundle>),
}

/// Ergonomic builder for assembling and serving a `Portico` Portal application.
pub struct PortalBuilder {
    registry: SliceRegistry,
    brand: PortalBrand,
    extension: Arc<dyn PortalExtension>,
    static_dir: PathBuf,
    backend_mode: BackendMode,
    demo_mode_override: Option<bool>,
}

impl PortalBuilder {
    /// Creates a new `PortalBuilder` defaulting to in-memory backing stores and `./static`.
    pub fn new(
        registry: SliceRegistry,
        brand: PortalBrand,
        extension: Arc<dyn PortalExtension>,
    ) -> Self {
        Self {
            registry,
            brand,
            extension,
            static_dir: PathBuf::from("static"),
            backend_mode: BackendMode::InMemory,
            demo_mode_override: None,
        }
    }

    /// Explicitly enables or disables ephemeral demo mode (`PORTICO_DEMO_MODE`).
    #[must_use]
    pub fn with_demo_mode(mut self, enabled: bool) -> Self {
        self.demo_mode_override = Some(enabled);
        self
    }

    /// Configures the directory for application-specific static assets (`gen/*`, `styles/*`, `assets/*`).
    #[must_use]
    pub fn with_static_dir(mut self, static_dir: PathBuf) -> Self {
        self.static_dir = static_dir;
        self
    }

    /// Uses an explicit [`BackendBundle`] (Postgres, Valkey, Qdrant, Kafka/Redpanda).
    #[must_use]
    pub fn with_backends(mut self, bundle: BackendBundle) -> Self {
        self.backend_mode = BackendMode::Explicit(Box::new(bundle));
        self
    }

    /// Loads backing store adapters from environment variables (`BackendBundle::from_env`).
    #[must_use]
    pub fn with_env_backends(mut self) -> Self {
        self.backend_mode = BackendMode::FromEnv;
        self
    }

    /// Constructs the [`PortalState`] without building the Axum router yet.
    pub fn build_state(self) -> PortalState {
        let bundle = match self.backend_mode {
            BackendMode::InMemory => BackendBundle::in_memory(),
            BackendMode::FromEnv => BackendBundle::from_env().unwrap_or_else(|err| {
                panic!("failed initializing backing-store adapters from environment: {err}")
            }),
            BackendMode::Explicit(b) => *b,
        };
        let state = PortalState::with_backends(
            self.registry,
            self.brand,
            self.extension,
            bundle,
            self.static_dir,
        );
        match self.demo_mode_override {
            Some(enabled) => state.with_demo_mode(enabled),
            None => state,
        }
    }

    /// Builds both the Axum [`Router`] and its underlying [`PortalState`].
    pub fn build(self) -> (Router, PortalState) {
        let state = self.build_state();
        let router = build_router_from_state(state.clone());
        (router, state)
    }

    /// Builds the Axum [`Router`] ready for `axum::serve` or in-memory testing.
    pub fn build_router(self) -> Router {
        let (router, _state) = self.build();
        router
    }

    /// Starts the background Outbox Relay worker, binds `addr`, and serves the portal with
    /// graceful SIGINT / SIGTERM shutdown and final outbox drain.
    pub async fn serve(self, addr: SocketAddr) {
        let (app, state) = self.build();
        let slice_count = state.registry.slices.len();
        let policy_count: usize = state.registry.slices.iter().map(|s| s.policy_count).sum();
        let report = state.backend_report().clone();

        let bg_relay = state.outbox_relay().clone();
        let bg_relay_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(crate::constants::OUTBOX_RELAY_POLL_INTERVAL);
            loop {
                ticker.tick().await;
                let relay_clone = bg_relay.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    if relay_clone.pending_count() > 0 {
                        let _ = relay_clone.relay_once();
                    }
                })
                .await;
            }
        });

        let sweep_interval_secs: u64 = env::var("PORTICO_WORKFLOW_SWEEP_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(15);
        let wf_sweeper_handle = (sweep_interval_secs > 0).then(|| {
            let wf_timer_state = state.clone();
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(sweep_interval_secs));
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    let st = wf_timer_state.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        let now = st.effective_now_unix();
                        if let Ok(fired) = st.workflow_store().sweep_due_timers(now, 64)
                            && !fired.is_empty()
                        {
                            for report in fired {
                                let step_id = report
                                    .task_id
                                    .as_ref()
                                    .and_then(|tid| {
                                        st.workflow_store()
                                            .get_task_view("production", tid)
                                            .ok()
                                            .flatten()
                                            .map(|tv| tv.task.step_id.as_str().to_owned())
                                    })
                                    .unwrap_or_default();
                                st.broadcast_workflow_event(
                                    "production",
                                    report.instance_id.as_str(),
                                    "sla_timer_fired",
                                    &step_id,
                                    "sla_sweeper",
                                );
                                if let Ok(Some(view)) = st
                                    .workflow_store()
                                    .get_instance("production", &report.instance_id)
                                {
                                    crate::workflow_handlers::push_workflow_transition_notifications(
                                        &st,
                                        "production",
                                        &view,
                                        "sla_timer_fired",
                                        "sla_sweeper",
                                        None,
                                    );
                                }
                            }
                        }
                    })
                    .await;
                }
            })
        });

        // Embedded 24×7 Envoy Autonomous Mandate Scheduler (disabled when PORTICO_AGENT_SWEEP_INTERVAL_SECS=0)
        let agent_sweep_secs: u64 = env::var("PORTICO_AGENT_SWEEP_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(60);
        state.agent_scheduler().configure(agent_sweep_secs);
        let agent_sweeper_handle = (agent_sweep_secs > 0).then(|| {
            let agent_state = state.clone();
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(agent_sweep_secs));
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    if agent_state.agent_scheduler().is_paused() {
                        continue;
                    }
                    let factory = PortalMandateFactory::new(agent_state.clone());
                    let now = portico_agent::now_unix_secs();
                    let report = agent_state
                        .autonomous_runtime()
                        .sweep_due_mandates("production", now, &factory)
                        .await;
                    agent_state.agent_scheduler().record_tick(
                        now,
                        report.mandates_evaluated,
                        report.runs_triggered,
                    );
                    if report.runs_triggered > 0 {
                        agent_state.broadcast_sse(
                            crate::handlers::PortalSseEvent::NotificationPushed {
                                id: portico_agent::next_agent_id("sched"),
                                severity: "info".to_owned(),
                                category: "envoy_scheduler".to_owned(),
                                title: format!(
                                    "Envoy 24×7 Scheduler ran {} due mandate(s)",
                                    report.runs_triggered
                                ),
                                message: format!(
                                    "Evaluated {} scheduled mandates and executed {} autonomous run(s).",
                                    report.mandates_evaluated, report.runs_triggered
                                ),
                                link: "/agents?tab=traces".to_owned(),
                            },
                        );
                    }
                }
            })
        });

        let shutdown_relay = state.outbox_relay().clone();
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .unwrap_or_else(|err| panic!("failed to bind {addr}: {err}"));

        println!(
            "{} ({}) listening on http://{addr} ({slice_count} vertical slices, {policy_count} Cedar policies validated; envoy={}; backends: pg={}, valkey={}, qdrant={}, redpanda={})",
            state.brand.name,
            state.brand.subtitle,
            state.agent_engine().provider().mode_label(),
            report.postgres.driver,
            report.valkey.driver,
            report.qdrant.driver,
            report.redpanda.driver,
        );

        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let ctrl_c = async {
                    let _ = tokio::signal::ctrl_c().await;
                };
                #[cfg(unix)]
                let terminate = async {
                    if let Ok(mut sig) = tokio::signal::unix::signal(
                        tokio::signal::unix::SignalKind::terminate(),
                    ) {
                        let _ = sig.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                };
                #[cfg(not(unix))]
                let terminate = std::future::pending::<()>();

                tokio::select! {
                    () = ctrl_c => {}
                    () = terminate => {}
                }
                let _ = tokio::task::spawn_blocking(move || {
                    if shutdown_relay.pending_count() > 0 {
                        let _ = shutdown_relay.relay_once();
                    }
                })
                .await;
            })
            .await
            .unwrap_or_else(|err| panic!("server error: {err}"));

        bg_relay_handle.abort();
        if let Some(handle) = wf_sweeper_handle {
            handle.abort();
        }
        if let Some(handle) = agent_sweeper_handle {
            handle.abort();
        }
    }

    /// Reads `HOST` (default `127.0.0.1`) and `PORT` (default `default_port`) from the environment
    /// and invokes [`Self::serve`].
    pub async fn serve_from_env(self, default_port: u16) {
        let host: IpAddr = env::var("HOST")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let port: u16 = env::var("PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default_port);
        self.serve(SocketAddr::from((host, port))).await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::serve::Listener;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
    use tokio::sync::mpsc;

    use crate::extension::{NoopExtension, PortalBrand};
    use crate::handlers::parse_http1_response;
    use crate::registry::SliceRegistry;
    use crate::server::PortalBuilder;

    struct InMemoryListener {
        rx: mpsc::UnboundedReceiver<DuplexStream>,
    }

    impl Listener for InMemoryListener {
        type Io = DuplexStream;
        type Addr = ();

        async fn accept(&mut self) -> (Self::Io, Self::Addr) {
            match self.rx.recv().await {
                Some(stream) => (stream, ()),
                None => std::future::pending().await,
            }
        }

        fn local_addr(&self) -> tokio::io::Result<Self::Addr> {
            Ok(())
        }
    }

    struct TestPortal {
        tx: mpsc::UnboundedSender<DuplexStream>,
        state: crate::handlers::PortalState,
        handle: tokio::task::JoinHandle<()>,
    }

    impl TestPortal {
        fn spawn() -> Self {
            Self::spawn_with(Arc::new(NoopExtension))
        }

        fn spawn_with(extension: Arc<dyn crate::extension::PortalExtension>) -> Self {
            Self::spawn_with_registry(SliceRegistry::empty(), extension)
        }

        fn spawn_with_registry(
            registry: SliceRegistry,
            extension: Arc<dyn crate::extension::PortalExtension>,
        ) -> Self {
            let mut brand = PortalBrand::default();
            brand
                .extra_stylesheets
                .push("/static/styles/custom-brand.css".to_owned());
            let (app, state) = PortalBuilder::new(registry, brand, extension).build();
            let (tx, rx) = mpsc::unbounded_channel();
            let listener = InMemoryListener { rx };
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            Self { tx, state, handle }
        }

        async fn post_json(&self, path: &str, body: &str) -> (u16, String, String) {
            let req = format!(
                "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            self.send_http(&req).await
        }

        async fn put_json(&self, path: &str, body: &str) -> (u16, String, String) {
            let req = format!(
                "PUT {path} HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            self.send_http(&req).await
        }

        async fn send_http(&self, raw_req: &str) -> (u16, String, String) {
            let (mut client, server) = tokio::io::duplex(256 * 1024);
            self.tx.send(server).expect("send in-memory connection");
            client
                .write_all(raw_req.as_bytes())
                .await
                .expect("write HTTP request");
            client.flush().await.expect("flush HTTP request");
            let mut buf = Vec::new();
            client
                .read_to_end(&mut buf)
                .await
                .expect("read HTTP response");
            let sep = buf
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("HTTP response header/body separator");
            let head = String::from_utf8_lossy(&buf[..sep]).into_owned();
            let parsed = parse_http1_response(&buf).expect("valid HTTP/1.1 response");
            let body = String::from_utf8_lossy(&parsed.body).into_owned();
            (parsed.status, head, body)
        }
    }

    impl Drop for TestPortal {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    fn extract_header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
        head.lines().skip(1).find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then_some(v.trim())
        })
    }

    fn extract_csp_nonce(csp: &str) -> Option<&str> {
        let idx = csp.find("'nonce-")?;
        let rest = &csp[idx + "'nonce-".len()..];
        let end = rest.find('\'')?;
        Some(&rest[..end])
    }

    #[tokio::test]
    async fn noop_portal_serves_workspace_with_rotating_csp_nonces_and_security_headers() {
        let portal = TestPortal::spawn();
        let req = "GET /workspace HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n";

        let (status1, head1, body1) = portal.send_http(req).await;
        let (status2, head2, body2) = portal.send_http(req).await;

        assert_eq!(status1, 200);
        assert_eq!(status2, 200);

        let csp1 = extract_header(&head1, "content-security-policy").expect("CSP header 1");
        let csp2 = extract_header(&head2, "content-security-policy").expect("CSP header 2");
        let nonce1 = extract_csp_nonce(csp1).expect("nonce 1 in CSP");
        let nonce2 = extract_csp_nonce(csp2).expect("nonce 2 in CSP");
        assert_ne!(nonce1, nonce2, "CSP nonces must rotate on every request");

        assert!(body1.contains(&format!("nonce=\"{nonce1}\"")));
        assert!(body2.contains(&format!("nonce=\"{nonce2}\"")));
        assert!(body1.contains(r#"<script id="portico-shell-config" type="application/json">"#));
        assert!(body1.contains("/static/styles/custom-brand.css"));
        assert!(!body1.contains("onclick="));
        assert!(!body1.contains("onerror="));

        assert_eq!(
            extract_header(&head1, "x-content-type-options"),
            Some("nosniff")
        );
        assert_eq!(extract_header(&head1, "x-frame-options"), Some("SAMEORIGIN"));
        assert_eq!(
            extract_header(&head1, "referrer-policy"),
            Some("strict-origin-when-cross-origin")
        );
        assert!(extract_header(&head1, "permissions-policy").is_some());
        assert!(extract_header(&head1, "traceparent").is_some());
    }

    #[tokio::test]
    async fn embedded_framework_assets_and_sri_digests_are_served() {
        let portal = TestPortal::spawn();

        let (js_status, js_head, js_body) = portal
            .send_http(
                "GET /static/shared/portico-portal-shell.js HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(js_status, 200);
        assert_eq!(
            extract_header(&js_head, "content-type"),
            Some("text/javascript; charset=utf-8")
        );
        assert!(
            extract_header(&js_head, "cache-control").is_some_and(|v| v.contains("no-store"))
        );
        assert!(js_body.contains("bootstrapPortalShell"));

        let (css_status, css_head, css_body) = portal
            .send_http(
                "GET /static/styles/portal.css HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(css_status, 200);
        assert_eq!(
            extract_header(&css_head, "content-type"),
            Some("text/css; charset=utf-8")
        );
        assert!(!css_body.is_empty());

        let (sri_status, _, sri_body) = portal
            .send_http(
                "GET /api/assets/sri HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(sri_status, 200);
        let sri_json: serde_json::Value =
            serde_json::from_str(&sri_body).expect("valid JSON from /api/assets/sri");
        assert_eq!(sri_json["ok"], true);
        assert_eq!(sri_json["algorithm"], "sha256");
        let assets = sri_json["assets"].as_array().expect("assets array");
        assert!(
            assets.len() >= 17,
            "expected all 17 embedded framework JS modules in SRI manifest, got {}",
            assets.len()
        );
        let shell_entry = assets
            .iter()
            .find(|a| a["path"] == "/static/shared/portico-portal-shell.js")
            .expect("portico-portal-shell.js SRI entry");
        assert!(
            shell_entry["integrity"]
                .as_str()
                .is_some_and(|s| s.starts_with("sha256-"))
        );
    }

    #[tokio::test]
    async fn versioned_static_assets_use_immutable_caching_compression_and_deterministic_hash() {
        let portal_a = TestPortal::spawn();
        let portal_b = TestPortal::spawn();

        let (st_a, _, body_a) = portal_a
            .send_http("GET /home HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n")
            .await;
        let (st_b, _, body_b) = portal_b
            .send_http("GET /home HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n")
            .await;
        assert_eq!(st_a, 200);
        assert_eq!(st_b, 200);

        let extract_asset_v = |html: &str| -> String {
            let marker = r#"<meta name="portico-asset-v" content=""#;
            let start = html.find(marker).expect("portico-asset-v meta tag") + marker.len();
            let end = start + html[start..].find('"').expect("closing quote");
            html[start..end].to_owned()
        };
        let v_a = extract_asset_v(&body_a);
        let v_b = extract_asset_v(&body_b);
        assert_eq!(
            v_a, v_b,
            "identical replicas must emit the same deterministic asset version"
        );
        assert!(body_a.contains(r#"<meta name="color-scheme" content="light" />"#));
        assert!(body_a.contains(r##"<link rel="expect" href="#portico-main-content" blocking="render" />"##));

        let (css_v_status, css_v_head, _) = portal_a
            .send_http(&format!(
                "GET /static/styles/portal.css?v={v_a} HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n"
            ))
            .await;
        assert_eq!(css_v_status, 200);
        assert_eq!(
            extract_header(&css_v_head, "cache-control"),
            Some("public, max-age=31536000, immutable")
        );
        assert_eq!(extract_header(&css_v_head, "content-encoding"), Some("gzip"));
    }

    #[tokio::test]
    async fn demo_reset_fails_closed_when_demo_mode_disabled() {
        let portal = TestPortal::spawn();
        let (st_status, _, body_status) = portal
            .send_http(
                "GET /api/demo/status HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(st_status, 200);
        let status_json: serde_json::Value =
            serde_json::from_str(&body_status).expect("valid demo status json");
        assert_eq!(status_json["demo_mode"], false);

        let (st_reset, _, body_reset) = portal
            .send_http(
                "POST /api/demo/reset HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nOrigin: http://127.0.0.1:3040\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(st_reset, 403);
        let reset_json: serde_json::Value =
            serde_json::from_str(&body_reset).expect("valid reset error json");
        assert_eq!(reset_json["error_code"], "ERR_DEMO_MODE_DISABLED");
    }

    #[tokio::test]
    async fn audit_verify_csrf_guard_and_rate_limit_probe_enforce_hardening() {
        let portal = TestPortal::spawn();

        // 1. Audit SHA-256 chain verification starts valid.
        let (audit_status, _, audit_body) = portal
            .send_http(
                "GET /api/audit/verify HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(audit_status, 200);
        let audit_json: serde_json::Value =
            serde_json::from_str(&audit_body).expect("valid JSON from /api/audit/verify");
        assert_eq!(audit_json["valid"], true);
        assert_eq!(audit_json["algorithm"], "SHA-256");

        // 2. Cross-site CSRF mutation rejected with 403 ERR_CSRF_ORIGIN_MISMATCH.
        let (csrf_status, _, csrf_body) = portal
            .send_http(
                "POST /api/dev/widget-rebuilt HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nOrigin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            )
            .await;
        assert_eq!(csrf_status, 403);
        let csrf_json: serde_json::Value =
            serde_json::from_str(&csrf_body).expect("valid JSON from CSRF block");
        assert_eq!(csrf_json["error_code"], "ERR_CSRF_ORIGIN_MISMATCH");

        // 3. Audit chain remains valid after CSRF denial record was appended.
        let (_, _, audit_body_after) = portal
            .send_http(
                "GET /api/audit/verify HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        let audit_after: serde_json::Value =
            serde_json::from_str(&audit_body_after).expect("valid JSON after CSRF");
        assert_eq!(audit_after["valid"], true);
        assert!(audit_after["checked_records"].as_u64().unwrap_or(0) >= 1);

        // 4. Deterministic rate-limit probe bucket trips 429 ERR_RATE_LIMITED.
        let probe_req = "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nX-Portico-Ratelimit-Bucket: probe\r\nX-Portico-Ratelimit-Key: unit-test\r\nConnection: close\r\n\r\n";
        let mut hit_429 = false;
        for _ in 0..8 {
            let (st, head, body) = portal.send_http(probe_req).await;
            if st == 429 {
                let rl_json: serde_json::Value =
                    serde_json::from_str(&body).expect("valid 429 JSON");
                assert_eq!(rl_json["error_code"], "ERR_RATE_LIMITED");
                assert!(extract_header(&head, "retry-after").is_some());
                hit_429 = true;
                break;
            }
        }
        assert!(hit_429, "expected probe rate-limit bucket to return 429");
    }

    #[tokio::test]
    async fn root_redirects_to_brand_home_path_when_extension_does_not_mount_root() {
        let portal = TestPortal::spawn();
        let (status, head, _) = portal
            .send_http("GET / HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n")
            .await;
        assert_eq!(status, 307);
        assert_eq!(extract_header(&head, "location"), Some("/workspace"));
    }

    struct PersonaWorkflowTestExtension;

    impl PersonaWorkflowTestExtension {
        fn build_approval_workflow_def() -> portico_core::ValidatedWorkflowDef {
            use std::collections::BTreeMap;
            use std::num::NonZeroU64;

            use portico_core::{
                AssigneeTarget, EscalationTier, ExpirationAction, FieldKey, FieldKind,
                FormFieldSpec, FormSchema, FormSchemaId, QuorumRule, RawWorkflowDef, RoleName,
                SlaPolicy, SliceId, SodPolicy, StateBinding, StatePath, StepId, TerminalOutcome,
                ValidatedWorkflowDef, WorkflowDefId, WorkflowNode, WorkflowVersion,
            };

            let review_schema_id = FormSchemaId::parse("review_decision").expect("valid form id");
            let review_schema = FormSchema {
                id: review_schema_id.clone(),
                title: "Approval Decision".to_owned(),
                description: "Provide review justification and compliance attestation.".to_owned(),
                fields: vec![
                    FormFieldSpec {
                        key: FieldKey::parse("justification").expect("valid key"),
                        label: "Justification".to_owned(),
                        help_text: "Minimum 10 characters required.".to_owned(),
                        kind: FieldKind::Text {
                            min_len: 10,
                            max_len: 500,
                            multiline: true,
                        },
                        required: true,
                        binding: StateBinding {
                            read_from: None,
                            write_to: Some(
                                StatePath::parse("review.justification").expect("valid path"),
                            ),
                        },
                    },
                    FormFieldSpec {
                        key: FieldKey::parse("confirmed").expect("valid key"),
                        label: "Compliance Check".to_owned(),
                        help_text: String::new(),
                        kind: FieldKind::Attestation {
                            statement: "I verified the request meets domain policy.".to_owned(),
                        },
                        required: true,
                        binding: StateBinding {
                            read_from: None,
                            write_to: Some(
                                StatePath::parse("review.confirmed").expect("valid path"),
                            ),
                        },
                    },
                ],
            };

            let mut schemas = BTreeMap::new();
            schemas.insert(review_schema_id.clone(), review_schema);

            let raw = RawWorkflowDef {
                id: WorkflowDefId::parse("dataset_access_review").expect("valid def id"),
                version: WorkflowVersion::try_new(1).expect("v1"),
                owner_slice: SliceId::parse("core_gov").expect("valid slice"),
                title: "Dataset Access Review".to_owned(),
                description: "Two-person SoD approval with SLA escalation and expiration."
                    .to_owned(),
                entry_step: StepId::parse("owner_approval").expect("valid step"),
                start_form_schema_id: None,
                nodes: vec![
                    WorkflowNode::Approval {
                        id: StepId::parse("owner_approval").expect("valid step"),
                        title: "Domain Owner Approval".to_owned(),
                        assignee: AssigneeTarget::Role(
                            RoleName::parse("data_owner").expect("valid role"),
                        ),
                        quorum: QuorumRule::AnyOne,
                        sod: SodPolicy::NotInitiator,
                        form_schema_id: review_schema_id,
                        sla: Some(SlaPolicy {
                            reminder_after_secs: Some(NonZeroU64::new(600).expect("nz")),
                            escalations: vec![EscalationTier {
                                after_secs: NonZeroU64::new(1_800).expect("nz"),
                                escalate_to: AssigneeTarget::Role(
                                    RoleName::parse("data_governor").expect("valid role"),
                                ),
                                notify_message: "Escalated to data_governor after 30m".to_owned(),
                            }],
                            expire_after_secs: Some(NonZeroU64::new(7_200).expect("nz")),
                            on_expire: ExpirationAction::AutoReject,
                        }),
                        on_approve: StepId::parse("approved_end").expect("valid step"),
                        on_reject: StepId::parse("rejected_end").expect("valid step"),
                        on_changes_requested: None,
                    },
                    WorkflowNode::Terminal {
                        id: StepId::parse("approved_end").expect("valid step"),
                        outcome: TerminalOutcome::Completed,
                    },
                    WorkflowNode::Terminal {
                        id: StepId::parse("rejected_end").expect("valid step"),
                        outcome: TerminalOutcome::Rejected,
                    },
                ],
            };
            ValidatedWorkflowDef::parse(raw, &schemas).expect("valid workflow def")
        }

        fn build_canary_promotion_workflow_def() -> portico_core::ValidatedWorkflowDef {
            use std::collections::BTreeMap;

            use portico_core::{
                AssigneeTarget, FieldKey, FieldKind, FormFieldSpec, FormSchema, FormSchemaId,
                QuorumRule, RawWorkflowDef, RoleName, ServiceActionSpec, SliceId, SodPolicy,
                StateBinding, StatePath, StepId, TerminalOutcome, ValidatedWorkflowDef,
                WorkflowDefId, WorkflowNode, WorkflowVersion,
            };

            let approve_schema_id = FormSchemaId::parse("canary_signoff").expect("valid form id");
            let approve_schema = FormSchema {
                id: approve_schema_id.clone(),
                title: "Canary Promotion Sign-Off".to_owned(),
                description: "Confirm canary metrics before promoting to stable.".to_owned(),
                fields: vec![FormFieldSpec {
                    key: FieldKey::parse("notes").expect("valid key"),
                    label: "Verification Notes".to_owned(),
                    help_text: "Summarize error-rate check.".to_owned(),
                    kind: FieldKind::Text {
                        min_len: 4,
                        max_len: 300,
                        multiline: false,
                    },
                    required: true,
                    binding: StateBinding {
                        read_from: None,
                        write_to: Some(StatePath::parse("canary.notes").expect("valid path")),
                    },
                }],
            };
            let mut schemas = BTreeMap::new();
            schemas.insert(approve_schema_id.clone(), approve_schema);

            let raw = RawWorkflowDef {
                id: WorkflowDefId::parse("widget_canary_promotion").expect("valid def id"),
                version: WorkflowVersion::try_new(1).expect("v1"),
                owner_slice: SliceId::parse("core_gov").expect("valid slice"),
                title: "Widget Canary Promotion".to_owned(),
                description: "Approve canary rollout and automatically promote widget to stable."
                    .to_owned(),
                entry_step: StepId::parse("release_approval").expect("valid step"),
                start_form_schema_id: None,
                nodes: vec![
                    WorkflowNode::Approval {
                        id: StepId::parse("release_approval").expect("valid step"),
                        title: "Governor Release Approval".to_owned(),
                        assignee: AssigneeTarget::Role(
                            RoleName::parse("data_governor").expect("valid role"),
                        ),
                        quorum: QuorumRule::AnyOne,
                        sod: SodPolicy::NotInitiator,
                        form_schema_id: approve_schema_id,
                        sla: None,
                        on_approve: StepId::parse("promote_widget_stable").expect("valid step"),
                        on_reject: StepId::parse("promotion_rejected").expect("valid step"),
                        on_changes_requested: None,
                    },
                    WorkflowNode::ServiceTask {
                        id: StepId::parse("promote_widget_stable").expect("valid step"),
                        title: "Promote Canary to Stable".to_owned(),
                        action: ServiceActionSpec::PromoteCanary {
                            widget_id: "widget-alpha".to_owned(),
                            target_ring: "stable".to_owned(),
                        },
                        on_success: StepId::parse("promotion_completed").expect("valid step"),
                        on_failure: StepId::parse("promotion_rejected").expect("valid step"),
                    },
                    WorkflowNode::Terminal {
                        id: StepId::parse("promotion_completed").expect("valid step"),
                        outcome: TerminalOutcome::Completed,
                    },
                    WorkflowNode::Terminal {
                        id: StepId::parse("promotion_rejected").expect("valid step"),
                        outcome: TerminalOutcome::Rejected,
                    },
                ],
            };
            ValidatedWorkflowDef::parse(raw, &schemas).expect("valid canary workflow def")
        }
    }

    impl crate::extension::PortalExtension for PersonaWorkflowTestExtension {
        fn dev_principals(&self) -> Vec<crate::principal::DevPrincipalSpec> {
            use portico_core::{DomainScope, Principal, RoleName, UserId, VisualAccent};

            use crate::principal::{DevPrincipalSpec, ResolvedPrincipal};

            vec![
                DevPrincipalSpec {
                    slug: "owner_one".to_owned(),
                    label: "Owner One".to_owned(),
                    resolved: ResolvedPrincipal {
                        principal_slug: "owner_one".to_owned(),
                        display_name: "Owner One".to_owned(),
                        initials: "OKO".to_owned(),
                        role_badge: "data_owner".to_owned(),
                        principal: Principal::Human(UserId::parse("owner_one").expect("valid")),
                        subject_roles: vec![RoleName::parse("data_owner").expect("valid")],
                        agent_roles: Vec::new(),
                        visual_accent: VisualAccent::Owner,
                        auth_source: "dev-switcher",
                        impersonator: None,
                        read_only: false,
                        tenant_id: "production".to_owned(),
                        scope: DomainScope::Domain {
                            domain: "Analytics".to_owned(),
                        },
                    },
                    impersonatable: true,
                },
                DevPrincipalSpec {
                    slug: "owner_two".to_owned(),
                    label: "Owner Two".to_owned(),
                    resolved: ResolvedPrincipal {
                        principal_slug: "owner_two".to_owned(),
                        display_name: "Owner Two".to_owned(),
                        initials: "OMT".to_owned(),
                        role_badge: "data_owner".to_owned(),
                        principal: Principal::Human(UserId::parse("owner_two").expect("valid")),
                        subject_roles: vec![RoleName::parse("data_owner").expect("valid")],
                        agent_roles: Vec::new(),
                        visual_accent: VisualAccent::Owner,
                        auth_source: "dev-switcher",
                        impersonator: None,
                        read_only: false,
                        tenant_id: "production".to_owned(),
                        scope: DomainScope::Domain {
                            domain: "Analytics".to_owned(),
                        },
                    },
                    impersonatable: true,
                },
                DevPrincipalSpec {
                    slug: "consumer_one".to_owned(),
                    label: "Consumer One".to_owned(),
                    resolved: ResolvedPrincipal {
                        principal_slug: "consumer_one".to_owned(),
                        display_name: "Consumer One".to_owned(),
                        initials: "CKO".to_owned(),
                        role_badge: "data_consumer".to_owned(),
                        principal: Principal::Human(UserId::parse("consumer_one").expect("valid")),
                        subject_roles: vec![RoleName::parse("data_consumer").expect("valid")],
                        agent_roles: Vec::new(),
                        visual_accent: VisualAccent::Consumer,
                        auth_source: "dev-switcher",
                        impersonator: None,
                        read_only: false,
                        tenant_id: "production".to_owned(),
                        scope: DomainScope::Enterprise,
                    },
                    impersonatable: true,
                },
                DevPrincipalSpec {
                    slug: "governor_one".to_owned(),
                    label: "Governor One".to_owned(),
                    resolved: ResolvedPrincipal {
                        principal_slug: "governor_one".to_owned(),
                        display_name: "Governor One".to_owned(),
                        initials: "GKO".to_owned(),
                        role_badge: "enterprise_data_governor".to_owned(),
                        principal: Principal::Human(UserId::parse("governor_one").expect("valid")),
                        subject_roles: vec![
                            RoleName::parse("enterprise_data_governor").expect("valid"),
                        ],
                        agent_roles: Vec::new(),
                        visual_accent: VisualAccent::Provider,
                        auth_source: "dev-switcher",
                        impersonator: None,
                        read_only: false,
                        tenant_id: "production".to_owned(),
                        scope: DomainScope::Enterprise,
                    },
                    impersonatable: false,
                },
                DevPrincipalSpec {
                    slug: "copilot_obo".to_owned(),
                    label: "Copilot OBO".to_owned(),
                    resolved: ResolvedPrincipal {
                        principal_slug: "copilot_obo".to_owned(),
                        display_name: "Copilot OBO".to_owned(),
                        initials: "ENV".to_owned(),
                        role_badge: "ai_agent".to_owned(),
                        principal: Principal::AgentOnBehalfOf {
                            agent_id: portico_core::AgentId::parse("copilot-agent").expect("valid"),
                            subject: UserId::parse("owner_two").expect("valid"),
                            delegation_id: portico_core::DelegationId::parse("del-test-copilot-01")
                                .expect("valid"),
                            scopes: vec![
                                portico_core::ActionName::parse("Action::ListWorkflowTasks")
                                    .expect("valid"),
                            ],
                        },
                        subject_roles: vec![RoleName::parse("data_owner").expect("valid")],
                        agent_roles: vec![RoleName::parse("ai_agent").expect("valid")],
                        visual_accent: VisualAccent::Owner,
                        auth_source: "dev-switcher",
                        impersonator: None,
                        read_only: false,
                        tenant_id: "production".to_owned(),
                        scope: DomainScope::Domain {
                            domain: "Analytics".to_owned(),
                        },
                    },
                    impersonatable: false,
                },
            ]
        }

        fn persona_experiences(&self) -> Vec<crate::persona::PersonaExperienceMeta> {
            use portico_core::{PersonaId, RoleName, VisualAccent};

            use crate::persona::PersonaExperienceMeta;

            vec![
                PersonaExperienceMeta {
                    id: PersonaId::parse("data_governor").expect("valid"),
                    label: "Enterprise Governance Hub".to_owned(),
                    short_label: "Governor".to_owned(),
                    tagline: "Enterprise oversight and SLA escalation control.".to_owned(),
                    match_roles: vec![RoleName::parse("data_governor").expect("valid")],
                    priority: 100,
                    visual_accent: VisualAccent::Provider,
                },
                PersonaExperienceMeta {
                    id: PersonaId::parse("data_owner").expect("valid"),
                    label: "Domain Owner Hub".to_owned(),
                    short_label: "Owner".to_owned(),
                    tagline: "Domain data quality and entitlement approvals.".to_owned(),
                    match_roles: vec![RoleName::parse("data_owner").expect("valid")],
                    priority: 80,
                    visual_accent: VisualAccent::Owner,
                },
                PersonaExperienceMeta {
                    id: PersonaId::parse("data_consumer").expect("valid"),
                    label: "Consumer Discovery Home".to_owned(),
                    short_label: "Consumer".to_owned(),
                    tagline: "Discover and request access to curated datasets.".to_owned(),
                    match_roles: vec![RoleName::parse("data_consumer").expect("valid")],
                    priority: 20,
                    visual_accent: VisualAccent::Consumer,
                },
            ]
        }

        fn build_persona_experience(
            &self,
            _state: &crate::handlers::PortalState,
            resolved: &crate::principal::ResolvedPrincipal,
            persona_id: &portico_core::PersonaId,
        ) -> Option<crate::persona::PersonaExperienceSpec> {
            use crate::persona::{
                CalloutItem, HealthCell, HealthRow, HealthTone, KpiCard, LifecycleItem,
                LifecycleLane, PersonaAction, PersonaExperienceSpec, PersonaSectionSpec,
            };

            let meta = self
                .persona_experiences()
                .into_iter()
                .find(|m| &m.id == persona_id)?;

            Some(PersonaExperienceSpec {
                meta,
                scope_label: resolved.scope.label(),
                quick_actions: vec![PersonaAction {
                    label: "Start Access Review".to_owned(),
                    href: None,
                    start_workflow_def_id: Some("dataset_access_review".to_owned()),
                    tone: "primary".to_owned(),
                }],
                sections: vec![
                    PersonaSectionSpec::KpiStrip {
                        title: "Key Indicators".to_owned(),
                        subtitle: "Live domain indicators".to_owned(),
                        cards: vec![KpiCard {
                            label: "SLA Attainment".to_owned(),
                            value: "99.4%".to_owned(),
                            delta: "+0.2%".to_owned(),
                            tone: HealthTone::Healthy,
                            help_text: "Rolling 7d compliance".to_owned(),
                            drill_down_route: Some("/ops".to_owned()),
                        }],
                    },
                    PersonaSectionSpec::HealthMatrix {
                        title: "Domain Health".to_owned(),
                        subtitle: "Quality and freshness scores".to_owned(),
                        columns: vec!["Quality".to_owned()],
                        rows: vec![HealthRow {
                            id: "analytics".to_owned(),
                            title: "Analytics Core".to_owned(),
                            subtitle: "Primary catalog".to_owned(),
                            cells: vec![HealthCell {
                                text: "96%".to_owned(),
                                tone: Some(HealthTone::Healthy),
                                progress_pct: Some(96),
                                route: None,
                            }],
                            tone: HealthTone::Healthy,
                            drill_down_route: None,
                        }],
                    },
                    PersonaSectionSpec::WorkflowInbox {
                        title: "Actionable Workflow Inbox".to_owned(),
                        subtitle: "Tasks assigned to your role and scope".to_owned(),
                        show_timer_tick: true,
                        include_closed: false,
                        empty_message: "No pending tasks.".to_owned(),
                    },
                    PersonaSectionSpec::LifecycleBoard {
                        title: "Release Lifecycle".to_owned(),
                        subtitle: "Production vs Staging".to_owned(),
                        lanes: vec![LifecycleLane {
                            id: "prod".to_owned(),
                            title: "Production".to_owned(),
                            subtitle: "Live assets".to_owned(),
                            tone: HealthTone::Healthy,
                            items: vec![LifecycleItem {
                                id: "asset-1".to_owned(),
                                title: "Core Catalog".to_owned(),
                                version: "2.1.0".to_owned(),
                                runtime: "roc-wc".to_owned(),
                                status_label: "Healthy".to_owned(),
                                tone: HealthTone::Healthy,
                                metrics: vec![("p95".to_owned(), "18ms".to_owned())],
                                badges: vec!["tier-1".to_owned()],
                                action_label: Some("Inspect".to_owned()),
                                action_route: Some("/workspace".to_owned()),
                                start_workflow_def_id: None,
                            }],
                        }],
                    },
                    PersonaSectionSpec::PortletGrid {
                        title: "Embedded Portlets".to_owned(),
                        subtitle: "Entitled micro-frontends".to_owned(),
                        slots: Vec::new(),
                        include_manifest_affinities: true,
                    },
                    PersonaSectionSpec::CalloutList {
                        title: "Governance Notes".to_owned(),
                        subtitle: "Policy reminders".to_owned(),
                        items: vec![CalloutItem {
                            title: "SoD Enforced".to_owned(),
                            body: "Initiators cannot approve their own requests.".to_owned(),
                            tone: HealthTone::Watch,
                            route: Some("/policies".to_owned()),
                        }],
                    },
                ],
            })
        }

        fn seed_workflows(&self, state: &crate::handlers::PortalState) {
            let def = Self::build_approval_workflow_def();
            state
                .workflow_store()
                .register_definition("production", def)
                .expect("register test workflow definition");
            let canary_def = Self::build_canary_promotion_workflow_def();
            state
                .workflow_store()
                .register_definition("production", canary_def)
                .expect("register canary promotion workflow definition");
        }
    }

    #[tokio::test]
    async fn persona_home_resolution_and_fail_closed_entitlement() {
        let portal = TestPortal::spawn_with(Arc::new(PersonaWorkflowTestExtension));

        // 1. /home resolves highest-priority persona for owner_one (data_owner)
        let (st, _, html) = portal
            .send_http(
                "GET /home?principal=owner_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(st, 200);
        assert!(html.contains(r#"data-persona-id="data_owner""#));
        assert!(html.contains(r#"id="portico-workflow-drawer""#));
        assert!(html.contains(r#"data-workflow-open-count="true""#));
        assert!(html.contains(r#"data-persona-section="kpi_strip""#));
        assert!(html.contains(r#"data-persona-section="health_matrix""#));
        assert!(html.contains(r#"data-persona-section="workflow_inbox""#));
        assert!(html.contains(r#"data-persona-section="lifecycle_board""#));
        assert!(html.contains(r#"data-persona-section="callout_list""#));
        assert!(!html.contains("onclick="));
        assert!(!html.contains("onerror="));

        // 2. /api/persona/experience returns structured JSON for governor_one (transitive enterprise_data_governor -> data_governor)
        let (api_st, _, api_body) = portal
            .send_http(
                "GET /api/persona/experience?principal=governor_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(api_st, 200);
        let exp: serde_json::Value = serde_json::from_str(&api_body).expect("valid JSON");
        assert_eq!(exp["ok"], true);
        assert_eq!(exp["active_persona"]["id"], "data_governor");

        // 3. Fail-closed 403 when consumer_one requests /home/data_governor
        let (deny_st, _, deny_html) = portal
            .send_http(
                "GET /home/data_governor?principal=consumer_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(deny_st, 403);
        assert!(deny_html.contains("403 PERSONA RESTRICTED"));

        // 4. Fail-closed 403 on JSON API as well
        let (deny_api_st, _, deny_api_body) = portal
            .send_http(
                "GET /api/persona/experience?principal=consumer_one&persona=data_governor HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(deny_api_st, 403);
        let deny_json: serde_json::Value =
            serde_json::from_str(&deny_api_body).expect("valid JSON");
        assert_eq!(deny_json["error_code"], "ERR_PERSONA_FORBIDDEN");
    }

    #[tokio::test]
    async fn workflow_api_enforces_validation_sod_claim_submit_and_sla_timers() {
        let portal = TestPortal::spawn_with(Arc::new(PersonaWorkflowTestExtension));

        // 1. Definitions endpoint lists seeded definition with parsed form schemas
        let (def_st, _, def_body) = portal
            .send_http(
                "GET /api/workflows/definitions?principal=owner_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(def_st, 200);
        let defs_json: serde_json::Value = serde_json::from_str(&def_body).expect("defs JSON");
        assert_eq!(defs_json["ok"], true);
        assert_eq!(defs_json["definitions"][0]["def_id"], "dataset_access_review");
        assert!(defs_json["definitions"][0]["form_schemas"]["review_decision"].is_object());

        // 2. Start workflow instance as owner_one (201 Created)
        let (start_st, _, start_body) = portal
            .post_json(
                "/api/workflows/instances?principal=owner_one",
                r#"{"def_id":"dataset_access_review","values":{"dataset":"analytics.events"}}"#,
            )
            .await;
        assert_eq!(start_st, 201);
        let started: serde_json::Value = serde_json::from_str(&start_body).expect("start JSON");
        assert_eq!(started["ok"], true);
        let instance_id = started["instance_id"]
            .as_str()
            .expect("instance_id")
            .to_owned();
        let task_id = started["instance"]["tasks"][0]["task_id"]
            .as_str()
            .expect("task_id")
            .to_owned();

        // 3. Task detail returns parsed form_schema and allowed_outcomes
        let (task_st, _, task_body) = portal
            .send_http(&format!(
                "GET /api/workflows/tasks/{task_id}?principal=owner_two HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n"
            ))
            .await;
        assert_eq!(task_st, 200);
        let task_json: serde_json::Value = serde_json::from_str(&task_body).expect("task JSON");
        assert_eq!(task_json["ok"], true);
        assert!(task_json["form_schema"]["fields"].is_array());
        assert_eq!(task_json["read_only"], false);

        // 4. Invalid form values return 422 ERR_FORM_VALIDATION
        let (val_st, _, val_body) = portal
            .post_json(
                &format!("/api/workflows/tasks/{task_id}/submit?principal=owner_two"),
                r#"{"outcome":"approved","values":{"justification":"short","confirmed":false}}"#,
            )
            .await;
        assert_eq!(val_st, 422);
        let val_json: serde_json::Value = serde_json::from_str(&val_body).expect("422 JSON");
        assert_eq!(val_json["error_code"], "ERR_FORM_VALIDATION");
        assert!(
            val_json["errors"]
                .as_array()
                .is_some_and(|arr| arr.len() >= 2)
        );

        // 5. Initiator (owner_one) submitting approval violates SoD -> 403 ERR_WORKFLOW_FORBIDDEN
        let (sod_st, _, sod_body) = portal
            .post_json(
                &format!("/api/workflows/tasks/{task_id}/submit?principal=owner_one"),
                r#"{"outcome":"approved","values":{"justification":"Attempting self approval for testing","confirmed":true}}"#,
            )
            .await;
        assert_eq!(sod_st, 403);
        let sod_json: serde_json::Value = serde_json::from_str(&sod_body).expect("403 JSON");
        assert_eq!(sod_json["error_code"], "ERR_WORKFLOW_FORBIDDEN");

        // 6. Distinct authorized owner (owner_two) claims and approves -> 200 OK & completed
        let (claim_st, _, _) = portal
            .post_json(
                &format!("/api/workflows/tasks/{task_id}/claim?principal=owner_two"),
                "{}",
            )
            .await;
        assert_eq!(claim_st, 200);

        let (ok_st, _, ok_body) = portal
            .post_json(
                &format!("/api/workflows/tasks/{task_id}/submit?principal=owner_two"),
                r#"{"outcome":"approved","values":{"justification":"Independent domain owner verification complete","confirmed":true}}"#,
            )
            .await;
        assert_eq!(ok_st, 200);
        let ok_json: serde_json::Value = serde_json::from_str(&ok_body).expect("200 JSON");
        assert_eq!(ok_json["ok"], true);
        assert_eq!(ok_json["instance"]["status"], "completed");

        // 7. SSR detail page renders DAG stepper & event timeline cleanly
        let (detail_st, _, detail_html) = portal
            .send_http(&format!(
                "GET /workflows/{instance_id}?principal=owner_two HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n"
            ))
            .await;
        assert_eq!(detail_st, 200);
        assert!(detail_html.contains("portico-wf-stepper"));
        assert!(detail_html.contains("portico-wf-timeline"));
        assert!(!detail_html.contains("onclick="));

        // 8. Start a second workflow and test SLA escalation + expiration via /api/workflows/timers/tick
        let (sla_st, _, sla_body) = portal
            .post_json(
                "/api/workflows/instances?principal=owner_one",
                r#"{"def_id":"dataset_access_review","values":{}}"#,
            )
            .await;
        assert_eq!(sla_st, 201);
        let sla_started: serde_json::Value = serde_json::from_str(&sla_body).expect("sla JSON");
        let sla_iid = sla_started["instance_id"].as_str().expect("sla_iid").to_owned();

        // Advance +2000s -> fires reminder (600s) + tier-1 escalation (1800s -> data_governor)
        let (tick1_st, _, tick1_body) = portal
            .post_json(
                "/api/workflows/timers/tick?principal=governor_one",
                r#"{"advance_secs":2000}"#,
            )
            .await;
        assert_eq!(tick1_st, 200);
        let tick1: serde_json::Value = serde_json::from_str(&tick1_body).expect("tick1 JSON");
        assert_eq!(tick1["ok"], true);
        assert!(tick1["escalations"].as_u64().unwrap_or(0) >= 1);

        // Advance another +6000s -> fires expiration (7200s -> AutoReject)
        let (tick2_st, _, tick2_body) = portal
            .post_json(
                "/api/workflows/timers/tick?principal=governor_one",
                r#"{"advance_secs":6000}"#,
            )
            .await;
        assert_eq!(tick2_st, 200);
        let tick2: serde_json::Value = serde_json::from_str(&tick2_body).expect("tick2 JSON");
        assert_eq!(tick2["ok"], true);
        assert!(tick2["expirations"].as_u64().unwrap_or(0) >= 1);

        // Confirm second workflow is now rejected/expired
        let (get2_st, _, get2_body) = portal
            .send_http(&format!(
                "GET /api/workflows/instances/{sla_iid}?principal=governor_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n"
            ))
            .await;
        assert_eq!(get2_st, 200);
        let inst2: serde_json::Value = serde_json::from_str(&get2_body).expect("inst2 JSON");
        assert_eq!(inst2["instance"]["status"], "rejected");
    }

    #[tokio::test]
    async fn workflows_console_renders_catalog_dag_instances_and_sla_monitor() {
        let portal = TestPortal::spawn_with(Arc::new(PersonaWorkflowTestExtension));

        // Seed one active workflow instance so instances table & SLA monitor have live rows.
        let (start_st, _, start_body) = portal
            .post_json(
                "/api/workflows/instances?principal=owner_one",
                r#"{"def_id":"dataset_access_review","values":{"dataset":"analytics.core"}}"#,
            )
            .await;
        assert_eq!(start_st, 201);
        let started: serde_json::Value = serde_json::from_str(&start_body).expect("start JSON");
        let iid = started["instance_id"].as_str().expect("instance_id");

        let (st, _, html) = portal
            .send_http(
                "GET /workflows?principal=owner_two HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(st, 200);
        assert!(html.contains(r#"data-screen="workflows-console""#));
        assert!(html.contains(r#"id="portico-ic-workflow""#));
        assert!(html.contains(r#"data-nav-id="workflows""#));
        assert!(html.contains(r#"data-workflow-store-backend="in-memory""#));
        assert!(html.contains("portico-wf-def-grid"));
        assert!(html.contains("portico-wf-def-card"));
        assert!(html.contains("portico-wf-dag"));
        assert!(html.contains("portico-wf-dag-arrow"));
        assert!(html.contains(r#"data-start-workflow="dataset_access_review""#));
        assert!(html.contains(r#"data-start-workflow="widget_canary_promotion""#));
        assert!(html.contains("PromoteCanary"));
        assert!(html.contains(r#"data-wf-instance-filter="all""#));
        assert!(html.contains(r#"data-wf-instance-filter="mine""#));
        assert!(html.contains(r#"data-wf-instance-filter="active""#));
        assert!(html.contains(r#"data-wf-instance-filter="completed""#));
        assert!(html.contains(r#"data-wf-instance-filter="escalated""#));
        assert!(html.contains(r#"data-wf-instance-filter="expired""#));
        assert!(html.contains(r#"data-instance-mine="true""#));
        let instances_pos = html
            .find(r#"data-wf-instances-section="true""#)
            .expect("instances section");
        let catalog_pos = html
            .find(r#"data-wf-catalog-section="true""#)
            .expect("catalog section");
        assert!(
            instances_pos < catalog_pos,
            "Workflow Instances must render above Workflow Definitions Catalog"
        );
        assert!(html.contains(iid));
        assert!(html.contains("Review / Act"));
        assert!(html.contains("data-due-unix="));
        assert!(html.contains(r#"data-advance-secs="7200""#));
        assert!(html.contains(r#"data-advance-secs="86400""#));
        assert!(!html.contains("onclick="));
        assert!(!html.contains("onerror="));
    }

    #[tokio::test]
    async fn service_task_promote_canary_executes_updates_registry_and_audits() {
        let portal = TestPortal::spawn_with(Arc::new(PersonaWorkflowTestExtension));

        // 1. Start canary promotion workflow as owner_one.
        let (start_st, _, start_body) = portal
            .post_json(
                "/api/workflows/instances?principal=owner_one",
                r#"{"def_id":"widget_canary_promotion","values":{"widget_id":"widget-alpha"}}"#,
            )
            .await;
        assert_eq!(start_st, 201);
        let started: serde_json::Value = serde_json::from_str(&start_body).expect("start JSON");
        let task_id = started["instance"]["tasks"][0]["task_id"]
            .as_str()
            .expect("task_id")
            .to_owned();

        // 2. Governor approves -> workflow runs ServiceTask(PromoteCanary) -> Completed.
        let (sub_st, _, sub_body) = portal
            .post_json(
                &format!("/api/workflows/tasks/{task_id}/submit?principal=governor_one"),
                r#"{"outcome":"approved","values":{"notes":"Zero canary errors over 24h"}}"#,
            )
            .await;
        assert_eq!(sub_st, 200);
        let sub_json: serde_json::Value = serde_json::from_str(&sub_body).expect("submit JSON");
        assert_eq!(sub_json["ok"], true);
        assert_eq!(sub_json["instance"]["status"], "completed");

        let actions = sub_json["executed_service_actions"]
            .as_array()
            .expect("executed_service_actions array");
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0]["ok"], true);
        assert_eq!(actions[0]["executed"], "promote_canary");
        assert_eq!(actions[0]["widget_id"], "widget-alpha");
        assert_eq!(actions[0]["target_ring"], "stable");
        assert_eq!(actions[0]["active_ring"], "stable");
        assert_eq!(actions[0]["canary_percent"], 0);

        // 3. Live canary registry reflects promoted widget-alpha on stable ring (0% canary).
        let (reg_st, _, reg_body) = portal
            .send_http(
                "GET /api/registry/widgets HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(reg_st, 200);
        let reg_json: serde_json::Value = serde_json::from_str(&reg_body).expect("registry JSON");
        let widgets = reg_json["widgets"].as_array().expect("widgets array");
        let alpha = widgets
            .iter()
            .find(|w| w["widget_id"] == "widget-alpha")
            .expect("widget-alpha registered by PromoteCanary ServiceTask");
        assert_eq!(alpha["active_ring"], "stable");
        assert_eq!(alpha["canary_percent"], 0);

        // 4. Immutable Audit Ledger recorded Action::WorkflowServiceAction with portico.workflow.<def_id>.
        let (aud_st, _, aud_body) = portal
            .send_http(
                "GET /api/audit?principal=governor_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(aud_st, 200);
        let aud_json: serde_json::Value = serde_json::from_str(&aud_body).expect("audit JSON");
        let records = aud_json.as_array().expect("audit records array");
        let svc_rec = records
            .iter()
            .find(|r| r["action"] == "Action::WorkflowServiceAction")
            .expect("WorkflowServiceAction audit record");
        assert!(
            svc_rec["decision"]
                .as_str()
                .is_some_and(|d| d.eq_ignore_ascii_case("allow"))
        );
        assert!(
            svc_rec["policy_ids"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|p| p == "portico.workflow.widget_canary_promotion"))
        );
    }

    #[tokio::test]
    async fn workflow_mcp_tools_list_inspect_start_enforce_hitl_and_obo_revocation() {
        let portal = TestPortal::spawn_with(Arc::new(PersonaWorkflowTestExtension));

        // 1. MCP tools/list includes all 3 built-in workflow tools.
        let (list_st, _, list_body) = portal
            .post_json(
                "/api/mcp?principal=owner_one",
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"principal":"owner_one"}}"#,
            )
            .await;
        assert_eq!(list_st, 200);
        let list_json: serde_json::Value = serde_json::from_str(&list_body).expect("tools/list");
        let tools = list_json["result"]["tools"]
            .as_array()
            .expect("tools array");
        for expected in ["workflows.list_tasks", "workflows.inspect", "workflows.start"] {
            assert!(
                tools.iter().any(|t| t["name"] == expected),
                "expected MCP tools/list to include {expected}"
            );
        }
        let start_tool = tools
            .iter()
            .find(|t| t["name"] == "workflows.start")
            .expect("workflows.start tool descriptor");
        assert_eq!(start_tool["mutating"], true);
        assert_eq!(start_tool["require_human_approval"], true);

        // 2. Calling workflows.start WITHOUT has_human_approval fails closed (ERR_HUMAN_APPROVAL_REQUIRED).
        let (no_hitl_st, _, no_hitl_body) = portal
            .post_json(
                "/api/mcp?principal=owner_one",
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"principal":"owner_one","name":"workflows.start","arguments":{"def_id":"dataset_access_review","values":{"dataset":"analytics.events"}}}}"#,
            )
            .await;
        assert_eq!(no_hitl_st, 200);
        let no_hitl: serde_json::Value = serde_json::from_str(&no_hitl_body).expect("no_hitl JSON");
        assert_eq!(no_hitl["error"]["code"], -32001);
        assert_eq!(
            no_hitl["error"]["data"]["portico_code"],
            "ERR_HUMAN_APPROVAL_REQUIRED"
        );

        // 3. Calling workflows.start WITH has_human_approval: true starts workflow & returns instance_id + open_tasks.
        let (hitl_st, _, hitl_body) = portal
            .post_json(
                "/api/mcp?principal=owner_one",
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"principal":"owner_one","name":"workflows.start","has_human_approval":true,"arguments":{"def_id":"dataset_access_review","values":{"dataset":"analytics.events"}}}}"#,
            )
            .await;
        assert_eq!(hitl_st, 200);
        let hitl: serde_json::Value = serde_json::from_str(&hitl_body).expect("hitl JSON");
        let sc = &hitl["result"]["structuredContent"];
        assert_eq!(sc["ok"], true);
        let instance_id = sc["instance_id"].as_str().expect("instance_id").to_owned();
        assert_eq!(
            sc["open_tasks"].as_array().map(Vec::len),
            Some(1),
            "expected 1 open task from started workflow"
        );

        // 4. Calling workflows.list_tasks as owner_two returns the open task + counts.
        let (tasks_status, _, tasks_body) = portal
            .post_json(
                "/api/mcp?principal=owner_two",
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"principal":"owner_two","name":"workflows.list_tasks","arguments":{}}}"#,
            )
            .await;
        assert_eq!(tasks_status, 200);
        let tasks_json: serde_json::Value =
            serde_json::from_str(&tasks_body).expect("list_tasks JSON");
        let tasks_content = &tasks_json["result"]["structuredContent"];
        assert_eq!(tasks_content["open_count"], 1);
        assert_eq!(tasks_content["escalated_count"], 0);
        assert_eq!(tasks_content["tasks"][0]["instance_id"], instance_id);
        assert_eq!(tasks_content["tasks"][0]["def_id"], "dataset_access_review");

        // 5. Calling workflows.inspect returns full instance summary.
        let (inspect_status, _, inspect_body) = portal
            .post_json(
                "/api/mcp?principal=owner_two",
                &format!(
                    r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"principal":"owner_two","name":"workflows.inspect","arguments":{{"instance_id":"{instance_id}"}}}}}}"#
                ),
            )
            .await;
        assert_eq!(inspect_status, 200);
        let inspect_json: serde_json::Value =
            serde_json::from_str(&inspect_body).expect("inspect JSON");
        let inspect_content = &inspect_json["result"]["structuredContent"];
        assert_eq!(inspect_content["instance_id"], instance_id);
        assert_eq!(inspect_content["status"], "waiting");
        assert!(
            inspect_content["active_steps"]
                .as_array()
                .is_some_and(|a| !a.is_empty())
        );
        assert!(
            inspect_content["timers"]
                .as_array()
                .is_some_and(|a| !a.is_empty())
        );

        // 6. Revoking OBO delegation blocks workflow MCP tools with ERR_DELEGATION_REVOKED.
        let (rev_st, _, _) = portal
            .post_json(
                "/api/revocations/del-test-copilot-01?principal=governor_one",
                "{}",
            )
            .await;
        assert_eq!(rev_st, 200);

        let (blk_st, _, blk_body) = portal
            .post_json(
                "/api/mcp?principal=copilot_obo",
                r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"principal":"copilot_obo","name":"workflows.list_tasks","arguments":{}}}"#,
            )
            .await;
        assert_eq!(blk_st, 200);
        let blk: serde_json::Value = serde_json::from_str(&blk_body).expect("revoked JSON");
        assert_eq!(blk["error"]["code"], -32003);
        assert_eq!(blk["error"]["data"]["portico_code"], "ERR_DELEGATION_REVOKED");
    }

    #[tokio::test]
    async fn mcp_streamable_http_handshake_ping_and_bearer_jwt_auth() {
        let portal = TestPortal::spawn_with(Arc::new(PersonaWorkflowTestExtension));

        // 1. Mint a real RS256/HMAC Bearer JWT via /api/auth/token for copilot_obo.
        let (tok_st, _, tok_body) = portal
            .post_json(
                "/api/auth/token",
                r#"{"principal":"copilot_obo","ttl_secs":1800}"#,
            )
            .await;
        assert_eq!(tok_st, 200);
        let tok_json: serde_json::Value = serde_json::from_str(&tok_body).expect("token JSON");
        let bearer = tok_json["access_token"]
            .as_str()
            .expect("minted JWT")
            .to_owned();

        // 2. MCP Streamable HTTP `initialize` handshake via Authorization: Bearer <jwt>.
        let init_payload = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"claude-code","version":"1.0.0"}}}"#;
        let (init_st, _, init_body) = portal
            .send_http(&format!(
                "POST /api/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_payload}",
                init_payload.len()
            ))
            .await;
        assert_eq!(init_st, 200);
        let init_json: serde_json::Value = serde_json::from_str(&init_body).expect("init JSON");
        assert_eq!(init_json["result"]["protocolVersion"], "2025-03-26");
        assert!(init_json["result"]["capabilities"]["tools"].is_object());
        assert!(init_json["result"]["serverInfo"]["name"].is_string());

        // 3. `notifications/initialized` returns 202 Accepted (empty body).
        let notif_payload = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let (notif_st, _, _) = portal
            .send_http(&format!(
                "POST /api/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{notif_payload}",
                notif_payload.len()
            ))
            .await;
        assert_eq!(notif_st, 202);

        // 4. `ping` returns empty result object, and `tools/list` returns normalized object schemas.
        let ping_payload = r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#;
        let (ping_st, _, ping_body) = portal
            .send_http(&format!(
                "POST /api/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping_payload}",
                ping_payload.len()
            ))
            .await;
        assert_eq!(ping_st, 200);
        let ping_json: serde_json::Value = serde_json::from_str(&ping_body).expect("ping JSON");
        assert_eq!(ping_json["result"], serde_json::json!({}));

        let list_payload = r#"{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}"#;
        let (list_st, _, list_body) = portal
            .send_http(&format!(
                "POST /api/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{list_payload}",
                list_payload.len()
            ))
            .await;
        assert_eq!(list_st, 200);
        let list_json: serde_json::Value = serde_json::from_str(&list_body).expect("list JSON");
        assert_eq!(list_json["result"]["auth_source"], "jwt-bearer");
        let tools = list_json["result"]["tools"].as_array().expect("tools");
        assert!(!tools.is_empty());
        for t in tools {
            assert_eq!(
                t["inputSchema"]["type"], "object",
                "every MCP tool must expose type=object inputSchema for Claude Code compatibility"
            );
        }
    }

    #[tokio::test]
    async fn workflow_reassign_api_handles_role_user_sod_conflict_and_sse_broadcast() {
        use crate::handlers::PortalSseEvent;

        let portal = TestPortal::spawn_with(Arc::new(PersonaWorkflowTestExtension));
        let mut sse_rx = portal.state.subscribe_sse();

        // 1. Start workflow as owner_one and verify SSE WorkflowUpdated("started") broadcast.
        let (start_st, _, start_body) = portal
            .post_json(
                "/api/workflows/instances?principal=owner_one",
                r#"{"def_id":"dataset_access_review","values":{"dataset":"analytics.events"}}"#,
            )
            .await;
        assert_eq!(start_st, 201);
        let started: serde_json::Value = serde_json::from_str(&start_body).expect("start JSON");
        let instance_id = started["instance_id"]
            .as_str()
            .expect("instance_id")
            .to_owned();
        let task_id = started["instance"]["tasks"][0]["task_id"]
            .as_str()
            .expect("task_id")
            .to_owned();
        let initial_version = started["instance"]["version"]
            .as_u64()
            .expect("instance version");

        let ev_started = sse_rx.try_recv().expect("SSE WorkflowUpdated on start");
        match ev_started {
            PortalSseEvent::WorkflowUpdated {
                tenant_id,
                instance_id: ev_iid,
                action,
                step_id,
                actor,
                open_tasks_count,
            } => {
                assert_eq!(tenant_id, "production");
                assert_eq!(ev_iid, instance_id);
                assert_eq!(action, "started");
                assert_eq!(step_id, "owner_approval");
                assert_eq!(actor, "owner_one");
                assert_eq!(open_tasks_count, 1);
            }
            other => panic!("expected WorkflowUpdated(started), got {other:?}"),
        }

        // 2. Missing target_role / target_user -> 422 ERR_WORKFLOW_INVALID_INPUT.
        let (missing_st, _, missing_body) = portal
            .post_json(
                &format!("/api/workflows/tasks/{task_id}/reassign?principal=owner_two"),
                r#"{"reason":"Need backup reviewer"}"#,
            )
            .await;
        assert_eq!(missing_st, 422);
        let missing_json: serde_json::Value =
            serde_json::from_str(&missing_body).expect("422 JSON");
        assert_eq!(missing_json["error_code"], "ERR_WORKFLOW_INVALID_INPUT");

        // 3. Unauthorized caller (consumer_one) -> 403 ERR_WORKFLOW_FORBIDDEN.
        let (unauth_st, _, unauth_body) = portal
            .post_json(
                &format!("/api/workflows/tasks/{task_id}/reassign?principal=consumer_one"),
                r#"{"target_role":"data_governor","reason":"Unauthorized transfer attempt"}"#,
            )
            .await;
        assert_eq!(unauth_st, 403);
        let unauth_json: serde_json::Value =
            serde_json::from_str(&unauth_body).expect("403 unauth JSON");
        assert_eq!(unauth_json["error_code"], "ERR_WORKFLOW_FORBIDDEN");

        // 4. Short/blank reason -> 422 ERR_WORKFLOW_INVALID_INPUT.
        let (short_st, _, short_body) = portal
            .post_json(
                &format!("/api/workflows/tasks/{task_id}/reassign?principal=owner_two"),
                r#"{"target_user":"owner_two","reason":"no"}"#,
            )
            .await;
        assert_eq!(short_st, 422);
        let short_json: serde_json::Value = serde_json::from_str(&short_body).expect("short JSON");
        assert_eq!(short_json["error_code"], "ERR_WORKFLOW_INVALID_INPUT");

        // 5. SoD violation: reassigning approval task to initiator owner_one -> 403 ERR_WORKFLOW_FORBIDDEN.
        let (sod_st, _, sod_body) = portal
            .post_json(
                &format!("/api/workflows/tasks/{task_id}/reassign?principal=governor_one"),
                r#"{"target_user":"owner_one","reason":"Assign back to initiator"}"#,
            )
            .await;
        assert_eq!(sod_st, 403);
        let sod_json: serde_json::Value = serde_json::from_str(&sod_body).expect("sod JSON");
        assert_eq!(sod_json["error_code"], "ERR_WORKFLOW_FORBIDDEN");

        // 6. Optimistic concurrency mismatch -> 409 ERR_WORKFLOW_CONFLICT.
        let (conflict_st, _, conflict_body) = portal
            .post_json(
                &format!("/api/workflows/tasks/{task_id}/reassign?principal=owner_two"),
                r#"{"target_user":"owner_two","reason":"Stale version check","expected_version":999}"#,
            )
            .await;
        assert_eq!(conflict_st, 409);
        let conflict_json: serde_json::Value =
            serde_json::from_str(&conflict_body).expect("409 JSON");
        assert_eq!(conflict_json["error_code"], "ERR_WORKFLOW_CONFLICT");

        // Drain the NotificationPushed emitted on workflow start for the initial open task.
        let ev_start_notif = sse_rx
            .try_recv()
            .expect("SSE NotificationPushed on workflow start");
        assert!(matches!(
            ev_start_notif,
            PortalSseEvent::NotificationPushed { ref id, ref category, .. }
                if id == &format!("wf-task-{task_id}") && category == "approvals"
        ));

        // 7. Happy path (target_user): owner_two reassigns task to user owner_two -> 200 OK + SSE broadcast.
        let (u_st, _, u_body) = portal
            .post_json(
                &format!("/api/workflows/tasks/{task_id}/reassign?principal=owner_two"),
                &format!(
                    r#"{{"target_user":"owner_two","reason":"Taking ownership during coverage","expected_version":{initial_version}}}"#
                ),
            )
            .await;
        assert_eq!(u_st, 200);
        let u_json: serde_json::Value = serde_json::from_str(&u_body).expect("user reassign JSON");
        assert_eq!(u_json["ok"], true);
        assert_eq!(u_json["task"]["assignee_user"], "owner_two");
        assert!(u_json["task"]["assignee_role"].is_null());

        let ev_u = sse_rx
            .try_recv()
            .expect("SSE WorkflowUpdated on user reassign");
        match ev_u {
            PortalSseEvent::WorkflowUpdated {
                tenant_id,
                instance_id: ev_iid,
                action,
                step_id,
                actor,
                open_tasks_count,
            } => {
                assert_eq!(tenant_id, "production");
                assert_eq!(ev_iid, instance_id);
                assert_eq!(action, "reassigned");
                assert_eq!(step_id, "owner_approval");
                assert_eq!(actor, "owner_two");
                assert_eq!(open_tasks_count, 1);
            }
            other => panic!("expected WorkflowUpdated(reassigned), got {other:?}"),
        }
        let ev_u_notif = sse_rx
            .try_recv()
            .expect("SSE NotificationPushed on user reassign");
        assert!(matches!(
            ev_u_notif,
            PortalSseEvent::NotificationPushed { ref id, ref title, .. }
                if id == &format!("wf-task-{task_id}") && title.contains("Reassigned:")
        ));

        // 8. Happy path (target_role): governor_one reassigns task to role data_governor -> 200 OK + SSE broadcast.
        let next_version = u_json["task"]["instance_version"]
            .as_u64()
            .expect("updated version");
        let (r_st, _, r_body) = portal
            .post_json(
                &format!("/api/workflows/tasks/{task_id}/reassign?principal=governor_one"),
                &format!(
                    r#"{{"target_role":"data_governor","reason":"Escalating to governance queue","expected_version":{next_version}}}"#
                ),
            )
            .await;
        assert_eq!(r_st, 200);
        let r_json: serde_json::Value = serde_json::from_str(&r_body).expect("role reassign JSON");
        assert_eq!(r_json["ok"], true);
        assert_eq!(r_json["task"]["assignee_role"], "data_governor");
        assert!(r_json["task"]["assignee_user"].is_null());

        let ev_r = sse_rx
            .try_recv()
            .expect("SSE WorkflowUpdated on role reassign");
        assert!(matches!(
            ev_r,
            PortalSseEvent::WorkflowUpdated {
                ref action,
                ref actor,
                open_tasks_count: 1,
                ..
            } if action == "reassigned" && actor == "governor_one"
        ));
        let ev_role_notif = sse_rx
            .try_recv()
            .expect("SSE NotificationPushed on role reassign");
        assert!(matches!(
            ev_role_notif,
            PortalSseEvent::NotificationPushed { ref id, ref title, .. }
                if id == &format!("wf-task-{task_id}") && title.contains("Reassigned:")
        ));
    }

    #[tokio::test]
    async fn workflow_metrics_prometheus_and_ops_summary_report_live_sla_telemetry() {
        let gov_policy = portico_core::PolicySet::parse(
            r#"
            @id("test.gov.view_audit")
            permit (
                principal in Role::"data_governor",
                action == Action::"ViewAudit",
                resource == Dataset::"portico.audit"
            );
            "#,
        )
        .expect("valid governor audit policy");
        let registry = SliceRegistry {
            slices: Vec::new(),
            evaluator: portico_core::CedarEvaluator::new(
                gov_policy,
                portico_core::RoleRegistry::default_portico(),
            ),
        };
        let portal =
            TestPortal::spawn_with_registry(registry, Arc::new(PersonaWorkflowTestExtension));

        // 1. Start two dataset_access_review instances as owner_one.
        let (st1, _, body1) = portal
            .post_json(
                "/api/workflows/instances?principal=owner_one",
                r#"{"def_id":"dataset_access_review","values":{"dataset":"analytics.one"}}"#,
            )
            .await;
        assert_eq!(st1, 201);
        let j1: serde_json::Value = serde_json::from_str(&body1).expect("start 1 JSON");
        let task1_id = j1["instance"]["tasks"][0]["task_id"]
            .as_str()
            .expect("task1_id")
            .to_owned();

        let (st2, _, _) = portal
            .post_json(
                "/api/workflows/instances?principal=owner_one",
                r#"{"def_id":"dataset_access_review","values":{"dataset":"analytics.two"}}"#,
            )
            .await;
        assert_eq!(st2, 201);

        // 2. Advance simulated clock slightly and complete instance 1 via owner_two.
        let _ = portal.state.advance_sim_clock_secs(120);
        let (sub_st, _, _) = portal
            .post_json(
                &format!("/api/workflows/tasks/{task1_id}/submit?principal=owner_two"),
                r#"{"outcome":"approved","values":{"justification":"Approved within SLA window","confirmed":true}}"#,
            )
            .await;
        assert_eq!(sub_st, 200);

        // 3. Advance SLA timers +2000s so instance 2 escalates to data_governor.
        let (tick_st, _, _) = portal
            .post_json(
                "/api/workflows/timers/tick?principal=governor_one",
                r#"{"advance_secs":2000}"#,
            )
            .await;
        assert_eq!(tick_st, 200);

        // 4. Verify GET /api/workflows/metrics JSON payload.
        let (m_st, _, m_body) = portal
            .send_http(
                "GET /api/workflows/metrics?principal=governor_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(m_st, 200);
        let metrics: serde_json::Value = serde_json::from_str(&m_body).expect("metrics JSON");
        assert_eq!(metrics["ok"], true);
        assert_eq!(metrics["definitions_count"], 2);
        assert_eq!(metrics["instances"]["total"], 2);
        assert_eq!(metrics["instances"]["active"], 1);
        assert_eq!(metrics["instances"]["waiting"], 1);
        assert_eq!(metrics["instances"]["completed"], 1);
        assert_eq!(metrics["tasks"]["escalated"], 1);
        assert_eq!(metrics["tasks"]["total_active"], 1);
        assert_eq!(metrics["sla"]["escalated_instances"], 1);
        assert_eq!(metrics["sla"]["sla_attainment_pct"], 50.0);
        assert!(metrics["sla"]["pending_timers"].as_u64().unwrap_or(0) >= 1);
        assert!(metrics["sla"]["avg_cycle_secs"].as_u64().unwrap_or(0) >= 120);
        let role_load = metrics["role_load"].as_array().expect("role_load array");
        assert!(
            role_load
                .iter()
                .any(|r| r["role"] == "data_governor" && r["open_count"] == 1 && r["escalated_count"] == 1)
        );
        let bottlenecks = metrics["bottleneck_steps"]
            .as_array()
            .expect("bottleneck_steps array");
        assert_eq!(bottlenecks[0]["def_id"], "dataset_access_review");
        assert_eq!(bottlenecks[0]["step_id"], "owner_approval");
        assert_eq!(bottlenecks[0]["active_count"], 1);
        assert_eq!(bottlenecks[0]["escalated_count"], 1);

        // 5. Verify GET /metrics Prometheus exposition includes all workflow gauges.
        let (prom_st, _, prom_body) = portal
            .send_http(
                "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(prom_st, 200);
        assert!(prom_body.contains("portico_workflow_definitions_total 2"));
        assert!(prom_body.contains(r#"portico_workflow_instances_total{status="active"} 1"#));
        assert!(prom_body.contains(r#"portico_workflow_instances_total{status="completed"} 1"#));
        assert!(prom_body.contains(r#"portico_workflow_open_tasks{status="escalated"} 1"#));
        assert!(prom_body.contains("portico_workflow_escalations_total 1"));
        assert!(prom_body.contains("portico_workflow_pending_timers "));
        assert!(prom_body.contains("portico_workflow_sla_attainment_pct 50.0"));
        assert!(prom_body.contains("portico_workflow_completed_cycle_secs_avg "));

        // 6. Verify GET /api/ops/summary embeds live `workflows` metrics payload.
        let (ops_st, _, ops_body) = portal
            .send_http(
                "GET /api/ops/summary?principal=governor_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(ops_st, 200);
        let ops: serde_json::Value = serde_json::from_str(&ops_body).expect("ops JSON");
        assert_eq!(ops["ok"], true);
        assert_eq!(ops["workflows"]["definitions_count"], 2);
        assert_eq!(ops["workflows"]["instances"]["total"], 2);
        assert_eq!(ops["workflows"]["sla"]["escalated_instances"], 1);
        assert_eq!(ops["workflows"]["sla"]["sla_attainment_pct"], 50.0);
    }

    struct CopilotCatalogTestExtension;

    impl crate::extension::PortalExtension for CopilotCatalogTestExtension {
        fn dev_principals(&self) -> Vec<crate::principal::DevPrincipalSpec> {
            let mut specs = PersonaWorkflowTestExtension.dev_principals();
            for spec in &mut specs {
                if spec.slug == "copilot_obo"
                    && let portico_core::Principal::AgentOnBehalfOf { scopes, .. } =
                        &mut spec.resolved.principal
                {
                    for act in [
                        "Action::TraceLineage",
                        "Action::InspectAsset",
                        "Action::SearchCatalog",
                        "Action::Export",
                    ] {
                        scopes.push(portico_core::ActionName::parse(act).expect("valid action"));
                    }
                }
            }
            specs
        }

        fn seed_workflows(&self, state: &crate::handlers::PortalState) {
            PersonaWorkflowTestExtension.seed_workflows(state);
        }

        fn dispatch_mcp_tool(
            &self,
            _state: &crate::handlers::PortalState,
            resolved: &crate::principal::ResolvedPrincipal,
            tool_name: &str,
            args: &serde_json::Value,
        ) -> Result<serde_json::Value, crate::extension::McpDispatchError> {
            let asset_id = args
                .get("asset_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("analytics.orders");
            match tool_name {
                "data_catalog.trace_lineage" => Ok(serde_json::json!({
                    "asset_id": asset_id,
                    "column": args.get("column").cloned().unwrap_or(serde_json::Value::Null),
                    "direction": args.get("direction").and_then(serde_json::Value::as_str).unwrap_or("both"),
                    "upstream": ["raw.order_events"],
                    "downstream": ["reporting.daily_summary", "ml.churn_features"],
                })),
                "data_catalog.inspect_asset" => Ok(serde_json::json!({
                    "asset_id": asset_id,
                    "columns": ["order_id", "customer_email", "total_amount"],
                    "masked_columns": ["customer_email"],
                    "quality_score": 98.5,
                })),
                "data_catalog.search_asset" => Ok(serde_json::json!({
                    "hits": [
                        { "id": asset_id, "title": "Analytics Orders", "route": format!("/catalog/{asset_id}") }
                    ]
                })),
                "data_catalog.export" => Ok(serde_json::json!({
                    "exported": true,
                    "asset_id": asset_id,
                    "executed_by": resolved.principal.actor_id(),
                    "summary": format!("Exported governed snapshot for {asset_id}."),
                })),
                _ => Ok(serde_json::json!({
                    "tool": tool_name,
                    "arguments": args,
                })),
            }
        }
    }

    #[tokio::test]
    async fn copilot_chat_orchestrates_multi_tool_calls_enforces_hitl_and_obo_revocation() {
        let manifest_json = r#"{
            "schemaVersion": "1.0",
            "id": "data_catalog",
            "version": "1.0.0",
            "implementation": "rust",
            "service": { "transport": "in-process", "mountPath": "/mfe/data_catalog" },
            "storage": {},
            "messaging": { "kafka": { "produces": [], "consumes": [] } },
            "security": {
                "cedarPolicies": "./policies/data_catalog.cedar",
                "namespace": "data_catalog",
                "agentPolicy": {
                    "allowAutonomous": false,
                    "allowObo": true,
                    "humanApprovalActions": ["Action::Export"]
                }
            },
            "navigation": {
                "topNav": [],
                "sideNav": [],
                "routes": []
            },
            "widgets": [
                {
                    "id": "catalog-explorer",
                    "runtime": "roc-wc",
                    "tag": "portico-catalog-explorer",
                    "entry": "/mfe/data_catalog/static/CatalogExplorer.js",
                    "require": ["Action::TraceLineage", "Action::InspectAsset"],
                    "sizing": { "zoomable": false, "minCols": 6 },
                    "attrs": [],
                    "commands": [],
                    "eventsEmitted": [],
                    "eventsConsumed": []
                }
            ],
            "search": {
                "entityType": "asset",
                "displayName": "Catalog Assets",
                "ingest": {
                    "kafkaTopic": "portico.data_catalog.asset.v1",
                    "snapshotPath": "/snapshot"
                },
                "fields": {},
                "facets": [],
                "acl": { "cedarAction": "Action::SearchCatalog" },
                "deepLink": {
                    "route": "/catalog/:id",
                    "drawerSupported": true
                }
            }
        }"#;
        let manifest =
            portico_core::CapabilityManifest::from_json(manifest_json).expect("valid catalog manifest");
        let cedar = r#"
            @id("data_catalog.owner.all")
            permit (
                principal in Role::"data_owner",
                action in [Action::"TraceLineage", Action::"InspectAsset", Action::"SearchCatalog", Action::"Export"],
                resource == Dataset::"data_catalog"
            );
            @id("data_catalog.agent.all")
            permit (
                principal in Role::"ai_agent",
                action in [Action::"TraceLineage", Action::"InspectAsset", Action::"SearchCatalog", Action::"Export"],
                resource == Dataset::"data_catalog"
            );
        "#;
        let policy_set = portico_core::PolicySet::parse(cedar).expect("valid catalog cedar");
        let registry = SliceRegistry {
            slices: vec![crate::registry::LoadedSlice {
                manifest,
                policy_count: policy_set.policies().len(),
                raw_cedar: cedar.to_owned(),
            }],
            evaluator: portico_core::CedarEvaluator::new(
                policy_set,
                portico_core::RoleRegistry::default_portico(),
            ),
        };
        let portal =
            TestPortal::spawn_with_registry(registry, Arc::new(CopilotCatalogTestExtension));

        // 1. Multi-tool chaining: lineage + asset inspection + workflow tasks in one turn.
        let (st1, _, body1) = portal
            .post_json(
                "/api/copilot/chat?principal=owner_one",
                r#"{"message":"Trace downstream lineage for analytics.orders column customer_email, inspect CLS masking, and list my open workflow tasks","active_path":"/workspace"}"#,
            )
            .await;
        assert_eq!(st1, 200, "multi-tool chat failed: {body1}");
        let chat1: serde_json::Value = serde_json::from_str(&body1).expect("chat1 JSON");
        assert_eq!(chat1["ok"], true);
        assert_eq!(chat1["principal"], "owner_one");
        assert_eq!(chat1["planner_mode"], "deterministic-multi-tool");
        assert!(chat1["hitl_pending"].is_null());
        let steps1 = chat1["steps"].as_array().expect("steps array");
        assert_eq!(steps1.len(), 3, "expected 3 chained tool calls: {chat1}");
        assert_eq!(steps1[0]["tool"], "data_catalog.trace_lineage");
        assert_eq!(steps1[0]["status"], "allow");
        assert_eq!(steps1[0]["arguments"]["asset_id"], "analytics.orders");
        assert_eq!(steps1[0]["arguments"]["column"], "customer_email");
        assert_eq!(steps1[0]["arguments"]["direction"], "downstream");
        assert!(steps1[0]["audit_sequence"].as_u64().unwrap_or(0) > 0);
        assert_eq!(steps1[1]["tool"], "data_catalog.inspect_asset");
        assert_eq!(steps1[1]["status"], "allow");
        assert_eq!(steps1[1]["arguments"]["asset_id"], "analytics.orders");
        assert!(steps1[1]["audit_sequence"].as_u64().unwrap_or(0) > 0);
        assert_eq!(steps1[2]["tool"], "workflows.list_tasks");
        assert_eq!(steps1[2]["status"], "allow");
        assert!(steps1[2]["audit_sequence"].as_u64().unwrap_or(0) > 0);
        assert!(
            chat1["answer"]
                .as_str()
                .is_some_and(|a| a.contains("analytics.orders") && a.contains("CLS-masked"))
        );
        let links1 = chat1["deep_links"].as_array().expect("deep_links");
        assert!(links1.iter().any(|l| l["href"] == "/catalog/analytics.orders"));
        assert!(links1.iter().any(|l| l["href"] == "/workflows"));

        // 2. HITL gate on workflows.start followed by 1-click inline HITL re-execution.
        let (st_wf_hitl, _, body_wf_hitl) = portal
            .post_json(
                "/api/copilot/chat?principal=owner_one",
                r#"{"message":"Start workflow dataset_access_review for analytics.orders"}"#,
            )
            .await;
        assert_eq!(st_wf_hitl, 200);
        let wf_hitl: serde_json::Value = serde_json::from_str(&body_wf_hitl).expect("wf_hitl JSON");
        assert_eq!(wf_hitl["ok"], true);
        assert_eq!(wf_hitl["steps"][0]["tool"], "workflows.start");
        assert_eq!(wf_hitl["steps"][0]["status"], "hitl_required");
        assert_eq!(wf_hitl["hitl_pending"]["tool"], "workflows.start");

        let approved_payload = serde_json::json!({
            "message": "Start workflow dataset_access_review for analytics.orders",
            "has_human_approval": true,
            "approved_tool": wf_hitl["hitl_pending"]["tool"],
            "approved_args": wf_hitl["hitl_pending"]["arguments"],
        })
        .to_string();
        let (st_wf_ok, _, body_wf_ok) = portal
            .post_json("/api/copilot/chat?principal=owner_one", &approved_payload)
            .await;
        assert_eq!(st_wf_ok, 200);
        let wf_ok: serde_json::Value = serde_json::from_str(&body_wf_ok).expect("wf_ok JSON");
        assert_eq!(wf_ok["ok"], true);
        assert_eq!(wf_ok["steps"][0]["status"], "allow");
        assert!(wf_ok["hitl_pending"].is_null());
        let started_iid = wf_ok["steps"][0]["structured_content"]["instance_id"]
            .as_str()
            .expect("started workflow instance_id");
        assert!(
            wf_ok["deep_links"]
                .as_array()
                .is_some_and(|ls| ls.iter().any(|l| l["href"] == format!("/workflows/{started_iid}")))
        );

        // 3. Manifest HITL gate on data_catalog.export for OBO agent + 1-click approval.
        let (st_exp_hitl, _, body_exp_hitl) = portal
            .post_json(
                "/api/copilot/chat?principal=copilot_obo",
                r#"{"message":"Export analytics.orders"}"#,
            )
            .await;
        assert_eq!(st_exp_hitl, 200);
        let exp_hitl: serde_json::Value =
            serde_json::from_str(&body_exp_hitl).expect("exp_hitl JSON");
        assert_eq!(exp_hitl["steps"][0]["tool"], "data_catalog.export");
        assert_eq!(exp_hitl["steps"][0]["status"], "hitl_required");
        assert_eq!(exp_hitl["hitl_pending"]["tool"], "data_catalog.export");

        let exp_approved_payload = serde_json::json!({
            "message": "Export analytics.orders",
            "has_human_approval": true,
            "approved_tool": exp_hitl["hitl_pending"]["tool"],
            "approved_args": exp_hitl["hitl_pending"]["arguments"],
        })
        .to_string();
        let (st_exp_ok, _, body_exp_ok) = portal
            .post_json("/api/copilot/chat?principal=copilot_obo", &exp_approved_payload)
            .await;
        assert_eq!(st_exp_ok, 200);
        let exp_ok: serde_json::Value = serde_json::from_str(&body_exp_ok).expect("exp_ok JSON");
        assert_eq!(exp_ok["steps"][0]["status"], "allow");
        assert_eq!(
            exp_ok["steps"][0]["structured_content"]["exported"],
            true
        );
        assert!(exp_ok["hitl_pending"].is_null());

        // 4. OBO delegation revocation immediately fails closed with HTTP 403 ERR_OBO_REVOKED.
        let (rev_st, _, _) = portal
            .post_json(
                "/api/revocations/del-test-copilot-01?principal=governor_one",
                "{}",
            )
            .await;
        assert_eq!(rev_st, 200);

        let (blk_st, _, blk_body) = portal
            .post_json(
                "/api/copilot/chat?principal=copilot_obo",
                r#"{"message":"Trace lineage for analytics.orders"}"#,
            )
            .await;
        assert_eq!(blk_st, 403);
        let blk: serde_json::Value = serde_json::from_str(&blk_body).expect("revoked JSON");
        assert_eq!(blk["ok"], false);
        assert_eq!(blk["error_code"], "ERR_OBO_REVOKED");
        assert!(blk["audit_sequence"].as_u64().unwrap_or(0) > 0);

        // 5. SSR shell drawer preserves all 5 quick actions + adds Trace / Inspect Context cleanly.
        let (ws_st, _, ws_html) = portal
            .send_http(
                "GET /workspace?principal=owner_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(ws_st, 200);
        for prompt_kind in [
            "workflow-tasks",
            "summarize",
            "query-symbol",
            "tools",
            "export-hitl",
            "chat-context",
        ] {
            assert!(
                ws_html.contains(&format!(r#"data-copilot-prompt="{prompt_kind}""#)),
                "missing quick action data-copilot-prompt=\"{prompt_kind}\""
            );
        }
        assert!(ws_html.contains("Ask Envoy across catalog, lineage, workflows, SQL, and data"));
        assert!(ws_html.contains(r#"id="portico-copilot-clear-btn""#));
        assert!(!ws_html.contains("onclick="));
        assert!(!ws_html.contains("onerror="));
    }

    #[tokio::test]
    async fn envoy_agent_chat_mandates_event_reactor_and_trace_explorer_work_end_to_end() {
        let portal = TestPortal::spawn_with(Arc::new(CopilotCatalogTestExtension));

        // 1. Envoy chat records a W3C trace and durable session
        let (st, _, body) = portal
            .post_json(
                "/api/agent/chat?principal=owner_one",
                r#"{"message":"List my open workflow tasks"}"#,
            )
            .await;
        assert_eq!(st, 200, "Envoy chat failed: {body}");
        let chat: serde_json::Value = serde_json::from_str(&body).expect("chat JSON");
        assert_eq!(chat["ok"], true);
        let trace_id = chat["trace_id"].as_str().expect("trace_id");
        assert_eq!(trace_id.len(), 32);

        // 2. Fetch full waterfall trace detail by W3C trace_id
        let (tr_st, _, tr_body) = portal
            .send_http(&format!(
                "GET /api/agent/traces/{trace_id}?principal=owner_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n"
            ))
            .await;
        assert_eq!(tr_st, 200, "trace detail failed: {tr_body}");
        let trace_doc: serde_json::Value = serde_json::from_str(&tr_body).expect("trace JSON");
        assert!(
            trace_doc["trace"]["spans"]
                .as_array()
                .is_some_and(|s| s.len() >= 3)
        );

        // 3. Create a 24×7 event-driven mandate & trigger it via EventReactor
        let (m_st, _, m_body) = portal
            .post_json(
                "/api/agent/mandates?principal=owner_one",
                r#"{"name":"Test DQ Guardian","domain_scope":"ig","trigger_kind":"event_subscription","event_types":["dq.incident.opened"],"autonomy_tier":"draft_and_propose","model_tier":"fast","instructions":"Inspect open tasks and summarize."}"#,
            )
            .await;
        assert_eq!(m_st, 201, "create mandate failed: {m_body}");
        let created: serde_json::Value = serde_json::from_str(&m_body).expect("mandate JSON");
        let mandate_id = created["mandate"]["mandate_id"].as_str().expect("mandate_id");

        let (ev_st, _, ev_body) = portal
            .post_json(
                "/api/agent/events?principal=owner_one",
                r#"{"event_type":"dq.incident.opened","domain_id":"ig","entity_id":"inc-e2e-1","summary":"Null NAV detected"}"#,
            )
            .await;
        assert_eq!(ev_st, 200, "event dispatch failed: {ev_body}");
        let ev_doc: serde_json::Value = serde_json::from_str(&ev_body).expect("event JSON");
        assert_eq!(ev_doc["report"]["runs_triggered"], 1);

        // 4. Manual Run Now works on the created mandate and /agents SSR renders Mandates & Traces panels
        let (rn_st, _, rn_body) = portal
            .post_json(
                &format!("/api/agent/mandates/{mandate_id}/run?principal=owner_one"),
                "{}",
            )
            .await;
        assert_eq!(rn_st, 200, "run now failed: {rn_body}");

        let (ag_st, _, ag_html) = portal
            .send_http(
                "GET /agents?principal=owner_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(ag_st, 200);
        assert!(ag_html.contains("Envoy AI Agents, 24×7 Mandates &amp; Trace Explorer"));
        assert!(ag_html.contains("envoy-mandates-list"));
        assert!(ag_html.contains("envoy-trace-inspector"));
    }

    fn parse_sse_events(body: &str) -> Vec<(String, serde_json::Value)> {
        body.replace("\r\n", "\n")
            .split("\n\n")
            .filter_map(|frame| {
                let mut event_name = "message".to_owned();
                let mut data_lines: Vec<&str> = Vec::new();
                for line in frame.lines() {
                    if line.is_empty() || line.starts_with(':') {
                        continue;
                    }
                    if let Some(ev) = line.strip_prefix("event:") {
                        event_name = ev.trim().to_owned();
                    } else if let Some(data) = line.strip_prefix("data:") {
                        data_lines.push(data.strip_prefix(' ').unwrap_or(data));
                    }
                }
                if data_lines.is_empty() {
                    return None;
                }
                let raw = data_lines.join("\n");
                let parsed: serde_json::Value =
                    serde_json::from_str(&raw).expect("valid JSON in Copilot SSE event");
                Some((event_name, parsed))
            })
            .collect()
    }

    fn build_copilot_catalog_registry() -> SliceRegistry {
        let manifest_json = r#"{
            "schemaVersion": "1.0",
            "id": "data_catalog",
            "version": "1.0.0",
            "implementation": "rust",
            "service": { "transport": "in-process", "mountPath": "/mfe/data_catalog" },
            "storage": {},
            "messaging": { "kafka": { "produces": [], "consumes": [] } },
            "security": {
                "cedarPolicies": "./policies/data_catalog.cedar",
                "namespace": "data_catalog",
                "agentPolicy": {
                    "allowAutonomous": false,
                    "allowObo": true,
                    "humanApprovalActions": ["Action::Export"]
                }
            },
            "navigation": {
                "topNav": [],
                "sideNav": [],
                "routes": []
            },
            "widgets": [
                {
                    "id": "catalog-explorer",
                    "runtime": "roc-wc",
                    "tag": "portico-catalog-explorer",
                    "entry": "/mfe/data_catalog/static/CatalogExplorer.js",
                    "require": ["Action::TraceLineage", "Action::InspectAsset"],
                    "sizing": { "zoomable": false, "minCols": 6 },
                    "attrs": [],
                    "commands": [],
                    "eventsEmitted": [],
                    "eventsConsumed": []
                }
            ],
            "search": {
                "entityType": "asset",
                "displayName": "Catalog Assets",
                "ingest": {
                    "kafkaTopic": "portico.data_catalog.asset.v1",
                    "snapshotPath": "/snapshot"
                },
                "fields": {},
                "facets": [],
                "acl": { "cedarAction": "Action::SearchCatalog" },
                "deepLink": {
                    "route": "/catalog/:id",
                    "drawerSupported": true
                }
            }
        }"#;
        let manifest =
            portico_core::CapabilityManifest::from_json(manifest_json).expect("valid catalog manifest");
        let cedar = r#"
            @id("data_catalog.owner.all")
            permit (
                principal in Role::"data_owner",
                action in [Action::"TraceLineage", Action::"InspectAsset", Action::"SearchCatalog", Action::"Export"],
                resource == Dataset::"data_catalog"
            );
            @id("data_catalog.agent.all")
            permit (
                principal in Role::"ai_agent",
                action in [Action::"TraceLineage", Action::"InspectAsset", Action::"SearchCatalog", Action::"Export"],
                resource == Dataset::"data_catalog"
            );
        "#;
        let policy_set = portico_core::PolicySet::parse(cedar).expect("valid catalog cedar");
        SliceRegistry {
            slices: vec![crate::registry::LoadedSlice {
                manifest,
                policy_count: policy_set.policies().len(),
                raw_cedar: cedar.to_owned(),
            }],
            evaluator: portico_core::CedarEvaluator::new(
                policy_set,
                portico_core::RoleRegistry::default_portico(),
            ),
        }
    }

    #[tokio::test]
    async fn copilot_chat_stream_and_valkey_history_lifecycle_and_guards() {
        let portal = TestPortal::spawn_with_registry(
            build_copilot_catalog_registry(),
            Arc::new(CopilotCatalogTestExtension),
        );

        // 0. Empty message fails fast with 400 before opening SSE stream.
        let (bad_st, _, bad_body) = portal
            .post_json(
                "/api/copilot/chat/stream?principal=owner_one",
                r#"{"message":"   "}"#,
            )
            .await;
        assert_eq!(bad_st, 400);
        let bad_json: serde_json::Value = serde_json::from_str(&bad_body).expect("bad JSON");
        assert_eq!(bad_json["ok"], false);
        assert_eq!(bad_json["error_code"], "ERR_EMPTY_MESSAGE");

        // 1. Streaming SSE endpoint emits session, plan, tool_start, tool_result, token, done.
        let (st1, head1, body1) = portal
            .post_json(
                "/api/copilot/chat/stream?principal=owner_one&tenant=production",
                r#"{"message":"Trace downstream lineage for analytics.orders column customer_email and inspect CLS masking","active_path":"/workspace"}"#,
            )
            .await;
        assert_eq!(st1, 200, "stream failed: {body1}");
        assert!(
            extract_header(&head1, "content-type")
                .is_some_and(|ct| ct.contains("text/event-stream")),
            "expected text/event-stream, got headers: {head1}"
        );

        let events = parse_sse_events(&body1);
        let event_names: Vec<&str> = events.iter().map(|(n, _)| n.as_str()).collect();
        for required in ["session", "plan", "tool_start", "tool_result", "token", "done"] {
            assert!(
                event_names.contains(&required),
                "missing SSE event '{required}' in {event_names:?}"
            );
        }

        let session_ev = events
            .iter()
            .find(|(n, _)| n == "session")
            .map(|(_, v)| v)
            .expect("session event");
        assert_eq!(session_ev["principal"], "owner_one");
        assert_eq!(session_ev["tenant_id"], "production");
        assert_eq!(session_ev["route"], "/workspace");
        assert_eq!(session_ev["history_count"], 0);

        let plan_ev = events
            .iter()
            .find(|(n, _)| n == "plan")
            .map(|(_, v)| v)
            .expect("plan event");
        assert_eq!(
            plan_ev["planned_tools"],
            serde_json::json!(["data_catalog.trace_lineage", "data_catalog.inspect_asset"])
        );

        let tool_results: Vec<&serde_json::Value> = events
            .iter()
            .filter(|(n, _)| n == "tool_result")
            .map(|(_, v)| v)
            .collect();
        assert_eq!(tool_results.len(), 2);
        assert_eq!(tool_results[0]["decision"], "allow");
        assert_eq!(tool_results[0]["hitl_required"], false);
        assert!(tool_results[0]["audit_sequence"].as_u64().unwrap_or(0) > 0);

        let streamed_answer: String = events
            .iter()
            .filter(|(n, _)| n == "token")
            .filter_map(|(_, v)| v["delta"].as_str())
            .collect();
        let done_ev = events
            .iter()
            .find(|(n, _)| n == "done")
            .map(|(_, v)| v)
            .expect("done event");
        assert_eq!(done_ev["ok"], true);
        assert_eq!(done_ev["answer"], streamed_answer);
        assert_eq!(done_ev["history_count"], 2);
        assert!(done_ev["links"].as_array().is_some_and(|l| !l.is_empty()));

        // 2. GET /api/copilot/history returns persisted turns isolated per principal & tenant.
        let (hist_status, _, hist_body) = portal
            .send_http(
                "GET /api/copilot/history?principal=owner_one&tenant=production HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(hist_status, 200);
        let hist_json: serde_json::Value = serde_json::from_str(&hist_body).expect("history JSON");
        assert_eq!(hist_json["ok"], true);
        assert_eq!(hist_json["principal"], "owner_one");
        assert_eq!(hist_json["tenant_id"], "production");
        let turns = hist_json["turns"].as_array().expect("turns array");
        assert_eq!(turns.len(), 2);
        assert_eq!(turns[0]["role"], "user");
        assert_eq!(turns[1]["role"], "assistant");
        assert_eq!(turns[1]["steps"].as_array().map(Vec::len), Some(2));

        // Different tenant is strictly isolated.
        let (sandbox_status, _, sandbox_body) = portal
            .send_http(
                "GET /api/copilot/history?principal=owner_one&tenant=sandbox HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(sandbox_status, 200);
        let sandbox_json: serde_json::Value =
            serde_json::from_str(&sandbox_body).expect("sandbox history JSON");
        assert_eq!(sandbox_json["turns"].as_array().map(Vec::len), Some(0));

        // Different principal is strictly isolated.
        let (agent_status, _, agent_body) = portal
            .send_http(
                "GET /api/copilot/history?principal=copilot_obo&tenant=production HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(agent_status, 200);
        let agent_json: serde_json::Value =
            serde_json::from_str(&agent_body).expect("copilot_obo history JSON");
        assert_eq!(agent_json["turns"].as_array().map(Vec::len), Some(0));

        // 3. Follow-up turn resolves last mentioned asset from Valkey history ("export it").
        let (fu_st, _, fu_body) = portal
            .post_json(
                "/api/copilot/chat/stream?principal=owner_one&tenant=production",
                r#"{"message":"export it","active_path":"/workspace"}"#,
            )
            .await;
        assert_eq!(fu_st, 200);
        let fu_events = parse_sse_events(&fu_body);
        let fu_done = fu_events
            .iter()
            .find(|(n, _)| n == "done")
            .map(|(_, v)| v)
            .expect("follow-up done event");
        assert_eq!(fu_done["steps"][0]["tool"], "data_catalog.export");
        assert_eq!(fu_done["steps"][0]["arguments"]["asset_id"], "analytics.orders");
        assert_eq!(fu_done["steps"][0]["status"], "hitl_required");
        assert_eq!(fu_done["hitl_pending"]["tool"], "data_catalog.export");
        assert_eq!(fu_done["history_count"], 4);

        // 4. Read-only impersonation guard blocks DELETE /api/copilot/history with 403 ERR_IMPERSONATION_READ_ONLY.
        let (imp_st, imp_head, _) = portal
            .post_json(
                "/api/auth/impersonate?principal=governor_one",
                r#"{"target":"owner_one"}"#,
            )
            .await;
        assert_eq!(imp_st, 200);
        let imp_cookie = imp_head
            .lines()
            .filter_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("set-cookie")
                    .then(|| v.trim())
            })
            .find(|v| v.starts_with("portico_session="))
            .and_then(|v| v.split(';').next())
            .expect("impersonation portico_session cookie");

        let del_imp_req = format!(
            "DELETE /api/copilot/history?principal=owner_one&tenant=production HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nCookie: {imp_cookie}\r\nConnection: close\r\n\r\n"
        );
        let (del_imp_st, _, del_imp_body) = portal.send_http(&del_imp_req).await;
        assert_eq!(del_imp_st, 403);
        let del_imp_json: serde_json::Value =
            serde_json::from_str(&del_imp_body).expect("impersonation blocked JSON");
        assert_eq!(del_imp_json["error_code"], "ERR_IMPERSONATION_READ_ONLY");

        // 5. Normal DELETE /api/copilot/history clears history cleanly.
        let (del_st, _, del_body) = portal
            .send_http(
                "DELETE /api/copilot/history?principal=owner_one&tenant=production HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(del_st, 200);
        let del_json: serde_json::Value = serde_json::from_str(&del_body).expect("delete JSON");
        assert_eq!(del_json["ok"], true);
        assert_eq!(del_json["cleared"], true);

        let (after_st, _, after_body) = portal
            .send_http(
                "GET /api/copilot/history?principal=owner_one&tenant=production HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(after_st, 200);
        let after_json: serde_json::Value =
            serde_json::from_str(&after_body).expect("after clear JSON");
        assert_eq!(after_json["turns"].as_array().map(Vec::len), Some(0));

        // 6. Revoked OBO delegation fails closed with 403 ERR_OBO_REVOKED on /api/copilot/chat/stream.
        let (rev_st, _, _) = portal
            .post_json(
                "/api/revocations/del-test-copilot-01?principal=governor_one",
                "{}",
            )
            .await;
        assert_eq!(rev_st, 200);

        let (blk_st, _, blk_body) = portal
            .post_json(
                "/api/copilot/chat/stream?principal=copilot_obo",
                r#"{"message":"Trace lineage for analytics.orders"}"#,
            )
            .await;
        assert_eq!(blk_st, 403);
        let blk_json: serde_json::Value =
            serde_json::from_str(&blk_body).expect("revoked stream JSON");
        assert_eq!(blk_json["ok"], false);
        assert_eq!(blk_json["error_code"], "ERR_OBO_REVOKED");
        assert!(blk_json["audit_sequence"].as_u64().unwrap_or(0) > 0);
    }

    struct ContractGovernanceTestExtension;

    impl crate::extension::PortalExtension for ContractGovernanceTestExtension {
        fn dev_principals(&self) -> Vec<crate::principal::DevPrincipalSpec> {
            use portico_core::{DomainScope, Principal, RoleName, UserId, VisualAccent};

            use crate::principal::{DevPrincipalSpec, ResolvedPrincipal};

            let mut principals = PersonaWorkflowTestExtension.dev_principals();
            principals.push(DevPrincipalSpec {
                slug: "governor_two".to_owned(),
                label: "Governor Two".to_owned(),
                resolved: ResolvedPrincipal {
                    principal_slug: "governor_two".to_owned(),
                    display_name: "Governor Two".to_owned(),
                    initials: "GMT".to_owned(),
                    role_badge: "enterprise_data_governor".to_owned(),
                    principal: Principal::Human(UserId::parse("governor_two").expect("valid")),
                    subject_roles: vec![
                        RoleName::parse("enterprise_data_governor").expect("valid"),
                    ],
                    agent_roles: Vec::new(),
                    visual_accent: VisualAccent::Provider,
                    auth_source: "dev-switcher",
                    impersonator: None,
                    read_only: false,
                    tenant_id: "production".to_owned(),
                    scope: DomainScope::Enterprise,
                },
                impersonatable: false,
            });
            principals
        }

        fn dispatch_mcp_tool(
            &self,
            _state: &crate::handlers::PortalState,
            _resolved: &crate::principal::ResolvedPrincipal,
            tool_name: &str,
            args: &serde_json::Value,
        ) -> Result<serde_json::Value, crate::extension::McpDispatchError> {
            let asset_id = args
                .get("asset_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("analytics.orders");
            let contract_id = args
                .get("contract_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("urn:datacontract:orders:v1");
            match tool_name {
                "data_catalog.check_contract_drift" => Ok(serde_json::json!({
                    "contractId": contract_id,
                    "datasetId": asset_id,
                    "sliceId": "data_catalog",
                    "criticalCount": 2,
                    "warningCount": 0,
                    "hasCriticalDrift": true,
                    "synthesizedCedarDraft": "@id(\"data_catalog.cls.mask_email\")\nforbid(principal in Role::\"data_consumer\", action == Action::\"QueryPaged\", resource == Dataset::\"analytics.orders\") when { resource.column == \"customer_email\" };",
                })),
                "data_catalog.inspect_contract" => Ok(serde_json::json!({
                    "contractId": contract_id,
                    "datasetId": asset_id,
                    "version": "1.2.0",
                    "status": "active",
                    "column_count": 6,
                    "cde_count": 2,
                    "sla_count": 1,
                })),
                "data_catalog.diff_contract" => Ok(serde_json::json!({
                    "contractId": contract_id,
                    "datasetId": asset_id,
                    "fromVersion": "1.1.0",
                    "toVersion": "1.2.0",
                    "breakingCount": 1,
                    "nonBreakingCount": 2,
                })),
                _ => Ok(serde_json::json!({ "tool": tool_name, "arguments": args })),
            }
        }
    }

    fn build_contract_governance_registry() -> SliceRegistry {
        let manifest_json = r#"{
            "schemaVersion": "1.0",
            "id": "data_catalog",
            "version": "1.0.0",
            "implementation": "rust",
            "service": { "transport": "in-process", "mountPath": "/mfe/data_catalog" },
            "storage": {},
            "messaging": { "kafka": { "produces": [], "consumes": [] } },
            "security": {
                "cedarPolicies": "./policies/data_catalog.cedar",
                "namespace": "data_catalog",
                "agentPolicy": {
                    "allowAutonomous": false,
                    "allowObo": true,
                    "humanApprovalActions": []
                }
            },
            "navigation": { "topNav": [], "sideNav": [], "routes": [] },
            "widgets": [
                {
                    "id": "catalog-contracts",
                    "runtime": "roc-wc",
                    "tag": "portico-catalog-contracts",
                    "entry": "/mfe/data_catalog/static/CatalogContracts.js",
                    "require": [
                        "Action::CheckContractDrift",
                        "Action::InspectContract",
                        "Action::DiffContract"
                    ],
                    "sizing": { "zoomable": false, "minCols": 6 },
                    "attrs": [],
                    "commands": [],
                    "eventsEmitted": [],
                    "eventsConsumed": []
                }
            ]
        }"#;
        let manifest = portico_core::CapabilityManifest::from_json(manifest_json)
            .expect("valid contract governance manifest");
        let cedar = r#"
            @id("data_catalog.governor.audit")
            permit (
                principal in Role::"data_governor",
                action == Action::"ViewAudit",
                resource == Dataset::"portico.audit"
            );
            @id("data_catalog.owner.contracts")
            permit (
                principal in Role::"data_owner",
                action in [Action::"CheckContractDrift", Action::"InspectContract", Action::"DiffContract", Action::"QueryPaged"],
                resource == Dataset::"data_catalog"
            );
            @id("data_catalog.governor.contracts")
            permit (
                principal in Role::"data_governor",
                action in [Action::"CheckContractDrift", Action::"InspectContract", Action::"DiffContract", Action::"QueryPaged"],
                resource == Dataset::"data_catalog"
            );
        "#;
        let policy_set = portico_core::PolicySet::parse(cedar).expect("valid cedar");
        SliceRegistry {
            slices: vec![crate::registry::LoadedSlice {
                manifest,
                policy_count: policy_set.policies().len(),
                raw_cedar: cedar.to_owned(),
            }],
            evaluator: portico_core::CedarEvaluator::new(
                policy_set,
                portico_core::RoleRegistry::default_portico(),
            ),
        }
    }

    #[tokio::test]
    async fn staged_policy_draft_lifecycle_auto_hydrates_playground_and_clears_on_promotion() {
        let portal = TestPortal::spawn_with_registry(
            build_contract_governance_registry(),
            Arc::new(ContractGovernanceTestExtension),
        );

        let staged_cedar = "@id(\"data_catalog.cls.protect_cde\")\npermit (\n    principal in Role::\"data_governor\",\n    action == Action::\"ViewAudit\",\n    resource == Dataset::\"portico.audit\"\n) when {\n    resource.namespace == \"data_catalog\"\n};\n";
        let put_payload = serde_json::json!({
            "slice_id": "data_catalog",
            "contract_id": "urn:datacontract:orders:v1",
            "contract_version": "1.2.0",
            "dataset_id": "analytics.orders",
            "draft_cedar": staged_cedar,
            "critical_findings": 2,
            "summary": "Mask 2 unprotected Confidential CDE columns per ODCS v3.1 contract"
        })
        .to_string();

        // 1. PUT /api/policies/draft stages the draft in Valkey.
        let (put_st, _, put_body) = portal
            .put_json("/api/policies/draft?principal=governor_one", &put_payload)
            .await;
        assert_eq!(put_st, 200, "PUT draft failed: {put_body}");
        let put_json: serde_json::Value = serde_json::from_str(&put_body).expect("put JSON");
        assert_eq!(put_json["ok"], true);
        assert_eq!(put_json["draft"]["slice_id"], "data_catalog");
        assert_eq!(put_json["draft"]["contract_id"], "urn:datacontract:orders:v1");
        assert_eq!(put_json["draft"]["critical_findings"], 2);

        // 2. GET /api/policies/draft?slice=data_catalog returns the single draft.
        let (get_st, _, get_body) = portal
            .send_http(
                "GET /api/policies/draft?principal=governor_one&slice=data_catalog HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(get_st, 200);
        let get_json: serde_json::Value = serde_json::from_str(&get_body).expect("get JSON");
        assert_eq!(get_json["ok"], true);
        assert_eq!(get_json["draft"]["draft_cedar"], staged_cedar);

        // 3. GET /api/policies/draft (omitting slice) returns drafts list.
        let (list_st, _, list_body) = portal
            .send_http(
                "GET /api/policies/draft?principal=governor_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(list_st, 200);
        let list_json: serde_json::Value = serde_json::from_str(&list_body).expect("list JSON");
        assert_eq!(list_json["ok"], true);
        assert_eq!(list_json["drafts"].as_array().map(Vec::len), Some(1));

        // 4. GET /policies?principal=governor_one&draft_slice=data_catalog auto-hydrates banner & textarea.
        let (pg_st, _, pg_html) = portal
            .send_http(
                "GET /policies?principal=governor_one&draft_slice=data_catalog HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(pg_st, 200);
        assert!(pg_html.contains(r#"data-staged-policy-draft="true""#));
        assert!(pg_html.contains("STAGED CONTRACT DRIFT DRAFT"));
        assert!(pg_html.contains("urn:datacontract:orders:v1"));
        assert!(pg_html.contains("v1.2.0"));
        assert!(pg_html.contains("analytics.orders"));
        assert!(pg_html.contains("2 critical findings"));
        assert!(pg_html.contains("data_catalog.cls.protect_cde"));
        assert!(!pg_html.contains("onclick="));
        assert!(!pg_html.contains("onerror="));

        // 5. Promoting a SoD policy proposal for `data_catalog` automatically clears the staged draft.
        let prop_payload = serde_json::json!({
            "slice_id": "data_catalog",
            "draft_cedar": staged_cedar,
            "summary": "Promote remediated contract CLS rule"
        })
        .to_string();
        let (cr_st, _, cr_body) = portal
            .post_json("/api/policies/proposals?principal=governor_one", &prop_payload)
            .await;
        assert_eq!(cr_st, 200, "create proposal failed: {cr_body}");
        let cr_json: serde_json::Value = serde_json::from_str(&cr_body).expect("create JSON");
        let prop_id = cr_json["proposal"]["id"].as_str().expect("proposal id");

        let (app_st, _, app_body) = portal
            .post_json(
                &format!("/api/policies/proposals/{prop_id}/approve?principal=governor_two"),
                "{}",
            )
            .await;
        assert_eq!(app_st, 200, "approve proposal failed: {app_body}");

        assert!(
            portal
                .state
                .load_policy_draft("production", "data_catalog")
                .is_none(),
            "staged draft must be cleared automatically upon policy promotion"
        );
    }

    #[tokio::test]
    async fn policy_draft_delete_clears_draft_and_enforces_read_only_impersonation_guard() {
        let portal = TestPortal::spawn_with_registry(
            build_contract_governance_registry(),
            Arc::new(ContractGovernanceTestExtension),
        );

        let put_payload = serde_json::json!({
            "slice_id": "data_catalog",
            "contract_id": "urn:datacontract:orders:v1",
            "contract_version": "1.0.0",
            "dataset_id": "analytics.orders",
            "draft_cedar": "@id(\"data_catalog.tmp\")\npermit(principal, action, resource) when { resource.namespace == \"data_catalog\" };\n",
            "critical_findings": 1,
            "summary": "Temporary drift draft"
        })
        .to_string();
        let (put_st, _, _) = portal
            .put_json("/api/policies/draft?principal=governor_one", &put_payload)
            .await;
        assert_eq!(put_st, 200);

        // Start read-only View As impersonation session.
        let (imp_st, imp_head, _) = portal
            .post_json(
                "/api/auth/impersonate?principal=governor_one",
                r#"{"target":"owner_one"}"#,
            )
            .await;
        assert_eq!(imp_st, 200);
        let imp_cookie = imp_head
            .lines()
            .filter_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("set-cookie")
                    .then(|| v.trim())
            })
            .find(|v| v.starts_with("portico_session="))
            .and_then(|v| v.split(';').next())
            .expect("impersonation portico_session cookie");

        // Impersonating caller is blocked with 403 ERR_IMPERSONATION_READ_ONLY on DELETE & PUT.
        let del_imp_req = format!(
            "DELETE /api/policies/draft?slice=data_catalog&principal=owner_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nCookie: {imp_cookie}\r\nConnection: close\r\n\r\n"
        );
        let (del_imp_st, _, del_imp_body) = portal.send_http(&del_imp_req).await;
        assert_eq!(del_imp_st, 403);
        let del_imp_json: serde_json::Value =
            serde_json::from_str(&del_imp_body).expect("impersonation blocked JSON");
        assert_eq!(del_imp_json["error_code"], "ERR_IMPERSONATION_READ_ONLY");

        let put_imp_req = format!(
            "PUT /api/policies/draft?principal=owner_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nCookie: {imp_cookie}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{put_payload}",
            put_payload.len()
        );
        let (put_imp_st, _, put_imp_body) = portal.send_http(&put_imp_req).await;
        assert_eq!(put_imp_st, 403);
        let put_imp_json: serde_json::Value =
            serde_json::from_str(&put_imp_body).expect("put impersonation blocked JSON");
        assert_eq!(put_imp_json["error_code"], "ERR_IMPERSONATION_READ_ONLY");

        // Normal DELETE /api/policies/draft?slice=data_catalog clears the draft cleanly.
        let (del_st, _, del_body) = portal
            .send_http(
                "DELETE /api/policies/draft?slice=data_catalog&principal=governor_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(del_st, 200);
        let del_json: serde_json::Value = serde_json::from_str(&del_body).expect("del JSON");
        assert_eq!(del_json["ok"], true);
        assert_eq!(del_json["cleared"], true);

        let (get_after_st, _, get_after_body) = portal
            .send_http(
                "GET /api/policies/draft?slice=data_catalog&principal=governor_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(get_after_st, 200);
        let get_after_json: serde_json::Value =
            serde_json::from_str(&get_after_body).expect("after clear JSON");
        assert!(get_after_json["draft"].is_null());
    }

    #[tokio::test]
    async fn copilot_deterministic_planner_routes_contract_drift_and_inspect_tools() {
        let portal = TestPortal::spawn_with_registry(
            build_contract_governance_registry(),
            Arc::new(ContractGovernanceTestExtension),
        );

        // 1. "Check ODCS contract drift" -> data_catalog.check_contract_drift + /policies?draft_slice= link
        let (drift_st, _, drift_body) = portal
            .post_json(
                "/api/copilot/chat/stream?principal=owner_one",
                r#"{"message":"Check ODCS contract drift for analytics.orders","active_path":"/workspace"}"#,
            )
            .await;
        assert_eq!(drift_st, 200, "drift stream failed: {drift_body}");
        let drift_events = parse_sse_events(&drift_body);
        let drift_plan = drift_events
            .iter()
            .find(|(n, _)| n == "plan")
            .map(|(_, v)| v)
            .expect("plan event");
        assert_eq!(
            drift_plan["planned_tools"],
            serde_json::json!(["data_catalog.check_contract_drift"])
        );
        let drift_done = drift_events
            .iter()
            .find(|(n, _)| n == "done")
            .map(|(_, v)| v)
            .expect("done event");
        assert_eq!(drift_done["ok"], true);
        assert!(
            drift_done["answer"]
                .as_str()
                .is_some_and(|a| a.contains("2 critical finding(s)"))
        );
        let drift_links = drift_done["links"].as_array().expect("links array");
        assert!(
            drift_links.iter().any(|l| {
                l["href"]
                    .as_str()
                    .is_some_and(|h| h.starts_with("/policies?draft_slice=data_catalog"))
            }),
            "expected /policies?draft_slice= link, got {drift_links:?}"
        );
        assert!(
            drift_links
                .iter()
                .any(|l| l["href"] == "/catalog/analytics.orders?tab=contract"),
            "expected /catalog/analytics.orders?tab=contract link, got {drift_links:?}"
        );

        // 2. "Inspect ODCS contract" -> data_catalog.inspect_contract + /catalog/{asset}?tab=contract link
        let (insp_st, _, insp_body) = portal
            .post_json(
                "/api/copilot/chat?principal=owner_one",
                r#"{"message":"Inspect ODCS contract for analytics.orders","active_path":"/workspace"}"#,
            )
            .await;
        assert_eq!(insp_st, 200, "inspect contract failed: {insp_body}");
        let insp_json: serde_json::Value = serde_json::from_str(&insp_body).expect("inspect JSON");
        assert_eq!(insp_json["steps"][0]["tool"], "data_catalog.inspect_contract");
        assert!(
            insp_json["answer"]
                .as_str()
                .is_some_and(|a| a.contains("v1.2.0") && a.contains("2 CDE(s)"))
        );
        assert!(
            insp_json["links"]
                .as_array()
                .is_some_and(|ls| ls.iter().any(|l| l["href"] == "/catalog/analytics.orders?tab=contract"))
        );

        // 3. "Diff ODCS contract" -> data_catalog.diff_contract
        let (diff_st, _, diff_body) = portal
            .post_json(
                "/api/copilot/chat?principal=owner_one",
                r#"{"message":"Diff ODCS contract for analytics.orders","active_path":"/workspace"}"#,
            )
            .await;
        assert_eq!(diff_st, 200, "diff contract failed: {diff_body}");
        let diff_json: serde_json::Value = serde_json::from_str(&diff_body).expect("diff JSON");
        assert_eq!(diff_json["steps"][0]["tool"], "data_catalog.diff_contract");
        assert!(
            diff_json["answer"]
                .as_str()
                .is_some_and(|a| a.contains("1 breaking") && a.contains("2 non-breaking"))
        );
    }

    #[tokio::test]
    async fn push_notification_persists_to_valkey_enforces_role_filtering_and_emits_sse() {
        use crate::handlers::{PortalNotification, PortalSseEvent};

        let portal = TestPortal::spawn_with(Arc::new(PersonaWorkflowTestExtension));
        let mut sse_rx = portal.state.subscribe_sse();

        // 1. Push a governor-targeted critical drift alert and a tenant-wide marketplace alert.
        portal.state.push_notification(
            "production",
            PortalNotification {
                id: "notif-drift-1".to_owned(),
                severity: "critical".to_owned(),
                category: "contract_drift".to_owned(),
                title: "Contract Drift Blocked".to_owned(),
                message: "2 unprotected CDE columns detected in analytics.orders".to_owned(),
                link: "/policies?draft_slice=data_catalog".to_owned(),
                target_roles: vec!["data_governor".to_owned()],
                created_at_unix: 1_700_000_100,
            },
        );
        portal.state.push_notification(
            "production",
            PortalNotification {
                id: "notif-market-1".to_owned(),
                severity: "success".to_owned(),
                category: "marketplace_subscription".to_owned(),
                title: "Product Published".to_owned(),
                message: "Orders Gold v1.2.0 is now live in the Data Marketplace".to_owned(),
                link: "/marketplace/prod-orders-gold".to_owned(),
                target_roles: Vec::new(),
                created_at_unix: 1_700_000_200,
            },
        );

        // 2. Verify SSE channel emitted both PortalSseEvent::NotificationPushed frames in order.
        let ev1 = sse_rx.try_recv().expect("first NotificationPushed SSE event");
        match ev1 {
            PortalSseEvent::NotificationPushed {
                id,
                severity,
                category,
                title,
                message,
                link,
            } => {
                assert_eq!(id, "notif-drift-1");
                assert_eq!(severity, "critical");
                assert_eq!(category, "contract_drift");
                assert_eq!(title, "Contract Drift Blocked");
                assert!(message.contains("2 unprotected CDE"));
                assert_eq!(link, "/policies?draft_slice=data_catalog");
            }
            other => panic!("expected NotificationPushed, got {other:?}"),
        }
        let ev2 = sse_rx.try_recv().expect("second NotificationPushed SSE event");
        assert!(matches!(
            ev2,
            PortalSseEvent::NotificationPushed { ref id, .. } if id == "notif-market-1"
        ));

        // 3. Verify persistence in Valkey under `portico:kernel:notifications:production`.
        let raw_valkey = portal
            .state
            .valkey_backend()
            .get("portico:kernel:notifications:production")
            .expect("valkey get")
            .expect("notifications key persisted");
        assert!(raw_valkey.contains("notif-drift-1"));
        assert!(raw_valkey.contains("notif-market-1"));

        // 4. Verify direct `list_pushed_notifications` enforces `target_roles` filtering.
        let consumer_list = portal
            .state
            .list_pushed_notifications("production", &["data_consumer".to_owned()]);
        assert_eq!(consumer_list.len(), 1);
        assert_eq!(consumer_list[0].id, "notif-market-1");

        let owner_list = portal
            .state
            .list_pushed_notifications("production", &["data_owner".to_owned()]);
        assert_eq!(owner_list.len(), 2);

        // 5. Verify GET /api/notifications filters by caller role and sorts newest first.
        let (cons_st, _, cons_body) = portal
            .send_http(
                "GET /api/notifications?principal=consumer_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(cons_st, 200);
        let cons_json: serde_json::Value = serde_json::from_str(&cons_body).expect("consumer JSON");
        let cons_notifs = cons_json["notifications"].as_array().expect("notifications array");
        assert!(
            cons_notifs.iter().any(|n| n["id"] == "notif-market-1"
                && n["route"] == "/marketplace/prod-orders-gold"
                && n["body"] == "Orders Gold v1.2.0 is now live in the Data Marketplace"),
            "consumer should see tenant-wide pushed notification: {cons_notifs:?}"
        );
        assert!(
            !cons_notifs.iter().any(|n| n["id"] == "notif-drift-1"),
            "consumer must not see governor-targeted notification: {cons_notifs:?}"
        );

        let (gov_st, _, gov_body) = portal
            .send_http(
                "GET /api/notifications?principal=governor_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(gov_st, 200);
        let gov_json: serde_json::Value = serde_json::from_str(&gov_body).expect("governor JSON");
        let gov_notifs = gov_json["notifications"].as_array().expect("notifications array");
        let market_idx = gov_notifs
            .iter()
            .position(|n| n["id"] == "notif-market-1")
            .expect("market notification for governor");
        let drift_idx = gov_notifs
            .iter()
            .position(|n| n["id"] == "notif-drift-1")
            .expect("drift notification for governor");
        assert!(
            market_idx < drift_idx,
            "newest pushed notification (ts=200) must sort before older one (ts=100)"
        );

        // 6. Verify deduplication by `id` and 40-item cap in Valkey.
        for idx in 0..45u64 {
            portal.state.push_notification(
                "production",
                PortalNotification {
                    id: format!("notif-cap-{idx}"),
                    severity: "info".to_owned(),
                    category: "lifecycle".to_owned(),
                    title: format!("Lifecycle #{idx}"),
                    message: "State transition recorded".to_owned(),
                    link: "/marketplace".to_owned(),
                    target_roles: Vec::new(),
                    created_at_unix: 1_700_001_000 + idx,
                },
            );
        }
        let capped = portal
            .state
            .list_pushed_notifications("production", &["data_governor".to_owned()]);
        assert_eq!(capped.len(), 40);
        assert_eq!(capped[0].id, "notif-cap-44");
    }

    struct MarketplaceCopilotTestExtension;

    impl crate::extension::PortalExtension for MarketplaceCopilotTestExtension {
        fn dev_principals(&self) -> Vec<crate::principal::DevPrincipalSpec> {
            PersonaWorkflowTestExtension.dev_principals()
        }

        fn dispatch_mcp_tool(
            &self,
            _state: &crate::handlers::PortalState,
            _resolved: &crate::principal::ResolvedPrincipal,
            tool_name: &str,
            args: &serde_json::Value,
        ) -> Result<serde_json::Value, crate::extension::McpDispatchError> {
            let product_id = args
                .get("product_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("prod-orders-gold");
            match tool_name {
                "data_marketplace.browse_products" => Ok(serde_json::json!({
                    "total": 2,
                    "products": [
                        {
                            "product_id": "prod-orders-gold",
                            "name": "Orders Gold",
                            "version": "1.2.0",
                            "status": "active"
                        },
                        {
                            "product_id": "prod-metrics-v2",
                            "name": "Metrics V2",
                            "version": "2.0.0",
                            "status": "active"
                        }
                    ]
                })),
                "data_marketplace.inspect_product" => Ok(serde_json::json!({
                    "product_id": product_id,
                    "name": "Orders Gold",
                    "version": "1.2.0",
                    "status": "active",
                    "output_ports": ["sql", "arrow"],
                    "subscriber_count": 5
                })),
                "data_marketplace.request_subscription" => Ok(serde_json::json!({
                    "product_id": product_id,
                    "subscription_id": "sub-2048",
                    "status": "pending_approval"
                })),
                _ => Ok(serde_json::json!({ "tool": tool_name, "arguments": args })),
            }
        }
    }

    fn build_marketplace_registry() -> SliceRegistry {
        let manifest_json = r#"{
            "schemaVersion": "1.0",
            "id": "data_marketplace",
            "version": "1.0.0",
            "implementation": "rust",
            "service": { "transport": "in-process", "mountPath": "/mfe/data_marketplace" },
            "storage": {},
            "messaging": { "kafka": { "produces": [], "consumes": [] } },
            "security": {
                "cedarPolicies": "./policies/data_marketplace.cedar",
                "namespace": "data_marketplace",
                "agentPolicy": {
                    "allowAutonomous": false,
                    "allowObo": true,
                    "humanApprovalActions": ["Action::RequestSubscription"]
                }
            },
            "navigation": { "topNav": [], "sideNav": [], "routes": [] },
            "widgets": [
                {
                    "id": "marketplace-storefront",
                    "runtime": "roc-wc",
                    "tag": "portico-marketplace-storefront",
                    "entry": "/mfe/data_marketplace/static/MarketplaceStorefront.js",
                    "require": [
                        "Action::BrowseProducts",
                        "Action::InspectProduct",
                        "Action::RequestSubscription"
                    ],
                    "sizing": { "zoomable": false, "minCols": 6 },
                    "attrs": [],
                    "commands": [],
                    "eventsEmitted": [],
                    "eventsConsumed": []
                }
            ]
        }"#;
        let manifest = portico_core::CapabilityManifest::from_json(manifest_json)
            .expect("valid marketplace manifest");
        let cedar = r#"
            @id("data_marketplace.consumer.access")
            permit (
                principal in Role::"data_consumer",
                action in [Action::"BrowseProducts", Action::"InspectProduct", Action::"RequestSubscription"],
                resource == Dataset::"data_marketplace"
            );
            @id("data_marketplace.owner.access")
            permit (
                principal in Role::"data_owner",
                action in [Action::"BrowseProducts", Action::"InspectProduct", Action::"RequestSubscription"],
                resource == Dataset::"data_marketplace"
            );
        "#;
        let policy_set = portico_core::PolicySet::parse(cedar).expect("valid cedar");
        SliceRegistry {
            slices: vec![crate::registry::LoadedSlice {
                manifest,
                policy_count: policy_set.policies().len(),
                raw_cedar: cedar.to_owned(),
            }],
            evaluator: portico_core::CedarEvaluator::new(
                policy_set,
                portico_core::RoleRegistry::default_portico(),
            ),
        }
    }

    #[tokio::test]
    async fn copilot_deterministic_planner_routes_marketplace_browse_inspect_and_subscribe_hitl() {
        let portal = TestPortal::spawn_with_registry(
            build_marketplace_registry(),
            Arc::new(MarketplaceCopilotTestExtension),
        );

        // 1. "Browse data marketplace products" -> data_marketplace.browse_products + /marketplace links
        let (browse_st, _, browse_body) = portal
            .post_json(
                "/api/copilot/chat?principal=consumer_one",
                r#"{"message":"Browse data marketplace products","active_path":"/workspace"}"#,
            )
            .await;
        assert_eq!(browse_st, 200, "browse marketplace failed: {browse_body}");
        let browse_json: serde_json::Value =
            serde_json::from_str(&browse_body).expect("browse JSON");
        assert_eq!(browse_json["ok"], true);
        assert_eq!(
            browse_json["steps"][0]["tool"],
            "data_marketplace.browse_products"
        );
        assert_eq!(browse_json["steps"][0]["status"], "allow");
        assert!(
            browse_json["answer"]
                .as_str()
                .is_some_and(|a| a.contains("Found 2 data product(s)") && a.contains("Orders Gold"))
        );
        let browse_links = browse_json["links"].as_array().expect("links array");
        assert!(browse_links.iter().any(|l| l["href"] == "/marketplace"));
        assert!(
            browse_links
                .iter()
                .any(|l| l["href"] == "/marketplace/prod-orders-gold")
        );

        // 2. Specific product inspect -> data_marketplace.inspect_product
        let (insp_st, _, insp_body) = portal
            .post_json(
                "/api/copilot/chat?principal=consumer_one",
                r#"{"message":"Inspect data product prod-orders-gold","active_path":"/workspace"}"#,
            )
            .await;
        assert_eq!(insp_st, 200, "inspect product failed: {insp_body}");
        let insp_json: serde_json::Value =
            serde_json::from_str(&insp_body).expect("inspect JSON");
        assert_eq!(
            insp_json["steps"][0]["tool"],
            "data_marketplace.inspect_product"
        );
        assert_eq!(insp_json["steps"][0]["arguments"]["product_id"], "prod-orders-gold");
        assert!(
            insp_json["answer"]
                .as_str()
                .is_some_and(|a| a.contains("Orders Gold") && a.contains("2 output port(s)"))
        );

        // 3. Subscribe without HITL approval -> pauses with hitl_required + hitl_pending
        let (sub_st, _, sub_body) = portal
            .post_json(
                "/api/copilot/chat?principal=consumer_one",
                r#"{"message":"Subscribe to data product prod-orders-gold","active_path":"/marketplace"}"#,
            )
            .await;
        assert_eq!(sub_st, 200, "subscribe hitl check failed: {sub_body}");
        let sub_json: serde_json::Value = serde_json::from_str(&sub_body).expect("sub JSON");
        assert_eq!(
            sub_json["steps"][0]["tool"],
            "data_marketplace.request_subscription"
        );
        assert_eq!(sub_json["steps"][0]["status"], "hitl_required");
        assert_eq!(
            sub_json["hitl_pending"]["tool"],
            "data_marketplace.request_subscription"
        );

        // 4. Subscribe with HITL confirmation -> executes cleanly and emits /marketplace/{id} link
        let (conf_st, _, conf_body) = portal
            .post_json(
                "/api/copilot/chat?principal=consumer_one",
                r#"{"message":"Subscribe to data product prod-orders-gold","active_path":"/marketplace","hitl_confirmed":true,"approved_tool":"data_marketplace.request_subscription","approved_args":{"product_id":"prod-orders-gold"}}"#,
            )
            .await;
        assert_eq!(conf_st, 200, "subscribe confirmed failed: {conf_body}");
        let conf_json: serde_json::Value = serde_json::from_str(&conf_body).expect("conf JSON");
        assert_eq!(conf_json["steps"][0]["status"], "allow");
        assert!(
            conf_json["answer"]
                .as_str()
                .is_some_and(|a| a.contains("prod-orders-gold") && a.contains("sub-2048"))
        );
        assert!(
            conf_json["links"]
                .as_array()
                .is_some_and(|ls| ls.iter().any(|l| l["href"] == "/marketplace/prod-orders-gold"))
        );
    }

    struct GovernanceMetricsTestExtension;

    impl crate::extension::PortalExtension for GovernanceMetricsTestExtension {
        fn dev_principals(&self) -> Vec<crate::principal::DevPrincipalSpec> {
            PersonaWorkflowTestExtension.dev_principals()
        }

        fn extra_prometheus_metrics(&self, _state: &crate::handlers::PortalState) -> String {
            [
                "# HELP portico_governance_contracts_active Active data contracts registered",
                "# TYPE portico_governance_contracts_active gauge",
                "portico_governance_contracts_active 3",
                "# HELP portico_governance_cedar_drift_critical Unprotected CDE columns with Cedar drift",
                "# TYPE portico_governance_cedar_drift_critical gauge",
                "portico_governance_cedar_drift_critical 1",
            ]
            .join("\n")
        }

        fn ops_extra_telemetry<'a>(
            &'a self,
            _state: &'a crate::handlers::PortalState,
            _resolved: &'a crate::principal::ResolvedPrincipal,
        ) -> crate::extension::OpsTelemetryFuture<'a> {
            Box::pin(async {
                vec![(
                    "governance_telemetry".to_owned(),
                    serde_json::json!({
                        "active_contracts": 3,
                        "critical_drift_total": 1,
                        "avg_dq_score": 96.4,
                        "data_products_total": 4,
                        "marketplace_subscriptions": 9,
                        "contracts": [
                            {
                                "contract_id": "orders_gold_v2",
                                "asset_id": "analytics.orders_gold",
                                "version": "2.1.0",
                                "dq_score": 98.2,
                                "cde_count": 3,
                                "critical_drift": 0,
                                "cedar_aligned": true
                            }
                        ]
                    }),
                )]
            })
        }
    }

    #[tokio::test]
    async fn extra_prometheus_metrics_and_ops_governance_card_render_cleanly() {
        let gov_policy = portico_core::PolicySet::parse(
            r#"
            @id("test.gov.view_audit_ops")
            permit (
                principal in Role::"data_governor",
                action == Action::"ViewAudit",
                resource == Dataset::"portico.audit"
            );
            "#,
        )
        .expect("valid governor audit policy");
        let registry = SliceRegistry {
            slices: Vec::new(),
            evaluator: portico_core::CedarEvaluator::new(
                gov_policy,
                portico_core::RoleRegistry::default_portico(),
            ),
        };
        let portal =
            TestPortal::spawn_with_registry(registry, Arc::new(GovernanceMetricsTestExtension));

        // 1. Custom PortalExtension::extra_prometheus_metrics is appended cleanly to GET /metrics.
        let (prom_st, _, prom_body) = portal
            .send_http("GET /metrics HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n")
            .await;
        assert_eq!(prom_st, 200);
        assert!(prom_body.contains("portico_workflow_completed_cycle_secs_avg "));
        assert!(prom_body.contains("\n# HELP portico_governance_contracts_active "));
        assert!(prom_body.contains("portico_governance_contracts_active 3\n"));
        assert!(prom_body.contains("portico_governance_cedar_drift_critical 1\n"));

        // 2. GET /api/ops/summary exposes top-level governance_telemetry from ops_extra_telemetry.
        let (sum_st, _, sum_body) = portal
            .send_http(
                "GET /api/ops/summary?principal=governor_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(sum_st, 200);
        let summary: serde_json::Value = serde_json::from_str(&sum_body).expect("summary JSON");
        assert_eq!(summary["governance_telemetry"]["active_contracts"], 3);
        assert_eq!(summary["governance_telemetry"]["critical_drift_total"], 1);
        assert_eq!(summary["governance_telemetry"]["marketplace_subscriptions"], 9);

        // 3. GET /ops SSR HTML renders #ops-governance-card and all KPI placeholders with zero inline handlers.
        let (ops_st, _, ops_html) = portal
            .send_http(
                "GET /ops?principal=governor_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(ops_st, 200);
        for needle in [
            r#"id="ops-governance-card""#,
            r#"data-ops-governance-card="true""#,
            r#"id="ops-gov-summary-pill""#,
            r#"id="ops-gov-contracts""#,
            r#"id="ops-gov-drift""#,
            r#"id="ops-gov-dq""#,
            r#"id="ops-gov-products""#,
            r#"id="ops-gov-subs""#,
            r#"id="ops-gov-contracts-body""#,
            "Contract Compliance &amp; Marketplace Adoption",
        ] {
            assert!(
                ops_html.contains(needle),
                "/ops HTML missing expected marker {needle}"
            );
        }
        let lower_html = ops_html.to_ascii_lowercase();
        assert!(!lower_html.contains("onclick="), "/ops HTML must not contain inline onclick=");
        assert!(!lower_html.contains("onerror="), "/ops HTML must not contain inline onerror=");
    }

    struct MacroBundleTestExtension {
        committed_count: std::sync::atomic::AtomicUsize,
    }

    impl MacroBundleTestExtension {
        fn new() -> Self {
            Self {
                committed_count: std::sync::atomic::AtomicUsize::new(0),
            }
        }
    }

    fn build_macro_bundle_defs() -> Vec<portico_core::ValidatedWorkflowDef> {
        use std::collections::BTreeMap;

        use portico_core::{
            AssigneeTarget, BranchId, FieldKey, FieldKind, FormFieldSpec, FormSchema, FormSchemaId,
            JoinPolicy, QuorumRule, RawWorkflowDef, ServiceActionSpec, SliceId, SodPolicy,
            StateBinding, StatePath, StepId, SubWorkflowBranch, TerminalOutcome,
            ValidatedWorkflowDef, WorkflowDefId, WorkflowNode, WorkflowVersion,
        };

        let start_form_id = FormSchemaId::parse("child_start_form").unwrap();
        let start_form = FormSchema {
            id: start_form_id.clone(),
            title: "Child Start Form".to_owned(),
            description: "Hydrated from parent bundle context".to_owned(),
            fields: vec![FormFieldSpec {
                key: FieldKey::parse("target_asset").unwrap(),
                label: "Target Asset".to_owned(),
                help_text: "Asset covered by this sub-workflow".to_owned(),
                kind: FieldKind::Text {
                    min_len: 2,
                    max_len: 120,
                    multiline: false,
                },
                required: true,
                binding: StateBinding {
                    read_from: Some(StatePath::parse("target_asset").unwrap()),
                    write_to: Some(StatePath::parse("target_asset").unwrap()),
                },
            }],
        };
        let review_form_id = FormSchemaId::parse("child_review_form").unwrap();
        let review_form = FormSchema {
            id: review_form_id.clone(),
            title: "Child Review Form".to_owned(),
            description: "Reviewer sign-off".to_owned(),
            fields: Vec::new(),
        };
        let mut child_forms = BTreeMap::new();
        child_forms.insert(start_form_id.clone(), start_form);
        child_forms.insert(review_form_id.clone(), review_form);

        let schema_child = ValidatedWorkflowDef::parse(
            RawWorkflowDef {
                id: WorkflowDefId::parse("schema_change_review").unwrap(),
                version: WorkflowVersion::parse("1").unwrap(),
                owner_slice: SliceId::parse("governance").unwrap(),
                title: "Schema Change Review".to_owned(),
                description: "Sub-workflow for schema revision approval".to_owned(),
                entry_step: StepId::parse("steward_signoff").unwrap(),
                start_form_schema_id: Some(start_form_id.clone()),
                nodes: vec![
                    WorkflowNode::Approval {
                        id: StepId::parse("steward_signoff").unwrap(),
                        title: "Steward Schema Sign-Off".to_owned(),
                        assignee: AssigneeTarget::Role(
                            portico_core::RoleName::parse("data_owner").unwrap(),
                        ),
                        quorum: QuorumRule::AnyOne,
                        sod: SodPolicy::None,
                        form_schema_id: review_form_id.clone(),
                        sla: None,
                        on_approve: StepId::parse("child_done").unwrap(),
                        on_reject: StepId::parse("child_rejected").unwrap(),
                        on_changes_requested: None,
                    },
                    WorkflowNode::Terminal {
                        id: StepId::parse("child_done").unwrap(),
                        outcome: TerminalOutcome::Completed,
                    },
                    WorkflowNode::Terminal {
                        id: StepId::parse("child_rejected").unwrap(),
                        outcome: TerminalOutcome::Rejected,
                    },
                ],
            },
            &child_forms,
        )
        .expect("valid schema child def");

        let semantic_child = ValidatedWorkflowDef::parse(
            RawWorkflowDef {
                id: WorkflowDefId::parse("semantic_mapping_review").unwrap(),
                version: WorkflowVersion::parse("1").unwrap(),
                owner_slice: SliceId::parse("governance").unwrap(),
                title: "Semantic Mapping Review".to_owned(),
                description: "Sub-workflow for semantic metric mapping approval".to_owned(),
                entry_step: StepId::parse("governor_signoff").unwrap(),
                start_form_schema_id: Some(start_form_id),
                nodes: vec![
                    WorkflowNode::Approval {
                        id: StepId::parse("governor_signoff").unwrap(),
                        title: "Governor Semantic Sign-Off".to_owned(),
                        assignee: AssigneeTarget::Role(
                            portico_core::RoleName::parse("data_governor").unwrap(),
                        ),
                        quorum: QuorumRule::AnyOne,
                        sod: SodPolicy::None,
                        form_schema_id: review_form_id,
                        sla: None,
                        on_approve: StepId::parse("child_done").unwrap(),
                        on_reject: StepId::parse("child_rejected").unwrap(),
                        on_changes_requested: None,
                    },
                    WorkflowNode::Terminal {
                        id: StepId::parse("child_done").unwrap(),
                        outcome: TerminalOutcome::Completed,
                    },
                    WorkflowNode::Terminal {
                        id: StepId::parse("child_rejected").unwrap(),
                        outcome: TerminalOutcome::Rejected,
                    },
                ],
            },
            &child_forms,
        )
        .expect("valid semantic child def");

        let parent_bundle = ValidatedWorkflowDef::parse(
            RawWorkflowDef {
                id: WorkflowDefId::parse("governance_change_bundle").unwrap(),
                version: WorkflowVersion::parse("1").unwrap(),
                owner_slice: SliceId::parse("governance").unwrap(),
                title: "Governance Change Bundle".to_owned(),
                description: "Macro Workflow-of-Workflows coordinating multi-domain reviews"
                    .to_owned(),
                entry_step: StepId::parse("fork_reviews").unwrap(),
                start_form_schema_id: None,
                nodes: vec![
                    WorkflowNode::SubWorkflowFork {
                        id: StepId::parse("fork_reviews").unwrap(),
                        title: "Coordinate Sub-Workflow Reviews".to_owned(),
                        branches: vec![
                            SubWorkflowBranch {
                                branch_id: BranchId::parse("schema_review").unwrap(),
                                child_def_id: WorkflowDefId::parse("schema_change_review").unwrap(),
                                condition: None,
                            },
                            SubWorkflowBranch {
                                branch_id: BranchId::parse("semantic_review").unwrap(),
                                child_def_id: WorkflowDefId::parse("semantic_mapping_review")
                                    .unwrap(),
                                condition: None,
                            },
                        ],
                        join_policy: JoinPolicy::WaitAll,
                        join_next: StepId::parse("commit_change_bundle").unwrap(),
                        on_child_rejected: StepId::parse("bundle_rejected").unwrap(),
                    },
                    WorkflowNode::ServiceTask {
                        id: StepId::parse("commit_change_bundle").unwrap(),
                        title: "Commit Change Bundle".to_owned(),
                        action: ServiceActionSpec::EmitOutboxEvent {
                            topic: "governance.change_bundle.committed".to_owned(),
                        },
                        on_success: StepId::parse("bundle_completed").unwrap(),
                        on_failure: StepId::parse("bundle_rejected").unwrap(),
                    },
                    WorkflowNode::Terminal {
                        id: StepId::parse("bundle_completed").unwrap(),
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
        .expect("valid macro bundle def");

        vec![schema_child, semantic_child, parent_bundle]
    }

    impl crate::extension::PortalExtension for MacroBundleTestExtension {
        fn dev_principals(&self) -> Vec<crate::principal::DevPrincipalSpec> {
            PersonaWorkflowTestExtension.dev_principals()
        }

        fn seed_workflows(&self, state: &crate::handlers::PortalState) {
            for def in build_macro_bundle_defs() {
                state
                    .workflow_store()
                    .register_definition("production", def)
                    .expect("register macro bundle def");
            }
        }

        fn execute_workflow_service_action(
            &self,
            state: &crate::handlers::PortalState,
            resolved: &crate::principal::ResolvedPrincipal,
            instance: &portico_kernel::WorkflowInstanceView,
            action: &portico_core::ServiceActionSpec,
        ) -> Result<serde_json::Value, String> {
            if let portico_core::ServiceActionSpec::EmitOutboxEvent { topic } = action
                && topic == "governance.change_bundle.committed"
            {
                self.committed_count
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            crate::extension::execute_default_workflow_service_action(
                state, resolved, instance, action,
            )
        }
    }

    #[tokio::test]
    async fn workflow_of_workflows_wait_all_lifecycle_fires_parent_service_task_and_renders_bundle_ux()
    {
        let ext = Arc::new(MacroBundleTestExtension::new());
        let portal = TestPortal::spawn_with(ext.clone());

        // 1. Start parent macro bundle -> automatically spawns 2 linked child workflows with form hydration
        let (start_st, _, start_body) = portal
            .post_json(
                "/api/workflows/instances?principal=owner_one",
                r#"{"def_id":"governance_change_bundle","values":{"target_asset":"analytics.orders_gold","branch_inputs":{"semantic_review":{"target_asset":"semantic.net_revenue"}}}}"#,
            )
            .await;
        assert_eq!(start_st, 201, "start macro bundle failed: {start_body}");
        let start_json: serde_json::Value = serde_json::from_str(&start_body).expect("start JSON");
        let parent_id = start_json["instance_id"]
            .as_str()
            .expect("parent_id")
            .to_owned();
        let children = start_json["instance"]["child_workflows"]
            .as_array()
            .expect("child_workflows array");
        assert_eq!(children.len(), 2);
        let child_1_id = children[0]["child_instance_id"]
            .as_str()
            .expect("child 1 id")
            .to_owned();
        let child_2_id = children[1]["child_instance_id"]
            .as_str()
            .expect("child 2 id")
            .to_owned();

        // Verify child #1 & #2 carry parent linkage + hydrated start form values
        let (c1_st, _, c1_body) = portal
            .send_http(&format!(
                "GET /api/workflows/instances/{child_1_id}?principal=owner_two HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n"
            ))
            .await;
        assert_eq!(c1_st, 200);
        let c1_json: serde_json::Value = serde_json::from_str(&c1_body).expect("child 1 JSON");
        assert_eq!(c1_json["instance"]["parent_instance_id"], parent_id);
        assert_eq!(c1_json["instance"]["parent_branch_id"], "schema_review");
        assert_eq!(
            c1_json["instance"]["state"]["target_asset"],
            "analytics.orders_gold"
        );
        let child_1_task = c1_json["instance"]["tasks"][0]["task_id"]
            .as_str()
            .expect("child 1 task_id")
            .to_owned();

        let (c2_st, _, c2_body) = portal
            .send_http(&format!(
                "GET /api/workflows/instances/{child_2_id}?principal=governor_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n"
            ))
            .await;
        assert_eq!(c2_st, 200);
        let c2_json: serde_json::Value = serde_json::from_str(&c2_body).expect("child 2 JSON");
        assert_eq!(c2_json["instance"]["parent_instance_id"], parent_id);
        assert_eq!(c2_json["instance"]["parent_branch_id"], "semantic_review");
        assert_eq!(
            c2_json["instance"]["state"]["target_asset"],
            "semantic.net_revenue"
        );
        let child_2_task = c2_json["instance"]["tasks"][0]["task_id"]
            .as_str()
            .expect("child 2 task_id")
            .to_owned();

        // 2. Verify /workflows console renders parent bundle card + child parent banner with ZERO inline handlers
        let (wf_st, _, wf_html) = portal
            .send_http(
                "GET /workflows?principal=governor_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(wf_st, 200);
        assert!(wf_html.contains(r#"data-wf-bundle="true""#));
        assert!(wf_html.contains("CHANGE BUNDLE · 0/2 SUB-WORKFLOWS COMPLETE"));
        assert!(wf_html.contains("Open Sub-Workflow →"));
        assert!(wf_html.contains(r#"data-wf-parent-banner="true""#));
        let lower_wf = wf_html.to_ascii_lowercase();
        assert!(!lower_wf.contains("onclick="));
        assert!(!lower_wf.contains("onerror="));

        // 3. Verify /workflows/{parent_id} renders compound SubWorkflowFork SVG box with clickable child pills
        let (p_det_st, _, p_det_html) = portal
            .send_http(&format!(
                "GET /workflows/{parent_id}?principal=governor_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n"
            ))
            .await;
        assert_eq!(p_det_st, 200);
        assert!(p_det_html.contains("SUB-WORKFLOW FORK · WAIT ALL"));
        assert!(p_det_html.contains("portico-wf-svg-child-pill"));
        assert!(p_det_html.contains("data-wf-child-href="));
        assert!(p_det_html.contains(r#"data-wf-bundle="true""#));
        assert!(!p_det_html.to_ascii_lowercase().contains("onclick="));

        // 4. Verify /workflows/{child_1_id} renders top Child Context Banner + View Parent Bundle + sibling pills
        let (c_det_st, _, c_det_html) = portal
            .send_http(&format!(
                "GET /workflows/{child_1_id}?principal=owner_two HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n"
            ))
            .await;
        assert_eq!(c_det_st, 200);
        assert!(c_det_html.contains(r#"data-wf-parent-banner="true""#));
        assert!(c_det_html.contains("Part of Change Bundle"));
        assert!(c_det_html.contains("↑ View Parent Bundle"));
        assert!(c_det_html.contains("portico-wf-sibling-pill"));
        assert!(!c_det_html.to_ascii_lowercase().contains("onclick="));

        // 5. Complete child #1 -> parent stays waiting with 1/2 complete and ServiceTask NOT yet fired
        let (sub1_st, _, sub1_body) = portal
            .post_json(
                &format!("/api/workflows/tasks/{child_1_task}/submit?principal=owner_two"),
                r#"{"outcome":"approved","values":{}}"#,
            )
            .await;
        assert_eq!(sub1_st, 200, "submit child 1 failed: {sub1_body}");
        assert_eq!(
            ext.committed_count
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );

        let (p_mid_st, _, p_mid_body) = portal
            .send_http(&format!(
                "GET /api/workflows/instances/{parent_id}?principal=governor_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n"
            ))
            .await;
        assert_eq!(p_mid_st, 200);
        let p_mid: serde_json::Value = serde_json::from_str(&p_mid_body).expect("mid parent JSON");
        assert_eq!(p_mid["instance"]["status"], "waiting");
        assert_eq!(p_mid["instance"]["child_workflows"][0]["status"], "completed");
        assert_eq!(p_mid["instance"]["child_workflows"][1]["status"], "waiting");

        // 6. Complete child #2 -> parent crosses WaitAll, fires ServiceTask immediately, and completes!
        let (sub2_st, _, sub2_body) = portal
            .post_json(
                &format!("/api/workflows/tasks/{child_2_task}/submit?principal=governor_one"),
                r#"{"outcome":"approved","values":{}}"#,
            )
            .await;
        assert_eq!(sub2_st, 200, "submit child 2 failed: {sub2_body}");
        let sub2_json: serde_json::Value = serde_json::from_str(&sub2_body).expect("sub2 JSON");
        assert!(
            sub2_json["executed_service_actions"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|a| {
                    a["executed"] == "emit_outbox_event"
                        && a["topic"] == "governance.change_bundle.committed"
                })),
            "expected parent CommitChangeBundle ServiceTask to execute on final child completion: {sub2_json}"
        );
        assert_eq!(
            ext.committed_count
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        let (p_end_st, _, p_end_body) = portal
            .send_http(&format!(
                "GET /api/workflows/instances/{parent_id}?principal=governor_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n"
            ))
            .await;
        assert_eq!(p_end_st, 200);
        let p_end: serde_json::Value = serde_json::from_str(&p_end_body).expect("end parent JSON");
        assert_eq!(p_end["instance"]["status"], "completed");
        assert_eq!(p_end["instance"]["child_workflows"][0]["status"], "completed");
        assert_eq!(p_end["instance"]["child_workflows"][1]["status"], "completed");
    }

    #[tokio::test]
    async fn workflow_of_workflows_single_child_rejection_halts_parent_bundle() {
        let ext = Arc::new(MacroBundleTestExtension::new());
        let portal = TestPortal::spawn_with(ext.clone());

        let (start_st, _, start_body) = portal
            .post_json(
                "/api/workflows/instances?principal=owner_one",
                r#"{"def_id":"governance_change_bundle","values":{"target_asset":"analytics.metrics_v2"}}"#,
            )
            .await;
        assert_eq!(start_st, 201);
        let start_json: serde_json::Value = serde_json::from_str(&start_body).expect("start JSON");
        let parent_id = start_json["instance_id"].as_str().unwrap().to_owned();
        let child_1_id = start_json["instance"]["child_workflows"][0]["child_instance_id"]
            .as_str()
            .unwrap()
            .to_owned();

        let (c1_st, _, c1_body) = portal
            .send_http(&format!(
                "GET /api/workflows/instances/{child_1_id}?principal=owner_two HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n"
            ))
            .await;
        assert_eq!(c1_st, 200);
        let c1_json: serde_json::Value = serde_json::from_str(&c1_body).expect("c1 JSON");
        let child_1_task = c1_json["instance"]["tasks"][0]["task_id"]
            .as_str()
            .unwrap()
            .to_owned();

        // Reject child #1 -> parent bundle immediately halts into rejected & commit ServiceTask does NOT fire
        let (rej_st, _, rej_body) = portal
            .post_json(
                &format!("/api/workflows/tasks/{child_1_task}/submit?principal=owner_two"),
                r#"{"outcome":"rejected","values":{}}"#,
            )
            .await;
        assert_eq!(rej_st, 200, "reject child 1 failed: {rej_body}");

        let (p_st, _, p_body) = portal
            .send_http(&format!(
                "GET /api/workflows/instances/{parent_id}?principal=governor_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n"
            ))
            .await;
        assert_eq!(p_st, 200);
        let p_json: serde_json::Value = serde_json::from_str(&p_body).expect("parent JSON");
        assert_eq!(p_json["instance"]["status"], "rejected");
        assert_eq!(p_json["instance"]["child_workflows"][0]["status"], "rejected");
        assert_eq!(
            ext.committed_count
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    struct SemanticCopilotTestExtension;

    impl crate::extension::PortalExtension for SemanticCopilotTestExtension {
        fn dev_principals(&self) -> Vec<crate::principal::DevPrincipalSpec> {
            PersonaWorkflowTestExtension.dev_principals()
        }

        fn dispatch_mcp_tool(
            &self,
            _state: &crate::handlers::PortalState,
            _resolved: &crate::principal::ResolvedPrincipal,
            tool_name: &str,
            args: &serde_json::Value,
        ) -> Result<serde_json::Value, crate::extension::McpDispatchError> {
            match tool_name {
                "semantic_layer.resolve_metric" => {
                    let term = args
                        .get("term")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("net_margin");
                    Ok(serde_json::json!({
                        "term": term,
                        "status": "ambiguous",
                        "candidates": [
                            { "canonical_name": format!("{term}_finance"), "perspective": "finance" },
                            { "canonical_name": format!("{term}_regulatory"), "perspective": "regulatory" }
                        ]
                    }))
                }
                "semantic_layer.query_semantic" => {
                    let metric = args
                        .get("metric")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("gross_revenue");
                    Ok(serde_json::json!({
                        "metric": metric,
                        "perspective": args.get("perspective").and_then(serde_json::Value::as_str).unwrap_or("finance"),
                        "row_count": 4,
                        "rows": [
                            { "region": "NA", "value": 125_000.0 },
                            { "region": "EMEA", "value": 98_000.0 }
                        ]
                    }))
                }
                "semantic_layer.propose_change_bundle" => Ok(serde_json::json!({
                    "status": "submitted",
                    "workflow_instance_id": "wf-governance_change_bundle-000042",
                    "branch_count": 2
                })),
                _ => Ok(serde_json::json!({ "tool": tool_name, "arguments": args })),
            }
        }
    }

    fn build_semantic_layer_registry() -> SliceRegistry {
        let manifest_json = r#"{
            "schemaVersion": "1.0",
            "id": "semantic_layer",
            "version": "1.0.0",
            "implementation": "rust",
            "service": { "transport": "in-process", "mountPath": "/mfe/semantic_layer" },
            "storage": {},
            "messaging": { "kafka": { "produces": [], "consumes": [] } },
            "security": {
                "cedarPolicies": "./policies/semantic_layer.cedar",
                "namespace": "semantic_layer",
                "agentPolicy": {
                    "allowAutonomous": false,
                    "allowObo": true,
                    "humanApprovalActions": ["Action::ProposeChangeBundle"]
                }
            },
            "navigation": { "topNav": [], "sideNav": [], "routes": [] },
            "widgets": [
                {
                    "id": "semantic-explorer",
                    "runtime": "roc-wc",
                    "tag": "portico-semantic-explorer",
                    "entry": "/mfe/semantic_layer/static/SemanticExplorer.js",
                    "require": [
                        "Action::ResolveMetric",
                        "Action::QuerySemantic",
                        "Action::ProposeChangeBundle"
                    ],
                    "sizing": { "zoomable": false, "minCols": 6 },
                    "attrs": [],
                    "commands": [],
                    "eventsEmitted": [],
                    "eventsConsumed": []
                }
            ]
        }"#;
        let manifest = portico_core::CapabilityManifest::from_json(manifest_json)
            .expect("valid semantic manifest");
        let cedar = r#"
            @id("semantic_layer.owner.access")
            permit (
                principal in Role::"data_owner",
                action in [Action::"ResolveMetric", Action::"QuerySemantic", Action::"ProposeChangeBundle"],
                resource == Dataset::"semantic_layer"
            );
        "#;
        let policy_set = portico_core::PolicySet::parse(cedar).expect("semantic cedar");
        SliceRegistry {
            slices: vec![crate::registry::LoadedSlice {
                manifest,
                policy_count: policy_set.policies().len(),
                raw_cedar: cedar.to_owned(),
            }],
            evaluator: portico_core::CedarEvaluator::new(
                policy_set,
                portico_core::RoleRegistry::default_portico(),
            ),
        }
    }

    #[tokio::test]
    async fn copilot_deterministic_planner_routes_semantic_resolve_query_and_propose_hitl() {
        let portal = TestPortal::spawn_with_registry(
            build_semantic_layer_registry(),
            Arc::new(SemanticCopilotTestExtension),
        );

        // 1. Disambiguate metric perspective -> semantic_layer.resolve_metric + /semantic link
        let (res_st, _, res_body) = portal
            .post_json(
                "/api/copilot/chat?principal=owner_one",
                r#"{"message":"Disambiguate net_margin metric perspective","active_path":"/workspace"}"#,
            )
            .await;
        assert_eq!(res_st, 200, "resolve metric failed: {res_body}");
        let res_json: serde_json::Value = serde_json::from_str(&res_body).expect("resolve JSON");
        assert_eq!(res_json["steps"][0]["tool"], "semantic_layer.resolve_metric");
        assert_eq!(res_json["steps"][0]["arguments"]["term"], "net_margin");
        assert!(
            res_json["answer"]
                .as_str()
                .is_some_and(|a| a.contains("2 perspective definition(s)"))
        );
        assert!(
            res_json["links"]
                .as_array()
                .is_some_and(|ls| ls.iter().any(|l| l["href"] == "/semantic"))
        );

        // 2. Bare metric acronym lookup -> semantic_layer.resolve_metric with extracted term
        let (bare_st, _, bare_body) = portal
            .post_json(
                "/api/copilot/chat?principal=owner_one",
                r#"{"message":"ARR","active_path":"/workspace"}"#,
            )
            .await;
        assert_eq!(bare_st, 200, "bare metric failed: {bare_body}");
        let bare_json: serde_json::Value = serde_json::from_str(&bare_body).expect("bare JSON");
        assert_eq!(
            bare_json["steps"][0]["tool"],
            "semantic_layer.resolve_metric"
        );
        assert_eq!(bare_json["steps"][0]["arguments"]["term"], "ARR");

        // 3. Semantic query -> semantic_layer.query_semantic with metric & dimensions
        let (q_st, _, q_body) = portal
            .post_json(
                "/api/copilot/chat?principal=owner_one",
                r#"{"message":"Calculate metric gross_revenue by region under finance perspective","active_path":"/semantic"}"#,
            )
            .await;
        assert_eq!(q_st, 200, "query semantic failed: {q_body}");
        let q_json: serde_json::Value = serde_json::from_str(&q_body).expect("query JSON");
        assert!(
            q_json["steps"]
                .as_array()
                .is_some_and(|steps| steps.iter().any(|s| {
                    s["tool"] == "semantic_layer.query_semantic"
                        && s["arguments"]["metric"] == "gross_revenue"
                        && s["arguments"]["dimensions"] == serde_json::json!(["region"])
                        && s["arguments"]["perspective"] == "finance"
                })),
            "expected semantic_layer.query_semantic step, got {q_json}"
        );
        assert!(
            q_json["answer"]
                .as_str()
                .is_some_and(|a| a.contains("returned 4 row(s)"))
        );

        // 4. Propose change bundle -> HITL-gated first, then executes with approval & returns /workflows?instance= link
        let (hitl_st, _, hitl_body) = portal
            .post_json(
                "/api/copilot/chat?principal=owner_one",
                r#"{"message":"Propose change bundle for gross_revenue","active_path":"/semantic"}"#,
            )
            .await;
        assert_eq!(hitl_st, 200, "propose HITL failed: {hitl_body}");
        let hitl_json: serde_json::Value = serde_json::from_str(&hitl_body).expect("HITL JSON");
        assert_eq!(
            hitl_json["hitl_pending"]["tool"],
            "semantic_layer.propose_change_bundle"
        );

        let (conf_st, _, conf_body) = portal
            .post_json(
                "/api/copilot/chat?principal=owner_one",
                r#"{"message":"Propose change bundle for gross_revenue","active_path":"/semantic","has_human_approval":true,"approved_tool":"semantic_layer.propose_change_bundle","approved_args":{"metric":"gross_revenue"}}"#,
            )
            .await;
        assert_eq!(conf_st, 200, "propose confirmed failed: {conf_body}");
        let conf_json: serde_json::Value = serde_json::from_str(&conf_body).expect("conf JSON");
        assert_eq!(
            conf_json["steps"][0]["tool"],
            "semantic_layer.propose_change_bundle"
        );
        assert_eq!(conf_json["steps"][0]["status"], "allow");
        assert!(
            conf_json["links"].as_array().is_some_and(|ls| {
                ls.iter()
                    .any(|l| l["href"] == "/workflows?instance=wf-governance_change_bundle-000042")
                    && ls.iter().any(|l| l["href"] == "/semantic")
            }),
            "expected /workflows?instance=... and /semantic deep links, got {:?}",
            conf_json["links"]
        );
    }

    #[tokio::test]
    async fn favicon_notifications_fragment_and_datastar_sse_patches_work() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let portal = TestPortal::spawn();

        // 1. /favicon.ico returns 200 SVG cleanly (zero 404 spans).
        let (fav_st, fav_head, fav_body) = portal
            .send_http("GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n")
            .await;
        assert_eq!(fav_st, 200);
        assert_eq!(
            extract_header(&fav_head, "content-type"),
            Some("image/svg+xml")
        );
        assert!(fav_body.contains("<svg"), "expected inline SVG favicon: {fav_body}");

        // 2. Notification popover list fragment returns Roc-rendered HTML.
        let (notif_st, notif_head, notif_body) = portal
            .send_http(
                "GET /api/notifications/fragments/list?principal=owner_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(notif_st, 200);
        assert_eq!(
            extract_header(&notif_head, "x-portico-fragment"),
            Some("roc-html")
        );
        assert!(
            notif_body.contains("data-notif-roc-ssr=\"true\""),
            "expected Roc-rendered notification list fragment: {notif_body}"
        );

        // 3. Open live /sse/portal stream via in-memory duplex and trigger a slot-health update to
        //    verify real-time Datastar `datastar-patch-elements` SSE frames are pushed over the wire.
        let (mut sse_stream, server_side) = tokio::io::duplex(256 * 1024);
        portal
            .tx
            .send(server_side)
            .expect("send in-memory SSE connection");
        sse_stream
            .write_all(
                b"GET /sse/portal HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nAccept: text/event-stream\r\n\r\n",
            )
            .await
            .expect("write SSE request");
        sse_stream.flush().await.expect("flush SSE request");

        let mut buf = vec![0u8; 8192];
        let mut received = String::new();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while !received.contains("event: connected") && tokio::time::Instant::now() < deadline {
            let n = tokio::time::timeout(
                std::time::Duration::from_millis(500),
                sse_stream.read(&mut buf),
            )
            .await
            .expect("initial connected event timeout")
            .expect("read SSE");
            assert!(n > 0, "SSE closed before connected event");
            received.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        assert!(received.contains("event: connected"), "missing connected event: {received}");

        let (sh_st, _, sh_body) = portal
            .post_json(
                "/api/telemetry/slot-health",
                r#"{"tile_id":"orders.slot","runtime":"slot","state":"healthy","code":"OK","message":"live probe"}"#,
            )
            .await;
        assert_eq!(sh_st, 200, "slot health POST failed: {sh_body}");

        let patch_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while !received.contains("ops-slot-health-body")
            && tokio::time::Instant::now() < patch_deadline
        {
            let n = tokio::time::timeout(
                std::time::Duration::from_millis(500),
                sse_stream.read(&mut buf),
            )
            .await
            .expect("datastar patch timeout")
            .expect("read SSE patch");
            assert!(n > 0, "SSE closed before datastar patch");
            received.push_str(&String::from_utf8_lossy(&buf[..n]));
        }

        assert!(
            received.contains("event: datastar-patch-elements"),
            "expected datastar-patch-elements SSE event: {received}"
        );
        assert!(
            received.contains("data: selector #ops-slot-health-body"),
            "expected selector header in datastar SSE payload: {received}"
        );
        assert!(
            received.contains("data: mode morph"),
            "expected mode morph in datastar SSE payload: {received}"
        );
        assert!(
            received.contains("orders.slot"),
            "expected Roc-rendered tile id in datastar SSE payload: {received}"
        );
    }

    #[tokio::test]
    async fn dev_query_principal_overrides_stale_session_cookie_on_workflow_submit() {
        let portal = TestPortal::spawn_with(Arc::new(PersonaWorkflowTestExtension));

        // 1. Mint a non-impersonation `portico_session` cookie for `consumer_one` (lacks `data_owner`).
        let (sess_st, sess_head, sess_body) = portal
            .post_json("/api/auth/session", r#"{"principal":"consumer_one"}"#)
            .await;
        assert_eq!(sess_st, 200, "session login failed: {sess_body}");
        let consumer_cookie = sess_head
            .lines()
            .filter_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("set-cookie")
                    .then(|| v.trim())
            })
            .find(|v| v.starts_with("portico_session="))
            .and_then(|v| v.split(';').next())
            .expect("consumer portico_session cookie");

        // 2. Start a workflow requiring `data_owner` approval as `owner_one`.
        let (st_start, _, start_body) = portal
            .post_json(
                "/api/workflows/instances?principal=owner_one",
                r#"{"def_id":"dataset_access_review","values":{"dataset":"analytics.events"}}"#,
            )
            .await;
        assert_eq!(st_start, 201, "workflow start failed: {start_body}");
        let start_json: serde_json::Value =
            serde_json::from_str(&start_body).expect("start JSON");
        let task_id = start_json["instance"]["tasks"][0]["task_id"]
            .as_str()
            .expect("open task_id");

        // 3. Submitting with explicit `?principal=owner_two` alongside the stale `consumer_one`
        //    `portico_session` cookie must resolve as `owner_two` (matching SSR page resolution).
        let payload = r#"{"outcome":"approved","values":{"justification":"Approved by data owner via query principal","confirmed":true}}"#;
        let submit_req = format!(
            "POST /api/workflows/tasks/{task_id}/submit?principal=owner_two HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nCookie: {consumer_cookie}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        let (sub_st, _, sub_body) = portal.send_http(&submit_req).await;
        assert_eq!(
            sub_st, 200,
            "explicit ?principal=owner_two must override stale non-impersonation cookie in dev mode: {sub_body}"
        );
        let sub_json: serde_json::Value = serde_json::from_str(&sub_body).expect("submit JSON");
        assert_eq!(sub_json["ok"], true);
    }

    #[tokio::test]
    async fn request_context_typestate_aligns_page_api_writable_guard_and_sidebar_tenant_links() {
        use crate::request_context::{AuthOrigin, RequestContext};

        let portal = TestPortal::spawn_with(Arc::new(PersonaWorkflowTestExtension));

        // 1. Non-impersonation cookie + explicit `?principal=owner_two&tenant=meridian`
        //    must resolve identically for `verify_for_page` and `verify_strict`, and allow `require_writable()`.
        let (sess_st, sess_head, _) = portal
            .post_json("/api/auth/session", r#"{"principal":"consumer_one"}"#)
            .await;
        assert_eq!(sess_st, 200);
        let consumer_cookie = sess_head
            .lines()
            .filter_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("set-cookie")
                    .then(|| v.trim())
            })
            .find(|v| v.starts_with("portico_session="))
            .and_then(|v| v.split(';').next())
            .expect("consumer cookie");

        let mut hdrs = axum::http::HeaderMap::new();
        hdrs.insert(
            axum::http::header::COOKIE,
            axum::http::HeaderValue::from_str(consumer_cookie).expect("valid header"),
        );

        let page_ctx = RequestContext::from_http(&hdrs, Some("owner_two"), Some("meridian"))
            .verify_for_page(&portal.state);
        let api_ctx = RequestContext::from_http(&hdrs, Some("owner_two"), Some("meridian"))
            .verify_strict(&portal.state)
            .expect("strict dev override succeeds");
        assert_eq!(page_ctx.principal_slug(), "owner_two");
        assert_eq!(api_ctx.principal_slug(), "owner_two");
        assert_eq!(page_ctx.tenant().as_str(), "meridian");
        assert_eq!(api_ctx.tenant().as_str(), "meridian");
        assert_eq!(api_ctx.href("/workflows/wf-1").as_str(), "/workflows/wf-1?principal=owner_two&tenant=meridian");
        let writable = api_ctx.require_writable().expect("dev principal is writable");
        assert_eq!(writable.principal_slug(), "owner_two");

        // 2. Read-only impersonation cookie ALWAYS blocks `require_writable()` even with `?principal=owner_two`.
        let (imp_st, imp_head, _) = portal
            .post_json(
                "/api/auth/impersonate?principal=governor_one",
                r#"{"target":"owner_one"}"#,
            )
            .await;
        assert_eq!(imp_st, 200);
        let imp_cookie = imp_head
            .lines()
            .filter_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("set-cookie")
                    .then(|| v.trim())
            })
            .find(|v| v.starts_with("portico_session="))
            .and_then(|v| v.split(';').next())
            .expect("impersonation cookie");
        let mut imp_hdrs = axum::http::HeaderMap::new();
        imp_hdrs.insert(
            axum::http::header::COOKIE,
            axum::http::HeaderValue::from_str(imp_cookie).expect("valid header"),
        );
        let imp_ctx = RequestContext::from_http(&imp_hdrs, Some("owner_two"), None)
            .verify_strict(&portal.state)
            .expect("impersonation verifies");
        assert_eq!(imp_ctx.principal_slug(), "owner_one");
        assert!(matches!(imp_ctx.origin(), AuthOrigin::Impersonation { .. }));
        assert!(imp_ctx.require_writable().is_err());

        // 3. Rendered shell sidebar links preserve `&tenant=meridian`.
        let (page_st, _, page_html) = portal
            .send_http(
                "GET /workflows?principal=owner_one&tenant=meridian HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(page_st, 200);
        assert!(
            page_html.contains("/workflows?principal=owner_one&amp;tenant=meridian"),
            "sidebar Workflows nav link must preserve tenant=meridian"
        );
    }

    #[tokio::test]
    async fn feature_flags_api_governance_targeting_and_fail_closed_enforcement() {
        let gov_policy = portico_core::PolicySet::parse(
            r#"
            @id("test.gov.view_audit")
            permit (
                principal in Role::"data_governor",
                action == Action::"ViewAudit",
                resource == Dataset::"portico.audit"
            );
            "#,
        )
        .expect("valid governor audit policy");
        let registry = SliceRegistry {
            slices: Vec::new(),
            evaluator: portico_core::CedarEvaluator::new(
                gov_policy,
                portico_core::RoleRegistry::default_portico(),
            ),
        };
        let portal =
            TestPortal::spawn_with_registry(registry, Arc::new(PersonaWorkflowTestExtension));
        let mut sse_rx = portal.state.subscribe_sse();

        // 1. Non-governor sees evaluated map only (no admin definitions) and cannot mutate flags.
        let (st_c, _, body_c) = portal
            .send_http(
                "GET /api/feature-flags?principal=consumer_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(st_c, 200);
        let json_c: serde_json::Value = serde_json::from_str(&body_c).expect("json");
        assert_eq!(json_c["ok"], true);
        assert_eq!(json_c["can_manage"], false);
        assert_eq!(json_c["flags"]["ui.copilot_drawer"], true);
        assert_eq!(json_c["flags"]["mcp.copilot_tools"], true);
        assert!(json_c["definitions"].as_array().is_some_and(Vec::is_empty));

        let (st_forbid, _, body_forbid) = portal
            .send_http(
                "PUT /api/ops/feature-flags/ui.copilot_drawer?principal=consumer_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nContent-Type: application/json\r\nContent-Length: 23\r\nConnection: close\r\n\r\n{\"default_state\":\"off\"}",
            )
            .await;
        assert_eq!(st_forbid, 403, "consumer must not mutate flags: {body_forbid}");

        // 2. Governor sees definitions and can create, update, target, simulate, and persist flags.
        let (st_g, _, body_g) = portal
            .send_http(
                "GET /api/feature-flags?principal=governor_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(st_g, 200);
        let json_g: serde_json::Value = serde_json::from_str(&body_g).expect("json");
        assert!(json_g["definitions"].as_array().is_some_and(|a| a.len() >= 3));

        // Create a custom flag
        let (st_cr, _, body_cr) = portal
            .post_json(
                "/api/ops/feature-flags?principal=governor_one",
                r#"{"key":"ui.beta_grid","label":"Beta Grid","scope":"ui_surface","default_state":"off"}"#,
            )
            .await;
        assert_eq!(st_cr, 201, "create flag failed: {body_cr}");
        let cr_json: serde_json::Value = serde_json::from_str(&body_cr).expect("json");
        assert_eq!(cr_json["ok"], true);
        assert_eq!(cr_json["flag"]["key"], "ui.beta_grid");
        assert_eq!(cr_json["flag"]["evaluated"]["enabled"], false);

        // Verify SSE broadcast & Valkey persistence
        let mut saw_ff_sse = false;
        while let Ok(ev) = sse_rx.try_recv() {
            if matches!(ev, crate::handlers::PortalSseEvent::FeatureFlagsUpdated { ref flag_key, .. } if flag_key == "ui.beta_grid")
            {
                saw_ff_sse = true;
            }
        }
        assert!(saw_ff_sse, "expected PortalSseEvent::FeatureFlagsUpdated");
        let valkey_snap = portal
            .state
            .valkey_backend()
            .get(crate::feature_flags::VALKEY_FEATURE_FLAGS_KEY)
            .expect("valkey ok")
            .expect("snapshot persisted");
        assert!(valkey_snap.contains("ui.beta_grid"));

        // 3. Layered targeting: tenant override enables ui.beta_grid for meridian while off for production.
        let put_body = r#"{"tenant_overrides":{"meridian":"on"}}"#;
        let put_req = format!(
            "PUT /api/ops/feature-flags/ui.beta_grid?principal=governor_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{put_body}",
            put_body.len()
        );
        let (st_up, _, body_up) = portal.send_http(&put_req).await;
        assert_eq!(st_up, 200, "update tenant override failed: {body_up}");

        let (st_ev_m, _, body_ev_m) = portal
            .send_http(
                "GET /api/ops/feature-flags/evaluate?principal=governor_one&key=ui.beta_grid&target_principal=consumer_one&target_tenant=meridian HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(st_ev_m, 200);
        let ev_m: serde_json::Value = serde_json::from_str(&body_ev_m).expect("json");
        assert_eq!(ev_m["enabled"], true);

        let (st_ev_p, _, body_ev_p) = portal
            .send_http(
                "GET /api/ops/feature-flags/evaluate?principal=governor_one&key=ui.beta_grid&target_principal=consumer_one&target_tenant=production HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(st_ev_p, 200);
        let ev_p: serde_json::Value = serde_json::from_str(&body_ev_p).expect("json");
        assert_eq!(ev_p["enabled"], false);

        // 4. Read-only impersonation MUST block feature flag mutations with 403 ERR_IMPERSONATION_READ_ONLY.
        let (imp_st, imp_head, _) = portal
            .post_json(
                "/api/auth/impersonate?principal=governor_one",
                r#"{"target":"owner_one"}"#,
            )
            .await;
        assert_eq!(imp_st, 200);
        let imp_cookie = imp_head
            .lines()
            .filter_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim().eq_ignore_ascii_case("set-cookie").then(|| v.trim())
            })
            .find(|v| v.starts_with("portico_session="))
            .and_then(|v| v.split(';').next())
            .expect("impersonation cookie");
        let ro_req = format!(
            "PUT /api/ops/feature-flags/ui.beta_grid HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nCookie: {imp_cookie}\r\nContent-Type: application/json\r\nContent-Length: 22\r\nConnection: close\r\n\r\n{{\"default_state\":\"on\"}}"
        );
        let (st_ro, _, body_ro) = portal.send_http(&ro_req).await;
        assert_eq!(st_ro, 403);
        assert!(body_ro.contains("ERR_IMPERSONATION_READ_ONLY"), "got: {body_ro}");

        // 5. Disabling `mcp.copilot_tools` fails closed with 403 ERR_FEATURE_DISABLED on MCP & Copilot endpoints.
        let kill_mcp = r#"{"kill_switch":true}"#;
        let kill_req = format!(
            "PUT /api/ops/feature-flags/mcp.copilot_tools?principal=governor_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{kill_mcp}",
            kill_mcp.len()
        );
        let (st_km, _, _) = portal.send_http(&kill_req).await;
        assert_eq!(st_km, 200);

        let (st_tools, _, body_tools) = portal
            .send_http(
                "GET /api/mcp/tools?principal=owner_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(st_tools, 403);
        assert!(body_tools.contains("ERR_FEATURE_DISABLED"));

        let (st_chat, _, body_chat) = portal
            .post_json("/api/copilot/chat?principal=owner_one", r#"{"message":"list tasks"}"#)
            .await;
        assert_eq!(st_chat, 403);
        assert!(body_chat.contains("ERR_FEATURE_DISABLED"));

        // 6. Disabling `ui.copilot_drawer` sets `data-ff-copilot="off"` and embeds `featureFlags` in shell config.
        let off_copilot = r#"{"default_state":"off"}"#;
        let off_req = format!(
            "PUT /api/ops/feature-flags/ui.copilot_drawer?principal=governor_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{off_copilot}",
            off_copilot.len()
        );
        let (st_copilot_off, _, _) = portal.send_http(&off_req).await;
        assert_eq!(st_copilot_off, 200);

        let (st_ops, _, ops_html) = portal
            .send_http(
                "GET /ops?principal=governor_one HTTP/1.1\r\nHost: 127.0.0.1:3040\r\nConnection: close\r\n\r\n",
            )
            .await;
        assert_eq!(st_ops, 200);
        assert!(ops_html.contains("data-ff-copilot=\"off\""));
        assert!(ops_html.contains("\"featureFlags\""));
        assert!(ops_html.contains("ops-feature-flags-card"));
        assert!(ops_html.contains("data-ops-tab=\"feature-flags\""));
    }
}
