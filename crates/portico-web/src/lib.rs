//! Reusable Topology 2.5 Axum Portal Framework (`portico-web`).
//!
//! Provides the complete domain-neutral `Portico` Portal BFF, governance consoles
//! (`/workspace`, `/audit`, `/ops`, `/policies`, `/agents`), manifest-driven
//! vertical-slice SSR & reverse proxy, security middleware (rotating CSP nonces,
//! CSRF Origin/Sec-Fetch-Site guard, rate limiting, read-only impersonation guard,
//! W3C OpenTelemetry OTLP spans), embedded framework JS/CSS assets with SHA-256 SRI,
//! and the [`PortalExtension`] trait for domain customization.

pub mod agent_handlers;
pub mod assets;
pub mod constants;
pub mod copilot;
pub mod extension;
pub mod feature_flags;
pub mod generated;
pub mod handlers;
pub mod pages;
pub mod persona;
pub mod principal;
pub mod proxy;
pub mod registry;
pub mod request_context;
pub mod roc_html;
pub mod script_routes;
pub mod search;
pub mod server;
pub mod taxonomy;
pub mod users;
pub mod views;
pub mod workflow_handlers;

pub use agent_handlers::{
    AgentAssistRequest, AgentChatRequest, AssistProposal, CreateMandateRequest,
    DispatchEventRequest, HitlDecisionRequest, PortalMandateFactory, PortalToolExecutor,
    RunMandateNowRequest, RunsQuery, UpdateMandateStatusRequest, api_agent_assist,
    api_agent_assist_stream, api_agent_chat, api_agent_chat_stream, api_agent_event_dispatch,
    api_agent_mandate_run_now, api_agent_mandate_status, api_agent_mandates_create,
    api_agent_mandates_list, api_agent_run_decision, api_agent_runs_list,
    api_agent_session_delete, api_agent_sessions_list, api_agent_trace_get, parse_assist_sections,
};
pub use assets::{SriAssetEntry, build_static_router, compute_sri_assets};
pub use copilot::{
    CopilotChatRequest, CopilotChatResponse, CopilotDeepLink, CopilotHistoryTurn,
    CopilotHitlPending, CopilotStepStatus, CopilotStepTrace, CopilotTurnRole, api_copilot_chat,
    api_copilot_chat_stream, api_copilot_clear_history, api_copilot_history, copilot_history_key,
};
pub use extension::{
    McpDispatchError, NoopExtension, NotificationItem, OpsTelemetryFuture, PortalBrand,
    PortalExtension, PortalNavItem, WorkspacePolicy, WorkspaceTileDto,
    execute_default_workflow_service_action,
};
pub use feature_flags::{
    ENV_FEATURE_FLAGS, FLAG_PORTAL_UI_DEBUG, PortalFeatureFlagStore, VALKEY_FEATURE_FLAGS_KEY,
    api_feature_flags_list, api_ops_feature_flag_clear_overrides, api_ops_feature_flag_create,
    api_ops_feature_flag_evaluate, api_ops_feature_flag_update, feature_disabled_json_response,
    render_feature_disabled_page, route_flag_key,
};
pub use handlers::{
    ACTIVE_CSP_NONCE, ACTIVE_TRACE_ID, AuditFilterQuery, CanaryWidgetEntry, CustomHomeTabId,
    CustomHomeTabRecord, DEFAULT_SIGNING_SECRET, HomeTabError, HomeTabTitle, MfeOverride,
    PageQuery, PinHomeWorkspacePayload, PoliciesPageQuery, PolicyDraftQuery, PortalMetrics,
    PortalNotification, PortalSseEvent, PortalState, PresenceEntry, SearchQuery,
    StagePolicyDraftRequest, StagedPolicyDraft, UpstreamHttpResponse, active_csp_nonce,
    api_home_tabs_create, api_home_tabs_delete, api_home_tabs_get, api_home_tabs_update,
    api_home_workspace_pin, audit_records_to_csv,
    build_claims_for_resolved, check_csrf_origin_guard, check_governor_access,
    check_impersonation_read_only_guard, decode_chunked_body, extract_cookie, filter_audit_records,
    generate_csp_nonce, jwt_unauthorized_json, now_unix, parse_http1_response, parse_mfe_override,
    parse_prom_metric, percent_encode_query, resolve_tenant_id,
};
pub use pages::{page_manifest_route, page_slice_by_id};
pub use persona::{
    CalloutItem, HealthCell, HealthRow, HealthTone, KpiCard, LifecycleItem, LifecycleLane,
    PersonaAction, PersonaExperienceMeta, PersonaExperienceSpec, PersonaPortletSlot,
    PersonaSectionSpec, ResolvedPersonaChoice, resolve_active_persona,
};
pub use principal::{
    DevPrincipalSpec, ResolvedPrincipal, format_role_badge_label, normalize_tenant_id,
};
pub use proxy::{
    SliceProxyAccess, evaluate_manifest_slice_access, fetch_render_slot_ssr_html,
    proxy_manifest_slice, render_slice_denied_html,
};
pub use registry::{CatalogWidget, LoadedSlice, NavGroup, SliceRegistry};
pub use request_context::{
    AuthOrigin, Authenticated, DEFAULT_TENANT, PortalHref, ReadOnlySessionError, RequestContext,
    TenantId, TenantIdError, Unverified, VerifiedState, Writable,
};
pub use roc_html::{FragmentHtml, format_sse_patch_elements};
pub use script_routes::{
    EvalScriptPayload, PromoteScriptPayload, ScriptQuery, ScriptRouterState, ValidateScriptPayload,
    script_router,
};
pub use search::{
    FacetBucket, SearchHit, SearchResponse, execute_hybrid_search,
    execute_hybrid_search_with_backend,
};
pub use server::{PortalBuilder, build_router_from_state};
pub use taxonomy::{
    ENV_TAXONOMY_FILE, PortalTaxonomyStore, TAXONOMY_SCHEMA, TaxonomyLoadCounts,
    VALKEY_TAXONOMY_KEY, api_taxonomy_list,
};
pub use users::{
    ENV_USERS_FILE, PortalUserStore, USERS_SCHEMA, VALKEY_USERS_KEY, api_user_profile_get,
    api_users_list, page_user_profile,
};
pub use views::{
    AuditFilterView, HydratedPersonaSlot, PersonaHomeRenderContext, PolicySliceView, ShellParams,
    WorkflowsConsoleRenderContext, html_escape, render_persona_home_body, render_portal_shell,
    render_workflow_detail_body, render_workflow_detail_body_with_parent,
    render_workflows_console_body,
};
pub use workflow_handlers::{
    WorkflowsConsoleQuery, compute_workflow_metrics_json, page_persona_home,
    page_persona_home_by_id, page_workflow_detail, page_workflows_console,
    start_workflow_with_subworkflows,
};
