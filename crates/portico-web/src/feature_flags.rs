//! Portal-level Feature Flag store, Valkey/PostgreSQL persistence, evaluation helpers,
//! and Cedar Governor-gated Live Ops REST handlers.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use portico_core::{
    ActionName, AuditDecision, CompositionPolicy, FeatureFlagDef, FeatureFlagError,
    FeatureFlagRegistry, FlagEvalContext, FlagEvaluation, FlagKey, FlagScope, FlagState, RoleName,
    RoleRegistry, deterministic_rollout_bucket, parse_env_flag_overrides,
};
use portico_kernel::{PgBackend, SqlParam, ValkeyBackend};
use serde::Deserialize;

use crate::handlers::{
    PageQuery, PortalSseEvent, PortalState, check_governor_access, jwt_unauthorized_json, now_unix,
};
use crate::principal::ResolvedPrincipal;
use crate::registry::SliceRegistry;
use crate::request_context::{PortalHref, TenantId};

/// Valkey key storing the serialized portal feature flag snapshot.
pub const VALKEY_FEATURE_FLAGS_KEY: &str = "portico:feature_flags:v1";

/// Monotonic Valkey version counter bumped on every flag mutation so multi-replica
/// deployments (e.g. multiple Fly.io machines) stay strongly consistent without polling overhead.
pub const VALKEY_FEATURE_FLAGS_VERSION_KEY: &str = "portico:feature_flags:version:v1";

/// Minimum interval (ms) between Valkey version checks per replica so repeated per-request
/// evaluations (`is_enabled_or` across nav/widgets) avoid redundant network round trips.
const VALKEY_SYNC_DEBOUNCE_MS: u64 = 150;

/// Environment variable for boot-time feature flag overrides (`key=on,key2=off,key3=50%`).
pub const ENV_FEATURE_FLAGS: &str = "PORTICO_FEATURE_FLAGS";

/// Portal Engineer-only UI engineering debug flag (`PORTAL_UI_DEBUG`).
/// Visible and changeable strictly by principals holding `Action::ToggleDevDiagnostics`
/// (`Role::"portal_engineer"`). Defaults to `Disabled`.
pub const FLAG_PORTAL_UI_DEBUG: &str = "portal_ui_debug";

/// Thread-safe feature flag store backed by in-memory `RwLock` + Valkey + `PostgreSQL`,
/// with lightweight Valkey version-check read-through so multi-replica deployments stay in sync.
pub struct PortalFeatureFlagStore {
    registry: RwLock<FeatureFlagRegistry>,
    valkey: Arc<dyn ValkeyBackend>,
    pg: Arc<dyn PgBackend>,
    last_synced_version: AtomicU64,
    last_checked_ms: AtomicU64,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

impl PortalFeatureFlagStore {
    /// Initializes the store with built-in portal flags, auto-registered slice flags,
    /// any persisted Valkey/PostgreSQL state, and `PORTICO_FEATURE_FLAGS` env overrides.
    #[must_use]
    pub fn initialize(
        slice_registry: &SliceRegistry,
        valkey: Arc<dyn ValkeyBackend>,
        pg: Arc<dyn PgBackend>,
    ) -> Self {
        let mut reg = FeatureFlagRegistry::new();

        // 1. Seed core portal UI & MCP flags (default ON for backward compatibility).
        for (key_str, label, desc, scope) in [
            (
                "ui.agent_drawer",
                "Envoy AI Agent Drawer",
                "Controls visibility of the topbar Envoy trigger and contextual AI agent drawer.",
                FlagScope::UiSurface,
            ),
            (
                "ui.copilot_drawer",
                "Envoy AI Agent Drawer (Legacy Alias)",
                "Legacy alias for ui.agent_drawer controlling Envoy sidecar drawer visibility.",
                FlagScope::UiSurface,
            ),
            (
                "ui.workflows.sla_simulator",
                "Workflow SLA Simulator Controls",
                "Controls visibility of Advance/Simulate SLA timer controls in Workflows screens.",
                FlagScope::UiSurface,
            ),
            (
                "agent.mcp_tools",
                "Envoy AI Agent MCP Tool Execution",
                "Fail-closed gate for Envoy AI Agent Anthropic + MCP tool execution and discovery.",
                FlagScope::ApiCapability,
            ),
            (
                "agent.autonomous_workers",
                "Envoy 24×7 Autonomous Workers",
                "Controls background scheduled and event-driven 24×7 Envoy agent mandates.",
                FlagScope::ApiCapability,
            ),
            (
                "mcp.copilot_tools",
                "Envoy AI Tools (Legacy Alias)",
                "Legacy fail-closed alias for agent.mcp_tools.",
                FlagScope::ApiCapability,
            ),
        ] {
            if let Ok(key) = FlagKey::parse(key_str) {
                reg.upsert(FeatureFlagDef::new(
                    key,
                    label,
                    desc,
                    scope,
                    FlagState::Enabled,
                ));
            }
        }

        // 1b. Seed Portal Engineer-only UI engineering debug flag (`PORTAL_UI_DEBUG`, default OFF).
        if let Ok(key) = FlagKey::parse(FLAG_PORTAL_UI_DEBUG) {
            reg.upsert(FeatureFlagDef::new(
                key,
                "PORTAL_UI_DEBUG",
                "Show low-level engineering details (AG Grid, Arrow IPC, CodeMirror, ROC-WC, DataFusion, WebSocket/Valkey/Qdrant tags). Visible and changeable only by Portal Engineers.",
                FlagScope::UiSurface,
                FlagState::Disabled,
            ));
        }

        // 2. Auto-register a route/visibility flag (`slice.<slice_id>`) for every loaded slice.
        for slice in &slice_registry.slices {
            let sid = slice.manifest.id.as_str();
            let display_label = slice
                .manifest
                .navigation
                .side_nav
                .first()
                .map_or(sid, |n| n.label.as_str());
            if let Ok(key) = FlagKey::parse(&format!("slice.{sid}")) {
                reg.upsert(FeatureFlagDef::new(
                    key,
                    format!("Feature: {display_label}"),
                    format!(
                        "Controls sidebar navigation, pages, and API access for '{display_label}'."
                    ),
                    FlagScope::SliceRoute,
                    FlagState::Enabled,
                ));
            }
        }

        // 3. Rehydrate persisted overrides from PostgreSQL (if connected) then Valkey.
        if let Ok(rows) = pg.query_rows(
            "portico_kernel",
            "SELECT definition_json FROM portico_kernel.feature_flags ORDER BY flag_key ASC",
            &[],
        ) {
            for row in rows {
                if let Some(Some(raw_json)) = row.first()
                    && let Ok(val) = portico_core::JsonValue::parse(raw_json)
                    && let Ok(def) = FeatureFlagDef::from_json_value(&val)
                {
                    reg.upsert(def);
                }
            }
        }
        if let Ok(Some(raw_snapshot)) = valkey.get(VALKEY_FEATURE_FLAGS_KEY) {
            let _ = reg.load_json_str(&raw_snapshot);
        }

        // 4. Apply environment overrides (`PORTICO_FEATURE_FLAGS`).
        if let Ok(raw_env) = std::env::var(ENV_FEATURE_FLAGS) {
            let trimmed = raw_env.trim();
            if !trimmed.is_empty() {
                reg.set_env_overrides(parse_env_flag_overrides(trimmed));
            }
        }

        let initial_version = valkey
            .get(VALKEY_FEATURE_FLAGS_VERSION_KEY)
            .ok()
            .flatten()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);

        Self {
            registry: RwLock::new(reg),
            valkey,
            pg,
            last_synced_version: AtomicU64::new(initial_version),
            last_checked_ms: AtomicU64::new(now_unix_ms()),
        }
    }

    /// Checks the shared Valkey version counter and refreshes the in-memory registry if a peer
    /// replica persisted a newer feature flag snapshot. When `force` is `false`, checks are
    /// debounced by [`VALKEY_SYNC_DEBOUNCE_MS`] to keep per-request overhead near zero.
    pub fn sync_from_valkey_if_stale(&self, force: bool) {
        let now_ms = now_unix_ms();
        if !force {
            let prev_ms = self.last_checked_ms.load(Ordering::Relaxed);
            if now_ms.saturating_sub(prev_ms) < VALKEY_SYNC_DEBOUNCE_MS {
                return;
            }
        }
        self.last_checked_ms.store(now_ms, Ordering::Relaxed);

        let Ok(Some(raw_ver)) = self.valkey.get(VALKEY_FEATURE_FLAGS_VERSION_KEY) else {
            return;
        };
        let Ok(remote_ver) = raw_ver.trim().parse::<u64>() else {
            return;
        };
        let local_ver = self.last_synced_version.load(Ordering::Acquire);
        if remote_ver == 0 || remote_ver == local_ver {
            return;
        }
        if let Ok(Some(raw_snapshot)) = self.valkey.get(VALKEY_FEATURE_FLAGS_KEY) {
            let mut guard = self
                .registry
                .write()
                .expect("feature flags lock poisoned");
            if guard.load_json_str(&raw_snapshot).is_ok() {
                self.last_synced_version.store(remote_ver, Ordering::Release);
            }
        }
    }

    /// Idempotently seeds additional domain flags (only inserting keys that do not already exist
    /// so persisted Governor toggles survive restarts).
    pub fn seed_missing_from_json(&self, raw_json: &str) -> Result<usize, FeatureFlagError> {
        let mut incoming = FeatureFlagRegistry::new();
        incoming.load_json_str(raw_json)?;
        let mut guard = self
            .registry
            .write()
            .expect("feature flags lock poisoned");
        let mut added = 0;
        for def in incoming.list() {
            if guard.get(&def.key).is_none() {
                guard.upsert(def.clone());
                added += 1;
            }
        }
        Ok(added)
    }

    /// Forces a registered flag's default state to [`FlagState::Enabled`] (and clears per-target
    /// overrides for that key) — used by `PORTICO_DEMO_MODE=1` on startup and demo reset so
    /// `ui.demo_guide` is immediately active without manual toggling.
    pub fn force_enable_default(&self, key_str: &str) {
        let Ok(key) = FlagKey::parse(key_str) else {
            return;
        };
        let mut guard = self
            .registry
            .write()
            .expect("feature flags lock poisoned");
        if let Some(existing) = guard.get(&key).cloned() {
            let mut updated = existing;
            updated.targeting = portico_core::FlagTargeting {
                default_state: FlagState::Enabled,
                ..portico_core::FlagTargeting::default()
            };
            guard.upsert(updated);
        }
    }

    /// Evaluates a single flag for a resolved principal (failing closed on unknown flags).
    #[must_use]
    pub fn evaluate_for(&self, key: &str, resolved: &ResolvedPrincipal) -> FlagEvaluation {
        self.sync_from_valkey_if_stale(false);
        let roles = effective_roles_for(resolved);
        let ctx = FlagEvalContext {
            tenant_id: resolved.tenant_id.as_str(),
            principal_slug: resolved.principal_slug.as_str(),
            actor_id: resolved.principal.actor_id(),
            effective_roles: &roles,
        };
        let guard = self
            .registry
            .read()
            .expect("feature flags lock poisoned");
        guard.evaluate(key, &ctx)
    }

    /// Returns `true` when `key` evaluates to enabled; falls back to `default_if_unregistered`
    /// if `key` is not in the registry.
    #[must_use]
    pub fn is_enabled_or(
        &self,
        key: &str,
        resolved: &ResolvedPrincipal,
        default_if_unregistered: bool,
    ) -> bool {
        self.sync_from_valkey_if_stale(false);
        let roles = effective_roles_for(resolved);
        let ctx = FlagEvalContext {
            tenant_id: resolved.tenant_id.as_str(),
            principal_slug: resolved.principal_slug.as_str(),
            actor_id: resolved.principal.actor_id(),
            effective_roles: &roles,
        };
        let guard = self
            .registry
            .read()
            .expect("feature flags lock poisoned");
        guard.is_enabled_or(key, &ctx, default_if_unregistered)
    }

    /// Evaluates all registered flags for `resolved` into a deterministic `key -> bool` map.
    #[must_use]
    pub fn evaluate_all_for(&self, resolved: &ResolvedPrincipal) -> BTreeMap<String, bool> {
        self.sync_from_valkey_if_stale(false);
        let roles = effective_roles_for(resolved);
        let ctx = FlagEvalContext {
            tenant_id: resolved.tenant_id.as_str(),
            principal_slug: resolved.principal_slug.as_str(),
            actor_id: resolved.principal.actor_id(),
            effective_roles: &roles,
        };
        let guard = self
            .registry
            .read()
            .expect("feature flags lock poisoned");
        guard.evaluate_all(&ctx)
    }

    /// Evaluates all registered flags for `resolved` returning full [`FlagEvaluation`] records.
    #[must_use]
    pub fn evaluate_all_detailed_for(
        &self,
        resolved: &ResolvedPrincipal,
    ) -> Vec<(FeatureFlagDef, FlagEvaluation)> {
        self.sync_from_valkey_if_stale(false);
        let roles = effective_roles_for(resolved);
        let ctx = FlagEvalContext {
            tenant_id: resolved.tenant_id.as_str(),
            principal_slug: resolved.principal_slug.as_str(),
            actor_id: resolved.principal.actor_id(),
            effective_roles: &roles,
        };
        let guard = self
            .registry
            .read()
            .expect("feature flags lock poisoned");
        guard
            .list()
            .into_iter()
            .map(|def| {
                let eval = guard.evaluate(def.key.as_str(), &ctx);
                (def.clone(), eval)
            })
            .collect()
    }

    /// Evaluates a flag against an explicit simulation context (used by Ops Live Evaluator).
    #[must_use]
    pub fn evaluate_simulated(
        &self,
        key: &str,
        tenant_id: &str,
        principal_slug: &str,
        roles: &[RoleName],
    ) -> FlagEvaluation {
        self.sync_from_valkey_if_stale(false);
        let ctx = FlagEvalContext {
            tenant_id,
            principal_slug,
            actor_id: principal_slug,
            effective_roles: roles,
        };
        let guard = self
            .registry
            .read()
            .expect("feature flags lock poisoned");
        guard.evaluate(key, &ctx)
    }

    /// Returns a cloned snapshot of all registered flag definitions.
    #[must_use]
    pub fn list_definitions(&self) -> Vec<FeatureFlagDef> {
        self.sync_from_valkey_if_stale(false);
        let guard = self
            .registry
            .read()
            .expect("feature flags lock poisoned");
        guard.list().into_iter().cloned().collect()
    }

    /// Returns a cloned flag definition by key.
    #[must_use]
    pub fn get_definition(&self, key: &FlagKey) -> Option<FeatureFlagDef> {
        self.sync_from_valkey_if_stale(false);
        let guard = self
            .registry
            .read()
            .expect("feature flags lock poisoned");
        guard.get(key).cloned()
    }

    /// Upserts a flag definition and persists the updated state to Valkey and `PostgreSQL`.
    pub fn upsert_and_persist(&self, def: FeatureFlagDef) -> FeatureFlagDef {
        // Pull any peer replica mutations before overwriting the shared Valkey snapshot.
        self.sync_from_valkey_if_stale(true);

        let (snapshot_json, single_json, key_str, updated_by, updated_at) = {
            let mut guard = self
                .registry
                .write()
                .expect("feature flags lock poisoned");
            let single = def.to_json_value().to_compact_string();
            let k = def.key.as_str().to_owned();
            let by = def.updated_by.clone();
            let ts = def.updated_at_unix;
            guard.upsert(def.clone());
            (guard.to_json_string(), single, k, by, ts)
        };

        let remote_ver = self
            .valkey
            .get(VALKEY_FEATURE_FLAGS_VERSION_KEY)
            .ok()
            .flatten()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let local_ver = self.last_synced_version.load(Ordering::Acquire);
        let next_ver = remote_ver.max(local_ver).saturating_add(1).max(1);

        let _ = self
            .valkey
            .set(VALKEY_FEATURE_FLAGS_KEY, &snapshot_json, None);
        let _ = self
            .valkey
            .set(VALKEY_FEATURE_FLAGS_VERSION_KEY, &next_ver.to_string(), None);
        self.last_synced_version.store(next_ver, Ordering::Release);
        self.last_checked_ms.store(now_unix_ms(), Ordering::Relaxed);
        let _ = self.pg.execute_tx(
            "portico_kernel",
            vec![
                (
                    "CREATE TABLE IF NOT EXISTS portico_kernel.feature_flags (flag_key TEXT PRIMARY KEY, definition_json TEXT NOT NULL, updated_by TEXT NOT NULL, updated_at_unix BIGINT NOT NULL)".to_owned(),
                    Vec::new(),
                ),
                (
                    "INSERT INTO portico_kernel.feature_flags (flag_key, definition_json, updated_by, updated_at_unix) VALUES ($1, $2, $3, $4) ON CONFLICT (flag_key) DO UPDATE SET definition_json = EXCLUDED.definition_json, updated_by = EXCLUDED.updated_by, updated_at_unix = EXCLUDED.updated_at_unix".to_owned(),
                    vec![
                        SqlParam::Str(key_str),
                        SqlParam::Str(single_json),
                        SqlParam::Str(updated_by),
                        SqlParam::Int(i64::try_from(updated_at).unwrap_or(0)),
                    ],
                ),
            ],
            Vec::new(),
        );
        def
    }

    /// Returns whether an env override is active for `key`.
    #[must_use]
    pub fn env_override_for(&self, key: &FlagKey) -> Option<FlagState> {
        let guard = self
            .registry
            .read()
            .expect("feature flags lock poisoned");
        guard.env_overrides().get(key).copied()
    }
}

fn effective_roles_for(resolved: &ResolvedPrincipal) -> Vec<RoleName> {
    RoleRegistry::default_portico()
        .effective_roles(&resolved.subject_roles)
        .into_iter()
        .collect()
}

/// Maps well-known portal routes to their owning visibility feature flag key.
#[must_use]
pub fn route_flag_key(path: &str) -> Option<&'static str> {
    if path == "/search" || path.starts_with("/search/") {
        Some("slice.search")
    } else if path == "/markets" || path.starts_with("/markets/") {
        Some("slice.markets")
    } else if path == "/trades-10m" || path.starts_with("/trades-10m/") {
        Some("slice.trades_10m")
    } else if path == "/catalog" || path.starts_with("/catalog/") {
        Some("slice.data_catalog")
    } else if path == "/marketplace" || path.starts_with("/marketplace/") {
        Some("slice.data_marketplace")
    } else if path == "/semantic" || path.starts_with("/semantic/") {
        Some("slice.semantic_layer")
    } else if path == "/sql-workbench" || path.starts_with("/sql-workbench/") {
        Some("slice.sql_workbench")
    } else if path == "/desk-brief" || path.starts_with("/desk-brief/") {
        Some("slice.desk_brief")
    } else if path == "/exec-pulse"
        || path.starts_with("/exec-pulse/")
        || path == "/execution-pulse"
        || path.starts_with("/execution-pulse/")
    {
        Some("slice.execution_pulse")
    } else if path == "/venue-depth" || path.starts_with("/venue-depth/") {
        Some("slice.venue_depth")
    } else if path == "/access" || path.starts_with("/access/") {
        Some("slice.access_requests")
    } else {
        None
    }
}

/// Maps optional/hidden capability slices to their `ui.nav.*` visibility feature flag.
#[must_use]
pub fn widget_slice_visibility_flag(slice_id: &str) -> Option<&'static str> {
    match slice_id {
        "markets" | "legacy_risk" => Some("ui.nav.markets"),
        "trades_10m" => Some("ui.nav.trades_10m"),
        "desk_brief" => Some("ui.nav.desk_brief"),
        "execution_pulse" => Some("ui.nav.execution_pulse"),
        "venue_depth" => Some("ui.nav.venue_depth"),
        _ => None,
    }
}

/// Returns `true` when widgets from `slice_id` are visible for `resolved` under both
/// `slice.<id>` and any `ui.nav.*` feature flags (defaulting to visible when unregistered).
#[must_use]
pub fn is_widget_slice_visible(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
    slice_id: &str,
) -> bool {
    let slice_flag = format!("slice.{slice_id}");
    if !state
        .feature_flags()
        .is_enabled_or(&slice_flag, resolved, true)
    {
        return false;
    }
    widget_slice_visibility_flag(slice_id)
        .is_none_or(|nav_flag| state.feature_flags().is_enabled_or(nav_flag, resolved, true))
}

/// Standard fail-closed `403 ERR_FEATURE_DISABLED` JSON response for API and MCP endpoints.
#[must_use]
pub fn feature_disabled_json_response(eval: &FlagEvaluation) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "ok": false,
            "error_code": "ERR_FEATURE_DISABLED",
            "flag": eval.key,
            "reason": eval.reason.summary(),
            "error": format!(
                "Feature '{}' is disabled for this session ({}).",
                eval.key,
                eval.reason.summary()
            ),
        })),
    )
        .into_response()
}

/// Standard fail-closed `404` HTML page rendered inside the portal shell when a slice route is disabled.
#[must_use]
pub fn render_feature_disabled_page(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
    eval: &FlagEvaluation,
    active_path: &str,
) -> Response {
    let home_href = PortalHref::for_resolved(resolved, "/home").into_string();
    let ops_href = PortalHref::for_resolved(resolved, "/ops").into_string();
    let body = crate::generated::shell_views::render_feature_disabled_card_html(
        crate::generated::shell_views::FeatureDisabledModel {
            flag_key: eval.key.clone(),
            reason: eval.reason.summary(),
            tenant_id: resolved.tenant_id.clone(),
            principal_slug: resolved.principal_slug.clone(),
            home_href,
            ops_href,
            show_ops_cta: resolved.is_governor(),
        },
    );
    let html: Html<String> = state.render_shell_html(
        resolved,
        active_path,
        "Feature Disabled",
        "Portal",
        "Feature Disabled",
        "",
        CompositionPolicy::Fixed,
        None,
        &body,
    );
    (StatusCode::NOT_FOUND, html).into_response()
}

fn require_governor(state: &PortalState, resolved: &ResolvedPrincipal) -> Result<(), Response> {
    check_governor_access(state, resolved, true).map_err(|(code, reason)| {
        (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error_code": code,
                "error": reason,
            })),
        )
            .into_response()
    })
}

fn require_portal_engineer_for_ui_debug(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
) -> Result<(), Response> {
    if state.can_toggle_dev_diagnostics(resolved) {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_PORTAL_ENGINEER_REQUIRED",
                "error": "Feature flag PORTAL_UI_DEBUG is visible and changeable only by Portal Engineers.",
            })),
        )
            .into_response())
    }
}

fn require_flag_manager(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
    key: &FlagKey,
) -> Result<(), Response> {
    if key.as_str() == FLAG_PORTAL_UI_DEBUG {
        require_portal_engineer_for_ui_debug(state, resolved)
    } else {
        require_governor(state, resolved)
    }
}

fn record_flag_audit(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
    resource: &str,
    message: &str,
) -> u64 {
    let action = ActionName::parse("Action::ManageFeatureFlags")
        .unwrap_or_else(|_| ActionName::parse("Action::ViewAudit").expect("valid action"));
    let rec = state.audit.record_for_principal(
        &resolved.principal,
        action,
        resource,
        AuditDecision::Allow,
        Vec::new(),
        message,
    );
    state.broadcast_sse(PortalSseEvent::AuditUpdated {
        audit_count: state.audit.len(),
        latest_sequence: rec.sequence,
        message: message.to_owned(),
    });
    rec.sequence
}

// ---------------------------------------------------------------------------
// JSON Serialization Helpers
// ---------------------------------------------------------------------------

fn serialize_flag_def(
    def: &FeatureFlagDef,
    eval: &FlagEvaluation,
    env_override: Option<FlagState>,
) -> serde_json::Value {
    let tenant_overrides: BTreeMap<&str, String> = def
        .targeting
        .tenant_overrides
        .iter()
        .map(|(k, v)| (k.as_str(), v.to_wire_string()))
        .collect();
    let role_overrides: BTreeMap<&str, String> = def
        .targeting
        .role_overrides
        .iter()
        .map(|(k, v)| (k.as_str(), v.to_wire_string()))
        .collect();
    serde_json::json!({
        "key": def.key.as_str(),
        "label": def.label,
        "description": def.description,
        "scope": def.scope.as_str(),
        "scope_label": def.scope.label(),
        "default_state": def.targeting.default_state.to_wire_string(),
        "default_badge": def.targeting.default_state.badge_label(),
        "kill_switch": def.targeting.kill_switch,
        "env_override": env_override.map(FlagState::to_wire_string),
        "tenant_overrides": tenant_overrides,
        "role_overrides": role_overrides,
        "principal_overrides": def.targeting.principal_overrides,
        "updated_by": def.updated_by,
        "updated_at_unix": def.updated_at_unix,
        "evaluated": {
            "enabled": eval.enabled,
            "reason": eval.reason.summary(),
        },
    })
}

// ---------------------------------------------------------------------------
// HTTP Handlers (`/api/feature-flags` & `/api/ops/feature-flags/*`)
// ---------------------------------------------------------------------------

/// `GET /api/feature-flags` — Returns the caller's evaluated flags (plus full targeting definitions
/// for authenticated Governors).
pub async fn api_feature_flags_list(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let ctx = match state.resolve_request_context(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(c) => c,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    let resolved = ctx.resolved();
    let store = state.feature_flags();
    let is_portal_eng = state.can_toggle_dev_diagnostics(resolved);
    let detailed: Vec<(FeatureFlagDef, FlagEvaluation)> = store
        .evaluate_all_detailed_for(resolved)
        .into_iter()
        .filter(|(def, _)| is_portal_eng || def.key.as_str() != FLAG_PORTAL_UI_DEBUG)
        .collect();
    let flags_map: BTreeMap<String, bool> = detailed
        .iter()
        .map(|(def, eval)| (def.key.as_str().to_owned(), eval.enabled))
        .collect();
    let evaluations: Vec<serde_json::Value> = detailed
        .iter()
        .map(|(def, eval)| {
            serde_json::json!({
                "key": def.key.as_str(),
                "label": def.label,
                "scope": def.scope.as_str(),
                "enabled": eval.enabled,
                "reason": eval.reason.summary(),
            })
        })
        .collect();
    let is_gov = resolved.is_governor();
    let can_manage_general = is_gov || is_portal_eng;
    let definitions: Vec<serde_json::Value> = if can_manage_general {
        detailed
            .iter()
            .filter(|(def, _)| {
                if def.key.as_str() == FLAG_PORTAL_UI_DEBUG {
                    is_portal_eng
                } else {
                    can_manage_general
                }
            })
            .map(|(def, eval)| serialize_flag_def(def, eval, store.env_override_for(&def.key)))
            .collect()
    } else {
        Vec::new()
    };

    Json(serde_json::json!({
        "ok": true,
        "principal": resolved.principal_slug.as_str(),
        "tenant": resolved.tenant_id.as_str(),
        "can_manage": can_manage_general && !resolved.read_only,
        "can_manage_portal_ui_debug": is_portal_eng && !resolved.read_only,
        "flags": flags_map,
        "evaluations": evaluations,
        "definitions": definitions,
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct EvaluateFlagQuery {
    pub principal: Option<String>,
    pub tenant: Option<String>,
    pub key: String,
    pub target_principal: Option<String>,
    pub target_tenant: Option<String>,
    pub target_roles: Option<String>,
}

/// `GET /api/ops/feature-flags/evaluate` — Governor-only live simulator to preview evaluation
/// for any `(principal, tenant, roles)` tuple.
pub async fn api_ops_feature_flag_evaluate(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<EvaluateFlagQuery>,
) -> Response {
    let ctx = match state.resolve_request_context(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(c) => c,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    if FlagKey::parse(&q.key)
        .ok()
        .is_some_and(|k| k.as_str() == FLAG_PORTAL_UI_DEBUG)
    {
        if let Err(resp) = require_portal_engineer_for_ui_debug(&state, ctx.resolved()) {
            return resp;
        }
    } else if let Err(resp) = require_governor(&state, ctx.resolved()) {
        return resp;
    }

    let target_slug = q
        .target_principal
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| ctx.principal_slug());
    let target_tenant = TenantId::normalize(q.target_tenant.as_deref().or(Some(ctx.tenant().as_str())));

    let roles: Vec<RoleName> = if let Some(raw_roles) = q
        .target_roles
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let parsed: Vec<RoleName> = raw_roles
            .split(',')
            .filter_map(|r| RoleName::parse(r.trim()).ok())
            .collect();
        RoleRegistry::default_portico()
            .effective_roles(&parsed)
            .into_iter()
            .collect()
    } else {
        let dev_target = state.resolve_dev_principal(Some(target_slug));
        effective_roles_for(&dev_target)
    };

    let eval = state.feature_flags().evaluate_simulated(
        &q.key,
        target_tenant.as_str(),
        target_slug,
        &roles,
    );
    let bucket = deterministic_rollout_bucket(&eval.key, target_tenant.as_str(), target_slug);
    Json(serde_json::json!({
        "ok": true,
        "key": eval.key,
        "target_principal": target_slug,
        "target_tenant": target_tenant.as_str(),
        "target_roles": roles.iter().map(RoleName::as_str).collect::<Vec<_>>(),
        "bucket": bucket,
        "enabled": eval.enabled,
        "reason": eval.reason.summary(),
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct CreateFeatureFlagRequest {
    pub key: String,
    pub label: Option<String>,
    pub description: Option<String>,
    pub scope: Option<String>,
    pub default_state: Option<String>,
    #[serde(default)]
    pub kill_switch: bool,
}

/// `POST /api/ops/feature-flags` — Governor-only creation of a new feature flag definition.
pub async fn api_ops_feature_flag_create(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
    Json(body): Json<CreateFeatureFlagRequest>,
) -> Response {
    let auth_ctx = match state.resolve_request_context(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(c) => c,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    let writable_ctx = match auth_ctx.require_writable() {
        Ok(w) => w,
        Err(err) => return err.into_http_response(),
    };
    let resolved = writable_ctx.resolved();
    let key = match FlagKey::parse(&body.key) {
        Ok(k) => k,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_INVALID_FLAG_KEY",
                    "error": err.to_string(),
                })),
            )
                .into_response();
        }
    };
    if let Err(resp) = require_flag_manager(&state, resolved, &key) {
        return resp;
    }
    let scope = match body
        .scope
        .as_deref()
        .map_or(Ok(FlagScope::UiSurface), FlagScope::parse)
    {
        Ok(s) => s,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_INVALID_FLAG_SCOPE",
                    "error": err.to_string(),
                })),
            )
                .into_response();
        }
    };
    let default_state = match body
        .default_state
        .as_deref()
        .map_or(Ok(FlagState::Disabled), FlagState::parse)
    {
        Ok(s) => s,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_INVALID_FLAG_STATE",
                    "error": err.to_string(),
                })),
            )
                .into_response();
        }
    };

    let label = body
        .label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(key.as_str())
        .to_owned();
    let description = body
        .description
        .as_deref()
        .map_or("", str::trim)
        .to_owned();

    let mut def = FeatureFlagDef::new(key, label, description, scope, default_state);
    def.targeting.kill_switch = body.kill_switch;
    resolved.principal.actor_id().clone_into(&mut def.updated_by);
    def.updated_at_unix = now_unix();

    let saved = state.feature_flags().upsert_and_persist(def);
    let eval = state.feature_flags().evaluate_for(saved.key.as_str(), resolved);
    let seq = record_flag_audit(
        &state,
        resolved,
        &format!("feature_flag:{}", saved.key.as_str()),
        &format!(
            "created feature flag '{}' (scope={}, default={})",
            saved.key.as_str(),
            saved.scope.as_str(),
            saved.targeting.default_state.to_wire_string()
        ),
    );
    state.broadcast_sse(PortalSseEvent::FeatureFlagsUpdated {
        flag_key: saved.key.as_str().to_owned(),
        action: "created".to_owned(),
        actor: resolved.principal_slug.clone(),
        default_state: saved.targeting.default_state.to_wire_string(),
    });

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "ok": true,
            "message": format!("Registered feature flag '{}' (Audit #{seq})", saved.key.as_str()),
            "audit_sequence": seq,
            "flag": serialize_flag_def(
                &saved,
                &eval,
                state.feature_flags().env_override_for(&saved.key),
            ),
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct UpdateFeatureFlagRequest {
    pub label: Option<String>,
    pub description: Option<String>,
    pub scope: Option<String>,
    pub default_state: Option<String>,
    pub kill_switch: Option<bool>,
    pub tenant_overrides: Option<BTreeMap<String, String>>,
    pub role_overrides: Option<BTreeMap<String, String>>,
    pub principal_overrides: Option<BTreeMap<String, bool>>,
}

/// `PUT /api/ops/feature-flags/{key}` — Governor-only update of flag state, kill switch,
/// and tenant/role/principal overrides.
pub async fn api_ops_feature_flag_update(
    State(state): State<PortalState>,
    Path(raw_key): Path<String>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
    Json(body): Json<UpdateFeatureFlagRequest>,
) -> Response {
    let auth_ctx = match state.resolve_request_context(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(c) => c,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    let writable_ctx = match auth_ctx.require_writable() {
        Ok(w) => w,
        Err(err) => return err.into_http_response(),
    };
    let resolved = writable_ctx.resolved();
    let key = match FlagKey::parse(&raw_key) {
        Ok(k) => k,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_INVALID_FLAG_KEY",
                    "error": err.to_string(),
                })),
            )
                .into_response();
        }
    };
    if let Err(resp) = require_flag_manager(&state, resolved, &key) {
        return resp;
    }

    let Some(mut def) = state.feature_flags().get_definition(&key) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_FLAG_NOT_FOUND",
                "error": format!("feature flag '{}' not found", key.as_str()),
            })),
        )
            .into_response();
    };

    if let Some(lbl) = body.label.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        lbl.clone_into(&mut def.label);
    }
    if let Some(desc) = body.description {
        desc.trim().clone_into(&mut def.description);
    }
    if let Some(raw_scope) = body.scope.as_deref() {
        match FlagScope::parse(raw_scope) {
            Ok(sc) => def.scope = sc,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "ok": false,
                        "error_code": "ERR_INVALID_FLAG_SCOPE",
                        "error": err.to_string(),
                    })),
                )
                    .into_response();
            }
        }
    }
    if let Some(raw_state) = body.default_state.as_deref() {
        match FlagState::parse(raw_state) {
            Ok(st) => def.targeting.default_state = st,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "ok": false,
                        "error_code": "ERR_INVALID_FLAG_STATE",
                        "error": err.to_string(),
                    })),
                )
                    .into_response();
            }
        }
    }
    if let Some(ks) = body.kill_switch {
        def.targeting.kill_switch = ks;
    }
    if let Some(raw_tenants) = body.tenant_overrides {
        let mut parsed = BTreeMap::new();
        for (tk, tv) in raw_tenants {
            let tid = TenantId::normalize(Some(&tk));
            match FlagState::parse(&tv) {
                Ok(st) => {
                    parsed.insert(tid.into_string(), st);
                }
                Err(err) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({
                            "ok": false,
                            "error_code": "ERR_INVALID_FLAG_STATE",
                            "error": format!("tenant '{tk}': {err}"),
                        })),
                    )
                        .into_response();
                }
            }
        }
        def.targeting.tenant_overrides = parsed;
    }
    if let Some(raw_roles) = body.role_overrides {
        let mut parsed = BTreeMap::new();
        for (rk, rv) in raw_roles {
            let role_name = match RoleName::parse(rk.trim()) {
                Ok(rn) => rn,
                Err(err) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({
                            "ok": false,
                            "error_code": "ERR_INVALID_ROLE",
                            "error": format!("invalid role '{rk}': {err}"),
                        })),
                    )
                        .into_response();
                }
            };
            match FlagState::parse(&rv) {
                Ok(st) => {
                    parsed.insert(role_name.as_str().to_owned(), st);
                }
                Err(err) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({
                            "ok": false,
                            "error_code": "ERR_INVALID_FLAG_STATE",
                            "error": format!("role '{rk}': {err}"),
                        })),
                    )
                        .into_response();
                }
            }
        }
        def.targeting.role_overrides = parsed;
    }
    if let Some(raw_principals) = body.principal_overrides {
        def.targeting.principal_overrides = raw_principals
            .into_iter()
            .filter_map(|(pk, enabled)| {
                let clean = pk.trim().to_ascii_lowercase();
                (!clean.is_empty()).then_some((clean, enabled))
            })
            .collect();
    }

    resolved.principal.actor_id().clone_into(&mut def.updated_by);
    def.updated_at_unix = now_unix();

    let saved = state.feature_flags().upsert_and_persist(def);
    let eval = state.feature_flags().evaluate_for(saved.key.as_str(), resolved);
    let seq = record_flag_audit(
        &state,
        resolved,
        &format!("feature_flag:{}", saved.key.as_str()),
        &format!(
            "updated feature flag '{}' (default={}, kill_switch={}, tenants={}, roles={}, principals={})",
            saved.key.as_str(),
            saved.targeting.default_state.to_wire_string(),
            saved.targeting.kill_switch,
            saved.targeting.tenant_overrides.len(),
            saved.targeting.role_overrides.len(),
            saved.targeting.principal_overrides.len(),
        ),
    );
    state.broadcast_sse(PortalSseEvent::FeatureFlagsUpdated {
        flag_key: saved.key.as_str().to_owned(),
        action: "updated".to_owned(),
        actor: resolved.principal_slug.clone(),
        default_state: saved.targeting.default_state.to_wire_string(),
    });

    Json(serde_json::json!({
        "ok": true,
        "audit_sequence": seq,
        "flag": serialize_flag_def(
            &saved,
            &eval,
            state.feature_flags().env_override_for(&saved.key),
        ),
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct ClearOverridesQuery {
    pub principal: Option<String>,
    pub tenant: Option<String>,
    pub layer: Option<String>,
    pub target: Option<String>,
}

/// `DELETE /api/ops/feature-flags/{key}/overrides` — Governor-only clearing of one or all targeting overrides.
pub async fn api_ops_feature_flag_clear_overrides(
    State(state): State<PortalState>,
    Path(raw_key): Path<String>,
    headers: HeaderMap,
    Query(q): Query<ClearOverridesQuery>,
) -> Response {
    let auth_ctx = match state.resolve_request_context(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(c) => c,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    let writable_ctx = match auth_ctx.require_writable() {
        Ok(w) => w,
        Err(err) => return err.into_http_response(),
    };
    let resolved = writable_ctx.resolved();
    let key = match FlagKey::parse(&raw_key) {
        Ok(k) => k,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_INVALID_FLAG_KEY",
                    "error": err.to_string(),
                })),
            )
                .into_response();
        }
    };
    if let Err(resp) = require_flag_manager(&state, resolved, &key) {
        return resp;
    }
    let Some(mut def) = state.feature_flags().get_definition(&key) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_FLAG_NOT_FOUND",
                "error": format!("feature flag '{}' not found", key.as_str()),
            })),
        )
            .into_response();
    };

    match (q.layer.as_deref(), q.target.as_deref()) {
        (Some("tenant"), Some(t)) => {
            def.targeting
                .tenant_overrides
                .remove(TenantId::normalize(Some(t)).as_str());
        }
        (Some("role"), Some(r)) => {
            def.targeting
                .role_overrides
                .remove(&r.trim().to_ascii_lowercase());
        }
        (Some("principal"), Some(p)) => {
            def.targeting
                .principal_overrides
                .remove(&p.trim().to_ascii_lowercase());
        }
        _ => {
            def.targeting.tenant_overrides.clear();
            def.targeting.role_overrides.clear();
            def.targeting.principal_overrides.clear();
        }
    }

    resolved.principal.actor_id().clone_into(&mut def.updated_by);
    def.updated_at_unix = now_unix();
    let saved = state.feature_flags().upsert_and_persist(def);
    let eval = state.feature_flags().evaluate_for(saved.key.as_str(), resolved);
    let seq = record_flag_audit(
        &state,
        resolved,
        &format!("feature_flag:{}", saved.key.as_str()),
        &format!("cleared overrides on feature flag '{}'", saved.key.as_str()),
    );
    state.broadcast_sse(PortalSseEvent::FeatureFlagsUpdated {
        flag_key: saved.key.as_str().to_owned(),
        action: "overrides_cleared".to_owned(),
        actor: resolved.principal_slug.clone(),
        default_state: saved.targeting.default_state.to_wire_string(),
    });

    Json(serde_json::json!({
        "ok": true,
        "audit_sequence": seq,
        "flag": serialize_flag_def(
            &saved,
            &eval,
            state.feature_flags().env_override_for(&saved.key),
        ),
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use portico_kernel::{InMemoryPgBackend, InMemoryValkeyBackend};

    #[test]
    fn multi_replica_feature_flag_toggle_syncs_through_shared_valkey() {
        let shared_valkey: Arc<dyn ValkeyBackend> = Arc::new(InMemoryValkeyBackend::new());
        let pg: Arc<dyn PgBackend> = Arc::new(InMemoryPgBackend::new());
        let empty_registry = SliceRegistry {
            slices: Vec::new(),
            evaluator: portico_core::CedarEvaluator::new(
                portico_core::PolicySet::default(),
                RoleRegistry::default_portico(),
            ),
        };

        let replica_a =
            PortalFeatureFlagStore::initialize(&empty_registry, shared_valkey.clone(), pg.clone());
        let replica_b =
            PortalFeatureFlagStore::initialize(&empty_registry, shared_valkey, pg);

        let demo_seed = r#"{"flags":[{"key":"ui.demo_guide","label":"Guided Demo","description":"Demo drawer","scope":"ui_surface","default_state":"disabled"}]}"#;
        replica_a.seed_missing_from_json(demo_seed).expect("seed a");
        replica_b.seed_missing_from_json(demo_seed).expect("seed b");

        let key = FlagKey::parse("ui.demo_guide").expect("valid key");
        assert_eq!(
            replica_b
                .get_definition(&key)
                .expect("demo flag on b")
                .targeting
                .default_state,
            FlagState::Disabled
        );

        // Replica A toggles ui.demo_guide ON (simulating Fly Machine 1 handling PUT)
        let mut enabled_def = replica_a.get_definition(&key).expect("demo flag on a");
        enabled_def.targeting.default_state = FlagState::Enabled;
        replica_a.upsert_and_persist(enabled_def);

        // Replica B immediately observes the toggle via Valkey version sync (simulating Fly Machine 2 handling next GET)
        replica_b.sync_from_valkey_if_stale(true);
        assert_eq!(
            replica_b
                .get_definition(&key)
                .expect("demo flag on b after sync")
                .targeting
                .default_state,
            FlagState::Enabled
        );
    }
}
