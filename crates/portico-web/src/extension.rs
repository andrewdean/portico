use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;

use axum::Router;
use portico_core::{AuthorizedGrant, PersonaId, RevocationStore, ServiceActionSpec};
use portico_kernel::{SearchDocument, SliceContext, SliceError, WorkflowInstanceView};
use serde::{Deserialize, Serialize};

use crate::handlers::{PortalSseEvent, PortalState};
use crate::persona::{PersonaExperienceMeta, PersonaExperienceSpec};
use crate::principal::{DevPrincipalSpec, ResolvedPrincipal};

/// Brand and chrome customization for a `Portico` Portal instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortalBrand {
    pub name: String,
    pub subtitle: String,
    pub logo_src: String,
    pub favicon_src: String,
    pub home_path: String,
    #[serde(default = "default_agent_display_name")]
    pub agent_display_name: String,
    pub extra_stylesheets: Vec<String>,
    #[serde(default)]
    pub preload_fonts: Vec<String>,
    pub nav_label_overrides: BTreeMap<String, String>,
}

fn default_agent_display_name() -> String {
    portico_core::DEFAULT_AGENT_DISPLAY_NAME.to_owned()
}

impl PortalBrand {
    /// Returns the configured AI agent display name (defaults to `"Envoy"`).
    pub fn agent_name(&self) -> &str {
        let trimmed = self.agent_display_name.trim();
        if trimmed.is_empty() {
            portico_core::DEFAULT_AGENT_DISPLAY_NAME
        } else {
            trimmed
        }
    }
}

impl Default for PortalBrand {
    fn default() -> Self {
        Self {
            name: "Portico Portal".to_owned(),
            subtitle: "Topology 2.5".to_owned(),
            logo_src: String::new(),
            favicon_src: String::new(),
            home_path: "/workspace".to_owned(),
            agent_display_name: default_agent_display_name(),
            extra_stylesheets: Vec::new(),
            preload_fonts: Vec::new(),
            nav_label_overrides: BTreeMap::new(),
        }
    }
}

/// Serializable tile descriptor persisted in workspace layouts and templates.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceTileDto {
    #[serde(rename = "tileId")]
    pub tile_id: String,
    #[serde(rename = "widgetId")]
    pub widget_id: String,
    #[serde(default)]
    pub channel: String,
    #[serde(default)]
    pub locked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cols: Option<u8>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attrs: BTreeMap<String, String>,
}

/// Additional domain-provided sidebar & breadcrumb navigation entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortalNavItem {
    pub id: String,
    pub label: String,
    pub path: String,
    pub group: String,
    pub icon: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub badge: Option<String>,
}

/// Three-tier workspace composition policy returned by a `PortalExtension`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkspacePolicy {
    pub org_locked_tiles: Vec<WorkspaceTileDto>,
    pub templates: BTreeMap<String, Vec<WorkspaceTileDto>>,
}

/// Serializable notification item for the Unified Notification Center (`/api/notifications`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationItem {
    pub id: String,
    pub category: String,
    pub severity: String,
    pub title: String,
    pub body: String,
    pub route: String,
    pub ts_unix: u64,
    pub actionable: bool,
}

/// Boxed async telemetry future returned by [`PortalExtension::ops_extra_telemetry`].
pub type OpsTelemetryFuture<'a> =
    Pin<Box<dyn Future<Output = Vec<(String, serde_json::Value)>> + Send + 'a>>;

/// Structured JSON-RPC error returned by `PortalExtension::dispatch_mcp_tool`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpDispatchError {
    pub code: i32,
    pub message: String,
}

/// Domain extension point for applications built on `portico-web`.
///
/// Every method ships with a safe, domain-neutral default so a minimal portal can
/// boot with [`NoopExtension`] and override only the hooks it needs.
pub trait PortalExtension: Send + Sync + 'static {
    /// Returns selectable dev-mode principals for the top-bar switcher and View-As control.
    fn dev_principals(&self) -> Vec<DevPrincipalSpec> {
        Vec::new()
    }

    /// Optional default AI Agent OBO delegation ID surfaced in governance consoles and SSE status.
    fn default_obo_delegation_id(&self) -> Option<&str> {
        None
    }

    /// Optional initial 24×7 autonomous Envoy mandates seeded on first boot.
    fn default_agent_mandates(&self) -> Vec<portico_agent::AgentMandateRecord> {
        Vec::new()
    }

    /// Mounts application-specific SSR pages, API routes, and WebSocket handlers.
    fn mount_routes(&self, router: Router<PortalState>, _state: &PortalState) -> Router<PortalState> {
        router
    }

    /// Supplies domain search documents indexed by the hybrid dense/sparse RRF search engine.
    fn search_documents(&self, _state: &PortalState) -> Vec<SearchDocument> {
        Vec::new()
    }

    /// Optional zero-leak homonym hint surfaced in the `Cmd+K` quick-search bar when the
    /// caller's query matches an ambiguous term with 2+ accessible perspectives/senses.
    fn search_homonym_hint(
        &self,
        _state: &PortalState,
        _resolved: &ResolvedPrincipal,
        _query: &str,
    ) -> Option<String> {
        None
    }

    /// Supplies additional MCP tool descriptors registered on the portal's [`portico_kernel::McpGateway`]
    /// alongside tools auto-derived from slice manifests (for example, `ontology.*` tools).
    fn extra_mcp_tools(&self) -> Vec<portico_kernel::McpToolSpec> {
        Vec::new()
    }

    /// Dispatches an authorized MCP tool invocation after Cedar, OBO, and HITL verification.
    fn dispatch_mcp_tool(
        &self,
        _state: &PortalState,
        resolved: &ResolvedPrincipal,
        tool_name: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, McpDispatchError> {
        Ok(serde_json::json!({
            "tool": tool_name,
            "executed_by": resolved.principal.actor_id(),
            "arguments": args,
        }))
    }

    /// Returns domain-specific notification entries merged into `GET /api/notifications`.
    fn domain_notifications(
        &self,
        _state: &PortalState,
        _resolved: &ResolvedPrincipal,
    ) -> Vec<serde_json::Value> {
        Vec::new()
    }

    /// Computes Tier-1 org-locked tiles and named workspace templates for a caller.
    fn workspace_policy(
        &self,
        _resolved: &ResolvedPrincipal,
        _allowed_widget_ids: &BTreeSet<String>,
    ) -> WorkspacePolicy {
        WorkspacePolicy::default()
    }

    /// JSON object serialized into `<script id="portico-shell-config" type="application/json">`.
    fn shell_client_config(&self) -> serde_json::Value {
        serde_json::json!({})
    }

    /// Returns slice-scoped Import Map overrides for Tier-2 scoped Web Components.
    fn scoped_imports_for_slice(&self, _slice_id: &str) -> BTreeMap<String, String> {
        BTreeMap::new()
    }

    /// Handles in-process `PlatformKernel::dispatch_slice` calls for domain slices.
    fn handle_internal_slice_request(
        &self,
        slice_id: &str,
        _ctx: &SliceContext,
        path: &str,
        _body: &str,
        _pending_auth: Option<(AuthorizedGrant, RevocationStore)>,
    ) -> Result<String, SliceError> {
        Ok(serde_json::json!({
            "slice": slice_id,
            "path": path,
            "status": "ok",
        })
        .to_string())
    }

    /// Hook invoked after an OBO delegation is revoked or restored (e.g., to push signed webhooks).
    fn on_revocation_changed(
        &self,
        _state: &PortalState,
        _delegation_id: &str,
        _revoked: bool,
    ) {
    }

    /// Optional additional telemetry sections merged into `GET /api/ops/summary`.
    fn ops_extra_telemetry<'a>(
        &'a self,
        _state: &'a PortalState,
        _resolved: &'a ResolvedPrincipal,
    ) -> OpsTelemetryFuture<'a> {
        Box::pin(async { Vec::new() })
    }

    /// Optional domain/slice Prometheus exposition metrics appended to `GET /metrics`.
    /// Must follow standard Prometheus text exposition format (`# HELP`, `# TYPE`, metric lines).
    fn extra_prometheus_metrics(&self, _state: &PortalState) -> String {
        String::new()
    }

    /// Additional ESM widget entry URLs loaded by the portal shell alongside manifest widgets.
    fn extra_widget_entries(&self) -> Vec<String> {
        vec!["/static/gen/SearchBar.js".to_owned()]
    }

    /// Optional additional application-level navigation items rendered inside matching sidebar groups.
    fn extra_nav_items(
        &self,
        _state: &PortalState,
        _resolved: &ResolvedPrincipal,
    ) -> Vec<PortalNavItem> {
        Vec::new()
    }

    /// Default column names evaluated in Cedar Policy Playground What-If & Draft Diff simulations
    /// when the caller omits an explicit `columns` list for `resource`.
    fn default_columns_for_resource(&self, _resource: &str) -> Vec<String> {
        Vec::new()
    }

    /// Declares the persona landing experiences available for role-based resolution (`/home`).
    fn persona_experiences(&self) -> Vec<PersonaExperienceMeta> {
        Vec::new()
    }

    /// Builds the structured landing page specification for `persona_id` scoped to `resolved`.
    fn build_persona_experience(
        &self,
        _state: &PortalState,
        _resolved: &ResolvedPrincipal,
        _persona_id: &PersonaId,
    ) -> Option<PersonaExperienceSpec> {
        None
    }

    /// Seeds runtime data-driven Cedar roles into `state` (`RoleRegistry` + Valkey + `PostgreSQL`).
    fn seed_roles(&self, _state: &PortalState) {}

    /// Supplies optional portal-level Cedar policy bundles (`(bundle_id, raw_cedar)`) merged into
    /// the live Cedar evaluator alongside vertical-slice policies (e.g. `portal_engineer` Dev Harness policies).
    fn portal_cedar_policies(&self) -> Vec<(String, String)> {
        Vec::new()
    }

    /// Seeds the organizational domain & sub-domain taxonomy plus role assignments into `state.taxonomy()`.
    fn seed_taxonomy(&self, _state: &PortalState) {}

    /// Seeds the user directory (full names, unique profanity-safe initials, metadata) into `state.users()`.
    fn seed_users(&self, _state: &PortalState) {}

    /// Seeds initial workflow definitions and bootstrap instances into `state.workflow_store()`.
    fn seed_workflows(&self, _state: &PortalState) {}

    /// Seeds domain-specific feature flags into `state.feature_flags()`.
    fn seed_feature_flags(&self, _state: &PortalState) {}

    /// Executes a workflow [`ServiceActionSpec`] emitted when a workflow advances through a `ServiceTask`.
    ///
    /// Return `Ok(details_json)` on success; `portico-web` records an immutable `AuditRecord`
    /// and broadcasts SSE updates automatically.
    fn execute_workflow_service_action(
        &self,
        state: &PortalState,
        resolved: &ResolvedPrincipal,
        instance: &WorkflowInstanceView,
        action: &ServiceActionSpec,
    ) -> Result<serde_json::Value, String> {
        execute_default_workflow_service_action(state, resolved, instance, action)
    }

    /// Hook invoked whenever a workflow instance starts, advances, completes, or changes status.
    ///
    /// Extensions can override this to auto-sync dependent records (such as Demand backlog items)
    /// without coupling `portico-web` to application slices.
    fn on_workflow_instance_updated(
        &self,
        _state: &PortalState,
        _resolved: &ResolvedPrincipal,
        _instance: &WorkflowInstanceView,
    ) {
    }

    /// Resets application-level in-memory demo stores back to their deterministic initial seed.
    ///
    /// Invoked exclusively by `POST /api/demo/reset` when `PORTICO_DEMO_MODE=1` is enabled.
    /// Returns the list of domain store names that were cleared/re-seeded.
    fn reset_demo_state(&self, _state: &PortalState) -> Vec<String> {
        Vec::new()
    }
}

/// Brand-neutral default handler for workflow [`ServiceActionSpec`] executions.
///
/// Extensions overriding [`PortalExtension::execute_workflow_service_action`] can delegate
/// unhandled variants back to this helper.
pub fn execute_default_workflow_service_action(
    state: &PortalState,
    _resolved: &ResolvedPrincipal,
    instance: &WorkflowInstanceView,
    action: &ServiceActionSpec,
) -> Result<serde_json::Value, String> {
    let instance_id = instance.snapshot.instance_id.as_str();
    match action {
        ServiceActionSpec::PromoteCanary {
            widget_id,
            target_ring,
        } => {
            let entry = state.apply_canary_ring_promotion(widget_id, target_ring)?;
            state.broadcast_sse(PortalSseEvent::CanaryUpdated {
                widget_id: entry.widget_id.clone(),
                active_ring: entry.active_ring.clone(),
                canary_percent: entry.canary_percent,
                message: format!(
                    "Workflow {instance_id} promoted widget '{}' to '{}' ring ({}%)",
                    entry.widget_id, entry.active_ring, entry.canary_percent
                ),
            });
            state.broadcast_workflow_updated(instance_id, "service_action_promote_canary");
            Ok(serde_json::json!({
                "executed": "promote_canary",
                "widget_id": entry.widget_id,
                "target_ring": target_ring,
                "active_ring": entry.active_ring,
                "canary_percent": entry.canary_percent,
                "status": "applied",
            }))
        }
        ServiceActionSpec::EmitOutboxEvent { topic } => {
            state.broadcast_workflow_updated(instance_id, "service_action_emit_outbox_event");
            Ok(serde_json::json!({
                "executed": "emit_outbox_event",
                "topic": topic,
                "status": "emitted",
            }))
        }
        ServiceActionSpec::PromoteCedarPolicy => Ok(serde_json::json!({
            "executed": "promote_cedar_policy",
            "status": "acknowledged",
        })),
        ServiceActionSpec::GrantDatasetAccess => Ok(serde_json::json!({
            "executed": "grant_dataset_access",
            "status": "acknowledged",
        })),
        ServiceActionSpec::InvokeSliceWebhook { slice_id, path } => Ok(serde_json::json!({
            "executed": "invoke_slice_webhook",
            "slice_id": slice_id.as_str(),
            "path": path,
            "status": "acknowledged",
        })),
        ServiceActionSpec::PromoteScript { script_id } => {
            state.broadcast_workflow_updated(instance_id, "service_action_promote_script");
            Ok(serde_json::json!({
                "executed": "promote_script",
                "script_id": script_id,
                "status": "promoted",
            }))
        }
    }
}

/// Zero-configuration default [`PortalExtension`] for standalone or test portals.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopExtension;

impl PortalExtension for NoopExtension {}
