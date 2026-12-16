use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::path::{Path as FsPath, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use portico_core::{
    ActionName, AuditDecision, AuditLedger, AuthPipeline, AuthorizedGrant, CapError,
    CapabilityManifest, CedarEvaluator, ColumnName, CompositionPolicy, DatasetId, DelegationId,
    PolicySet, RevocationStore, RlsPredicate, RoleName, RoleRegistry, ServiceTransport, SliceId,
    WidgetRuntime,
};
use portico_kernel::{
    BackendBundle, BackendReport, BffHeaderSigner, BffSignedContext, CapabilitySlice, HttpMethod,
    HybridSearchEngine, InMemoryPgBackend, JwtClaims, JwtVerifier, KafkaBroker, McpCallRequest,
    McpCallResult, McpGateway, McpToolSpec, OtlpTracer, OutboxRelay, OutboxTarget, PgBackend,
    PlatformKernel, ProxyDispatch, ProxyRoutePlan, RateLimiter, RemoteJwksCache, SearchBackend,
    SliceContext, SliceError, TraceContext, TrustError, ValkeyBackend, WorkflowStore,
    verify_pkce_s256,
};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::BroadcastStream;

use crate::assets::compute_sri_assets;
pub use crate::copilot::api_copilot_chat;
use crate::extension::{McpDispatchError, PortalBrand, PortalExtension, WorkspaceTileDto};
use crate::persona::resolve_active_persona;
use crate::principal::{DevPrincipalSpec, ResolvedPrincipal, normalize_tenant_id};
use crate::registry::SliceRegistry;
use crate::search::execute_hybrid_search_with_backend;
use crate::views::{
    AuditFilterView, PolicySliceView, ShellParams, render_agents_body, render_audit_body,
    render_ops_body, render_policies_body, render_portal_shell, render_workspace_body,
};

pub const DEFAULT_SIGNING_SECRET: &[u8] = b"portico-portal-topology-2-5-hmac-secret-v1";

tokio::task_local! {
    /// Active W3C 32-hex `trace_id` scoped per HTTP request by `trace_and_metrics_middleware`,
    /// automatically correlated onto every `AuditRecord` appended during that request.
    pub static ACTIVE_TRACE_ID: String;

    /// Active per-request cryptographic CSP nonce scoped by `trace_and_metrics_middleware`
    /// and injected into every SSR `<script nonce="...">` tag.
    pub static ACTIVE_CSP_NONCE: String;
}

pub fn generate_csp_nonce() -> String {
    TraceContext::generate().trace_id().to_owned()
}

pub fn active_csp_nonce() -> String {
    ACTIVE_CSP_NONCE
        .try_with(Clone::clone)
        .unwrap_or_else(|_| generate_csp_nonce())
}

type PendingTxAuth = Arc<Mutex<Option<(AuthorizedGrant, RevocationStore)>>>;

struct PortalCapabilitySlice {
    manifest: CapabilityManifest,
    cedar: String,
    pending_auth: PendingTxAuth,
    extension: Arc<dyn PortalExtension>,
}

impl CapabilitySlice for PortalCapabilitySlice {
    fn manifest(&self) -> &CapabilityManifest {
        &self.manifest
    }

    fn cedar_policies(&self) -> &str {
        &self.cedar
    }

    fn scoped_imports(&self) -> BTreeMap<String, String> {
        self.extension
            .scoped_imports_for_slice(self.manifest.id.as_str())
    }

    fn handle_request(
        &self,
        ctx: &SliceContext,
        path: &str,
        body: &str,
    ) -> Result<String, SliceError> {
        let pending = self
            .pending_auth
            .lock()
            .expect("pending_auth lock poisoned")
            .take();
        self.extension.handle_internal_slice_request(
            self.manifest.id.as_str(),
            ctx,
            path,
            body,
            pending,
        )
    }
}

/// Brand-neutral live notification persisted per tenant in Valkey and streamed over SSE.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortalNotification {
    pub id: String,
    pub severity: String,
    pub category: String,
    pub title: String,
    pub message: String,
    pub link: String,
    pub target_roles: Vec<String>,
    pub created_at_unix: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum PortalSseEvent {
    RevocationChanged {
        delegation_id: String,
        revoked: bool,
    },
    AuditUpdated {
        audit_count: usize,
        latest_sequence: u64,
        message: String,
    },
    WidgetRebuilt {
        widget: String,
        path: String,
        version: u64,
    },
    PolicyReloaded {
        slice_id: String,
        generation: u64,
        total_policies: usize,
        action: String,
        proposal_id: String,
        actor: String,
    },
    CanaryRolledBack {
        widget_id: String,
        from_version: String,
        to_version: String,
        error_count: u64,
        reason: String,
    },
    CanaryUpdated {
        widget_id: String,
        active_ring: String,
        canary_percent: u8,
        message: String,
    },
    WorkflowUpdated {
        tenant_id: String,
        instance_id: String,
        action: String,
        step_id: String,
        actor: String,
        open_tasks_count: usize,
    },
    NotificationPushed {
        id: String,
        severity: String,
        category: String,
        title: String,
        message: String,
        link: String,
    },
    FeatureFlagsUpdated {
        flag_key: String,
        action: String,
        actor: String,
        default_state: String,
    },
    /// Datastar `datastar-patch-elements` live DOM morph patch rendered by Roc `Html` DSL.
    PatchElements {
        selector: String,
        mode: String,
        html: String,
    },
}

/// Validated dev-only `?mfe-override=<slice_id>=<url>` descriptor.
/// Strictly allowlists loopback HTTP (`127.0.0.1` / `localhost`) or `/api/dev/*` paths to prevent SSRF.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MfeOverride {
    pub slice_id: String,
    pub manifest_url: String,
}

pub fn parse_mfe_override(raw: Option<&str>) -> Option<MfeOverride> {
    let raw = raw?.trim();
    let (slice_raw, url_raw) = raw.split_once('=')?;
    let slice_id = SliceId::parse(slice_raw.trim()).ok()?;
    let url = url_raw.trim();
    let safe_url = url.starts_with("http://127.0.0.1:")
        || url.starts_with("http://localhost:")
        || url.starts_with("/api/dev/");
    if !safe_url || url.contains("..") || url.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    Some(MfeOverride {
        slice_id: slice_id.as_str().to_owned(),
        manifest_url: url.to_owned(),
    })
}

#[derive(Debug, Default)]
pub struct PortalMetrics {
    pub http_requests: AtomicU64,
    pub proxy_requests: AtomicU64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlotHealthTelemetryRecord {
    pub tile_id: String,
    pub runtime: String,
    pub state: String,
    pub code: String,
    pub message: String,
    pub updated_at_unix: u64,
}

#[derive(Debug, Default)]
pub struct SlotHealthStore {
    pub slots: BTreeMap<String, SlotHealthTelemetryRecord>,
    pub transitions: BTreeMap<String, u64>,
    pub recent: Vec<SlotHealthTelemetryRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RumEventRecord {
    pub kind: String,
    pub widget_id: String,
    pub duration_ms: f64,
    pub code: String,
    pub page: String,
    pub ts_unix: u64,
}

#[derive(Debug, Clone, Default)]
pub struct RumWidgetStats {
    pub mounts: u64,
    pub mount_ms_sum: f64,
    pub mount_ms_max: f64,
    pub mount_samples: Vec<f64>,
    pub errors: u64,
    pub long_tasks: u64,
    pub interactions: u64,
    pub impressions: u64,
    pub removals: u64,
    pub last_seen_unix: u64,
}

#[derive(Debug, Default)]
pub struct RumStore {
    pub total_events: u64,
    pub kind_counts: BTreeMap<String, u64>,
    pub widgets: BTreeMap<String, RumWidgetStats>,
    pub recent: Vec<RumEventRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyProposal {
    pub id: String,
    pub slice_id: String,
    pub draft_cedar: String,
    pub previous_cedar: Option<String>,
    pub policy_count: usize,
    pub summary: String,
    pub proposer: String,
    pub proposer_display: String,
    pub status: String,
    pub approved_by: Option<String>,
    pub rejected_by: Option<String>,
    pub rejection_reason: Option<String>,
    pub rolled_back_by: Option<String>,
    pub created_at_unix: u64,
    pub approved_at_unix: Option<u64>,
    pub applied_generation: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StagedPolicyDraft {
    pub slice_id: String,
    pub contract_id: String,
    pub contract_version: String,
    pub dataset_id: String,
    pub draft_cedar: String,
    pub critical_findings: usize,
    pub summary: String,
    pub created_by: String,
    pub created_at_unix: u64,
}

fn policy_draft_key(tenant_id: &str, slice_id: &str) -> String {
    format!("portico:kernel:policy_draft:{tenant_id}:{slice_id}")
}

fn policy_drafts_index_key(tenant_id: &str) -> String {
    format!("portico:kernel:policy_drafts:{tenant_id}")
}

const PORTAL_NOTIFICATIONS_MAX: usize = 40;
const PORTAL_NOTIFICATIONS_TTL_SECS: u64 = 86_400;

fn notifications_key(tenant_id: &str) -> String {
    let tenant = normalize_tenant_id(Some(tenant_id));
    format!("portico:kernel:notifications:{tenant}")
}

fn is_privileged_notification_role(role: &str) -> bool {
    matches!(
        role.trim().to_ascii_lowercase().as_str(),
        "enterprise_data_governor" | "data_governor" | "data_owner"
    )
}

const VALKEY_LIVE_POLICIES_KEY: &str = "portico:kernel:live_policies_v1";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PersistedPolicyOverlay {
    pub slice_cedar_overrides: BTreeMap<String, (String, usize)>,
    pub proposals: Vec<PolicyProposal>,
    pub generation: u64,
}

const VALKEY_ROLES_KEY: &str = "portico:roles:v1";

fn merge_portal_cedar_bundles(mut merged: PolicySet, bundles: &[(String, String)]) -> PolicySet {
    for (_bundle_id, raw_cedar) in bundles {
        if let Ok(ps) = PolicySet::parse(raw_cedar) {
            merged = merged.merge(&ps);
        }
    }
    merged
}

fn load_or_init_live_policies(
    registry: &SliceRegistry,
    valkey: &dyn ValkeyBackend,
    portal_bundles: &[(String, String)],
    roles: &RoleRegistry,
) -> LivePolicyOverlay {
    if let Ok(Some(raw)) = valkey.get(VALKEY_LIVE_POLICIES_KEY)
        && let Ok(persisted) = serde_json::from_str::<PersistedPolicyOverlay>(&raw)
    {
        let mut merged = PolicySet::default();
        let mut rebuilt_ok = true;
        for s in &registry.slices {
            let sid = s.manifest.id.as_str();
            let cedar = persisted
                .slice_cedar_overrides
                .get(sid)
                .map_or(s.raw_cedar.as_str(), |(c, _)| c.as_str());
            if let Ok(ps) = PolicySet::parse(cedar) {
                merged = merged.merge(&ps);
            } else {
                rebuilt_ok = false;
                break;
            }
        }
        if rebuilt_ok {
            let merged = merge_portal_cedar_bundles(merged, portal_bundles);
            return LivePolicyOverlay {
                evaluator: CedarEvaluator::new(merged, roles.clone()),
                slice_cedar_overrides: persisted.slice_cedar_overrides,
                proposals: persisted.proposals,
                generation: persisted.generation.max(1),
            };
        }
    }
    let merged = if registry.slices.is_empty() {
        registry.evaluator.policies().clone()
    } else {
        let mut ps_merged = PolicySet::default();
        for s in &registry.slices {
            if let Ok(ps) = PolicySet::parse(&s.raw_cedar) {
                ps_merged = ps_merged.merge(&ps);
            }
        }
        ps_merged
    };
    let merged = merge_portal_cedar_bundles(merged, portal_bundles);
    LivePolicyOverlay {
        evaluator: CedarEvaluator::new(merged, roles.clone()),
        slice_cedar_overrides: BTreeMap::new(),
        proposals: Vec::new(),
        generation: 1,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryWidgetEntry {
    pub widget_id: String,
    pub slice_id: String,
    pub stable_version: String,
    pub canary_version: String,
    pub active_ring: String,
    pub canary_percent: u8,
    pub canary_errors: u64,
    pub auto_rollback_threshold: u64,
    pub rollback_count: u64,
    pub last_rollback_reason: Option<String>,
    pub updated_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresenceEntry {
    pub session_id: String,
    pub principal: String,
    pub display_name: String,
    pub tenant_id: String,
    pub screen: String,
    pub last_seen_unix: u64,
}

#[derive(Debug, Clone)]
pub struct PkceChallengeRecord {
    pub code_challenge: String,
    pub principal: String,
    pub tenant_id: String,
    pub redirect_uri: String,
    pub expires_at_unix: u64,
}

pub struct LivePolicyOverlay {
    pub evaluator: CedarEvaluator,
    pub slice_cedar_overrides: BTreeMap<String, (String, usize)>,
    pub proposals: Vec<PolicyProposal>,
    pub generation: u64,
}

#[derive(Debug)]
struct RevocationState {
    store: RevocationStore,
    revoked_ids: BTreeSet<DelegationId>,
}

/// Live runtime telemetry & pause/resume control for the embedded 24×7 Envoy mandate scheduler.
#[derive(Debug)]
pub struct AgentSchedulerState {
    enabled: AtomicBool,
    paused: AtomicBool,
    interval_secs: AtomicU64,
    total_ticks: AtomicU64,
    last_tick_at_unix: AtomicU64,
    last_mandates_evaluated: AtomicU64,
    last_runs_executed: AtomicU64,
}

impl Default for AgentSchedulerState {
    fn default() -> Self {
        Self {
            enabled: AtomicBool::new(true),
            paused: AtomicBool::new(false),
            interval_secs: AtomicU64::new(60),
            total_ticks: AtomicU64::new(0),
            last_tick_at_unix: AtomicU64::new(0),
            last_mandates_evaluated: AtomicU64::new(0),
            last_runs_executed: AtomicU64::new(0),
        }
    }
}

impl AgentSchedulerState {
    /// Configures the scheduler polling interval (`0` disables automatic sweeps).
    pub fn configure(&self, interval_secs: u64) {
        self.interval_secs.store(interval_secs, Ordering::Relaxed);
        self.enabled.store(interval_secs > 0, Ordering::Relaxed);
    }

    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    pub fn set_paused(&self, paused: bool) -> bool {
        self.paused.store(paused, Ordering::Relaxed);
        paused
    }

    pub fn toggle_paused(&self) -> bool {
        let prev = self.paused.fetch_xor(true, Ordering::Relaxed);
        !prev
    }

    #[must_use]
    pub fn interval_secs(&self) -> u64 {
        self.interval_secs.load(Ordering::Relaxed)
    }

    pub fn record_tick(&self, now_unix: u64, mandates_evaluated: usize, runs_executed: usize) {
        self.total_ticks.fetch_add(1, Ordering::Relaxed);
        self.last_tick_at_unix.store(now_unix, Ordering::Relaxed);
        self.last_mandates_evaluated
            .store(mandates_evaluated as u64, Ordering::Relaxed);
        self.last_runs_executed
            .store(runs_executed as u64, Ordering::Relaxed);
    }

    #[must_use]
    pub fn snapshot(&self) -> serde_json::Value {
        let enabled = self.is_enabled();
        let paused = self.is_paused();
        let interval = self.interval_secs();
        let last_tick = self.last_tick_at_unix.load(Ordering::Relaxed);
        let next_tick = if enabled && !paused && interval > 0 && last_tick > 0 {
            last_tick.saturating_add(interval)
        } else {
            0
        };
        serde_json::json!({
            "enabled": enabled,
            "paused": paused,
            "status": if !enabled { "disabled" } else if paused { "paused" } else { "running" },
            "interval_secs": interval,
            "total_ticks": self.total_ticks.load(Ordering::Relaxed),
            "last_tick_at_unix": last_tick,
            "next_tick_at_unix": next_tick,
            "last_mandates_evaluated": self.last_mandates_evaluated.load(Ordering::Relaxed),
            "last_runs_executed": self.last_runs_executed.load(Ordering::Relaxed),
        })
    }
}

/// Core shared Axum state for any `Portico` Portal built with `portico-web`.
#[derive(Clone)]
pub struct PortalState {
    pub registry: Arc<SliceRegistry>,
    pub kernel: Arc<PlatformKernel>,
    pub mcp: Arc<McpGateway>,
    pub audit: AuditLedger,
    pub boot_v: u64,
    pub brand: Arc<PortalBrand>,
    pub extension: Arc<dyn PortalExtension>,
    metrics: Arc<PortalMetrics>,
    slot_health: Arc<RwLock<SlotHealthStore>>,
    rum_store: Arc<RwLock<RumStore>>,
    live_policies: Arc<RwLock<LivePolicyOverlay>>,
    sse_tx: broadcast::Sender<PortalSseEvent>,
    pg_backend: Arc<dyn PgBackend>,
    in_memory_pg: Option<Arc<InMemoryPgBackend>>,
    valkey_backend: Arc<dyn ValkeyBackend>,
    kafka_broker: Arc<dyn KafkaBroker>,
    search_backend: Arc<dyn SearchBackend>,
    workflow_store: Arc<dyn WorkflowStore>,
    sim_clock_offset_secs: Arc<AtomicU64>,
    outbox_relay: OutboxRelay,
    backend_report: BackendReport,
    bff_signer: BffHeaderSigner,
    signing_secret: Arc<Vec<u8>>,
    jwt_verifier: Arc<RwLock<JwtVerifier>>,
    remote_jwks: Option<RemoteJwksCache>,
    remote_jwks_url: Option<String>,
    jwt_rotation_gen: Arc<AtomicU64>,
    require_jwt: bool,
    pending_auth: PendingTxAuth,
    revocations: Arc<RwLock<RevocationState>>,
    rate_limiter: RateLimiter,
    probe_rate_limiter: RateLimiter,
    otlp_tracer: OtlpTracer,
    canary_widgets: Arc<RwLock<BTreeMap<String, CanaryWidgetEntry>>>,
    presence_store: Arc<RwLock<BTreeMap<String, PresenceEntry>>>,
    pkce_challenges: Arc<RwLock<BTreeMap<String, PkceChallengeRecord>>>,
    step_up_grants: Arc<RwLock<BTreeMap<String, u64>>>,
    feature_flags: Arc<crate::feature_flags::PortalFeatureFlagStore>,
    taxonomy: Arc<crate::taxonomy::PortalTaxonomyStore>,
    users: Arc<crate::users::PortalUserStore>,
    role_registry: Arc<RwLock<RoleRegistry>>,
    portal_cedar_bundles: Arc<Vec<(String, String)>>,
    agent_store: Arc<portico_agent::AgentStore>,
    agent_engine: Arc<portico_agent::AgentEngine>,
    autonomous_runtime: Arc<portico_agent::AutonomousRuntime>,
    agent_scheduler: Arc<AgentSchedulerState>,
    static_dir: PathBuf,
    demo_mode: bool,
    demo_reset_count: Arc<AtomicU64>,
    demo_last_reset_unix: Arc<AtomicU64>,
}

/// Environment variable enabling ephemeral demo mode (`ui.demo_guide` auto-enabled +
/// `POST /api/demo/reset` in-process state reset).
pub const ENV_DEMO_MODE: &str = "PORTICO_DEMO_MODE";

/// Structured result returned by [`PortalState::reset_demo_environment`] and `POST /api/demo/reset`.
#[derive(Debug, Clone, Serialize)]
pub struct DemoResetReport {
    pub ok: bool,
    pub demo_mode: bool,
    pub reset_count: u64,
    pub reset_at_unix: u64,
    pub duration_ms: u64,
    pub actor: String,
    pub cleared_stores: Vec<String>,
}

fn parse_env_bool(name: &str) -> bool {
    std::env::var(name).ok().is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

impl PortalState {
    /// Creates an in-memory `PortalState` (ideal for tests and lightweight portals).
    pub fn new(
        registry: SliceRegistry,
        brand: PortalBrand,
        extension: Arc<dyn PortalExtension>,
    ) -> Self {
        Self::with_backends(
            registry,
            brand,
            extension,
            BackendBundle::in_memory(),
            PathBuf::from("static"),
        )
    }

    /// Initializes `PortalState` with environment-configured backing stores (`BackendBundle::from_env`).
    pub fn from_env(
        registry: SliceRegistry,
        brand: PortalBrand,
        extension: Arc<dyn PortalExtension>,
        static_dir: PathBuf,
    ) -> Self {
        let bundle = BackendBundle::from_env().unwrap_or_else(|err| {
            panic!("failed initializing backing-store adapters from environment: {err}")
        });
        Self::with_backends(registry, brand, extension, bundle, static_dir)
    }

    /// Full constructor accepting an explicit [`BackendBundle`] and app `static_dir`.
    pub fn with_backends(
        registry: SliceRegistry,
        brand: PortalBrand,
        extension: Arc<dyn PortalExtension>,
        bundle: BackendBundle,
        static_dir: PathBuf,
    ) -> Self {
        let manifests: Vec<_> = registry
            .slices
            .iter()
            .map(|s| s.manifest.clone())
            .collect();
        let mut mcp_gw = McpGateway::from_manifests(&manifests);
        for spec in extension.extra_mcp_tools() {
            mcp_gw.register_tool(spec);
        }
        let mcp = Arc::new(mcp_gw);
        let audit = bundle.audit_ledger().with_trace_provider(Arc::new(|| {
            ACTIVE_TRACE_ID.try_with(Clone::clone).ok()
        }));
        let pg_backend = bundle.pg;
        let in_memory_pg = bundle.in_memory_pg;
        let valkey_backend = bundle.valkey;
        let kafka_broker = bundle.kafka;
        let search_backend = bundle.search;
        let workflow_store = bundle.workflow;
        let outbox_relay = OutboxRelay::new(
            Arc::clone(&pg_backend),
            Arc::clone(&kafka_broker),
            Arc::clone(&search_backend),
            Arc::clone(&valkey_backend),
        );
        let backend_report = bundle.report;

        let bff_secret = std::env::var("PORTICO_BFF_SIGNING_SECRET")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map_or_else(|| DEFAULT_SIGNING_SECRET.to_vec(), String::into_bytes);
        let bff_signer = BffHeaderSigner::new(bff_secret.clone());
        let signing_secret = Arc::new(bff_secret);

        let mut jwt_verifier = if let Ok(jwks_raw) = std::env::var("PORTICO_JWT_JWKS_JSON")
            && !jwks_raw.trim().is_empty()
        {
            JwtVerifier::from_jwks_json(&jwks_raw).unwrap_or_else(|err| {
                panic!("invalid PORTICO_JWT_JWKS_JSON: {err}")
            })
        } else {
            let jwt_secret = std::env::var("PORTICO_JWT_SECRET")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map_or_else(|| DEFAULT_SIGNING_SECRET.to_vec(), String::into_bytes);
            let ed_seed = JwtVerifier::ed25519_seed_from_secret(&jwt_secret);
            let mut v = JwtVerifier::new_hs256(jwt_secret)
                .with_ed25519_keypair(portico_kernel::DEFAULT_ED25519_KID, ed_seed);
            if let Ok(kid) = std::env::var("PORTICO_JWT_KID")
                && !kid.trim().is_empty()
            {
                v = v.with_kid(kid);
            }
            if let Ok(prev) = std::env::var("PORTICO_JWT_PREV_SECRET")
                && !prev.trim().is_empty()
            {
                v = v.with_rotated_key("portico-hs256-prev", prev.into_bytes());
            }
            v
        };
        if let Ok(remote_jwks_url) = std::env::var("PORTICO_OIDC_JWKS_URL")
            && !remote_jwks_url.trim().is_empty()
            && let Ok(remote) =
                JwtVerifier::fetch_jwks_http(&remote_jwks_url, crate::constants::JWKS_FETCH_TIMEOUT)
        {
            jwt_verifier = jwt_verifier.merge_verifier(remote);
        }
        let jwt_iss = std::env::var("PORTICO_JWT_ISSUER")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let jwt_aud = std::env::var("PORTICO_JWT_AUDIENCE")
            .ok()
            .filter(|v| !v.trim().is_empty());
        if let Some(ref iss) = jwt_iss {
            jwt_verifier = jwt_verifier.with_issuer(iss.clone());
        }
        if let Some(ref aud) = jwt_aud {
            jwt_verifier = jwt_verifier.with_audience(aud.clone());
        }
        let remote_jwks_url = std::env::var("PORTICO_JWKS_URL")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        let remote_jwks_ttl = std::env::var("PORTICO_JWKS_TTL_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(crate::constants::DEFAULT_JWKS_TTL_SECS)
            .clamp(
                crate::constants::MIN_JWKS_TTL_SECS,
                crate::constants::MAX_SESSION_TTL_SECS,
            );
        let remote_jwks = remote_jwks_url.as_ref().map(|url| {
            let mut cache = RemoteJwksCache::new(
                url.clone(),
                Duration::from_secs(remote_jwks_ttl),
                crate::constants::JWKS_FETCH_TIMEOUT,
            );
            if let Some(ref iss) = jwt_iss {
                cache = cache.with_issuer(iss.clone());
            }
            if let Some(ref aud) = jwt_aud {
                cache = cache.with_audience(aud.clone());
            }
            cache
        });
        let require_jwt = std::env::var("PORTICO_REQUIRE_JWT")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
        let pending_auth: PendingTxAuth = Arc::new(Mutex::new(None));
        let initial_revocations = RevocationStore::new();

        let mut kernel = PlatformKernel::new(
            Arc::clone(&pg_backend),
            Arc::clone(&valkey_backend),
            Arc::clone(&kafka_broker),
            RoleRegistry::default_portico(),
            initial_revocations.clone(),
            audit.clone(),
        );
        let started_at_unix = now_unix();
        let version_inputs: Vec<String> = registry
            .slices
            .iter()
            .map(|s| format!("{}@{}", s.manifest.id, s.manifest.version))
            .chain(brand.extra_stylesheets.iter().cloned())
            .collect();
        let boot_v = crate::assets::compute_asset_version(&static_dir, &version_inputs);
        for (specifier, path) in [
            ("@roc-forge/runtime", "/static/shared/roc-runtime.js"),
            ("@roc-forge/wc", "/static/shared/roc-web-component.js"),
            ("@portico/apache-arrow", "/static/shared/apache-arrow.mjs"),
            ("@portico/arrow-bus", "/static/shared/portico-arrow-bus.js"),
            ("@portico/render-slot", "/static/shared/portico-render-slot.js"),
            ("@portico/slot-resilience", "/static/shared/portico-slot-resilience.js"),
            ("@portico/bus-replay", "/static/shared/portico-bus-replay.js"),
            ("@portico/telemetry", "/static/shared/portico-telemetry.js"),
            ("@portico/offline-queue", "/static/shared/portico-offline-queue.js"),
            ("@portico/split-pane", "/static/shared/portico-split-pane.js"),
            ("@portico/i18n", "/static/shared/portico-i18n.js"),
            ("@portico/shell", "/static/shared/portico-portal-shell.js"),
        ] {
            kernel.add_shared_import(specifier, format!("{path}?v={boot_v}"));
        }

        for loaded in &registry.slices {
            kernel
                .register(PortalCapabilitySlice {
                    manifest: loaded.manifest.clone(),
                    cedar: loaded.raw_cedar.clone(),
                    pending_auth: Arc::clone(&pending_auth),
                    extension: Arc::clone(&extension),
                })
                .unwrap_or_else(|err| {
                    panic!(
                        "failed to register slice '{}' into PlatformKernel: {err}",
                        loaded.manifest.id
                    )
                });
        }

        let (sse_tx, _) = broadcast::channel(crate::constants::SSE_BROADCAST_CAPACITY);
        let mut initial_roles = RoleRegistry::default_portico();
        if let Ok(Some(raw_roles)) = valkey_backend.get(VALKEY_ROLES_KEY) {
            let _ = initial_roles.load_json_str(&raw_roles);
        }
        let portal_cedar_bundles = Arc::new(extension.portal_cedar_policies());
        let initial_policies = load_or_init_live_policies(
            &registry,
            valkey_backend.as_ref(),
            portal_cedar_bundles.as_ref(),
            &initial_roles,
        );
        let mut canary_map = BTreeMap::new();
        for slice in &registry.slices {
            let sid = slice.manifest.id.as_str();
            let base_ver = slice.manifest.version.as_str();
            for widget in &slice.manifest.widgets {
                canary_map.insert(
                    widget.id.clone(),
                    CanaryWidgetEntry {
                        widget_id: widget.id.clone(),
                        slice_id: sid.to_owned(),
                        stable_version: base_ver.to_owned(),
                        canary_version: format!("{base_ver}-canary.1"),
                        active_ring: "stable".to_owned(),
                        canary_percent: 0,
                        canary_errors: 0,
                        auto_rollback_threshold: crate::constants::DEFAULT_AUTO_ROLLBACK_THRESHOLD,
                        rollback_count: 0,
                        last_rollback_reason: None,
                        updated_at_unix: started_at_unix,
                    },
                );
            }
        }
        let otlp_endpoint = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        let mut otlp_tracer = OtlpTracer::new();
        if let Some(ep) = otlp_endpoint {
            otlp_tracer = otlp_tracer.with_export_endpoint(ep);
        }

        let feature_flags = Arc::new(crate::feature_flags::PortalFeatureFlagStore::initialize(
            &registry,
            Arc::clone(&valkey_backend),
            Arc::clone(&pg_backend),
        ));
        let taxonomy = Arc::new(crate::taxonomy::PortalTaxonomyStore::initialize(
            Arc::clone(&valkey_backend),
            Arc::clone(&pg_backend),
        ));
        let users = Arc::new(crate::users::PortalUserStore::initialize(
            Arc::clone(&valkey_backend),
            Arc::clone(&pg_backend),
        ));
        let agent_store = Arc::new(portico_agent::AgentStore::with_pg(Arc::clone(&pg_backend)));
        let agent_provider = portico_agent::build_default_provider();
        let agent_engine = Arc::new(portico_agent::AgentEngine::new(
            agent_provider,
            Arc::clone(&agent_store),
        ));
        let autonomous_runtime = Arc::new(portico_agent::AutonomousRuntime::new(
            Arc::clone(&agent_engine),
            Arc::clone(&agent_store),
        ));
        let state = Self {
            registry: Arc::new(registry),
            kernel: Arc::new(kernel),
            mcp,
            audit,
            boot_v,
            brand: Arc::new(brand),
            extension,
            metrics: Arc::new(PortalMetrics::default()),
            slot_health: Arc::new(RwLock::new(SlotHealthStore::default())),
            rum_store: Arc::new(RwLock::new(RumStore::default())),
            live_policies: Arc::new(RwLock::new(initial_policies)),
            sse_tx,
            pg_backend,
            in_memory_pg,
            valkey_backend,
            kafka_broker,
            search_backend,
            workflow_store,
            sim_clock_offset_secs: Arc::new(AtomicU64::new(0)),
            outbox_relay,
            backend_report,
            bff_signer,
            signing_secret,
            jwt_verifier: Arc::new(RwLock::new(jwt_verifier)),
            remote_jwks,
            remote_jwks_url,
            jwt_rotation_gen: Arc::new(AtomicU64::new(1)),
            require_jwt,
            pending_auth,
            revocations: Arc::new(RwLock::new(RevocationState {
                store: initial_revocations,
                revoked_ids: BTreeSet::new(),
            })),
            rate_limiter: RateLimiter::new(
                crate::constants::PORTAL_RATE_LIMIT_BURST,
                crate::constants::PORTAL_RATE_LIMIT_RPS,
            ),
            probe_rate_limiter: RateLimiter::new(
                crate::constants::PROBE_RATE_LIMIT_BURST,
                crate::constants::PROBE_RATE_LIMIT_RPS,
            ),
            otlp_tracer,
            canary_widgets: Arc::new(RwLock::new(canary_map)),
            presence_store: Arc::new(RwLock::new(BTreeMap::new())),
            pkce_challenges: Arc::new(RwLock::new(BTreeMap::new())),
            step_up_grants: Arc::new(RwLock::new(BTreeMap::new())),
            feature_flags,
            taxonomy,
            users,
            role_registry: Arc::new(RwLock::new(initial_roles)),
            portal_cedar_bundles,
            agent_store,
            agent_engine,
            autonomous_runtime,
            agent_scheduler: Arc::new(AgentSchedulerState::default()),
            static_dir,
            demo_mode: parse_env_bool(ENV_DEMO_MODE),
            demo_reset_count: Arc::new(AtomicU64::new(0)),
            demo_last_reset_unix: Arc::new(AtomicU64::new(started_at_unix)),
        };
        state.extension.seed_roles(&state);
        state.extension.seed_taxonomy(&state);
        state.extension.seed_users(&state);
        state.users.hydrate_missing_from_principals_and_taxonomy(
            &state.extension.dev_principals(),
            &state.taxonomy.snapshot(),
        );
        state.extension.seed_workflows(&state);
        state.extension.seed_feature_flags(&state);
        if state.demo_mode {
            state.feature_flags.force_enable_default("ui.demo_guide");
        }
        for mandate in state.extension.default_agent_mandates() {
            state.agent_store.seed_mandate_if_missing(mandate);
        }
        state
    }

    /// Explicitly overrides ephemeral demo mode (used by [`crate::PortalBuilder::with_demo_mode`]
    /// and deterministic unit tests).
    #[must_use]
    pub fn with_demo_mode(mut self, enabled: bool) -> Self {
        self.demo_mode = enabled;
        if enabled {
            self.feature_flags.force_enable_default("ui.demo_guide");
        }
        self
    }

    /// Returns `true` when this portal instance is running in resettable ephemeral demo mode
    /// (`PORTICO_DEMO_MODE=1`).
    #[must_use]
    pub const fn is_demo_mode(&self) -> bool {
        self.demo_mode
    }

    /// Returns `(reset_count, last_reset_unix)` for operational status reporting.
    #[must_use]
    pub fn demo_reset_stats(&self) -> (u64, u64) {
        (
            self.demo_reset_count.load(Ordering::Relaxed),
            self.demo_last_reset_unix.load(Ordering::Relaxed),
        )
    }

    /// Returns the extension's `shell_client_config()` enriched with portal-level flags such as
    /// `demoMode` so client UI can show or hide the 1-click Reset Demo control cleanly.
    #[must_use]
    pub fn effective_shell_config(&self) -> serde_json::Value {
        let mut cfg = self.extension.shell_client_config();
        if let Some(obj) = cfg.as_object_mut() {
            obj.insert("demoMode".to_owned(), serde_json::Value::Bool(self.demo_mode));
        }
        cfg
    }

    /// Performs a fast, atomic, in-process reset of all mutable in-memory framework and domain
    /// stores back to their deterministic initial seed state.
    ///
    /// Fails closed unless `self.demo_mode` (`PORTICO_DEMO_MODE=1`) is enabled. Designed for
    /// lightweight ephemeral demo pods (e.g. AWS EKS) so repeated resets never restart the
    /// container or trigger Kubernetes `CrashLoopBackOff`.
    pub fn reset_demo_environment(
        &self,
        resolved: &ResolvedPrincipal,
    ) -> Result<DemoResetReport, String> {
        if !self.demo_mode {
            return Err("demo reset is disabled outside PORTICO_DEMO_MODE=1".to_owned());
        }
        let actor_slug = resolved.principal_slug.as_str();
        let started = std::time::Instant::now();
        let mut cleared_stores = Vec::new();

        // 1. Flush in-memory Valkey entries (caches, notifications, preferences, demo progress/feedback).
        if let Ok(n) = self.valkey_backend.flush_all() {
            cleared_stores.push(format!("valkey({n})"));
        }

        // 2. Clear workflow instances & events while keeping registered workflow definitions.
        if let Ok(n) = self.workflow_store.clear_instances() {
            cleared_stores.push(format!("workflows({n})"));
        }

        // 3. Clear Envoy runs, sessions, traces, and cooldowns (preserving mandates).
        let agent_n = self.agent_store.reset_in_memory();
        cleared_stores.push(format!("agent_runs_and_sessions({agent_n})"));

        // 4. Restore OBO revocations, live policy overlay drafts/proposals, presence, and virtual clock.
        if let Ok(mut rev) = self.revocations.write() {
            rev.store = RevocationStore::new();
            rev.revoked_ids.clear();
            cleared_stores.push("obo_revocations".to_owned());
        }
        if let Ok(mut pol) = self.live_policies.write() {
            let roles = self.role_registry();
            *pol = load_or_init_live_policies(
                &self.registry,
                self.valkey_backend.as_ref(),
                self.portal_cedar_bundles.as_ref(),
                &roles,
            );
            cleared_stores.push("live_policy_overlay".to_owned());
        }
        if let Ok(mut pres) = self.presence_store.write() {
            pres.clear();
        }
        if let Ok(mut pkce) = self.pkce_challenges.write() {
            pkce.clear();
        }
        if let Ok(mut su) = self.step_up_grants.write() {
            su.clear();
        }
        self.sim_clock_offset_secs.store(0, Ordering::Relaxed);

        // 5. Clear application-level in-memory domain stores (glossary, DQ, governance, demand, etc.).
        for domain_store in self.extension.reset_demo_state(self) {
            cleared_stores.push(domain_store);
        }

        // 6. Clear in-memory Audit Ledger before re-seeding baseline demo data.
        let audit_n = self.audit.clear_in_memory();
        cleared_stores.push(format!("audit_ledger({audit_n})"));

        // 7. Re-seed baseline workflows, mandates, and keep ui.demo_guide enabled.
        self.extension.seed_workflows(self);
        self.extension.seed_feature_flags(self);
        self.feature_flags.force_enable_default("ui.demo_guide");
        for mandate in self.extension.default_agent_mandates() {
            self.agent_store.seed_mandate_if_missing(mandate);
        }

        let reset_at_unix = now_unix();
        let reset_count = self.demo_reset_count.fetch_add(1, Ordering::Relaxed) + 1;
        self.demo_last_reset_unix
            .store(reset_at_unix, Ordering::Relaxed);

        self.audit.record_for_principal(
            &resolved.principal,
            portico_core::ActionName::parse("ResetDemoEnvironment").expect("valid static action"),
            "portico.demo_environment",
            AuditDecision::Allow,
            Vec::new(),
            format!(
                "Reset ephemeral demo environment to deterministic golden seed (reset #{reset_count})"
            ),
        );

        self.broadcast_sse(PortalSseEvent::NotificationPushed {
            id: format!("demo-reset-{reset_count}"),
            category: "system".to_owned(),
            severity: "info".to_owned(),
            title: "Demo Environment Reset".to_owned(),
            message: format!(
                "Demo data restored to golden seed by {actor_slug} (reset #{reset_count})."
            ),
            link: "/home".to_owned(),
        });

        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
        Ok(DemoResetReport {
            ok: true,
            demo_mode: true,
            reset_count,
            reset_at_unix,
            duration_ms,
            actor: actor_slug.to_owned(),
            cleared_stores,
        })
    }

    /// Returns a cloned snapshot of the live runtime [`RoleRegistry`] (built-in + data-loaded roles).
    #[must_use]
    pub fn role_registry(&self) -> RoleRegistry {
        self.role_registry
            .read()
            .expect("role registry lock poisoned")
            .clone()
    }

    /// Returns the shared 24×7 Envoy mandate scheduler runtime control state.
    #[must_use]
    pub fn agent_scheduler(&self) -> &AgentSchedulerState {
        &self.agent_scheduler
    }

    /// Parses and merges runtime roles from JSON into the in-memory [`RoleRegistry`], persists to
    /// Valkey (`portico:roles:v1`) and `PostgreSQL` (`portico_kernel.portal_roles`), and refreshes the live
    /// Cedar policy evaluator so newly loaded roles take effect immediately.
    ///
    /// # Errors
    /// Returns [`portico_core::TypeError`] if `raw_json` contains invalid role definitions.
    pub fn seed_roles_from_json_and_persist(
        &self,
        raw_json: &str,
    ) -> Result<usize, portico_core::TypeError> {
        let (count, snapshot_json, updated_roles) = {
            let mut guard = self
                .role_registry
                .write()
                .expect("role registry lock poisoned");
            let added = guard.load_json_str(raw_json)?;
            (added, guard.to_json_string(), guard.clone())
        };

        let _ = self.valkey_backend.set(VALKEY_ROLES_KEY, &snapshot_json, None);
        let mut stmts: Vec<(String, Vec<portico_kernel::SqlParam>)> = Vec::new();
        stmts.push((
            "CREATE TABLE IF NOT EXISTS portico_kernel.portal_roles (role_name TEXT PRIMARY KEY, parents_json TEXT NOT NULL, visual_accent TEXT NOT NULL)".to_owned(),
            Vec::new(),
        ));
        for def in updated_roles.all_roles() {
            let parents_json = serde_json::to_string(
                &def.parents.iter().map(RoleName::as_str).collect::<Vec<_>>(),
            )
            .unwrap_or_else(|_| "[]".to_owned());
            stmts.push((
                "INSERT INTO portico_kernel.portal_roles (role_name, parents_json, visual_accent) VALUES ($1, $2, $3) ON CONFLICT (role_name) DO UPDATE SET parents_json = EXCLUDED.parents_json, visual_accent = EXCLUDED.visual_accent".to_owned(),
                vec![
                    portico_kernel::SqlParam::Str(def.name.as_str().to_owned()),
                    portico_kernel::SqlParam::Str(parents_json),
                    portico_kernel::SqlParam::Str(def.visual_accent.as_data_role().to_owned()),
                ],
            ));
        }
        let _ = self.pg_backend.execute_tx("portico_kernel", stmts, Vec::new());

        // Rebuild live Cedar evaluator with updated RoleRegistry + portal bundles.
        let mut lp = self
            .live_policies
            .write()
            .expect("live_policies lock poisoned");
        let merged = if self.registry.slices.is_empty() {
            self.registry.evaluator.policies().clone()
        } else {
            let mut ps_merged = PolicySet::default();
            for s in &self.registry.slices {
                let sid = s.manifest.id.as_str();
                let raw = lp
                    .slice_cedar_overrides
                    .get(sid)
                    .map_or(s.raw_cedar.as_str(), |(c, _)| c.as_str());
                if let Ok(ps) = PolicySet::parse(raw) {
                    ps_merged = ps_merged.merge(&ps);
                }
            }
            ps_merged
        };
        let merged = merge_portal_cedar_bundles(merged, self.portal_cedar_bundles.as_ref());
        lp.evaluator = CedarEvaluator::new(merged, updated_roles);

        Ok(count)
    }

    /// Evaluates Cedar policy `Action::UseDevHarness` on `Dataset::"portico.dev_harness"` for `resolved`.
    #[must_use]
    pub fn can_use_dev_harness(&self, resolved: &ResolvedPrincipal) -> bool {
        let action = ActionName::parse("Action::UseDevHarness").expect("constant valid action");
        let ds = DatasetId::parse("portico.dev_harness").expect("constant valid dataset");
        self.live_evaluator()
            .evaluate(
                &resolved.principal,
                &resolved.subject_roles,
                &resolved.agent_roles,
                &action,
                &ds,
                &[],
                false,
            )
            .allowed
    }

    /// Evaluates Cedar policy `Action::ToggleDevDiagnostics` on `Dataset::"portico.dev_harness"` for `resolved`.
    #[must_use]
    pub fn can_toggle_dev_diagnostics(&self, resolved: &ResolvedPrincipal) -> bool {
        let action =
            ActionName::parse("Action::ToggleDevDiagnostics").expect("constant valid action");
        let ds = DatasetId::parse("portico.dev_harness").expect("constant valid dataset");
        self.live_evaluator()
            .evaluate(
                &resolved.principal,
                &resolved.subject_roles,
                &resolved.agent_roles,
                &action,
                &ds,
                &[],
                false,
            )
            .allowed
    }

    /// Returns `true` when `PORTAL_UI_DEBUG` (`portal_ui_debug`) is enabled for `resolved`.
    /// Strictly restricted to Portal Engineers (`Action::ToggleDevDiagnostics`); always `false`
    /// for all other roles even when toggled on.
    #[must_use]
    pub fn is_portal_ui_debug_enabled(&self, resolved: &ResolvedPrincipal) -> bool {
        self.can_toggle_dev_diagnostics(resolved)
            && self.feature_flags().is_enabled_or(
                crate::feature_flags::FLAG_PORTAL_UI_DEBUG,
                resolved,
                false,
            )
    }

    /// Borrow the portal's live organizational data taxonomy store.
    #[must_use]
    pub fn taxonomy(&self) -> &crate::taxonomy::PortalTaxonomyStore {
        self.taxonomy.as_ref()
    }

    /// Borrow the portal's live user directory store (full names, unique initials, mention handles).
    #[must_use]
    pub fn users(&self) -> &crate::users::PortalUserStore {
        self.users.as_ref()
    }

    /// Hydrates a [`ResolvedPrincipal`]'s [`DomainScope`] from the live taxonomy store and
    /// attaches validated `initials` (and canonical full name when present) from [`PortalUserStore`].
    #[must_use]
    pub fn apply_taxonomy_scope(&self, mut resolved: ResolvedPrincipal) -> ResolvedPrincipal {
        let subject_slug = match &resolved.principal {
            portico_core::Principal::AgentOnBehalfOf { subject, .. } => Some(subject.as_str()),
            _ => None,
        };
        if let Some(scope) = self.taxonomy.scope_for_principal(
            &resolved.principal_slug,
            subject_slug,
            &resolved.subject_roles,
        ) {
            resolved.scope = scope;
        }
        if let Some(profile) = self
            .users
            .get_by_slug(&resolved.principal_slug)
            .or_else(|| self.users.resolve_any(&resolved.display_name))
        {
            profile.initials.as_str().clone_into(&mut resolved.initials);
            if !profile.is_agent {
                resolved.display_name = profile.display_full();
            }
        }
        resolved
    }

    /// Borrow the portal's live feature flag store.
    #[must_use]
    pub fn feature_flags(&self) -> &crate::feature_flags::PortalFeatureFlagStore {
        self.feature_flags.as_ref()
    }

    /// Evaluates a feature flag for `resolved` (fails closed if unregistered).
    #[must_use]
    pub fn is_feature_enabled(&self, key: &str, resolved: &ResolvedPrincipal) -> bool {
        self.feature_flags.evaluate_for(key, resolved).enabled
    }

    /// Evaluates a feature flag for `resolved`, returning `default_if_unregistered` when `key` is absent.
    #[must_use]
    pub fn is_feature_enabled_or(
        &self,
        key: &str,
        resolved: &ResolvedPrincipal,
        default_if_unregistered: bool,
    ) -> bool {
        self.feature_flags
            .is_enabled_or(key, resolved, default_if_unregistered)
    }

    /// Fail-closed gate helper returning `Err(FlagEvaluation)` when a registered flag is OFF.
    pub fn check_feature_flag(
        &self,
        key: &str,
        resolved: &ResolvedPrincipal,
    ) -> Result<(), portico_core::FlagEvaluation> {
        if self.is_feature_enabled_or(key, resolved, true) {
            Ok(())
        } else {
            Err(self.feature_flags.evaluate_for(key, resolved))
        }
    }

    pub fn static_dir(&self) -> &FsPath {
        &self.static_dir
    }

    pub fn rate_limiter(&self) -> &RateLimiter {
        &self.rate_limiter
    }

    pub fn probe_rate_limiter(&self) -> &RateLimiter {
        &self.probe_rate_limiter
    }

    pub fn otlp_tracer(&self) -> &OtlpTracer {
        &self.otlp_tracer
    }

    pub fn metrics(&self) -> &PortalMetrics {
        &self.metrics
    }

    pub fn broadcast_sse(&self, event: PortalSseEvent) {
        let _ = self.sse_tx.send(event);
    }

    /// Broadcasts a Datastar `datastar-patch-elements` SSE morph patch to all connected tabs.
    pub fn broadcast_patch_elements(
        &self,
        selector: impl Into<String>,
        mode: impl Into<String>,
        html: impl Into<String>,
    ) {
        self.broadcast_sse(PortalSseEvent::PatchElements {
            selector: selector.into(),
            mode: mode.into(),
            html: html.into(),
        });
    }

    /// Renders and broadcasts the Roc-generated `#policy-proposals-body` fragment via Datastar SSE.
    pub fn broadcast_policy_proposals_patch(&self) {
        let proposals = self.live_policies.read().map_or_else(
            |_| Vec::new(),
            |g| g.proposals.iter().rev().cloned().collect(),
        );
        let dev_principals = self.dev_principals();
        let html = crate::views::render_policy_proposals_fragment(&proposals, &dev_principals);
        self.broadcast_patch_elements("#policy-proposals-body", "morph", html);
    }

    /// Renders and broadcasts the Roc-generated `#ops-canary-body` fragment via Datastar SSE.
    pub fn broadcast_canary_patch(&self) {
        let widgets: Vec<CanaryWidgetEntry> = self
            .canary_widgets
            .read()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default();
        let html = crate::views::render_ops_canary_fragment(&widgets);
        self.broadcast_patch_elements("#ops-canary-body", "morph", html);
    }

    /// Renders and broadcasts the Roc-generated `#ops-slot-health-body` fragment via Datastar SSE.
    pub fn broadcast_slot_health_patch(&self) {
        let sh = snapshot_slot_health_json(self);
        let html = crate::views::render_ops_slot_health_fragment(&sh);
        self.broadcast_patch_elements("#ops-slot-health-body", "morph", html);
    }

    pub fn subscribe_sse(&self) -> broadcast::Receiver<PortalSseEvent> {
        self.sse_tx.subscribe()
    }

    fn load_raw_notifications(&self, key: &str) -> Vec<PortalNotification> {
        self.valkey_backend
            .get(key)
            .ok()
            .flatten()
            .and_then(|raw| serde_json::from_str::<Vec<PortalNotification>>(&raw).ok())
            .unwrap_or_default()
    }

    /// Prepends a brand-neutral notification into `portico:kernel:notifications:{tenant_id}` in Valkey
    /// (deduplicated by `id`, capped at 40 entries, 24h TTL) and broadcasts
    /// [`PortalSseEvent::NotificationPushed`] to connected portal tabs.
    pub fn push_notification(&self, tenant_id: &str, item: PortalNotification) {
        let item = PortalNotification {
            created_at_unix: if item.created_at_unix == 0 {
                now_unix()
            } else {
                item.created_at_unix
            },
            ..item
        };
        let sse_event = PortalSseEvent::NotificationPushed {
            id: item.id.clone(),
            severity: item.severity.clone(),
            category: item.category.clone(),
            title: item.title.clone(),
            message: item.message.clone(),
            link: item.link.clone(),
        };
        let key = notifications_key(tenant_id);
        let dedup_id = item.id.clone();
        let updated: Vec<PortalNotification> = std::iter::once(item)
            .chain(
                self.load_raw_notifications(&key)
                    .into_iter()
                    .filter(|existing| existing.id != dedup_id),
            )
            .take(PORTAL_NOTIFICATIONS_MAX)
            .collect();
        if let Ok(encoded) = serde_json::to_string(&updated) {
            let _ = self
                .valkey_backend
                .set(&key, &encoded, Some(PORTAL_NOTIFICATIONS_TTL_SECS));
        }
        self.broadcast_sse(sse_event);
    }

    /// Removes a previously pushed notification by `id` from `portico:kernel:notifications:{tenant_id}`
    /// (e.g., when an open workflow task is completed, cancelled, or reassigned away).
    pub fn prune_notification(&self, tenant_id: &str, notification_id: &str) {
        let key = notifications_key(tenant_id);
        let existing = self.load_raw_notifications(&key);
        let next: Vec<PortalNotification> = existing
            .into_iter()
            .filter(|item| item.id != notification_id)
            .collect();
        if let Ok(encoded) = serde_json::to_string(&next) {
            let _ = self
                .valkey_backend
                .set(&key, &encoded, Some(PORTAL_NOTIFICATIONS_TTL_SECS));
        }
    }

    /// Lists pushed tenant notifications visible to a caller with `caller_roles`.
    /// Items with empty `target_roles` are visible to all authenticated users in the tenant;
    /// callers holding a matching role (or any governor/owner role) see role-targeted items.
    pub fn list_pushed_notifications(
        &self,
        tenant_id: &str,
        caller_roles: &[String],
    ) -> Vec<PortalNotification> {
        self.list_pushed_notifications_matching(tenant_id, None, None, caller_roles)
    }

    /// Lists pushed tenant notifications visible to `resolved`, matching both role targets
    /// (`"data_owner"`, `"data_steward"`, ...) and user-specific targets (`"user:<slug>"` or
    /// `"user:<actor_id>"`).
    pub fn list_pushed_notifications_for_principal(
        &self,
        resolved: &ResolvedPrincipal,
        caller_roles: &[String],
    ) -> Vec<PortalNotification> {
        self.list_pushed_notifications_matching(
            &resolved.tenant_id,
            Some(resolved.principal_slug.as_str()),
            Some(resolved.principal.actor_id()),
            caller_roles,
        )
    }

    fn list_pushed_notifications_matching(
        &self,
        tenant_id: &str,
        principal_slug: Option<&str>,
        actor_id: Option<&str>,
        caller_roles: &[String],
    ) -> Vec<PortalNotification> {
        let is_governor_or_owner = caller_roles
            .iter()
            .any(|role| is_privileged_notification_role(role));
        let normalized_roles: BTreeSet<String> = caller_roles
            .iter()
            .map(|r| r.trim().to_ascii_lowercase())
            .filter(|r| !r.is_empty())
            .collect();
        let slug_lc = principal_slug.map(|s| s.trim().to_ascii_lowercase());
        let actor_lc = actor_id.map(|s| s.trim().to_ascii_lowercase());
        let key = notifications_key(tenant_id);
        self.load_raw_notifications(&key)
            .into_iter()
            .filter(|item| {
                if item.target_roles.is_empty() {
                    return true;
                }
                let mut has_user_targets = false;
                let mut has_role_targets = false;
                for target in &item.target_roles {
                    let trimmed = target.trim();
                    if let Some(uid_raw) = trimmed.strip_prefix("user:") {
                        has_user_targets = true;
                        let uid = uid_raw.trim().to_ascii_lowercase();
                        if !uid.is_empty()
                            && (slug_lc.as_deref() == Some(uid.as_str())
                                || actor_lc.as_deref() == Some(uid.as_str()))
                        {
                            return true;
                        }
                    } else if !trimmed.is_empty() {
                        has_role_targets = true;
                        if normalized_roles.contains(&trimmed.to_ascii_lowercase()) {
                            return true;
                        }
                    }
                }
                // Owners & Governors retain oversight of role-targeted governance alerts,
                // while user-only personal alerts (e.g. "your request was approved") stay scoped to that user.
                has_role_targets && !has_user_targets && is_governor_or_owner
            })
            .collect()
    }

    /// Dispatches an in-process slice request through `PlatformKernel::dispatch_slice`
    /// while attaching an `AuthorizedGrant` and `RevocationStore` for transactional outbox writes.
    pub fn dispatch_internal_slice_with_auth(
        &self,
        slice_id: &SliceId,
        path: &str,
        payload: &str,
        grant: &AuthorizedGrant,
    ) -> Result<String, SliceError> {
        let revocations = self.revocation_store();
        *self.pending_auth.lock().expect("pending_auth lock poisoned") =
            Some((grant.clone(), revocations));
        self.kernel.dispatch_slice(slice_id, path, payload)
    }

    pub fn pg_backend(&self) -> &dyn PgBackend {
        self.pg_backend.as_ref()
    }

    pub fn pg_backend_arc(&self) -> Arc<dyn PgBackend> {
        Arc::clone(&self.pg_backend)
    }

    pub fn in_memory_pg(&self) -> Option<&InMemoryPgBackend> {
        self.in_memory_pg.as_deref()
    }

    pub fn kafka_broker(&self) -> &dyn KafkaBroker {
        self.kafka_broker.as_ref()
    }

    pub fn search_backend(&self) -> Arc<dyn SearchBackend> {
        Arc::clone(&self.search_backend)
    }

    pub fn workflow_store(&self) -> &Arc<dyn WorkflowStore> {
        &self.workflow_store
    }

    pub fn effective_now_unix(&self) -> u64 {
        now_unix().saturating_add(self.sim_clock_offset_secs.load(Ordering::Relaxed))
    }

    pub fn advance_sim_clock_secs(&self, delta: u64) -> u64 {
        self.sim_clock_offset_secs
            .fetch_add(delta, Ordering::SeqCst);
        self.effective_now_unix()
    }

    pub fn broadcast_workflow_event(
        &self,
        tenant_id: &str,
        instance_id: &str,
        action: &str,
        step_id: &str,
        actor: &str,
    ) {
        let open_tasks_count = self
            .workflow_store
            .list_all_tasks(tenant_id, false)
            .map_or(0, |tasks| tasks.len());
        self.broadcast_sse(PortalSseEvent::WorkflowUpdated {
            tenant_id: tenant_id.to_owned(),
            instance_id: instance_id.to_owned(),
            action: action.to_owned(),
            step_id: step_id.to_owned(),
            actor: actor.to_owned(),
            open_tasks_count,
        });
    }

    pub fn broadcast_workflow_updated(&self, instance_id: &str, event_kind: &str) {
        self.broadcast_workflow_event("production", instance_id, event_kind, "", "system");
    }

    pub fn open_workflow_task_count_for(&self, resolved: &ResolvedPrincipal) -> usize {
        let effective_roles: Vec<RoleName> = RoleRegistry::default_portico()
            .effective_roles(&resolved.subject_roles)
            .into_iter()
            .collect();
        self.workflow_store
            .list_tasks_for_principal(
                &resolved.tenant_id,
                resolved.principal.actor_id(),
                &effective_roles,
                &resolved.scope,
                false,
            )
            .map_or(0, |tasks| tasks.len())
    }

    pub fn has_registered_workflows(&self, tenant_id: &str) -> bool {
        self.workflow_store
            .list_definitions(tenant_id)
            .is_ok_and(|defs| !defs.is_empty())
    }

    /// Promotes or shifts a widget's live canary ring in the portal registry.
    ///
    /// Promoting to `"stable"` (or `"prod"` / `"production"` / `"100%"` / `"ga"`) sets
    /// `active_ring = "stable"` with `canary_percent = 0`. Passing `"canary"` or a numeric
    /// percentage (e.g. `"25%"`) places the widget in the `"canary"` ring.
    pub fn apply_canary_ring_promotion(
        &self,
        widget_id: &str,
        target_ring: &str,
    ) -> Result<CanaryWidgetEntry, String> {
        let clean_id = widget_id.trim();
        if clean_id.is_empty() {
            return Err("widget_id cannot be empty".to_owned());
        }
        let normalized = target_ring.trim().to_ascii_lowercase();
        let (ring, pct) = if matches!(
            normalized.as_str(),
            "stable" | "prod" | "production" | "100%" | "ga"
        ) {
            ("stable".to_owned(), 0u8)
        } else if normalized == "canary" {
            ("canary".to_owned(), 20u8)
        } else if let Some(num_str) = normalized.strip_suffix('%') {
            match num_str.trim().parse::<u8>() {
                Ok(100) => ("stable".to_owned(), 0u8),
                Ok(p) if p > 0 => (
            "canary".to_owned(),
            p.clamp(
                crate::constants::MIN_CANARY_PERCENT,
                crate::constants::MAX_CANARY_PERCENT,
            ),
        ),
                _ => ("stable".to_owned(), 0u8),
            }
        } else if normalized.is_empty() {
            ("stable".to_owned(), 0u8)
        } else {
            (normalized, 0u8)
        };

        let now = now_unix();
        let mut guard = self
            .canary_widgets
            .write()
            .map_err(|_| "canary registry lock poisoned".to_owned())?;
        let entry = guard
            .entry(clean_id.to_owned())
            .or_insert_with(|| CanaryWidgetEntry {
                widget_id: clean_id.to_owned(),
                slice_id: "workflow".to_owned(),
                stable_version: "1.0.0".to_owned(),
                canary_version: "1.0.0-canary.1".to_owned(),
                active_ring: "canary".to_owned(),
                canary_percent: 20,
                canary_errors: 0,
                auto_rollback_threshold: 3,
                rollback_count: 0,
                last_rollback_reason: None,
                updated_at_unix: now,
            });
        if ring == "stable" && entry.active_ring == "canary" && !entry.canary_version.is_empty() {
            entry.stable_version = entry
                .canary_version
                .split('-')
                .next()
                .unwrap_or(&entry.canary_version)
                .to_owned();
        }
        entry.active_ring = ring;
        entry.canary_percent = pct;
        entry.canary_errors = 0;
        entry.updated_at_unix = now;
        Ok(entry.clone())
    }

    pub fn backend_report(&self) -> &BackendReport {
        &self.backend_report
    }

    pub fn outbox_relay(&self) -> &OutboxRelay {
        &self.outbox_relay
    }

    pub fn revocation_store(&self) -> RevocationStore {
        self.revocations
            .read()
            .expect("revocations lock poisoned")
            .store
            .clone()
    }

    pub fn is_delegation_revoked(&self, delegation_id: &str) -> bool {
        DelegationId::parse(delegation_id)
            .ok()
            .is_some_and(|del| self.revocation_store().is_delegation_revoked(&del))
    }

    pub fn is_default_obo_revoked(&self) -> bool {
        self.extension
            .default_obo_delegation_id()
            .is_some_and(|del_id| self.is_delegation_revoked(del_id))
    }

    pub fn is_principal_obo_revoked(&self, resolved: &ResolvedPrincipal) -> bool {
        resolved
            .principal
            .delegation_id()
            .map_or_else(
                || self.is_default_obo_revoked(),
                |del| self.revocation_store().is_delegation_revoked(del),
            )
    }

    pub fn valkey_backend(&self) -> &dyn ValkeyBackend {
        self.valkey_backend.as_ref()
    }

    pub fn valkey_backend_arc(&self) -> Arc<dyn ValkeyBackend> {
        Arc::clone(&self.valkey_backend)
    }

    pub fn bff_signer(&self) -> &BffHeaderSigner {
        &self.bff_signer
    }

    pub fn jwt_verifier(&self) -> JwtVerifier {
        self.jwt_verifier
            .read()
            .expect("jwt_verifier lock poisoned")
            .clone()
    }

    /// Performs zero-downtime Ed25519 signing key rotation (`portico-ed25519-vN` -> `portico-ed25519-v(N+1)`),
    /// retaining prior public keys in JWKS for verify-only continuity.
    pub fn rotate_ed25519_signing_key(&self) -> (String, String, String, u64) {
        let next_gen = self.jwt_rotation_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let new_kid = format!("portico-ed25519-v{next_gen}");
        let mut seed_input = Vec::with_capacity(self.signing_secret.len() + 32);
        seed_input.extend_from_slice(&self.signing_secret);
        seed_input.extend_from_slice(b":rotate:");
        seed_input.extend_from_slice(&next_gen.to_le_bytes());
        seed_input.extend_from_slice(&now_unix().to_le_bytes());
        let new_seed = JwtVerifier::ed25519_seed_from_secret(&seed_input);
        let mut guard = self
            .jwt_verifier
            .write()
            .expect("jwt_verifier lock poisoned");
        let prev_kid = guard.active_kid().to_owned();
        let public_x = guard.rotate_ed25519_keypair(new_kid.clone(), new_seed);
        (prev_kid, new_kid, public_x, next_gen)
    }

    pub fn jwt_rotation_gen(&self) -> u64 {
        self.jwt_rotation_gen.load(Ordering::Relaxed)
    }

    pub fn require_jwt(&self) -> bool {
        self.require_jwt
    }

    pub fn live_evaluator(&self) -> CedarEvaluator {
        self.live_policies
            .read()
            .map_or_else(|_| self.registry.evaluator.clone(), |g| g.evaluator.clone())
    }

    pub fn live_slice_cedar(
        &self,
        slice_id: &str,
        fallback_raw: &str,
        fallback_count: usize,
    ) -> (String, usize) {
        self.live_policies
            .read()
            .ok()
            .and_then(|g| g.slice_cedar_overrides.get(slice_id).cloned())
            .unwrap_or_else(|| (fallback_raw.to_owned(), fallback_count))
    }

    pub fn live_policy_generation(&self) -> u64 {
        self.live_policies.read().map_or(1, |g| g.generation)
    }

    pub fn persist_live_policies(&self) {
        let persisted = self.live_policies.read().ok().map(|g| PersistedPolicyOverlay {
            slice_cedar_overrides: g.slice_cedar_overrides.clone(),
            proposals: g.proposals.clone(),
            generation: g.generation,
        });
        if let Some(p) = persisted
            && let Ok(json) = serde_json::to_string(&p)
        {
            let _ = self
                .valkey_backend
                .set(VALKEY_LIVE_POLICIES_KEY, &json, None);
        }
    }

    fn load_policy_draft_index(&self, tenant_id: &str) -> BTreeSet<String> {
        let idx_key = policy_drafts_index_key(tenant_id);
        self.valkey_backend
            .get(&idx_key)
            .ok()
            .flatten()
            .and_then(|raw| serde_json::from_str::<BTreeSet<String>>(&raw).ok())
            .unwrap_or_default()
    }

    fn save_policy_draft_index(&self, tenant_id: &str, index: &BTreeSet<String>) {
        let idx_key = policy_drafts_index_key(tenant_id);
        if index.is_empty() {
            let _ = self.valkey_backend.del(&idx_key);
        } else if let Ok(encoded) = serde_json::to_string(index) {
            let _ = self.valkey_backend.set(&idx_key, &encoded, None);
        }
    }

    /// Persists a contract-drift Cedar policy draft for `(tenant_id, draft.slice_id)` in Valkey.
    pub fn stage_policy_draft(&self, tenant_id: &str, draft: &StagedPolicyDraft) {
        let tenant = normalize_tenant_id(Some(tenant_id));
        let slice = draft.slice_id.trim();
        if slice.is_empty() {
            return;
        }
        if let Ok(encoded) = serde_json::to_string(draft) {
            let key = policy_draft_key(&tenant, slice);
            let _ = self.valkey_backend.set(&key, &encoded, None);
            let mut index = self.load_policy_draft_index(&tenant);
            if index.insert(slice.to_owned()) {
                self.save_policy_draft_index(&tenant, &index);
            }
        }
    }

    /// Loads a staged Cedar policy draft for `(tenant_id, slice_id)` from Valkey.
    pub fn load_policy_draft(&self, tenant_id: &str, slice_id: &str) -> Option<StagedPolicyDraft> {
        let tenant = normalize_tenant_id(Some(tenant_id));
        let slice = slice_id.trim();
        if slice.is_empty() {
            return None;
        }
        let key = policy_draft_key(&tenant, slice);
        self.valkey_backend
            .get(&key)
            .ok()
            .flatten()
            .and_then(|raw| serde_json::from_str::<StagedPolicyDraft>(&raw).ok())
    }

    /// Removes a staged Cedar policy draft for `(tenant_id, slice_id)` from Valkey.
    pub fn clear_policy_draft(&self, tenant_id: &str, slice_id: &str) {
        let tenant = normalize_tenant_id(Some(tenant_id));
        let slice = slice_id.trim();
        if slice.is_empty() {
            return;
        }
        let key = policy_draft_key(&tenant, slice);
        let _ = self.valkey_backend.del(&key);
        let mut index = self.load_policy_draft_index(&tenant);
        if index.remove(slice) {
            self.save_policy_draft_index(&tenant, &index);
        }
    }

    /// Lists all staged Cedar policy drafts for `tenant_id`, ordered newest first then by `slice_id`.
    pub fn list_policy_drafts(&self, tenant_id: &str) -> Vec<StagedPolicyDraft> {
        let tenant = normalize_tenant_id(Some(tenant_id));
        let mut drafts: Vec<StagedPolicyDraft> = self
            .load_policy_draft_index(&tenant)
            .into_iter()
            .filter_map(|slice_id| self.load_policy_draft(&tenant, &slice_id))
            .collect();
        drafts.sort_by(|a, b| {
            b.created_at_unix
                .cmp(&a.created_at_unix)
                .then_with(|| a.slice_id.cmp(&b.slice_id))
        });
        drafts
    }

    pub fn dev_principals(&self) -> Vec<DevPrincipalSpec> {
        self.extension
            .dev_principals()
            .into_iter()
            .map(|mut spec| {
                spec.resolved = self.apply_taxonomy_scope(spec.resolved);
                spec
            })
            .collect()
    }

    /// Resolves a dev principal slug against `extension.dev_principals()`, falling back
    /// to the first registered dev principal or [`ResolvedPrincipal::default_anonymous`].
    pub fn resolve_dev_principal(&self, raw: Option<&str>) -> ResolvedPrincipal {
        let specs = self.extension.dev_principals();
        let resolved = if let Some(needle) = raw.map(str::trim).filter(|s| !s.is_empty()) {
            let canonical_slug = self
                .users
                .resolve_any(needle)
                .map(|u| u.principal_slug);
            let match_target = canonical_slug.as_deref().unwrap_or(needle);
            if let Some(found) = specs.iter().find(|spec| {
                spec.slug.eq_ignore_ascii_case(match_target)
                    || spec
                        .resolved
                        .principal_slug
                        .eq_ignore_ascii_case(match_target)
                    || spec
                        .resolved
                        .principal
                        .actor_id()
                        .eq_ignore_ascii_case(match_target)
                    || (!spec.resolved.initials.is_empty()
                        && spec
                            .resolved
                            .initials
                            .eq_ignore_ascii_case(needle.trim_start_matches('@')))
            }) {
                found.resolved.clone()
            } else {
                specs
                    .into_iter()
                    .next()
                    .map_or_else(ResolvedPrincipal::default_anonymous, |spec| spec.resolved)
            }
        } else {
            specs
                .into_iter()
                .next()
                .map_or_else(ResolvedPrincipal::default_anonymous, |spec| spec.resolved)
        };
        self.apply_taxonomy_scope(resolved)
    }

    pub(crate) fn verify_jwt_token(&self, token: &str) -> Result<JwtClaims, TrustError> {
        if let Some(ref remote) = self.remote_jwks
            && let Ok(claims) = remote.verify_or_refresh(token)
        {
            return Ok(claims);
        }
        self.jwt_verifier().verify(token)
    }

    /// Resolves a verified [`crate::request_context::RequestContext<Authenticated>`] for an HTML
    /// page route through the shared credential and tenant precedence pipeline.
    pub fn resolve_page_context(
        &self,
        headers: &HeaderMap,
        query_principal: Option<&str>,
        query_tenant: Option<&str>,
    ) -> crate::request_context::RequestContext<crate::request_context::Authenticated> {
        crate::request_context::RequestContext::from_http(headers, query_principal, query_tenant)
            .verify_for_page(self)
    }

    /// Resolves a strictly verified [`crate::request_context::RequestContext<Authenticated>`] for an API route.
    pub fn resolve_request_context(
        &self,
        headers: &HeaderMap,
        query_principal: Option<&str>,
        query_tenant: Option<&str>,
    ) -> Result<
        crate::request_context::RequestContext<crate::request_context::Authenticated>,
        TrustError,
    > {
        crate::request_context::RequestContext::from_http(headers, query_principal, query_tenant)
            .verify_strict(self)
    }

    pub fn resolve_page_principal(
        &self,
        headers: &HeaderMap,
        query_principal: Option<&str>,
    ) -> ResolvedPrincipal {
        self.resolve_page_principal_with_tenant(headers, query_principal, None)
    }

    pub fn resolve_page_principal_with_tenant(
        &self,
        headers: &HeaderMap,
        query_principal: Option<&str>,
        query_tenant: Option<&str>,
    ) -> ResolvedPrincipal {
        self.resolve_page_context(headers, query_principal, query_tenant)
            .into_resolved()
    }

    /// Resolves the caller's `ResolvedPrincipal` through the shared [`crate::request_context::RequestContext`]
    /// typestate pipeline (identical precedence to SSR pages, failing closed on invalid JWTs).
    pub fn resolve_request_principal(
        &self,
        headers: &HeaderMap,
        query_principal: Option<&str>,
    ) -> Result<ResolvedPrincipal, TrustError> {
        self.resolve_request_principal_with_tenant(headers, query_principal, None)
    }

    pub fn resolve_request_principal_with_tenant(
        &self,
        headers: &HeaderMap,
        query_principal: Option<&str>,
        query_tenant: Option<&str>,
    ) -> Result<ResolvedPrincipal, TrustError> {
        self.resolve_request_context(headers, query_principal, query_tenant)
            .map(crate::request_context::RequestContext::into_resolved)
    }

    /// Durable store for Envoy chat sessions, 24×7 autonomous mandates, runs, and traces.
    pub fn agent_store(&self) -> &Arc<portico_agent::AgentStore> {
        &self.agent_store
    }

    /// Governed Anthropic/fallback `AgentEngine`.
    pub fn agent_engine(&self) -> &Arc<portico_agent::AgentEngine> {
        &self.agent_engine
    }

    /// 24×7 autonomous mandate scheduler & event reactor.
    pub fn autonomous_runtime(&self) -> &Arc<portico_agent::AutonomousRuntime> {
        &self.autonomous_runtime
    }

    pub fn revoke_delegation(&self, delegation: DelegationId) {
        let del_str = delegation.as_str().to_owned();
        let del_key = format!("portico:kernel:revoked:{del_str}");
        let mut guard = self
            .revocations
            .write()
            .expect("revocations lock poisoned");
        guard.store.revoke_delegation(delegation.clone());
        guard.revoked_ids.insert(delegation);
        let epoch = guard.store.current_epoch().to_string();
        drop(guard);
        self.agent_store.sync_delegation_revocation(&del_str, true);
        let _ = self
            .valkey_backend
            .set("portico:kernel:revocation_epoch", &epoch, None);
        let _ = self.valkey_backend.set(&del_key, "1", None);
    }

    pub fn restore_delegation(&self, delegation: &DelegationId) {
        let mut guard = self
            .revocations
            .write()
            .expect("revocations lock poisoned");
        guard.revoked_ids.remove(delegation);
        let fresh = RevocationStore::new();
        for remaining in &guard.revoked_ids {
            fresh.revoke_delegation(remaining.clone());
        }
        guard.store = fresh;
        let epoch = guard.store.current_epoch().to_string();
        drop(guard);
        self.agent_store
            .sync_delegation_revocation(delegation.as_str(), false);
        let _ = self
            .valkey_backend
            .set("portico:kernel:revocation_epoch", &epoch, None);
        let _ = self
            .valkey_backend
            .del(&format!("portico:kernel:revoked:{}", delegation.as_str()));
    }

    /// Convenience helper for extension SSR pages to wrap a body HTML fragment in the
    /// full Portal Shell chrome (navigation, CSP nonces, import map, shell config, brand CSS).
    #[allow(clippy::too_many_arguments)]
    pub fn render_shell_html(
        &self,
        resolved: &ResolvedPrincipal,
        active_path: &str,
        page_title: &str,
        breadcrumb_group: &str,
        breadcrumb_page: &str,
        breadcrumb_dynamic: &str,
        composition: CompositionPolicy,
        mfe_override: Option<&MfeOverride>,
        body_html: &str,
    ) -> Html<String> {
        let revocations = self.revocation_store();
        let live_eval = self.live_evaluator();
        let top_nav = self
            .registry
            .top_nav_for_with(&live_eval, resolved, &revocations);
        let nav = self
            .registry
            .side_nav_for_with(&live_eval, resolved, &revocations);
        let audit_count = self.audit.snapshot().len();
        let import_map = self.kernel.build_import_map_json();
        let dev_principals = self.dev_principals();
        let shell_config = self.effective_shell_config();
        let extra_widgets = self.extension.extra_widget_entries();
        let extra_nav_items = self.extension.extra_nav_items(self, resolved);
        let persona_metas = self.extension.persona_experiences();
        let active_persona_short = resolve_active_persona(&persona_metas, resolved, None)
            .ok()
            .map(|choice| choice.active.short_label);
        let open_workflow_tasks = self.open_workflow_task_count_for(resolved);
        let notification_count = notification_count_for_principal(self, resolved);
        let has_workflows = self.has_registered_workflows(&resolved.tenant_id);
        let feature_flags = self.feature_flags.evaluate_all_for(resolved);
        let can_use_dev_harness = self.can_use_dev_harness(resolved);
        let portal_ui_debug = self.is_portal_ui_debug_enabled(resolved);

        Html(render_portal_shell(&ShellParams {
            brand: &self.brand,
            dev_principals: &dev_principals,
            shell_config: &shell_config,
            feature_flags: &feature_flags,
            can_use_dev_harness,
            portal_ui_debug,
            extra_widget_entries: &extra_widgets,
            extra_nav_items: &extra_nav_items,
            active_path,
            page_title,
            breadcrumb_group,
            breadcrumb_page,
            breadcrumb_dynamic,
            composition,
            resolved,
            obo_revoked: self.is_principal_obo_revoked(resolved),
            top_nav: &top_nav,
            nav_groups: &nav,
            audit_count,
            persona_metas: &persona_metas,
            active_persona_short: active_persona_short.as_deref(),
            open_workflow_tasks,
            notification_count,
            has_workflows,
            registry: &self.registry,
            import_map_json: &import_map,
            asset_v: self.boot_v,
            mfe_override,
            body_html,
        }))
    }
}

// ---------------------------------------------------------------------------
// Exported Reusable Helpers
// ---------------------------------------------------------------------------

pub fn resolve_tenant_id(
    headers: &HeaderMap,
    query_tenant: Option<&str>,
    jwt_tid: Option<&str>,
) -> String {
    let header_tenant = headers
        .get("x-portico-tenant")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let query_t = query_tenant.map(str::trim).filter(|s| !s.is_empty());
    let cookie_t = extract_cookie(headers, "portico_tenant");
    let candidate = jwt_tid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(header_tenant)
        .or(query_t)
        .or(cookie_t.as_deref());
    crate::request_context::TenantId::normalize(candidate).into_string()
}

fn is_https_request(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("https"))
}

fn format_session_cookie(name: &str, value: &str, max_age: u64, secure: bool) -> String {
    let sec = if secure { "; Secure" } else { "" };
    format!("{name}={value}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}{sec}")
}

/// Extracts a named cookie value from the HTTP `Cookie` header.
pub fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for pair in raw.split(';') {
        let trimmed = pair.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == name
        {
            let val = v.trim();
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
    }
    None
}

/// Returns current UNIX timestamp in seconds.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Formats a standard `401 Unauthorized` JSON response for invalid JWTs and clears `portico_session`.
pub fn jwt_unauthorized_json(err: &TrustError) -> Response {
    let mut res = (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({
            "error": "ERR_INVALID_JWT",
            "reason": err.to_string(),
        })),
    )
        .into_response();
    if let Ok(val) = axum::http::HeaderValue::from_str(
        "portico_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0",
    ) {
        res.headers_mut().insert(header::SET_COOKIE, val);
    }
    res
}

/// Parsed HTTP/1.1 response from an upstream vertical slice.
#[derive(Debug, Clone)]
pub struct UpstreamHttpResponse {
    pub status: u16,
    pub content_type: Option<String>,
    pub content_disposition: Option<String>,
    pub body: Vec<u8>,
}

/// Parses a raw HTTP/1.1 wire response (including `Transfer-Encoding: chunked`).
pub fn parse_http1_response(raw: &[u8]) -> Result<UpstreamHttpResponse, String> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP/1.1 response from upstream slice".to_owned())?;
    let head_str = std::str::from_utf8(&raw[..sep])
        .map_err(|e| format!("invalid UTF-8 HTTP headers from upstream slice: {e}"))?;
    let raw_body = &raw[sep + 4..];

    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "missing HTTP status line".to_owned())?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| format!("invalid HTTP status line '{status_line}'"))?;

    let mut content_type = None;
    let mut content_disposition = None;
    let mut is_chunked = false;

    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let v = val.trim();
            if name.eq_ignore_ascii_case("content-type") {
                content_type = Some(v.to_owned());
            } else if name.eq_ignore_ascii_case("content-disposition") {
                content_disposition = Some(v.to_owned());
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let body = if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };

    Ok(UpstreamHttpResponse {
        status,
        content_type,
        content_disposition,
        body,
    })
}

/// Decodes an HTTP/1.1 chunked transfer-encoded response body.
pub fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_end])
            .map_err(|_| "invalid chunk size line".to_owned())?;
        let hex_size = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_size, 16)
            .map_err(|_| format!("invalid chunk size '{hex_size}'"))?;
        pos += rel_end + 2;
        if chunk_len == 0 {
            break;
        }
        let end = pos
            .checked_add(chunk_len)
            .filter(|&e| e <= raw.len())
            .ok_or_else(|| "truncated chunked response body".to_owned())?;
        out.extend_from_slice(&raw[pos..end]);
        pos = end.saturating_add(2);
    }
    Ok(out)
}

/// Percent-encodes a URL query parameter value (RFC 3986 unreserved characters preserved).
pub fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Parses a single numeric metric value from Prometheus text exposition format.
pub fn parse_prom_metric(text: &str, metric_key: &str) -> f64 {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix(metric_key)
            && rest.starts_with(' ')
            && let Ok(v) = rest.trim().parse::<f64>()
        {
            return v;
        }
    }
    0.0
}

/// Evaluates `Action::ViewAudit` on `portico.audit` via `AuthPipeline`, optionally auditing the decision.
pub fn check_governor_access(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
    record_audit: bool,
) -> Result<(), (String, String)> {
    let revocations = state.revocation_store();
    let action = ActionName::parse("Action::ViewAudit").expect("valid action");
    let ds = DatasetId::parse("portico.audit").expect("valid dataset");
    let res = AuthPipeline::new()
        .authenticate(
            resolved.principal.clone(),
            resolved.subject_roles.clone(),
            resolved.agent_roles.clone(),
        )
        .evaluate(&state.live_evaluator(), &action, &ds, &[], false)
        .and_then(|auth| auth.mint_capability::<()>(revocations, state.audit.clone()));
    match res {
        Ok(cap) => {
            if record_audit {
                let _ = cap.execute(|_| Ok(()));
            }
            Ok(())
        }
        Err(err) => {
            if record_audit {
                state.audit.record_for_principal(
                    &resolved.principal,
                    action,
                    ds.as_str(),
                    if matches!(err, CapError::DelegationRevoked { .. }) {
                        AuditDecision::Revoked
                    } else {
                        AuditDecision::Deny
                    },
                    Vec::new(),
                    err.to_string(),
                );
            }
            Err((err.code().to_owned(), err.to_string()))
        }
    }
}

// ---------------------------------------------------------------------------
// Query Parameter DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, Default)]
pub struct PageQuery {
    pub principal: Option<String>,
    pub tenant: Option<String>,
    pub symbol: Option<String>,
    pub venue: Option<String>,
    #[serde(rename = "mfe-override")]
    pub mfe_override: Option<String>,
    pub iframe_fault: Option<String>,
    pub render_fault: Option<String>,
    pub name: Option<String>,
    #[serde(default)]
    pub tab: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct SearchQuery {
    pub principal: Option<String>,
    pub q: Option<String>,
    pub facet: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct AuditFilterQuery {
    pub principal: Option<String>,
    pub decision: Option<String>,
    pub actor: Option<String>,
    pub action: Option<String>,
    pub trace_id: Option<String>,
    pub after_seq: Option<u64>,
    pub format: Option<String>,
    #[serde(rename = "mfe-override")]
    pub mfe_override: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct PoliciesPageQuery {
    pub principal: Option<String>,
    pub tenant: Option<String>,
    #[serde(rename = "mfe-override")]
    pub mfe_override: Option<String>,
    pub draft_slice: Option<String>,
    pub contract_id: Option<String>,
}

// ---------------------------------------------------------------------------
// Core Governance SSR Pages (`/workspace`, `/audit`, `/ops`, `/policies`, `/agents`)
// ---------------------------------------------------------------------------

pub async fn page_workspace(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Html<String> {
    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );
    let revocations = state.revocation_store();
    let live_eval = state.live_evaluator();
    let catalog = state
        .registry
        .widget_catalog_for_with(&live_eval, &resolved, &revocations);
    let shell_config = state.extension.shell_client_config();
    let body = render_workspace_body(&resolved.principal_slug, &catalog, &shell_config);
    let mfe_override = parse_mfe_override(q.mfe_override.as_deref());

    state.render_shell_html(
        &resolved,
        "/workspace",
        "Composable Canvas",
        "Discover",
        "Composable Canvas",
        "Live Mashup",
        CompositionPolicy::Composable,
        mfe_override.as_ref(),
        &body,
    )
}

pub fn filter_audit_records(
    records: &[portico_core::AuditRecord],
    q: &AuditFilterQuery,
) -> Vec<portico_core::AuditRecord> {
    let decision = q
        .decision
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"));
    let actor = q
        .actor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let action = q
        .action
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let trace_id = q
        .trace_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let after_seq = q.after_seq;

    records
        .iter()
        .filter(|r| {
            after_seq.is_none_or(|seq| r.sequence > seq)
                && decision.is_none_or(|d| r.decision.as_str().eq_ignore_ascii_case(d))
                && actor.is_none_or(|a| {
                    let needle = a.to_ascii_lowercase();
                    r.actor_id.to_ascii_lowercase().contains(&needle)
                        || r.subject_id
                            .as_deref()
                            .is_some_and(|s| s.to_ascii_lowercase().contains(&needle))
                })
                && action.is_none_or(|a| {
                    r.action
                        .as_str()
                        .to_ascii_lowercase()
                        .contains(&a.to_ascii_lowercase())
                })
                && trace_id.is_none_or(|t| {
                    r.trace_id
                        .as_deref()
                        .is_some_and(|tid| tid.to_ascii_lowercase().contains(&t.to_ascii_lowercase()))
                })
        })
        .cloned()
        .collect()
}

fn csv_escape_field(val: &str) -> String {
    if val.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", val.replace('"', "\"\""))
    } else {
        val.to_owned()
    }
}

pub fn audit_records_to_csv(records: &[portico_core::AuditRecord]) -> String {
    let mut out = String::from(
        "sequence,trace_id,actor_id,subject_id,delegation_id,principal_kind,action,resource,decision,policy_ids,reason\n",
    );
    for rec in records {
        let row = [
            rec.sequence.to_string(),
            rec.trace_id.clone().unwrap_or_default(),
            rec.actor_id.clone(),
            rec.subject_id.clone().unwrap_or_default(),
            rec.delegation_id.clone().unwrap_or_default(),
            rec.principal_kind.clone(),
            rec.action.as_str().to_owned(),
            rec.resource.clone(),
            rec.decision.as_str().to_owned(),
            rec.policy_ids.join(";"),
            rec.reason.clone(),
        ]
        .iter()
        .map(|f| csv_escape_field(f))
        .collect::<Vec<_>>()
        .join(",");
        out.push_str(&row);
        out.push('\n');
    }
    out
}

pub async fn page_audit(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<AuditFilterQuery>,
) -> Html<String> {
    let resolved = state.resolve_page_principal(&headers, q.principal.as_deref());
    let revocations = state.revocation_store();
    let audit_action = ActionName::parse("Action::ViewAudit").expect("valid action");
    let audit_ds = DatasetId::parse("portico.audit").expect("valid dataset");

    let pipeline_res = AuthPipeline::new()
        .authenticate(
            resolved.principal.clone(),
            resolved.subject_roles.clone(),
            resolved.agent_roles.clone(),
        )
        .evaluate(&state.live_evaluator(), &audit_action, &audit_ds, &[], false)
        .and_then(|auth| {
            auth.mint_capability::<Vec<portico_core::AuditRecord>>(revocations, state.audit.clone())
        });

    let (allowed, denial_reason, all_records) = match pipeline_res {
        Ok(cap) => {
            let ledger = state.audit.clone();
            match cap.execute(|_| Ok(ledger.snapshot())) {
                Ok(snaps) => (true, String::new(), snaps),
                Err(err) => (false, err.to_string(), Vec::new()),
            }
        }
        Err(err) => {
            state.audit.record_for_principal(
                &resolved.principal,
                audit_action,
                audit_ds.as_str(),
                if matches!(err, CapError::DelegationRevoked { .. }) {
                    AuditDecision::Revoked
                } else {
                    AuditDecision::Deny
                },
                Vec::new(),
                err.to_string(),
            );
            (false, err.to_string(), Vec::new())
        }
    };

    let filtered_records = filter_audit_records(&all_records, &q);
    let filter_view = AuditFilterView {
        decision: q.decision.as_deref().unwrap_or("").trim(),
        actor: q.actor.as_deref().unwrap_or("").trim(),
        action: q.action.as_deref().unwrap_or("").trim(),
        trace_id: q.trace_id.as_deref().unwrap_or("").trim(),
        total_count: all_records.len(),
    };
    let dev_principals = state.dev_principals();
    let body = render_audit_body(
        allowed,
        &denial_reason,
        &filtered_records,
        &resolved.principal_slug,
        &filter_view,
        &state.brand,
        &dev_principals,
    );
    let mfe_override = parse_mfe_override(q.mfe_override.as_deref());

    state.render_shell_html(
        &resolved,
        "/audit",
        "Immutable Audit Ledger",
        "Trust",
        "Audit Ledger",
        "Immutable Ledger",
        CompositionPolicy::Fixed,
        mfe_override.as_ref(),
        &body,
    )
}

/// `GET /api/audit/fragments/ledger` — Pure-Roc `Html` DSL SSR + Datastar/HTMX morphing fragment
/// for the Immutable Audit Ledger KPI strip, filters, quick-filter chips, and rows.
#[allow(clippy::unused_async)]
pub async fn api_audit_ledger_fragment(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<AuditFilterQuery>,
) -> Response {
    let resolved = state.resolve_page_principal(&headers, q.principal.as_deref());
    let revocations = state.revocation_store();
    let audit_action = ActionName::parse("Action::ViewAudit").expect("valid action");
    let audit_ds = DatasetId::parse("portico.audit").expect("valid dataset");

    let pipeline_res = AuthPipeline::new()
        .authenticate(
            resolved.principal.clone(),
            resolved.subject_roles.clone(),
            resolved.agent_roles.clone(),
        )
        .evaluate(&state.live_evaluator(), &audit_action, &audit_ds, &[], false)
        .and_then(|auth| {
            auth.mint_capability::<Vec<portico_core::AuditRecord>>(revocations, state.audit.clone())
        });

    let all_records = match pipeline_res {
        Ok(cap) => {
            let ledger = state.audit.clone();
            match cap.execute(|_| Ok(ledger.snapshot())) {
                Ok(snaps) => snaps,
                Err(err) => {
                    return (StatusCode::FORBIDDEN, err.to_string()).into_response();
                }
            }
        }
        Err(err) => {
            return (StatusCode::FORBIDDEN, err.to_string()).into_response();
        }
    };

    let filtered_records = filter_audit_records(&all_records, &q);
    let filter_view = AuditFilterView {
        decision: q.decision.as_deref().unwrap_or("").trim(),
        actor: q.actor.as_deref().unwrap_or("").trim(),
        action: q.action.as_deref().unwrap_or("").trim(),
        trace_id: q.trace_id.as_deref().unwrap_or("").trim(),
        total_count: all_records.len(),
    };
    let html = crate::views::render_audit_ledger_fragment(
        &filtered_records,
        &resolved.principal_slug,
        &filter_view,
    );
    crate::roc_html::FragmentHtml::new(html)
        .with_swap("morph")
        .with_target("#portico-audit-ledger-region")
        .into_response()
}

pub async fn page_ops(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Html<String> {
    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );
    let (allowed, denial_reason) = match check_governor_access(&state, &resolved, true) {
        Ok(()) => (true, String::new()),
        Err((_code, reason)) => (false, reason),
    };
    let dev_principals = state.dev_principals();
    let body = render_ops_body(
        allowed,
        &denial_reason,
        &resolved.principal_slug,
        &state.brand,
        &dev_principals,
    );
    let mfe_override = parse_mfe_override(q.mfe_override.as_deref());

    state.render_shell_html(
        &resolved,
        "/ops",
        "Live Ops & JWKS Key Ring",
        "Trust",
        "Live Ops & JWKS",
        "Telemetry & Key Ring",
        CompositionPolicy::Fixed,
        mfe_override.as_ref(),
        &body,
    )
}

fn extract_cedar_policy_ids(raw_cedar: &str) -> Vec<String> {
    raw_cedar
        .lines()
        .filter_map(|line| {
            let t = line.trim();
            let rest = t.strip_prefix("@id(\"")?;
            let end = rest.find("\")")?;
            Some(rest[..end].to_owned())
        })
        .collect()
}

fn extract_cedar_policy_source(raw_cedar: &str, target_policy_id: &str) -> Option<String> {
    let needle = format!("@id(\"{target_policy_id}\")");
    let start = raw_cedar.find(&needle)?;
    let rest = &raw_cedar[start..];
    let semi_end = rest.find(';').map_or(rest.len(), |idx| idx + 1);
    Some(rest[..semi_end].trim().to_owned())
}

fn format_principal_matcher(m: &portico_core::PrincipalMatcher) -> String {
    match m {
        portico_core::PrincipalMatcher::Any => "Any Principal".to_owned(),
        portico_core::PrincipalMatcher::IsAgent => "AI / Service Agents (principal is Agent)".to_owned(),
        portico_core::PrincipalMatcher::IsHuman => "Human Users (principal is User)".to_owned(),
        portico_core::PrincipalMatcher::InRoles(roles) => roles
            .iter()
            .map(|r| format!("Role::\"{}\"", r.as_str()))
            .collect::<Vec<_>>()
            .join(", "),
        portico_core::PrincipalMatcher::Specific { entity_type, id } => {
            format!("{entity_type}::\"{id}\"")
        }
    }
}

fn format_action_matcher(m: &portico_core::ActionMatcher) -> String {
    match m {
        portico_core::ActionMatcher::Any => "Any Action".to_owned(),
        portico_core::ActionMatcher::Exact(a) => a.as_str().to_owned(),
        portico_core::ActionMatcher::InList(actions) => actions
            .iter()
            .map(portico_core::ActionName::as_str)
            .collect::<Vec<_>>()
            .join(", "),
    }
}

fn format_resource_matcher(m: &portico_core::ResourceMatcher) -> String {
    match m {
        portico_core::ResourceMatcher::Any => "Any Resource".to_owned(),
        portico_core::ResourceMatcher::IsType(kind) => format!("resource is {kind:?}"),
        portico_core::ResourceMatcher::Specific { entity_type, id } => {
            format!("{entity_type}::\"{id}\"")
        }
    }
}

fn format_condition(c: &portico_core::Condition) -> String {
    match c {
        portico_core::Condition::ResourceDatasetEq(ds) => format!("dataset == \"{ds}\""),
        portico_core::Condition::ResourceDatasetIn(ds) => format!("dataset in [{}]", ds.join(", ")),
        portico_core::Condition::ResourceNamespaceEq(ns) => format!("namespace == \"{ns}\""),
        portico_core::Condition::ResourceColumnEq(col) => format!("column == \"{col}\""),
        portico_core::Condition::ResourceColumnIn(cols) => format!("column in [{}]", cols.join(", ")),
        portico_core::Condition::ResourceFieldEq { field, value } => {
            format!("row.{field} == \"{value}\"")
        }
        portico_core::Condition::ResourceFieldIn { field, values } => {
            format!("row.{field} in [{}]", values.join(", "))
        }
        portico_core::Condition::ContextIsAgent(flag) => format!("context.is_agent == {flag}"),
        portico_core::Condition::ContextHasHumanApproval(flag) => {
            format!("context.has_human_approval == {flag}")
        }
    }
}

/// `GET /policies/{slice_id}/{policy_id}` — Focused single Cedar policy detail view.
pub async fn page_policy_detail(
    State(state): State<PortalState>,
    Path((slice_id, policy_id)): Path<(String, String)>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    use crate::generated::governance_views::{
        PolicyDetailModel, PolicySiblingLink, render_policy_detail_html,
    };

    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );

    let Some(slice) = state
        .registry
        .slices
        .iter()
        .find(|s| s.manifest.id.as_str() == slice_id)
    else {
        return (
            StatusCode::NOT_FOUND,
            Html(format!("<h1>Unknown policy capability '{slice_id}'</h1>")),
        )
            .into_response();
    };

    let (raw_cedar, policy_count) =
        state.live_slice_cedar(&slice_id, &slice.raw_cedar, slice.policy_count);
    let parsed_set = portico_core::PolicySet::parse(&raw_cedar).ok();
    let matched_policy = parsed_set
        .as_ref()
        .and_then(|ps| ps.policies().iter().find(|p| p.id == policy_id));
    let Some(policy_source) = extract_cedar_policy_source(&raw_cedar, &policy_id) else {
        return (
            StatusCode::NOT_FOUND,
            Html(format!(
                "<h1>Policy '{policy_id}' not found in capability '{slice_id}'</h1>"
            )),
        )
            .into_response();
    };

    let (effect_label, effect_tone, principal_scope, action_scope, resource_scope, cond_summary, is_obo) =
        if let Some(pol) = matched_policy {
            let (eff_lbl, eff_tone) = match pol.effect {
                portico_core::Effect::Permit => ("Permit", "pill-ok"),
                portico_core::Effect::Forbid => ("Forbid", "pill-danger"),
            };
            let mut conds: Vec<String> = pol.when.iter().map(format_condition).collect();
            for u in &pol.unless {
                conds.push(format!("unless {}", format_condition(u)));
            }
            let cond_str = if conds.is_empty() {
                "No additional when/unless conditions".to_owned()
            } else {
                conds.join(" · ")
            };
            let obo = matches!(pol.principal, portico_core::PrincipalMatcher::IsAgent)
                || pol
                    .when
                    .iter()
                    .any(|c| matches!(c, portico_core::Condition::ContextIsAgent(true)));
            (
                eff_lbl.to_owned(),
                eff_tone.to_owned(),
                format_principal_matcher(&pol.principal),
                format_action_matcher(&pol.action),
                format_resource_matcher(&pol.resource),
                cond_str,
                obo,
            )
        } else {
            (
                "Policy".to_owned(),
                "pill-info".to_owned(),
                "See Cedar definition".to_owned(),
                "See Cedar definition".to_owned(),
                "See Cedar definition".to_owned(),
                "See Cedar definition".to_owned(),
                false,
            )
        };

    let siblings: Vec<PolicySiblingLink> = extract_cedar_policy_ids(&raw_cedar)
        .into_iter()
        .map(|pid| {
            let href = crate::request_context::PortalHref::for_resolved(
                &resolved,
                &format!(
                    "/policies/{}/{}",
                    percent_encode_query(&slice_id),
                    percent_encode_query(&pid)
                ),
            )
            .into_string();
            PolicySiblingLink {
                is_current: pid == policy_id,
                policy_id: pid,
                href,
            }
        })
        .collect();

    let can_open_playground = check_governor_access(&state, &resolved, true).is_ok();
    let playground_href = crate::request_context::PortalHref::for_resolved(
        &resolved,
        &format!("/policies?draft_slice={}", percent_encode_query(&slice_id)),
    )
    .into_string();
    let all_policies_href =
        crate::request_context::PortalHref::for_resolved(&resolved, "/policies").into_string();
    let search_href = crate::request_context::PortalHref::for_resolved(
        &resolved,
        "/search?type=cedar_policy",
    )
    .into_string();

    let body = render_policy_detail_html(PolicyDetailModel {
        slice_id: slice_id.clone(),
        policy_id: policy_id.clone(),
        effect_label,
        effect_tone,
        principal_scope,
        action_scope,
        resource_scope,
        conditions_summary: cond_summary,
        is_obo_guardrail: is_obo,
        policy_source,
        slice_policy_count: policy_count as u64,
        playground_href,
        all_policies_href,
        search_href,
        can_open_playground,
        siblings,
    });
    let mfe_override = parse_mfe_override(q.mfe_override.as_deref());

    state
        .render_shell_html(
            &resolved,
            "/policies",
            &format!("Cedar Policy · {policy_id}"),
            "Trust",
            "Cedar Policies",
            &policy_id,
            CompositionPolicy::Fixed,
            mfe_override.as_ref(),
            &body,
        )
        .into_response()
}

pub async fn page_policies(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PoliciesPageQuery>,
) -> Html<String> {
    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );
    let (allowed, denial_reason) = match check_governor_access(&state, &resolved, true) {
        Ok(()) => (true, String::new()),
        Err((_code, reason)) => (false, reason),
    };

    let slices: Vec<PolicySliceView> = state
        .registry
        .slices
        .iter()
        .map(|s| {
            let sid = s.manifest.id.as_str();
            let (raw_cedar, policy_count) =
                state.live_slice_cedar(sid, &s.raw_cedar, s.policy_count);
            PolicySliceView {
                slice_id: sid.to_owned(),
                policy_count,
                policy_ids: extract_cedar_policy_ids(&raw_cedar),
                raw_cedar,
            }
        })
        .collect();

    let staged_drafts = state.list_policy_drafts(&resolved.tenant_id);
    let requested_slice = q
        .draft_slice
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let requested_contract = q
        .contract_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let active_draft = requested_slice
        .and_then(|sid| staged_drafts.iter().find(|d| d.slice_id == sid))
        .or_else(|| {
            requested_contract
                .and_then(|cid| staged_drafts.iter().find(|d| d.contract_id == cid))
        })
        .or_else(|| staged_drafts.first());

    let dev_principals = state.dev_principals();
    let shell_config = state.extension.shell_client_config();
    let body = render_policies_body(
        allowed,
        &denial_reason,
        &resolved.principal_slug,
        &slices,
        &staged_drafts,
        active_draft,
        &state.brand,
        &dev_principals,
        &shell_config,
    );
    let mfe_override = parse_mfe_override(q.mfe_override.as_deref());

    state.render_shell_html(
        &resolved,
        "/policies",
        "Cedar Policy Playground",
        "Trust",
        "Cedar Policies",
        "What-If Evaluator",
        CompositionPolicy::Fixed,
        mfe_override.as_ref(),
        &body,
    )
}

pub async fn page_agents(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Html<String> {
    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );
    let has_stewardship_agent_access = !resolved.principal.is_agent()
        && resolved.subject_roles.iter().any(|r| {
            matches!(
                r.as_str(),
                "data_owner"
                    | "data_steward"
                    | "data_sme"
                    | "product_creator"
                    | "data_product_creator"
                    | "portal_engineer"
            )
        });
    let (allowed, denial_reason) = if has_stewardship_agent_access {
        (true, String::new())
    } else {
        match check_governor_access(&state, &resolved, true) {
            Ok(()) => (true, String::new()),
            Err((_code, reason)) => (false, reason),
        }
    };

    let obo_revoked = state.is_default_obo_revoked();
    let dev_principals = state.dev_principals();
    let shell_config = state.extension.shell_client_config();
    let body = render_agents_body(
        allowed,
        &denial_reason,
        &resolved.principal_slug,
        obo_revoked,
        state.extension.default_obo_delegation_id(),
        &state.brand,
        &dev_principals,
        state.mcp.all_tools(),
        &shell_config,
    );
    let mfe_override = parse_mfe_override(q.mfe_override.as_deref());

    state.render_shell_html(
        &resolved,
        "/agents",
        "AI Agents & MCP Governance",
        "Trust",
        "Agents & MCP",
        "Delegations & Tool Approvals",
        CompositionPolicy::Fixed,
        mfe_override.as_ref(),
        &body,
    )
}

#[derive(Debug, Deserialize, Default)]
pub struct AgentsCatalogFragmentQuery {
    #[serde(default)]
    pub principal: Option<String>,
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
}

/// `GET /api/policies/fragments/proposals` — Pure-Roc `Html` DSL morphing `<tbody>` for Cedar
/// Policy Promotion Queue proposals.
#[allow(clippy::unused_async)]
pub async fn api_policies_proposals_fragment(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let caller = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );
    if let Err((_code, reason)) = check_governor_access(&state, &caller, false) {
        return (StatusCode::FORBIDDEN, reason).into_response();
    }
    let proposals = state.live_policies.read().map_or_else(
        |_| Vec::new(),
        |g| g.proposals.iter().rev().cloned().collect(),
    );
    let dev_principals = state.dev_principals();
    let html = crate::views::render_policy_proposals_fragment(&proposals, &dev_principals);
    crate::roc_html::FragmentHtml::new(html)
        .with_swap("morph")
        .with_target("#policy-proposals-body")
        .into_response()
}

/// `GET /api/agents/fragments/catalog` — Pure-Roc `Html` DSL morphing region for the
/// Manifest-Derived MCP Tool Catalog.
#[allow(clippy::unused_async)]
pub async fn api_agents_catalog_fragment(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<AgentsCatalogFragmentQuery>,
) -> Response {
    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );
    if let Err((_code, reason)) = check_governor_access(&state, &resolved, false) {
        return (StatusCode::FORBIDDEN, reason).into_response();
    }
    let mode = q.mode.as_deref().unwrap_or("all");
    let query_str = q.q.as_deref().unwrap_or("");
    let html = crate::views::render_mcp_catalog_fragment(
        state.mcp.all_tools(),
        &resolved.principal_slug,
        mode,
        query_str,
    );
    crate::roc_html::FragmentHtml::new(html)
        .with_swap("morph")
        .with_target("#mcp-catalog-region")
        .into_response()
}

/// `GET /api/ops/fragments/slot-health` — Pure-Roc `Html` DSL morphing `<tbody>` for portlet slot resilience.
#[allow(clippy::unused_async)]
pub async fn api_ops_slot_health_fragment(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );
    if let Err((_code, reason)) = check_governor_access(&state, &resolved, false) {
        return (StatusCode::FORBIDDEN, reason).into_response();
    }
    let sh = snapshot_slot_health_json(&state);
    let html = crate::views::render_ops_slot_health_fragment(&sh);
    crate::roc_html::FragmentHtml::new(html)
        .with_swap("morph")
        .with_target("#ops-slot-health-body")
        .into_response()
}

/// `GET /api/ops/fragments/canary` — Pure-Roc `Html` DSL morphing `<tbody>` for Canary widget rings.
#[allow(clippy::unused_async)]
pub async fn api_ops_canary_fragment(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );
    if let Err((_code, reason)) = check_governor_access(&state, &resolved, false) {
        return (StatusCode::FORBIDDEN, reason).into_response();
    }
    let widgets: Vec<CanaryWidgetEntry> = state
        .canary_widgets
        .read()
        .map(|g| g.values().cloned().collect())
        .unwrap_or_default();
    let html = crate::views::render_ops_canary_fragment(&widgets);
    crate::roc_html::FragmentHtml::new(html)
        .with_swap("morph")
        .with_target("#ops-canary-body")
        .into_response()
}

/// `GET /api/audit/fragments/trace` — Pure-Roc `Html` DSL morphing fragment for W3C Trace Inspector hops.
#[allow(clippy::unused_async)]
pub async fn api_audit_trace_fragment(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<AuditFilterQuery>,
) -> Response {
    let resolved = state.resolve_page_principal(&headers, q.principal.as_deref());
    if let Err((_code, reason)) = check_governor_access(&state, &resolved, false) {
        return (StatusCode::FORBIDDEN, reason).into_response();
    }
    let all_records = state.audit.snapshot();
    let filtered = filter_audit_records(&all_records, &q);
    let html = crate::views::render_audit_trace_fragment(&filtered);
    crate::roc_html::FragmentHtml::new(html)
        .with_swap("morph")
        .with_target("#portico-trace-drawer-body")
        .into_response()
}

/// `GET /api/ops/fragments/rum` — Pure-Roc `Html` DSL morphing `<tbody>` for RUM widget metrics.
#[allow(clippy::unused_async)]
pub async fn api_ops_rum_fragment(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );
    if let Err((_code, reason)) = check_governor_access(&state, &resolved, false) {
        return (StatusCode::FORBIDDEN, reason).into_response();
    }
    let rum_json = snapshot_rum_json(&state);
    let html = crate::views::render_ops_rum_fragment(&rum_json);
    crate::roc_html::FragmentHtml::new(html)
        .with_swap("morph")
        .with_target("#ops-rum-body")
        .into_response()
}

/// `GET /api/ops/fragments/jwks` — Pure-Roc `Html` DSL morphing `<tbody>` for JWKS key ring.
#[allow(clippy::unused_async)]
pub async fn api_ops_jwks_fragment(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );
    if let Err((_code, reason)) = check_governor_access(&state, &resolved, false) {
        return (StatusCode::FORBIDDEN, reason).into_response();
    }
    let verifier = state.jwt_verifier();
    let jwks_val: serde_json::Value =
        serde_json::from_str(&verifier.public_jwks_metadata_json())
            .unwrap_or_else(|_| serde_json::json!({ "keys": [] }));
    let html = crate::views::render_ops_jwks_fragment(&jwks_val);
    crate::roc_html::FragmentHtml::new(html)
        .with_swap("morph")
        .with_target("#ops-jwks-body")
        .into_response()
}

/// `GET /api/ops/fragments/backends` — Pure-Roc `Html` DSL morphing pills for backend health.
#[allow(clippy::unused_async)]
pub async fn api_ops_backends_fragment(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );
    if let Err((_code, reason)) = check_governor_access(&state, &resolved, false) {
        return (StatusCode::FORBIDDEN, reason).into_response();
    }
    let report = state.backend_report();
    let backends = report.as_array();
    let html = crate::views::render_ops_backends_fragment(&backends);
    crate::roc_html::FragmentHtml::new(html)
        .with_swap("morph")
        .with_target("#ops-backends-pills")
        .into_response()
}

/// `GET /api/ops/fragments/wf-role-load` — Pure-Roc `Html` DSL morphing `<tbody>` for workflow role load.
#[allow(clippy::unused_async)]
pub async fn api_ops_wf_role_load_fragment(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );
    if let Err((_code, reason)) = check_governor_access(&state, &resolved, false) {
        return (StatusCode::FORBIDDEN, reason).into_response();
    }
    let wf_json =
        crate::workflow_handlers::compute_workflow_metrics_json(&state, &resolved.tenant_id);
    let html = crate::views::render_ops_wf_role_load_fragment(&wf_json);
    crate::roc_html::FragmentHtml::new(html)
        .with_swap("morph")
        .with_target("#ops-wf-role-load")
        .into_response()
}

/// `GET /api/ops/fragments/wf-bottlenecks` — Pure-Roc `Html` DSL morphing `<tbody>` for workflow bottlenecks.
#[allow(clippy::unused_async)]
pub async fn api_ops_wf_bottlenecks_fragment(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );
    if let Err((_code, reason)) = check_governor_access(&state, &resolved, false) {
        return (StatusCode::FORBIDDEN, reason).into_response();
    }
    let wf_json =
        crate::workflow_handlers::compute_workflow_metrics_json(&state, &resolved.tenant_id);
    let html = crate::views::render_ops_wf_bottlenecks_fragment(&wf_json);
    crate::roc_html::FragmentHtml::new(html)
        .with_swap("morph")
        .with_target("#ops-wf-bottlenecks")
        .into_response()
}

/// `GET /api/ops/fragments/waiting` — Pure-Roc `Html` DSL morphing rail for Governor waiting decisions.
#[allow(clippy::unused_async)]
pub async fn api_ops_waiting_fragment(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );
    if let Err((_code, reason)) = check_governor_access(&state, &resolved, false) {
        return (StatusCode::FORBIDDEN, reason).into_response();
    }
    let mut items = state.extension.domain_notifications(&state, &resolved);
    let eff_roles: Vec<RoleName> = RoleRegistry::default_portico()
        .effective_roles(&resolved.subject_roles)
        .into_iter()
        .collect();
    let caller_role_names: Vec<String> = eff_roles
        .iter()
        .map(|role| role.as_str().to_owned())
        .collect();
    for notif in state.list_pushed_notifications(&resolved.tenant_id, &caller_role_names) {
        let trimmed_link = notif.link.trim();
        let route = if trimmed_link.is_empty() {
            state.brand.home_path.as_str()
        } else {
            trimmed_link
        };
        items.push(serde_json::json!({
            "id": notif.id,
            "category": notif.category,
            "severity": notif.severity,
            "title": notif.title,
            "body": notif.message,
            "route": route,
            "actionable": !resolved.read_only && !trimmed_link.is_empty(),
        }));
    }
    let html = crate::views::render_ops_waiting_fragment(
        &items,
        &resolved.principal_slug,
        &state.brand.home_path,
    );
    crate::roc_html::FragmentHtml::new(html)
        .with_swap("morph")
        .with_target("#ops-waiting-list")
        .into_response()
}

/// `GET /api/ops/fragments/otlp` — Pure-Roc `Html` DSL morphing `<tbody>` for recent OTLP spans.
#[allow(clippy::unused_async)]
pub async fn api_ops_otlp_fragment(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );
    if let Err((_code, reason)) = check_governor_access(&state, &resolved, false) {
        return (StatusCode::FORBIDDEN, reason).into_response();
    }
    let spans = state.otlp_tracer().recent(40);
    let html = crate::views::render_ops_otlp_fragment(&spans, &resolved.principal_slug);
    crate::roc_html::FragmentHtml::new(html)
        .with_swap("morph")
        .with_target("#ops-otlp-body")
        .into_response()
}

// ---------------------------------------------------------------------------
// OBO Revocation, Search, Audit & Manifests APIs
// ---------------------------------------------------------------------------

fn principal_for_delegation(state: &PortalState, del_id: &DelegationId) -> portico_core::Principal {
    state
        .dev_principals()
        .into_iter()
        .find(|spec| {
            spec.resolved
                .principal
                .delegation_id()
                .is_some_and(|d| d == del_id)
        })
        .map_or_else(
            || {
                portico_core::Principal::Human(
                    portico_core::UserId::parse("revocation-controller").expect("valid system user"),
                )
            },
            |spec| spec.resolved.principal,
        )
}

pub async fn api_revoke_delegation(
    State(state): State<PortalState>,
    Path(delegation_id): Path<String>,
) -> (StatusCode, Json<serde_json::Value>) {
    let Ok(del_id) = DelegationId::parse(&delegation_id) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "invalid delegation id" })),
        );
    };

    state.revoke_delegation(del_id.clone());
    state
        .extension
        .on_revocation_changed(&state, del_id.as_str(), true);
    let audit_principal = principal_for_delegation(&state, &del_id);
    state.audit.record_for_principal(
        &audit_principal,
        ActionName::parse("Action::RevokeDelegation").expect("valid action"),
        del_id.as_str(),
        AuditDecision::Revoked,
        vec!["valkey-obo-revocation".to_owned()],
        format!("instant OBO revocation applied to '{del_id}'"),
    );
    state.broadcast_sse(PortalSseEvent::RevocationChanged {
        delegation_id: del_id.as_str().to_owned(),
        revoked: true,
    });
    let snaps = state.audit.snapshot();
    state.broadcast_sse(PortalSseEvent::AuditUpdated {
        audit_count: snaps.len(),
        latest_sequence: snaps.last().map_or(0, |r| r.sequence),
        message: format!("OBO delegation '{del_id}' revoked"),
    });

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "delegation_id": del_id.as_str(),
            "revoked": true,
        })),
    )
}

pub async fn api_restore_delegation(
    State(state): State<PortalState>,
    Path(delegation_id): Path<String>,
) -> (StatusCode, Json<serde_json::Value>) {
    let Ok(del_id) = DelegationId::parse(&delegation_id) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "invalid delegation id" })),
        );
    };

    state.restore_delegation(&del_id);
    state
        .extension
        .on_revocation_changed(&state, del_id.as_str(), false);
    let audit_principal = principal_for_delegation(&state, &del_id);
    state.audit.record_for_principal(
        &audit_principal,
        ActionName::parse("Action::RestoreDelegation").expect("valid action"),
        del_id.as_str(),
        AuditDecision::Allow,
        vec!["valkey-obo-restore".to_owned()],
        format!("OBO delegation '{del_id}' restored"),
    );
    state.broadcast_sse(PortalSseEvent::RevocationChanged {
        delegation_id: del_id.as_str().to_owned(),
        revoked: false,
    });
    let snaps = state.audit.snapshot();
    state.broadcast_sse(PortalSseEvent::AuditUpdated {
        audit_count: snaps.len(),
        latest_sequence: snaps.last().map_or(0, |r| r.sequence),
        message: format!("OBO delegation '{del_id}' restored"),
    });

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "delegation_id": del_id.as_str(),
            "revoked": false,
        })),
    )
}

pub async fn api_search(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<SearchQuery>,
) -> Response {
    let resolved = match state.resolve_request_principal(&headers, q.principal.as_deref()) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    let revocations = state.revocation_store();
    let docs = state.extension.search_documents(&state);

    let q_str = q.q.as_deref().unwrap_or("");
    let resp = execute_hybrid_search_with_backend(
        state.search_backend(),
        &state.live_evaluator(),
        &revocations,
        &resolved,
        docs,
        q_str,
        q.facet.as_deref().unwrap_or("all"),
    );

    let mut payload =
        serde_json::to_value(resp).expect("SearchResponse serialization is infallible");
    if let Some(hint) = state.extension.search_homonym_hint(&state, &resolved, q_str)
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert("homonym_hint".to_owned(), serde_json::Value::String(hint));
    }

    Json(payload).into_response()
}

pub async fn api_audit(
    State(state): State<PortalState>,
    Query(q): Query<AuditFilterQuery>,
) -> Response {
    let all_records = state.audit.snapshot();
    let filtered = filter_audit_records(&all_records, &q);
    if q.format
        .as_deref()
        .is_some_and(|f| f.trim().eq_ignore_ascii_case("csv"))
    {
        return (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"portico-audit-ledger.csv\"",
                ),
            ],
            audit_records_to_csv(&filtered),
        )
            .into_response();
    }
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        AuditLedger::records_to_json(&filtered),
    )
        .into_response()
}

pub async fn api_manifests(State(state): State<PortalState>) -> Json<serde_json::Value> {
    let slices: Vec<serde_json::Value> = state
        .registry
        .slices
        .iter()
        .map(|s| {
            serde_json::json!({
                "id": s.manifest.id.as_str(),
                "version": s.manifest.version,
                "implementation": s.manifest.implementation.as_str(),
                "policy_count": s.policy_count,
                "widgets": s.manifest.widgets.iter().map(|w| serde_json::json!({
                    "id": w.id,
                    "tag": w.tag.as_str(),
                    "runtime": w.runtime.as_str(),
                    "zoomable": w.sizing.zoomable,
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    Json(serde_json::json!({ "slices": slices }))
}

// ---------------------------------------------------------------------------
// MCP JSON-RPC 2.0 Gateway (`/api/mcp/tools`, `/api/mcp`)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, Default)]
pub struct McpToolsQuery {
    pub principal: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct McpJsonRpcRequest {
    #[allow(dead_code)]
    pub jsonrpc: Option<String>,
    #[serde(default)]
    pub id: serde_json::Value,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

fn tool_spec_to_json(tool: &McpToolSpec) -> serde_json::Value {
    let mut input_schema: serde_json::Value = serde_json::from_str(&tool.input_schema_json)
        .unwrap_or_else(|_| serde_json::json!({ "type": "object", "properties": {} }));
    if let Some(obj) = input_schema.as_object_mut() {
        obj.entry("type".to_owned())
            .or_insert_with(|| serde_json::Value::String("object".to_owned()));
        obj.entry("properties".to_owned())
            .or_insert_with(|| serde_json::json!({}));
    } else {
        input_schema = serde_json::json!({ "type": "object", "properties": {} });
    }
    serde_json::json!({
        "name": tool.name,
        "slice_id": tool.slice_id.as_str(),
        "description": tool.description,
        "action": tool.action.as_str(),
        "kind": tool.kind.as_str(),
        "require_human_approval": tool.require_human_approval,
        "inputSchema": input_schema,
    })
}

pub async fn api_mcp_tools(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<McpToolsQuery>,
) -> Response {
    let resolved = match state.resolve_request_principal(&headers, q.principal.as_deref()) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    if let Err(eval) = state.check_feature_flag("mcp.copilot_tools", &resolved) {
        return crate::feature_flags::feature_disabled_json_response(&eval);
    }
    let revocations = state.revocation_store();
    let visible = state.mcp.list_tools_for(
        &resolved.principal,
        &resolved.subject_roles,
        &resolved.agent_roles,
        &state.live_evaluator(),
        &revocations,
    );
    let caller_revoked = resolved
        .principal
        .delegation_id()
        .is_some_and(|del| revocations.is_delegation_revoked(del));
    let builtin_wf = crate::workflow_handlers::builtin_workflow_mcp_tool_descriptors();
    let builtin_count = builtin_wf.len();
    let mut tools: Vec<serde_json::Value> = visible.iter().map(tool_spec_to_json).collect();
    if !caller_revoked {
        tools.extend(builtin_wf);
    }

    Json(serde_json::json!({
        "principal": resolved.principal_slug.as_str(),
        "auth_source": resolved.auth_source,
        "actor_id": resolved.principal.actor_id(),
        "subject_id": resolved.principal.subject_id().map(portico_core::UserId::as_str),
        "delegation_id": resolved.principal.delegation_id().map(DelegationId::as_str),
        "revoked": caller_revoked,
        "count": tools.len(),
        "total_registered": state.mcp.all_tools().len() + builtin_count,
        "tools": tools,
    }))
    .into_response()
}

pub async fn api_mcp_jsonrpc(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<McpToolsQuery>,
    Json(rpc): Json<McpJsonRpcRequest>,
) -> Response {
    let principal_param = rpc
        .params
        .get("principal")
        .and_then(serde_json::Value::as_str)
        .or(q.principal.as_deref());
    let resolved = match state.resolve_request_principal(&headers, principal_param) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    if let Err(eval) = state.check_feature_flag("mcp.copilot_tools", &resolved) {
        return crate::feature_flags::feature_disabled_json_response(&eval);
    }
    let revocations = state.revocation_store();
    let caller_revoked = resolved
        .principal
        .delegation_id()
        .is_some_and(|del| revocations.is_delegation_revoked(del));

    if rpc.method.starts_with("notifications/") {
        return StatusCode::ACCEPTED.into_response();
    }

    let json_body = match rpc.method.as_str() {
        "initialize" => {
            let requested = rpc
                .params
                .get("protocolVersion")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("2025-03-26");
            let protocol_version = match requested {
                "2024-11-05" | "2025-03-26" | "2025-06-18" => requested,
                _ => "2025-03-26",
            };
            Json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": rpc.id,
                "result": {
                    "protocolVersion": protocol_version,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": state.brand.name.as_str(),
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                    "instructions": format!(
                        "Cedar-governed MCP Gateway for {} (principal: {}, auth: {}). Mutating tools require Human-in-the-Loop approval.",
                        state.brand.name,
                        resolved.principal_slug,
                        resolved.auth_source
                    ),
                }
            }))
        }
        "ping" => Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": rpc.id,
            "result": {}
        })),
        "resources/list" => Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": rpc.id,
            "result": { "resources": [] }
        })),
        "prompts/list" => Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": rpc.id,
            "result": { "prompts": [] }
        })),
        "tools/list" => {
            let visible = state.mcp.list_tools_for(
                &resolved.principal,
                &resolved.subject_roles,
                &resolved.agent_roles,
                &state.live_evaluator(),
                &revocations,
            );
            let mut tools: Vec<serde_json::Value> =
                visible.iter().map(tool_spec_to_json).collect();
            if !caller_revoked {
                tools.extend(crate::workflow_handlers::builtin_workflow_mcp_tool_descriptors());
            }
            Json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": rpc.id,
                "result": {
                    "principal": resolved.principal_slug.as_str(),
                    "auth_source": resolved.auth_source,
                    "actor_id": resolved.principal.actor_id(),
                    "tools": tools,
                }
            }))
        }
        "tools/call" => {
            let tool_name = rpc
                .params
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned();
            let arguments = rpc
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            let has_human_approval = rpc
                .params
                .get("has_human_approval")
                .and_then(serde_json::Value::as_bool)
                .or_else(|| {
                    rpc.params
                        .get("human_approval")
                        .and_then(serde_json::Value::as_bool)
                })
                .unwrap_or(false);

            if crate::workflow_handlers::is_builtin_workflow_mcp_tool(&tool_name) {
                return crate::workflow_handlers::dispatch_builtin_workflow_mcp_tool(
                    &state,
                    &resolved,
                    &rpc.id,
                    &tool_name,
                    &arguments,
                    has_human_approval,
                );
            }

            let req = McpCallRequest {
                tool_name,
                payload_json: arguments.to_string(),
                principal: resolved.principal.clone(),
                subject_roles: resolved.subject_roles.clone(),
                agent_roles: resolved.agent_roles.clone(),
                has_human_approval,
            };

            let state_ref = &state;
            let resolved_ref = &resolved;
            let mut custom_err: Option<McpDispatchError> = None;
            let outcome = state.mcp.invoke_tool_with(
                &req,
                &state.live_evaluator(),
                &revocations,
                &state.audit,
                |tool, payload_json| {
                    let args: serde_json::Value = serde_json::from_str(payload_json)
                        .unwrap_or_else(|_| serde_json::json!({}));
                    match state_ref.extension.dispatch_mcp_tool(
                        state_ref,
                        resolved_ref,
                        &tool.name,
                        &args,
                    ) {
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
                    slice_id,
                    response_json,
                    audit_sequence,
                } => {
                    let structured: serde_json::Value =
                        serde_json::from_str(&response_json).unwrap_or_else(|_| {
                            serde_json::json!({ "raw": response_json })
                        });
                    Json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": rpc.id,
                        "result": {
                            "tool_name": tool_name,
                            "slice_id": slice_id.as_str(),
                            "audit_sequence": audit_sequence,
                            "content": [{ "type": "text", "text": response_json }],
                            "structuredContent": structured,
                        }
                    }))
                }
                McpCallResult::HumanApprovalRequired {
                    tool_name,
                    action,
                    reason,
                } => Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": rpc.id,
                    "error": {
                        "code": -32001,
                        "message": reason,
                        "data": {
                            "portico_code": "ERR_HUMAN_APPROVAL_REQUIRED",
                            "tool_name": tool_name,
                            "action": action.as_str(),
                        }
                    }
                })),
                McpCallResult::Revoked { code, reason } => Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": rpc.id,
                    "error": {
                        "code": -32003,
                        "message": reason,
                        "data": { "portico_code": code }
                    }
                })),
                McpCallResult::Denied { code, reason } => Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": rpc.id,
                    "error": {
                        "code": -32002,
                        "message": reason,
                        "data": { "portico_code": code }
                    }
                })),
                McpCallResult::ToolNotFound { tool_name } => Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": rpc.id,
                    "error": {
                        "code": -32601,
                        "message": format!("MCP tool '{tool_name}' not found"),
                        "data": { "portico_code": "ERR_TOOL_NOT_FOUND" }
                    }
                })),
                McpCallResult::ExecutionFailed { tool_name, message } => {
                    let (code, err_msg) = custom_err.map_or_else(
                        || (-32000, format!("MCP tool '{tool_name}' failed: {message}")),
                        |e| (e.code, e.message),
                    );
                    Json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": rpc.id,
                        "error": {
                            "code": code,
                            "message": err_msg,
                            "data": { "portico_code": "ERR_EXECUTION_FAILED" }
                        }
                    }))
                }
            }
        }
        other => Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": rpc.id,
            "error": {
                "code": -32601,
                "message": format!("unsupported MCP JSON-RPC method '{other}'"),
            }
        })),
    };
    json_body.into_response()
}

// ---------------------------------------------------------------------------
// Platform Kernel Telemetry, Auth, Workspace, JWKS, Metrics & SSE APIs
// ---------------------------------------------------------------------------

pub async fn api_kernel_status(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<McpToolsQuery>,
) -> Response {
    let resolved = match state.resolve_request_principal(&headers, q.principal.as_deref()) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    let incoming_tp = headers
        .get("traceparent")
        .and_then(|v| v.to_str().ok());
    let trace_ctx = TraceContext::from_header_or_new(incoming_tp);
    let traceparent = trace_ctx.traceparent();
    let client_headers = vec![
        ("X-Portico-Actor".to_owned(), "spoofed-root-admin".to_owned()),
        ("Authorization".to_owned(), "Bearer forged-token".to_owned()),
        ("Accept-Language".to_owned(), "en-US".to_owned()),
    ];

    let manifests = state.kernel.manifests();
    let mut proxy_routes: Vec<serde_json::Value> = manifests
        .iter()
        .filter_map(|manifest| {
            ProxyRoutePlan::resolve(
                manifest,
                "/api/health",
                HttpMethod::Get,
                &resolved.principal,
                &traceparent,
                &client_headers,
            )
            .ok()
            .map(proxy_plan_to_json)
        })
        .collect();

    if let Some(first_manifest) = manifests.first() {
        let mut connect_manifest = first_manifest.clone();
        connect_manifest.service.transport = ServiceTransport::ConnectRpc;
        connect_manifest.service.upstream = Some(format!(
            "https://{}-connect.internal:8443",
            first_manifest.id.as_str()
        ));
        if let Ok(plan) = ProxyRoutePlan::resolve(
            &connect_manifest,
            "/portico.slice.v1.Service/Query",
            HttpMethod::Post,
            &resolved.principal,
            &traceparent,
            &client_headers,
        ) {
            proxy_routes.push(proxy_plan_to_json(plan));
        }

        let mut flight_manifest = first_manifest.clone();
        flight_manifest.service.transport = ServiceTransport::ArrowFlight;
        flight_manifest.service.upstream = Some(format!(
            "https://{}-flight.internal:9443",
            first_manifest.id.as_str()
        ));
        if let Ok(plan) = ProxyRoutePlan::resolve(
            &flight_manifest,
            "/ws/flight",
            HttpMethod::Get,
            &resolved.principal,
            &traceparent,
            &client_headers,
        ) {
            proxy_routes.push(proxy_plan_to_json(plan));
        }
    }

    let raw_outbox = state.in_memory_pg().map_or_else(
        || state.pg_backend().pending_outbox(),
        InMemoryPgBackend::all_outbox_records,
    );
    let outbox_records: Vec<serde_json::Value> = raw_outbox
        .into_iter()
        .map(|rec| {
            let target_kind = match &rec.target {
                OutboxTarget::Kafka { topic, .. } => format!("kafka:{}", topic.as_str()),
                OutboxTarget::SearchUpsert { entity_type, .. } => {
                    format!("qdrant:upsert:{entity_type}")
                }
                OutboxTarget::SearchDelete { entity_type, .. } => {
                    format!("qdrant:delete:{entity_type}")
                }
                OutboxTarget::ValkeyPubSub { channel, .. } => format!("valkey:pubsub:{channel}"),
            };
            serde_json::json!({
                "id": rec.id,
                "slice_id": rec.slice_id.as_str(),
                "actor_id": rec.actor_id,
                "subject_id": rec.subject_id,
                "delegation_id": rec.delegation_id,
                "target": target_kind,
                "delivered": rec.delivered,
            })
        })
        .collect();

    let backends_json: Vec<serde_json::Value> = state
        .backend_report()
        .as_array()
        .into_iter()
        .map(|b| {
            serde_json::json!({
                "store": b.store,
                "driver": b.driver,
                "endpoint": b.endpoint,
                "healthy": b.healthy,
                "detail": b.detail,
            })
        })
        .collect();

    let mut seen_topics = BTreeSet::new();
    let mut kafka_events: Vec<serde_json::Value> = Vec::new();
    for manifest in &manifests {
        for prod in &manifest.messaging.produces {
            if seen_topics.insert(prod.topic.as_str().to_owned()) {
                for msg in state.kafka_broker().messages_for_topic(&prod.topic) {
                    kafka_events.push(serde_json::json!({
                        "topic": msg.topic.as_str(),
                        "key": msg.key,
                        "event_id": msg.headers.event_id,
                        "actor_id": msg.headers.actor_id,
                        "subject_id": msg.headers.subject_id,
                        "delegation_id": msg.headers.delegation_id,
                        "schema_version": msg.headers.schema_version,
                        "traceparent": msg.headers.traceparent,
                    }));
                }
            }
        }
    }

    let import_map: serde_json::Value = serde_json::from_str(&state.kernel.build_import_map_json())
        .unwrap_or_else(|_| serde_json::json!({}));
    let qdrant_schema: serde_json::Value = serde_json::from_str(
        &HybridSearchEngine::qdrant_collection_schema_json(&manifests),
    )
    .unwrap_or_else(|_| serde_json::json!({}));

    let relay_metrics = state.outbox_relay().metrics();
    let relay_pending = state.outbox_relay().pending_count();
    let persisted_audit_count = state
        .in_memory_pg()
        .map_or(state.audit.len(), |pg| pg.persisted_audit_records().len());

    Json(serde_json::json!({
        "principal": resolved.principal_slug.as_str(),
        "auth_source": resolved.auth_source,
        "actor_id": resolved.principal.actor_id(),
        "registered_slices": manifests.len(),
        "trust": {
            "bff_hmac_header": "X-Portico-Signature",
            "bff_hmac_alg": "HMAC-SHA-256 (v1)",
            "jwt_alg": "HS256",
            "require_jwt": state.require_jwt(),
            "auth_source": resolved.auth_source,
            "persisted_audit_count": persisted_audit_count,
        },
        "import_map": import_map,
        "qdrant_schema": qdrant_schema,
        "proxy_routes": proxy_routes,
        "backends": backends_json,
        "outbox_relay": {
            "pending_count": relay_pending,
            "total_runs": relay_metrics.total_runs,
            "total_delivered": relay_metrics.total_delivered,
            "kafka_delivered": relay_metrics.kafka_delivered,
            "search_upserted": relay_metrics.search_upserted,
            "search_deleted": relay_metrics.search_deleted,
            "valkey_delivered": relay_metrics.valkey_delivered,
            "failed": relay_metrics.failed,
            "last_run_unix": relay_metrics.last_run_unix,
        },
        "pg_outbox": {
            "executed_statements": state
                .in_memory_pg()
                .map_or(0, |pg| pg.executed_statements().len()),
            "records": outbox_records,
        },
        "kafka_events": kafka_events,
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct MintTokenRequest {
    pub principal: Option<String>,
    pub sub: Option<String>,
    pub name: Option<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    pub agent_id: Option<String>,
    pub delegation_id: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct SessionLoginRequest {
    pub principal: Option<String>,
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub tenant_id: Option<String>,
}

pub fn build_claims_for_resolved(resolved: &ResolvedPrincipal, now: u64, ttl: u64) -> JwtClaims {
    let sub = resolved
        .principal
        .subject_id()
        .map_or_else(|| resolved.principal.actor_id().to_owned(), |u| u.as_str().to_owned());
    let roles: Vec<String> = resolved
        .subject_roles
        .iter()
        .map(|r| r.as_str().to_owned())
        .collect();
    let (agent_id, delegation_id, scopes) = match &resolved.principal {
        portico_core::Principal::AgentOnBehalfOf {
            agent_id,
            delegation_id,
            scopes,
            ..
        } => (
            Some(agent_id.as_str().to_owned()),
            Some(delegation_id.as_str().to_owned()),
            scopes.iter().map(|s| s.as_str().to_owned()).collect(),
        ),
        _ => (None, None, Vec::new()),
    };
    JwtClaims {
        sub,
        name: Some(resolved.display_name.clone()),
        roles,
        agent_id,
        delegation_id,
        scopes,
        iss: std::env::var("PORTICO_JWT_ISSUER")
            .ok()
            .filter(|v| !v.trim().is_empty()),
        aud: std::env::var("PORTICO_JWT_AUDIENCE")
            .ok()
            .filter(|v| !v.trim().is_empty()),
        iat: now,
        exp: now + ttl,
        impersonator: None,
        read_only: false,
        tenant_id: (resolved.tenant_id != "production").then(|| resolved.tenant_id.clone()),
    }
}

/// Mints an `EdDSA` JWT and sets an `HttpOnly; SameSite=Lax; Path=/` session cookie (`POST /api/auth/session`).
pub async fn api_auth_session_login(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Json(req): Json<SessionLoginRequest>,
) -> Response {
    let mut resolved = state.resolve_dev_principal(req.principal.as_deref());
    let now = now_unix();
    let ttl = req
        .ttl_secs
        .unwrap_or(crate::constants::DEFAULT_SESSION_TTL_SECS)
        .clamp(
            crate::constants::MIN_SESSION_TTL_SECS,
            crate::constants::MAX_SESSION_TTL_SECS,
        );
    let tenant = req
        .tenant_id
        .as_deref()
        .map(|t| normalize_tenant_id(Some(t)))
        .or_else(|| {
            let resolved_t = resolve_tenant_id(&headers, None, None);
            (resolved_t != "production").then_some(resolved_t)
        });
    if let Some(ref tid) = tenant {
        resolved.tenant_id.clone_from(tid);
    }
    let claims = build_claims_for_resolved(&resolved, now, ttl);
    let verifier = state.jwt_verifier();
    let (alg_label, token) = match verifier.mint_eddsa(&claims) {
        Ok(tok) => ("EdDSA", tok),
        Err(_) => ("HS256", verifier.mint_hs256(&claims)),
    };
    let secure = is_https_request(&headers);
    let cookie = format_session_cookie("portico_session", &token, ttl, secure);
    let mut res = Json(serde_json::json!({
        "ok": true,
        "principal": resolved.principal_slug.as_str(),
        "tenant_id": tenant.as_deref().unwrap_or("production"),
        "alg": alg_label,
        "cookie_name": "portico_session",
        "http_only": true,
        "secure": secure,
        "same_site": "Lax",
        "expires_in": ttl,
        "expires_at": now + ttl,
    }))
    .into_response();
    if let Ok(val) = axum::http::HeaderValue::from_str(&cookie) {
        res.headers_mut().insert(header::SET_COOKIE, val);
    }
    res
}

/// Clears the `HttpOnly` `portico_session` cookie (`DELETE /api/auth/session`).
pub async fn api_auth_session_logout() -> Response {
    let mut res = Json(serde_json::json!({
        "ok": true,
        "signed_out": true,
        "cookie_name": "portico_session",
    }))
    .into_response();
    if let Ok(val) = axum::http::HeaderValue::from_str(
        "portico_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0",
    ) {
        res.headers_mut().insert(header::SET_COOKIE, val);
    }
    res
}

/// Mints a signed `HS256` or `EdDSA` OIDC/JWT Bearer token (`POST /api/auth/token`).
pub async fn api_auth_mint_token(
    State(state): State<PortalState>,
    Json(req): Json<MintTokenRequest>,
) -> Response {
    let now = now_unix();
    let ttl = req
        .ttl_secs
        .unwrap_or(crate::constants::DEFAULT_SESSION_TTL_SECS)
        .clamp(
            crate::constants::MIN_BEARER_TOKEN_TTL_SECS,
            crate::constants::MAX_SESSION_TTL_SECS,
        );

    let claims = if let Some(sub) = req.sub.filter(|s| !s.trim().is_empty()) {
        let roles = if req.roles.is_empty() {
            vec!["data_consumer".to_owned()]
        } else {
            req.roles
        };
        JwtClaims {
            sub,
            name: req.name,
            roles,
            agent_id: req.agent_id,
            delegation_id: req.delegation_id,
            scopes: req.scopes,
            iss: std::env::var("PORTICO_JWT_ISSUER")
                .ok()
                .filter(|v| !v.trim().is_empty()),
            aud: std::env::var("PORTICO_JWT_AUDIENCE")
                .ok()
                .filter(|v| !v.trim().is_empty()),
            iat: now,
            exp: now + ttl,
            impersonator: None,
            read_only: false,
            tenant_id: req.tenant_id.as_deref().map(|t| normalize_tenant_id(Some(t))),
        }
    } else {
        let mut resolved = state.resolve_dev_principal(req.principal.as_deref());
        if let Some(ref tid) = req.tenant_id {
            resolved.tenant_id = normalize_tenant_id(Some(tid));
        }
        build_claims_for_resolved(&resolved, now, ttl)
    };

    if let Err(err) = ResolvedPrincipal::from_jwt_claims(&claims) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "ERR_INVALID_CLAIMS",
                "reason": err.to_string(),
            })),
        )
            .into_response();
    }

    let want_eddsa = req
        .alg
        .as_deref()
        .is_some_and(|a| a.eq_ignore_ascii_case("eddsa") || a.eq_ignore_ascii_case("ed25519"));
    let (alg_label, token) = if want_eddsa {
        match state.jwt_verifier().mint_eddsa(&claims) {
            Ok(tok) => ("EdDSA", tok),
            Err(err) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({
                        "error": "ERR_EDDSA_MINT_FAILED",
                        "reason": err.to_string(),
                    })),
                )
                    .into_response();
            }
        }
    } else {
        ("HS256", state.jwt_verifier().mint_hs256(&claims))
    };

    Json(serde_json::json!({
        "token_type": "Bearer",
        "alg": alg_label,
        "access_token": token,
        "sub": claims.sub,
        "roles": claims.roles,
        "agent_id": claims.agent_id,
        "delegation_id": claims.delegation_id,
        "iat": claims.iat,
        "exp": claims.exp,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// Workspace Layout Persistence (`/api/workspace/layout`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceLayoutPayload {
    pub tiles: Vec<WorkspaceTileDto>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub expected_version: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct NamedWorkspacesStore {
    views: BTreeMap<String, Vec<WorkspaceTileDto>>,
    #[serde(default)]
    versions: BTreeMap<String, u64>,
}

fn parse_if_match_version(headers: &HeaderMap) -> Option<u64> {
    let raw = headers.get(header::IF_MATCH)?.to_str().ok()?.trim();
    let stripped = raw
        .trim_start_matches("W/")
        .trim_matches('"')
        .trim_start_matches('v')
        .trim_start_matches('V');
    stripped.parse::<u64>().ok()
}

fn normalize_workspace_name(raw: Option<&str>) -> String {
    let cleaned: String = raw
        .unwrap_or("default")
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "default".to_owned()
    } else {
        trimmed
        .chars()
        .take(crate::constants::MAX_VIEW_NAME_LEN)
        .collect()
    }
}

fn workspace_layout_key(tenant_id: &str, principal_slug: &str) -> String {
    if tenant_id == "production" {
        format!("portico:kernel:layout:{principal_slug}")
    } else {
        format!("portico:t:{tenant_id}:layout:{principal_slug}")
    }
}

fn workspace_views_key(tenant_id: &str, principal_slug: &str) -> String {
    if tenant_id == "production" {
        format!("portico:kernel:workspaces:{principal_slug}")
    } else {
        format!("portico:t:{tenant_id}:workspaces:{principal_slug}")
    }
}

fn merge_three_tier_tiles(
    org_locked: &[WorkspaceTileDto],
    user_or_role_tiles: &[WorkspaceTileDto],
    allowed_ids: &BTreeSet<String>,
) -> Vec<WorkspaceTileDto> {
    let mut merged: Vec<WorkspaceTileDto> = Vec::new();
    let mut seen_tile_ids: BTreeSet<String> = BTreeSet::new();
    let mut locked_widget_present = false;
    for t in user_or_role_tiles {
        if !allowed_ids.contains(&t.widget_id) {
            continue;
        }
        let mut tile = t.clone();
        if org_locked.iter().any(|l| l.tile_id == tile.tile_id) {
            tile.locked = true;
            locked_widget_present = true;
        }
        if seen_tile_ids.insert(tile.tile_id.clone()) {
            merged.push(tile);
        }
    }
    if !locked_widget_present {
        for lock_tile in org_locked {
            if allowed_ids.contains(&lock_tile.widget_id)
                && seen_tile_ids.insert(lock_tile.tile_id.clone())
            {
                merged.push(lock_tile.clone());
            }
        }
    }
    merged
}

pub async fn api_workspace_layout_get(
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
    let view_name = normalize_workspace_name(q.name.as_deref());
    let revocations = state.revocation_store();
    let live_eval = state.live_evaluator();
    let allowed_ids: BTreeSet<String> = state
        .registry
        .widget_catalog_for_with(&live_eval, &resolved, &revocations)
        .into_iter()
        .map(|w| w.spec.id)
        .collect();
    let policy = state.extension.workspace_policy(&resolved, &allowed_ids);
    let org_locked = policy.org_locked_tiles;
    let templates = policy.templates;

    let views_key = workspace_views_key(&resolved.tenant_id, &resolved.principal_slug);
    let mut store = state
        .valkey_backend()
        .get(&views_key)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<NamedWorkspacesStore>(&raw).ok())
        .unwrap_or_default();

    let key = workspace_layout_key(&resolved.tenant_id, &resolved.principal_slug);
    let legacy_stored = state
        .valkey_backend()
        .get(&key)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<Vec<WorkspaceTileDto>>(&raw).ok());
    if let Some(ref legacy) = legacy_stored {
        store
            .views
            .entry("default".to_owned())
            .or_insert_with(|| legacy.clone());
    }

    let version = store.versions.get(&view_name).copied().unwrap_or(1);
    let etag = format!("\"v{version}\"");
    let stored_for_view = store.views.get(&view_name).cloned();
    let base_tiles = stored_for_view
        .clone()
        .or_else(|| templates.get(&view_name).cloned())
        .or_else(|| templates.get("default").cloned())
        .unwrap_or_default();
    let merged_tiles = merge_three_tier_tiles(&org_locked, &base_tiles, &allowed_ids);

    let mut all_view_names: BTreeSet<String> = templates.keys().cloned().collect();
    all_view_names.extend(store.views.keys().cloned());
    if all_view_names.is_empty() {
        all_view_names.insert("default".to_owned());
    }
    let views_meta: Vec<serde_json::Value> = all_view_names
        .into_iter()
        .map(|name| {
            let is_builtin = templates.contains_key(&name);
            let is_customized = store.views.contains_key(&name);
            serde_json::json!({
                "name": name,
                "builtin": is_builtin,
                "customized": is_customized,
            })
        })
        .collect();
    let locked_tile_ids: Vec<&str> = org_locked.iter().map(|t| t.tile_id.as_str()).collect();

    let mut res = Json(serde_json::json!({
        "principal": resolved.principal_slug.as_str(),
        "tenant_id": resolved.tenant_id,
        "auth_source": resolved.auth_source,
        "key": key,
        "view": view_name,
        "version": version,
        "etag": etag,
        "driver": state.backend_report().valkey.driver,
        "tiles": stored_for_view,
        "merged_tiles": merged_tiles,
        "locked_tile_ids": locked_tile_ids,
        "views": views_meta,
        "tiers": ["org-locked", "role-default", "user-delta"],
    }))
    .into_response();
    if let Ok(hv) = axum::http::HeaderValue::from_str(&etag) {
        res.headers_mut().insert(header::ETAG, hv);
    }
    res
}

pub async fn api_workspace_layout_put(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
    Json(payload): Json<WorkspaceLayoutPayload>,
) -> Response {
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    if payload.tiles.len() > crate::constants::MAX_WORKSPACE_TILES {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "layout exceeds 24 tiles" })),
        )
            .into_response();
    }
    let view_name = normalize_workspace_name(payload.name.as_deref().or(q.name.as_deref()));
    let revocations = state.revocation_store();
    let live_eval = state.live_evaluator();
    let allowed_ids: BTreeSet<String> = state
        .registry
        .widget_catalog_for_with(&live_eval, &resolved, &revocations)
        .into_iter()
        .map(|w| w.spec.id)
        .collect();
    let policy = state.extension.workspace_policy(&resolved, &allowed_ids);
    let org_locked = policy.org_locked_tiles;
    let templates = policy.templates;
    let sanitized_tiles = merge_three_tier_tiles(&org_locked, &payload.tiles, &allowed_ids);

    let views_key = workspace_views_key(&resolved.tenant_id, &resolved.principal_slug);
    let mut store = state
        .valkey_backend()
        .get(&views_key)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<NamedWorkspacesStore>(&raw).ok())
        .unwrap_or_default();

    let current_version = store.versions.get(&view_name).copied().unwrap_or(1);
    let expected = payload
        .expected_version
        .or_else(|| parse_if_match_version(&headers));
    if let Some(exp_v) = expected
        && exp_v != current_version
    {
        let current_etag = format!("\"v{current_version}\"");
        let current_base = store
            .views
            .get(&view_name)
            .cloned()
            .or_else(|| templates.get(&view_name).cloned())
            .or_else(|| templates.get("default").cloned())
            .unwrap_or_default();
        let current_merged = merge_three_tier_tiles(&org_locked, &current_base, &allowed_ids);
        let mut res = (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_VERSION_CONFLICT",
                "reason": format!(
                    "Workspace '{}' was updated concurrently (expected v{}, current v{}).",
                    view_name, exp_v, current_version
                ),
                "expected_version": exp_v,
                "current_version": current_version,
                "etag": current_etag,
                "merged_tiles": current_merged,
            })),
        )
            .into_response();
        if let Ok(hv) = axum::http::HeaderValue::from_str(&current_etag) {
            res.headers_mut().insert(header::ETAG, hv);
        }
        return res;
    }

    if store.views.len() >= crate::constants::MAX_NAMED_WORKSPACE_VIEWS
        && !store.views.contains_key(&view_name)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "maximum 12 named workspaces reached" })),
        )
            .into_response();
    }
    let next_version = current_version.saturating_add(1);
    let next_etag = format!("\"v{next_version}\"");
    store
        .views
        .insert(view_name.clone(), sanitized_tiles.clone());
    store.versions.insert(view_name.clone(), next_version);
    let views_encoded = serde_json::to_string(&store).unwrap_or_else(|_| "{}".to_owned());
    let _ = state.valkey_backend().set(&views_key, &views_encoded, None);

    let key = workspace_layout_key(&resolved.tenant_id, &resolved.principal_slug);
    if view_name == "default" {
        let encoded = serde_json::to_string(&sanitized_tiles).unwrap_or_else(|_| "[]".to_owned());
        if let Err(err) = state.valkey_backend().set(&key, &encoded, None) {
            return (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({ "ok": false, "error": err })),
            )
                .into_response();
        }
    }
    let mut res = (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "principal": resolved.principal_slug.as_str(),
            "tenant_id": resolved.tenant_id,
            "auth_source": resolved.auth_source,
            "key": key,
            "view": view_name,
            "version": next_version,
            "etag": next_etag,
            "count": sanitized_tiles.len(),
            "merged_tiles": sanitized_tiles,
            "driver": state.backend_report().valkey.driver,
        })),
    )
        .into_response();
    if let Ok(hv) = axum::http::HeaderValue::from_str(&next_etag) {
        res.headers_mut().insert(header::ETAG, hv);
    }
    res
}

pub async fn api_workspace_layout_delete(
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
    let view_name = normalize_workspace_name(q.name.as_deref());
    let views_key = workspace_views_key(&resolved.tenant_id, &resolved.principal_slug);
    let mut removed_from_store = false;
    if let Ok(Some(raw)) = state.valkey_backend().get(&views_key)
        && let Ok(mut store) = serde_json::from_str::<NamedWorkspacesStore>(&raw)
        && store.views.remove(&view_name).is_some()
    {
        store.versions.remove(&view_name);
        removed_from_store = true;
        let encoded = serde_json::to_string(&store).unwrap_or_else(|_| "{}".to_owned());
        let _ = state.valkey_backend().set(&views_key, &encoded, None);
    }
    let key = workspace_layout_key(&resolved.tenant_id, &resolved.principal_slug);
    let removed_legacy = if view_name == "default" {
        state.valkey_backend().del(&key).unwrap_or(false)
    } else {
        false
    };
    Json(serde_json::json!({
        "ok": true,
        "principal": resolved.principal_slug.as_str(),
        "tenant_id": resolved.tenant_id,
        "auth_source": resolved.auth_source,
        "key": key,
        "view": view_name,
        "removed": removed_from_store || removed_legacy,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// Home Personalized Tabbed Workspace (`/api/home/tabs`)
// ---------------------------------------------------------------------------

/// Typed validation and domain errors for custom Home workspace tabs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HomeTabError {
    ReservedDefaultTab,
    ReadOnlySession,
    EmptyId,
    EmptyTitle,
    TooManyTabs,
    TooManyTiles,
    NotFound,
}

impl HomeTabError {
    #[must_use]
    pub fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::ReservedDefaultTab => (
                StatusCode::FORBIDDEN,
                "ERR_HOME_DEFAULT_TAB_LOCKED",
                "The role-default Overview tab is locked and cannot be modified or deleted."
                    .to_owned(),
            ),
            Self::ReadOnlySession => (
                StatusCode::FORBIDDEN,
                "ERR_READ_ONLY_IMPERSONATION",
                "Read-only impersonation session cannot modify Home workspace tabs.".to_owned(),
            ),
            Self::EmptyId => (
                StatusCode::BAD_REQUEST,
                "ERR_HOME_TAB_INVALID_ID",
                "Custom Home tab identifier must contain at least one letter or digit.".to_owned(),
            ),
            Self::EmptyTitle => (
                StatusCode::BAD_REQUEST,
                "ERR_HOME_TAB_EMPTY_TITLE",
                "Custom Home tab title cannot be empty.".to_owned(),
            ),
            Self::TooManyTabs => (
                StatusCode::BAD_REQUEST,
                "ERR_HOME_TAB_LIMIT",
                format!(
                    "Maximum {} custom Home tabs reached.",
                    crate::constants::MAX_HOME_CUSTOM_TABS
                ),
            ),
            Self::TooManyTiles => (
                StatusCode::BAD_REQUEST,
                "ERR_HOME_TAB_TILE_LIMIT",
                format!(
                    "Custom Home tab exceeds maximum {} portlets.",
                    crate::constants::MAX_WORKSPACE_TILES
                ),
            ),
            Self::NotFound => (
                StatusCode::NOT_FOUND,
                "ERR_HOME_TAB_NOT_FOUND",
                "Custom Home tab was not found.".to_owned(),
            ),
        };
        (
            status,
            Json(serde_json::json!({
                "ok": false,
                "error_code": code,
                "error": message,
            })),
        )
            .into_response()
    }
}

/// Validated newtype for a user-configurable Home tab identifier.
///
/// Enforces at parse time that the reserved role-default tab (`overview`) can never
/// be represented as a mutable custom tab.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CustomHomeTabId(String);

impl CustomHomeTabId {
    /// Parses and normalizes a raw tab identifier, rejecting empty values and the
    /// reserved role-default `"overview"` tab.
    pub fn parse(raw: &str) -> Result<Self, HomeTabError> {
        let cleaned: String = raw
            .trim()
            .to_ascii_lowercase()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let collapsed = cleaned
            .split('-')
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("-");
        let truncated: String = collapsed
            .chars()
            .take(crate::constants::MAX_VIEW_NAME_LEN)
            .collect();
        let trimmed = truncated.trim_matches('-');
        if trimmed.is_empty() {
            return Err(HomeTabError::EmptyId);
        }
        if trimmed == crate::constants::HOME_DEFAULT_TAB_ID {
            return Err(HomeTabError::ReservedDefaultTab);
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// Generates a unique slug from a validated display title that never collides with
    /// existing custom tab IDs or the reserved `"overview"` tab.
    #[must_use]
    pub fn from_title_unique(title: &HomeTabTitle, existing_ids: &BTreeSet<String>) -> Self {
        let base = match Self::parse(title.as_str()) {
            Ok(id) => id.0,
            Err(HomeTabError::ReservedDefaultTab) => "overview-tab".to_owned(),
            Err(_) => "custom-tab".to_owned(),
        };
        if !existing_ids.contains(&base) {
            return Self(base);
        }
        for suffix in 2_u32..1000_u32 {
            let candidate = format!("{base}-{suffix}");
            if !existing_ids.contains(&candidate) {
                return Self(candidate);
            }
        }
        Self(format!("{base}-{}", now_unix()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// Validated newtype for a user-configurable Home tab display title.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HomeTabTitle(String);

impl HomeTabTitle {
    pub fn parse(raw: &str) -> Result<Self, HomeTabError> {
        let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
        let trimmed: String = normalized
            .chars()
            .take(crate::constants::MAX_HOME_TAB_TITLE_LEN)
            .collect();
        let trimmed = trimmed.trim();
        if trimmed.is_empty() {
            return Err(HomeTabError::EmptyTitle);
        }
        Ok(Self(trimmed.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// Persisted custom Home workspace tab record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomHomeTabRecord {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub tiles: Vec<WorkspaceTileDto>,
    #[serde(default)]
    pub updated_at_unix: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct HomeTabsStore {
    #[serde(default)]
    tabs: Vec<CustomHomeTabRecord>,
    #[serde(default)]
    workspace_dismissed: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateHomeTabPayload {
    pub title: String,
    #[serde(default)]
    pub tiles: Vec<WorkspaceTileDto>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateHomeTabPayload {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub tiles: Option<Vec<WorkspaceTileDto>>,
}

/// Request payload for `POST /api/home/tabs/workspace/pin`.
///
/// Supports both single-widget pinning (`widget_id`, optional `channel`/`cols`) from
/// catalog/drawer controls and multi-tile cloning (`tiles`) from Home's "Customize in Workspace".
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PinHomeWorkspacePayload {
    #[serde(default)]
    pub tiles: Vec<WorkspaceTileDto>,
    #[serde(default, alias = "widgetId")]
    pub widget_id: Option<String>,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub cols: Option<u8>,
    #[serde(default)]
    pub attrs: BTreeMap<String, String>,
}

fn default_home_workspace_tab() -> CustomHomeTabRecord {
    CustomHomeTabRecord {
        id: crate::constants::HOME_WORKSPACE_TAB_ID.to_owned(),
        title: crate::constants::HOME_WORKSPACE_TAB_TITLE.to_owned(),
        tiles: Vec::new(),
        updated_at_unix: 0,
    }
}

fn home_tabs_key(tenant_id: &str, principal_slug: &str) -> String {
    if tenant_id == "production" {
        format!("portico:kernel:home_tabs:{principal_slug}")
    } else {
        format!("portico:t:{tenant_id}:home_tabs:{principal_slug}")
    }
}

fn allowed_widget_ids_for(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
) -> std::collections::BTreeMap<String, bool> {
    let revocations = state.revocation_store();
    let live_eval = state.live_evaluator();
    state
        .registry
        .widget_catalog_for_with(&live_eval, resolved, &revocations)
        .into_iter()
        .filter(|w| crate::feature_flags::is_widget_slice_visible(state, resolved, &w.slice_id))
        .map(|w| {
            let uses_channel = w.spec.attrs.iter().any(|attr| attr == "channel");
            (w.spec.id, uses_channel)
        })
        .collect()
}

fn normalize_home_tile_channel(raw: &str, uses_channel: bool) -> String {
    if !uses_channel {
        return String::new();
    }
    match raw.trim() {
        "" | "default" => "default".to_owned(),
        "desk-a" | "group-a" => "group-a".to_owned(),
        "desk-b" | "group-b" => "group-b".to_owned(),
        other => other.to_owned(),
    }
}

fn sanitize_tile_attrs(raw: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    const ALLOWED_KEYS: [&str; 6] = [
        "kpi-id",
        "title",
        "domain-id",
        "sub-domain-id",
        "category",
        "display-mode",
    ];
    raw.iter()
        .filter_map(|(k, v)| {
            let key = k.trim().to_ascii_lowercase();
            if !ALLOWED_KEYS.contains(&key.as_str()) {
                return None;
            }
            let val: String = v
                .trim()
                .chars()
                .filter(|c| !c.is_control())
                .take(128)
                .collect();
            if val.is_empty() {
                None
            } else {
                Some((key, val))
            }
        })
        .collect()
}

fn sanitize_custom_home_tiles(
    tiles: &[WorkspaceTileDto],
    allowed_widgets: &std::collections::BTreeMap<String, bool>,
) -> Vec<WorkspaceTileDto> {
    let mut seen_tile_ids: BTreeSet<String> = BTreeSet::new();
    tiles
        .iter()
        .filter_map(|t| {
            let uses_channel = *allowed_widgets.get(&t.widget_id)?;
            let trimmed_id = t.tile_id.trim();
            if trimmed_id.is_empty() || !seen_tile_ids.insert(trimmed_id.to_owned()) {
                return None;
            }
            Some(WorkspaceTileDto {
                tile_id: trimmed_id.to_owned(),
                widget_id: t.widget_id.clone(),
                channel: normalize_home_tile_channel(&t.channel, uses_channel),
                locked: false,
                cols: t.cols.map(|c| {
                    c.clamp(
                        crate::constants::GRID_MIN_COLS,
                        crate::constants::GRID_MAX_COLS,
                    )
                }),
                attrs: sanitize_tile_attrs(&t.attrs),
            })
        })
        .collect()
}

fn load_raw_home_tabs_store(state: &PortalState, resolved: &ResolvedPrincipal) -> HomeTabsStore {
    let key = home_tabs_key(&resolved.tenant_id, &resolved.principal_slug);
    state
        .users()
        .load_home_tabs_json(&key, &resolved.tenant_id, &resolved.principal_slug)
        .and_then(|raw| serde_json::from_str::<HomeTabsStore>(&raw).ok())
        .unwrap_or_default()
}

fn save_raw_home_tabs_store(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
    store: &HomeTabsStore,
) {
    let key = home_tabs_key(&resolved.tenant_id, &resolved.principal_slug);
    let encoded = serde_json::to_string(store).unwrap_or_else(|_| r#"{"tabs":[]}"#.to_owned());
    state.users().save_home_tabs_json(
        &key,
        &resolved.tenant_id,
        &resolved.principal_slug,
        &encoded,
        state.effective_now_unix(),
    );
}

/// Loads the caller's persisted custom Home tabs with all tiles sanitized against live Cedar
/// widget entitlements and any reserved default tab ID stripped defensively.
///
/// Unless explicitly dismissed via `DELETE /api/home/tabs/workspace`, every user receives a
/// default editable `"Workspace"` tab (`id = "workspace"`) at index `0` where pinned portlets
/// and "Customize in Workspace" clones land.
#[must_use]
pub(crate) fn load_sanitized_home_tabs(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
) -> Vec<CustomHomeTabRecord> {
    let allowed_ids = allowed_widget_ids_for(state, resolved);
    let store = load_raw_home_tabs_store(state, resolved);
    let mut tabs: Vec<CustomHomeTabRecord> = store
        .tabs
        .into_iter()
        .filter(|tab| CustomHomeTabId::parse(&tab.id).is_ok())
        .map(|tab| CustomHomeTabRecord {
            id: tab.id,
            title: tab.title,
            tiles: sanitize_custom_home_tiles(&tab.tiles, &allowed_ids),
            updated_at_unix: tab.updated_at_unix,
        })
        .collect();
    let has_workspace = tabs
        .iter()
        .any(|t| t.id == crate::constants::HOME_WORKSPACE_TAB_ID);
    if !store.workspace_dismissed && !has_workspace {
        tabs.insert(0, default_home_workspace_tab());
    }
    tabs
}

/// `GET /api/home/tabs` — returns the locked role-default Overview tab metadata alongside all
/// user-configured custom Home tabs (including the default editable `"Workspace"` tab) and
/// their Cedar-entitled portlets.
pub async fn api_home_tabs_get(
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
    let tabs = load_sanitized_home_tabs(&state, &resolved);
    Json(serde_json::json!({
        "ok": true,
        "principal": resolved.principal_slug.as_str(),
        "tenant_id": resolved.tenant_id,
        "read_only": resolved.read_only,
        "default_tab": {
            "id": crate::constants::HOME_DEFAULT_TAB_ID,
            "title": "Overview",
            "locked": true,
        },
        "workspace_tab_id": crate::constants::HOME_WORKSPACE_TAB_ID,
        "tabs": tabs,
        "max_tabs": crate::constants::MAX_HOME_CUSTOM_TABS,
    }))
    .into_response()
}

/// `POST /api/home/tabs` — creates a new user-configurable custom tab on `/home`.
pub async fn api_home_tabs_create(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
    Json(payload): Json<CreateHomeTabPayload>,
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
        return HomeTabError::ReadOnlySession.into_response();
    }
    let title = match HomeTabTitle::parse(&payload.title) {
        Ok(t) => t,
        Err(err) => return err.into_response(),
    };
    if payload.tiles.len() > crate::constants::MAX_WORKSPACE_TILES {
        return HomeTabError::TooManyTiles.into_response();
    }
    let allowed_ids = allowed_widget_ids_for(&state, &resolved);
    let mut store = load_raw_home_tabs_store(&state, &resolved);
    let has_materialized_workspace = store
        .tabs
        .iter()
        .any(|t| t.id == crate::constants::HOME_WORKSPACE_TAB_ID);
    let implicit_workspace = usize::from(!store.workspace_dismissed && !has_materialized_workspace);
    if store.tabs.len() + implicit_workspace >= crate::constants::MAX_HOME_CUSTOM_TABS {
        return HomeTabError::TooManyTabs.into_response();
    }
    let mut existing_ids: BTreeSet<String> = store.tabs.iter().map(|t| t.id.clone()).collect();
    if !store.workspace_dismissed {
        existing_ids.insert(crate::constants::HOME_WORKSPACE_TAB_ID.to_owned());
    }
    let tab_id = CustomHomeTabId::from_title_unique(&title, &existing_ids);
    let record = CustomHomeTabRecord {
        id: tab_id.as_str().to_owned(),
        title: title.as_str().to_owned(),
        tiles: sanitize_custom_home_tiles(&payload.tiles, &allowed_ids),
        updated_at_unix: now_unix(),
    };
    if tab_id.as_str() == crate::constants::HOME_WORKSPACE_TAB_ID {
        store.workspace_dismissed = false;
        store.tabs.insert(0, record.clone());
    } else {
        store.tabs.push(record.clone());
    }
    save_raw_home_tabs_store(&state, &resolved, &store);
    let sanitized_tabs = load_sanitized_home_tabs(&state, &resolved);
    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "ok": true,
            "principal": resolved.principal_slug.as_str(),
            "tenant_id": resolved.tenant_id,
            "tab": record,
            "tabs": sanitized_tabs,
        })),
    )
        .into_response()
}

/// `PUT /api/home/tabs/{tab_id}` — updates the title and/or portlets of a custom Home tab.
/// Rejects attempts to modify the locked role-default `"overview"` tab with `403 Forbidden`.
pub async fn api_home_tabs_update(
    State(state): State<PortalState>,
    axum::extract::Path(raw_tab_id): axum::extract::Path<String>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
    Json(payload): Json<UpdateHomeTabPayload>,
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
        return HomeTabError::ReadOnlySession.into_response();
    }
    let tab_id = match CustomHomeTabId::parse(&raw_tab_id) {
        Ok(id) => id,
        Err(err) => return err.into_response(),
    };
    let parsed_title = match payload.title.as_deref() {
        Some(raw) => match HomeTabTitle::parse(raw) {
            Ok(t) => Some(t),
            Err(err) => return err.into_response(),
        },
        None => None,
    };
    if let Some(ref tiles) = payload.tiles
        && tiles.len() > crate::constants::MAX_WORKSPACE_TILES
    {
        return HomeTabError::TooManyTiles.into_response();
    }

    let allowed_ids = allowed_widget_ids_for(&state, &resolved);
    let mut store = load_raw_home_tabs_store(&state, &resolved);
    let now = now_unix();
    let is_workspace_tab = tab_id.as_str() == crate::constants::HOME_WORKSPACE_TAB_ID;

    let updated = if let Some(existing) = store.tabs.iter_mut().find(|t| t.id == tab_id.as_str()) {
        if let Some(title) = parsed_title {
            title.as_str().clone_into(&mut existing.title);
        }
        if let Some(ref tiles) = payload.tiles {
            existing.tiles = sanitize_custom_home_tiles(tiles, &allowed_ids);
        } else {
            existing.tiles = sanitize_custom_home_tiles(&existing.tiles, &allowed_ids);
        }
        existing.updated_at_unix = now;
        if is_workspace_tab {
            store.workspace_dismissed = false;
        }
        existing.clone()
    } else if is_workspace_tab {
        let resolved_title = parsed_title.map_or_else(
            || crate::constants::HOME_WORKSPACE_TAB_TITLE.to_owned(),
            |t| t.as_str().to_owned(),
        );
        if store.tabs.len() >= crate::constants::MAX_HOME_CUSTOM_TABS {
            return HomeTabError::TooManyTabs.into_response();
        }
        let record = CustomHomeTabRecord {
            id: tab_id.as_str().to_owned(),
            title: resolved_title,
            tiles: payload
                .tiles
                .as_deref()
                .map_or_else(Vec::new, |t| sanitize_custom_home_tiles(t, &allowed_ids)),
            updated_at_unix: now,
        };
        store.workspace_dismissed = false;
        store.tabs.insert(0, record.clone());
        record
    } else {
        let Some(title) = parsed_title else {
            return HomeTabError::NotFound.into_response();
        };
        if store.tabs.len() >= crate::constants::MAX_HOME_CUSTOM_TABS {
            return HomeTabError::TooManyTabs.into_response();
        }
        let record = CustomHomeTabRecord {
            id: tab_id.as_str().to_owned(),
            title: title.as_str().to_owned(),
            tiles: payload
                .tiles
                .as_deref()
                .map_or_else(Vec::new, |t| sanitize_custom_home_tiles(t, &allowed_ids)),
            updated_at_unix: now,
        };
        store.tabs.push(record.clone());
        record
    };

    save_raw_home_tabs_store(&state, &resolved, &store);
    let sanitized_tabs = load_sanitized_home_tabs(&state, &resolved);
    Json(serde_json::json!({
        "ok": true,
        "principal": resolved.principal_slug.as_str(),
        "tenant_id": resolved.tenant_id,
        "tab": updated,
        "tabs": sanitized_tabs,
    }))
    .into_response()
}

/// `DELETE /api/home/tabs/{tab_id}` — deletes a custom Home tab.
/// Rejects attempts to delete the locked role-default `"overview"` tab with `403 Forbidden`.
pub async fn api_home_tabs_delete(
    State(state): State<PortalState>,
    axum::extract::Path(raw_tab_id): axum::extract::Path<String>,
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
        return HomeTabError::ReadOnlySession.into_response();
    }
    let tab_id = match CustomHomeTabId::parse(&raw_tab_id) {
        Ok(id) => id,
        Err(err) => return err.into_response(),
    };
    let mut store = load_raw_home_tabs_store(&state, &resolved);
    let before = store.tabs.len();
    store.tabs.retain(|t| t.id != tab_id.as_str());
    let removed_record = store.tabs.len() < before;
    let removed = if tab_id.as_str() == crate::constants::HOME_WORKSPACE_TAB_ID {
        let was_visible = removed_record || !store.workspace_dismissed;
        store.workspace_dismissed = true;
        was_visible
    } else {
        removed_record
    };
    if removed {
        save_raw_home_tabs_store(&state, &resolved, &store);
    }
    let sanitized_tabs = load_sanitized_home_tabs(&state, &resolved);
    Json(serde_json::json!({
        "ok": true,
        "principal": resolved.principal_slug.as_str(),
        "tenant_id": resolved.tenant_id,
        "tab_id": tab_id.as_str(),
        "removed": removed,
        "tabs": sanitized_tabs,
    }))
    .into_response()
}

/// `POST /api/home/tabs/workspace/pin` — atomically pins one or more Cedar-entitled portlets
/// into the caller's `/home` `"Workspace"` tab (idempotent per `widget_id`), restoring the tab
/// if previously dismissed and returning the canonical `/home?...&tab=workspace` redirect href.
pub async fn api_home_workspace_pin(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
    Json(payload): Json<PinHomeWorkspacePayload>,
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
        return HomeTabError::ReadOnlySession.into_response();
    }

    let now = now_unix();
    let mut raw_candidates: Vec<WorkspaceTileDto> = payload
        .tiles
        .into_iter()
        .enumerate()
        .map(|(idx, mut tile)| {
            if tile.tile_id.trim().is_empty() {
                tile.tile_id = format!("t-pin-{}-{now}-{idx}", tile.widget_id.trim());
            }
            tile
        })
        .collect();

    if let Some(raw_wid) = payload.widget_id.as_deref().map(str::trim)
        && !raw_wid.is_empty()
    {
        let clean_attrs = sanitize_tile_attrs(&payload.attrs);
        let id_suffix = clean_attrs
            .get("kpi-id")
            .map_or_else(String::new, |k| format!("-{k}"));
        raw_candidates.push(WorkspaceTileDto {
            tile_id: format!("t-pin-{raw_wid}{id_suffix}-{now}"),
            widget_id: raw_wid.to_owned(),
            channel: payload
                .channel
                .clone()
                .unwrap_or_else(|| "default".to_owned()),
            locked: false,
            cols: payload.cols,
            attrs: clean_attrs,
        });
    }

    if raw_candidates.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "at least one widget_id or tile is required",
            })),
        )
            .into_response();
    }

    let allowed_ids = allowed_widget_ids_for(&state, &resolved);
    let requested_count = raw_candidates.len();
    let incoming_tiles = sanitize_custom_home_tiles(&raw_candidates, &allowed_ids);
    let denied_count = requested_count.saturating_sub(incoming_tiles.len());

    if incoming_tiles.is_empty() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error": "none of the requested portlets are entitled under your current Cedar policies",
                "denied_count": denied_count,
            })),
        )
            .into_response();
    }

    let mut store = load_raw_home_tabs_store(&state, &resolved);
    let existing_pos = store
        .tabs
        .iter()
        .position(|t| t.id == crate::constants::HOME_WORKSPACE_TAB_ID);
    let ws_idx = if let Some(idx) = existing_pos {
        idx
    } else {
        if store.tabs.len() >= crate::constants::MAX_HOME_CUSTOM_TABS {
            return HomeTabError::TooManyTabs.into_response();
        }
        store.tabs.insert(0, default_home_workspace_tab());
        0
    };
    store.workspace_dismissed = false;

    let ws_tab = &mut store.tabs[ws_idx];
    ws_tab.tiles = sanitize_custom_home_tiles(&ws_tab.tiles, &allowed_ids);

    let mut existing_keys: BTreeSet<(String, Option<String>)> = ws_tab
        .tiles
        .iter()
        .map(|t| (t.widget_id.clone(), t.attrs.get("kpi-id").cloned()))
        .collect();
    let mut existing_tile_ids: BTreeSet<String> =
        ws_tab.tiles.iter().map(|t| t.tile_id.clone()).collect();

    let mut added_count: usize = 0;
    let mut already_pinned: usize = 0;

    for (idx, mut tile) in incoming_tiles.into_iter().enumerate() {
        let dedup_key = (tile.widget_id.clone(), tile.attrs.get("kpi-id").cloned());
        if existing_keys.contains(&dedup_key) {
            already_pinned += 1;
            continue;
        }
        if ws_tab.tiles.len() >= crate::constants::MAX_WORKSPACE_TILES {
            return HomeTabError::TooManyTiles.into_response();
        }
        if !existing_tile_ids.insert(tile.tile_id.clone()) {
            let unique_id = format!("{}-{now}-{idx}", tile.tile_id);
            existing_tile_ids.insert(unique_id.clone());
            tile.tile_id = unique_id;
        }
        existing_keys.insert(dedup_key);
        ws_tab.tiles.push(tile);
        added_count += 1;
    }

    ws_tab.updated_at_unix = now;
    let updated_tab = ws_tab.clone();
    save_raw_home_tabs_store(&state, &resolved, &store);

    let sanitized_tabs = load_sanitized_home_tabs(&state, &resolved);
    let tenant = crate::request_context::TenantId::normalize(Some(&resolved.tenant_id));
    let home_tab_href = crate::request_context::PortalHref::with_params(
        "/home",
        &resolved.principal_slug,
        &tenant,
        &[("tab", crate::constants::HOME_WORKSPACE_TAB_ID)],
    )
    .into_string();

    Json(serde_json::json!({
        "ok": true,
        "principal": resolved.principal_slug.as_str(),
        "tenant_id": resolved.tenant_id,
        "tab_id": crate::constants::HOME_WORKSPACE_TAB_ID,
        "home_tab_href": home_tab_href,
        "added_count": added_count,
        "already_pinned": already_pinned,
        "denied_count": denied_count,
        "tab": updated_tab,
        "tabs": sanitized_tabs,
    }))
    .into_response()
}

pub async fn api_well_known_jwks(State(state): State<PortalState>) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        state.jwt_verifier().public_jwks_metadata_json(),
    )
        .into_response()
}

/// `GET /api/roles` — returns the live runtime [`RoleRegistry`] (built-in + data-loaded roles)
/// along with the caller's Cedar Dev Harness entitlement status.
pub async fn api_roles_list(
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
    let roles_reg = state.role_registry();
    let roles: Vec<serde_json::Value> = roles_reg
        .all_roles()
        .map(|def| {
            serde_json::json!({
                "name": def.name.as_str(),
                "display_name": crate::principal::format_role_badge_label(def.name.as_str()),
                "parents": def.parents.iter().map(RoleName::as_str).collect::<Vec<_>>(),
                "visual_accent": def.visual_accent.as_data_role(),
            })
        })
        .collect();
    Json(serde_json::json!({
        "ok": true,
        "count": roles.len(),
        "roles": roles,
        "caller": {
            "principal": resolved.principal_slug,
            "role_display": resolved.role_display_label(),
            "can_use_dev_harness": state.can_use_dev_harness(resolved),
            "can_toggle_dev_diagnostics": state.can_toggle_dev_diagnostics(resolved),
        },
    }))
    .into_response()
}

pub async fn api_healthz(State(state): State<PortalState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "status": "ok",
        "service": "portico-portal",
        "brand": state.brand.name,
        "slices": state.registry.slices.len(),
        "audit_records": state.audit.len(),
        "demo_mode": state.is_demo_mode(),
    }))
}

/// `GET /api/demo/status` — reports whether ephemeral `PORTICO_DEMO_MODE=1` is active and its reset stats.
pub async fn api_demo_status(State(state): State<PortalState>) -> Json<serde_json::Value> {
    let (reset_count, last_reset_unix) = state.demo_reset_stats();
    let backends: Vec<serde_json::Value> = state
        .backend_report()
        .as_array()
        .into_iter()
        .map(|b| {
            serde_json::json!({
                "store": b.store,
                "driver": b.driver,
            })
        })
        .collect();
    Json(serde_json::json!({
        "ok": true,
        "demo_mode": state.is_demo_mode(),
        "reset_count": reset_count,
        "last_reset_unix": last_reset_unix,
        "backends": backends,
    }))
}

/// `POST /api/demo/reset` — atomically restores all ephemeral demo stores to the deterministic
/// golden seed state. Fails closed (`403`) whenever `PORTICO_DEMO_MODE=1` is not enabled.
pub async fn api_demo_reset(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    if !state.is_demo_mode() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_DEMO_MODE_DISABLED",
                "error": "Demo reset is only available when PORTICO_DEMO_MODE=1 is enabled.",
            })),
        )
            .into_response();
    }
    if let Some(resp) = check_csrf_origin_guard(
        &state,
        &headers,
        &axum::http::Method::POST,
        "/api/demo/reset",
    ) {
        return resp;
    }
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    if resolved.read_only {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_READ_ONLY_IMPERSONATION",
                "error": "Demo reset is disabled during read-only impersonation.",
            })),
        )
            .into_response();
    }
    match state.reset_demo_environment(&resolved) {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(err) => (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_DEMO_RESET_FAILED",
                "error": err,
            })),
        )
            .into_response(),
    }
}

/// Zero-dependency Prometheus exposition endpoint (`GET /metrics`).
pub async fn api_metrics(State(state): State<PortalState>) -> Response {
    use std::fmt::Write as _;

    let audit_snap = state.audit.snapshot();
    let (mut allow_n, mut deny_n, mut revoked_n) = (0u64, 0u64, 0u64);
    for rec in &audit_snap {
        match rec.decision {
            AuditDecision::Allow => allow_n += 1,
            AuditDecision::Deny => deny_n += 1,
            AuditDecision::Revoked => revoked_n += 1,
        }
    }
    let relay = state.outbox_relay().metrics();
    let pending = state.outbox_relay().pending_count();
    let http_total = state.metrics().http_requests.load(Ordering::Relaxed);
    let proxy_total = state.metrics().proxy_requests.load(Ordering::Relaxed);
    let (slot_failed_n, slot_degraded_n, slot_recovering_n, slot_healthy_n, slot_active_unhealthy) =
        state.slot_health.read().map_or((0, 0, 0, 0, 0), |g| {
            let active_bad = g
                .slots
                .values()
                .filter(|s| s.state == "failed" || s.state == "degraded")
                .count() as u64;
            (
                *g.transitions.get("failed").unwrap_or(&0),
                *g.transitions.get("degraded").unwrap_or(&0),
                *g.transitions.get("recovering").unwrap_or(&0),
                *g.transitions.get("healthy").unwrap_or(&0),
                active_bad,
            )
        });

    let mut out = String::with_capacity(1400);
    let _ = writeln!(
        out,
        "# HELP portico_portal_http_requests_total Total HTTP requests handled by portico-portal BFF\n\
         # TYPE portico_portal_http_requests_total counter\n\
         portico_portal_http_requests_total {http_total}\n\
         # HELP portico_portal_proxy_requests_total Total manifest-driven /mfe/{{slice_id}}/* proxy requests\n\
         # TYPE portico_portal_proxy_requests_total counter\n\
         portico_portal_proxy_requests_total {proxy_total}\n\
         # HELP portico_portal_slices_registered Number of validated vertical slices loaded in PlatformKernel\n\
         # TYPE portico_portal_slices_registered gauge\n\
         portico_portal_slices_registered {}\n\
         # HELP portico_portal_audit_records_total Immutable AuditLedger decisions by outcome\n\
         # TYPE portico_portal_audit_records_total counter\n\
         portico_portal_audit_records_total{{decision=\"allow\"}} {allow_n}\n\
         portico_portal_audit_records_total{{decision=\"deny\"}} {deny_n}\n\
         portico_portal_audit_records_total{{decision=\"revoked\"}} {revoked_n}\n\
         # HELP portico_portal_outbox_pending Pending transactional outbox records awaiting relay\n\
         # TYPE portico_portal_outbox_pending gauge\n\
         portico_portal_outbox_pending {pending}\n\
         # HELP portico_portal_outbox_delivered_total Outbox records delivered by target\n\
         # TYPE portico_portal_outbox_delivered_total counter\n\
         portico_portal_outbox_delivered_total{{target=\"kafka\"}} {}\n\
         portico_portal_outbox_delivered_total{{target=\"search\"}} {}\n\
         portico_portal_outbox_delivered_total{{target=\"valkey\"}} {}\n\
         # HELP portico_slot_state_transitions_total Client-reported portlet slot resilience transitions by state\n\
         # TYPE portico_slot_state_transitions_total counter\n\
         portico_slot_state_transitions_total{{state=\"failed\"}} {slot_failed_n}\n\
         portico_slot_state_transitions_total{{state=\"degraded\"}} {slot_degraded_n}\n\
         portico_slot_state_transitions_total{{state=\"recovering\"}} {slot_recovering_n}\n\
         portico_slot_state_transitions_total{{state=\"healthy\"}} {slot_healthy_n}\n\
         # HELP portico_slot_unhealthy_active Currently failed or degraded portlet slots reported to BFF\n\
         # TYPE portico_slot_unhealthy_active gauge\n\
         portico_slot_unhealthy_active {slot_active_unhealthy}",
        state.registry.slices.len(),
        relay.kafka_delivered,
        relay.search_upserted + relay.search_deleted,
        relay.valkey_delivered,
    );

    if let Ok(rum) = state.rum_store.read() {
        let _ = writeln!(
            out,
            "# HELP portico_widget_rum_events_total Edge-scrubbed client RUM telemetry events by kind\n\
             # TYPE portico_widget_rum_events_total counter\n\
             portico_widget_rum_events_total{{kind=\"mount\"}} {}\n\
             portico_widget_rum_events_total{{kind=\"error\"}} {}\n\
             portico_widget_rum_events_total{{kind=\"long_task\"}} {}\n\
             portico_widget_rum_events_total{{kind=\"interaction\"}} {}\n\
             portico_widget_rum_events_total{{kind=\"impression\"}} {}\n\
             portico_widget_rum_events_total{{kind=\"removal\"}} {}\n\
             # HELP portico_widget_mount_count Total widget mounts recorded via RUM\n\
             # TYPE portico_widget_mount_count counter\n\
             # HELP portico_widget_mount_duration_ms_sum Cumulative widget mount latency in milliseconds\n\
             # TYPE portico_widget_mount_duration_ms_sum counter",
            rum.kind_counts.get("mount").copied().unwrap_or(0),
            rum.kind_counts.get("error").copied().unwrap_or(0),
            rum.kind_counts.get("long_task").copied().unwrap_or(0),
            rum.kind_counts.get("interaction").copied().unwrap_or(0),
            rum.kind_counts.get("impression").copied().unwrap_or(0),
            rum.kind_counts.get("removal").copied().unwrap_or(0),
        );
        for (widget_id, stats) in &rum.widgets {
            let safe_wid = widget_id.replace('"', "_");
            let _ = writeln!(
                out,
                "portico_widget_mount_count{{widget=\"{safe_wid}\"}} {}\n\
                 portico_widget_mount_duration_ms_sum{{widget=\"{safe_wid}\"}} {:.2}",
                stats.mounts, stats.mount_ms_sum,
            );
        }
    }

    let wf_metrics = crate::workflow_handlers::compute_workflow_metrics_json(&state, "production");
    let wf_defs = wf_metrics["definitions_count"].as_u64().unwrap_or(0);
    let wf_active = wf_metrics["instances"]["active"].as_u64().unwrap_or(0);
    let wf_completed = wf_metrics["instances"]["completed"].as_u64().unwrap_or(0);
    let wf_rejected = wf_metrics["instances"]["rejected"].as_u64().unwrap_or(0);
    let wf_expired = wf_metrics["instances"]["expired"].as_u64().unwrap_or(0);
    let wf_cancelled = wf_metrics["instances"]["cancelled"].as_u64().unwrap_or(0);
    let wf_tasks_open = wf_metrics["tasks"]["open"].as_u64().unwrap_or(0);
    let wf_tasks_claimed = wf_metrics["tasks"]["claimed"].as_u64().unwrap_or(0);
    let wf_tasks_escalated = wf_metrics["tasks"]["escalated"].as_u64().unwrap_or(0);
    let wf_escalations = wf_metrics["sla"]["escalated_instances"]
        .as_u64()
        .unwrap_or(0);
    let wf_pending_timers = wf_metrics["sla"]["pending_timers"].as_u64().unwrap_or(0);
    let wf_sla_pct = wf_metrics["sla"]["sla_attainment_pct"]
        .as_f64()
        .unwrap_or(100.0);
    let wf_avg_cycle = wf_metrics["sla"]["avg_cycle_secs"].as_u64().unwrap_or(0);

    let _ = writeln!(
        out,
        "# HELP portico_workflow_definitions_total Registered durable workflow definitions\n\
         # TYPE portico_workflow_definitions_total gauge\n\
         portico_workflow_definitions_total {wf_defs}\n\
         # HELP portico_workflow_instances_total Durable workflow instances by lifecycle status\n\
         # TYPE portico_workflow_instances_total gauge\n\
         portico_workflow_instances_total{{status=\"active\"}} {wf_active}\n\
         portico_workflow_instances_total{{status=\"completed\"}} {wf_completed}\n\
         portico_workflow_instances_total{{status=\"rejected\"}} {wf_rejected}\n\
         portico_workflow_instances_total{{status=\"expired\"}} {wf_expired}\n\
         portico_workflow_instances_total{{status=\"cancelled\"}} {wf_cancelled}\n\
         # HELP portico_workflow_open_tasks Active durable workflow human tasks by status\n\
         # TYPE portico_workflow_open_tasks gauge\n\
         portico_workflow_open_tasks{{status=\"open\"}} {wf_tasks_open}\n\
         portico_workflow_open_tasks{{status=\"claimed\"}} {wf_tasks_claimed}\n\
         portico_workflow_open_tasks{{status=\"escalated\"}} {wf_tasks_escalated}\n\
         # HELP portico_workflow_escalations_total Workflow instances with SLA escalations\n\
         # TYPE portico_workflow_escalations_total gauge\n\
         portico_workflow_escalations_total {wf_escalations}\n\
         # HELP portico_workflow_pending_timers Pending workflow SLA and delay timers\n\
         # TYPE portico_workflow_pending_timers gauge\n\
         portico_workflow_pending_timers {wf_pending_timers}\n\
         # HELP portico_workflow_sla_attainment_pct Percentage of workflow instances without SLA escalations or expirations\n\
         # TYPE portico_workflow_sla_attainment_pct gauge\n\
         portico_workflow_sla_attainment_pct {wf_sla_pct:.1}\n\
         # HELP portico_workflow_completed_cycle_secs_avg Mean completion cycle time in seconds across completed workflow instances\n\
         # TYPE portico_workflow_completed_cycle_secs_avg gauge\n\
         portico_workflow_completed_cycle_secs_avg {wf_avg_cycle}"
    );

    let extra_prom = state.extension.extra_prometheus_metrics(&state);
    if let Some(trimmed) = Some(extra_prom.trim()).filter(|s| !s.is_empty()) {
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(trimmed);
        out.push('\n');
    }

    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        out,
    )
        .into_response()
}

pub async fn api_kernel_relay(State(state): State<PortalState>) -> Json<serde_json::Value> {
    let relay = state.outbox_relay().clone();
    let batch = tokio::task::spawn_blocking(move || relay.relay_once())
        .await
        .unwrap_or_default();
    let metrics = state.outbox_relay().metrics();
    let pending = state.outbox_relay().pending_count();
    Json(serde_json::json!({
        "batch": {
            "total_delivered": batch.total_delivered(),
            "kafka_delivered": batch.kafka_delivered,
            "search_upserted": batch.search_upserted,
            "search_deleted": batch.search_deleted,
            "valkey_delivered": batch.valkey_delivered,
            "failed": batch.failed,
            "delivered_ids": batch.delivered_ids,
            "errors": batch.errors,
        },
        "metrics": {
            "pending_count": pending,
            "total_runs": metrics.total_runs,
            "total_delivered": metrics.total_delivered,
            "kafka_delivered": metrics.kafka_delivered,
            "search_upserted": metrics.search_upserted,
            "search_deleted": metrics.search_deleted,
            "valkey_delivered": metrics.valkey_delivered,
            "failed": metrics.failed,
            "last_run_unix": metrics.last_run_unix,
        }
    }))
}

async fn probe_http_status(host_port: &str, raw_request: String) -> Result<u16, String> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpStream;

    let fut = async move {
        let mut stream = TcpStream::connect(host_port)
            .await
            .map_err(|e| format!("{host_port}: {e}"))?;
        stream
            .write_all(raw_request.as_bytes())
            .await
            .map_err(|e| format!("write {host_port}: {e}"))?;
        let mut buf = [0u8; 512];
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| format!("read {host_port}: {e}"))?;
        let head = String::from_utf8_lossy(&buf[..n]);
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or_else(|| format!("malformed HTTP status from {host_port}"))?;
        Ok(status)
    };
    tokio::time::timeout(crate::constants::OPS_TELEMETRY_TIMEOUT, fut)
        .await
        .map_err(|_| format!("{host_port} timed out"))?
}

/// Interactive cryptographic trust probe (`POST /api/kernel/trust-probe`):
/// verifies `HS256` & `EdDSA` JWT round-trip, direct-to-slice unsigned bypass rejection (`401`),
/// HMAC-signed BFF verification (`200`), and `AuditLedger` → `PgBackend` dual-write count.
pub async fn api_kernel_trust_probe(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = match state.resolve_request_principal(&headers, q.principal.as_deref()) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };

    let now = now_unix();
    let probe_claims = build_claims_for_resolved(&resolved, now, 300);
    let minted_jwt = state.jwt_verifier().mint_hs256(&probe_claims);
    let jwt_roundtrip_ok = state.jwt_verifier().verify(&minted_jwt).is_ok();
    let eddsa_roundtrip_ok = state
        .jwt_verifier()
        .mint_eddsa(&probe_claims)
        .is_ok_and(|tok| state.jwt_verifier().verify(&tok).is_ok());
    let forged_jwt_rejected = state.jwt_verifier().verify("forged.jwt.sig").is_err();

    let mut slice_probes = Vec::new();
    for manifest in state.kernel.manifests() {
        if manifest.service.transport == ServiceTransport::InProcess {
            continue;
        }
        let Some(host_port) = manifest
            .service
            .upstream
            .as_deref()
            .and_then(|u| u.strip_prefix("http://"))
            .map(|s| s.split('/').next().unwrap_or(s).to_owned())
        else {
            continue;
        };
        let has_render_slot = manifest
            .widgets
            .iter()
            .any(|w| w.runtime == WidgetRuntime::RenderSlot);
        let (path, method) = if has_render_slot {
            ("/fragment", "GET")
        } else {
            ("/internal/revocations/del-probe", "POST")
        };

        let unsigned_req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nX-Portico-Principal: probe\r\nX-Portico-Can-Write: true\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let unsigned_status = probe_http_status(&host_port, unsigned_req).await;

        let signed_status = if method == "GET" {
            let ctx = BffSignedContext {
                method,
                path,
                principal: "probe",
                display_name: "Trust Probe",
                role: "data_owner",
                rls_venue: "",
                can_write: true,
                actor: "probe",
                subject: "probe",
                delegation: "",
                tenant_id: None,
            };
            let [(ts_k, ts_v), (sig_k, sig_v)] = state.bff_signer().sign_headers(&ctx);
            let signed_req = format!(
                "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nX-Portico-Principal: probe\r\nX-Portico-Display-Name: Trust Probe\r\nX-Portico-Role: data_owner\r\nX-Portico-Rls-Venue: \r\nX-Portico-Can-Write: true\r\nX-Portico-Actor: probe\r\nX-Portico-Subject: probe\r\n{ts_k}: {ts_v}\r\n{sig_k}: {sig_v}\r\nConnection: close\r\n\r\n"
            );
            Some(probe_http_status(&host_port, signed_req).await)
        } else {
            None
        };

        slice_probes.push(serde_json::json!({
            "slice_id": manifest.id.as_str(),
            "runtime": manifest.implementation.as_str(),
            "endpoint": format!("http://{host_port}{path}"),
            "unsigned_status": unsigned_status.as_ref().ok().copied(),
            "unsigned_blocked_401": matches!(unsigned_status, Ok(401)),
            "signed_status": signed_status.as_ref().and_then(|r| r.as_ref().ok().copied()),
            "signed_accepted_200": matches!(signed_status, Some(Ok(200))),
            "error": unsigned_status.err(),
        }));
    }

    let persisted_audit_count = state
        .in_memory_pg()
        .map_or(state.audit.len(), |pg| pg.persisted_audit_records().len());

    Json(serde_json::json!({
        "ok": jwt_roundtrip_ok && eddsa_roundtrip_ok && forged_jwt_rejected,
        "principal": resolved.principal_slug.as_str(),
        "auth_source": resolved.auth_source,
        "jwt": {
            "alg": "EdDSA + HS256",
            "roundtrip_ok": jwt_roundtrip_ok,
            "eddsa_roundtrip_ok": eddsa_roundtrip_ok,
            "forged_rejected": forged_jwt_rejected,
            "sample_token_prefix": minted_jwt
            .chars()
            .take(crate::constants::SAMPLE_TOKEN_PREFIX_LEN)
            .collect::<String>(),
        },
        "bff_hmac": {
            "header": "X-Portico-Signature",
            "alg": "HMAC-SHA-256 (v1)",
            "slices": slice_probes,
        },
        "audit_sink": {
            "driver": state.backend_report().postgres.driver,
            "persisted_count": persisted_audit_count,
        },
    }))
    .into_response()
}

fn proxy_plan_to_json(plan: ProxyRoutePlan) -> serde_json::Value {
    match plan.dispatch {
        ProxyDispatch::InProcess { slice_id, path } => serde_json::json!({
            "slice_id": slice_id.as_str(),
            "method": plan.method.as_str(),
            "mode": "in-process",
            "path": path,
            "require_mtls": false,
        }),
        ProxyDispatch::Forward {
            transport,
            target_url,
            headers,
            require_mtls,
        } => {
            let hdrs: BTreeMap<String, String> = headers
                .iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect();
            serde_json::json!({
                "slice_id": plan.slice_id.as_str(),
                "method": plan.method.as_str(),
                "mode": transport.as_str(),
                "target_url": target_url,
                "require_mtls": require_mtls,
                "headers": hdrs,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Live Multi-Tab Portal SSE Stream (`GET /sse/portal`) & Dev MFE Override
// ---------------------------------------------------------------------------

pub async fn sse_portal_events(
    State(state): State<PortalState>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let rx = state.subscribe_sse();
    let initial_connected = tokio_stream::once(Ok(Event::default()
        .event("connected")
        .data(
            serde_json::json!({
                "status": "connected",
                "copilot_revoked": state.is_default_obo_revoked(),
                "obo_revoked": state.is_default_obo_revoked(),
                "audit_count": state.audit.snapshot().len(),
            })
            .to_string(),
        )));

    let updates = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(PortalSseEvent::PatchElements {
            selector,
            mode,
            html,
        }) => {
            let payload =
                crate::roc_html::format_sse_patch_elements_data(&selector, &mode, &html);
            Some(Ok(Event::default()
                .event("datastar-patch-elements")
                .data(payload)))
        }
        Ok(ev) => {
            let event_name = match &ev {
                PortalSseEvent::RevocationChanged { .. } => "revocation_changed",
                PortalSseEvent::AuditUpdated { .. } => "audit_updated",
                PortalSseEvent::WidgetRebuilt { .. } => "widget_rebuilt",
                PortalSseEvent::PolicyReloaded { .. } => "policy_reloaded",
                PortalSseEvent::CanaryRolledBack { .. } => "canary_rolled_back",
                PortalSseEvent::CanaryUpdated { .. } => "canary_updated",
                PortalSseEvent::WorkflowUpdated { .. } => "workflow_updated",
                PortalSseEvent::NotificationPushed { .. } => "notification_pushed",
                PortalSseEvent::FeatureFlagsUpdated { .. } => "feature_flags_updated",
                PortalSseEvent::PatchElements { .. } => unreachable!(),
            };
            let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_owned());
            Some(Ok(Event::default().event(event_name).data(data)))
        }
        Err(_) => None,
    });

    Sse::new(initial_connected.chain(updates))
        .keep_alive(
            KeepAlive::new()
                .interval(crate::constants::SSE_KEEP_ALIVE_INTERVAL)
                .text("ping"),
        )
}

#[derive(Debug, Deserialize, Default)]
pub struct OverrideManifestQuery {
    pub slice: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct WidgetRebuiltRequest {
    pub widget: Option<String>,
    pub path: Option<String>,
    #[serde(default)]
    pub modules: Vec<String>,
}

pub async fn api_dev_widget_rebuilt(
    State(state): State<PortalState>,
    Json(body): Json<WidgetRebuiltRequest>,
) -> Json<serde_json::Value> {
    let widget = body
        .widget
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| body.modules.first().map(String::as_str))
        .unwrap_or("roc-widget")
        .to_owned();
    let raw_path = body
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| s.starts_with("/static/") && !s.contains(".."))
        .map_or_else(|| format!("/static/gen/{widget}.js"), ToOwned::to_owned);
    let version = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));

    state.broadcast_sse(PortalSseEvent::WidgetRebuilt {
        widget: widget.clone(),
        path: raw_path.clone(),
        version,
    });

    Json(serde_json::json!({
        "ok": true,
        "event": "widget_rebuilt",
        "widget": widget,
        "path": raw_path,
        "version": version,
        "modules": body.modules,
    }))
}

pub async fn api_dev_override_manifest(
    State(state): State<PortalState>,
    Query(q): Query<OverrideManifestQuery>,
) -> Json<serde_json::Value> {
    let fallback_slice = state
        .registry
        .slices
        .first()
        .map_or("slice", |s| s.manifest.id.as_str());
    let slice_id = q.slice.as_deref().unwrap_or(fallback_slice);
    let found = state
        .registry
        .slices
        .iter()
        .find(|s| s.manifest.id.as_str() == slice_id);
    Json(serde_json::json!({
        "dev_override": true,
        "slice_id": slice_id,
        "version": found.map_or("0.0.0-dev", |s| s.manifest.version.as_str()),
        "widgets": found
            .map(|s| s.manifest.widgets.iter().map(|w| w.tag.as_str()).collect::<Vec<_>>())
            .unwrap_or_default(),
        "note": "Local dev slice manifest override served safely via ?mfe-override=",
    }))
}

// ---------------------------------------------------------------------------
// Live Ops Summary, Slot Health & Key Rotation APIs
// ---------------------------------------------------------------------------

pub async fn api_ops_summary(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = match state.resolve_request_principal(&headers, q.principal.as_deref()) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    if let Err((code, reason)) = check_governor_access(&state, &resolved, false) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error_code": code,
                "error_reason": reason,
            })),
        )
            .into_response();
    }

    let records = state.audit.snapshot();
    let (mut allow, mut deny, mut revoked) = (0usize, 0usize, 0usize);
    for rec in &records {
        match rec.decision {
            AuditDecision::Allow => allow += 1,
            AuditDecision::Deny => deny += 1,
            AuditDecision::Revoked => revoked += 1,
        }
    }
    let policy_count: usize = state.registry.slices.iter().map(|s| s.policy_count).sum();
    let relay_metrics = state.outbox_relay().metrics();
    let relay_pending = state.outbox_relay().pending_count();

    let extra_telemetry = state
        .extension
        .ops_extra_telemetry(&state, &resolved)
        .await;

    let verifier = state.jwt_verifier();
    let jwks_val: serde_json::Value =
        serde_json::from_str(&verifier.public_jwks_metadata_json())
            .unwrap_or_else(|_| serde_json::json!({ "keys": [] }));
    let backends: Vec<serde_json::Value> = state
        .backend_report()
        .as_array()
        .into_iter()
        .map(|b| {
            serde_json::json!({
                "store": b.store,
                "driver": b.driver,
                "healthy": b.healthy,
            })
        })
        .collect();

    let slot_health_json = snapshot_slot_health_json(&state);
    let rum_json = snapshot_rum_json(&state);
    let audit_chain = state.audit.verify_chain();
    let canary_list: Vec<CanaryWidgetEntry> = state
        .canary_widgets
        .read()
        .map(|g| g.values().cloned().collect())
        .unwrap_or_default();
    let active_presence = state.presence_store.read().map_or(0, |g| {
        let cutoff = now_unix().saturating_sub(20);
        g.values().filter(|e| e.last_seen_unix >= cutoff).count()
    });

    let mut payload = serde_json::Map::new();
    payload.insert("ok".to_owned(), serde_json::json!(true));
    payload.insert("timestamp_unix".to_owned(), serde_json::json!(now_unix()));
    payload.insert(
        "portal".to_owned(),
        serde_json::json!({
            "http_requests": state.metrics().http_requests.load(Ordering::Relaxed),
            "proxy_requests": state.metrics().proxy_requests.load(Ordering::Relaxed),
            "registered_slices": state.registry.slices.len(),
            "cedar_policies": policy_count,
            "audit_allow": allow,
            "audit_deny": deny,
            "audit_revoked": revoked,
            "audit_chain_valid": audit_chain.valid,
            "audit_head_hash": audit_chain.head_hash,
            "outbox_pending": relay_pending,
            "outbox_delivered": relay_metrics.total_delivered,
            "otlp_spans_recorded": state.otlp_tracer().total_recorded(),
            "active_presence": active_presence,
            "backends": backends,
        }),
    );
    payload.insert("slot_health".to_owned(), slot_health_json);
    payload.insert("rum".to_owned(), rum_json);
    payload.insert("canary_widgets".to_owned(), serde_json::json!(canary_list));
    payload.insert(
        "workflows".to_owned(),
        crate::workflow_handlers::compute_workflow_metrics_json(&state, &resolved.tenant_id),
    );
    payload.insert(
        "jwks".to_owned(),
        serde_json::json!({
            "active_kid": verifier.active_kid(),
            "rotation_gen": state.jwt_rotation_gen(),
            "remote_jwks_url": state.remote_jwks_url.as_deref(),
            "remote_jwks_fetches": state.remote_jwks.as_ref().map_or(0, RemoteJwksCache::fetch_count),
            "keys": jwks_val.get("keys").cloned().unwrap_or_else(|| serde_json::json!([])),
        }),
    );
    for (k, v) in extra_telemetry {
        payload.insert(k, v);
    }

    Json(serde_json::Value::Object(payload)).into_response()
}

#[derive(Debug, Deserialize)]
pub struct SlotHealthTelemetryInput {
    pub tile_id: String,
    pub runtime: Option<String>,
    pub state: String,
    pub code: Option<String>,
    pub message: Option<String>,
}

fn snapshot_slot_health_json(state: &PortalState) -> serde_json::Value {
    state.slot_health.read().map_or_else(
        |_| {
            serde_json::json!({
                "transitions": { "failed": 0, "degraded": 0, "recovering": 0, "healthy": 0 },
                "active_unhealthy": 0,
                "slots": [],
                "recent": [],
            })
        },
        |g| {
            let slots: Vec<&SlotHealthTelemetryRecord> = g.slots.values().collect();
            let active_unhealthy = slots
                .iter()
                .filter(|s| s.state == "failed" || s.state == "degraded")
                .count();
            serde_json::json!({
                "transitions": {
                    "failed": g.transitions.get("failed").copied().unwrap_or(0),
                    "degraded": g.transitions.get("degraded").copied().unwrap_or(0),
                    "recovering": g.transitions.get("recovering").copied().unwrap_or(0),
                    "healthy": g.transitions.get("healthy").copied().unwrap_or(0),
                },
                "active_unhealthy": active_unhealthy,
                "slots": slots,
                "recent": g
                .recent
                .iter()
                .rev()
                .take(crate::constants::SLOT_HEALTH_SNAPSHOT_LIMIT)
                .collect::<Vec<_>>(),
            })
        },
    )
}

pub async fn api_slot_health_post(
    State(state): State<PortalState>,
    Json(body): Json<SlotHealthTelemetryInput>,
) -> Json<serde_json::Value> {
    let normalized_state = match body.state.trim().to_ascii_lowercase().as_str() {
        "failed" => "failed",
        "degraded" => "degraded",
        "recovering" => "recovering",
        _ => "healthy",
    };
    let tile_id = body.tile_id.trim();
    if !tile_id.is_empty()
        && let Ok(mut guard) = state.slot_health.write()
    {
        *guard
            .transitions
            .entry(normalized_state.to_owned())
            .or_insert(0) += 1;
        let rec = SlotHealthTelemetryRecord {
            tile_id: tile_id
                .chars()
                .take(crate::constants::MAX_SHORT_ID_LEN)
                .collect(),
            runtime: body
                .runtime
                .unwrap_or_else(|| "slot".to_owned())
                .chars()
                .take(crate::constants::MAX_RUNTIME_SLUG_LEN)
                .collect(),
            state: normalized_state.to_owned(),
            code: body
                .code
                .unwrap_or_default()
                .chars()
                .take(crate::constants::MAX_SHORT_ID_LEN)
                .collect(),
            message: body
                .message
                .unwrap_or_default()
                .chars()
                .take(crate::constants::MAX_TELEMETRY_MESSAGE_LEN)
                .collect(),
            updated_at_unix: now_unix(),
        };
        guard.slots.insert(rec.tile_id.clone(), rec.clone());
        guard.recent.push(rec);
        if guard.recent.len() > crate::constants::SLOT_HEALTH_RECENT_CAP {
            let drain = guard.recent.len() - crate::constants::SLOT_HEALTH_RECENT_CAP;
            guard.recent.drain(..drain);
        }
    }
    state.broadcast_slot_health_patch();
    Json(serde_json::json!({ "ok": true, "slot_health": snapshot_slot_health_json(&state) }))
}

pub async fn api_slot_health_get(State(state): State<PortalState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "ok": true, "slot_health": snapshot_slot_health_json(&state) }))
}

pub async fn api_auth_rotate_key(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = match state.resolve_request_principal(&headers, q.principal.as_deref()) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    if let Err((code, reason)) = check_governor_access(&state, &resolved, true) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error_code": code,
                "error_reason": reason,
            })),
        )
            .into_response();
    }

    let now = now_unix();
    let sample_claims = build_claims_for_resolved(&resolved, now, 300);
    let pre_rotation_tok = state.jwt_verifier().mint_eddsa(&sample_claims).ok();

    let (prev_kid, new_kid, public_x, rotation_gen) = state.rotate_ed25519_signing_key();
    let verifier = state.jwt_verifier();
    let post_rotation_tok = verifier.mint_eddsa(&sample_claims).ok();
    let pre_still_valid = pre_rotation_tok
        .as_deref()
        .is_some_and(|t| verifier.verify(t).is_ok());
    let post_valid = post_rotation_tok
        .as_deref()
        .is_some_and(|t| verifier.verify(t).is_ok());

    state.audit.record_for_principal(
        &resolved.principal,
        ActionName::parse("Action::RotateSigningKey").expect("valid action"),
        "portico.oidc.jwks",
        AuditDecision::Allow,
        vec!["portico-jwks-ed25519-rotation".to_owned()],
        format!(
            "rotated Ed25519 signing key {prev_kid} -> {new_kid} (pre_still_valid={pre_still_valid}, post_valid={post_valid})"
        ),
    );
    let snaps = state.audit.snapshot();
    state.broadcast_sse(PortalSseEvent::AuditUpdated {
        audit_count: snaps.len(),
        latest_sequence: snaps.last().map_or(0, |r| r.sequence),
        message: format!("Rotated Ed25519 signing key to {new_kid}"),
    });

    let jwks_val: serde_json::Value =
        serde_json::from_str(&verifier.public_jwks_metadata_json())
            .unwrap_or_else(|_| serde_json::json!({ "keys": [] }));

    Json(serde_json::json!({
        "ok": true,
        "previous_kid": prev_kid,
        "new_kid": new_kid,
        "rotation_gen": rotation_gen,
        "public_x": public_x,
        "pre_rotation_token_still_valid": pre_still_valid,
        "post_rotation_token_valid": post_valid,
        "keys": jwks_val.get("keys").cloned().unwrap_or_else(|| serde_json::json!([])),
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// Cedar Policy Playground, What-If Simulator & SoD Proposals (`/api/policies/*`)
// ---------------------------------------------------------------------------

pub async fn api_policies_list(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = match state.resolve_request_principal(&headers, q.principal.as_deref()) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    if let Err((code, reason)) = check_governor_access(&state, &resolved, false) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error_code": code,
                "error_reason": reason,
            })),
        )
            .into_response();
    }

    let mut total_policies = 0usize;
    let slices: Vec<serde_json::Value> = state
        .registry
        .slices
        .iter()
        .map(|s| {
            let sid = s.manifest.id.as_str();
            let (raw_cedar, policy_count) =
                state.live_slice_cedar(sid, &s.raw_cedar, s.policy_count);
            total_policies += policy_count;
            serde_json::json!({
                "slice_id": sid,
                "namespace": sid,
                "policy_count": policy_count,
                "policy_ids": extract_cedar_policy_ids(&raw_cedar),
                "raw_cedar": raw_cedar,
            })
        })
        .collect();

    Json(serde_json::json!({
        "ok": true,
        "live_generation": state.live_policy_generation(),
        "total_slices": slices.len(),
        "total_policies": total_policies,
        "slices": slices,
    }))
    .into_response()
}

#[derive(Debug, Deserialize, Default)]
pub struct PolicySimulateRequest {
    pub principal: Option<String>,
    pub action: Option<String>,
    pub resource: Option<String>,
    #[serde(default)]
    pub columns: Vec<String>,
    #[serde(default)]
    pub self_request: bool,
    #[serde(default)]
    pub simulate_obo_revoked: bool,
}

fn default_slice_id_for_state(state: &PortalState) -> String {
    state
        .registry
        .slices
        .first()
        .map_or_else(|| "portal".to_owned(), |s| s.manifest.id.as_str().to_owned())
}

pub async fn api_policies_simulate(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
    Json(body): Json<PolicySimulateRequest>,
) -> Response {
    let caller = match state.resolve_request_principal(&headers, q.principal.as_deref()) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    if let Err((code, reason)) = check_governor_access(&state, &caller, false) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error_code": code,
                "error_reason": reason,
            })),
        )
            .into_response();
    }

    let sim_principal = state.resolve_dev_principal(body.principal.as_deref());
    let action_raw = body
        .action
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Action::QueryPaged");
    let Ok(action) = ActionName::parse(action_raw) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_INVALID_ACTION",
                "error_reason": format!("invalid Cedar action '{action_raw}'"),
            })),
        )
            .into_response();
    };
    let default_resource = format!("{}.default", default_slice_id_for_state(&state));
    let resource_raw = body
        .resource
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_resource.as_str());
    let Ok(dataset) = DatasetId::parse(resource_raw) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_INVALID_RESOURCE",
                "error_reason": format!("invalid dataset resource '{resource_raw}'"),
            })),
        )
            .into_response();
    };
    let cols = resolve_simulation_columns(&state, &dataset, &body.columns);

    let is_obo = sim_principal.principal.delegation_id().is_some();
    if is_obo && (body.simulate_obo_revoked || state.is_principal_obo_revoked(&sim_principal)) {
        let del = sim_principal
            .principal
            .delegation_id()
            .map_or("", DelegationId::as_str);
        return Json(serde_json::json!({
            "ok": true,
            "allowed": false,
            "decision": "revoked",
            "principal": sim_principal.principal_slug.as_str(),
            "display_name": sim_principal.display_name,
            "action": action.as_str(),
            "resource": dataset.as_str(),
            "obo_delegation": del,
            "reason": format!("OBO delegation '{del}' is revoked (instant kill-switch)"),
            "matched_policies": [],
            "rls_predicates": [],
            "cls_allowed": [],
            "cls_dropped": cols.iter().map(ColumnName::as_str).collect::<Vec<_>>(),
            "subject_roles": sim_principal.subject_roles.iter().map(portico_core::RoleName::as_str).collect::<Vec<_>>(),
            "agent_roles": sim_principal.agent_roles.iter().map(portico_core::RoleName::as_str).collect::<Vec<_>>(),
        }))
        .into_response();
    }

    let live_eval = state.live_evaluator();
    let authz = live_eval.evaluate(
        &sim_principal.principal,
        &sim_principal.subject_roles,
        &sim_principal.agent_roles,
        &action,
        &dataset,
        &cols,
        body.self_request,
    );

    let rls_strings: Vec<String> = authz
        .rls_predicates
        .iter()
        .map(|p| match p {
            RlsPredicate::Eq { field, value } => format!("{field} == \"{value}\""),
            RlsPredicate::InList { field, values } => {
                format!("{field} in [{}]", values.join(", "))
            }
        })
        .collect();

    Json(serde_json::json!({
        "ok": true,
        "allowed": authz.allowed,
        "decision": if authz.allowed { "allow" } else { "deny" },
        "principal": sim_principal.principal_slug.as_str(),
        "display_name": sim_principal.display_name,
        "action": action.as_str(),
        "resource": dataset.as_str(),
        "obo_delegation": sim_principal.principal.delegation_id().map(DelegationId::as_str),
        "reason": authz.reason,
        "matched_policies": authz.matched_policy_ids,
        "rls_predicates": rls_strings,
        "cls_allowed": authz.cls.allowed_columns.iter().map(ColumnName::as_str).collect::<Vec<_>>(),
        "cls_dropped": authz.cls.dropped_columns.iter().map(ColumnName::as_str).collect::<Vec<_>>(),
        "subject_roles": sim_principal.subject_roles.iter().map(portico_core::RoleName::as_str).collect::<Vec<_>>(),
        "agent_roles": sim_principal.agent_roles.iter().map(portico_core::RoleName::as_str).collect::<Vec<_>>(),
    }))
    .into_response()
}

#[derive(Debug, Deserialize, Default)]
pub struct PolicySimulateDraftRequest {
    pub slice_id: Option<String>,
    pub draft_cedar: Option<String>,
    pub principal: Option<String>,
    pub action: Option<String>,
    pub resource: Option<String>,
    #[serde(default)]
    pub columns: Vec<String>,
    #[serde(default)]
    pub self_request: bool,
    #[serde(default)]
    pub simulate_obo_revoked: bool,
}

fn resolve_simulation_columns(
    state: &PortalState,
    dataset: &DatasetId,
    requested: &[String],
) -> Vec<ColumnName> {
    if !requested.is_empty() {
        return requested
            .iter()
            .filter_map(|c| ColumnName::parse(c.trim()).ok())
            .collect();
    }
    state
        .extension
        .default_columns_for_resource(dataset.as_str())
        .into_iter()
        .filter_map(|c| ColumnName::parse(c.trim()).ok())
        .collect()
}

struct PolicyEvalSnapshot {
    allowed: bool,
    decision: &'static str,
    matched_policies: Vec<String>,
    rls_predicates: Vec<String>,
    cls_allowed: Vec<String>,
    cls_dropped: Vec<String>,
    reason: String,
}

fn eval_policy_snapshot(
    evaluator: &CedarEvaluator,
    sim_principal: &ResolvedPrincipal,
    action: &ActionName,
    dataset: &DatasetId,
    cols: &[ColumnName],
    self_request: bool,
    obo_revoked: bool,
) -> PolicyEvalSnapshot {
    if sim_principal.principal.delegation_id().is_some() && obo_revoked {
        let del = sim_principal
            .principal
            .delegation_id()
            .map_or("", DelegationId::as_str);
        return PolicyEvalSnapshot {
            allowed: false,
            decision: "revoked",
            matched_policies: Vec::new(),
            rls_predicates: Vec::new(),
            cls_allowed: Vec::new(),
            cls_dropped: cols.iter().map(|c| c.as_str().to_owned()).collect(),
            reason: format!("OBO delegation '{del}' is revoked (instant kill-switch)"),
        };
    }

    let authz = evaluator.evaluate(
        &sim_principal.principal,
        &sim_principal.subject_roles,
        &sim_principal.agent_roles,
        action,
        dataset,
        cols,
        self_request,
    );
    let rls_predicates: Vec<String> = authz
        .rls_predicates
        .iter()
        .map(|p| match p {
            RlsPredicate::Eq { field, value } => format!("{field} == \"{value}\""),
            RlsPredicate::InList { field, values } => {
                format!("{field} in [{}]", values.join(", "))
            }
        })
        .collect();
    let cls_allowed: Vec<String> = authz
        .cls
        .allowed_columns
        .iter()
        .map(|c| c.as_str().to_owned())
        .collect();
    let cls_dropped: Vec<String> = authz
        .cls
        .dropped_columns
        .iter()
        .map(|c| c.as_str().to_owned())
        .collect();
    PolicyEvalSnapshot {
        allowed: authz.allowed,
        decision: if authz.allowed { "allow" } else { "deny" },
        matched_policies: authz.matched_policy_ids,
        rls_predicates,
        cls_allowed,
        cls_dropped,
        reason: authz.reason,
    }
}

pub async fn api_policies_simulate_draft(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
    Json(body): Json<PolicySimulateDraftRequest>,
) -> Response {
    let caller = match state.resolve_request_principal(&headers, q.principal.as_deref()) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    if let Err((code, reason)) = check_governor_access(&state, &caller, false) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error_code": code,
                "error_reason": reason,
            })),
        )
            .into_response();
    }

    let default_slice = default_slice_id_for_state(&state);
    let slice_raw = body
        .slice_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_slice.as_str());
    let Ok(slice_id) = SliceId::parse(slice_raw) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_INVALID_SLICE_ID",
                "error_reason": format!("invalid slice_id '{slice_raw}'"),
            })),
        )
            .into_response();
    };
    let draft_cedar = body.draft_cedar.as_deref().unwrap_or("");

    let draft_set = match PolicySet::parse(draft_cedar) {
        Ok(ps) => ps,
        Err(err) => {
            let err_str = err.to_string();
            let result_html =
                crate::generated::governance_views::render_draft_sim_invalid_html(
                    crate::generated::governance_views::DraftSimInvalidModel {
                        slice_id: slice_id.as_str().to_owned(),
                        stage: "syntax".to_owned(),
                        stage_upper: "SYNTAX".to_owned(),
                        error_msg: err_str.clone(),
                    },
                );
            return Json(serde_json::json!({
                "ok": true,
                "valid": false,
                "slice_id": slice_id.as_str(),
                "validation_stage": "syntax",
                "validation_error": err_str,
                "result_html": result_html,
            }))
            .into_response();
        }
    };

    if let Err(err) = draft_set.validate_slice_namespace(&slice_id) {
        let err_str = err.to_string();
        let result_html = crate::generated::governance_views::render_draft_sim_invalid_html(
            crate::generated::governance_views::DraftSimInvalidModel {
                slice_id: slice_id.as_str().to_owned(),
                stage: "namespace_isolation".to_owned(),
                stage_upper: "NAMESPACE_ISOLATION".to_owned(),
                error_msg: err_str.clone(),
            },
        );
        return Json(serde_json::json!({
            "ok": true,
            "valid": false,
            "slice_id": slice_id.as_str(),
            "validation_stage": "namespace_isolation",
            "validation_error": err_str,
            "result_html": result_html,
        }))
        .into_response();
    }

    let mut merged = PolicySet::default();
    for s in &state.registry.slices {
        if s.manifest.id == slice_id {
            merged = merged.merge(&draft_set);
        } else {
            let (raw_cedar, _) =
                state.live_slice_cedar(s.manifest.id.as_str(), &s.raw_cedar, s.policy_count);
            if let Ok(ps) = PolicySet::parse(&raw_cedar) {
                merged = merged.merge(&ps);
            }
        }
    }
    let merged = merge_portal_cedar_bundles(merged, state.portal_cedar_bundles.as_ref());
    let draft_evaluator = CedarEvaluator::new(merged, state.role_registry());

    let sim_principal = state.resolve_dev_principal(body.principal.as_deref());
    let action_raw = body
        .action
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Action::QueryPaged");
    let Ok(action) = ActionName::parse(action_raw) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_INVALID_ACTION",
                "error_reason": format!("invalid Cedar action '{action_raw}'"),
            })),
        )
            .into_response();
    };
    let default_resource = format!("{}.default", slice_id.as_str());
    let resource_raw = body
        .resource
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_resource.as_str());
    let Ok(dataset) = DatasetId::parse(resource_raw) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_INVALID_RESOURCE",
                "error_reason": format!("invalid dataset resource '{resource_raw}'"),
            })),
        )
            .into_response();
    };
    let cols = resolve_simulation_columns(&state, &dataset, &body.columns);

    let obo_revoked = body.simulate_obo_revoked || state.is_principal_obo_revoked(&sim_principal);
    let live_eval = state.live_evaluator();
    let dep = eval_policy_snapshot(
        &live_eval,
        &sim_principal,
        &action,
        &dataset,
        &cols,
        body.self_request,
        obo_revoked,
    );
    let drf = eval_policy_snapshot(
        &draft_evaluator,
        &sim_principal,
        &action,
        &dataset,
        &cols,
        body.self_request,
        obo_revoked,
    );

    let set_diff = |a: &[String], b: &[String]| -> Vec<String> {
        a.iter().filter(|x| !b.contains(x)).cloned().collect()
    };

    let rules_added = set_diff(&drf.matched_policies, &dep.matched_policies);
    let rules_removed = set_diff(&dep.matched_policies, &drf.matched_policies);
    let rls_added = set_diff(&drf.rls_predicates, &dep.rls_predicates);
    let rls_removed = set_diff(&dep.rls_predicates, &drf.rls_predicates);
    let cls_newly_exposed = set_diff(&drf.cls_allowed, &dep.cls_allowed);
    let cls_newly_hidden = set_diff(&dep.cls_allowed, &drf.cls_allowed);
    let decision_changed = dep.decision != drf.decision;

    let has_impact = decision_changed
        || !rules_added.is_empty()
        || !rules_removed.is_empty()
        || !rls_added.is_empty()
        || !rls_removed.is_empty()
        || !cls_newly_exposed.is_empty()
        || !cls_newly_hidden.is_empty();
    let fmt_list = |xs: &[String]| -> String {
        if xs.is_empty() {
            "none".to_owned()
        } else {
            xs.join(", ")
        }
    };
    let result_html = crate::generated::governance_views::render_draft_sim_valid_html(
        crate::generated::governance_views::DraftSimValidModel {
            slice_id: slice_id.as_str().to_owned(),
            draft_policy_count: draft_set.policies().len() as u64,
            has_impact,
            dep_decision_upper: dep.decision.to_ascii_uppercase(),
            drf_decision_upper: drf.decision.to_ascii_uppercase(),
            dep_rules: fmt_list(&dep.matched_policies),
            dep_rls: fmt_list(&dep.rls_predicates),
            dep_cls_dropped: fmt_list(&dep.cls_dropped),
            drf_rules: fmt_list(&drf.matched_policies),
            drf_rls: fmt_list(&drf.rls_predicates),
            drf_cls_dropped: fmt_list(&drf.cls_dropped),
            cls_newly_exposed: fmt_list(&cls_newly_exposed),
            cls_newly_hidden: fmt_list(&cls_newly_hidden),
            rls_removed: fmt_list(&rls_removed),
            rules_removed: fmt_list(&rules_removed),
        },
    );

    Json(serde_json::json!({
        "ok": true,
        "valid": true,
        "slice_id": slice_id.as_str(),
        "draft_policy_count": draft_set.policies().len(),
        "principal": sim_principal.principal_slug.as_str(),
        "action": action.as_str(),
        "resource": dataset.as_str(),
        "result_html": result_html,
        "deployed": {
            "allowed": dep.allowed,
            "decision": dep.decision,
            "reason": dep.reason,
            "matched_policies": dep.matched_policies,
            "rls_predicates": dep.rls_predicates,
            "cls_allowed": dep.cls_allowed,
            "cls_dropped": dep.cls_dropped,
        },
        "draft": {
            "allowed": drf.allowed,
            "decision": drf.decision,
            "reason": drf.reason,
            "matched_policies": drf.matched_policies,
            "rls_predicates": drf.rls_predicates,
            "cls_allowed": drf.cls_allowed,
            "cls_dropped": drf.cls_dropped,
        },
        "diff": {
            "decision_changed": decision_changed,
            "rules_added": rules_added,
            "rules_removed": rules_removed,
            "rls_added": rls_added,
            "rls_removed": rls_removed,
            "cls_newly_exposed": cls_newly_exposed,
            "cls_newly_hidden": cls_newly_hidden,
            "has_impact": has_impact,
        },
    }))
    .into_response()
}

#[derive(Debug, Deserialize, Default)]
pub struct CreatePolicyProposalRequest {
    pub slice_id: Option<String>,
    pub draft_cedar: Option<String>,
    pub summary: Option<String>,
}

pub async fn api_policies_proposals_list(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let caller = match state.resolve_request_principal(&headers, q.principal.as_deref()) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    if let Err((code, reason)) = check_governor_access(&state, &caller, false) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error_code": code,
                "error_reason": reason,
            })),
        )
            .into_response();
    }

    let (generation, proposals) = state.live_policies.read().map_or_else(
        |_| (1, Vec::new()),
        |g| (g.generation, g.proposals.iter().rev().cloned().collect()),
    );
    Json(serde_json::json!({
        "ok": true,
        "live_generation": generation,
        "proposals": proposals,
    }))
    .into_response()
}

pub async fn api_policies_proposals_create(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
    Json(body): Json<CreatePolicyProposalRequest>,
) -> Response {
    let caller = match state.resolve_request_principal(&headers, q.principal.as_deref()) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    if let Err((code, reason)) = check_governor_access(&state, &caller, false) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error_code": code,
                "error_reason": reason,
            })),
        )
            .into_response();
    }

    let default_slice = default_slice_id_for_state(&state);
    let slice_raw = body
        .slice_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_slice.as_str());
    let Ok(slice_id) = SliceId::parse(slice_raw) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_INVALID_SLICE_ID",
                "error_reason": format!("invalid slice_id '{slice_raw}'"),
            })),
        )
            .into_response();
    };
    let draft_cedar = body.draft_cedar.as_deref().unwrap_or("");
    let draft_set = match PolicySet::parse(draft_cedar) {
        Ok(ps) => ps,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_CEDAR_SYNTAX",
                    "error_reason": err.to_string(),
                })),
            )
                .into_response();
        }
    };
    if let Err(err) = draft_set.validate_slice_namespace(&slice_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_CEDAR_NAMESPACE",
                "error_reason": err.to_string(),
            })),
        )
            .into_response();
    }

    let summary = body
        .summary
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(
            || {
                format!(
                    "Update {} Cedar policies ({} rules)",
                    slice_id.as_str(),
                    draft_set.policies().len()
                )
            },
            ToOwned::to_owned,
        );

    let proposal = {
        let mut guard = state
            .live_policies
            .write()
            .expect("live_policies lock poisoned");
        let next_num = guard.proposals.len() + 1;
        let prop = PolicyProposal {
            id: format!("prop-{next_num:03}"),
            slice_id: slice_id.as_str().to_owned(),
            draft_cedar: draft_cedar.to_owned(),
            previous_cedar: None,
            policy_count: draft_set.policies().len(),
            summary,
            proposer: caller.principal_slug.clone(),
            proposer_display: caller.display_name.clone(),
            status: "pending".to_owned(),
            approved_by: None,
            rejected_by: None,
            rejection_reason: None,
            rolled_back_by: None,
            created_at_unix: now_unix(),
            approved_at_unix: None,
            applied_generation: None,
        };
        guard.proposals.push(prop.clone());
        prop
    };
    state.persist_live_policies();

    let action = ActionName::parse("Action::ProposePolicy").expect("valid constant action");
    let audit_rec = state.audit.record_for_principal(
        &caller.principal,
        action,
        format!("policy.{}.{}", proposal.slice_id, proposal.id),
        AuditDecision::Allow,
        Vec::new(),
        format!(
            "Proposed Cedar policy update '{}' for slice '{}' ({} rules); awaiting second Governor SoD approval",
            proposal.id, proposal.slice_id, proposal.policy_count
        ),
    );
    state.broadcast_policy_proposals_patch();
    state.broadcast_sse(PortalSseEvent::AuditUpdated {
        audit_count: state.audit.snapshot().len(),
        latest_sequence: audit_rec.sequence,
        message: format!("Cedar policy proposal {} submitted", proposal.id),
    });

    Json(serde_json::json!({
        "ok": true,
        "proposal": proposal,
        "audit_sequence": audit_rec.sequence,
    }))
    .into_response()
}

pub async fn api_policies_proposals_approve(
    State(state): State<PortalState>,
    Path(proposal_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let caller = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    if let Err((code, reason)) = check_governor_access(&state, &caller, false) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error_code": code,
                "error_reason": reason,
            })),
        )
            .into_response();
    }

    let action = ActionName::parse("Action::ApprovePolicy").expect("valid constant action");
    let mut guard = state
        .live_policies
        .write()
        .expect("live_policies lock poisoned");
    let Some(idx) = guard.proposals.iter().position(|p| p.id == proposal_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_PROPOSAL_NOT_FOUND",
                "error_reason": format!("policy proposal '{proposal_id}' not found"),
            })),
        )
            .into_response();
    };

    let existing = &guard.proposals[idx];
    if existing.status != "pending" {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_PROPOSAL_ALREADY_DECIDED",
                "error_reason": format!("proposal '{}' is already {}", existing.id, existing.status),
            })),
        )
            .into_response();
    }

    if existing.proposer.eq_ignore_ascii_case(&caller.principal_slug) {
        let reason = format!(
            "Separation of Duties violation: '{}' proposed '{}' and cannot self-approve. A second Governor must approve.",
            caller.principal_slug, existing.id
        );
        let audit_rec = state.audit.record_for_principal(
            &caller.principal,
            action,
            format!("policy.{}.{}", existing.slice_id, existing.id),
            AuditDecision::Deny,
            Vec::new(),
            reason.clone(),
        );
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_SOD_VIOLATION",
                "error_reason": reason,
                "audit_sequence": audit_rec.sequence,
            })),
        )
            .into_response();
    }

    let slice_id = existing.slice_id.clone();
    let draft_cedar = existing.draft_cedar.clone();
    let draft_set = match PolicySet::parse(&draft_cedar) {
        Ok(ps) => ps,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_CEDAR_SYNTAX",
                    "error_reason": err.to_string(),
                })),
            )
                .into_response();
        }
    };

    let prior_cedar = guard
        .slice_cedar_overrides
        .get(&slice_id)
        .map(|(c, _)| c.clone())
        .or_else(|| {
            state
                .registry
                .slices
                .iter()
                .find(|s| s.manifest.id.as_str() == slice_id)
                .map(|s| s.raw_cedar.clone())
        });

    let mut next_overrides = guard.slice_cedar_overrides.clone();
    next_overrides.insert(slice_id, (draft_cedar, draft_set.policies().len()));
    let mut merged = PolicySet::default();
    let mut total_policies = 0usize;
    for s in &state.registry.slices {
        let sid = s.manifest.id.as_str();
        let raw = next_overrides
            .get(sid)
            .map_or(s.raw_cedar.as_str(), |(c, _)| c.as_str());
        if let Ok(ps) = PolicySet::parse(raw) {
            total_policies += ps.policies().len();
            merged = merged.merge(&ps);
        }
    }

    let merged = merge_portal_cedar_bundles(merged, state.portal_cedar_bundles.as_ref());
    guard.evaluator = CedarEvaluator::new(merged, state.role_registry());
    guard.slice_cedar_overrides = next_overrides;
    guard.generation += 1;
    let new_gen = guard.generation;
    let approved_at = now_unix();

    let prop = &mut guard.proposals[idx];
    "approved".clone_into(&mut prop.status);
    prop.previous_cedar = prior_cedar;
    prop.approved_by = Some(caller.principal_slug.clone());
    prop.approved_at_unix = Some(approved_at);
    prop.applied_generation = Some(new_gen);
    let updated_prop = prop.clone();
    drop(guard);
    state.persist_live_policies();
    state.clear_policy_draft(&caller.tenant_id, &updated_prop.slice_id);

    let audit_rec = state.audit.record_for_principal(
        &caller.principal,
        action,
        format!("policy.{}.{}", updated_prop.slice_id, updated_prop.id),
        AuditDecision::Allow,
        Vec::new(),
        format!(
            "SoD-approved & hot-reloaded Cedar policy '{}' for slice '{}' (proposer={}, approver={}, generation={new_gen})",
            updated_prop.id, updated_prop.slice_id, updated_prop.proposer, caller.principal_slug
        ),
    );
    state.broadcast_policy_proposals_patch();
    state.broadcast_sse(PortalSseEvent::PolicyReloaded {
        slice_id: updated_prop.slice_id.clone(),
        generation: new_gen,
        total_policies,
        action: "approved".to_owned(),
        proposal_id: updated_prop.id.clone(),
        actor: caller.principal_slug.clone(),
    });
    state.broadcast_sse(PortalSseEvent::AuditUpdated {
        audit_count: state.audit.snapshot().len(),
        latest_sequence: audit_rec.sequence,
        message: format!("Cedar policy {} hot-reloaded (v{new_gen})", updated_prop.id),
    });

    Json(serde_json::json!({
        "ok": true,
        "proposal": updated_prop,
        "live_generation": new_gen,
        "total_policies": total_policies,
        "audit_sequence": audit_rec.sequence,
    }))
    .into_response()
}

#[derive(Debug, Deserialize, Default)]
pub struct RejectPolicyProposalRequest {
    pub reason: Option<String>,
}

pub async fn api_policies_proposals_reject(
    State(state): State<PortalState>,
    Path(proposal_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
    body: Option<Json<RejectPolicyProposalRequest>>,
) -> Response {
    let caller = match state.resolve_request_principal(&headers, q.principal.as_deref()) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    if let Err((code, reason)) = check_governor_access(&state, &caller, false) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error_code": code,
                "error_reason": reason,
            })),
        )
            .into_response();
    }

    let reject_reason = body
        .and_then(|Json(b)| b.reason)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Rejected during Governor peer review".to_owned());

    let mut guard = state
        .live_policies
        .write()
        .expect("live_policies lock poisoned");
    let Some(idx) = guard.proposals.iter().position(|p| p.id == proposal_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_PROPOSAL_NOT_FOUND",
                "error_reason": format!("policy proposal '{proposal_id}' not found"),
            })),
        )
            .into_response();
    };
    if guard.proposals[idx].status != "pending" {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_PROPOSAL_ALREADY_DECIDED",
                "error_reason": format!(
                    "proposal '{}' is already {}",
                    guard.proposals[idx].id, guard.proposals[idx].status
                ),
            })),
        )
            .into_response();
    }

    let prop = &mut guard.proposals[idx];
    "rejected".clone_into(&mut prop.status);
    prop.rejected_by = Some(caller.principal_slug.clone());
    prop.rejection_reason = Some(reject_reason.clone());
    let updated_prop = prop.clone();
    drop(guard);
    state.persist_live_policies();

    let action = ActionName::parse("Action::RejectPolicy").expect("valid constant action");
    let audit_rec = state.audit.record_for_principal(
        &caller.principal,
        action,
        format!("policy.{}.{}", updated_prop.slice_id, updated_prop.id),
        AuditDecision::Deny,
        Vec::new(),
        format!(
            "Rejected Cedar policy proposal '{}' for slice '{}' (actor={}, reason={reject_reason})",
            updated_prop.id, updated_prop.slice_id, caller.principal_slug
        ),
    );
    state.broadcast_policy_proposals_patch();
    state.broadcast_sse(PortalSseEvent::AuditUpdated {
        audit_count: state.audit.snapshot().len(),
        latest_sequence: audit_rec.sequence,
        message: format!(
            "Cedar policy {} rejected by {}",
            updated_prop.id, caller.principal_slug
        ),
    });

    Json(serde_json::json!({
        "ok": true,
        "proposal": updated_prop,
        "audit_sequence": audit_rec.sequence,
    }))
    .into_response()
}

pub async fn api_policies_proposals_rollback(
    State(state): State<PortalState>,
    Path(proposal_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let caller = match state.resolve_request_principal(&headers, q.principal.as_deref()) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    if let Err((code, reason)) = check_governor_access(&state, &caller, false) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error_code": code,
                "error_reason": reason,
            })),
        )
            .into_response();
    }

    let mut guard = state
        .live_policies
        .write()
        .expect("live_policies lock poisoned");
    let Some(idx) = guard.proposals.iter().position(|p| p.id == proposal_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_PROPOSAL_NOT_FOUND",
                "error_reason": format!("policy proposal '{proposal_id}' not found"),
            })),
        )
            .into_response();
    };

    if guard.proposals[idx].status != "approved" {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_PROPOSAL_NOT_APPROVED",
                "error_reason": format!(
                    "proposal '{}' is '{}' and cannot be rolled back",
                    guard.proposals[idx].id, guard.proposals[idx].status
                ),
            })),
        )
            .into_response();
    }

    let slice_id = guard.proposals[idx].slice_id.clone();
    let restore_cedar = guard.proposals[idx]
        .previous_cedar
        .clone()
        .or_else(|| {
            state
                .registry
                .slices
                .iter()
                .find(|s| s.manifest.id.as_str() == slice_id)
                .map(|s| s.raw_cedar.clone())
        })
        .unwrap_or_default();

    let restore_set = match PolicySet::parse(&restore_cedar) {
        Ok(ps) => ps,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_ROLLBACK_PARSE",
                    "error_reason": err.to_string(),
                })),
            )
                .into_response();
        }
    };

    let mut next_overrides = guard.slice_cedar_overrides.clone();
    next_overrides.insert(slice_id, (restore_cedar, restore_set.policies().len()));
    let mut merged = PolicySet::default();
    let mut total_policies = 0usize;
    for s in &state.registry.slices {
        let sid = s.manifest.id.as_str();
        let raw = next_overrides
            .get(sid)
            .map_or(s.raw_cedar.as_str(), |(c, _)| c.as_str());
        if let Ok(ps) = PolicySet::parse(raw) {
            total_policies += ps.policies().len();
            merged = merged.merge(&ps);
        }
    }

    let merged = merge_portal_cedar_bundles(merged, state.portal_cedar_bundles.as_ref());
    guard.evaluator = CedarEvaluator::new(merged, state.role_registry());
    guard.slice_cedar_overrides = next_overrides;
    guard.generation += 1;
    let new_gen = guard.generation;

    let prop = &mut guard.proposals[idx];
    "rolled_back".clone_into(&mut prop.status);
    prop.rolled_back_by = Some(caller.principal_slug.clone());
    prop.applied_generation = Some(new_gen);
    let updated_prop = prop.clone();
    drop(guard);
    state.persist_live_policies();

    let action = ActionName::parse("Action::RollbackPolicy").expect("valid constant action");
    let audit_rec = state.audit.record_for_principal(
        &caller.principal,
        action,
        format!("policy.{}.{}", updated_prop.slice_id, updated_prop.id),
        AuditDecision::Allow,
        Vec::new(),
        format!(
            "Rolled back Cedar policy proposal '{}' for slice '{}' to prior ruleset (actor={}, generation={new_gen})",
            updated_prop.id, updated_prop.slice_id, caller.principal_slug
        ),
    );
    state.broadcast_policy_proposals_patch();
    state.broadcast_sse(PortalSseEvent::PolicyReloaded {
        slice_id: updated_prop.slice_id.clone(),
        generation: new_gen,
        total_policies,
        action: "rolled_back".to_owned(),
        proposal_id: updated_prop.id.clone(),
        actor: caller.principal_slug.clone(),
    });
    state.broadcast_sse(PortalSseEvent::AuditUpdated {
        audit_count: state.audit.snapshot().len(),
        latest_sequence: audit_rec.sequence,
        message: format!("Cedar policy {} rolled back (v{new_gen})", updated_prop.id),
    });

    Json(serde_json::json!({
        "ok": true,
        "proposal": updated_prop,
        "live_generation": new_gen,
        "total_policies": total_policies,
        "audit_sequence": audit_rec.sequence,
    }))
    .into_response()
}

#[derive(Debug, Deserialize, Default)]
pub struct PolicyDraftQuery {
    pub principal: Option<String>,
    pub tenant: Option<String>,
    pub slice: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct StagePolicyDraftRequest {
    #[serde(default)]
    pub slice_id: String,
    #[serde(default)]
    pub contract_id: String,
    #[serde(default)]
    pub contract_version: String,
    #[serde(default)]
    pub dataset_id: String,
    #[serde(default)]
    pub draft_cedar: String,
    #[serde(default)]
    pub critical_findings: usize,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub created_by: Option<String>,
    #[serde(default)]
    pub created_at_unix: Option<u64>,
}

fn read_only_draft_forbidden(resolved: &ResolvedPrincipal, method: &str) -> Response {
    let imp = resolved.impersonator.as_deref().unwrap_or("governor");
    let reason = format!(
        "ERR_IMPERSONATION_READ_ONLY: blocked {method} /api/policies/draft while Governor '{imp}' is viewing as '{}' (READ-ONLY)",
        resolved.principal_slug
    );
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "ok": false,
            "error": "ERR_IMPERSONATION_READ_ONLY",
            "error_code": "ERR_IMPERSONATION_READ_ONLY",
            "reason": reason,
        })),
    )
        .into_response()
}

/// Fetches a single staged Cedar policy draft (`?slice=<id>`) or lists all staged drafts
/// for the caller's tenant (`GET /api/policies/draft`).
pub async fn api_policies_draft_get(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PolicyDraftQuery>,
) -> Response {
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };

    if let Some(slice) = q.slice.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let draft = state.load_policy_draft(&resolved.tenant_id, slice);
        Json(serde_json::json!({
            "ok": true,
            "tenant_id": resolved.tenant_id,
            "slice_id": slice,
            "draft": draft,
        }))
        .into_response()
    } else {
        let drafts = state.list_policy_drafts(&resolved.tenant_id);
        Json(serde_json::json!({
            "ok": true,
            "tenant_id": resolved.tenant_id,
            "count": drafts.len(),
            "drafts": drafts,
        }))
        .into_response()
    }
}

/// Stages a contract-drift Cedar policy draft for auto-hydration in the Policy Playground
/// (`PUT /api/policies/draft`), blocking read-only impersonation callers.
pub async fn api_policies_draft_put(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PolicyDraftQuery>,
    Json(body): Json<StagePolicyDraftRequest>,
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
        return read_only_draft_forbidden(&resolved, "PUT");
    }

    let slice_raw = body.slice_id.trim();
    let Ok(slice_id) = SliceId::parse(slice_raw) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_INVALID_SLICE_ID",
                "reason": format!("invalid slice_id '{slice_raw}'"),
            })),
        )
            .into_response();
    };
    if body.draft_cedar.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_EMPTY_DRAFT_CEDAR",
                "reason": "draft_cedar must not be empty",
            })),
        )
            .into_response();
    }

    let created_by = body
        .created_by
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| resolved.principal_slug.clone(), str::to_owned);
    let created_at_unix = body
        .created_at_unix
        .filter(|&ts| ts > 0)
        .unwrap_or_else(now_unix);
    let summary = {
        let trimmed = body.summary.trim();
        if trimmed.is_empty() {
            format!(
                "Staged Cedar draft for slice '{}' ({} critical finding(s))",
                slice_id.as_str(),
                body.critical_findings
            )
        } else {
            trimmed.to_owned()
        }
    };

    let draft = StagedPolicyDraft {
        slice_id: slice_id.as_str().to_owned(),
        contract_id: body.contract_id.trim().to_owned(),
        contract_version: body.contract_version.trim().to_owned(),
        dataset_id: body.dataset_id.trim().to_owned(),
        draft_cedar: body.draft_cedar,
        critical_findings: body.critical_findings,
        summary,
        created_by,
        created_at_unix,
    };

    state.stage_policy_draft(&resolved.tenant_id, &draft);

    let action = ActionName::parse("Action::StagePolicyDraft").expect("valid constant action");
    let audit_rec = state.audit.record_for_principal(
        &resolved.principal,
        action,
        format!("policy_draft.{}", draft.slice_id),
        AuditDecision::Allow,
        Vec::new(),
        format!(
            "Staged Cedar policy draft for slice '{}' (contract={}, findings={})",
            draft.slice_id, draft.contract_id, draft.critical_findings
        ),
    );

    Json(serde_json::json!({
        "ok": true,
        "tenant_id": resolved.tenant_id,
        "draft": draft,
        "audit_sequence": audit_rec.sequence,
    }))
    .into_response()
}

/// Clears a staged Cedar policy draft (`DELETE /api/policies/draft?slice=<id>`),
/// enforcing the read-only impersonation guard (`403 ERR_IMPERSONATION_READ_ONLY`).
pub async fn api_policies_draft_delete(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PolicyDraftQuery>,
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
        return read_only_draft_forbidden(&resolved, "DELETE");
    }

    let Some(slice) = q.slice.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_MISSING_SLICE",
                "reason": "Provide ?slice=<slice_id> to clear a staged policy draft.",
            })),
        )
            .into_response();
    };

    state.clear_policy_draft(&resolved.tenant_id, slice);

    Json(serde_json::json!({
        "ok": true,
        "cleared": true,
        "slice_id": slice,
        "tenant_id": resolved.tenant_id,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// User Preferences & Live Entitlements (`/api/user/preferences`, `/api/entitlements`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinnedNavItemDto {
    pub id: String,
    pub label: String,
    pub href: String,
    #[serde(default)]
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserPreferencesDto {
    #[serde(default = "default_pref_theme")]
    pub theme: String,
    #[serde(default = "default_pref_density")]
    pub density: String,
    #[serde(default = "default_pref_tenant")]
    pub tenant: String,
    #[serde(default)]
    pub sidebar_collapsed: bool,
    #[serde(default)]
    pub pinned: Vec<PinnedNavItemDto>,
    #[serde(default)]
    pub recents: Vec<PinnedNavItemDto>,
    #[serde(default = "default_pref_locale")]
    pub locale: String,
    #[serde(default = "default_pref_timezone")]
    pub timezone: String,
    #[serde(default = "default_pref_catalog_density")]
    pub default_catalog_density: String,
    #[serde(default = "default_pref_marketplace_view")]
    pub default_marketplace_view: String,
    #[serde(default = "default_pref_home_tab")]
    pub default_home_tab: String,
    #[serde(default = "default_true")]
    pub notify_mentions: bool,
    #[serde(default)]
    pub notify_email_digest: bool,
}

fn default_pref_theme() -> String {
    "system".to_owned()
}

fn default_pref_density() -> String {
    "comfortable".to_owned()
}

fn default_pref_tenant() -> String {
    "production".to_owned()
}

fn default_pref_locale() -> String {
    "en-US".to_owned()
}

fn default_pref_timezone() -> String {
    "America/New_York".to_owned()
}

fn default_pref_catalog_density() -> String {
    "compact".to_owned()
}

fn default_pref_marketplace_view() -> String {
    "table".to_owned()
}

fn default_pref_home_tab() -> String {
    crate::constants::HOME_DEFAULT_TAB_ID.to_owned()
}

fn default_true() -> bool {
    true
}

impl Default for UserPreferencesDto {
    fn default() -> Self {
        Self {
            theme: default_pref_theme(),
            density: default_pref_density(),
            tenant: default_pref_tenant(),
            sidebar_collapsed: false,
            pinned: Vec::new(),
            recents: Vec::new(),
            locale: default_pref_locale(),
            timezone: default_pref_timezone(),
            default_catalog_density: default_pref_catalog_density(),
            default_marketplace_view: default_pref_marketplace_view(),
            default_home_tab: default_pref_home_tab(),
            notify_mentions: true,
            notify_email_digest: false,
        }
    }
}

fn sanitize_preferences(mut prefs: UserPreferencesDto, fallback_href: &str) -> UserPreferencesDto {
    prefs.theme = match prefs.theme.trim().to_ascii_lowercase().as_str() {
        "light" => "light".to_owned(),
        "dark" => "dark".to_owned(),
        "high-contrast" => "high-contrast".to_owned(),
        _ => "system".to_owned(),
    };
    prefs.density = match prefs.density.trim().to_ascii_lowercase().as_str() {
        "compact" => "compact".to_owned(),
        "spacious" => "spacious".to_owned(),
        _ => "comfortable".to_owned(),
    };
    prefs.tenant = normalize_tenant_id(Some(&prefs.tenant));
    prefs.locale = match prefs.locale.trim() {
        "de-DE" => "de-DE".to_owned(),
        "ja-JP" => "ja-JP".to_owned(),
        "ar-SA" => "ar-SA".to_owned(),
        _ => "en-US".to_owned(),
    };
    prefs.timezone = match prefs.timezone.trim() {
        "America/Los_Angeles" => "America/Los_Angeles".to_owned(),
        "Europe/London" => "Europe/London".to_owned(),
        "Asia/Tokyo" => "Asia/Tokyo".to_owned(),
        "UTC" => "UTC".to_owned(),
        _ => "America/New_York".to_owned(),
    };
    prefs.default_catalog_density =
        match prefs.default_catalog_density.trim().to_ascii_lowercase().as_str() {
            "comfortable" => "comfortable".to_owned(),
            _ => "compact".to_owned(),
        };
    prefs.default_marketplace_view =
        match prefs.default_marketplace_view.trim().to_ascii_lowercase().as_str() {
            "cards" => "cards".to_owned(),
            _ => "table".to_owned(),
        };
    let raw_home_tab = prefs.default_home_tab.trim();
    prefs.default_home_tab = if raw_home_tab.is_empty()
        || raw_home_tab.eq_ignore_ascii_case(crate::constants::HOME_DEFAULT_TAB_ID)
    {
        crate::constants::HOME_DEFAULT_TAB_ID.to_owned()
    } else if let Ok(valid_id) = CustomHomeTabId::parse(raw_home_tab) {
        valid_id.as_str().to_owned()
    } else {
        crate::constants::HOME_DEFAULT_TAB_ID.to_owned()
    };
    prefs.pinned.truncate(crate::constants::MAX_PREFS_PINNED);
    prefs.recents.truncate(crate::constants::MAX_PREFS_RECENTS);
    for item in prefs.pinned.iter_mut().chain(prefs.recents.iter_mut()) {
        item.id = item
            .id
            .chars()
            .take(crate::constants::MAX_SHORT_ID_LEN)
            .collect();
        item.label = item
            .label
            .chars()
            .take(crate::constants::MAX_SHORT_ID_LEN)
            .collect();
        item.href = if item.href.starts_with('/') {
            item.href
                .chars()
                .take(crate::constants::MAX_SCRUBBED_URL_LEN)
                .collect()
        } else {
            fallback_href.to_owned()
        };
        item.kind = item
            .kind
            .chars()
            .take(crate::constants::MAX_PREF_KIND_LEN)
            .collect();
    }
    prefs
}

fn user_prefs_key(tenant_id: &str, principal_slug: &str) -> String {
    if tenant_id == "production" {
        format!("portico:kernel:prefs:{principal_slug}")
    } else {
        format!("portico:t:{tenant_id}:prefs:{principal_slug}")
    }
}

/// Loads sanitized user preferences for `resolved` using dual Valkey + `PostgreSQL` read-through.
#[must_use]
pub(crate) fn load_user_preferences_for(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
) -> UserPreferencesDto {
    let key = user_prefs_key(&resolved.tenant_id, &resolved.principal_slug);
    let fallback_href = state.brand.home_path.as_str();
    state
        .users()
        .load_preferences_json(&key, &resolved.tenant_id, &resolved.principal_slug)
        .and_then(|raw| serde_json::from_str::<UserPreferencesDto>(&raw).ok())
        .map(|p| sanitize_preferences(p, fallback_href))
        .unwrap_or_default()
}

pub async fn api_user_preferences_get(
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
    let prefs = load_user_preferences_for(&state, &resolved);
    let report = state.backend_report();
    Json(serde_json::json!({
        "ok": true,
        "principal": resolved.principal_slug.as_str(),
        "tenant_id": resolved.tenant_id,
        "driver": format!("{}+{}", report.postgres.driver, report.valkey.driver),
        "preferences": prefs,
    }))
    .into_response()
}

pub async fn api_user_preferences_put(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
    Json(payload): Json<UserPreferencesDto>,
) -> Response {
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    let prefs = sanitize_preferences(payload, &state.brand.home_path);
    let key = user_prefs_key(&resolved.tenant_id, &resolved.principal_slug);
    let encoded = serde_json::to_string(&prefs).unwrap_or_else(|_| "{}".to_owned());
    if let Err(err) = state.users().save_preferences_json(
        &key,
        &resolved.tenant_id,
        &resolved.principal_slug,
        &encoded,
        state.effective_now_unix(),
    ) {
        return (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "ok": false, "error": err })),
        )
            .into_response();
    }
    let report = state.backend_report();
    Json(serde_json::json!({
        "ok": true,
        "principal": resolved.principal_slug.as_str(),
        "tenant_id": resolved.tenant_id,
        "driver": format!("{}+{}", report.postgres.driver, report.valkey.driver),
        "preferences": prefs,
    }))
    .into_response()
}

pub async fn api_entitlements(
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
    let revocations = state.revocation_store();
    let live_eval = state.live_evaluator();
    let allowed_widgets: Vec<String> = state
        .registry
        .widget_catalog_for_with(&live_eval, &resolved, &revocations)
        .into_iter()
        .map(|w| w.spec.id)
        .collect();
    let allowed_routes: Vec<String> = state
        .registry
        .side_nav_for_with(&live_eval, &resolved, &revocations)
        .into_iter()
        .flat_map(|g| g.items.into_iter().map(|i| i.path.as_str().to_owned()))
        .collect();
    let obo_revoked = state.is_principal_obo_revoked(&resolved);
    Json(serde_json::json!({
        "ok": true,
        "principal": resolved.principal_slug.as_str(),
        "tenant_id": resolved.tenant_id,
        "display_name": resolved.display_name.as_str(),
        "impersonator": resolved.impersonator.as_deref(),
        "read_only": resolved.read_only,
        "policy_generation": state.live_policy_generation(),
        "copilot_revoked": obo_revoked,
        "obo_revoked": obo_revoked,
        "allowed_widget_ids": allowed_widgets,
        "allowed_routes": allowed_routes,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// Edge-Scrubbed Widget RUM Telemetry (`/api/telemetry/rum`)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct RumEventInput {
    #[serde(default)]
    pub kind: String,
    #[serde(default, alias = "widgetId")]
    pub widget_id: Option<String>,
    #[serde(default, alias = "durationMs")]
    pub duration_ms: Option<f64>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub page: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RumBatchInput {
    #[serde(default)]
    pub events: Vec<RumEventInput>,
    #[serde(default)]
    pub page: Option<String>,
}

fn scrub_rum_page(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "/".to_owned();
    }
    let Some((path, qs)) = trimmed.split_once('?') else {
        return trimmed
        .chars()
        .take(crate::constants::MAX_SHORT_PATH_LEN)
        .collect();
    };
    let scrubbed_qs: Vec<String> = qs
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            if let Some((k, v)) = pair.split_once('=') {
                let lower = k.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "q" | "query"
                        | "actor"
                        | "principal"
                        | "email"
                        | "token"
                        | "secret"
                        | "password"
                        | "authorization"
                        | "key"
                        | "session"
                        | "user"
                        | "impersonator"
                ) {
                    format!("{k}=[REDACTED]")
                } else {
                    format!("{k}={v}")
                }
            } else {
                pair.to_owned()
            }
        })
        .collect();
    let joined = if scrubbed_qs.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{}", scrubbed_qs.join("&"))
    };
    joined
        .chars()
        .take(crate::constants::MAX_SCRUBBED_URL_LEN)
        .collect()
}

fn percentile_95(samples: &[f64]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let idx = (sorted.len() * 95).div_ceil(100);
    let clamped = idx.saturating_sub(1).min(sorted.len() - 1);
    sorted[clamped]
}

fn snapshot_rum_json(state: &PortalState) -> serde_json::Value {
    state.rum_store.read().map_or_else(
        |_| {
            serde_json::json!({
                "total_events": 0,
                "kinds": { "mount": 0, "error": 0, "long_task": 0, "interaction": 0 },
                "widgets": [],
                "recent": [],
            })
        },
        |g| {
            let widgets: Vec<serde_json::Value> = g
                .widgets
                .iter()
                .map(|(widget_id, st)| {
                    let mounts_f64 = f64::from(u32::try_from(st.mounts).unwrap_or(u32::MAX));
                    let avg_ms = if st.mounts > 0 {
                        st.mount_ms_sum / mounts_f64
                    } else {
                        0.0
                    };
                    let p95_ms = percentile_95(&st.mount_samples);
                    serde_json::json!({
                        "widget_id": widget_id,
                        "mounts": st.mounts,
                        "avg_mount_ms": (avg_ms * 10.0).round() / 10.0,
                        "p95_mount_ms": (p95_ms * 10.0).round() / 10.0,
                        "max_mount_ms": (st.mount_ms_max * 10.0).round() / 10.0,
                        "errors": st.errors,
                        "long_tasks": st.long_tasks,
                        "interactions": st.interactions,
                        "impressions": st.impressions,
                        "removals": st.removals,
                        "last_seen_unix": st.last_seen_unix,
                    })
                })
                .collect();
            serde_json::json!({
                "total_events": g.total_events,
                "kinds": {
                    "mount": g.kind_counts.get("mount").copied().unwrap_or(0),
                    "error": g.kind_counts.get("error").copied().unwrap_or(0),
                    "long_task": g.kind_counts.get("long_task").copied().unwrap_or(0),
                    "interaction": g.kind_counts.get("interaction").copied().unwrap_or(0),
                    "impression": g.kind_counts.get("impression").copied().unwrap_or(0),
                    "removal": g.kind_counts.get("removal").copied().unwrap_or(0),
                },
                "widgets": widgets,
                "recent": g
                    .recent
                    .iter()
                    .rev()
                    .take(crate::constants::RUM_SNAPSHOT_LIMIT)
                    .collect::<Vec<_>>(),
            })
        },
    )
}

pub async fn api_rum_post(
    State(state): State<PortalState>,
    body: axum::body::Bytes,
) -> Response {
    let parsed: RumBatchInput = match serde_json::from_slice(&body) {
        Ok(batch) => batch,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": format!("invalid RUM batch: {err}") })),
            )
                .into_response();
        }
    };
    let batch_page = parsed.page.as_deref().map(scrub_rum_page);
    let now = now_unix();
    let mut accepted = 0usize;
    let mut error_widgets: Vec<String> = Vec::new();
    if let Ok(mut guard) = state.rum_store.write() {
        for ev in parsed
            .events
            .into_iter()
            .take(crate::constants::RUM_BATCH_MAX_EVENTS)
        {
            let kind = match ev.kind.trim().to_ascii_lowercase().as_str() {
                "mount" => "mount",
                "error" => "error",
                "long_task" | "longtask" => "long_task",
                "impression" => "impression",
                "removal" => "removal",
                _ => "interaction",
            };
            let widget_id: String = ev
                .widget_id
                .unwrap_or_else(|| "shell".to_owned())
                .trim()
                .chars()
                .take(crate::constants::MAX_SHORT_ID_LEN)
                .collect();
            let widget_id = if widget_id.is_empty() {
                "shell".to_owned()
            } else {
                widget_id
            };
            let raw_dur = ev.duration_ms.unwrap_or(0.0);
            let duration_ms = if raw_dur.is_finite() && raw_dur >= 0.0 {
                raw_dur.min(crate::constants::RUM_MAX_DURATION_MS)
            } else {
                0.0
            };
            let page = ev
                .page
                .as_deref()
                .map(scrub_rum_page)
                .or_else(|| batch_page.clone())
                .unwrap_or_else(|| "/".to_owned());
            let code: String = ev
                .code
                .unwrap_or_default()
                .chars()
                .take(crate::constants::MAX_SHORT_ID_LEN)
                .collect();

            guard.total_events += 1;
            *guard.kind_counts.entry(kind.to_owned()).or_insert(0) += 1;
            let entry = guard.widgets.entry(widget_id.clone()).or_default();
            entry.last_seen_unix = now;
            match kind {
                "mount" => {
                    entry.mounts += 1;
                    entry.mount_ms_sum += duration_ms;
                    if duration_ms > entry.mount_ms_max {
                        entry.mount_ms_max = duration_ms;
                    }
                    entry.mount_samples.push(duration_ms);
                    if entry.mount_samples.len() > crate::constants::RUM_MOUNT_SAMPLES_CAP {
                        let drain =
                            entry.mount_samples.len() - crate::constants::RUM_MOUNT_SAMPLES_CAP;
                        entry.mount_samples.drain(..drain);
                    }
                }
                "error" => {
                    entry.errors += 1;
                    error_widgets.push(widget_id.clone());
                }
                "long_task" => entry.long_tasks += 1,
                "impression" => entry.impressions += 1,
                "removal" => entry.removals += 1,
                _ => entry.interactions += 1,
            }
            guard.recent.push(RumEventRecord {
                kind: kind.to_owned(),
                widget_id,
                duration_ms,
                code,
                page,
                ts_unix: now,
            });
            if guard.recent.len() > crate::constants::RUM_RECENT_CAP {
                let drain = guard.recent.len() - crate::constants::RUM_RECENT_CAP;
                guard.recent.drain(..drain);
            }
            accepted += 1;
        }
    }

    let mut auto_rollbacks: Vec<serde_json::Value> = Vec::new();
    if !error_widgets.is_empty()
        && let Ok(mut canary_guard) = state.canary_widgets.write()
    {
        for wid in error_widgets {
            if let Some(entry) = canary_guard.get_mut(&wid)
                && entry.active_ring == "canary"
            {
                entry.canary_errors += 1;
                entry.updated_at_unix = now;
                if entry.canary_errors >= entry.auto_rollback_threshold {
                    let from_ver = entry.canary_version.clone();
                    let to_ver = entry.stable_version.clone();
                    let err_count = entry.canary_errors;
                    let reason = format!(
                        "Automated RUM error-spike rollback: widget '{}' hit {} errors (threshold {}) on {}",
                        entry.widget_id, err_count, entry.auto_rollback_threshold, from_ver
                    );
                    "stable".clone_into(&mut entry.active_ring);
                    entry.canary_percent = 0;
                    entry.rollback_count += 1;
                    entry.last_rollback_reason = Some(reason.clone());
                    let system_actor = portico_core::Principal::Human(
                        portico_core::UserId::parse("canary-watchdog").expect("valid system user"),
                    );
                    let act = ActionName::parse("Action::CanaryAutoRollback")
                        .expect("constant valid action");
                    let rec = state.audit.record_for_principal(
                        &system_actor,
                        act,
                        format!("widget:{}", entry.widget_id),
                        AuditDecision::Allow,
                        vec!["portico.canary.auto_rollback".to_owned()],
                        reason.clone(),
                    );
                    state.broadcast_sse(PortalSseEvent::CanaryRolledBack {
                        widget_id: entry.widget_id.clone(),
                        from_version: from_ver.clone(),
                        to_version: to_ver.clone(),
                        error_count: err_count,
                        reason: reason.clone(),
                    });
                    state.broadcast_sse(PortalSseEvent::AuditUpdated {
                        audit_count: state.audit.len(),
                        latest_sequence: rec.sequence,
                        message: format!(
                            "Canary auto-rollback: {} ({from_ver} -> {to_ver})",
                            entry.widget_id
                        ),
                    });
                    auto_rollbacks.push(serde_json::json!({
                        "widget_id": entry.widget_id,
                        "from_version": from_ver,
                        "to_version": to_ver,
                        "error_count": err_count,
                        "reason": reason,
                    }));
                }
            }
        }
    }

    if !auto_rollbacks.is_empty() {
        state.broadcast_canary_patch();
    }

    Json(serde_json::json!({
        "ok": true,
        "accepted": accepted,
        "auto_rollbacks": auto_rollbacks,
        "rum": snapshot_rum_json(&state),
    }))
    .into_response()
}

pub async fn api_rum_get(State(state): State<PortalState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "ok": true,
        "rum": snapshot_rum_json(&state),
    }))
}

// ---------------------------------------------------------------------------
// Read-Only Admin "View As" Impersonation (`/api/auth/impersonate`)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct ImpersonateRequest {
    pub target: String,
    pub ttl_secs: Option<u64>,
}

pub async fn api_auth_impersonate_start(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
    Json(req): Json<ImpersonateRequest>,
) -> Response {
    let caller = match state.resolve_request_principal(&headers, q.principal.as_deref()) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    if !caller.is_governor() {
        let act = ActionName::parse("Action::StartImpersonation").expect("constant action");
        state.audit.record_for_principal(
            &caller.principal,
            act,
            format!("impersonate:{}", req.target.trim()),
            AuditDecision::Deny,
            Vec::new(),
            "ERR_IMPERSONATION_FORBIDDEN: only an authentic Data Governor may start read-only View As impersonation",
        );
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_IMPERSONATION_FORBIDDEN",
                "reason": "Only a Data Governor outside an active impersonation session may start read-only View As mode.",
            })),
        )
            .into_response();
    }

    let target_trim = req.target.trim();
    let specs = state.dev_principals();
    let Some(target_spec) = specs
        .into_iter()
        .find(|spec| spec.slug.eq_ignore_ascii_case(target_trim))
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_INVALID_IMPERSONATION_TARGET",
                "reason": format!("Unknown target principal '{}'", req.target),
            })),
        )
            .into_response();
    };
    if !target_spec.impersonatable
        || target_spec.resolved.is_governor()
        || target_spec
            .slug
            .eq_ignore_ascii_case(&caller.principal_slug)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_INVALID_IMPERSONATION_TARGET",
                "reason": "Cannot impersonate self or another Data Governor; choose an impersonatable principal.",
            })),
        )
            .into_response();
    }

    let target_resolved = target_spec.resolved;
    let now = now_unix();
    let ttl = req
        .ttl_secs
        .unwrap_or(crate::constants::DEFAULT_IMPERSONATION_TTL_SECS)
        .clamp(
            crate::constants::MIN_SESSION_TTL_SECS,
            crate::constants::MAX_IMPERSONATION_TTL_SECS,
        );
    let imp_claims = build_claims_for_resolved(&target_resolved, now, ttl)
        .with_read_only_impersonation(&caller.principal_slug);
    let restore_claims =
        build_claims_for_resolved(&caller, now, crate::constants::DEFAULT_SESSION_TTL_SECS);

    let verifier = state.jwt_verifier();
    let (alg_label, imp_token) = match verifier.mint_eddsa(&imp_claims) {
        Ok(tok) => ("EdDSA", tok),
        Err(_) => ("HS256", verifier.mint_hs256(&imp_claims)),
    };
    let restore_token = verifier
        .mint_eddsa(&restore_claims)
        .unwrap_or_else(|_| verifier.mint_hs256(&restore_claims));

    let act = ActionName::parse("Action::StartImpersonation").expect("constant action");
    let rec = state.audit.record_for_principal(
        &caller.principal,
        act,
        format!("impersonate:{}", target_resolved.principal_slug),
        AuditDecision::Allow,
        vec!["portico.impersonation.governor_read_only".to_owned()],
        format!(
            "Governor {} started read-only View As session for {} (ttl={}s)",
            caller.principal_slug, target_resolved.principal_slug, ttl
        ),
    );
    state.broadcast_sse(PortalSseEvent::AuditUpdated {
        audit_count: state.audit.len(),
        latest_sequence: rec.sequence,
        message: format!(
            "Governor {} viewing as {} (READ-ONLY)",
            caller.principal_slug, target_resolved.principal_slug
        ),
    });

    let session_cookie = format!(
        "portico_session={imp_token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={ttl}"
    );
    let restore_cookie = format!(
        "portico_impersonator_restore={restore_token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={}",
        crate::constants::DEFAULT_SESSION_TTL_SECS
    );

    let mut res = Json(serde_json::json!({
        "ok": true,
        "impersonating": true,
        "read_only": true,
        "impersonator": caller.principal_slug.as_str(),
        "viewing_as": target_resolved.principal_slug.as_str(),
        "viewing_as_name": target_resolved.display_name.as_str(),
        "alg": alg_label,
        "expires_in": ttl,
    }))
    .into_response();
    if let Ok(val) = axum::http::HeaderValue::from_str(&session_cookie) {
        res.headers_mut().append(header::SET_COOKIE, val);
    }
    if let Ok(val) = axum::http::HeaderValue::from_str(&restore_cookie) {
        res.headers_mut().append(header::SET_COOKIE, val);
    }
    res
}

pub async fn api_auth_impersonate_stop(
    State(state): State<PortalState>,
    headers: HeaderMap,
) -> Response {
    let active = state.resolve_request_principal(&headers, None).ok();
    let mut restored_principal: Option<String> = None;
    let restore_token = extract_cookie(&headers, "portico_impersonator_restore").and_then(|tok| {
        state
            .verify_jwt_token(&tok)
            .ok()
            .filter(|c| c.impersonator.is_none())
            .map(|c| {
                restored_principal = Some(c.sub);
                tok
            })
    });

    if let Some(ref cur) = active
        && let Some(ref imp) = cur.impersonator
    {
        let act = ActionName::parse("Action::EndImpersonation").expect("constant action");
        let rec = state.audit.record_for_principal(
            &cur.principal,
            act,
            format!("impersonate:{}", cur.principal_slug),
            AuditDecision::Allow,
            vec!["portico.impersonation.governor_read_only".to_owned()],
            format!(
                "Governor {imp} exited read-only View As session for {}",
                cur.principal_slug
            ),
        );
        state.broadcast_sse(PortalSseEvent::AuditUpdated {
            audit_count: state.audit.len(),
            latest_sequence: rec.sequence,
            message: format!("Governor {imp} exited View As ({})", cur.principal_slug),
        });
        if restored_principal.is_none() {
            restored_principal = Some(imp.clone());
        }
    }

    let fallback_gov = state
        .dev_principals()
        .into_iter()
        .find(|s| s.resolved.is_governor())
        .map_or_else(|| "governor".to_owned(), |s| s.slug);

    let mut res = Json(serde_json::json!({
        "ok": true,
        "impersonating": false,
        "restored_principal": restored_principal.as_deref().unwrap_or(&fallback_gov),
    }))
    .into_response();

    let next_session = if let Some(tok) = restore_token {
        format!(
            "portico_session={tok}; HttpOnly; SameSite=Lax; Path=/; Max-Age={}",
            crate::constants::DEFAULT_SESSION_TTL_SECS
        )
    } else {
        "portico_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0".to_owned()
    };
    if let Ok(val) = axum::http::HeaderValue::from_str(&next_session) {
        res.headers_mut().append(header::SET_COOKIE, val);
    }
    if let Ok(val) = axum::http::HeaderValue::from_str(
        "portico_impersonator_restore=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0",
    ) {
        res.headers_mut().append(header::SET_COOKIE, val);
    }
    res
}

/// Central BFF fail-closed read-only guard invoked by middleware on mutating HTTP methods.
pub fn check_impersonation_read_only_guard(
    state: &PortalState,
    headers: &HeaderMap,
    method: &axum::http::Method,
    path: &str,
) -> Option<Response> {
    if matches!(
        *method,
        axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
    ) {
        return None;
    }
    if matches!(
        path,
        "/api/auth/impersonate"
            | "/api/auth/session"
            | "/api/telemetry/rum"
            | "/api/telemetry/slot-health"
            | "/api/policies/simulate"
            | "/api/policies/simulate-draft"
    ) {
        return None;
    }
    let resolved = state.resolve_request_principal(headers, None).ok()?;
    if !resolved.read_only {
        return None;
    }
    let imp = resolved
        .impersonator
        .clone()
        .unwrap_or_else(|| "governor".to_owned());
    let reason = format!(
        "ERR_IMPERSONATION_READ_ONLY: blocked {method} {path} while Governor '{imp}' is viewing as '{}' (READ-ONLY)",
        resolved.principal_slug
    );
    let act = ActionName::parse("Action::MutateWhileImpersonating").expect("constant action");
    let rec = state.audit.record_for_principal(
        &resolved.principal,
        act,
        format!("{method} {path}"),
        AuditDecision::Deny,
        vec!["portico.impersonation.read_only_guard".to_owned()],
        reason.clone(),
    );
    state.broadcast_sse(PortalSseEvent::AuditUpdated {
        audit_count: state.audit.len(),
        latest_sequence: rec.sequence,
        message: format!(
            "Blocked write during View As ({imp} → {})",
            resolved.principal_slug
        ),
    });
    Some(
        (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error": "ERR_IMPERSONATION_READ_ONLY",
                "error_code": "ERR_IMPERSONATION_READ_ONLY",
                "impersonator": imp,
                "viewing_as": resolved.principal_slug.as_str(),
                "reason": reason,
            })),
        )
            .into_response(),
    )
}

// ---------------------------------------------------------------------------
// Unified Notification Center Inbox (`GET /api/notifications`)
// ---------------------------------------------------------------------------

/// `GET /favicon.ico` — Serves a lightweight, brand-neutral inline SVG favicon so browsers
/// never emit spurious `404` spans in OTLP telemetry.
#[allow(clippy::unused_async)]
pub async fn serve_favicon_ico() -> Response {
    const FAVICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#00294b"/><path d="M8 10h6.5c4.2 0 7.5 2.5 7.5 6s-3.3 6-7.5 6H8V10zm4 3.2v5.6h2.4c2 0 3.4-1.1 3.4-2.8s-1.4-2.8-3.4-2.8H12z" fill="#38bdf8"/></svg>"##;
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                axum::http::HeaderValue::from_static("image/svg+xml"),
            ),
            (
                header::CACHE_CONTROL,
                axum::http::HeaderValue::from_static("public, max-age=86400"),
            ),
        ],
        FAVICON_SVG,
    )
        .into_response()
}

#[derive(Debug, Deserialize, Default)]
pub struct NotifFragmentQuery {
    pub principal: Option<String>,
    pub tenant: Option<String>,
    pub category: Option<String>,
    pub read_ids: Option<String>,
}

pub(crate) fn notification_count_for_principal(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
) -> usize {
    collect_notifications_for_principal(state, resolved).len()
}

pub(crate) fn collect_notifications_for_principal(
    state: &PortalState,
    resolved: &ResolvedPrincipal,
) -> Vec<serde_json::Value> {
    let mut items = state.extension.domain_notifications(state, resolved);
    let now = now_unix();

    // Effective roles for task filtering & pushed notification role targeting
    let eff_roles: Vec<RoleName> = RoleRegistry::default_portico()
        .effective_roles(&resolved.subject_roles)
        .into_iter()
        .collect();
    let caller_role_names: Vec<String> = eff_roles
        .iter()
        .map(|role| role.as_str().to_owned())
        .collect();

    // Live pushed notifications persisted in Valkey for this tenant (role + user targeted)
    let pushed_items = state
        .list_pushed_notifications_for_principal(resolved, &caller_role_names)
        .into_iter()
        .map(|notif| {
            let trimmed_link = notif.link.trim();
            let route = if trimmed_link.is_empty() {
                state.brand.home_path.as_str()
            } else {
                trimmed_link
            };
            serde_json::json!({
                "id": notif.id,
                "category": notif.category,
                "severity": notif.severity,
                "title": notif.title,
                "body": notif.message,
                "route": route,
                "ts_unix": notif.created_at_unix,
                "actionable": !resolved.read_only && !trimmed_link.is_empty(),
            })
        });
    items.extend(pushed_items);

    // Open Workflow Engine tasks assigned to the caller (sorted newest-first before capping so
    // newly triggered workflow tasks are never truncated behind older backlog items).
    if let Ok(mut tasks) = state.workflow_store().list_tasks_for_principal(
        &resolved.tenant_id,
        resolved.principal.actor_id(),
        &eff_roles,
        &resolved.scope,
        false,
    ) {
        tasks.sort_by_key(|b| std::cmp::Reverse(b.task.created_at_unix));
        for tv in tasks
            .into_iter()
            .take(crate::constants::MAX_NOTIF_CATEGORY_ITEMS * 2)
        {
            let escalated = tv.task.escalation_tier > 0
                || tv.task.status == portico_core::TaskStatus::Escalated;
            items.push(serde_json::json!({
                "id": format!("wf-task-{}", tv.task.task_id),
                "category": "approvals",
                "severity": if escalated { "danger" } else { "warning" },
                "title": format!("{} · {}", tv.def_title, tv.task.title),
                "body": format!(
                    "Workflow {} · status={} · scope={}",
                    tv.task.instance_id,
                    tv.task.status.as_str(),
                    tv.domain_scope.label()
                ),
                "route": format!("/workflows/{}", tv.task.instance_id),
                "ts_unix": tv.task.created_at_unix,
                "actionable": !resolved.read_only,
            }));
        }
    }

    // Pending Cedar SoD Policy Proposals (visible to Governors / Owners)
    if resolved.is_owner_or_governor()
        && let Ok(lp) = state.live_policies.read()
    {
        for prop in lp
        .proposals
        .iter()
        .rev()
        .take(crate::constants::MAX_NOTIF_CATEGORY_ITEMS)
    {
            if prop.status == "pending" {
                let needs_other = prop.proposer != resolved.principal_slug;
                items.push(serde_json::json!({
                    "id": format!("prop-{}", prop.id),
                    "category": "policy_sod",
                    "severity": if needs_other { "warning" } else { "info" },
                    "title": format!("Cedar SoD Proposal {} ({})", prop.id, prop.slice_id),
                    "body": format!("Proposed by {} · {} ({} rules)", prop.proposer_display, prop.summary, prop.policy_count),
                    "route": "/policies",
                    "ts_unix": prop.created_at_unix,
                    "actionable": needs_other && resolved.is_governor(),
                }));
            }
        }
    }

    // Active Portlet Resilience Alerts (Failed / Degraded slots)
    if let Ok(sh) = state.slot_health.read() {
        for slot in sh.slots.values() {
            if slot.state == "failed" || slot.state == "degraded" {
                items.push(serde_json::json!({
                    "id": format!("slot-{}-{}", slot.tile_id, slot.state),
                    "category": "resilience",
                    "severity": if slot.state == "failed" { "danger" } else { "warning" },
                    "title": format!("Slot {} {}", slot.tile_id, slot.state.to_uppercase()),
                    "body": format!("[{}] {}", slot.code, slot.message),
                    "route": "/ops",
                    "ts_unix": slot.updated_at_unix,
                    "actionable": true,
                }));
            }
        }
    }

    // OBO Revocation Alert
    if let Some(del_id) = state.extension.default_obo_delegation_id()
        && state.is_delegation_revoked(del_id)
    {
        items.push(serde_json::json!({
            "id": format!("obo-revoked-{del_id}"),
            "category": "resilience",
            "severity": "danger",
            "title": "AI Agent OBO Delegation Revoked",
            "body": format!("Delegation {del_id} is currently revoked across portal & streams."),
            "route": "/agents",
            "ts_unix": now,
            "actionable": true,
        }));
    }

    // Deduplicate by `id` (retaining first occurrence) and sort newest first by `ts_unix`.
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut deduped: Vec<serde_json::Value> = items
        .into_iter()
        .filter(|item| {
            item.get("id")
                .and_then(serde_json::Value::as_str)
                .is_none_or(|id| seen_ids.insert(id.to_owned()))
        })
        .collect();
    deduped.sort_by(|a, b| {
        let a_ts = a
            .get("ts_unix")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let b_ts = b
            .get("ts_unix")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        b_ts.cmp(&a_ts)
    });

    deduped
}

pub async fn api_notifications(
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
    let deduped = collect_notifications_for_principal(&state, &resolved);
    let open_workflow_tasks = state.open_workflow_task_count_for(&resolved);
    Json(serde_json::json!({
        "ok": true,
        "principal": resolved.principal_slug.as_str(),
        "count": deduped.len(),
        "open_workflow_tasks": open_workflow_tasks,
        "notifications": deduped,
    }))
    .into_response()
}

/// `GET /api/notifications/fragments/list` — Pure-Roc `Html` DSL morphing fragment for the
/// Unified Notification Center popover (`#portico-notif-list`).
#[allow(clippy::unused_async)]
pub async fn api_notifications_list_fragment(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<NotifFragmentQuery>,
) -> Response {
    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );
    let active_cat = q
        .category
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("all");
    let read_set: BTreeSet<&str> = q
        .read_ids
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let default_route = if state.brand.home_path.is_empty() {
        "/"
    } else {
        state.brand.home_path.as_str()
    };
    let p_slug = resolved.principal_slug.as_str();
    let all = collect_notifications_for_principal(&state, &resolved);
    let roc_items: Vec<crate::generated::governance_views::NotifPopoverItem> = all
        .iter()
        .filter(|it| {
            active_cat == "all"
                || it
                    .get("category")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|c| c == active_cat)
        })
        .map(|it| {
            let id = it
                .get("id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned();
            let category = it
                .get("category")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("info")
                .to_owned();
            let severity = it
                .get("severity")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("info");
            let severity_pill = match severity {
                "danger" | "critical" => "pill-danger",
                "warning" => "pill-warning",
                "success" => "pill-success",
                _ => "pill-primary",
            };
            let route = it
                .get("route")
                .and_then(serde_json::Value::as_str)
                .filter(|r| !r.is_empty())
                .unwrap_or(default_route);
            let sep = if route.contains('?') { "&" } else { "?" };
            let href = if p_slug.is_empty() {
                route.to_owned()
            } else {
                format!("{route}{sep}principal={p_slug}")
            };
            let unread = !read_set.contains(id.as_str());
            crate::generated::governance_views::NotifPopoverItem {
                id,
                category,
                severity_pill: severity_pill.to_owned(),
                title: it
                    .get("title")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                body: it
                    .get("body")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                href,
                unread,
            }
        })
        .collect();
    let html = crate::generated::governance_views::render_notif_popover_list_html(roc_items);
    crate::roc_html::FragmentHtml::new(html)
        .with_swap("morph")
        .with_target("#portico-notif-list")
        .into_response()
}

// ---------------------------------------------------------------------------
// Enterprise Hardening: CSRF Guard, SRI, Audit Verify, PKCE, Step-Up, Canary, Presence, OTLP
// ---------------------------------------------------------------------------

/// Rejects cross-site mutating requests (`POST`/`PUT`/`PATCH`/`DELETE`) when
/// `Sec-Fetch-Site: cross-site` is sent OR when an `Origin` header is present
/// whose host does not match the request `Host` header.
pub fn check_csrf_origin_guard(
    state: &PortalState,
    headers: &HeaderMap,
    method: &axum::http::Method,
    path: &str,
) -> Option<Response> {
    if matches!(
        *method,
        axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
    ) {
        return None;
    }

    let sec_fetch_site = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut violation: Option<String> = None;
    if let Some(sfs) = sec_fetch_site
        && sfs.eq_ignore_ascii_case("cross-site")
    {
        violation = Some(format!("Sec-Fetch-Site={sfs} rejected on {method} {path}"));
    } else if let Some(orig) = origin
        && !orig.eq_ignore_ascii_case("null")
    {
        let origin_host = orig
            .strip_prefix("https://")
            .or_else(|| orig.strip_prefix("http://"))
            .map(|rest| rest.split('/').next().unwrap_or(rest));
        if let (Some(oh), Some(req_host)) = (origin_host, host) {
            if !oh.eq_ignore_ascii_case(req_host) {
                violation = Some(format!(
                    "Origin '{orig}' does not match Host '{req_host}' on {method} {path}"
                ));
            }
        } else if origin_host.is_none() {
            violation = Some(format!("Malformed Origin header '{orig}' on {method} {path}"));
        }
    }

    let reason = violation?;
    let actor = portico_core::Principal::Human(
        portico_core::UserId::parse("csrf-guard").expect("constant system user"),
    );
    let act = ActionName::parse("Action::CsrfCheck").expect("constant action");
    let rec = state.audit.record_for_principal(
        &actor,
        act,
        format!("http:{method}:{path}"),
        AuditDecision::Deny,
        vec!["portico.security.csrf_origin_guard".to_owned()],
        format!("ERR_CSRF_ORIGIN_MISMATCH: {reason}"),
    );
    state.broadcast_sse(PortalSseEvent::AuditUpdated {
        audit_count: state.audit.len(),
        latest_sequence: rec.sequence,
        message: format!("CSRF guard blocked {method} {path}"),
    });
    Some(
        (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_CSRF_ORIGIN_MISMATCH",
                "reason": reason,
            })),
        )
            .into_response(),
    )
}

/// Returns SHA-256 Subresource Integrity (SRI) digests for embedded framework JS and app JS bundles (`GET /api/assets/sri`).
pub async fn api_assets_sri(State(state): State<PortalState>) -> Json<serde_json::Value> {
    let assets = compute_sri_assets(state.static_dir());
    Json(serde_json::json!({
        "ok": true,
        "algorithm": "sha256",
        "count": assets.len(),
        "assets": assets,
    }))
}

/// Verifies the cryptographic SHA-256 hash chain over the `AuditLedger` (`GET /api/audit/verify`).
pub async fn api_audit_verify(State(state): State<PortalState>) -> Json<serde_json::Value> {
    let report = state.audit.verify_chain();
    Json(serde_json::json!({
        "ok": true,
        "valid": report.valid,
        "checked_records": report.checked_records,
        "head_hash": report.head_hash,
        "first_broken_sequence": report.first_broken_sequence,
        "algorithm": "SHA-256",
    }))
}

#[derive(Debug, Deserialize, Default)]
pub struct PkceLoginQuery {
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub principal: Option<String>,
    pub tenant: Option<String>,
    pub redirect_uri: Option<String>,
    pub state: Option<String>,
}

pub async fn api_auth_pkce_login(
    State(state): State<PortalState>,
    Query(q): Query<PkceLoginQuery>,
) -> Response {
    let challenge = q.code_challenge.as_deref().unwrap_or("").trim();
    let method = q.code_challenge_method.as_deref().unwrap_or("S256").trim();
    if challenge.len() < crate::constants::MIN_PKCE_CHALLENGE_LEN
        || !method.eq_ignore_ascii_case("S256")
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_PKCE_CHALLENGE_REQUIRED",
                "reason": "Provide code_challenge (base64url SHA-256) and code_challenge_method=S256.",
            })),
        )
            .into_response();
    }
    let auth_code = format!("portico_code_{}", TraceContext::generate().trace_id());
    let principal = state
        .resolve_dev_principal(q.principal.as_deref())
        .principal_slug;
    let tenant_id = normalize_tenant_id(q.tenant.as_deref());
    let redirect_uri = q
        .redirect_uri
        .as_deref()
        .filter(|u| u.starts_with('/'))
        .unwrap_or(&state.brand.home_path)
        .to_owned();
    let now = now_unix();
    if let Ok(mut guard) = state.pkce_challenges.write() {
        guard.retain(|_, v| v.expires_at_unix > now);
        guard.insert(
            auth_code.clone(),
            PkceChallengeRecord {
                code_challenge: challenge.to_owned(),
                principal: principal.clone(),
                tenant_id: tenant_id.clone(),
                redirect_uri: redirect_uri.clone(),
                expires_at_unix: now + 300,
            },
        );
    }
    Json(serde_json::json!({
        "ok": true,
        "authorization_code": auth_code,
        "code_challenge_method": "S256",
        "principal": principal,
        "tenant_id": tenant_id,
        "redirect_uri": redirect_uri,
        "state": q.state,
        "expires_in": 300,
    }))
    .into_response()
}

#[derive(Debug, Deserialize, Default)]
pub struct PkceCallbackQuery {
    pub code: Option<String>,
    pub code_verifier: Option<String>,
}

pub async fn api_auth_pkce_callback(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PkceCallbackQuery>,
) -> Response {
    let code = q.code.as_deref().unwrap_or("").trim();
    let verifier = q.code_verifier.as_deref().unwrap_or("").trim();
    let record = state
        .pkce_challenges
        .write()
        .ok()
        .and_then(|mut g| g.remove(code));
    let Some(rec) = record else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_PKCE_INVALID_CODE",
                "reason": "Authorization code is unknown or expired.",
            })),
        )
            .into_response();
    };
    if rec.expires_at_unix < now_unix() || !verify_pkce_s256(verifier, &rec.code_challenge) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_PKCE_VERIFICATION_FAILED",
                "reason": "PKCE S256 code_verifier did not match code_challenge.",
            })),
        )
            .into_response();
    }
    mint_pkce_session_response(
        &state,
        &headers,
        &rec.principal,
        &rec.tenant_id,
        Some(&rec.redirect_uri),
        crate::constants::DEFAULT_SESSION_TTL_SECS,
    )
}

#[derive(Debug, Deserialize)]
pub struct PkceDemoExchangeRequest {
    pub code_verifier: String,
    pub code_challenge: String,
    #[serde(default)]
    pub principal: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

pub async fn api_auth_pkce_demo_exchange(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Json(req): Json<PkceDemoExchangeRequest>,
) -> Response {
    if !verify_pkce_s256(req.code_verifier.trim(), req.code_challenge.trim()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_PKCE_VERIFICATION_FAILED",
                "reason": "RFC 7636 PKCE S256 verification failed: SHA256(code_verifier) != code_challenge.",
            })),
        )
            .into_response();
    }
    let principal = state
        .resolve_dev_principal(req.principal.as_deref())
        .principal_slug;
    let tenant_id = normalize_tenant_id(req.tenant_id.as_deref());
    let ttl = req
        .ttl_secs
        .unwrap_or(crate::constants::DEFAULT_SESSION_TTL_SECS)
        .clamp(
            crate::constants::MIN_SESSION_TTL_SECS,
            crate::constants::MAX_SESSION_TTL_SECS,
        );
    mint_pkce_session_response(&state, &headers, &principal, &tenant_id, None, ttl)
}

fn mint_pkce_session_response(
    state: &PortalState,
    headers: &HeaderMap,
    principal: &str,
    tenant_id: &str,
    redirect_uri: Option<&str>,
    ttl: u64,
) -> Response {
    let mut resolved = state.resolve_dev_principal(Some(principal));
    resolved.tenant_id = normalize_tenant_id(Some(tenant_id));
    let now = now_unix();
    let claims = build_claims_for_resolved(&resolved, now, ttl);
    let verifier = state.jwt_verifier();
    let (alg_label, token) = match verifier.mint_eddsa(&claims) {
        Ok(tok) => ("EdDSA", tok),
        Err(_) => ("HS256", verifier.mint_hs256(&claims)),
    };
    let act = ActionName::parse("Action::OidcPkceLogin").expect("constant action");
    let rec = state.audit.record_for_principal(
        &resolved.principal,
        act,
        format!("tenant:{}:session", resolved.tenant_id),
        AuditDecision::Allow,
        vec!["portico.auth.oidc_pkce_s256".to_owned()],
        format!(
            "OIDC PKCE S256 session minted ({alg_label}) for {} in tenant '{}'",
            resolved.principal_slug, resolved.tenant_id
        ),
    );
    state.broadcast_sse(PortalSseEvent::AuditUpdated {
        audit_count: state.audit.len(),
        latest_sequence: rec.sequence,
        message: format!("PKCE S256 login: {}", resolved.principal_slug),
    });
    let secure = is_https_request(headers);
    let cookie = format_session_cookie("portico_session", &token, ttl, secure);
    let mut res = Json(serde_json::json!({
        "ok": true,
        "pkce_verified": true,
        "method": "S256",
        "principal": resolved.principal_slug.as_str(),
        "tenant_id": resolved.tenant_id,
        "redirect_uri": redirect_uri.unwrap_or(&state.brand.home_path),
        "alg": alg_label,
        "http_only": true,
        "secure": secure,
        "expires_in": ttl,
        "expires_at": now + ttl,
    }))
    .into_response();
    if let Ok(hv) = axum::http::HeaderValue::from_str(&cookie) {
        res.headers_mut().insert(header::SET_COOKIE, hv);
    }
    res
}

#[derive(Debug, Deserialize, Default)]
pub struct StepUpRequest {
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub factor: Option<String>,
}

pub async fn api_auth_step_up(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
    Json(req): Json<StepUpRequest>,
) -> Response {
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    let now = now_unix();
    let ttl_secs = crate::constants::STEP_UP_TTL_SECS;
    let expires_at = now + ttl_secs;
    let factor = req
        .factor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("webauthn-passkey")
        .chars()
        .take(crate::constants::MAX_STEP_UP_ACTION_LEN)
        .collect::<String>();
    let reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("High-risk governance confirmation")
        .chars()
        .take(crate::constants::MAX_STEP_UP_REASON_LEN)
        .collect::<String>();
    if let Ok(mut guard) = state.step_up_grants.write() {
        guard.insert(resolved.principal_slug.clone(), expires_at);
    }
    let act = ActionName::parse("Action::StepUpElevate").expect("constant action");
    let rec = state.audit.record_for_principal(
        &resolved.principal,
        act,
        format!("tenant:{}:step_up", resolved.tenant_id),
        AuditDecision::Allow,
        vec!["portico.auth.step_up_mfa".to_owned()],
        format!("Step-up elevation ({factor}) granted for {ttl_secs}s: {reason}"),
    );
    state.broadcast_sse(PortalSseEvent::AuditUpdated {
        audit_count: state.audit.len(),
        latest_sequence: rec.sequence,
        message: format!("Step-up elevated: {} ({factor})", resolved.principal_slug),
    });
    Json(serde_json::json!({
        "ok": true,
        "elevated": true,
        "principal": resolved.principal_slug.as_str(),
        "tenant_id": resolved.tenant_id,
        "factor": factor,
        "ttl_secs": ttl_secs,
        "expires_at": expires_at,
        "audit_sequence": rec.sequence,
    }))
    .into_response()
}

pub async fn api_registry_widgets_get(State(state): State<PortalState>) -> Json<serde_json::Value> {
    let widgets: Vec<CanaryWidgetEntry> = state
        .canary_widgets
        .read()
        .map(|g| g.values().cloned().collect())
        .unwrap_or_default();
    let canary_active = widgets.iter().filter(|w| w.active_ring == "canary").count();
    Json(serde_json::json!({
        "ok": true,
        "total": widgets.len(),
        "canary_active": canary_active,
        "widgets": widgets,
    }))
}

#[derive(Debug, Deserialize)]
pub struct CanaryUpdateRequest {
    pub widget_id: String,
    pub ring: String,
    #[serde(default)]
    pub canary_percent: Option<u8>,
    #[serde(default)]
    pub canary_version: Option<String>,
    #[serde(default)]
    pub auto_rollback_threshold: Option<u64>,
}

pub async fn api_registry_canary_post(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
    Json(req): Json<CanaryUpdateRequest>,
) -> Response {
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    if !resolved.is_governor() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_CANARY_GOVERNOR_REQUIRED",
                "reason": "Only a Data Governor may promote or roll back widget canary rings.",
            })),
        )
            .into_response();
    }
    let ring = match req.ring.trim().to_ascii_lowercase().as_str() {
        "canary" => "canary",
        "stable" => "stable",
        other => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error_code": "ERR_INVALID_RING",
                    "reason": format!("Unsupported ring '{other}'; expected 'stable' or 'canary'."),
                })),
            )
                .into_response();
        }
    };
    let now = now_unix();
    let updated = if let Ok(mut guard) = state.canary_widgets.write() {
        if let Some(entry) = guard.get_mut(req.widget_id.trim()) {
            ring.clone_into(&mut entry.active_ring);
            entry.canary_percent = if ring == "canary" {
                req.canary_percent
                    .unwrap_or(crate::constants::DEFAULT_CANARY_PERCENT)
                    .clamp(
                        crate::constants::MIN_CANARY_PERCENT,
                        crate::constants::MAX_CANARY_PERCENT,
                    )
            } else {
                0
            };
            if let Some(ver) = req
                .canary_version
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                entry.canary_version = ver
                    .chars()
                    .take(crate::constants::MAX_VERSION_OR_SESSION_LEN)
                    .collect();
            }
            if let Some(th) = req.auto_rollback_threshold {
                entry.auto_rollback_threshold = th.clamp(
                    crate::constants::MIN_AUTO_ROLLBACK_THRESHOLD,
                    crate::constants::MAX_AUTO_ROLLBACK_THRESHOLD,
                );
            }
            entry.canary_errors = 0;
            entry.updated_at_unix = now;
            Some(entry.clone())
        } else {
            None
        }
    } else {
        None
    };

    let Some(entry) = updated else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_WIDGET_NOT_FOUND",
                "reason": format!("Unknown widget_id '{}'", req.widget_id),
            })),
        )
            .into_response();
    };
    let act_name = if ring == "canary" {
        "Action::CanaryPromote"
    } else {
        "Action::CanaryRollback"
    };
    let act = ActionName::parse(act_name).expect("constant valid action");
    let rec = state.audit.record_for_principal(
        &resolved.principal,
        act,
        format!("widget:{}", entry.widget_id),
        AuditDecision::Allow,
        vec!["portico.canary.governor_ring_control".to_owned()],
        format!(
            "Governor {} set widget '{}' ring to '{}' ({}%)",
            resolved.principal_slug, entry.widget_id, entry.active_ring, entry.canary_percent
        ),
    );
    state.broadcast_canary_patch();
    state.broadcast_sse(PortalSseEvent::CanaryUpdated {
        widget_id: entry.widget_id.clone(),
        active_ring: entry.active_ring.clone(),
        canary_percent: entry.canary_percent,
        message: format!(
            "Widget {} -> {} ring ({}%)",
            entry.widget_id, entry.active_ring, entry.canary_percent
        ),
    });
    state.broadcast_sse(PortalSseEvent::AuditUpdated {
        audit_count: state.audit.len(),
        latest_sequence: rec.sequence,
        message: format!("Widget {} -> {} ring", entry.widget_id, entry.active_ring),
    });
    Json(serde_json::json!({
        "ok": true,
        "widget": entry,
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct PresenceHeartbeatRequest {
    pub screen: String,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct PresenceQuery {
    pub screen: Option<String>,
    pub tenant: Option<String>,
    pub principal: Option<String>,
}

pub async fn api_presence_heartbeat(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
    Json(req): Json<PresenceHeartbeatRequest>,
) -> Response {
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    let screen: String = req
        .screen
        .trim()
        .chars()
        .take(crate::constants::MAX_SHORT_ID_LEN)
        .collect();
    let screen = if screen.is_empty() {
        state.brand.home_path.clone()
    } else {
        screen
    };
    let session_id = req
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(
            || format!("sess-{}", resolved.principal_slug),
            |s| {
                s.chars()
                    .take(crate::constants::MAX_VERSION_OR_SESSION_LEN)
                    .collect()
            },
        );
    let now = now_unix();
    let cutoff = now.saturating_sub(crate::constants::PRESENCE_TTL_SECS);
    let key = format!("{}:{screen}:{session_id}", resolved.tenant_id);
    let viewers: Vec<PresenceEntry> = if let Ok(mut guard) = state.presence_store.write() {
        guard.retain(|_, v| v.last_seen_unix >= cutoff);
        guard.insert(
            key,
            PresenceEntry {
                session_id: session_id.clone(),
                principal: resolved.principal_slug.clone(),
                display_name: resolved.display_name.clone(),
                tenant_id: resolved.tenant_id.clone(),
                screen: screen.clone(),
                last_seen_unix: now,
            },
        );
        guard
            .values()
            .filter(|e| e.tenant_id == resolved.tenant_id && e.screen == screen)
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    Json(serde_json::json!({
        "ok": true,
        "tenant_id": resolved.tenant_id,
        "screen": screen,
        "session_id": session_id,
        "active_count": viewers.len(),
        "viewers": viewers,
    }))
    .into_response()
}

pub async fn api_presence_get(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PresenceQuery>,
) -> Response {
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    let screen = q.screen.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let now = now_unix();
    let cutoff = now.saturating_sub(20);
    let viewers: Vec<PresenceEntry> = if let Ok(mut guard) = state.presence_store.write() {
        guard.retain(|_, v| v.last_seen_unix >= cutoff);
        guard
            .values()
            .filter(|e| {
                e.tenant_id == resolved.tenant_id && screen.is_none_or(|s| e.screen == s)
            })
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    Json(serde_json::json!({
        "ok": true,
        "tenant_id": resolved.tenant_id,
        "screen": screen.unwrap_or("*"),
        "active_count": viewers.len(),
        "viewers": viewers,
    }))
    .into_response()
}

pub async fn api_telemetry_otlp_get(State(state): State<PortalState>) -> Json<serde_json::Value> {
    let spans: Vec<serde_json::Value> = state
        .otlp_tracer()
        .recent(40)
        .into_iter()
        .rev()
        .map(|s| {
            serde_json::json!({
                "trace_id": s.trace_id,
                "span_id": s.span_id,
                "parent_span_id": s.parent_span_id,
                "name": s.name,
                "service": s.service,
                "method": s.method,
                "path": s.path,
                "status_code": s.status_code,
                "duration_ms": s.duration_ms,
                "start_unix_ms": s.start_unix_ms,
                "tenant_id": s.tenant_id,
            })
        })
        .collect();
    let otlp_raw = state.otlp_tracer().to_otlp_json();
    let otlp_val: serde_json::Value = serde_json::from_str(&otlp_raw)
        .unwrap_or_else(|_| serde_json::json!({ "resourceSpans": [] }));
    Json(serde_json::json!({
        "ok": true,
        "service": "portico-portal",
        "total_recorded": state.otlp_tracer().total_recorded(),
        "buffered": state.otlp_tracer().len(),
        "export_endpoint": state.otlp_tracer().export_endpoint.as_deref(),
        "spans": spans,
        "otlp": otlp_val,
    }))
}

#[cfg(test)]
mod home_tabs_unit_tests {
    use super::*;

    #[test]
    fn custom_home_tab_id_rejects_reserved_overview_and_empty_inputs() {
        assert_eq!(
            CustomHomeTabId::parse("overview"),
            Err(HomeTabError::ReservedDefaultTab)
        );
        assert_eq!(
            CustomHomeTabId::parse("  OVERVIEW  "),
            Err(HomeTabError::ReservedDefaultTab)
        );
        assert_eq!(CustomHomeTabId::parse("   "), Err(HomeTabError::EmptyId));
        assert_eq!(CustomHomeTabId::parse("---"), Err(HomeTabError::EmptyId));

        let parsed = CustomHomeTabId::parse("  My Desk Analytics!! ").expect("valid slug");
        assert_eq!(parsed.as_str(), "my-desk-analytics");
    }

    #[test]
    fn custom_home_tab_id_generates_unique_non_reserved_slugs_from_titles() {
        let mut existing = BTreeSet::new();
        let reserved_title = HomeTabTitle::parse("Overview").expect("valid title");
        let first = CustomHomeTabId::from_title_unique(&reserved_title, &existing);
        assert_eq!(first.as_str(), "overview-tab");

        existing.insert(first.as_str().to_owned());
        let second = CustomHomeTabId::from_title_unique(&reserved_title, &existing);
        assert_eq!(second.as_str(), "overview-tab-2");
    }

    #[test]
    fn home_tab_title_normalizes_whitespace_and_rejects_blank() {
        assert_eq!(HomeTabTitle::parse("   \t\n "), Err(HomeTabError::EmptyTitle));
        let title = HomeTabTitle::parse("  Desk   Analytics  ").expect("valid title");
        assert_eq!(title.as_str(), "Desk Analytics");
    }
}
