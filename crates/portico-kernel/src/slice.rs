//! Vertical-slice contract (`CapabilitySlice`), isolated `SliceContext`, and the
//! `PlatformKernel` composition root (manifest & Cedar namespace validation,
//! Cedar policy merging, dynamic Top/Side navigation, Topology 2.5 Import Map
//! with `scopes`, and `/mfe/<id>/*` request dispatch).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use portico_core::{
    AuditLedger, CapabilityManifest, CedarError, CedarEvaluator, CompositionPolicy, DatasetId,
    ManifestViolation, NavItemSpec, PolicySet, Principal, RevocationStore, RoleName, RoleRegistry,
    RoutePattern, RouteSpec, SliceId, WidgetRuntime,
};

use crate::json_util::write_escaped_str;
use crate::kafka::{InMemoryKafkaBroker, KafkaBroker, KafkaError, ScopedKafka};
use crate::storage::{
    InMemoryPgBackend, InMemoryValkeyBackend, PgBackend, ScopedPg, ScopedValkey, StorageError,
    ValkeyBackend,
};

// ---------------------------------------------------------------------------
// Slice Errors & Isolated Capability Context
// ---------------------------------------------------------------------------

/// Errors produced during vertical-slice registration or request dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SliceError {
    /// Slice manifest violated one or more `Portico` architectural fitness invariants.
    ManifestViolations {
        /// Violating slice ID.
        slice_id: SliceId,
        /// All detected manifest violations.
        violations: Vec<ManifestViolation>,
    },
    /// Slice Cedar policy document failed syntax parsing.
    CedarParse(CedarError),
    /// Slice Cedar policy attempted to grant permissions in another slice's namespace.
    CedarNamespaceViolation(CedarError),
    /// Attempted to register two slices with the same `SliceId`.
    DuplicateSlice(SliceId),
    /// Requested `/mfe/<id>/*` target slice is not registered in `PlatformKernel`.
    SliceNotFound(SliceId),
    /// Request path did not conform to `/mfe/<valid_slice_id>[/<sub_path>]`.
    InvalidMountPath {
        /// Rejected raw path.
        path: String,
    },
    /// Storage capability failure raised while handling a request.
    Storage(StorageError),
    /// Kafka capability failure raised while handling a request.
    Kafka(KafkaError),
    /// Domain or application error returned by a slice handler.
    HandlerError(String),
}

impl From<StorageError> for SliceError {
    fn from(err: StorageError) -> Self {
        Self::Storage(err)
    }
}

impl From<KafkaError> for SliceError {
    fn from(err: KafkaError) -> Self {
        Self::Kafka(err)
    }
}

impl fmt::Display for SliceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ManifestViolations {
                slice_id,
                violations,
            } => {
                let details: Vec<String> = violations.iter().map(ToString::to_string).collect();
                write!(
                    f,
                    "manifest validation failed for slice '{}': {}",
                    slice_id.as_str(),
                    details.join("; ")
                )
            }
            Self::CedarParse(err) | Self::CedarNamespaceViolation(err) => write!(f, "{err}"),
            Self::DuplicateSlice(id) => {
                write!(f, "vertical slice '{}' is already registered", id.as_str())
            }
            Self::SliceNotFound(id) => {
                write!(f, "vertical slice '{}' is not registered", id.as_str())
            }
            Self::InvalidMountPath { path } => {
                write!(f, "invalid MFE mount path '{path}' (expected '/mfe/<slice_id>/...')")
            }
            Self::Storage(err) => write!(f, "{err}"),
            Self::Kafka(err) => write!(f, "{err}"),
            Self::HandlerError(msg) => write!(f, "slice handler error: {msg}"),
        }
    }
}

impl std::error::Error for SliceError {}

/// Isolated capability bundle handed to a vertical slice on every request.
///
/// Contains ONLY capabilities scoped to the slice's own `PostgreSQL` schema,
/// Valkey prefix, and Kafka topics—slices cannot forge or access sibling resources.
#[derive(Debug, Clone)]
pub struct SliceContext {
    /// Owning vertical slice identifier.
    pub slice_id: SliceId,
    /// Schema-isolated `PostgreSQL` + Transactional Outbox handle (`slice_<id>`).
    pub pg: ScopedPg,
    /// Prefix-isolated Valkey handle (`portico:s:<id>:*`).
    pub valkey: ScopedValkey,
    /// Topic-ownership-enforced Kafka handle (`portico.<id>.*`).
    pub kafka: ScopedKafka,
    /// Shared live OBO revocation store.
    pub revocations: RevocationStore,
    /// Shared immutable audit ledger.
    pub audit: AuditLedger,
}

/// Self-contained `Portico` vertical-slice contract implemented by in-process slices.
pub trait CapabilitySlice: Send + Sync {
    /// Returns the slice's single-source-of-truth capability manifest (`portico-slice.json`).
    fn manifest(&self) -> &CapabilityManifest;

    /// Returns the slice-owned Cedar policy document (must stay within `manifest().id` namespace).
    fn cedar_policies(&self) -> &str;

    /// Handles an incoming request mounted under `/mfe/<id>/*` using ONLY the slice's
    /// isolated `SliceContext`.
    fn handle_request(
        &self,
        ctx: &SliceContext,
        path: &str,
        body: &str,
    ) -> Result<String, SliceError>;

    /// Optional Import Map `"scopes"` overrides for Tier 2 `WidgetRuntime::ScopedWc` widgets
    /// (e.g. overriding `"ag-grid-community"` to `"/shared/ag-grid.v34.js"`).
    fn scoped_imports(&self) -> BTreeMap<String, String> {
        BTreeMap::new()
    }
}

/// Dynamically assembled and Cedar-filtered Portal Top & Side navigation bars.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PortalNavigation {
    /// Sorted, Cedar-authorized top navigation entries.
    pub top_nav: Vec<NavItemSpec>,
    /// Sorted, Cedar-authorized side navigation entries.
    pub side_nav: Vec<NavItemSpec>,
}

/// Resolved manifest-driven SSR page route for a registered vertical slice.
///
/// Allows the Portal BFF to serve dedicated slice screens purely from
/// `portico-slice.json` (`navigation.routes[]` or `/s/{slice_id}`) with zero
/// per-slice static page handlers.
#[derive(Debug, Clone, PartialEq)]
pub struct ManifestPageRoute {
    /// Owning vertical slice ID.
    pub slice_id: SliceId,
    /// Full capability manifest of the owning slice.
    pub manifest: CapabilityManifest,
    /// Matched route specification (or synthetic `/s/{slice_id}` spec when resolved by ID).
    pub route: RouteSpec,
    /// Dynamic path parameters extracted from `:param` route segments (e.g. `id`, `desk_id`).
    pub params: BTreeMap<String, String>,
    /// Best human-readable page title derived from manifest navigation/search/slice ID.
    pub page_title: String,
    /// Breadcrumb group heading derived from manifest side navigation (defaults to `"Discover"`).
    pub breadcrumb_group: String,
    /// Breadcrumb page label derived from manifest side/top navigation.
    pub breadcrumb_page: String,
}

// ---------------------------------------------------------------------------
// PlatformKernel
// ---------------------------------------------------------------------------

struct RegisteredSlice {
    slice: Box<dyn CapabilitySlice>,
    policies: PolicySet,
    ctx: SliceContext,
}

/// `Portico` Platform Kernel composition root hosting vertical slices, merged Cedar
/// policies, dynamic Portal navigation, Topology 2.5 Import Map generation,
/// and `/mfe/<id>/*` dispatch.
pub struct PlatformKernel {
    slices: BTreeMap<SliceId, RegisteredSlice>,
    pg_backend: Arc<dyn PgBackend>,
    valkey_backend: Arc<dyn ValkeyBackend>,
    kafka_broker: Arc<dyn KafkaBroker>,
    roles: RoleRegistry,
    revocations: RevocationStore,
    audit: AuditLedger,
    base_policies: PolicySet,
    shared_imports: BTreeMap<String, String>,
}

impl fmt::Debug for PlatformKernel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let slice_ids: Vec<&str> = self.slices.keys().map(SliceId::as_str).collect();
        f.debug_struct("PlatformKernel")
            .field("slices", &slice_ids)
            .field("shared_imports", &self.shared_imports.len())
            .finish_non_exhaustive()
    }
}

impl PlatformKernel {
    /// Creates a new `PlatformKernel` wired to pluggable storage, Valkey, Kafka,
    /// role registry, revocation store, and audit ledger instances.
    pub fn new(
        pg_backend: Arc<dyn PgBackend>,
        valkey_backend: Arc<dyn ValkeyBackend>,
        kafka_broker: Arc<dyn KafkaBroker>,
        roles: RoleRegistry,
        revocations: RevocationStore,
        audit: AuditLedger,
    ) -> Self {
        Self {
            slices: BTreeMap::new(),
            pg_backend,
            valkey_backend,
            kafka_broker,
            roles,
            revocations,
            audit,
            base_policies: PolicySet::default(),
            shared_imports: default_shared_imports(),
        }
    }

    /// Creates a ready-to-run `PlatformKernel` backed by in-memory `PostgreSQL`,
    /// Valkey, and Kafka implementations and the canonical 9 `Portico` roles.
    pub fn in_memory() -> Self {
        Self::new(
            Arc::new(InMemoryPgBackend::new()),
            Arc::new(InMemoryValkeyBackend::new()),
            Arc::new(InMemoryKafkaBroker::new()),
            RoleRegistry::default_portico(),
            RevocationStore::new(),
            AuditLedger::new(),
        )
    }

    /// Attaches kernel-level base Cedar policies merged with every registered slice.
    #[must_use]
    pub fn with_base_policies(mut self, policies: PolicySet) -> Self {
        self.base_policies = policies;
        self
    }

    /// Adds or overrides a shared top-level Portal Import Map entry.
    pub fn add_shared_import(
        &mut self,
        specifier: impl Into<String>,
        url: impl Into<String>,
    ) {
        self.shared_imports.insert(specifier.into(), url.into());
    }

    /// Registers a `CapabilitySlice` after strictly validating:
    /// 1. No duplicate `SliceId`.
    /// 2. `manifest.validate_manifest()` returns zero architectural violations.
    /// 3. `PolicySet::parse(slice.cedar_policies())` succeeds.
    /// 4. `PolicySet::validate_slice_namespace(&manifest.id)` passes (preventing
    ///    any slice from granting permissions in another slice's namespace).
    pub fn register(&mut self, slice: impl CapabilitySlice + 'static) -> Result<(), SliceError> {
        let manifest = slice.manifest().clone();
        let slice_id = manifest.id.clone();

        if self.slices.contains_key(&slice_id) {
            return Err(SliceError::DuplicateSlice(slice_id));
        }

        let violations = manifest.validate_manifest();
        if !violations.is_empty() {
            return Err(SliceError::ManifestViolations {
                slice_id,
                violations,
            });
        }

        let policies = PolicySet::parse(slice.cedar_policies()).map_err(SliceError::CedarParse)?;
        policies
            .validate_slice_namespace(&slice_id)
            .map_err(SliceError::CedarNamespaceViolation)?;

        let allowed_produces = manifest
            .messaging
            .produces
            .iter()
            .map(|p| p.topic.clone())
            .collect();
        let allowed_consumes = manifest
            .messaging
            .consumes
            .iter()
            .map(|c| c.topic.clone())
            .collect();

        let ctx = SliceContext {
            slice_id: slice_id.clone(),
            pg: ScopedPg::for_slice(slice_id.clone(), Arc::clone(&self.pg_backend)),
            valkey: ScopedValkey::for_slice(slice_id.clone(), Arc::clone(&self.valkey_backend)),
            kafka: ScopedKafka::for_slice(
                slice_id.clone(),
                allowed_produces,
                allowed_consumes,
                Arc::clone(&self.kafka_broker),
            ),
            revocations: self.revocations.clone(),
            audit: self.audit.clone(),
        };

        self.slices.insert(
            slice_id,
            RegisteredSlice {
                slice: Box::new(slice),
                policies,
                ctx,
            },
        );
        Ok(())
    }

    /// Returns the merged `PolicySet` combining kernel base policies and all registered slices.
    pub fn merged_policies(&self) -> PolicySet {
        self.slices
            .values()
            .fold(self.base_policies.clone(), |acc, entry| {
                acc.merge(&entry.policies)
            })
    }

    /// Builds a `CedarEvaluator` over all merged kernel + slice policies and the role registry.
    pub fn cedar_evaluator(&self) -> CedarEvaluator {
        CedarEvaluator::new(self.merged_policies(), self.roles.clone())
    }

    /// Returns the kernel's shared `RevocationStore`.
    pub fn revocations(&self) -> &RevocationStore {
        &self.revocations
    }

    /// Returns the kernel's shared `AuditLedger`.
    pub fn audit(&self) -> &AuditLedger {
        &self.audit
    }

    /// Returns the kernel's `RoleRegistry`.
    pub fn roles(&self) -> &RoleRegistry {
        &self.roles
    }

    /// Returns cloned manifests of all registered vertical slices in deterministic ID order.
    pub fn manifests(&self) -> Vec<CapabilityManifest> {
        self.slices
            .values()
            .map(|entry| entry.slice.manifest().clone())
            .collect()
    }

    /// Looks up a registered slice's manifest by `SliceId`.
    pub fn manifest(&self, slice_id: &SliceId) -> Option<&CapabilityManifest> {
        self.slices.get(slice_id).map(|entry| entry.slice.manifest())
    }

    /// Dynamically assembles Top & Side navigation from all registered manifests,
    /// filtered by Cedar + `RevocationStore` and sorted by `group_order` -> `order`.
    pub fn build_navigation(
        &self,
        principal: &Principal,
        subject_roles: &[RoleName],
        agent_roles: &[RoleName],
    ) -> PortalNavigation {
        let epoch = self.revocations.current_epoch();
        if self
            .revocations
            .check(epoch, principal.delegation_id())
            .is_err()
        {
            return PortalNavigation::default();
        }

        let evaluator = self.cedar_evaluator();
        let mut top_nav = Vec::new();
        let mut side_nav = Vec::new();

        for (slice_id, entry) in &self.slices {
            let dataset = DatasetId::parse(slice_id.as_str())
                .expect("SliceId is always a valid DatasetId");
            let nav = &entry.slice.manifest().navigation;

            top_nav.extend(
                nav.top_nav
                    .iter()
                    .filter(|item| {
                        nav_item_allowed(
                            item,
                            &evaluator,
                            principal,
                            subject_roles,
                            agent_roles,
                            &dataset,
                        )
                    })
                    .cloned(),
            );

            side_nav.extend(
                nav.side_nav
                    .iter()
                    .filter(|item| {
                        nav_item_allowed(
                            item,
                            &evaluator,
                            principal,
                            subject_roles,
                            agent_roles,
                            &dataset,
                        )
                    })
                    .cloned(),
            );
        }

        let sort_key = |a: &NavItemSpec, b: &NavItemSpec| {
            (a.group_order, a.order, a.label.as_str(), a.id.as_str()).cmp(&(
                b.group_order,
                b.order,
                b.label.as_str(),
                b.id.as_str(),
            ))
        };
        top_nav.sort_by(sort_key);
        side_nav.sort_by(sort_key);

        PortalNavigation { top_nav, side_nav }
    }

    /// Generates the native browser `<script type="importmap">` JSON containing shared
    /// `"imports"` and per-slice `"scopes"` entries for Tier 2 `WidgetRuntime::ScopedWc` slices.
    pub fn build_import_map_json(&self) -> String {
        let mut scopes: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();

        for entry in self.slices.values() {
            let manifest = entry.slice.manifest();
            let scoped_widgets: Vec<_> = manifest
                .widgets
                .iter()
                .filter(|w| w.runtime == WidgetRuntime::ScopedWc)
                .collect();

            if scoped_widgets.is_empty() {
                continue;
            }

            let scope_prefix = format!("{}/", manifest.service.mount_path.trim_end_matches('/'));
            let mut scope_map = entry.slice.scoped_imports();
            let mut extra_prefixes = Vec::new();
            for widget in scoped_widgets {
                scope_map
                    .entry(widget.tag.as_str().to_owned())
                    .or_insert_with(|| widget.entry.clone());
                if widget.entry.starts_with('/')
                    && let Some(idx) = widget.entry.rfind('/')
                {
                    let entry_dir = format!("{}/", &widget.entry[..idx]);
                    if entry_dir != scope_prefix && !extra_prefixes.contains(&entry_dir) {
                        extra_prefixes.push(entry_dir);
                    }
                }
            }
            for extra in extra_prefixes {
                scopes.insert(extra, scope_map.clone());
            }
            scopes.insert(scope_prefix, scope_map);
        }

        let mut out = String::from("{\n  \"imports\": {\n");
        for (idx, (spec, url)) in self.shared_imports.iter().enumerate() {
            if idx > 0 {
                out.push_str(",\n");
            }
            out.push_str("    ");
            write_escaped_str(&mut out, spec);
            out.push_str(": ");
            write_escaped_str(&mut out, url);
        }
        out.push_str("\n  },\n  \"scopes\": {");
        if !scopes.is_empty() {
            out.push('\n');
            for (sidx, (scope_key, mappings)) in scopes.iter().enumerate() {
                if sidx > 0 {
                    out.push_str(",\n");
                }
                out.push_str("    ");
                write_escaped_str(&mut out, scope_key);
                out.push_str(": {\n");
                for (midx, (spec, url)) in mappings.iter().enumerate() {
                    if midx > 0 {
                        out.push_str(",\n");
                    }
                    out.push_str("      ");
                    write_escaped_str(&mut out, spec);
                    out.push_str(": ");
                    write_escaped_str(&mut out, url);
                }
                out.push_str("\n    }");
            }
            out.push_str("\n  ");
        }
        out.push_str("}\n}");
        out
    }

    /// Dispatches an incoming `/mfe/<id>/*` Portal request directly to the owning slice.
    pub fn dispatch_mfe(&self, full_path: &str, body: &str) -> Result<String, SliceError> {
        let Some(rest) = full_path.strip_prefix("/mfe/") else {
            return Err(SliceError::InvalidMountPath {
                path: full_path.to_owned(),
            });
        };

        let (raw_id, sub_path) = match rest.split_once('/') {
            Some((id, tail)) => (id, format!("/{tail}")),
            None => (rest, "/".to_owned()),
        };

        let slice_id = SliceId::parse(raw_id).map_err(|_| SliceError::InvalidMountPath {
            path: full_path.to_owned(),
        })?;

        self.dispatch_slice(&slice_id, &sub_path, body)
    }

    /// Dispatches a slice-relative path directly to a registered vertical slice.
    pub fn dispatch_slice(
        &self,
        slice_id: &SliceId,
        sub_path: &str,
        body: &str,
    ) -> Result<String, SliceError> {
        let Some(entry) = self.slices.get(slice_id) else {
            return Err(SliceError::SliceNotFound(slice_id.clone()));
        };
        entry.slice.handle_request(&entry.ctx, sub_path, body)
    }

    /// Resolves an incoming Portal page URL path (e.g. `/desk-brief`, `/execution-pulse`,
    /// `/trades-10m`, or `/orders/ALG-401`) against every registered slice's
    /// `navigation.routes[]` declarations.
    ///
    /// Exact static segments take priority over `:param` dynamic segments so routes are
    /// resolved deterministically regardless of slice registration order.
    pub fn resolve_page_route(&self, raw_path: &str) -> Option<ManifestPageRoute> {
        let path = normalize_route_path(raw_path);
        let mut best: Option<(usize, usize, ManifestPageRoute)> = None;

        for entry in self.slices.values() {
            let manifest = entry.slice.manifest();
            for route in &manifest.navigation.routes {
                if let Some((static_matches, total_segments, params)) =
                    match_route_pattern(route.pattern.as_str(), path)
                {
                    let candidate = build_manifest_page_route(manifest, route.clone(), params);
                    let better = match &best {
                        None => true,
                        Some((best_static, best_total, _)) => {
                            (static_matches, total_segments) > (*best_static, *best_total)
                        }
                    };
                    if better {
                        best = Some((static_matches, total_segments, candidate));
                    }
                }
            }
        }

        best.map(|(_, _, matched)| matched)
    }

    /// Builds a `ManifestPageRoute` directly by `slice_id` (used for canonical `/s/{slice_id}`
    /// preview routes, including slices whose manifest declares no explicit `navigation.routes`).
    pub fn page_route_for_slice(&self, slice_id_raw: &str) -> Option<ManifestPageRoute> {
        let slice_id = SliceId::parse(slice_id_raw).ok()?;
        let entry = self.slices.get(&slice_id)?;
        let manifest = entry.slice.manifest();
        let route = manifest.navigation.routes.first().cloned().unwrap_or_else(|| RouteSpec {
            pattern: RoutePattern::parse(format!("/s/{}", manifest.id.as_str()))
                .expect("canonical /s/<slice_id> pattern is valid"),
            screen: manifest.id.as_str().replace('_', "-"),
            composition: CompositionPolicy::Configurable,
            breadcrumb: None,
        });
        Some(build_manifest_page_route(manifest, route, BTreeMap::new()))
    }
}

fn normalize_route_path(raw_path: &str) -> &str {
    let without_query = raw_path.split('?').next().unwrap_or(raw_path);
    let trimmed = without_query.trim_end_matches('/');
    if trimmed.is_empty() { "/" } else { trimmed }
}

fn match_route_pattern(
    pattern: &str,
    path: &str,
) -> Option<(usize, usize, BTreeMap<String, String>)> {
    let norm_pat = normalize_route_path(pattern);
    if norm_pat == "/" && path == "/" {
        return Some((1, 1, BTreeMap::new()));
    }
    let pattern_parts: Vec<&str> = norm_pat.trim_start_matches('/').split('/').collect();
    let url_parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if pattern_parts.len() != url_parts.len() {
        return None;
    }

    let mut static_matches = 0usize;
    let mut params = BTreeMap::new();
    for (pat_seg, url_seg) in pattern_parts.iter().zip(url_parts.iter()) {
        if let Some(param_name) = pat_seg.strip_prefix(':') {
            if param_name.is_empty() || url_seg.is_empty() {
                return None;
            }
            params.insert(param_name.to_owned(), (*url_seg).to_owned());
        } else if pat_seg == url_seg {
            static_matches += 1;
        } else {
            return None;
        }
    }

    Some((static_matches, pattern_parts.len(), params))
}

fn humanize_slice_id(slice_id: &str) -> String {
    slice_id
        .split(['_', '-'])
        .filter(|s| !s.is_empty())
        .map(|word| {
            let mut chars = word.chars();
            match chars.next() {
                Some(first) => {
                    let mut out = first.to_uppercase().to_string();
                    out.push_str(chars.as_str());
                    out
                }
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn build_manifest_page_route(
    manifest: &CapabilityManifest,
    route: RouteSpec,
    params: BTreeMap<String, String>,
) -> ManifestPageRoute {
    let side_match = route
        .breadcrumb
        .as_ref()
        .and_then(|bc| bc.parent.as_deref())
        .and_then(|parent_id| {
            manifest
                .navigation
                .side_nav
                .iter()
                .find(|item| item.id == parent_id)
        })
        .or_else(|| {
            manifest
                .navigation
                .side_nav
                .iter()
                .find(|item| item.path.as_str() == route.pattern.as_str())
        })
        .or_else(|| manifest.navigation.side_nav.first());

    let top_match = manifest
        .navigation
        .top_nav
        .iter()
        .find(|item| item.path.as_str() == route.pattern.as_str())
        .or_else(|| manifest.navigation.top_nav.first());

    let fallback_title = humanize_slice_id(manifest.id.as_str());
    let breadcrumb_group = side_match
        .map_or_else(|| "Discover".to_owned(), |item| item.group.clone());
    let breadcrumb_page = side_match
        .map(|item| item.label.clone())
        .or_else(|| top_match.map(|item| item.label.clone()))
        .unwrap_or_else(|| fallback_title.clone());
    let page_title = manifest
        .search
        .as_ref()
        .map_or_else(|| breadcrumb_page.clone(), |s| s.display_name.clone());

    ManifestPageRoute {
        slice_id: manifest.id.clone(),
        manifest: manifest.clone(),
        route,
        params,
        page_title,
        breadcrumb_group,
        breadcrumb_page,
    }
}

fn nav_item_allowed(
    item: &NavItemSpec,
    evaluator: &CedarEvaluator,
    principal: &Principal,
    subject_roles: &[RoleName],
    agent_roles: &[RoleName],
    dataset: &DatasetId,
) -> bool {
    if item.require.is_empty() {
        return true;
    }
    item.require.iter().all(|action| {
        evaluator
            .evaluate(
                principal,
                subject_roles,
                agent_roles,
                action,
                dataset,
                &[],
                false,
            )
            .allowed
    })
}

fn default_shared_imports() -> BTreeMap<String, String> {
    [
        ("@roc-forge/runtime", "/shared/roc-runtime.v1.js"),
        ("@roc-forge/wc", "/shared/roc-web-component.v1.js"),
        ("@portico/arrow-bus", "/shared/arrow-bus.v1.js"),
        ("ag-grid-community", "/shared/ag-grid.v33.js"),
        ("@awesome.me/webawesome/", "/shared/wa/v3/"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use portico_core::{
        ActionName, AgentPolicy, BusTopic, KafkaSpec, NavigationSpec, PostgresSpec, RoutePattern,
        SecuritySpec, ServiceSpec, ServiceTransport, SliceImpl, StorageSpec, UserId, ValkeySpec,
        WidgetSizing, WidgetSpec, WidgetTag,
    };

    struct TestSlice {
        manifest: CapabilityManifest,
        policies: String,
        scoped_imports: BTreeMap<String, String>,
    }

    impl CapabilitySlice for TestSlice {
        fn manifest(&self) -> &CapabilityManifest {
            &self.manifest
        }

        fn cedar_policies(&self) -> &str {
            &self.policies
        }

        fn handle_request(
            &self,
            ctx: &SliceContext,
            path: &str,
            body: &str,
        ) -> Result<String, SliceError> {
            ctx.valkey.set_with_ttl("last_path", path, 60)?;
            Ok(format!(
                r#"{{"slice":"{}","path":"{path}","body_len":{}}}"#,
                ctx.slice_id.as_str(),
                body.len()
            ))
        }

        fn scoped_imports(&self) -> BTreeMap<String, String> {
            self.scoped_imports.clone()
        }
    }

    fn make_manifest(id: &str, runtime: WidgetRuntime) -> CapabilityManifest {
        let slice_id = SliceId::parse(id).unwrap();
        CapabilityManifest {
            schema_version: "1.0".to_owned(),
            id: slice_id.clone(),
            version: "1.0.0".to_owned(),
            implementation: SliceImpl::Roc,
            service: ServiceSpec {
                transport: ServiceTransport::InProcess,
                upstream: None,
                mount_path: slice_id.mount_path(),
                health_path: "/healthz".to_owned(),
                route_actions: BTreeMap::new(),
            },
            storage: StorageSpec {
                postgres: Some(PostgresSpec {
                    schema: slice_id.postgres_schema(),
                    migrations_dir: "./migrations".to_owned(),
                    outbox: true,
                }),
                valkey: Some(ValkeySpec {
                    prefix: slice_id.valkey_prefix(),
                    features: vec!["cache".to_owned(), "idempotency".to_owned()],
                }),
            },
            messaging: KafkaSpec::default(),
            security: SecuritySpec {
                cedar_policies: format!("./policies/{id}.cedar"),
                namespace: id.to_owned(),
                agent_policy: AgentPolicy {
                    allow_autonomous: false,
                    allow_obo: true,
                    human_approval_actions: vec![],
                },
            },
            navigation: NavigationSpec {
                top_nav: vec![],
                side_nav: vec![NavItemSpec {
                    group: "Govern".to_owned(),
                    group_order: 20,
                    id: format!("{id}-nav"),
                    label: format!("{id} Queue"),
                    icon: "shield".to_owned(),
                    path: RoutePattern::parse(format!("/govern/{id}")).unwrap(),
                    order: 10,
                    badge_topic: None,
                    require: vec![ActionName::parse(format!("{id}::ViewQueue")).unwrap()],
                }],
                routes: vec![],
            },
            widgets: vec![WidgetSpec {
                id: format!("{id}-card"),
                runtime,
                tag: WidgetTag::parse(format!("portico-{}-card", id.replace('_', "-"))).unwrap(),
                entry: format!("/mfe/{id}/static/Card.js"),
                require: vec![ActionName::parse(format!("{id}::ViewQueue")).unwrap()],
                sizing: WidgetSizing::default(),
                attrs: vec![],
                commands: vec![BusTopic::parse("portico.cmd.v1.approve_access").unwrap()],
                events_emitted: vec![],
                events_consumed: vec![],
                persona_affinities: vec![],
            }],
            search: None,
        }
    }

    #[test]
    fn kernel_rejects_cedar_namespace_and_manifest_violations() {
        let mut kernel = PlatformKernel::in_memory();

        // 1. Cedar namespace violation: slice `access_requests` tries to permit `trading::Action::"ExecuteOrder"`.
        let bad_cedar_slice = TestSlice {
            manifest: make_manifest("access_requests", WidgetRuntime::RocWc),
            policies: r#"
                @id("sneaky-cross-slice")
                permit (
                    principal in Role::"data_governor",
                    action == trading::Action::"ExecuteOrder",
                    resource
                );
            "#
            .to_owned(),
            scoped_imports: BTreeMap::new(),
        };
        let err = kernel
            .register(bad_cedar_slice)
            .expect_err("cross-slice Cedar action namespace must be rejected");
        assert!(matches!(err, SliceError::CedarNamespaceViolation(_)));

        // 1b. Cedar resource.namespace violation: slice `access_requests` targets `resource.namespace == "trading"`.
        let bad_ns_slice = TestSlice {
            manifest: make_manifest("access_requests", WidgetRuntime::RocWc),
            policies: r#"
                @id("sneaky-cross-ns")
                permit (
                    principal in Role::"data_governor",
                    action == Action::"ViewQueue",
                    resource
                ) when { resource.namespace == "trading" };
            "#
            .to_owned(),
            scoped_imports: BTreeMap::new(),
        };
        let err_ns = kernel
            .register(bad_ns_slice)
            .expect_err("cross-slice resource.namespace must be rejected");
        assert!(matches!(err_ns, SliceError::CedarNamespaceViolation(_)));

        // 2. Manifest violation: wrong Postgres schema.
        let mut bad_manifest = make_manifest("access_requests", WidgetRuntime::RocWc);
        bad_manifest.storage.postgres.as_mut().unwrap().schema = "slice_other".to_owned();
        let bad_manifest_slice = TestSlice {
            manifest: bad_manifest,
            policies: String::new(),
            scoped_imports: BTreeMap::new(),
        };
        let err_manifest = kernel
            .register(bad_manifest_slice)
            .expect_err("bad postgres schema must be rejected");
        assert!(matches!(err_manifest, SliceError::ManifestViolations { .. }));
    }

    #[test]
    fn kernel_registers_slices_builds_import_map_with_scopes_nav_and_dispatches_mfe() {
        let mut kernel = PlatformKernel::in_memory();

        let roc_slice = TestSlice {
            manifest: make_manifest("access_requests", WidgetRuntime::RocWc),
            policies: r#"
                @id("allow-ar-view")
                permit (
                    principal in Role::"data_governor",
                    action == access_requests::Action::"ViewQueue",
                    resource
                ) when { resource.namespace == "access_requests" };
            "#
            .to_owned(),
            scoped_imports: BTreeMap::new(),
        };

        let mut risk_overrides = BTreeMap::new();
        risk_overrides.insert(
            "ag-grid-community".to_owned(),
            "/shared/ag-grid.v34.js".to_owned(),
        );
        let scoped_slice = TestSlice {
            manifest: make_manifest("risk_v2", WidgetRuntime::ScopedWc),
            policies: r#"
                @id("allow-risk-view")
                permit (
                    principal in Role::"data_owner",
                    action == risk_v2::Action::"ViewQueue",
                    resource
                ) when { resource.namespace == "risk_v2" };
            "#
            .to_owned(),
            scoped_imports: risk_overrides,
        };

        kernel.register(roc_slice).expect("register access_requests");
        kernel.register(scoped_slice).expect("register risk_v2");

        // Import map includes shared imports + scopes ONLY for Tier 2 ScopedWc slice `risk_v2`.
        let import_map = kernel.build_import_map_json();
        assert!(import_map.contains("\"@roc-forge/runtime\": \"/shared/roc-runtime.v1.js\""));
        assert!(import_map.contains("\"ag-grid-community\": \"/shared/ag-grid.v33.js\""));
        assert!(import_map.contains("\"/mfe/risk_v2/\""));
        assert!(import_map.contains("\"ag-grid-community\": \"/shared/ag-grid.v34.js\""));
        assert!(!import_map.contains("\"/mfe/access_requests/\""));

        // Cedar-filtered dynamic navigation: enterprise_data_governor inherits data_governor -> sees access_requests only.
        let nav = kernel.build_navigation(
            &Principal::Human(UserId::parse("alice").unwrap()),
            &[RoleName::parse("enterprise_data_governor").unwrap()],
            &[],
        );
        assert_eq!(nav.side_nav.len(), 1);
        assert_eq!(nav.side_nav[0].id, "access_requests-nav");

        // Dispatch /mfe/<id>/* routes cleanly to the owning slice.
        let resp = kernel
            .dispatch_mfe("/mfe/access_requests/api/queue", r#"{"page":1}"#)
            .expect("mfe dispatch succeeds");
        assert!(resp.contains("\"slice\":\"access_requests\""));
        assert!(resp.contains("\"path\":\"/api/queue\""));

        assert!(matches!(
            kernel.dispatch_mfe("/other/path", ""),
            Err(SliceError::InvalidMountPath { .. })
        ));
    }

    #[test]
    fn kernel_resolves_static_and_parameterized_manifest_page_routes_and_slice_fallback() {
        let mut kernel = PlatformKernel::in_memory();

        let mut manifest = make_manifest("settlement_radar", WidgetRuntime::RenderSlot);
        manifest.navigation.routes = vec![
            RouteSpec {
                pattern: RoutePattern::parse("/settlement-radar/:desk_id").unwrap(),
                screen: "settlement-desk".to_owned(),
                composition: CompositionPolicy::Configurable,
                breadcrumb: None,
            },
            RouteSpec {
                pattern: RoutePattern::parse("/settlement-radar/overview").unwrap(),
                screen: "settlement-overview".to_owned(),
                composition: CompositionPolicy::Fixed,
                breadcrumb: None,
            },
        ];
        let slice = TestSlice {
            manifest,
            policies: r#"
                @id("allow-radar-view")
                permit (
                    principal in Role::"data_owner",
                    action == settlement_radar::Action::"ViewQueue",
                    resource
                ) when { resource.namespace == "settlement_radar" };
            "#
            .to_owned(),
            scoped_imports: BTreeMap::new(),
        };
        kernel.register(slice).expect("register settlement_radar");

        // Static route takes precedence over parameterized `:desk_id` route
        let exact = kernel
            .resolve_page_route("/settlement-radar/overview")
            .expect("static route matches");
        assert_eq!(exact.slice_id.as_str(), "settlement_radar");
        assert_eq!(exact.route.screen, "settlement-overview");
        assert_eq!(exact.route.composition, CompositionPolicy::Fixed);
        assert!(exact.params.is_empty());

        // Parameterized route extracts `:desk_id` cleanly
        let dynamic = kernel
            .resolve_page_route("/settlement-radar/equities/?principal=alice")
            .expect("dynamic route matches");
        assert_eq!(dynamic.route.screen, "settlement-desk");
        assert_eq!(
            dynamic.params.get("desk_id").map(String::as_str),
            Some("equities")
        );

        // Direct slice preview fallback works by slice_id
        let by_id = kernel
            .page_route_for_slice("settlement_radar")
            .expect("slice_id fallback resolves");
        assert_eq!(by_id.slice_id.as_str(), "settlement_radar");
        assert_eq!(by_id.breadcrumb_group, "Govern");

        // Unknown route returns None
        assert!(kernel.resolve_page_route("/does-not-exist").is_none());
    }
}
